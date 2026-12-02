use core::ptr;
use kernel_model::paging::{
    mapping_table_frames, PHYS_MASK, PTE_HUGE, PTE_NX, PTE_PRESENT, PTE_USER, PTE_WRITABLE,
    TABLE_SHIFTS,
};
use kernel_model::{
    validate_user_mapping, FrameBitmapAllocator, MemoryQuota, RegionRefs, USER_VA_MAX, USER_VA_MIN,
};
use shared::PAGE_SIZE;

use crate::iommu;
use crate::smp::SpinLock;

// Software-available bit in a leaf PTE. The address space owns this frame.
const PTE_PRIVATE: u64 = 1 << 9;

const PHYS_ALLOC_START: u64 = 0x0080_0000; // 8 MiB
const BITMAP_WORDS: usize = 476; // 476 * 64 = 30,464 frames (~119 MiB up to 127 MiB)
const DEFAULT_PROC_QUOTA_FRAMES: usize = 256; // 1 MiB per Ring 3 process

static MM_LOCK: SpinLock = SpinLock::new();

static mut FRAME_ALLOC: FrameBitmapAllocator<BITMAP_WORDS> =
    FrameBitmapAllocator::new(PHYS_ALLOC_START);
static mut QUOTAS: MemoryQuota<8> = MemoryQuota::new(DEFAULT_PROC_QUOTA_FRAMES);
static mut KERNEL_BASELINE_FRAMES: usize = 0;
static mut RECLAIMED_FRAMES: usize = 0;

pub fn mark_kernel_baseline() {
    let _g = MM_LOCK.lock();
    unsafe {
        KERNEL_BASELINE_FRAMES = (*(&raw const FRAME_ALLOC)).allocated_frames();
    }
}

unsafe fn alloc_contiguous_unlocked(num_pages: usize) -> u64 {
    let alloc = &mut *(&raw mut FRAME_ALLOC);
    let base = alloc
        .alloc_contiguous(num_pages)
        .expect("out of physical memory");
    ptr::write_bytes(base as *mut u8, 0, num_pages * PAGE_SIZE);
    base
}

unsafe fn free_contiguous_unlocked(phys_base: u64, num_pages: usize) {
    let alloc = &mut *(&raw mut FRAME_ALLOC);
    alloc
        .free_contiguous(phys_base, num_pages)
        .expect("double-free or invalid frame address");
    ptr::write_bytes(phys_base as *mut u8, 0, num_pages * PAGE_SIZE);
    RECLAIMED_FRAMES += num_pages;
}

pub fn alloc_contiguous_frames(num_pages: usize) -> u64 {
    let _g = MM_LOCK.lock();
    unsafe { alloc_contiguous_unlocked(num_pages) }
}

pub fn alloc_frame() -> u64 {
    alloc_contiguous_frames(1)
}

#[allow(dead_code)]
pub fn free_contiguous_frames(phys_base: u64, num_pages: usize) {
    let _g = MM_LOCK.lock();
    unsafe { free_contiguous_unlocked(phys_base, num_pages) }
}

#[allow(dead_code)]
pub fn free_frame(phys: u64) {
    free_contiguous_frames(phys, 1);
}

/// Returns `(active_user_frames, reclaimed_frames, free_frames)`.
pub fn memory_stats() -> (usize, usize, usize) {
    let _g = MM_LOCK.lock();
    unsafe {
        let alloc = &*(&raw const FRAME_ALLOC);
        let baseline = KERNEL_BASELINE_FRAMES + iommu::vtd_extra_table_frames();
        let active_user = alloc.allocated_frames().saturating_sub(baseline);
        (active_user, RECLAIMED_FRAMES, alloc.free_frames())
    }
}

extern "C" {
    static _kpti_text_start: u8;
    static _kpti_text_end: u8;
    static _kpti_data_start: u8;
    static _kpti_data_end: u8;
}

/// Map a 4 KiB Supervisor-only (U/S = 0) page into a user PML4 for KPTI trampolines.
unsafe fn map_kpti_supervisor_page(pml4_phys: u64, addr: u64, writable: bool, executable: bool) {
    let _g = MM_LOCK.lock();
    let mut flags = PTE_PRESENT; // U/S = 0 (Supervisor-only!)
    if writable {
        flags |= PTE_WRITABLE;
    }
    if !executable {
        flags |= PTE_NX;
    }
    install_page(pml4_phys, addr, addr, flags);
}

/// Create a KPTI-isolated 4-level page table (CR3) for a Ring 3 process.
/// Maps ONLY the minimal KPTI trampoline code/data pages (Supervisor-only, U/S = 0).
/// Kernel RAM, kernel stacks, and VT-d/LAPIC MMIO are completely unmapped from user CR3!
pub fn create_user_address_space() -> u64 {
    let pml4 = alloc_frame();

    unsafe {
        let mut va = (&raw const _kpti_text_start as u64) & !0xFFF;
        let text_end = &raw const _kpti_text_end as u64;
        while va < text_end {
            map_kpti_supervisor_page(pml4, va, false, true);
            va += PAGE_SIZE as u64;
        }

        let mut va = (&raw const _kpti_data_start as u64) & !0xFFF;
        let data_end = &raw const _kpti_data_end as u64;
        while va < data_end {
            map_kpti_supervisor_page(pml4, va, true, false);
            va += PAGE_SIZE as u64;
        }
    }

    pml4
}

/// Return how many 4 KiB supervisor trampoline pages are mapped inside each user CR3 (KPTI).
pub fn kpti_trampoline_pages() -> usize {
    let text = ((&raw const _kpti_text_end as usize) - (&raw const _kpti_text_start as usize))
        .div_ceil(PAGE_SIZE);
    let data = ((&raw const _kpti_data_end as usize) - (&raw const _kpti_data_start as usize))
        .div_ceil(PAGE_SIZE);
    text + data
}

/// Tear down a Ring 3 address space upon process exit or fault termination:
/// 1. Walks all user 4-level page tables, zeroes & frees every private user frame.
/// 2. Frees all user page-table frames (PT, PD, PDPT, PML4).
/// 3. Releases shared-memory references; when the last holder exits, unmaps VT-d DMA
///    and zeroes & frees the contiguous shared physical frames.
/// 4. Releases the process's memory quota.
pub fn destroy_user_address_space(proc_idx: usize, pml4_phys: u64) {
    let _g = MM_LOCK.lock();
    let pml4_phys = pml4_phys & 0x000F_FFFF_FFFF_F000;
    unsafe {
        let pml4 = pml4_phys as *const u64;
        for pml4_i in 0..256usize {
            let e1 = *pml4.add(pml4_i);
            if (e1 & PTE_PRESENT) == 0 {
                continue;
            }
            let pdpt_phys = e1 & 0x000F_FFFF_FFFF_F000;
            let pdpt = pdpt_phys as *const u64;
            for pdpt_i in 0..512usize {
                let e2 = *pdpt.add(pdpt_i);
                if (e2 & PTE_PRESENT) == 0 {
                    continue;
                }
                let pd_phys = e2 & 0x000F_FFFF_FFFF_F000;
                let pd = pd_phys as *const u64;
                for pd_i in 0..512usize {
                    let e3 = *pd.add(pd_i);
                    if (e3 & PTE_PRESENT) == 0 || (e3 & PTE_HUGE) != 0 {
                        continue;
                    }
                    let pt_phys = e3 & 0x000F_FFFF_FFFF_F000;
                    let pt = pt_phys as *const u64;
                    for pt_i in 0..512usize {
                        let e4 = *pt.add(pt_i);
                        if e4 & (PTE_PRESENT | PTE_PRIVATE) == (PTE_PRESENT | PTE_PRIVATE) {
                            free_contiguous_unlocked(e4 & PHYS_MASK, 1);
                        }
                    }
                    free_contiguous_unlocked(pt_phys, 1);
                }
                free_contiguous_unlocked(pd_phys, 1);
            }
            free_contiguous_unlocked(pdpt_phys, 1);
        }
        free_contiguous_unlocked(pml4_phys, 1);

        // Release refcounted shared regions held by this process
        let regions = &mut *(&raw mut SHARED_REGIONS);
        for r in regions.iter_mut().filter(|r| r.active) {
            r.refs.exit(proc_idx);
            r.reclaim_if_unused();
        }

        // Reset process memory quota
        let quotas = &mut *(&raw mut QUOTAS);
        let used = quotas.used(proc_idx);
        quotas.release(proc_idx, used);
    }
}

/// Look up a user virtual address in `pml4_phys`, returning `(phys_page, pte_flags)`
/// only if the leaf PTE has `PTE_PRESENT | PTE_USER`.
pub fn lookup_user_pte(pml4_phys: u64, vaddr: u64) -> Option<(u64, u64)> {
    let pml4_phys = pml4_phys & 0x000F_FFFF_FFFF_F000;
    let pml4_idx = ((vaddr >> 39) & 0x1FF) as usize;
    let pdpt_idx = ((vaddr >> 30) & 0x1FF) as usize;
    let pd_idx = ((vaddr >> 21) & 0x1FF) as usize;
    let pt_idx = ((vaddr >> 12) & 0x1FF) as usize;

    unsafe {
        let pml4 = pml4_phys as *const u64;
        let e1 = *pml4.add(pml4_idx);
        if (e1 & PTE_PRESENT) == 0 {
            return None;
        }
        let pdpt = (e1 & 0x000F_FFFF_FFFF_F000) as *const u64;
        let e2 = *pdpt.add(pdpt_idx);
        if (e2 & PTE_PRESENT) == 0 {
            return None;
        }
        let pd = (e2 & 0x000F_FFFF_FFFF_F000) as *const u64;
        let e3 = *pd.add(pd_idx);
        if (e3 & PTE_PRESENT) == 0 || (e3 & PTE_HUGE) != 0 {
            return None;
        }
        let pt = (e3 & 0x000F_FFFF_FFFF_F000) as *const u64;
        let e4 = *pt.add(pt_idx);
        if (e4 & (PTE_PRESENT | PTE_USER)) != (PTE_PRESENT | PTE_USER) {
            return None;
        }
        Some((e4 & 0x000F_FFFF_FFFF_F000, e4))
    }
}

pub fn lookup_user_page(pml4_phys: u64, vaddr: u64) -> Option<u64> {
    lookup_user_pte(pml4_phys, vaddr).map(|(pa, _)| pa)
}

/// Safely copy bytes from a Ring 3 process's address space into Ring 0 via
/// page-table translation (works under KPTI without ever touching user VAs).
pub fn copy_from_user_phys(pml4_phys: u64, user_ptr: u64, dst: &mut [u8]) -> bool {
    let mut off = 0usize;
    while off < dst.len() {
        let va = match user_ptr.checked_add(off as u64) {
            Some(v) => v,
            None => return false,
        };
        let (pa_page, _) = match lookup_user_pte(pml4_phys, va) {
            Some(v) => v,
            None => return false,
        };
        if pa_page >= kernel_model::DMA_PHYS_MAX {
            return false; // Device registers are not ordinary memory for byte copies.
        }
        let page_off = (va & 0xFFF) as usize;
        let chunk = (PAGE_SIZE - page_off).min(dst.len() - off);
        unsafe {
            ptr::copy_nonoverlapping(
                (pa_page + page_off as u64) as *const u8,
                dst.as_mut_ptr().add(off),
                chunk,
            );
        }
        off += chunk;
    }
    true
}

/// Validate the whole output before a syscall commits its resources. User processes
/// are single-threaded, and only the running process can change its own mappings.
pub fn writable_user_buffer(root: u64, ptr: u64, bytes: usize) -> bool {
    if ptr < USER_VA_MIN || ptr.saturating_add(bytes as u64) > USER_VA_MAX {
        return false;
    }
    let mut page = ptr & !0xfff;
    while page < ptr + bytes as u64 {
        if !lookup_user_pte(root, page)
            .is_some_and(|(pa, flags)| flags & PTE_WRITABLE != 0 && pa < kernel_model::DMA_PHYS_MAX)
        {
            return false;
        }
        page += PAGE_SIZE as u64;
    }
    true
}

/// Safely write bytes into writable Ring 3 pages via page-table translation (KPTI-safe).
pub fn copy_to_user_phys(pml4_phys: u64, user_ptr: u64, src: &[u8]) -> bool {
    let mut off = 0usize;
    while off < src.len() {
        let va = match user_ptr.checked_add(off as u64) {
            Some(v) => v,
            None => return false,
        };
        let (pa_page, flags) = match lookup_user_pte(pml4_phys, va) {
            Some(v) => v,
            None => return false,
        };
        if (flags & PTE_WRITABLE) == 0 {
            return false;
        }
        let page_off = (va & 0xFFF) as usize;
        let chunk = (PAGE_SIZE - page_off).min(src.len() - off);
        unsafe {
            ptr::copy_nonoverlapping(
                src.as_ptr().add(off),
                (pa_page + page_off as u64) as *mut u8,
                chunk,
            );
        }
        off += chunk;
    }
    true
}

/// Safely write a `u64` into a writable Ring 3 page via page-table translation (KPTI-safe).
pub fn write_user_u64_phys(pml4_phys: u64, user_ptr: u64, val: u64) -> bool {
    copy_to_user_phys(pml4_phys, user_ptr, &val.to_le_bytes())
}

/// Map a 4 KiB physical page into a user process's CR3, enforcing `kernel_model`
/// spatial boundary and hardware W^X (PTE_NX) invariants.
pub fn map_private_user_page(
    pml4_phys: u64,
    vaddr: u64,
    paddr: u64,
    writable: bool,
    executable: bool,
) -> Result<(), i64> {
    let validated = validate_user_mapping(vaddr, writable, executable).map_err(|_| -22i64)?;

    let _g = MM_LOCK.lock();
    let mut flags = PTE_PRESENT | PTE_USER | PTE_PRIVATE;
    if validated.writable {
        flags |= PTE_WRITABLE;
    }
    if validated.no_execute {
        flags |= PTE_NX;
    }
    unsafe { install_page(pml4_phys, vaddr, paddr, flags) };
    Ok(())
}

// Caller holds MM_LOCK. All dynamic mappings reserve space before installing any leaf.
unsafe fn install_page(root: u64, va: u64, pa: u64, flags: u64) {
    let mut table = root as *mut u64;
    for shift in TABLE_SHIFTS {
        let entry = table.add(((va >> shift) & 511) as usize);
        if *entry & PTE_PRESENT == 0 {
            *entry = alloc_contiguous_unlocked(1) | PTE_PRESENT | PTE_WRITABLE | PTE_USER;
        }
        table = (*entry & PHYS_MASK) as *mut u64;
    }
    *table.add(((va >> 12) & 511) as usize) = pa | flags;
}

unsafe fn mapping_cost(
    root: u64,
    base: u64,
    pages: usize,
    phys: Option<u64>,
) -> Result<usize, i64> {
    mapping_table_frames(root, base, pages, phys, |table, index| {
        *(table as *const u64).add(index)
    })
}

unsafe fn install_range(root: u64, va: u64, pa: u64, pages: usize, flags: u64) {
    for page in 0..pages {
        let offset = (page * PAGE_SIZE) as u64;
        install_page(
            root,
            va + offset,
            pa + offset,
            flags | PTE_USER | PTE_PRESENT | PTE_NX,
        );
    }
}

unsafe fn charge_frames(proc_idx: usize, frames: usize, reserve: usize) -> Result<(), i64> {
    if (*(&raw const FRAME_ALLOC)).free_frames() < frames + reserve {
        return Err(-12);
    }
    (*(&raw mut QUOTAS))
        .charge(proc_idx, frames)
        .map_err(|_| -12i64)
}

pub fn map_user_mmio(
    proc_idx: usize,
    root: u64,
    va: u64,
    pa: u64,
    pages: usize,
) -> Result<(), i64> {
    let _g = MM_LOCK.lock();
    unsafe {
        charge_frames(proc_idx, mapping_cost(root, va, pages, Some(pa))?, 0)?;
        install_range(root, va, pa, pages, PTE_WRITABLE | (1 << 3) | (1 << 4));
    }
    Ok(())
}

#[derive(Copy, Clone)]
struct SharedRegion {
    phys_base: u64,
    num_pages: usize,
    refs: RegionRefs,
    dma_mapped: bool,
    active: bool,
}

impl SharedRegion {
    // MM_LOCK protects both reference counts and the underlying frames.
    unsafe fn reclaim_if_unused(&mut self) {
        if self.refs.unused() {
            if self.dma_mapped {
                iommu::unmap_nic_dma_range(self.phys_base, self.num_pages);
            }
            free_contiguous_unlocked(self.phys_base, self.num_pages);
            self.active = false;
        }
    }
}

pub fn update_shmem_cap(obj_id: u32, granted: bool) {
    let _g = MM_LOCK.lock();
    unsafe {
        let regions = &mut *(&raw mut SHARED_REGIONS);
        let r = &mut regions[obj_id as usize];
        debug_assert!(r.active);
        if granted {
            r.refs.grant();
        } else {
            r.refs.revoke();
            r.reclaim_if_unused();
        }
    }
}

const MAX_SHARED_REGIONS: usize = 16;

static mut SHARED_REGIONS: [SharedRegion; MAX_SHARED_REGIONS] = [SharedRegion {
    phys_base: 0,
    num_pages: 0,
    refs: RegionRefs::EMPTY,
    dma_mapped: false,
    active: false,
}; MAX_SHARED_REGIONS];

/// Reserve the region, quota, DMA domain and complete VA window as one operation.
pub fn create_shared_region(
    owner: usize,
    root: u64,
    va: u64,
    pages: usize,
    dma: bool,
) -> Result<(u32, u64), i64> {
    let _g = MM_LOCK.lock();
    unsafe {
        let tables = mapping_cost(root, va, pages, None)?;
        let regions = &mut *(&raw mut SHARED_REGIONS);
        let (index, region) = regions
            .iter_mut()
            .enumerate()
            .find(|(_, r)| !r.active)
            .ok_or(-3i64)?;
        let charge = pages + tables;
        // A contiguous range in the low 128 MiB needs at most one VT-d directory
        // and one leaf table per touched 2 MiB interval (including an unaligned start).
        let dma_reserve = if dma {
            1 + (pages + 511).div_ceil(512)
        } else {
            0
        };
        charge_frames(owner, charge, dma_reserve)?;
        let pa = match (*(&raw mut FRAME_ALLOC)).alloc_contiguous(pages) {
            Ok(pa) => pa,
            Err(_) => {
                (*(&raw mut QUOTAS)).release(owner, charge);
                return Err(-12);
            }
        };
        ptr::write_bytes(pa as *mut u8, 0, pages * PAGE_SIZE);
        if dma {
            if let Err(err) = iommu::map_nic_dma_range(pa, pages) {
                free_contiguous_unlocked(pa, pages);
                (*(&raw mut QUOTAS)).release(owner, charge);
                return Err(err);
            }
        }
        install_range(root, va, pa, pages, PTE_WRITABLE);
        let mut refs = RegionRefs::EMPTY;
        refs.grant();
        refs.map(owner);
        *region = SharedRegion {
            phys_base: pa,
            num_pages: pages,
            refs,
            dma_mapped: dma,
            active: true,
        };
        Ok((index as u32, pa))
    }
}

/// Allocate one DMA page-table frame while the shared-region operation holds MM_LOCK.
pub unsafe fn alloc_dma_table_frame() -> u64 {
    alloc_contiguous_unlocked(1)
}

pub fn map_shared_region(
    proc_idx: usize,
    root: u64,
    obj_id: u32,
    va: u64,
    writable: bool,
) -> Result<(), i64> {
    let _g = MM_LOCK.lock();
    unsafe {
        let regions = &mut *(&raw mut SHARED_REGIONS);
        let r = regions
            .get_mut(obj_id as usize)
            .filter(|r| r.active)
            .ok_or(-5i64)?;
        let tables = mapping_cost(root, va, r.num_pages, Some(r.phys_base))?;
        charge_frames(proc_idx, tables, 0)?;
        let flags = if writable { PTE_WRITABLE } else { 0 };
        install_range(root, va, r.phys_base, r.num_pages, flags);
        r.refs.map(proc_idx);
        Ok(())
    }
}
