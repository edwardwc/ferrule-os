#![no_std]
#![forbid(unsafe_code)]

//! Pure, `unsafe`-free Ring 0 security state machine.
//!
//! Used directly by the Ring 0 microkernel (`kernel/`) AND verified on the host
//! via exhaustive tests, randomized invariant fuzzing, and Kani proof harnesses.

pub mod paging;

pub const RIGHT_READ: u32 = 1 << 0;
pub const RIGHT_WRITE: u32 = 1 << 1;
pub const RIGHT_EXEC: u32 = 1 << 2;
pub const RIGHT_GRANT: u32 = 1 << 3;
pub const RIGHT_DMA: u32 = 1 << 4;
pub const RIGHT_IO_PORT: u32 = 1 << 5;
pub const RIGHT_CONSOLE: u32 = 1 << 6;
pub const RIGHTS_ALL_MASK: u32 = (1 << 7) - 1;

pub const USER_VA_MIN: u64 = 0x0000_0000_1000_0000;
pub const USER_VA_MAX: u64 = 0x0000_7FFF_FFFF_F000;

/// Physical RAM below 8 MiB is reserved for Ring 0 kernel & boot tables.
/// Hardware IOMMU DMA mappings are strictly forbidden from aliasing this region.
pub const KERNEL_PHYS_END: u64 = 0x0080_0000;
pub const DMA_PHYS_MAX: u64 = 0x0800_0000;

#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ObjKind {
    Empty = 0,
    Shmem = 1,
    Console = 2,
    IoPort = 3,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CapError {
    InvalidProc,
    InvalidSlot,
    EmptySlot,
    WrongKind,
    InsufficientRights,
    EscalationDenied,
    TableFull,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum MapError {
    UnalignedAddress,
    KernelBoundaryViolation,
    WxViolation,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ValidatedPage {
    pub vaddr: u64,
    pub writable: bool,
    pub no_execute: bool,
}

/// Hardware W^X and spatial boundary validator.
///
/// Guarantees:
/// 1. User virtual addresses never overlap Ring 0 (< USER_VA_MIN) or non-canonical space.
/// 2. No page is ever both writable and executable (W^X).
#[inline]
pub const fn validate_user_mapping(
    vaddr: u64,
    writable: bool,
    executable: bool,
) -> Result<ValidatedPage, MapError> {
    if (vaddr & 0xFFF) != 0 {
        return Err(MapError::UnalignedAddress);
    }
    if vaddr < USER_VA_MIN || vaddr >= USER_VA_MAX {
        return Err(MapError::KernelBoundaryViolation);
    }
    if writable && executable {
        return Err(MapError::WxViolation);
    }
    Ok(ValidatedPage {
        vaddr,
        writable,
        no_execute: !executable,
    })
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DmaError {
    UnalignedAddress,
    KernelMemoryForbidden,
    OutOfRamBounds,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum FrameError {
    OutOfMemory,
    InvalidAddress,
    DoubleFree,
    InvalidCount,
    QuotaExceeded,
}

/// Verified, `#![forbid(unsafe_code)]` bitmap physical frame allocator.
///
/// Manages `WORDS * 64` 4 KiB physical frames starting at `base_phys` (`>= KERNEL_PHYS_END`).
/// Guarantees:
/// - No frame is ever double-allocated (disjoint ownership).
/// - Double-free and out-of-bounds frees are detected and rejected atomically.
/// - Ring 0 physical memory (`< KERNEL_PHYS_END`) is never handed out.
pub struct FrameBitmapAllocator<const WORDS: usize> {
    base_phys: u64,
    bitmap: [u64; WORDS],
    allocated: usize,
}

impl<const WORDS: usize> FrameBitmapAllocator<WORDS> {
    pub const fn new(base_phys: u64) -> Self {
        Self {
            base_phys,
            bitmap: [0u64; WORDS],
            allocated: 0,
        }
    }

    #[inline]
    pub const fn total_frames(&self) -> usize {
        WORDS * 64
    }

    #[inline]
    pub const fn allocated_frames(&self) -> usize {
        self.allocated
    }

    #[inline]
    pub const fn free_frames(&self) -> usize {
        self.total_frames() - self.allocated
    }

    #[inline]
    fn is_set(&self, idx: usize) -> bool {
        (self.bitmap[idx / 64] & (1u64 << (idx % 64))) != 0
    }

    #[inline]
    fn set(&mut self, idx: usize) {
        self.bitmap[idx / 64] |= 1u64 << (idx % 64);
    }

    #[inline]
    fn clear(&mut self, idx: usize) {
        self.bitmap[idx / 64] &= !(1u64 << (idx % 64));
    }

    pub fn alloc_contiguous(&mut self, count: usize) -> Result<u64, FrameError> {
        let total = self.total_frames();
        if count == 0 || count > total {
            return Err(FrameError::InvalidCount);
        }
        if count > self.free_frames() {
            return Err(FrameError::OutOfMemory);
        }

        let mut run_start = 0usize;
        let mut run_len = 0usize;
        let mut i = 0usize;
        while i < total {
            // Fast-skip completely full 64-frame words when starting a new run
            if run_len == 0 && (i % 64) == 0 && self.bitmap[i / 64] == u64::MAX {
                i += 64;
                continue;
            }
            if !self.is_set(i) {
                if run_len == 0 {
                    run_start = i;
                }
                run_len += 1;
                if run_len == count {
                    let mut j = run_start;
                    while j < run_start + count {
                        self.set(j);
                        j += 1;
                    }
                    self.allocated += count;
                    return Ok(self.base_phys + (run_start as u64) * 4096);
                }
            } else {
                run_len = 0;
            }
            i += 1;
        }
        Err(FrameError::OutOfMemory)
    }

    #[inline]
    pub fn alloc_frame(&mut self) -> Result<u64, FrameError> {
        self.alloc_contiguous(1)
    }

    pub fn free_contiguous(&mut self, phys: u64, count: usize) -> Result<(), FrameError> {
        if count == 0 {
            return Err(FrameError::InvalidCount);
        }
        if (phys & 0xFFF) != 0 || phys < self.base_phys {
            return Err(FrameError::InvalidAddress);
        }
        let start = ((phys - self.base_phys) / 4096) as usize;
        let end = start.checked_add(count).ok_or(FrameError::InvalidAddress)?;
        if end > self.total_frames() {
            return Err(FrameError::InvalidAddress);
        }
        // Validate every bit is allocated before mutating (atomic all-or-nothing)
        let mut j = start;
        while j < end {
            if !self.is_set(j) {
                return Err(FrameError::DoubleFree);
            }
            j += 1;
        }
        let mut k = start;
        while k < end {
            self.clear(k);
            k += 1;
        }
        self.allocated -= count;
        Ok(())
    }

    #[inline]
    pub fn free_frame(&mut self, phys: u64) -> Result<(), FrameError> {
        self.free_contiguous(phys, 1)
    }

    #[inline]
    pub fn contains(&self, phys: u64) -> bool {
        if (phys & 0xFFF) != 0 || phys < self.base_phys {
            return false;
        }
        let idx = ((phys - self.base_phys) / 4096) as usize;
        idx < self.total_frames()
    }
}

/// One reference per granted capability and one mapping reference per live process.
#[derive(Copy, Clone, Default)]
pub struct RegionRefs {
    caps: usize,
    mapped: u8,
}

impl RegionRefs {
    pub const EMPTY: Self = Self { caps: 0, mapped: 0 };

    pub fn grant(&mut self) {
        self.caps += 1;
    }

    pub fn revoke(&mut self) {
        self.caps = self
            .caps
            .checked_sub(1)
            .expect("missing capability reference");
    }

    pub fn map(&mut self, proc: usize) {
        self.mapped |= 1 << proc;
    }

    pub fn exit(&mut self, proc: usize) {
        self.mapped &= !(1 << proc);
    }

    pub fn unused(&self) -> bool {
        self.caps == 0 && self.mapped == 0
    }
}

/// Per-process physical frame quota tracker so no Ring 3 process can OOM Ring 0 or peers.
pub struct MemoryQuota<const MAX_PROCS: usize> {
    used: [usize; MAX_PROCS],
    limit: [usize; MAX_PROCS],
}

impl<const MAX_PROCS: usize> MemoryQuota<MAX_PROCS> {
    pub const fn new(default_limit: usize) -> Self {
        Self {
            used: [0; MAX_PROCS],
            limit: [default_limit; MAX_PROCS],
        }
    }

    pub fn set_limit(&mut self, proc_idx: usize, max_frames: usize) {
        if proc_idx < MAX_PROCS {
            self.limit[proc_idx] = max_frames;
        }
    }

    pub fn charge(&mut self, proc_idx: usize, frames: usize) -> Result<(), FrameError> {
        if proc_idx >= MAX_PROCS {
            return Err(FrameError::QuotaExceeded);
        }
        let next = self.used[proc_idx]
            .checked_add(frames)
            .ok_or(FrameError::QuotaExceeded)?;
        if next > self.limit[proc_idx] {
            return Err(FrameError::QuotaExceeded);
        }
        self.used[proc_idx] = next;
        Ok(())
    }

    pub fn release(&mut self, proc_idx: usize, frames: usize) {
        if proc_idx < MAX_PROCS {
            self.used[proc_idx] = self.used[proc_idx].saturating_sub(frames);
        }
    }

    pub const fn used(&self, proc_idx: usize) -> usize {
        if proc_idx < MAX_PROCS {
            self.used[proc_idx]
        } else {
            0
        }
    }

    pub const fn limit(&self, proc_idx: usize) -> usize {
        if proc_idx < MAX_PROCS {
            self.limit[proc_idx]
        } else {
            0
        }
    }
}

/// Verified IOMMU DMA mapping validator.
///
/// Guarantees no PCI device DMA domain can ever map Ring 0 physical memory
/// (`< KERNEL_PHYS_END`), preventing compromised Ring 3 drivers from DMA-overwriting
/// or DMA-reading the microkernel.
#[inline]
pub const fn validate_dma_mapping(phys_addr: u64, num_pages: usize) -> Result<u64, DmaError> {
    if (phys_addr & 0xFFF) != 0 {
        return Err(DmaError::UnalignedAddress);
    }
    if num_pages == 0 {
        return Err(DmaError::OutOfRamBounds);
    }
    let size = (num_pages as u64).saturating_mul(4096);
    let end = phys_addr.saturating_add(size);
    if phys_addr < KERNEL_PHYS_END {
        return Err(DmaError::KernelMemoryForbidden);
    }
    if end > DMA_PHYS_MAX || end <= phys_addr {
        return Err(DmaError::OutOfRamBounds);
    }
    Ok(phys_addr)
}

/// Monotonic right attenuation: requested rights MUST be a subset of held rights.
#[inline]
pub const fn attenuate_rights(held: u32, requested: u32) -> Result<u32, CapError> {
    let clean_req = requested & RIGHTS_ALL_MASK;
    if (clean_req & !held) != 0 || (requested & !RIGHTS_ALL_MASK) != 0 {
        return Err(CapError::EscalationDenied);
    }
    Ok(clean_req)
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct CapEntry {
    pub kind: ObjKind,
    pub obj_id: u32,
    pub rights: u32,
}

impl CapEntry {
    pub const fn empty() -> Self {
        Self {
            kind: ObjKind::Empty,
            obj_id: 0,
            rights: 0,
        }
    }

    #[inline]
    pub const fn is_empty(&self) -> bool {
        matches!(self.kind, ObjKind::Empty)
    }
}

/// Per-process unforgeable capability table (CNode).
/// All operations are strictly O(SLOTS) = O(1) bounded with zero heap allocation.
pub struct CNodeTable<const MAX_PROCS: usize, const SLOTS: usize> {
    nodes: [[CapEntry; SLOTS]; MAX_PROCS],
}

impl<const MAX_PROCS: usize, const SLOTS: usize> CNodeTable<MAX_PROCS, SLOTS> {
    pub const fn new() -> Self {
        Self {
            nodes: [[CapEntry::empty(); SLOTS]; MAX_PROCS],
        }
    }

    /// Ring 0 minting of a new capability into `proc_idx`'s CNode.
    pub fn mint(
        &mut self,
        proc_idx: usize,
        kind: ObjKind,
        obj_id: u32,
        rights: u32,
    ) -> Result<usize, CapError> {
        if proc_idx >= MAX_PROCS {
            return Err(CapError::InvalidProc);
        }
        let clean = rights & RIGHTS_ALL_MASK;
        let table = &mut self.nodes[proc_idx];
        let mut i = 0;
        while i < SLOTS {
            if table[i].is_empty() {
                table[i] = CapEntry {
                    kind,
                    obj_id,
                    rights: clean,
                };
                return Ok(i);
            }
            i += 1;
        }
        Err(CapError::TableFull)
    }

    /// Delegate a capability from `src_proc[src_slot]` to `dst_proc` with
    /// strictly attenuated rights (never escalated).
    pub fn grant(
        &mut self,
        src_proc: usize,
        src_slot: usize,
        dst_proc: usize,
        requested_rights: u32,
    ) -> Result<usize, CapError> {
        if src_proc >= MAX_PROCS || dst_proc >= MAX_PROCS {
            return Err(CapError::InvalidProc);
        }
        if src_slot >= SLOTS {
            return Err(CapError::InvalidSlot);
        }
        let src = self.nodes[src_proc][src_slot];
        if src.is_empty() {
            return Err(CapError::EmptySlot);
        }
        if (src.rights & RIGHT_GRANT) == 0 {
            return Err(CapError::InsufficientRights);
        }
        let new_rights = attenuate_rights(src.rights, requested_rights)?;
        self.mint(dst_proc, src.kind, src.obj_id, new_rights)
    }

    /// Verify that `proc_idx[slot]` holds a capability of `expected_kind` with at least `req_rights`.
    pub fn lookup(
        &self,
        proc_idx: usize,
        slot: usize,
        expected_kind: ObjKind,
        req_rights: u32,
    ) -> Result<CapEntry, CapError> {
        if proc_idx >= MAX_PROCS {
            return Err(CapError::InvalidProc);
        }
        if slot >= SLOTS {
            return Err(CapError::InvalidSlot);
        }
        let entry = self.nodes[proc_idx][slot];
        if entry.is_empty() {
            return Err(CapError::EmptySlot);
        }
        if entry.kind != expected_kind {
            return Err(CapError::WrongKind);
        }
        if (entry.rights & req_rights) != req_rights {
            return Err(CapError::InsufficientRights);
        }
        Ok(entry)
    }

    /// Revoke a capability slot in `proc_idx`.
    pub fn revoke(&mut self, proc_idx: usize, slot: usize) -> Result<(), CapError> {
        if proc_idx >= MAX_PROCS {
            return Err(CapError::InvalidProc);
        }
        if slot >= SLOTS {
            return Err(CapError::InvalidSlot);
        }
        if self.nodes[proc_idx][slot].is_empty() {
            return Err(CapError::EmptySlot);
        }
        self.nodes[proc_idx][slot] = CapEntry::empty();
        Ok(())
    }

    /// Find the first slot in `proc_idx` matching `kind` (allows a receiver to discover
    /// a newly granted capability without knowing any global object ID).
    pub fn find_first(&self, proc_idx: usize, kind: ObjKind) -> Option<usize> {
        self.find_with_rights(proc_idx, kind, 0)
    }

    pub fn find_with_rights(&self, proc_idx: usize, kind: ObjKind, rights: u32) -> Option<usize> {
        self.nodes
            .get(proc_idx)?
            .iter()
            .position(|entry| entry.kind == kind && entry.rights & rights == rights)
    }

    /// Clear all capabilities of a terminated process.
    pub fn clear_proc(&mut self, proc_idx: usize) {
        if proc_idx < MAX_PROCS {
            let mut i = 0;
            while i < SLOTS {
                self.nodes[proc_idx][i] = CapEntry::empty();
                i += 1;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn granted_region_outlives_creator_and_remains_mapped_after_last_revoke() {
        let mut refs = RegionRefs::EMPTY;
        refs.grant();
        refs.map(0);
        refs.grant(); // Receiver has the capability but has not mapped it.
        refs.revoke();
        refs.exit(0);
        assert!(!refs.unused());
        refs.map(1);
        refs.map(1); // Address-space teardown drops all aliases together.
        refs.revoke();
        assert!(!refs.unused());
        refs.exit(1);
        assert!(refs.unused());
    }

    #[test]
    fn right_lookup_skips_attenuated_and_revoked_slots() {
        let mut c = CNodeTable::<1, 4>::new();
        c.mint(0, ObjKind::IoPort, 0, 0).unwrap();
        let io = c.mint(0, ObjKind::IoPort, 0, RIGHT_IO_PORT).unwrap();
        assert_eq!(
            c.find_with_rights(0, ObjKind::IoPort, RIGHT_IO_PORT),
            Some(io)
        );
        c.revoke(0, io).unwrap();
        assert_eq!(c.find_with_rights(0, ObjKind::IoPort, RIGHT_IO_PORT), None);
    }

    #[test]
    fn exhaustive_monotonic_attenuation() {
        for held in 0..=RIGHTS_ALL_MASK {
            for req in 0..=(RIGHTS_ALL_MASK + 16) {
                let res = attenuate_rights(held, req);
                let is_subset = (req & !held) == 0 && (req & !RIGHTS_ALL_MASK) == 0;
                if is_subset {
                    assert_eq!(res, Ok(req));
                } else {
                    assert_eq!(res, Err(CapError::EscalationDenied));
                }
            }
        }
    }

    #[test]
    fn grant_enforces_no_escalation_and_isolation() {
        let mut cnodes: CNodeTable<4, 16> = CNodeTable::new();
        let nic_slot = cnodes
            .mint(0, ObjKind::Shmem, 1, RIGHT_READ | RIGHT_WRITE | RIGHT_GRANT | RIGHT_DMA)
            .unwrap();

        // Grant attenuated RW (without GRANT or DMA) to conntrack (proc 1)
        let ct_slot = cnodes
            .grant(0, nic_slot, 1, RIGHT_READ | RIGHT_WRITE)
            .unwrap();
        assert_eq!(
            cnodes.lookup(1, ct_slot, ObjKind::Shmem, RIGHT_READ | RIGHT_WRITE).unwrap().obj_id,
            1
        );

        // Conntrack cannot re-grant (lacks RIGHT_GRANT)
        assert_eq!(
            cnodes.grant(1, ct_slot, 2, RIGHT_READ),
            Err(CapError::InsufficientRights)
        );

        // Conntrack cannot claim DMA right
        assert_eq!(
            cnodes.lookup(1, ct_slot, ObjKind::Shmem, RIGHT_DMA),
            Err(CapError::InsufficientRights)
        );

        // Fault probe (proc 3) has no access to slot 0
        assert_eq!(
            cnodes.lookup(3, 0, ObjKind::Shmem, RIGHT_READ),
            Err(CapError::EmptySlot)
        );

        // Grant READ-only + GRANT to proc 3; proc 3 tries to escalate to WRITE -> DENIED
        let probe_slot = cnodes
            .grant(0, nic_slot, 3, RIGHT_READ | RIGHT_GRANT)
            .unwrap();
        assert_eq!(
            cnodes.grant(3, probe_slot, 2, RIGHT_READ | RIGHT_WRITE),
            Err(CapError::EscalationDenied)
        );

        // Revocation permanently removes access
        cnodes.revoke(3, probe_slot).unwrap();
        assert_eq!(
            cnodes.lookup(3, probe_slot, ObjKind::Shmem, RIGHT_READ),
            Err(CapError::EmptySlot)
        );
    }

    #[test]
    fn wx_and_spatial_isolation_invariants() {
        // Kernel memory (< 0x1000_0000) is always rejected
        assert_eq!(
            validate_user_mapping(0x0010_0000, false, true),
            Err(MapError::KernelBoundaryViolation)
        );
        assert_eq!(
            validate_user_mapping(0x0000_0000, true, false),
            Err(MapError::KernelBoundaryViolation)
        );
        // Unaligned rejected
        assert_eq!(
            validate_user_mapping(0x4000_0123, true, false),
            Err(MapError::UnalignedAddress)
        );
        // W+X rejected
        assert_eq!(
            validate_user_mapping(0x1000_0000, true, true),
            Err(MapError::WxViolation)
        );
        // R-X code page allowed with NX=false
        let code = validate_user_mapping(0x1000_0000, false, true).unwrap();
        assert!(!code.writable && !code.no_execute);
        // RW- data page allowed with NX=true
        let data = validate_user_mapping(0x4000_0000, true, false).unwrap();
        assert!(data.writable && data.no_execute);
    }

    #[test]
    fn dma_domain_forbids_ring0_memory() {
        assert_eq!(
            validate_dma_mapping(0x0010_0000, 1),
            Err(DmaError::KernelMemoryForbidden)
        );
        assert_eq!(
            validate_dma_mapping(0x007F_F000, 4),
            Err(DmaError::KernelMemoryForbidden)
        );
        assert_eq!(
            validate_dma_mapping(0x0080_0123, 1),
            Err(DmaError::UnalignedAddress)
        );
        assert_eq!(
            validate_dma_mapping(0x0086_0000, 34),
            Ok(0x0086_0000)
        );
    }

    #[test]
    fn frame_allocator_reuse_and_double_free_detection() {
        let mut alloc: FrameBitmapAllocator<4> = FrameBitmapAllocator::new(KERNEL_PHYS_END);
        assert_eq!(alloc.total_frames(), 256);
        assert_eq!(alloc.allocated_frames(), 0);

        let a = alloc.alloc_contiguous(34).unwrap();
        let b = alloc.alloc_contiguous(8).unwrap();
        assert_eq!(a, KERNEL_PHYS_END);
        assert_eq!(b, KERNEL_PHYS_END + 34 * 4096);
        assert_eq!(alloc.allocated_frames(), 42);

        // Free first block, verify double-free is rejected, then re-allocate from freed hole
        alloc.free_contiguous(a, 34).unwrap();
        assert_eq!(alloc.free_contiguous(a, 34), Err(FrameError::DoubleFree));
        assert_eq!(alloc.free_frame(0x0010_0000), Err(FrameError::InvalidAddress));

        let c = alloc.alloc_contiguous(16).unwrap();
        assert_eq!(c, KERNEL_PHYS_END); // reused reclaimed frames!
        alloc.free_contiguous(c, 16).unwrap();
        alloc.free_contiguous(b, 8).unwrap();
        assert_eq!(alloc.allocated_frames(), 0);
        assert_eq!(alloc.free_frames(), 256);
    }

    #[test]
    fn memory_quota_prevents_oom() {
        let mut quota: MemoryQuota<4> = MemoryQuota::new(64);
        quota.charge(1, 34).unwrap();
        quota.charge(1, 30).unwrap();
        assert_eq!(quota.charge(1, 1), Err(FrameError::QuotaExceeded));
        assert_eq!(quota.used(1), 64);
        quota.release(1, 34);
        assert_eq!(quota.used(1), 30);
        quota.charge(1, 34).unwrap();
    }

    #[test]
    fn fuzz_50000_capability_operations_invariants() {
        let mut cnodes: CNodeTable<8, 16> = CNodeTable::new();
        // Track maximum rights ever minted for each obj_id
        let mut max_minted_rights = [0u32; 8];
        let mut seed: u64 = 0xDEAD_BEEF_CAFE_BABEu64;
        let next = |s: &mut u64| -> u64 {
            *s = s.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            *s >> 32
        };

        for _ in 0..50_000 {
            let op = next(&mut seed) % 4;
            match op {
                0 => {
                    let p = (next(&mut seed) % 8) as usize;
                    let obj = (next(&mut seed) % 8) as u32;
                    let rights = (next(&mut seed) as u32) & RIGHTS_ALL_MASK;
                    if cnodes.mint(p, ObjKind::Shmem, obj, rights).is_ok() {
                        max_minted_rights[obj as usize] |= rights;
                    }
                }
                1 => {
                    let sp = (next(&mut seed) % 8) as usize;
                    let ss = (next(&mut seed) % 16) as usize;
                    let dp = (next(&mut seed) % 8) as usize;
                    let req = (next(&mut seed) as u32) & (RIGHTS_ALL_MASK | 0x100);
                    if let Ok(dst_slot) = cnodes.grant(sp, ss, dp, req) {
                        // Invariant: granted capability rights are ALWAYS <= max minted rights
                        let entry = cnodes.lookup(dp, dst_slot, ObjKind::Shmem, 0).unwrap();
                        assert_eq!(entry.rights & !max_minted_rights[entry.obj_id as usize], 0);
                    }
                }
                2 => {
                    let p = (next(&mut seed) % 8) as usize;
                    let s = (next(&mut seed) % 16) as usize;
                    let _ = cnodes.revoke(p, s);
                }
                _ => {
                    let p = (next(&mut seed) % 8) as usize;
                    let s = (next(&mut seed) % 16) as usize;
                    let req = (next(&mut seed) as u32) & RIGHTS_ALL_MASK;
                    if let Ok(e) = cnodes.lookup(p, s, ObjKind::Shmem, req) {
                        assert_eq!(e.rights & req, req);
                    }
                }
            }
        }
    }

    #[test]
    fn cpu_budget_enforces_slice_and_replenishes() {
        let mut b: CpuBudget<4> = CpuBudget::new(2);
        assert_eq!(b.remaining(0), 2);
        assert!(!b.consume_tick(0)); // 1 remaining
        assert_eq!(b.remaining(0), 1);
        assert!(b.consume_tick(0)); // exhausted -> preempt & replenish
        assert_eq!(b.remaining(0), 2);
        assert_eq!(b.total_consumed(0), 2);
    }
}

/// Bounded seL4 MCS-style per-process CPU scheduling budget (pure, O(1), no heap).
pub struct CpuBudget<const MAX_PROCS: usize> {
    slice_ticks: [u32; MAX_PROCS],
    remaining: [u32; MAX_PROCS],
    total_consumed: [u64; MAX_PROCS],
}

impl<const MAX_PROCS: usize> CpuBudget<MAX_PROCS> {
    pub const fn new(default_slice: u32) -> Self {
        let slice = if default_slice == 0 { 1 } else { default_slice };
        Self {
            slice_ticks: [slice; MAX_PROCS],
            remaining: [slice; MAX_PROCS],
            total_consumed: [0; MAX_PROCS],
        }
    }

    pub fn set_slice(&mut self, proc_idx: usize, slice: u32) {
        if proc_idx < MAX_PROCS {
            let s = if slice == 0 { 1 } else { slice };
            self.slice_ticks[proc_idx] = s;
            if self.remaining[proc_idx] > s {
                self.remaining[proc_idx] = s;
            }
        }
    }

    /// Charge one timer tick to `proc_idx`. Returns `true` when the time-slice
    /// budget is exhausted (and automatically replenishes for the next turn).
    pub fn consume_tick(&mut self, proc_idx: usize) -> bool {
        if proc_idx >= MAX_PROCS {
            return true;
        }
        self.total_consumed[proc_idx] = self.total_consumed[proc_idx].saturating_add(1);
        if self.remaining[proc_idx] <= 1 {
            self.remaining[proc_idx] = self.slice_ticks[proc_idx];
            true
        } else {
            self.remaining[proc_idx] -= 1;
            false
        }
    }

    pub fn replenish(&mut self, proc_idx: usize) {
        if proc_idx < MAX_PROCS {
            self.remaining[proc_idx] = self.slice_ticks[proc_idx];
        }
    }

    pub const fn remaining(&self, proc_idx: usize) -> u32 {
        if proc_idx < MAX_PROCS {
            self.remaining[proc_idx]
        } else {
            0
        }
    }

    pub const fn total_consumed(&self, proc_idx: usize) -> u64 {
        if proc_idx < MAX_PROCS {
            self.total_consumed[proc_idx]
        } else {
            0
        }
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn prove_attenuation_never_escalates() {
        let held: u32 = kani::any();
        let req: u32 = kani::any();
        if let Ok(res) = attenuate_rights(held, req) {
            assert!((res & !held) == 0);
            assert!((res & !RIGHTS_ALL_MASK) == 0);
        }
    }

    #[kani::proof]
    fn prove_wx_and_kernel_isolation() {
        let va: u64 = kani::any();
        let w: bool = kani::any();
        let x: bool = kani::any();
        if let Ok(p) = validate_user_mapping(va, w, x) {
            assert!(p.vaddr >= USER_VA_MIN && p.vaddr < USER_VA_MAX);
            assert!(!(p.writable && !p.no_execute));
        }
    }

    #[kani::proof]
    fn prove_dma_never_aliases_ring0() {
        let pa: u64 = kani::any();
        let pages: usize = kani::any();
        if let Ok(base) = validate_dma_mapping(pa, pages) {
            assert!(base >= KERNEL_PHYS_END);
            assert!((base & 0xFFF) == 0);
        }
    }

    #[kani::proof]
    #[kani::unwind(18)]
    fn prove_frame_allocator_disjoint_and_reclaim() {
        let mut alloc: FrameBitmapAllocator<1> = FrameBitmapAllocator::new(KERNEL_PHYS_END);
        let n1: usize = kani::any();
        let n2: usize = kani::any();
        kani::assume(n1 >= 1 && n1 <= 8);
        kani::assume(n2 >= 1 && n2 <= 8);

        let a = alloc.alloc_contiguous(n1).unwrap();
        let b = alloc.alloc_contiguous(n2).unwrap();

        // Both allocations are >= KERNEL_PHYS_END, page-aligned, and strictly disjoint
        assert!(a >= KERNEL_PHYS_END && (a & 0xFFF) == 0);
        assert!(b >= KERNEL_PHYS_END && (b & 0xFFF) == 0);
        let a_end = a + (n1 as u64) * 4096;
        let b_end = b + (n2 as u64) * 4096;
        assert!(a_end <= b || b_end <= a);
        assert_eq!(alloc.allocated_frames(), n1 + n2);

        // Freeing restores exact accounting and rejects double-free
        assert!(alloc.free_contiguous(a, n1).is_ok());
        assert_eq!(alloc.free_contiguous(a, n1), Err(FrameError::DoubleFree));
        assert!(alloc.free_contiguous(b, n2).is_ok());
        assert_eq!(alloc.allocated_frames(), 0);
    }

    #[kani::proof]
    fn prove_quota_never_exceeds_limit() {
        let limit: usize = kani::any();
        kani::assume(limit <= 4096);
        let mut q: MemoryQuota<2> = MemoryQuota::new(limit);
        let c1: usize = kani::any();
        let c2: usize = kani::any();
        let r1: usize = kani::any();
        let _ = q.charge(0, c1);
        assert!(q.used(0) <= limit);
        let _ = q.charge(0, c2);
        assert!(q.used(0) <= limit);
        q.release(0, r1);
        assert!(q.used(0) <= limit);
    }

    #[kani::proof]
    #[kani::unwind(6)]
    fn prove_cnode_grant_isolation() {
        let mut cnodes: CNodeTable<2, 4> = CNodeTable::new();
        let minted_rights: u32 = kani::any();
        kani::assume((minted_rights & !RIGHTS_ALL_MASK) == 0);
        let req_rights: u32 = kani::any();

        let src_slot = cnodes.mint(0, ObjKind::Shmem, 1, minted_rights).unwrap();
        if let Ok(dst_slot) = cnodes.grant(0, src_slot, 1, req_rights) {
            let entry = cnodes.lookup(1, dst_slot, ObjKind::Shmem, 0).unwrap();
            assert!((minted_rights & RIGHT_GRANT) != 0);
            assert_eq!(entry.rights & !minted_rights, 0);
            assert_eq!(entry.obj_id, 1);
        }
    }

    #[kani::proof]
    #[kani::unwind(6)]
    fn prove_cpu_budget_never_exceeds_slice() {
        let slice: u32 = kani::any();
        kani::assume(slice >= 1 && slice <= 16);
        let mut b: CpuBudget<2> = CpuBudget::new(slice);
        let ticks: u32 = kani::any();
        kani::assume(ticks <= 4);
        let mut i = 0u32;
        while i < ticks {
            let _ = b.consume_tick(0);
            assert!(b.remaining(0) >= 1 && b.remaining(0) <= slice);
            i += 1;
        }
        assert_eq!(b.total_consumed(0), ticks as u64);
    }
}
