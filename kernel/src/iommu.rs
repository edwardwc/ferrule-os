use core::arch::asm;
use core::ptr::{read_volatile, write_volatile};
use kernel_model::validate_dma_mapping;
use shared::{VirtioMmioLayout, PAGE_SIZE};

use crate::kprintln;
use crate::mm;

const VTD_BASE: u64 = 0xFED9_0000;
const VTD_VER: u64 = VTD_BASE + 0x00;
const VTD_CAP: u64 = VTD_BASE + 0x08;
const VTD_ECAP: u64 = VTD_BASE + 0x10;
const VTD_GCMD: u64 = VTD_BASE + 0x18;
const VTD_GSTS: u64 = VTD_BASE + 0x1C;
const VTD_RTADDR: u64 = VTD_BASE + 0x20;
const VTD_CCMD: u64 = VTD_BASE + 0x28;
const VTD_FSTS: u64 = VTD_BASE + 0x34;

const GCMD_SRTP: u32 = 1 << 30;
const GCMD_TE: u32 = 1 << 31;
const GSTS_RTPS: u32 = 1 << 30;
const GSTS_TES: u32 = 1 << 31;

const SL_RW: u64 = 0x3; // VT-d Second-Level Read | Write

const PCI_CONFIG_ADDR: u16 = 0x0CF8;
const PCI_CONFIG_DATA: u16 = 0x0CFC;

#[derive(Copy, Clone)]
pub struct NicPciInfo {
    pub dev: u8,
    pub mmio_phys: u64,
    pub mmio_pages: usize,
    pub layout: VirtioMmioLayout,
}

static mut NIC_INFO: Option<NicPciInfo> = None;
static mut IOMMU_ENABLED: bool = false;
static mut SL_PDPT_PHYS: u64 = 0; // 39-bit 3-level SL root for NIC domain (DID=1)
static mut DMA_MAPPED_PAGES: usize = 0;
static mut DMA_UNMAPPED_PAGES: usize = 0;
static mut VTD_TABLE_FRAMES: usize = 0;

#[inline]
unsafe fn outl(port: u16, val: u32) {
    asm!("out dx, eax", in("dx") port, in("eax") val, options(nomem, nostack, preserves_flags));
}

#[inline]
unsafe fn inl(port: u16) -> u32 {
    let v: u32;
    asm!("in eax, dx", in("dx") port, out("eax") v, options(nomem, nostack, preserves_flags));
    v
}

unsafe fn pci_read32(bus: u8, dev: u8, func: u8, offset: u8) -> u32 {
    let addr = 0x8000_0000u32
        | ((bus as u32) << 16)
        | ((dev as u32) << 11)
        | ((func as u32) << 8)
        | ((offset as u32) & 0xFC);
    outl(PCI_CONFIG_ADDR, addr);
    inl(PCI_CONFIG_DATA)
}

unsafe fn pci_write32(bus: u8, dev: u8, func: u8, offset: u8, val: u32) {
    let addr = 0x8000_0000u32
        | ((bus as u32) << 16)
        | ((dev as u32) << 11)
        | ((func as u32) << 8)
        | ((offset as u32) & 0xFC);
    outl(PCI_CONFIG_ADDR, addr);
    outl(PCI_CONFIG_DATA, val);
}

/// Probe PCI bus 0 in Ring 0 for modern VirtIO 1.0 `virtio-net` (`1af4:1041`,
/// `iommu_platform=on`), parse its PCI MMIO capabilities, and bind it to Intel VT-d.
pub fn probe_virtio_net() -> Option<NicPciInfo> {
    unsafe {
        for dev in 0..32u8 {
            let id = pci_read32(0, dev, 0, 0x00);
            let vendor = (id & 0xFFFF) as u16;
            let device_id = (id >> 16) as u16;
            if vendor == 0x1AF4 && device_id == 0x1041 {
                // Keep bus mastering disabled until this device is bound to its DMA domain.
                let cmd = pci_read32(0, dev, 0, 0x04) & 0xffff;
                pci_write32(0, dev, 0, 0x04, (cmd | 0x02) & !0x04);

                let mut layout = VirtioMmioLayout::default();
                let mut bar_idx: u8 = 4;
                let mut cap_ptr = (pci_read32(0, dev, 0, 0x34) & 0xFF) as u8;
                while cap_ptr != 0 {
                    let hdr = pci_read32(0, dev, 0, cap_ptr);
                    let cap_id = (hdr & 0xFF) as u8;
                    let next = ((hdr >> 8) & 0xFF) as u8;
                    if cap_id == 0x09 {
                        let cfg_type = ((hdr >> 24) & 0xFF) as u8;
                        let bar = (pci_read32(0, dev, 0, cap_ptr + 4) & 0xFF) as u8;
                        let off = pci_read32(0, dev, 0, cap_ptr + 8);
                        match cfg_type {
                            1 => {
                                bar_idx = bar;
                                layout.common_off = off;
                            }
                            2 => {
                                layout.notify_off = off;
                                layout.notify_mult = pci_read32(0, dev, 0, cap_ptr + 16);
                            }
                            4 => {
                                layout.device_off = off;
                            }
                            _ => {}
                        }
                    }
                    cap_ptr = next;
                }

                let bar_reg = 0x10 + bar_idx * 4;
                let lo = pci_read32(0, dev, 0, bar_reg);
                let mut mmio_phys = (lo & !0xF) as u64;
                if (lo & 0x6) == 0x4 {
                    let hi = pci_read32(0, dev, 0, bar_reg + 4);
                    mmio_phys |= (hi as u64) << 32;
                }

                let info = NicPciInfo {
                    dev,
                    mmio_phys,
                    mmio_pages: 4,
                    layout,
                };
                NIC_INFO = Some(info);
                kprintln!(
                    "[RING0] PCI VirtIO 1.0 virtio-net at 00:{:02x}.0 (1af4:1041) BAR{} MMIO={:#x} (common={:#x} notify={:#x} dev={:#x})",
                    dev,
                    bar_idx,
                    mmio_phys,
                    layout.common_off,
                    layout.notify_off,
                    layout.device_off
                );
                return Some(info);
            }
        }
    }
    None
}

pub fn nic_info() -> Option<NicPciInfo> {
    unsafe { NIC_INFO }
}

/// Initialize Intel VT-d IOMMU (QEMU `q35` + `intel-iommu,aw-bits=39`) and bind
/// `virtio-net` to an initially-empty 3-level Second-Level DMA domain (DID=1).
pub fn init_vtd() {
    unsafe {
        let ver = read_volatile(VTD_VER as *const u32);
        if ver == 0 || ver == 0xFFFF_FFFF {
            assert!(nic_info().is_none(), "virtio-net requires Intel VT-d DMA isolation");
            kprintln!("[RING0] Intel VT-d DMAR not present at {:#x}", VTD_BASE);
            return;
        }
        let cap = read_volatile(VTD_CAP as *const u64);
        let ecap = read_volatile(VTD_ECAP as *const u64);

        let root_table = mm::alloc_frame();
        let ctx_table = mm::alloc_frame();
        let sl_pdpt = mm::alloc_frame();
        SL_PDPT_PHYS = sl_pdpt;

        // Root entry for Bus 0 -> Context Table
        let root_e = root_table as *mut u64;
        *root_e.add(0) = ctx_table | 1; // Present
        *root_e.add(1) = 0;

        // Context entry for virtio-net BDF (bus=0, dev=nic_dev, func=0)
        // AW = 001b (39-bit 3-level SL page table), DID = 1, TT = 00b (SL translation)
        if let Some(nic) = NIC_INFO {
            let devfn = (nic.dev as usize) << 3;
            let ctx_e = (ctx_table as *mut u64).add(devfn * 2);
            *ctx_e.add(0) = sl_pdpt | 1; // Present, SL root
            *ctx_e.add(1) = (1u64 << 8) | 1; // DID=1, AW=39-bit (3-level)
        }

        // Program Root Table Pointer (SRTP)
        write_volatile(VTD_RTADDR as *mut u64, root_table);
        write_volatile(VTD_GCMD as *mut u32, GCMD_SRTP);
        while (read_volatile(VTD_GSTS as *const u32) & GSTS_RTPS) == 0 {}

        // Global Context-Cache Invalidation
        write_volatile(VTD_CCMD as *mut u64, (1u64 << 63) | (1u64 << 61));
        while (read_volatile(VTD_CCMD as *const u64) & (1u64 << 63)) != 0 {}

        // Global IOTLB Invalidation
        flush_iotlb(ecap);

        // Enable VT-d DMA Translation (GCMD.TE)
        write_volatile(VTD_GCMD as *mut u32, GCMD_TE);
        while (read_volatile(VTD_GSTS as *const u32) & GSTS_TES) == 0 {}

        IOMMU_ENABLED = true;
        if let Some(nic) = NIC_INFO {
            let cmd = pci_read32(0, nic.dev, 0, 0x04) & 0xffff;
            pci_write32(0, nic.dev, 0, 0x04, cmd | 0x04);
        }
        let fsts = read_volatile(VTD_FSTS as *const u32);
        kprintln!(
            "[RING0] Intel VT-d IOMMU enabled: ver={}.{} cap={:#x} TES=1 FSTS={:#x} (DMA restricted to granted buffers)",
            (ver >> 4) & 0xF,
            ver & 0xF,
            cap,
            fsts
        );
    }
}

unsafe fn flush_iotlb(ecap: u64) {
    let iro = ((ecap >> 8) & 0x3FF) * 16;
    let iotlb_reg = (VTD_BASE + iro + 8) as *mut u64;
    // IVT (bit 63) | IIRG = 01 (global invalidation, bit 60) | DR/DW (bits 49:48)
    write_volatile(iotlb_reg, (1u64 << 63) | (1u64 << 60) | (3u64 << 48));
    while (read_volatile(iotlb_reg) & (1u64 << 63)) != 0 {}
}

/// Map a capability-owned contiguous physical range into the NIC's VT-d DMA domain.
/// Enforces `kernel_model::validate_dma_mapping` so Ring 0 RAM can NEVER be DMA-mapped.
pub unsafe fn map_nic_dma_range(phys_base: u64, num_pages: usize) -> Result<(), i64> {
    let base = validate_dma_mapping(phys_base, num_pages).map_err(|_| -13i64)?;
    unsafe {
        if !IOMMU_ENABLED {
            return if nic_info().is_none() { Ok(()) } else { Err(-19) };
        }
        for i in 0..num_pages {
            let pa = base + (i * PAGE_SIZE) as u64;
            map_sl_page(SL_PDPT_PHYS, pa, pa);
        }
        DMA_MAPPED_PAGES += num_pages;
        let ecap = read_volatile(VTD_ECAP as *const u64);
        flush_iotlb(ecap);
    }
    Ok(())
}

unsafe fn map_sl_page(sl_pdpt_phys: u64, iova: u64, paddr: u64) {
    let pdpt_idx = ((iova >> 30) & 0x1FF) as usize;
    let pd_idx = ((iova >> 21) & 0x1FF) as usize;
    let pt_idx = ((iova >> 12) & 0x1FF) as usize;

    let pdpt = sl_pdpt_phys as *mut u64;
    let pd = ensure_sl_table(pdpt.add(pdpt_idx));
    let pt = ensure_sl_table(pd.add(pd_idx));
    *pt.add(pt_idx) = (paddr & !0xFFF) | SL_RW;
}

/// Unmap a previously mapped DMA range from the NIC's VT-d domain and flush the IOTLB.
pub fn unmap_nic_dma_range(phys_base: u64, num_pages: usize) {
    unsafe {
        if !IOMMU_ENABLED || SL_PDPT_PHYS == 0 {
            return;
        }
        for i in 0..num_pages {
            let pa = phys_base + (i * PAGE_SIZE) as u64;
            unmap_sl_page(SL_PDPT_PHYS, pa);
        }
        DMA_UNMAPPED_PAGES += num_pages;
        let ecap = read_volatile(VTD_ECAP as *const u64);
        flush_iotlb(ecap);
    }
}

unsafe fn unmap_sl_page(sl_pdpt_phys: u64, iova: u64) {
    let pdpt_idx = ((iova >> 30) & 0x1FF) as usize;
    let pd_idx = ((iova >> 21) & 0x1FF) as usize;
    let pt_idx = ((iova >> 12) & 0x1FF) as usize;

    let pdpt = sl_pdpt_phys as *const u64;
    let e1 = *pdpt.add(pdpt_idx);
    if (e1 & SL_RW) == 0 {
        return;
    }
    let pd = (e1 & 0x000F_FFFF_FFFF_F000) as *const u64;
    let e2 = *pd.add(pd_idx);
    if (e2 & SL_RW) == 0 {
        return;
    }
    let pt = (e2 & 0x000F_FFFF_FFFF_F000) as *mut u64;
    *pt.add(pt_idx) = 0;
}

pub fn vtd_extra_table_frames() -> usize {
    unsafe { core::ptr::read(&raw const VTD_TABLE_FRAMES) }
}

unsafe fn ensure_sl_table(entry: *mut u64) -> *mut u64 {
    let val = *entry;
    if (val & SL_RW) != 0 {
        (val & 0x000F_FFFF_FFFF_F000) as *mut u64
    } else {
        let frame = mm::alloc_dma_table_frame();
        VTD_TABLE_FRAMES += 1;
        *entry = frame | SL_RW;
        frame as *mut u64
    }
}

pub fn report_status() {
    unsafe {
        if IOMMU_ENABLED {
            let fsts = read_volatile(VTD_FSTS as *const u32);
            let mapped = core::ptr::read(&raw const DMA_MAPPED_PAGES);
            let unmapped = core::ptr::read(&raw const DMA_UNMAPPED_PAGES);
            assert_eq!(fsts, 0, "VT-d fault status");
            assert_eq!(mapped, unmapped, "unreclaimed DMA mappings");
            kprintln!(
                "[RING0] VT-d IOMMU summary: mapped_dma_pages={} unmapped_dma_pages={} FSTS={:#x} (0 DMA faults)",
                mapped,
                unmapped,
                fsts
            );
        }
    }
}
