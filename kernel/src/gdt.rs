use core::arch::asm;
use core::mem::{offset_of, size_of};

use crate::smp::MAX_CPUS;

pub const KERNEL_CS: u16 = 0x08;
pub const KERNEL_DS: u16 = 0x10;
pub const USER_DS: u16 = 0x1B; // 0x18 | RPL 3
pub const USER_CS: u16 = 0x23; // 0x20 | RPL 3
const TSS_SEL: u16 = 0x28;

/// 64-bit TSS with an 8 KiB hardware I/O Permission Bitmap (IOPB).
/// The bitmap denies every port for the lifetime of the CPU. Ring 3 uses MMIO.
#[repr(C, packed)]
#[derive(Copy, Clone)]
struct Tss {
    _reserved0: u32,
    rsp0: u64,
    rsp1: u64,
    rsp2: u64,
    _reserved1: u64,
    ist: [u64; 7],
    _reserved2: u64,
    _reserved3: u16,
    iomap_base: u16,
    iopb: [u8; 8192],
    iopb_sentinel: u8,
}

impl Tss {
    const fn empty() -> Self {
        Self {
            _reserved0: 0,
            rsp0: 0,
            rsp1: 0,
            rsp2: 0,
            _reserved1: 0,
            ist: [0; 7],
            _reserved2: 0,
            _reserved3: 0,
            iomap_base: offset_of!(Self, iopb) as u16,
            iopb: [0xFF; 8192], // default: all 65,536 I/O ports DENIED
            iopb_sentinel: 0xFF,
        }
    }
}

#[repr(C, packed)]
struct GdtPtr {
    limit: u16,
    base: u64,
}

#[link_section = ".data.kpti"]
static mut TSS: [Tss; MAX_CPUS] = [Tss::empty(); MAX_CPUS];

#[repr(C, align(16))]
#[derive(Copy, Clone)]
struct Gdt([u64; 7]);

impl Gdt {
    const fn base() -> Self {
        Self([
            0x0000_0000_0000_0000, // 0x00: Null
            0x00AF_9A00_0000_FFFF, // 0x08: Kernel Code 64-bit (DPL=0, L=1)
            0x00CF_9200_0000_FFFF, // 0x10: Kernel Data (DPL=0)
            0x00CF_F200_0000_FFFF, // 0x18: User Data (DPL=3) -> sel 0x1B
            0x00AF_FA00_0000_FFFF, // 0x20: User Code 64-bit (DPL=3, L=1) -> sel 0x23
            0x0000_0000_0000_0000, // 0x28: TSS low
            0x0000_0000_0000_0000, // 0x30: TSS high
        ])
    }
}

#[link_section = ".data.kpti"]
static mut GDT: [Gdt; MAX_CPUS] = [Gdt::base(); MAX_CPUS];

#[repr(C, align(16))]
#[derive(Copy, Clone)]
struct TrapStack([u8; 16384]);

#[link_section = ".data.kpti"]
static mut TRAP_STACK: [TrapStack; MAX_CPUS] = [TrapStack([0; 16384]); MAX_CPUS];

pub fn trap_stack_top(cpu_id: usize) -> u64 {
    unsafe { (&raw const TRAP_STACK[cpu_id].0 as *const u8 as u64) + 16384 }
}

pub fn init_cpu(cpu_id: usize) {
    unsafe {
        let trap_top = trap_stack_top(cpu_id);
        TSS[cpu_id].rsp0 = trap_top;

        let tss_addr = &raw const TSS[cpu_id] as u64;
        let tss_limit = (size_of::<Tss>() - 1) as u64;

        let low = (tss_limit & 0xFFFF)
            | ((tss_addr & 0xFFFF) << 16)
            | (((tss_addr >> 16) & 0xFF) << 32)
            | (0x89u64 << 40) // Present, DPL=0, 64-bit available TSS
            | (((tss_limit >> 16) & 0xF) << 48)
            | (((tss_addr >> 24) & 0xFF) << 56);
        let high = tss_addr >> 32;

        GDT[cpu_id].0[5] = low;
        GDT[cpu_id].0[6] = high;

        let ptr = GdtPtr {
            limit: (size_of::<Gdt>() - 1) as u16,
            base: &raw const GDT[cpu_id] as u64,
        };

        asm!(
            "lgdt [{ptr}]",
            "push {kcs}",
            "lea rax, [rip + 2f]",
            "push rax",
            "retfq",
            "2:",
            "mov ax, {kds}",
            "mov ds, ax",
            "mov es, ax",
            "mov ss, ax",
            "mov fs, ax",
            "mov gs, ax",
            "ltr {tss:x}",
            ptr = in(reg) &ptr,
            kcs = const KERNEL_CS as u64,
            kds = const KERNEL_DS,
            tss = in(reg) TSS_SEL,
            out("rax") _,
        );
    }
}

pub fn init() {
    init_cpu(0);
}
