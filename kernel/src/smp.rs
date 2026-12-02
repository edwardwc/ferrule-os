use core::arch::{asm, global_asm};
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use crate::apic;
use crate::boot;
use crate::gdt;
use crate::idt;
use crate::kprintln;
use crate::proc;
use crate::syscall;

pub const MAX_CPUS: usize = 2;
const MSR_GS_BASE: u32 = 0xC000_0101;
const SIPI_ADDR: u64 = 0x8000;
const SIPI_VECTOR: u8 = 0x08;

/// Minimal Ring 0 spinlock (never used in Ring 3 — Ring 3 dataplane stays 100% lock-free).
pub struct SpinLock(AtomicBool);

impl SpinLock {
    pub const fn new() -> Self {
        Self(AtomicBool::new(false))
    }

    #[inline]
    pub fn lock(&self) -> SpinLockGuard<'_> {
        while self
            .0
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
        SpinLockGuard(self)
    }
}

pub struct SpinLockGuard<'a>(&'a SpinLock);

impl Drop for SpinLockGuard<'_> {
    #[inline]
    fn drop(&mut self) {
        self.0 .0.store(false, Ordering::Release);
    }
}

/// Per-CPU KPTI & trap scratchpad, mapped in `.data.kpti` and addressed via `gs:[offset]`.
#[repr(C, align(64))]
pub struct PerCpuKpti {
    pub kernel_cr3: u64,     // offset 0
    pub user_cr3: u64,       // offset 8
    pub trap_stack_top: u64, // offset 16
    pub user_rsp: u64,       // offset 24
    pub scratch_rax: u64,    // offset 32
    pub exc_vec: u64,        // offset 40
    pub exc_err: u64,        // offset 48
    pub cpu_id: u64,         // offset 56
}

impl PerCpuKpti {
    const fn zero() -> Self {
        Self {
            kernel_cr3: 0,
            user_cr3: 0,
            trap_stack_top: 0,
            user_rsp: 0,
            scratch_rax: 0,
            exc_vec: 0,
            exc_err: 0,
            cpu_id: 0,
        }
    }
}

#[link_section = ".data.kpti"]
static mut PER_CPU: [PerCpuKpti; MAX_CPUS] = [PerCpuKpti::zero(), PerCpuKpti::zero()];

#[repr(C, align(16))]
struct ApBootStack([u8; 16384]);
static mut AP_BOOT_STACK: ApBootStack = ApBootStack([0; 16384]);

static ONLINE_CPUS: AtomicUsize = AtomicUsize::new(1);
static AP_GO: AtomicBool = AtomicBool::new(false);
static AP_DONE: AtomicBool = AtomicBool::new(false);

pub fn init_cpu_gs(cpu_id: usize, kernel_cr3: u64, trap_stack_top: u64) {
    unsafe {
        PER_CPU[cpu_id].kernel_cr3 = kernel_cr3;
        PER_CPU[cpu_id].trap_stack_top = trap_stack_top;
        PER_CPU[cpu_id].cpu_id = cpu_id as u64;

        let addr = &raw const PER_CPU[cpu_id] as u64;
        let lo = addr as u32;
        let hi = (addr >> 32) as u32;
        asm!(
            "wrmsr",
            in("ecx") MSR_GS_BASE,
            in("eax") lo,
            in("edx") hi,
            options(nomem, nostack)
        );
    }
}

#[inline]
pub fn current_cpu_id() -> usize {
    let id: u64;
    unsafe {
        asm!("mov {}, gs:[56]", out(reg) id, options(nomem, nostack, preserves_flags));
    }
    id as usize
}

#[inline]
pub fn set_user_cr3(cr3_val: u64) {
    unsafe {
        asm!("mov gs:[8], {}", in(reg) cr3_val, options(nostack, preserves_flags));
    }
}

#[inline]
pub fn online_cpus() -> usize {
    ONLINE_CPUS.load(Ordering::Acquire)
}

pub fn signal_ap_go() {
    AP_GO.store(true, Ordering::Release);
}

pub fn mark_ap_done() {
    AP_DONE.store(true, Ordering::Release);
}

pub fn wait_aps_done() {
    if online_cpus() > 1 {
        while !AP_DONE.load(Ordering::Acquire) {
            core::hint::spin_loop();
        }
    }
}

extern "C" {
    static ap_trampoline_start: u8;
    static ap_trampoline_end: u8;
}

global_asm!(
    r#"
.section .rodata
.align 16
.global ap_trampoline_start
ap_trampoline_start:
.code16
    cli
    cld
    xor ax, ax
    mov ds, ax
    mov es, ax
    mov ss, ax
    lgdt [0x8118]
    mov eax, cr0
    or eax, 1
    mov cr0, eax
    .byte 0xEA
    .word 0x8000 + (ap_pm32 - ap_trampoline_start)
    .word 0x08

.code32
ap_pm32:
    mov ax, 0x10
    mov ds, ax
    mov es, ax
    mov ss, ax
    mov eax, [0x8100]
    mov cr3, eax
    mov eax, cr4
    or eax, (1 << 5)
    mov cr4, eax
    mov ecx, 0xC0000080
    rdmsr
    or eax, (1 << 8) | (1 << 11)
    wrmsr
    mov eax, cr0
    or eax, (1 << 31) | (1 << 16)
    mov cr0, eax
    .byte 0xEA
    .long 0x8000 + (ap_lm64 - ap_trampoline_start)
    .word 0x18

.code64
ap_lm64:
    mov ax, 0x10
    mov ds, ax
    mov es, ax
    mov ss, ax
    mov fs, ax
    mov gs, ax
    mov rax, cr0
    and rax, ~(1 << 2)
    or rax, (1 << 1)
    mov cr0, rax
    mov rax, cr4
    or rax, (1 << 9) | (1 << 10)
    mov cr4, rax
    mov rsp, [0x8108]
    mov rax, [0x8110]
    call rax
1:
    cli
    hlt
    jmp 1b
.global ap_trampoline_end
ap_trampoline_end:
"#
);

#[no_mangle]
extern "C" fn ap_rust_entry() -> ! {
    let cpu_id = 1usize;
    gdt::init_cpu(cpu_id);
    idt::load_idt();
    init_cpu_gs(cpu_id, boot::boot_pml4_phys(), gdt::trap_stack_top(cpu_id));
    syscall::init_ap();
    apic::init_ap();

    kprintln!(
        "[RING0 SMP] AP core {} online (apic_id={}, KPTI active)",
        cpu_id,
        apic::lapic_id()
    );
    ONLINE_CPUS.fetch_add(1, Ordering::Release);

    while !AP_GO.load(Ordering::Acquire) {
        core::hint::spin_loop();
    }

    proc::start_first_process_on_cpu(cpu_id)
}

/// Bring up Application Processor (AP) core 1 via LAPIC INIT-SIPI-SIPI.
pub fn start_aps() {
    unsafe {
        let start = &raw const ap_trampoline_start as *const u8;
        let end = &raw const ap_trampoline_end as *const u8;
        let len = (end as usize) - (start as usize);
        assert!(len <= 0x100, "AP trampoline too large");

        ptr::write_bytes(SIPI_ADDR as *mut u8, 0, 0x200);
        ptr::copy_nonoverlapping(start, SIPI_ADDR as *mut u8, len);

        // Patch trampoline parameter block at 0x8100
        *((SIPI_ADDR + 0x100) as *mut u64) = boot::boot_pml4_phys();
        *((SIPI_ADDR + 0x108) as *mut u64) =
            (&raw const AP_BOOT_STACK.0 as *const u8 as u64) + 16384;
        *((SIPI_ADDR + 0x110) as *mut u64) = ap_rust_entry as *const () as u64;

        // Temporary 4-entry GDT at 0x8120 + GDTR at 0x8118
        let gdt_base = (SIPI_ADDR + 0x120) as *mut u64;
        *gdt_base.add(0) = 0x0000_0000_0000_0000; // 0x00: null
        *gdt_base.add(1) = 0x00CF_9A00_0000_FFFF; // 0x08: 32-bit code
        *gdt_base.add(2) = 0x00CF_9200_0000_FFFF; // 0x10: 32-bit/64-bit data
        *gdt_base.add(3) = 0x00AF_9A00_0000_FFFF; // 0x18: 64-bit code

        *((SIPI_ADDR + 0x118) as *mut u16) = 31; // 4 * 8 - 1
        ptr::write_unaligned((SIPI_ADDR + 0x11A) as *mut u32, (SIPI_ADDR + 0x120) as u32);
    }

    // Send INIT + SIPI to APIC ID 1
    apic::send_init_ipi(1);
    for _ in 0..200_000u32 {
        core::hint::spin_loop();
    }
    apic::send_sipi(1, SIPI_VECTOR);

    // Wait bounded time for AP core 1 to come online (gracefully falls back to 1 core if -smp 1)
    for _ in 0..5_000_000u32 {
        if ONLINE_CPUS.load(Ordering::Acquire) >= 2 {
            break;
        }
        core::hint::spin_loop();
    }

    if ONLINE_CPUS.load(Ordering::Acquire) < 2 {
        kprintln!("[RING0 SMP] single-core mode (1 CPU online)");
    } else {
        kprintln!(
            "[RING0 SMP] multi-core active ({} CPUs online, per-core GSBASE/KPTI/LAPIC)",
            online_cpus()
        );
    }
}
