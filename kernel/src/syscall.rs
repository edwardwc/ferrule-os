use core::arch::{
    asm, global_asm,
    x86_64::{__cpuid, __cpuid_count},
};
use core::sync::atomic::{AtomicU64, Ordering};
use kernel_model::{
    ObjKind, RIGHT_DMA, RIGHT_GRANT, RIGHT_READ, RIGHT_WRITE, USER_VA_MAX, USER_VA_MIN,
};
use shared::syscall::*;

use crate::apic;
use crate::boot;
use crate::gdt::{self, KERNEL_CS};
use crate::iommu;
use crate::kprintln;
use crate::mm;
use crate::proc::{self, TrapFrame};
use crate::serial;
use crate::smp;

const MSR_EFER: u32 = 0xC000_0080;
const MSR_STAR: u32 = 0xC000_0081;
const MSR_LSTAR: u32 = 0xC000_0082;
const MSR_FMASK: u32 = 0xC000_0084;

const CR4_PCID: u64 = 1 << 17;
const CR4_SMEP: u64 = 1 << 20;
const CR4_SMAP: u64 = 1 << 21;
static HARDENING_FLAGS: AtomicU64 = AtomicU64::new(0);

pub fn set_user_cr3(cr3_val: u64) {
    smp::set_user_cr3(cr3_val);
}

pub fn pcid_enabled() -> bool {
    HARDENING_FLAGS.load(Ordering::Relaxed) & CR4_PCID != 0
}

extern "C" {
    fn syscall_entry();
}

global_asm!(
    r#"
.section .text.kpti, "ax"

.global syscall_entry
syscall_entry:
    mov gs:[24], rsp
    mov gs:[32], rax
    mov rax, gs:[0]
    mov cr3, rax
    mov rax, gs:[32]
    mov rsp, gs:[16]

    push 0x1B
    push qword ptr gs:[24]
    push r11
    push 0x23
    push rcx

    push rax
    push rbx
    push rcx
    push rdx
    push rsi
    push rdi
    push rbp
    push r8
    push r9
    push r10
    push r11
    push r12
    push r13
    push r14
    push r15

    mov rdi, rsp
    call syscall_dispatch

.global kpti_return
kpti_return:
    pop r15
    pop r14
    pop r13
    pop r12
    pop r11
    pop r10
    pop r9
    pop r8
    pop rbp
    pop rdi
    pop rsi
    pop rdx
    pop rcx
    pop rbx
    test qword ptr [rsp + 16], 3
    jz 1f
    mov rax, gs:[8]
    mov cr3, rax
1:
    pop rax
    iretq

.global enter_first_user
enter_first_user:
    mov rsp, gs:[16]
    sub rsp, 160
    mov rsi, rdi
    mov rdi, rsp
    mov rcx, 20
    rep movsq
    jmp kpti_return
"#
);

#[inline]
unsafe fn rdmsr(msr: u32) -> u64 {
    let lo: u32;
    let hi: u32;
    asm!("rdmsr", in("ecx") msr, out("eax") lo, out("edx") hi, options(nomem, nostack));
    ((hi as u64) << 32) | (lo as u64)
}

#[inline]
unsafe fn wrmsr(msr: u32, val: u64) {
    let lo = val as u32;
    let hi = (val >> 32) as u32;
    asm!("wrmsr", in("ecx") msr, in("eax") lo, in("edx") hi, options(nomem, nostack));
}

#[inline]
fn rdtsc() -> u64 {
    let lo: u32;
    let hi: u32;
    unsafe {
        asm!("rdtsc", out("eax") lo, out("edx") hi, options(nomem, nostack));
    }
    ((hi as u64) << 32) | (lo as u64)
}

unsafe fn enable_cr4(flags: u64) {
    let cr4: u64;
    asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack));
    asm!("mov cr4, {}", in(reg) cr4 | flags, options(nomem, nostack));
}

/// Enable hardware SMEP, SMAP, and PCID (CR4.PCIDE) when supported by the CPU.
pub fn init_cpu_hardening() {
    let has_pcid = __cpuid(1).ecx & (1 << 17) != 0;
    let features = __cpuid_count(7, 0).ebx;
    let has_smep = features & (1 << 7) != 0;
    let has_smap = features & (1 << 20) != 0;
    let flags = (u64::from(has_pcid) * CR4_PCID)
        | (u64::from(has_smep) * CR4_SMEP)
        | (u64::from(has_smap) * CR4_SMAP);
    HARDENING_FLAGS.store(flags, Ordering::Release);
    unsafe { enable_cr4(flags) };

    kprintln!(
        "[RING0] hardware hardening: NX=on W^X=on SMEP={} SMAP={} PCID={} KPTI=on ({} trampoline pages)",
        if has_smep { "on" } else { "off" },
        if has_smap { "on" } else { "off" },
        if has_pcid { "on" } else { "off" },
        mm::kpti_trampoline_pages()
    );
}

/// KPTI-safe checked copy from Ring 3 user memory via page-table translation.
fn copy_from_user(dst: &mut [u8], user_ptr: u64) -> bool {
    let len = dst.len();
    if user_ptr < USER_VA_MIN || user_ptr.saturating_add(len as u64) > USER_VA_MAX {
        return false;
    }
    let cr3 = proc::current().cr3;
    mm::copy_from_user_phys(cr3, user_ptr, dst)
}

/// KPTI-safe checked write of a single `u64` to Ring 3 user memory via page-table translation.
fn write_user_u64(user_ptr: u64, val: u64) -> bool {
    if user_ptr < USER_VA_MIN || user_ptr.saturating_add(8) > USER_VA_MAX {
        return false;
    }
    let cr3 = proc::current().cr3;
    mm::write_user_u64_phys(cr3, user_ptr, val)
}

unsafe fn init_syscall_msrs() {
    let efer = rdmsr(MSR_EFER);
    wrmsr(MSR_EFER, efer | 1); // EFER.SCE

    let star = (0x0010u64 << 48) | ((KERNEL_CS as u64) << 32);
    wrmsr(MSR_STAR, star);
    wrmsr(MSR_LSTAR, syscall_entry as *const () as u64);

    // Start kernel code with TF, IF, DF and AC clear. IRET restores the user flags.
    wrmsr(MSR_FMASK, 0x40700);
}

pub fn init() {
    smp::init_cpu_gs(0, boot::boot_pml4_phys(), gdt::trap_stack_top(0));
    unsafe {
        init_syscall_msrs();
    }
    init_cpu_hardening();
}

pub fn init_ap() {
    unsafe {
        init_syscall_msrs();
        enable_cr4(HARDENING_FLAGS.load(Ordering::Acquire));
    }
}

#[no_mangle]
extern "C" fn syscall_dispatch(frame: &mut TrapFrame) {
    let num = frame.rax;
    let a0 = frame.rdi;
    let a1 = frame.rsi;
    let a2 = frame.rdx;

    match num {
        SYS_YIELD => {
            frame.rax = 0;
            proc::schedule(frame, false, 0);
        }
        SYS_LOG => {
            let mut buf = [0u8; 512];
            let len = (a1 as usize).min(buf.len());
            if !copy_from_user(&mut buf[..len], a0) {
                frame.rax = (-14i64) as u64;
                return;
            }
            serial::write_bytes(&buf[..len]);
            frame.rax = len as u64;
        }
        SYS_SHMEM_CREATE => {
            let p = proc::current();
            let num_pages = a0 as usize;
            let vaddr_hint = a1;
            let out_phys_ptr = a2;

            let (obj_id, phys_base) = match mm::create_shared_region(p.idx, num_pages, p.has_dma) {
                Ok(v) => v,
                Err(e) => {
                    frame.rax = e as u64;
                    return;
                }
            };

            if let Err(e) = mm::map_shared_region(p.idx, p.cr3, obj_id, vaddr_hint, true) {
                frame.rax = e as u64;
                return;
            }

            let mut rights = RIGHT_READ | RIGHT_WRITE | RIGHT_GRANT;
            if p.has_dma {
                rights |= RIGHT_DMA;
                if let Err(e) = iommu::map_nic_dma_range(phys_base, num_pages) {
                    frame.rax = e as u64;
                    return;
                }
            }
            let cap_slot = match proc::with_cnodes(|c| c.mint(p.idx, ObjKind::Shmem, obj_id, rights)) {
                Ok(slot) => slot,
                Err(_) => {
                    frame.rax = (-12i64) as u64;
                    return;
                }
            };

            if out_phys_ptr != 0 {
                if !p.has_dma || !write_user_u64(out_phys_ptr, phys_base) {
                    frame.rax = (-13i64) as u64;
                    return;
                }
            }
            frame.rax = cap_slot as u64;
        }
        SYS_SHMEM_MAP => {
            let p = proc::current();
            let cap_slot = a0 as usize;
            let vaddr_hint = a1;

            let entry = match proc::with_cnodes(|c| c.lookup(p.idx, cap_slot, ObjKind::Shmem, RIGHT_READ)) {
                Ok(e) => e,
                Err(_) => {
                    frame.rax = (-13i64) as u64; // EPERM
                    return;
                }
            };
            let writable = (entry.rights & RIGHT_WRITE) != 0;
            match mm::map_shared_region(p.idx, p.cr3, entry.obj_id, vaddr_hint, writable) {
                Ok(_) => {
                    frame.rax = vaddr_hint;
                }
                Err(e) => {
                    frame.rax = e as u64;
                }
            }
        }
        SYS_CAP_GRANT => {
            let p = proc::current();
            let target_pid = a0;
            let src_slot = a1 as usize;
            let req_rights = a2 as u32;

            let dst_idx = match proc::pid_to_idx(target_pid) {
                Some(idx) => idx,
                None => {
                    frame.rax = (-3i64) as u64; // ESRCH
                    return;
                }
            };
            match proc::with_cnodes(|c| c.grant(p.idx, src_slot, dst_idx, req_rights)) {
                Ok(dst_slot) => frame.rax = dst_slot as u64,
                Err(_) => frame.rax = (-13i64) as u64, // EPERM (escalation or missing RIGHT_GRANT)
            }
        }
        SYS_CAP_FIND_SHMEM => {
            let p = proc::current();
            match proc::with_cnodes(|c| c.find_first(p.idx, ObjKind::Shmem)) {
                Some(slot) => frame.rax = slot as u64,
                None => frame.rax = (-2i64) as u64, // ENOENT
            }
        }
        SYS_CAP_REVOKE => {
            let p = proc::current();
            match proc::with_cnodes(|c| c.revoke(p.idx, a0 as usize)) {
                Ok(()) => frame.rax = 0,
                Err(_) => frame.rax = (-13i64) as u64,
            }
        }
        SYS_GET_TICKS => {
            frame.rax = rdtsc();
        }
        SYS_EXIT => {
            proc::schedule(frame, true, a0);
        }
        SYS_GET_PID => {
            frame.rax = proc::current().pid;
        }
        SYS_MAP_NIC_MMIO => {
            let out_ptr = a0;
            let p = proc::current();
            if proc::with_cnodes(|c| c.find_first(p.idx, ObjKind::IoPort)).is_none() {
                frame.rax = (-13i64) as u64; // EPERM
                return;
            }
            let info = match iommu::nic_info() {
                Some(i) => i,
                None => {
                    frame.rax = (-19i64) as u64; // ENODEV
                    return;
                }
            };
            let base_va = shared::NIC_MMIO_VADDR;
            for i in 0..info.mmio_pages {
                let va = base_va + (i * shared::PAGE_SIZE) as u64;
                let pa = info.mmio_phys + (i * shared::PAGE_SIZE) as u64;
                if let Err(e) = mm::map_user_mmio_page(p.cr3, va, pa) {
                    frame.rax = e as u64;
                    return;
                }
            }
            let layout_bytes = unsafe {
                core::slice::from_raw_parts(
                    &info.layout as *const shared::VirtioMmioLayout as *const u8,
                    core::mem::size_of::<shared::VirtioMmioLayout>(),
                )
            };
            if out_ptr < USER_VA_MIN
                || out_ptr.saturating_add(layout_bytes.len() as u64) > USER_VA_MAX
                || !mm::copy_to_user_phys(p.cr3, out_ptr, layout_bytes)
            {
                frame.rax = (-14i64) as u64;
                return;
            }
            frame.rax = base_va;
        }
        SYS_GET_PREEMPT_TICKS => {
            frame.rax = apic::ticks();
        }
        _ => {
            frame.rax = (-38i64) as u64;
        }
    }
}
