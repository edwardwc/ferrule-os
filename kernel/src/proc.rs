use core::arch::asm;
use core::sync::atomic::{AtomicU64, Ordering};
use kernel_model::{CNodeTable, CpuBudget, ObjKind, RIGHT_CONSOLE, RIGHT_DMA, RIGHT_IO_PORT};
use shared::PAGE_SIZE;

use crate::apic;
use crate::elf;
use crate::gdt::{USER_CS, USER_DS};
use crate::iommu;
use crate::kprintln;
use crate::mm;
use crate::serial::qemu_exit;
use crate::smp::{self, SpinLock, MAX_CPUS};
use crate::syscall;

pub const MAX_PROCS: usize = 8;
pub const CNODE_SLOTS: usize = 16;
const USER_STACK_TOP: u64 = 0x0000_0000_2000_0000;
const USER_STACK_PAGES: usize = 16; // 64 KiB per Ring 3 process

#[repr(C)]
#[derive(Copy, Clone, Default)]
pub struct TrapFrame {
    pub r15: u64,
    pub r14: u64,
    pub r13: u64,
    pub r12: u64,
    pub r11: u64,
    pub r10: u64,
    pub r9: u64,
    pub r8: u64,
    pub rbp: u64,
    pub rdi: u64,
    pub rsi: u64,
    pub rdx: u64,
    pub rcx: u64,
    pub rbx: u64,
    pub rax: u64,
    pub rip: u64,
    pub cs: u64,
    pub rflags: u64,
    pub rsp: u64,
    pub ss: u64,
}

#[derive(Copy, Clone, PartialEq, Eq)]
pub enum ProcState {
    Empty,
    Runnable,
    Exited,
    Killed,
}

#[derive(Copy, Clone)]
pub struct Process {
    pub pid: u64,
    pub idx: usize,
    pub cpu_affinity: usize,
    pub name: &'static str,
    pub state: ProcState,
    pub cr3: u64,
    pub exit_code: u64,
    pub frame: TrapFrame,
}

impl Process {
    const fn empty() -> Self {
        Self {
            pid: 0,
            idx: 0,
            cpu_affinity: 0,
            name: "",
            state: ProcState::Empty,
            cr3: 0,
            exit_code: 0,
            frame: TrapFrame {
                r15: 0,
                r14: 0,
                r13: 0,
                r12: 0,
                r11: 0,
                r10: 0,
                r9: 0,
                r8: 0,
                rbp: 0,
                rdi: 0,
                rsi: 0,
                rdx: 0,
                rcx: 0,
                rbx: 0,
                rax: 0,
                rip: 0,
                cs: 0,
                rflags: 0,
                rsp: 0,
                ss: 0,
            },
        }
    }

    pub fn cr3_with_pcid(&self) -> u64 {
        let base = self.cr3 & 0x000F_FFFF_FFFF_F000;
        if syscall::pcid_enabled() {
            base | (self.pid & 0xFFF)
        } else {
            base
        }
    }
}

static CNODE_LOCK: SpinLock = SpinLock::new();
static mut PROCS: [Process; MAX_PROCS] = [Process::empty(); MAX_PROCS];
static mut CNODES: CNodeTable<MAX_PROCS, CNODE_SLOTS> = CNodeTable::new();
static mut CPU_BUDGETS: [CpuBudget<MAX_PROCS>; MAX_CPUS] = [const { CpuBudget::new(1) }; MAX_CPUS];
static mut CURRENT_IDX: [usize; MAX_CPUS] = [0; MAX_CPUS];
static mut PROC_COUNT: usize = 0;
static BUDGET_PREEMPTS: AtomicU64 = AtomicU64::new(0);

pub fn with_cnodes<R, F: FnOnce(&mut CNodeTable<MAX_PROCS, CNODE_SLOTS>) -> R>(f: F) -> R {
    let _g = CNODE_LOCK.lock();
    unsafe { f(&mut *(&raw mut CNODES)) }
}

/// Hold the CNode lock from the liveness check until the destination slot owns its reference.
pub fn grant_cap(src: usize, slot: usize, pid: u64, rights: u32) -> Result<usize, i64> {
    with_cnodes(|nodes| {
        let dst = pid.checked_sub(1).ok_or(-3i64)? as usize;
        unsafe {
            if dst >= PROC_COUNT || PROCS[dst].state != ProcState::Runnable {
                return Err(-3);
            }
        }
        let new_slot = nodes.grant(src, slot, dst, rights).map_err(|_| -13i64)?;
        if let Ok(entry) = nodes.lookup(dst, new_slot, ObjKind::Shmem, 0) {
            mm::update_shmem_cap(entry.obj_id, true);
        }
        Ok(new_slot)
    })
}

fn release_cap(
    nodes: &mut CNodeTable<MAX_PROCS, CNODE_SLOTS>,
    idx: usize,
    slot: usize,
) -> Result<(), kernel_model::CapError> {
    let shmem = nodes.lookup(idx, slot, ObjKind::Shmem, 0);
    nodes.revoke(idx, slot)?;
    if let Ok(entry) = shmem {
        mm::update_shmem_cap(entry.obj_id, false);
    }
    Ok(())
}

pub fn revoke_cap(idx: usize, slot: usize) -> Result<(), kernel_model::CapError> {
    with_cnodes(|nodes| release_cap(nodes, idx, slot))
}

fn finish_process(idx: usize, state: ProcState, code: u64) {
    with_cnodes(|nodes| unsafe {
        PROCS[idx].state = state;
        PROCS[idx].exit_code = code;
        for slot in 0..CNODE_SLOTS {
            let _ = release_cap(nodes, idx, slot);
        }
    });
    mm::destroy_user_address_space(idx, unsafe { PROCS[idx].cr3 });
}

pub fn spawn(name: &'static str, elf_bytes: &[u8], grant_io_dma: bool, cpu_affinity: usize) -> u64 {
    unsafe {
        let idx = PROC_COUNT;
        assert!(idx < MAX_PROCS, "process table full");
        PROC_COUNT += 1;

        let cr3 = mm::create_user_address_space();
        let entry = elf::load_elf(cr3, elf_bytes);

        for i in 0..USER_STACK_PAGES {
            let frame = mm::alloc_frame();
            let va = USER_STACK_TOP - ((i + 1) * PAGE_SIZE) as u64;
            mm::map_private_user_page(cr3, va, frame, true, false).expect("stack map");
        }

        with_cnodes(|c| {
            let _ = c.mint(idx, ObjKind::Console, 0, RIGHT_CONSOLE);
            if grant_io_dma {
                let _ = c.mint(idx, ObjKind::IoPort, 0, RIGHT_IO_PORT | RIGHT_DMA);
            }
        });
        let rflags: u64 = 0x202;
        let pid = (idx + 1) as u64;
        PROCS[idx] = Process {
            pid,
            idx,
            cpu_affinity,
            name,
            state: ProcState::Runnable,
            cr3,
            exit_code: 0,
            frame: TrapFrame {
                rip: entry,
                cs: USER_CS as u64,
                rflags,
                rsp: USER_STACK_TOP - 8,
                ss: USER_DS as u64,
                ..Default::default()
            },
        };

        kprintln!(
            "[RING0] spawned pid={} name={} cpu={} cr3={:#x} pcid={} iopl=0 iopb=all-deny",
            pid,
            name,
            cpu_affinity,
            cr3,
            if syscall::pcid_enabled() { pid } else { 0 }
        );
        pid
    }
}

pub fn current() -> &'static Process {
    let cpu = smp::current_cpu_id();
    unsafe { &PROCS[CURRENT_IDX[cpu]] }
}

pub fn on_timer_tick(frame: &mut TrapFrame) {
    let cpu = smp::current_cpu_id();
    unsafe {
        let cur = CURRENT_IDX[cpu];
        let exhausted = CPU_BUDGETS[cpu].consume_tick(cur);
        if exhausted {
            BUDGET_PREEMPTS.fetch_add(1, Ordering::Relaxed);
            schedule(frame, false, 0);
        }
    }
}

pub fn kill_current_and_schedule(frame: &mut TrapFrame, code: u64) {
    let cpu = smp::current_cpu_id();
    unsafe {
        let cur = CURRENT_IDX[cpu];
        finish_process(cur, ProcState::Killed, code);
        schedule_next(cpu, frame);
    }
}

pub fn schedule(frame: &mut TrapFrame, exiting: bool, exit_code: u64) {
    let cpu = smp::current_cpu_id();
    unsafe {
        let cur = CURRENT_IDX[cpu];
        if exiting {
            finish_process(cur, ProcState::Exited, exit_code);
            kprintln!(
                "[RING0] cpu={} pid={} ({}) exited with code {} (address space reclaimed)",
                cpu,
                PROCS[cur].pid,
                PROCS[cur].name,
                exit_code
            );
        }
        schedule_next(cpu, frame);
    }
}

unsafe fn schedule_next(cpu: usize, frame: &mut TrapFrame) {
    let cur = CURRENT_IDX[cpu];
    for step in 1..=PROC_COUNT {
        let cand = (cur + step) % PROC_COUNT;
        if PROCS[cand].cpu_affinity == cpu && PROCS[cand].state == ProcState::Runnable {
            if cand == cur {
                return; // The live trap frame already resumes this process.
            }
            if PROCS[cur].state == ProcState::Runnable {
                PROCS[cur].frame = *frame;
            }
            CURRENT_IDX[cpu] = cand;
            syscall::set_user_cr3(PROCS[cand].cr3_with_pcid());
            *frame = PROCS[cand].frame;
            return;
        }
    }

    if cpu != 0 {
        kprintln!("[RING0 SMP] AP core {} finished all pinned services — parking", cpu);
        smp::mark_ap_done();
        loop {
            asm!("cli; hlt", options(nomem, nostack));
        }
    }

    // BSP waits for all AP cores to finish & reclaim their pinned processes before final 0-leak check
    smp::wait_aps_done();

    kprintln!(
        "[RING0] LAPIC preemption ticks observed: {} (budget preempts: {})",
        apic::ticks(),
        BUDGET_PREEMPTS.load(Ordering::Relaxed)
    );
    iommu::report_status();
    let (active_user, reclaimed, free_frames) = mm::memory_stats();
    kprintln!(
        "[RING0] memory summary: reclaimed_frames={} active_user_frames={} free_frames={}",
        reclaimed,
        active_user,
        free_frames
    );
    assert!(active_user == 0, "physical frame leak detected!");
    let processes = &*(&raw const PROCS);
    for p in &processes[..PROC_COUNT] {
        let expected = if p.pid == shared::PID_FAULT_PROBE {
            p.state == ProcState::Killed && p.exit_code == 128 + 13 // expected #GP
        } else {
            p.state == ProcState::Exited && p.exit_code == 0
        };
        assert!(
            expected,
            "unexpected termination of {} (code {})",
            p.name, p.exit_code
        );
    }
    kprintln!("[RING0] all Ring 3 services finished cleanly across {} core(s) — halting VM", smp::online_cpus());
    qemu_exit(0x10);
}

extern "C" {
    fn enter_first_user(frame_ptr: *const TrapFrame) -> !;
}

pub fn start_first_process_on_cpu(cpu: usize) -> ! {
    unsafe {
        for idx in 0..PROC_COUNT {
            if PROCS[idx].cpu_affinity == cpu && PROCS[idx].state == ProcState::Runnable {
                CURRENT_IDX[cpu] = idx;
                syscall::set_user_cr3(PROCS[idx].cr3_with_pcid());
                enter_first_user(&raw const PROCS[idx].frame);
            }
        }
        if cpu != 0 {
            smp::mark_ap_done();
        }
        loop {
            asm!("cli; hlt", options(nomem, nostack));
        }
    }
}
