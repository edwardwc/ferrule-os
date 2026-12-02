use core::arch::asm;
use core::fmt;

pub const LOG_BUFFER_BYTES: usize = 512;

pub const SYS_YIELD: u64 = 0;
pub const SYS_LOG: u64 = 1;
pub const SYS_SHMEM_CREATE: u64 = 2;
pub const SYS_SHMEM_MAP: u64 = 3;
pub const SYS_GET_TICKS: u64 = 4;
pub const SYS_EXIT: u64 = 5;
pub const SYS_GET_PID: u64 = 6;
pub const SYS_CAP_GRANT: u64 = 7;
pub const SYS_CAP_FIND_SHMEM: u64 = 8;
pub const SYS_CAP_REVOKE: u64 = 9;
pub const SYS_MAP_NIC_MMIO: u64 = 10;
pub const SYS_GET_PREEMPT_TICKS: u64 = 11;

#[inline(always)]
pub unsafe fn syscall0(num: u64) -> i64 {
    let ret: i64;
    asm!(
        "syscall",
        inlateout("rax") num => ret,
        out("rcx") _,
        out("r11") _,
        options(nostack)
    );
    ret
}

#[inline(always)]
pub unsafe fn syscall1(num: u64, a0: u64) -> i64 {
    let ret: i64;
    asm!(
        "syscall",
        inlateout("rax") num => ret,
        in("rdi") a0,
        out("rcx") _,
        out("r11") _,
        options(nostack)
    );
    ret
}

#[inline(always)]
pub unsafe fn syscall2(num: u64, a0: u64, a1: u64) -> i64 {
    let ret: i64;
    asm!(
        "syscall",
        inlateout("rax") num => ret,
        in("rdi") a0,
        in("rsi") a1,
        out("rcx") _,
        out("r11") _,
        options(nostack)
    );
    ret
}

#[inline(always)]
pub unsafe fn syscall3(num: u64, a0: u64, a1: u64, a2: u64) -> i64 {
    let ret: i64;
    asm!(
        "syscall",
        inlateout("rax") num => ret,
        in("rdi") a0,
        in("rsi") a1,
        in("rdx") a2,
        out("rcx") _,
        out("r11") _,
        options(nostack)
    );
    ret
}

#[inline]
pub fn sys_yield() {
    unsafe {
        syscall0(SYS_YIELD);
    }
}

#[inline]
pub fn sys_log(s: &str) {
    for chunk in s.as_bytes().chunks(LOG_BUFFER_BYTES) {
        write_log_chunk(chunk);
    }
}

fn write_log_chunk(chunk: &[u8]) {
    unsafe {
        syscall2(SYS_LOG, chunk.as_ptr() as u64, chunk.len() as u64);
    }
}

/// Allocate contiguous physical frames, map at `vaddr_hint`, and mint an unforgeable
/// Shmem capability in the caller's CNode. Returns the new capability slot index.
#[inline]
pub fn sys_shmem_create(
    num_pages: u64,
    vaddr_hint: u64,
    out_phys: Option<&mut u64>,
) -> Result<u64, i64> {
    let out_ptr = match out_phys {
        Some(p) => p as *mut u64 as u64,
        None => 0,
    };
    let r = unsafe { syscall3(SYS_SHMEM_CREATE, num_pages, vaddr_hint, out_ptr) };
    if r < 0 {
        Err(r)
    } else {
        Ok(r as u64)
    }
}

/// Map a shared memory region referenced by an unforgeable `cap_slot` in caller's CNode.
#[inline]
pub fn sys_shmem_map(cap_slot: u64, vaddr_hint: u64) -> Result<u64, i64> {
    let r = unsafe { syscall2(SYS_SHMEM_MAP, cap_slot, vaddr_hint) };
    if r < 0 {
        Err(r)
    } else {
        Ok(r as u64)
    }
}

/// Delegate `src_cap_slot` to `target_pid` with strictly attenuated `rights`.
#[inline]
pub fn sys_cap_grant(target_pid: u64, src_cap_slot: u64, rights: u32) -> Result<u64, i64> {
    let r = unsafe { syscall3(SYS_CAP_GRANT, target_pid, src_cap_slot, rights as u64) };
    if r < 0 {
        Err(r)
    } else {
        Ok(r as u64)
    }
}

/// Find the first granted `Shmem` capability slot in the caller's CNode.
#[inline]
pub fn sys_cap_find_shmem() -> Result<u64, i64> {
    let r = unsafe { syscall0(SYS_CAP_FIND_SHMEM) };
    if r < 0 {
        Err(r)
    } else {
        Ok(r as u64)
    }
}

/// Revoke a capability slot in the caller's CNode.
#[inline]
pub fn sys_cap_revoke(cap_slot: u64) -> Result<(), i64> {
    let r = unsafe { syscall1(SYS_CAP_REVOKE, cap_slot) };
    if r < 0 {
        Err(r)
    } else {
        Ok(())
    }
}

#[inline]
pub fn sys_get_ticks() -> u64 {
    unsafe { syscall0(SYS_GET_TICKS) as u64 }
}

#[inline]
pub fn sys_exit(code: u64) -> ! {
    unsafe {
        syscall1(SYS_EXIT, code);
    }
    loop {
        sys_yield();
    }
}

#[inline]
pub fn sys_get_pid() -> u64 {
    unsafe { syscall0(SYS_GET_PID) as u64 }
}

/// Capability-gated mapping of the VirtIO 1.0 MMIO BAR (only succeeds with ObjKind::IoPort).
#[inline]
pub fn sys_map_nic_mmio(out_layout: &mut crate::VirtioMmioLayout) -> Result<u64, i64> {
    let r = unsafe { syscall1(SYS_MAP_NIC_MMIO, out_layout as *mut _ as u64) };
    if r < 0 {
        Err(r)
    } else {
        Ok(r as u64)
    }
}

/// Read the LAPIC hardware preemption tick count.
#[inline]
pub fn sys_get_preempt_ticks() -> u64 {
    unsafe { syscall0(SYS_GET_PREEMPT_TICKS) as u64 }
}

/// Read the current x86-64 Code Segment selector to prove hardware CPL (CS & 3).
#[inline]
pub fn current_cpl() -> u16 {
    let cs: u16;
    unsafe {
        asm!("mov {0:x}, cs", out(reg) cs, options(nomem, nostack, preserves_flags));
    }
    cs & 3
}

pub struct LogWriter;

impl fmt::Write for LogWriter {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        sys_log(s);
        Ok(())
    }
}

/// Format ordinary guest log lines into a single syscall so CPU cores cannot
/// interleave their formatting fragments. Longer lines stream in bounded chunks.
pub fn log_line(args: fmt::Arguments<'_>) {
    use fmt::Write;

    struct Line {
        bytes: [u8; LOG_BUFFER_BYTES],
        len: usize,
    }

    impl fmt::Write for Line {
        fn write_str(&mut self, s: &str) -> fmt::Result {
            let mut rest = s.as_bytes();
            while !rest.is_empty() {
                let n = (self.bytes.len() - self.len).min(rest.len());
                self.bytes[self.len..self.len + n].copy_from_slice(&rest[..n]);
                self.len += n;
                rest = &rest[n..];
                if self.len == self.bytes.len() {
                    write_log_chunk(&self.bytes);
                    self.len = 0;
                }
            }
            Ok(())
        }
    }

    let mut line = Line {
        bytes: [0; LOG_BUFFER_BYTES],
        len: 0,
    };
    let _ = writeln!(line, "{args}");
    if line.len != 0 {
        write_log_chunk(&line.bytes[..line.len]);
    }
}

#[macro_export]
macro_rules! uprintln {
    ($($arg:tt)*) => {{
        $crate::syscall::log_line(core::format_args!($($arg)*));
    }};
}
