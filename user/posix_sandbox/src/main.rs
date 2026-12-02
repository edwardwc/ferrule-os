#![cfg_attr(not(test), no_std)]
#![cfg_attr(not(test), no_main)]

#[cfg(not(test))]
use core::{panic::PanicInfo, sync::atomic::Ordering};
#[cfg(not(test))]
use shared::packet::{ConntrackDecision, PacketPool, READY_NIC, READY_POSIX, STAGE_ALL_DONE, STAGE_CT_DONE};
#[cfg(not(test))]
use shared::syscall::{
    current_cpl, sys_cap_find_shmem, sys_exit, sys_get_pid, sys_shmem_map, sys_yield,
};
#[cfg(not(test))]
use shared::uprintln;
#[cfg(not(test))]
use shared::POSIX_POOL_VADDR;
#[cfg(test)]
use std::println as uprintln;

const MAX_FILES: usize = 16;
const MAX_PATH: usize = 32;
const MAX_FILE_SIZE: usize = 256;

#[derive(Copy, Clone)]
struct TmpFile {
    linked: bool,
    open_count: usize,
    path_len: usize,
    path: [u8; MAX_PATH],
    data_len: usize,
    data: [u8; MAX_FILE_SIZE],
}

impl TmpFile {
    const fn empty() -> Self {
        Self {
            linked: false,
            open_count: 0,
            path_len: 0,
            path: [0; MAX_PATH],
            data_len: 0,
            data: [0; MAX_FILE_SIZE],
        }
    }

    fn path_str(&self) -> &str {
        core::str::from_utf8(&self.path[..self.path_len]).unwrap_or("")
    }
}

/// Ring 3 in-memory POSIX tmpfs (zero bytes of VFS in Ring 0).
struct TmpFs {
    files: [TmpFile; MAX_FILES],
}

impl TmpFs {
    const fn new() -> Self {
        Self {
            files: [TmpFile::empty(); MAX_FILES],
        }
    }

    fn find(&self, path: &str) -> Option<usize> {
        self.files
            .iter()
            .position(|f| f.linked && f.path_str() == path)
    }

    fn create_or_truncate(&mut self, path: &str, content: &[u8]) -> Result<usize, i32> {
        let pb = path.as_bytes();
        if pb.len() > MAX_PATH {
            return Err(-36); // ENAMETOOLONG
        }
        let idx = self
            .find(path)
            .or_else(|| {
                self.files
                    .iter()
                    .position(|f| !f.linked && f.open_count == 0)
            })
            .ok_or(-28)?; // ENOSPC
        let f = &mut self.files[idx];
        f.linked = true;
        f.path_len = pb.len();
        f.path[..pb.len()].copy_from_slice(pb);
        let n = content.len().min(MAX_FILE_SIZE);
        f.data[..n].copy_from_slice(&content[..n]);
        f.data_len = n;
        Ok(idx)
    }

    fn unlink(&mut self, path: &str) -> Result<(), i32> {
        match self.find(path) {
            Some(i) => {
                self.files[i].linked = false;
                Ok(())
            }
            None => Err(-2), // ENOENT
        }
    }
}

#[derive(Copy, Clone)]
enum FdKind {
    Empty,
    TmpFsFile { inode: usize, offset: usize },
    ZeroCopySocket { _proto: u8, _bound_port: u16 },
}

struct PosixSandbox {
    fs: TmpFs,
    fds: [FdKind; 16],
    rx_arp: u32,
    rx_icmp: u32,
    rx_tcp: u32,
    rx_udp: u32,
}

impl PosixSandbox {
    const fn new() -> Self {
        Self {
            fs: TmpFs::new(),
            fds: [FdKind::Empty; 16],
            rx_arp: 0,
            rx_icmp: 0,
            rx_tcp: 0,
            rx_udp: 0,
        }
    }

    fn init_fs(&mut self) {
        let _ = self.fs.create_or_truncate(
            "/etc/motd",
            b"Ferrule Ring-3 POSIX Sandbox (0 bytes of POSIX in Ring 0)",
        );
        let _ = self.fs.create_or_truncate("/etc/hostname", b"ferrule-os");
    }

    fn open(&mut self, path: &str, create: bool) -> Result<usize, i32> {
        let fd = self.free_fd()?;
        let inode = match self.fs.find(path) {
            Some(i) => i,
            None if create => self.fs.create_or_truncate(path, b"")?,
            None => return Err(-2), // ENOENT
        };
        self.fs.files[inode].open_count += 1;
        self.fds[fd] = FdKind::TmpFsFile { inode, offset: 0 };
        Ok(fd)
    }

    fn socket(&mut self, proto: u8, port: u16) -> Result<usize, i32> {
        let fd = self.free_fd()?;
        self.fds[fd] = FdKind::ZeroCopySocket {
            _proto: proto,
            _bound_port: port,
        };
        Ok(fd)
    }

    fn read(&mut self, fd: usize, out: &mut [u8]) -> Result<usize, i32> {
        match self.fds.get_mut(fd) {
            Some(FdKind::TmpFsFile { inode, offset }) => {
                let f = &self.fs.files[*inode];
                if *offset >= f.data_len {
                    return Ok(0);
                }
                let n = (f.data_len - *offset).min(out.len());
                out[..n].copy_from_slice(&f.data[*offset..*offset + n]);
                *offset += n;
                Ok(n)
            }
            _ => Err(-9), // EBADF
        }
    }

    fn write(&mut self, fd: usize, data: &[u8]) -> Result<usize, i32> {
        match self.fds.get_mut(fd) {
            Some(FdKind::TmpFsFile { inode, offset }) => {
                let f = &mut self.fs.files[*inode];
                let avail = MAX_FILE_SIZE.saturating_sub(*offset);
                let n = data.len().min(avail);
                if n == 0 {
                    return Ok(0);
                }
                if *offset > f.data_len {
                    f.data[f.data_len..*offset].fill(0);
                }
                f.data[*offset..*offset + n].copy_from_slice(&data[..n]);
                *offset += n;
                if *offset > f.data_len {
                    f.data_len = *offset;
                }
                Ok(n)
            }
            _ => Err(-9),
        }
    }

    fn close(&mut self, fd: usize) -> Result<(), i32> {
        let entry = self.fds.get_mut(fd).ok_or(-9)?;
        match core::mem::replace(entry, FdKind::Empty) {
            FdKind::Empty => Err(-9),
            FdKind::TmpFsFile { inode, .. } => {
                self.fs.files[inode].open_count -= 1;
                Ok(())
            }
            FdKind::ZeroCopySocket { .. } => Ok(()),
        }
    }

    #[cfg(not(test))]
    fn recv_zero_copy<'a>(
        &self,
        pool: &'a PacketPool,
        dec: &ConntrackDecision,
    ) -> &'a [u8] {
        let slot = &pool.slots[dec.slot_idx as usize];
        let start = dec.eth_offset as usize + dec.payload_offset as usize;
        let end = start + dec.payload_len as usize;
        &slot.data[start..end]
    }

    fn free_fd(&self) -> Result<usize, i32> {
        self.fds[3..]
            .iter()
            .position(|fd| matches!(fd, FdKind::Empty))
            .map(|i| i + 3)
            .ok_or(-24) // EMFILE
    }

    /// Ring 3 POSIX shell (`ferrule-sh`) running commands over tmpfs & zero-copy sockets.
    fn run_shell_cmd(&mut self, line: &str) {
        uprintln!("[SH  R3] ferrule-sh$ {}", line);
        let mut parts = line.split_whitespace();
        let cmd = match parts.next() {
            Some(c) => c,
            None => return,
        };
        match cmd {
            "uname" => {
                uprintln!("  Ferrule 0.5 x86_64 SMP KPTI VT-d (Ring-3 POSIX)");
            }
            "ls" => {
                for f in &self.fs.files {
                    if f.linked {
                        uprintln!("  {:20} {} bytes", f.path_str(), f.data_len);
                    }
                }
            }
            "cat" => {
                if let Some(path) = parts.next() {
                    if let Ok(fd) = self.open(path, false) {
                        let mut buf = [0u8; MAX_FILE_SIZE];
                        if let Ok(n) = self.read(fd, &mut buf) {
                            let s = core::str::from_utf8(&buf[..n]).unwrap_or("<binary>");
                            uprintln!("  {}", s);
                        }
                        let _ = self.close(fd);
                    } else {
                        uprintln!("  cat: {}: No such file", path);
                    }
                }
            }
            "write" => {
                if let Some(path) = parts.next() {
                    let args = line.trim_start()[cmd.len()..].trim_start();
                    let rest = args[path.len()..].trim_start();
                    match self.open(path, true) {
                        Ok(fd) => {
                            match self.write(fd, rest.as_bytes()) {
                                Ok(n) => uprintln!("  wrote {} bytes to {}", n, path),
                                Err(err) => uprintln!("  write: {}: error {}", path, err),
                            }
                            let _ = self.close(fd);
                        }
                        Err(err) => uprintln!("  write: {}: error {}", path, err),
                    }
                }
            }
            "rm" => {
                if let Some(path) = parts.next() {
                    match self.fs.unlink(path) {
                        Ok(()) => uprintln!("  removed {}", path),
                        Err(_) => uprintln!("  rm: {}: No such file", path),
                    }
                }
            }
            "netstat" => {
                uprintln!(
                    "  zero-copy rx: arp={} icmp={} tcp={} udp={} (0 copies, 0 locks)",
                    self.rx_arp,
                    self.rx_icmp,
                    self.rx_tcp,
                    self.rx_udp
                );
            }
            _ => uprintln!("  unknown command: {}", cmd),
        }
    }
}

#[cfg(not(test))]
static mut SANDBOX: PosixSandbox = PosixSandbox::new();

#[cfg(not(test))]
#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start() -> ! {
    let cpl = current_cpl();
    let pid = sys_get_pid();
    uprintln!(
        "[PSX R3] started pid={} CPL={} (Ring 3 POSIX tmpfs + zero-copy sockets + ferrule-sh)",
        pid,
        cpl
    );

    let cap_slot = loop {
        match sys_cap_find_shmem() {
            Ok(slot) => break slot,
            Err(_) => sys_yield(),
        }
    };
    let pool_vaddr = sys_shmem_map(cap_slot, POSIX_POOL_VADDR).expect("shmem_map failed");
    let pool = unsafe { &*(pool_vaddr as *const PacketPool) };
    while (pool.ready_flags.load(Ordering::Acquire) & READY_NIC) == 0 {
        sys_yield();
    }

    uprintln!(
        "[PSX R3] mapped granted cap_slot={} (phys={:#x}) at distinct vaddr={:#x}",
        cap_slot,
        pool.phys_base.load(Ordering::Acquire),
        pool_vaddr
    );
    pool.ready_flags.fetch_or(READY_POSIX, Ordering::Release);

    let posix = unsafe { &mut *(&raw mut SANDBOX) };
    posix.init_fs();

    let tcp_sock = posix.socket(6, 80).expect("tcp socket");
    let udp_sock = posix.socket(17, 53).expect("udp socket");
    let icmp_sock = posix.socket(1, 0).expect("icmp socket");
    uprintln!(
        "[PSX R3] POSIX zero-copy sockets opened: tcp_fd={} (:80), udp_fd={} (:53), icmp_fd={}",
        tcp_sock,
        udp_sock,
        icmp_sock
    );

    let mut delivered = 0u32;
    loop {
        if let Some(dec) = pool.ct_to_posix.try_pop() {
            delivered += 1;
            pool.posix_delivered.fetch_add(1, Ordering::Relaxed);
            let payload = posix.recv_zero_copy(pool, &dec);

            if dec.proto == 0 {
                posix.rx_arp += 1;
                uprintln!(
                    "[PSX R3] recv zero-copy ARP slot={} ptr={:#x} ({}B) from real QEMU virtio-net",
                    dec.slot_idx,
                    payload.as_ptr() as u64,
                    payload.len()
                );
            } else if dec.proto == 1 {
                posix.rx_icmp += 1;
                let text = core::str::from_utf8(payload).unwrap_or("<binary>");
                uprintln!(
                    "[PSX R3] recv_zero_copy(icmp_fd={}) REAL ICMP Echo Reply from 10.0.2.2 slot={} ptr={:#x} ({}B): \"{}\"",
                    icmp_sock,
                    dec.slot_idx,
                    payload.as_ptr() as u64,
                    payload.len(),
                    text
                );
                let _ = posix.fs.create_or_truncate("/tmp/ping.log", payload);
            } else {
                let text = core::str::from_utf8(payload).unwrap_or("<binary>");
                let sock = if dec.proto == 6 {
                    posix.rx_tcp += 1;
                    tcp_sock
                } else {
                    posix.rx_udp += 1;
                    udp_sock
                };
                uprintln!(
                    "[PSX R3] recv_zero_copy(fd={}) slot={} flow={:#x} ptr={:#x} ({}B): \"{}\"",
                    sock,
                    dec.slot_idx,
                    dec.flow_id,
                    payload.as_ptr() as u64,
                    payload.len(),
                    text
                );
            }

            while pool.posix_free_to_nic.try_push(dec.slot_idx).is_err() {
                sys_yield();
            }
        } else {
            let flags = pool.ready_flags.load(Ordering::Acquire);
            if (flags & STAGE_CT_DONE) != 0 && pool.ct_to_posix.is_empty() {
                break;
            }
            sys_yield();
        }
    }

    // Run Ring 3 POSIX shell script over tmpfs + zero-copy network stats
    for cmd in &[
        "uname",
        "ls",
        "cat /etc/motd",
        "cat /tmp/ping.log",
        "write /tmp/note.txt zero-copy-posix-ok",
        "cat /tmp/note.txt",
        "netstat",
        "rm /tmp/note.txt",
        "ls",
    ] {
        posix.run_shell_cmd(cmd);
    }

    uprintln!(
        "[PSX R3] done: delivered={} packets via zero-copy Ring 3 sockets",
        delivered
    );
    pool.ready_flags.fetch_or(STAGE_ALL_DONE, Ordering::Release);
    sys_exit(0);
}

#[cfg(not(test))]
#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    uprintln!("[PSX R3 PANIC] {}", info);
    sys_exit(1);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unlink_preserves_open_inode_through_name_reuse_and_last_close() {
        let mut os = PosixSandbox::new();
        let writer = os.open("note", true).unwrap();
        let reader = os.open("note", false).unwrap();
        os.write(writer, b"old").unwrap();
        os.fs.unlink("note").unwrap();
        assert_eq!(os.open("note", false), Err(-2));
        let new = os.open("note", true).unwrap();
        os.write(new, b"new").unwrap();
        os.close(writer).unwrap();
        let mut data = [0; 3];
        assert_eq!(os.read(reader, &mut data), Ok(3));
        assert_eq!(&data, b"old");
        os.close(reader).unwrap();
        assert_eq!(os.close(reader), Err(-9));
        assert_eq!(os.fs.create_or_truncate("other", b""), Ok(0));
    }

    #[test]
    fn failed_create_at_fd_limit_preserves_directory() {
        let mut os = PosixSandbox::new();
        while os.socket(17, 53).is_ok() {}
        assert_eq!(os.open("note", true), Err(-24));
        assert_eq!(os.fs.find("note"), None);
    }

    #[test]
    fn shell_write_uses_the_path_argument_boundary() {
        let mut os = PosixSandbox::new();
        os.init_fs();
        os.run_shell_cmd("  write   write   hello  world");
        let fd = os.open("write", false).unwrap();
        let mut data = [0; 32];
        let len = os.read(fd, &mut data).unwrap();
        assert_eq!(&data[..len], b"hello  world");
    }

    #[test]
    fn write_after_truncate_zeroes_the_gap_at_the_old_offset() {
        let mut os = PosixSandbox::new();
        let fd = os.open("note", true).unwrap();
        os.write(fd, b"old").unwrap();
        os.fs.create_or_truncate("note", b"a").unwrap();
        os.write(fd, b"b").unwrap();
        let reader = os.open("note", false).unwrap();
        let mut data = [0; 4];
        assert_eq!(os.read(reader, &mut data), Ok(4));
        assert_eq!(&data, b"a\0\0b");
    }
}
