#![no_std]
#![no_main]

mod apic;
mod boot;
mod elf;
mod gdt;
mod idt;
mod iommu;
mod mm;
mod proc;
mod serial;
mod smp;
mod syscall;

use core::panic::PanicInfo;

static NIC_DRIVER_ELF: &[u8] = include_bytes!("../../target/x86_64-unknown-none/release/nic_driver");
static CONNTRACK_ELF: &[u8] = include_bytes!("../../target/x86_64-unknown-none/release/conntrack");
static POSIX_SANDBOX_ELF: &[u8] = include_bytes!("../../target/x86_64-unknown-none/release/posix_sandbox");
static FAULT_PROBE_ELF: &[u8] = include_bytes!("../../target/x86_64-unknown-none/release/fault_probe");

#[no_mangle]
pub extern "C" fn kmain() -> ! {
    serial::init();
    kprintln!("================================================================");
    kprintln!("  Ferrule Microkernel v0.5 (x86-64 SMP, KPTI + PCID + VT-d)");
    kprintln!("  SMP | CNode | W^X | SMEP/SMAP | KPTI | PCID | IOPL=0 | VT-d");
    kprintln!("================================================================");

    gdt::init();
    idt::init();
    syscall::init();
    apic::init();
    iommu::probe_virtio_net();
    iommu::init_vtd();
    smp::start_aps();
    mm::mark_kernel_baseline();

    let ct_cpu = if smp::online_cpus() >= 2 { 1 } else { 0 };
    proc::spawn("nic_driver", NIC_DRIVER_ELF, true, 0);
    proc::spawn("conntrack", CONNTRACK_ELF, false, ct_cpu);
    proc::spawn("posix_sandbox", POSIX_SANDBOX_ELF, false, 0);
    proc::spawn("fault_probe", FAULT_PROBE_ELF, false, 0);

    kprintln!("[RING0] dropping to Ring 3 across {} CPU core(s)...", smp::online_cpus());
    smp::signal_ap_go();
    proc::start_first_process_on_cpu(0);
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    kprintln!("[RING0 PANIC] {}", info);
    serial::qemu_exit(2);
}
