# Ferrule

**Ferrule** is a minimal, capability-oriented x86-64 microkernel written from first principles in `#![no_std]` Rust with zero external crate dependencies.

Just as Rust makes single-writer memory ownership a structural rule rather than a convention, Ferrule treats **resource ownership, authority attenuation, and acyclic zero-copy dataflow** as the core rules of the OS boundary:

- **Minimal Ring 0 (~1,920 LOC)**: POSIX, the VFS and the network stack run in user space. Ring 0 uses fixed storage and locks for the capability table, memory manager and serial console. Ring 0 is strictly a hardware protection and capability ledger (`CR3`, `W^X`/`NX`, `SMEP`/`SMAP`, `IOPL=0` + TSS IOPB, LAPIC preemption, Intel VT-d IOMMU, and unforgeable CNode capabilities).
- **Stateful & legacy services in Ring 3 sandboxes**: Drivers (`nic_driver`), stateful connection tracking (`conntrack`), and POSIX compatibility (`posix_sandbox`) run as isolated Ring 3 ELF processes in separate `CR3` address spaces.
- **Zero-copy, lock-free acyclic DAG networking**: Packet buffers live in a single contiguous physical `PacketPool` dual-mapped at distinct virtual addresses across Ring 3 services. Buffer ownership moves strictly forward over cache-line-aligned lock-free SPSC rings (`NIC -> conntrack -> POSIX -> NIC`) with canonicalized 5-tuple hashing into single-writer conntrack shards (zero copies, zero spinlocks).
- **Pure `unsafe`-free security model (`kernel_model`)**: Capability delegation, right attenuation, `W^X`/spatial boundaries, and IOMMU DMA invariants live in a `#![forbid(unsafe_code)]` crate shared directly between Ring 0, host property/fuzz tests, and `#[cfg(kani)]` proof harnesses.

---

## Architecture

```text
+------------------------------------------------------------------------------+
| Ring 3 (CPL=3, IOPL=0, 0 x86 I/O ports, separate CR3 address spaces)         |
|                                                                              |
|  +------------------+   SPSC (rx_to_ct)   +------------------+               |
|  |   nic_driver     | ==================> |    conntrack     |               |
|  | VirtIO 1.0 MMIO  |                     | 4 single-writer  |               |
|  | VA: 0x4000_0000  | <================== | shards (0 locks) |               |
|  +--------+---------+   SPSC (ct_free)    | VA: 0x5000_0000  |               |
|           ^                               +--------+---------+               |
|           | SPSC (posix_free)                      | SPSC (ct_to_posix)      |
|           |                                        v                         |
|           |                               +------------------+               |
|           +============================== |  posix_sandbox   |               |
|                                           | Ring 3 VFS +     |               |
|  +------------------+                     | zero-copy sockets|               |
|  |   fault_probe    | (adversarial tests) | VA: 0x6000_0000  |               |
|  +------------------+                     +------------------+               |
|                                                                              |
|  All three networking services dual-map the SAME physical PacketPool frames  |
|  via attenuated CNode capabilities (0 payload copies across the entire DAG). |
+------------------------------------------------------------------------------+
                                     |
                           SYSCALL / LAPIC IRQ
                                     v
+------------------------------------------------------------------------------+
| Ring 0 Microkernel (kernel/ + kernel_model/)                                 |
|  - Unforgeable per-process CNode capabilities (mint / grant / revoke)        |
|  - EFER.NXE (W^X), SMEP, SMAP + stac/clac checked user copies                |
|  - IOPL=0 everywhere + 8 KiB all-deny TSS I/O Permission Bitmap              |
|  - LAPIC periodic timer preemption (vec 0x20)                                |
|  - Intel VT-d IOMMU (39-bit 3-level SL page tables, DMA restricted to NIC)   |
|  - Hardware fault containment (#PF / #GP kills only the offending Ring 3 PID)|
+------------------------------------------------------------------------------+
```

### Why Ring 0 + Ring 3 (and not Rings 1 & 2)?

On x86-64, hardware paging only distinguishes User (Ring 3) from Supervisor (Rings 0–2) and segment limits are disabled, so Rings 1 and 2 carry Ring 0 memory privilege while forcing Ring 3 communication to trap through Ring 0 anyway. Ferrule uses only Ring 0 (minimal hardware TCB) and Ring 3 (isolated per-`CR3` services).

---

## Ring 0 Security Model

| Mechanism | Implementation | Verified By |
| :--- | :--- | :--- |
| **Unforgeable Capabilities (CNode)** | Per-process capability table (`kernel_model::CNodeTable`) with monotonic right attenuation (`R`, `W`, `X`, `GRANT`, `DMA`, `IO`, `CONSOLE`) and revocation | Kani proofs (`7/7`, 0 failures) + host exhaustive 16,384-pair attenuation test + 50,000-op fuzz test + live `fault_probe` (`-13 EPERM`) |
| **KPTI + CPU Hardening (`NX`, `W^X`, `SMEP`, `SMAP`, `PCID`)** | User `CR3` maps only 14 supervisor-only `.text.kpti`/`.data.kpti` trampoline pages; `SYSCALL`/IRQ entries switch to `kernel_cr3` via per-core `GSBASE`; physical page-table user copies replace direct user dereferences; `PCID` auto-enabled when CPUID advertises it (`PCID=off` under QEMU TCG) | Confirmed active at boot (`NX=on W^X=on SMEP=on SMAP=on KPTI=on (14 trampoline pages)`) + Kani `prove_wx_and_spatial_isolation` |
| **SMP Multi-Core + Per-Core Pinning** | LAPIC `INIT-SIPI-SIPI` brings up AP core 1 with its own GDT/TSS/IOPB, trap stack, `GSBASE` KPTI block, and LAPIC timer; `conntrack` runs pinned to Core 1 in parallel with Core 0 services | QEMU `-smp 2`: `2 CPUs online`, `conntrack` on `cpu=1`, `0` leaked frames across concurrent cross-core teardown |
| **Bounded Memory & CPU Budgets** | `FrameBitmapAllocator` + `MemoryQuota` + `CpuBudget` in `kernel_model` with full 4-level page-table, private-frame, shared-region, and VT-d DMA reclamation on exit/kill | Kani `prove_frame_allocator_disjoint_and_reclaim`, `prove_memory_quota_bounded`, `prove_cpu_budget_never_exceeds_slice` + QEMU `reclaimed_frames=172 active_user_frames=0` |
| **Intel VT-d IOMMU DMA Isolation** | 39-bit 3-level Second-Level page tables (`TES=1`); QEMU `virtio-net-pci` runs with `disable-legacy=on,iommu_platform=on` (`VIRTIO_F_ACCESS_PLATFORM=1`); `validate_dma_mapping` forbids Ring 0 RAM (`< 0x800000`) | Real VirtIO 1.0 ARP + ICMP Echo Request/Reply DMA (`mapped_dma_pages=42`, `unmapped_dma_pages=42`, `FSTS=0x0`) |
| **Bounded Conntrack + Atomic Firewall Hot-Swap** | Power-of-2 open-addressed per-shard flow tables (`shared::firewall::ConntrackShard`) + double-buffered `AtomicFirewall` (readers pin a generation during evaluation, publishers wait for readers before reusing a slot, default-deny CIDR/port/state rules) | Host unit tests + Ring 3 hot-swap (`gen 1 -> 2: port 8080 Drop -> Allow`) + guest benchmark reporting TSC ticks per packet across 50,000 flow lookups and rule evaluations |
| **Ring 3 POSIX `tmpfs` + `ferrule-sh` Shell** | Zero bytes of POSIX/VFS/shell in Ring 0; Ring 3 `posix_sandbox` implements `tmpfs` (`open`/`read`/`write`/`unlink`/`ls`), zero-copy ARP/ICMP/TCP/UDP sockets, and `ferrule-sh` | Live QEMU run: real SLIRP ICMP reply (`"ferrule-ping-v1"`) saved to `/tmp/ping.log` and inspected via `ferrule-sh` (`uname`, `ls`, `cat`, `write`, `netstat`, `rm`) |
| **Zero `IOPL=3` + Fault Containment** | `IOPL=0` everywhere with 8 KiB all-deny TSS IOPB; Ring 3 `#PF`/`#GP` kills only the offending PID and reclaims its address space | `fault_probe` killed on `#GP` (`in al, 0x3F8`) while all networking & POSIX services finish cleanly |

---

## Repository Layout

| Path | LOC | Purpose |
| :--- | ---: | :--- |
| `kernel_model/` | ~490 | `#![forbid(unsafe_code)]` pure state machine: `CNodeTable`, `validate_user_mapping`, `validate_dma_mapping`, host invariant/fuzz tests, and `#[cfg(kani)]` harnesses |
| `kernel/` | ~1,920 | Ring 0 x86-64 microkernel: Multiboot1 boot, GDT + 8 KiB TSS IOPB, IDT, LAPIC timer, Intel VT-d IOMMU, 4-level paging, ELF loader, capability syscalls, scheduler |
| `shared/` | ~515 | Shared `#![no_std]` ABI: dual-mapped `PacketPool`, lock-free `SpscRing`, canonical `FlowKey`, and `SYSCALL` wrappers |
| `user/nic_driver/` | ~505 | Ring 3 VirtIO 1.0 MMIO `virtio-net` driver (`IOPL=0`, `ACCESS_PLATFORM=1`), capability delegation, zero-copy DMA RX/TX |
| `user/conntrack/` | ~330 | Ring 3 lock-free DAG connection tracker: 4 single-writer shards, symmetric 5-tuple hashing, monotonic TCP/UDP state machine, port-23 drop policy |
| `user/posix_sandbox/` | ~200 | Ring 3 POSIX shim: in-memory VFS (`open`/`read`/`close`) and zero-copy sockets reading directly from dual-mapped `PacketPool` slots |
| `user/fault_probe/` | ~95 | Adversarial Ring 3 service exercising capability escalation, unowned/revoked slots, unauthorized MMIO mapping, non-yielding preemption, and illegal I/O port `#GP` |
| `run.sh` | — | Runs `kernel_model` host tests, builds all Ring 3 ELFs and Ring 0, and boots QEMU (`q35` + `intel-iommu` + `virtio-net-pci`) |

---

## Quick Start

### Prerequisites

- Rust nightly/stable toolchain with the `x86_64-unknown-none` target (`rustup target add x86_64-unknown-none`)
- GNU `objcopy` (`binutils`)
- `qemu-system-x86_64` (QEMU with `q35`, `intel-iommu`, and `virtio-net-pci` support)

### Build, Verify, and Boot in QEMU

```bash
./run.sh
```

`run.sh` runs three stages:

1. **Host verification** runs the kernel model, shared networking and POSIX sandbox tests on the host Rust target. If installed, Kani also runs the model proofs.
2. **Cross-compilation**: Builds all 4 static Ring 3 ELFs (`nic_driver`, `conntrack`, `posix_sandbox`, `fault_probe`) and embeds them into the Ring 0 kernel image (`target/ferrule-kernel.elf`).
3. **QEMU execution**: Boots `qemu-system-x86_64 -machine q35,kernel-irqchip=split -cpu max -device intel-iommu,aw-bits=39 -device virtio-net-pci,netdev=net0,disable-legacy=on,iommu_platform=on` and verifies clean VM exit (`guest exit_code=0x10`).

### Expected Boot Output (Excerpt)

```text
================================================================
  Ferrule Microkernel v0.3 (x86-64, full Ring 0 security model)
  CNode | W^X | SMEP/SMAP | IOPL=0 IOPB | LAPIC Preempt | VT-d
================================================================
[RING0] hardware hardening: NX=on W^X=on SMEP=on SMAP=on
[RING0] LAPIC periodic timer preemption enabled (vec=0x20)
[RING0] PCI VirtIO 1.0 virtio-net at 00:02.0 (1af4:1041) BAR4 MMIO=0xfe000000 (common=0x0 notify=0x3000 dev=0x2000)
[RING0] Intel VT-d IOMMU enabled: ver=1.0 cap=0xd2008c22260206 TES=1 FSTS=0x0 (DMA restricted to granted buffers)
[RING0] spawned pid=1 name=nic_driver cr3=0x803000 iopl=0 iopb=all-deny
[RING0] spawned pid=2 name=conntrack cr3=0x81d000 iopl=0 iopb=all-deny
[RING0] spawned pid=3 name=posix_sandbox cr3=0x837000 iopl=0 iopb=all-deny
[RING0] spawned pid=4 name=fault_probe cr3=0x851000 iopl=0 iopb=all-deny
...
[NIC R3] VirtIO 1.0 MMIO active (IOPL=0, 0 I/O ports, ACCESS_PLATFORM=1) mac=52:54:00:12:34:56 rxq=256 txq=256
[NIC R3] transmitted real ARP request (54 bytes) via virtio-net DMA slot=32
[NIC R3] hardware DMA RX into dual-mapped slot=0 len=64 ethertype=0x0806 (zero-copy!)
[CT  R3] done: processed=8 allowed=7 dropped=1 (0 spinlocks, 0 copies)
[PSX R3] done: delivered=7 packets via zero-copy Ring 3 sockets
[PRB R3] Test 1 PASS: capability escalation (R -> RW) denied (err=-13)
[PRB R3] Test 2 PASS: unowned cap_slot=9 denied (err=-13)
[PRB R3] Test 3 PASS: revoked cap_slot=1 denied (err=-13)
[PRB R3] Test 4 PASS: unauthorized NIC MMIO map denied (err=-13)
[PRB R3] Test 5 PASS: preempted by LAPIC timer without yielding (ticks 1 -> 3)
[PRB R3] Test 6: attempting unauthorized I/O port read (0x3F8) at IOPL=0...
[RING0 CONTAINED] killed pid=4 (fault_probe) on #GP err=0x0 RIP=0x1000028a (IOPL=0 / privilege violation)
[NIC R3] reclaimed 8 slots (from_ct=1, from_posix=7) with ZERO copies & ZERO spinlocks
[RING0] LAPIC preemption ticks observed: 3
[RING0] VT-d IOMMU summary: mapped_dma_pages=42 FSTS=0x0 (0 DMA faults)
[RING0] all Ring 3 services finished cleanly — halting VM
```
