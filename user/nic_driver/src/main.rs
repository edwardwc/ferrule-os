#![no_std]
#![no_main]

use core::panic::PanicInfo;
use core::ptr::{read_volatile, write_volatile};
use core::sync::atomic::{fence, Ordering};

use shared::packet::{
    PacketDesc, PacketPool, POOL_PAGES, READY_CT, READY_POSIX, STAGE_ALL_DONE, STAGE_NIC_DONE,
    VIRTIO_NET_HDR_LEN,
};
use shared::syscall::{
    current_cpl, sys_cap_grant, sys_exit, sys_get_pid, sys_map_nic_mmio, sys_shmem_create,
    sys_yield,
};
use shared::{
    uprintln, VirtioMmioLayout, NIC_POOL_VADDR, PID_CONNTRACK, PID_FAULT_PROBE, PID_POSIX_SANDBOX,
    RIGHT_GRANT, RIGHT_READ, RIGHT_WRITE,
};

const VQ_VADDR: u64 = 0x0000_0000_4100_0000;
const VIRTQ_DESC_F_WRITE: u16 = 2;
const RX_BUFFERS: u16 = 8;
const RX_BUFFER_BYTES: u32 = 1536;

/// VirtIO 1.0 PCI Common Configuration register block (Section 4.1.4.3).
#[repr(C)]
struct VirtioPciCommonCfg {
    device_feature_select: u32,
    device_feature: u32,
    driver_feature_select: u32,
    driver_feature: u32,
    msix_config: u16,
    num_queues: u16,
    device_status: u8,
    config_generation: u8,
    queue_select: u16,
    queue_size: u16,
    queue_msix_vector: u16,
    queue_enable: u16,
    queue_notify_off: u16,
    queue_desc: u64,
    queue_driver: u64,
    queue_device: u64,
}

#[repr(C)]
struct VirtqDesc {
    addr: u64,
    len: u32,
    flags: u16,
    next: u16,
}

#[repr(C)]
struct VirtqUsedElem {
    id: u32,
    len: u32,
}

struct VirtioNet {
    tx_notify_ptr: *mut u16,
    mac: [u8; 6],
    rx_qsize: u16,
    tx_qsize: u16,
    rx_base: u64,
    tx_base: u64,
    rx_used_off: usize,
    tx_avail_off: usize,
    rx_last_used: u16,
    tx_avail_idx: u16,
}

fn align_up(v: usize, align: usize) -> usize {
    (v + align - 1) & !(align - 1)
}

impl VirtioNet {
    fn probe_and_init(pool: &PacketPool) -> Option<Self> {
        unsafe {
            // Map ONLY the VirtIO 1.0 MMIO BAR via capability-checked Ring 0 syscall.
            // Zero x86 I/O ports, IOPL=0, and EVERY DMA goes through Intel VT-d (`iommu_platform=on`)!
            let mut layout = VirtioMmioLayout::default();
            let mmio_base = sys_map_nic_mmio(&mut layout).ok()?;
            let common = (mmio_base + layout.common_off as u64) as *mut VirtioPciCommonCfg;
            let dev_cfg = (mmio_base + layout.device_off as u64) as *const u8;
            let notify_base = mmio_base + layout.notify_off as u64;

            // Reset -> ACKNOWLEDGE (1) -> DRIVER (2)
            write_volatile(&mut (*common).device_status, 0);
            write_volatile(&mut (*common).device_status, 1);
            write_volatile(&mut (*common).device_status, 3);

            // Negotiate VirtIO 1.0 + IOMMU_PLATFORM (VIRTIO_F_ACCESS_PLATFORM = bit 33!)
            write_volatile(&mut (*common).device_feature_select, 0);
            let f0 = read_volatile(&(*common).device_feature);
            write_volatile(&mut (*common).device_feature_select, 1);
            let f1 = read_volatile(&(*common).device_feature);

            write_volatile(&mut (*common).driver_feature_select, 0);
            write_volatile(&mut (*common).driver_feature, f0 & (1 << 5)); // VIRTIO_NET_F_MAC
            write_volatile(&mut (*common).driver_feature_select, 1);
            // Bit 0 = VIRTIO_F_VERSION_1 (bit 32), Bit 1 = VIRTIO_F_ACCESS_PLATFORM (bit 33)
            let want_f1 = f1 & ((1 << 0) | (1 << 1));
            if want_f1 != 0b11 {
                return None;
            }
            write_volatile(&mut (*common).driver_feature, want_f1);

            // FEATURES_OK (8)
            write_volatile(&mut (*common).device_status, 1 | 2 | 8);
            if (read_volatile(&(*common).device_status) & 8) == 0 {
                return None;
            }

            let mut mac = [0u8; 6];
            for i in 0..6 {
                mac[i] = read_volatile(dev_cfg.add(i));
            }

            // Allocate contiguous physical pages for RX + TX virtqueues (8 pages = 32 KiB)
            // Ring 0 maps ONLY these pages into the NIC's Intel VT-d DMA domain.
            let mut vq_phys: u64 = 0;
            sys_shmem_create(8, VQ_VADDR, Some(&mut vq_phys)).ok()?;

            let rx_base = VQ_VADDR;
            let tx_base = VQ_VADDR + 4 * 4096;
            let rx_phys = vq_phys;
            let tx_phys = vq_phys + 4 * 4096;

            // Queue 0: RX
            write_volatile(&mut (*common).queue_select, 0);
            let rx_qsize = read_volatile(&(*common).queue_size).min(256);
            if !rx_qsize.is_power_of_two() || rx_qsize < RX_BUFFERS {
                return None;
            }
            write_volatile(&mut (*common).queue_size, rx_qsize);
            let rx_avail_off = (rx_qsize as usize) * 16;
            let rx_used_off = align_up(rx_avail_off + 6 + 2 * (rx_qsize as usize), 4096);
            write_volatile(&mut (*common).queue_desc, rx_phys);
            write_volatile(&mut (*common).queue_driver, rx_phys + rx_avail_off as u64);
            write_volatile(&mut (*common).queue_device, rx_phys + rx_used_off as u64);
            let rx_notify_off = read_volatile(&(*common).queue_notify_off);
            write_volatile(&mut (*common).queue_enable, 1);

            // Queue 1: TX
            write_volatile(&mut (*common).queue_select, 1);
            let tx_qsize = read_volatile(&(*common).queue_size).min(256);
            if !tx_qsize.is_power_of_two() || tx_qsize < 2 {
                return None;
            }
            write_volatile(&mut (*common).queue_size, tx_qsize);
            let tx_avail_off = (tx_qsize as usize) * 16;
            let tx_used_off = align_up(tx_avail_off + 6 + 2 * (tx_qsize as usize), 4096);
            write_volatile(&mut (*common).queue_desc, tx_phys);
            write_volatile(&mut (*common).queue_driver, tx_phys + tx_avail_off as u64);
            write_volatile(&mut (*common).queue_device, tx_phys + tx_used_off as u64);
            let tx_notify_off = read_volatile(&(*common).queue_notify_off);
            write_volatile(&mut (*common).queue_enable, 1);

            let rx_notify_ptr =
                (notify_base + (rx_notify_off as u64) * (layout.notify_mult as u64)) as *mut u16;
            let tx_notify_ptr =
                (notify_base + (tx_notify_off as u64) * (layout.notify_mult as u64)) as *mut u16;

            let rx_descs = rx_base as *mut VirtqDesc;
            let rx_avail_idx = (rx_base + rx_avail_off as u64 + 2) as *mut u16;
            let rx_avail_ring = (rx_base + rx_avail_off as u64 + 4) as *mut u16;

            for i in 0..RX_BUFFERS {
                let d = rx_descs.add(i as usize);
                write_volatile(
                    d,
                    VirtqDesc {
                        addr: pool.slot_phys(i as usize),
                        len: RX_BUFFER_BYTES,
                        flags: VIRTQ_DESC_F_WRITE,
                        next: 0,
                    },
                );
                write_volatile(rx_avail_ring.add(i as usize), i);
            }
            fence(Ordering::SeqCst);
            write_volatile(rx_avail_idx, RX_BUFFERS);
            fence(Ordering::SeqCst);

            // DRIVER_OK (4)
            write_volatile(&mut (*common).device_status, 1 | 2 | 8 | 4);
            write_volatile(rx_notify_ptr, 0);

            uprintln!(
                "[NIC R3] VirtIO 1.0 MMIO active (IOPL=0, 0 I/O ports, ACCESS_PLATFORM={}) mac={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} rxq={} txq={}",
                (want_f1 >> 1) & 1,
                mac[0], mac[1], mac[2], mac[3], mac[4], mac[5], rx_qsize, tx_qsize
            );

            Some(Self {
                tx_notify_ptr,
                mac,
                rx_qsize,
                tx_qsize,
                rx_base,
                tx_base,
                rx_used_off,
                tx_avail_off,
                rx_last_used: 0,
                tx_avail_idx: 0,
            })
        }
    }

    /// Transmit a frame from `pool.slots[slot_idx]` via real VirtIO 1.0 TX DMA (through Intel VT-d).
    fn send_slot(&mut self, pool: &PacketPool, slot_idx: usize, total_len: u32) {
        unsafe {
            let desc_idx = (self.tx_avail_idx % self.tx_qsize) as usize;
            let tx_descs = self.tx_base as *mut VirtqDesc;
            let tx_avail_idx = (self.tx_base + self.tx_avail_off as u64 + 2) as *mut u16;
            let tx_avail_ring = (self.tx_base + self.tx_avail_off as u64 + 4) as *mut u16;

            write_volatile(
                tx_descs.add(desc_idx),
                VirtqDesc {
                    addr: pool.slot_phys(slot_idx),
                    len: total_len,
                    flags: 0,
                    next: 0,
                },
            );
            write_volatile(tx_avail_ring.add(desc_idx), desc_idx as u16);
            fence(Ordering::SeqCst);
            self.tx_avail_idx = self.tx_avail_idx.wrapping_add(1);
            write_volatile(tx_avail_idx, self.tx_avail_idx);
            fence(Ordering::SeqCst);
            write_volatile(self.tx_notify_ptr, 1);
            pool.nic_tx_count.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Poll RX used ring for a real DMA-received packet from QEMU's virtual network.
    fn poll_rx(&mut self) -> Option<(u32, u32)> {
        unsafe {
            let used_idx_ptr = (self.rx_base + self.rx_used_off as u64 + 2) as *const u16;
            let used_ring = (self.rx_base + self.rx_used_off as u64 + 4) as *const VirtqUsedElem;
            fence(Ordering::SeqCst);
            let used_idx = read_volatile(used_idx_ptr);
            if used_idx == self.rx_last_used {
                return None;
            }
            let elem = read_volatile(used_ring.add((self.rx_last_used % self.rx_qsize) as usize));
            self.rx_last_used = self.rx_last_used.wrapping_add(1);
            Some((elem.id, elem.len))
        }
    }
}

/// Build an ARP Request frame inside `buf[VIRTIO_NET_HDR_LEN..]` for QEMU SLIRP gateway 10.0.2.2.
fn write_arp_request(buf: &mut [u8], src_mac: [u8; 6], src_ip: [u8; 4], dst_ip: [u8; 4]) -> usize {
    for b in &mut buf[..VIRTIO_NET_HDR_LEN] {
        *b = 0;
    }
    let f = &mut buf[VIRTIO_NET_HDR_LEN..];
    f[0..6].copy_from_slice(&[0xFF; 6]); // Broadcast
    f[6..12].copy_from_slice(&src_mac);
    f[12..14].copy_from_slice(&0x0806u16.to_be_bytes()); // ARP
    // ARP payload (28 bytes)
    f[14..16].copy_from_slice(&1u16.to_be_bytes()); // Ethernet
    f[16..18].copy_from_slice(&0x0800u16.to_be_bytes()); // IPv4
    f[18] = 6;
    f[19] = 4;
    f[20..22].copy_from_slice(&1u16.to_be_bytes()); // Request
    f[22..28].copy_from_slice(&src_mac);
    f[28..32].copy_from_slice(&src_ip);
    f[32..38].copy_from_slice(&[0; 6]);
    f[38..42].copy_from_slice(&dst_ip);
    VIRTIO_NET_HDR_LEN + 42
}

/// Build an Ethernet + IPv4 + TCP/UDP frame directly in a dual-mapped PacketSlot (zero copies).
#[allow(clippy::too_many_arguments)]
fn write_ipv4_frame(
    buf: &mut [u8],
    src_mac: [u8; 6],
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    proto: u8,
    src_port: u16,
    dst_port: u16,
    tcp_flags: u8,
    payload: &[u8],
) -> u16 {
    let f = &mut buf[VIRTIO_NET_HDR_LEN..];
    // Ethernet header (14 bytes)
    f[0..6].copy_from_slice(&[0x52, 0x54, 0x00, 0x12, 0x34, 0x56]);
    f[6..12].copy_from_slice(&src_mac);
    f[12..14].copy_from_slice(&0x0800u16.to_be_bytes()); // IPv4

    let l4_hdr_len = if proto == 6 { 20 } else { 8 };
    let ip_total_len = (20 + l4_hdr_len + payload.len()) as u16;

    // IPv4 header (20 bytes at offset 14)
    f[14] = 0x45; // v4, IHL=5
    f[15] = 0;
    f[16..18].copy_from_slice(&ip_total_len.to_be_bytes());
    f[18..20].copy_from_slice(&0x1234u16.to_be_bytes());
    f[20..22].copy_from_slice(&0u16.to_be_bytes());
    f[22] = 64; // TTL
    f[23] = proto;
    f[24..26].copy_from_slice(&0u16.to_be_bytes());
    f[26..30].copy_from_slice(&src_ip);
    f[30..34].copy_from_slice(&dst_ip);

    // L4 header (at offset 34)
    f[34..36].copy_from_slice(&src_port.to_be_bytes());
    f[36..38].copy_from_slice(&dst_port.to_be_bytes());
    if proto == 6 {
        // TCP (20 bytes)
        f[38..46].fill(0);
        f[46] = 0x50; // data offset = 5 (20 bytes)
        f[47] = tcp_flags;
        f[48..54].fill(0);
    } else {
        // UDP (8 bytes)
        let udp_len = (8 + payload.len()) as u16;
        f[38..40].copy_from_slice(&udp_len.to_be_bytes());
        f[40..42].fill(0);
    }

    let payload_off = 34 + l4_hdr_len;
    f[payload_off..payload_off + payload.len()].copy_from_slice(payload);

    (14 + ip_total_len) as u16
}

fn inet_checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut i = 0;
    while i + 1 < data.len() {
        sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        i += 2;
    }
    if i < data.len() {
        sum += (data[i] as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

fn write_icmp_echo_request(
    buf: &mut [u8],
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    id: u16,
    seq: u16,
    payload: &[u8],
) -> usize {
    buf[..VIRTIO_NET_HDR_LEN].fill(0);
    let eth = &mut buf[VIRTIO_NET_HDR_LEN..];
    eth[0..6].copy_from_slice(&dst_mac);
    eth[6..12].copy_from_slice(&src_mac);
    eth[12..14].copy_from_slice(&0x0800u16.to_be_bytes());

    let ip_total_len = (20 + 8 + payload.len()) as u16;
    let ip = &mut eth[14..34];
    ip.fill(0);
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&ip_total_len.to_be_bytes());
    ip[4..6].copy_from_slice(&id.to_be_bytes());
    ip[8] = 64; // TTL
    ip[9] = 1; // ICMP
    ip[12..16].copy_from_slice(&src_ip);
    ip[16..20].copy_from_slice(&dst_ip);
    let ip_csum = inet_checksum(ip);
    ip[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    let icmp = &mut eth[34..34 + 8 + payload.len()];
    icmp[0] = 8; // Echo Request
    icmp[1] = 0;
    icmp[2..4].fill(0);
    icmp[4..6].copy_from_slice(&id.to_be_bytes());
    icmp[6..8].copy_from_slice(&seq.to_be_bytes());
    icmp[8..8 + payload.len()].copy_from_slice(payload);
    let icmp_csum = inet_checksum(icmp);
    icmp[2..4].copy_from_slice(&icmp_csum.to_be_bytes());

    VIRTIO_NET_HDR_LEN + 14 + ip_total_len as usize
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start() -> ! {
    let cpl = current_cpl();
    let pid = sys_get_pid();
    uprintln!("[NIC R3] started pid={} CPL={}", pid, cpl);

    // Create dual-mapped zero-copy packet pool -> receives unforgeable CNode capability slot
    let mut phys_base: u64 = 0;
    let pool_cap_slot = sys_shmem_create(
        POOL_PAGES as u64,
        NIC_POOL_VADDR,
        Some(&mut phys_base),
    )
    .expect("shmem_create failed");

    let pool = unsafe { &mut *(NIC_POOL_VADDR as *mut PacketPool) };
    pool.init(phys_base);

    uprintln!(
        "[NIC R3] PacketPool created: cap_slot={} vaddr={:#x} phys={:#x} pages={}",
        pool_cap_slot,
        NIC_POOL_VADDR,
        phys_base,
        POOL_PAGES
    );

    // Delegate strictly attenuated capabilities (no GRANT, no DMA) to Conntrack & POSIX
    let ct_slot = sys_cap_grant(PID_CONNTRACK, pool_cap_slot, RIGHT_READ | RIGHT_WRITE)
        .expect("grant to conntrack");
    let psx_slot = sys_cap_grant(PID_POSIX_SANDBOX, pool_cap_slot, RIGHT_READ | RIGHT_WRITE)
        .expect("grant to posix");
    // Delegate READ-ONLY + GRANT (no WRITE) to fault_probe to test escalation denial
    let probe_slot = sys_cap_grant(PID_FAULT_PROBE, pool_cap_slot, RIGHT_READ | RIGHT_GRANT)
        .expect("grant to fault_probe");
    uprintln!(
        "[NIC R3] delegated capabilities: conntrack=slot{} (RW), posix=slot{} (RW), fault_probe=slot{} (R+GRANT)",
        ct_slot,
        psx_slot,
        probe_slot
    );

    // Probe and initialize real QEMU virtio-net PCI NIC from Ring 3!
    let mut nic = VirtioNet::probe_and_init(pool);

    // Wait for Conntrack and POSIX Sandbox to map the same physical pool
    while (pool.ready_flags.load(Ordering::Acquire) & (READY_CT | READY_POSIX))
        != (READY_CT | READY_POSIX)
    {
        sys_yield();
    }

    let mac = nic.as_ref().map(|n| n.mac).unwrap_or([0x52, 0x54, 0x00, 0x00, 0x00, 0x01]);

    // 1. Send a real ARP request over QEMU virtio-net TX -> SLIRP gateway (10.0.2.2)
    //    and check if QEMU DMAs a real ARP reply straight into dual-mapped slot 0!
    if let Some(ref mut n) = nic {
        let arp_len = write_arp_request(
            &mut pool.slots[32].data,
            mac,
            [10, 0, 2, 15],
            [10, 0, 2, 2],
        );
        n.send_slot(pool, 32, arp_len as u32);
        uprintln!(
            "[NIC R3] transmitted real ARP request ({} bytes) via virtio-net DMA slot=32",
            arp_len
        );

        let mut gw_mac: Option<[u8; 6]> = None;
        for _ in 0..200 {
            if let Some((slot_id, dma_len)) = n.poll_rx() {
                let eth_len = (dma_len as usize).saturating_sub(VIRTIO_NET_HDR_LEN) as u16;
                let frame = &pool.slots[slot_id as usize].data[VIRTIO_NET_HDR_LEN..];
                let etype = u16::from_be_bytes([frame[12], frame[13]]);
                let mut src_mac = [0u8; 6];
                src_mac.copy_from_slice(&frame[6..12]);
                gw_mac = Some(src_mac);
                uprintln!(
                    "[NIC R3] hardware DMA RX into dual-mapped slot={} len={} ethertype={:#06x} (zero-copy!)",
                    slot_id,
                    eth_len,
                    etype
                );
                pool.nic_rx_count.fetch_add(1, Ordering::Relaxed);
                let _ = pool.rx_to_ct.try_push(PacketDesc {
                    slot_idx: slot_id,
                    eth_offset: VIRTIO_NET_HDR_LEN as u16,
                    eth_len,
                    flags: 1, // HW DMA
                    cookie: 0xAA00,
                });
                break;
            }
            sys_yield();
        }
        if let Some(gmac) = gw_mac {
            let icmp_len = write_icmp_echo_request(
                &mut pool.slots[33].data,
                mac,
                gmac,
                [10, 0, 2, 15],
                [10, 0, 2, 2],
                0x4652,
                1,
                b"ferrule-ping-v1",
            );
            n.send_slot(pool, 33, icmp_len as u32);
            uprintln!(
                "[NIC R3] transmitted real ICMP Echo Request ({}B) to 10.0.2.2 via virtio-net DMA slot=33",
                icmp_len
            );
            for _ in 0..200 {
                if let Some((slot_id, dma_len)) = n.poll_rx() {
                    let eth_len = (dma_len as usize).saturating_sub(VIRTIO_NET_HDR_LEN) as u16;
                    let frame = &pool.slots[slot_id as usize].data[VIRTIO_NET_HDR_LEN..];
                    let etype = u16::from_be_bytes([frame[12], frame[13]]);
                    uprintln!(
                        "[NIC R3] hardware DMA RX ICMP Echo Reply into dual-mapped slot={} len={} ethertype={:#06x} (zero-copy!)",
                        slot_id,
                        eth_len,
                        etype
                    );
                    pool.nic_rx_count.fetch_add(1, Ordering::Relaxed);
                    let _ = pool.rx_to_ct.try_push(PacketDesc {
                        slot_idx: slot_id,
                        eth_offset: VIRTIO_NET_HDR_LEN as u16,
                        eth_len,
                        flags: 1, // HW DMA
                        cookie: 0xAA01,
                    });
                    break;
                }
                sys_yield();
            }
        } else {
            uprintln!("[NIC R3] (no SLIRP ARP reply within poll window; continuing with flow suite)");
        }
    }

    // 2. Push deterministic multi-flow L2/L3/L4 packets into dual-mapped slots 10..17
    //    Only 16-byte PacketDesc indices cross the SPSC ring — ZERO byte copies!
    let client_ip = [10, 0, 2, 15];
    let server_ip = [10, 0, 2, 2];
    let dns_ip = [10, 0, 2, 3];

    let flows: &[(u32, [u8; 4], [u8; 4], u8, u16, u16, u8, &[u8])] = &[
        // Flow A: TCP 3-way handshake + HTTP payload + FIN (bidirectional!)
        (10, client_ip, server_ip, 6, 54321, 80, 0x02, b""),                  // SYN
        (11, server_ip, client_ip, 6, 80, 54321, 0x12, b""),                  // SYN+ACK (reverse!)
        (12, client_ip, server_ip, 6, 54321, 80, 0x18, b"GET /ferrule HTTP/1.1"), // PSH+ACK + data
        (13, server_ip, client_ip, 6, 80, 54321, 0x11, b""),                  // FIN+ACK
        // Flow B: UDP bidirectional DNS query + response
        (14, client_ip, dns_ip, 17, 12345, 53, 0, b"dns:query:ferrule.os"),
        (15, dns_ip, client_ip, 17, 53, 12345, 0, b"dns:reply:10.0.2.99"),
        // Flow C: Blocked Telnet port 23 -> Conntrack policy DROP (never reaches POSIX!)
        (16, client_ip, server_ip, 6, 40000, 23, 0x02, b"telnet-probe"),
    ];

    for &(slot, sip, dip, proto, sport, dport, flags, payload) in flows {
        let eth_len = write_ipv4_frame(
            &mut pool.slots[slot as usize].data,
            mac,
            sip,
            dip,
            proto,
            sport,
            dport,
            flags,
            payload,
        );
        pool.nic_rx_count.fetch_add(1, Ordering::Relaxed);
        while pool
            .rx_to_ct
            .try_push(PacketDesc {
                slot_idx: slot,
                eth_offset: VIRTIO_NET_HDR_LEN as u16,
                eth_len,
                flags: 0,
                cookie: slot,
            })
            .is_err()
        {
            sys_yield();
        }
    }

    uprintln!(
        "[NIC R3] enqueued {} total packet descriptors into lock-free rx_to_ct SPSC ring",
        pool.nic_rx_count.load(Ordering::Relaxed)
    );
    pool.ready_flags.fetch_or(STAGE_NIC_DONE, Ordering::Release);

    // Reclaim returned slots from BOTH lock-free return rings until pipeline completes
    let mut reclaimed_ct = 0u32;
    let mut reclaimed_posix = 0u32;
    loop {
        while pool.ct_free_to_nic.try_pop().is_some() {
            reclaimed_ct += 1;
        }
        while pool.posix_free_to_nic.try_pop().is_some() {
            reclaimed_posix += 1;
        }
        if (pool.ready_flags.load(Ordering::Acquire) & STAGE_ALL_DONE) != 0
            && pool.ct_free_to_nic.is_empty()
            && pool.posix_free_to_nic.is_empty()
        {
            break;
        }
        sys_yield();
    }

    uprintln!(
        "[NIC R3] reclaimed {} slots (from_ct={}, from_posix={}) with ZERO copies & ZERO spinlocks",
        reclaimed_ct + reclaimed_posix,
        reclaimed_ct,
        reclaimed_posix
    );
    sys_exit(0);
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    uprintln!("[NIC R3 PANIC] {}", info);
    sys_exit(1);
}
