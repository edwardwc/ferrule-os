use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use crate::spsc::SpscRing;
use crate::PAGE_SIZE;

pub const NUM_SLOTS: usize = 64;
pub const SLOT_SIZE: usize = 2048;
pub const RING_CAP: usize = 64;
pub const VIRTIO_NET_HDR_LEN: usize = 12;

/// Descriptor passed along the zero-copy DAG (NIC -> Conntrack).
#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct PacketDesc {
    pub slot_idx: u32,
    pub eth_offset: u16,
    pub eth_len: u16,
    pub flags: u32,
    pub cookie: u32,
}

impl PacketDesc {
    pub fn frame<'a>(&self, pool: &'a PacketPool) -> Option<&'a [u8]> {
        pool.frame(self.slot_idx, self.eth_offset, self.eth_len)
    }
}

/// Validated offsets are relative to the beginning of the Ethernet frame.
pub enum ParsedFrame {
    Arp { payload_len: u16 },
    Ipv4(Ipv4Packet),
}

pub struct Ipv4Packet {
    pub src_ip: u32,
    pub dst_ip: u32,
    pub proto: u8,
    pub src_port: u16,
    pub dst_port: u16,
    pub tcp_flags: u8,
    pub payload_offset: u16,
    pub payload_len: u16,
}

impl ParsedFrame {
    pub fn parse(frame: &[u8]) -> Option<Self> {
        let network = frame.get(14..)?;
        match &frame[12..14] {
            [0x08, 0x06] => {
                network.get(..8)?;
                let len = 8 + 2 * (usize::from(network[4]) + usize::from(network[5]));
                network.get(..len)?;
                Some(Self::Arp {
                    payload_len: len as u16,
                })
            }
            [0x08, 0x00] => Self::ipv4(network),
            _ => None,
        }
    }

    fn ipv4(ip: &[u8]) -> Option<Self> {
        ip.get(..20)?;
        let ihl = usize::from(ip[0] & 0x0f) * 4;
        let fragment = u16::from_be_bytes([ip[6], ip[7]]);
        if ip[0] >> 4 != 4 || ihl < 20 || fragment & !0x4000 != 0 {
            return None;
        }
        let total = usize::from(u16::from_be_bytes([ip[2], ip[3]]));
        let transport = ip.get(ihl..total)?;
        let proto = ip[9];
        let (header_len, flags) = match proto {
            6 => {
                transport.get(..20)?;
                let len = usize::from(transport[12] >> 4) * 4;
                if len < 20 {
                    return None;
                }
                (len, transport[13])
            }
            17 => {
                transport.get(..8)?;
                if usize::from(u16::from_be_bytes([transport[4], transport[5]])) != transport.len()
                {
                    return None;
                }
                (8, 0)
            }
            1 => (8, 0),
            _ => return None,
        };
        let payload = transport.get(header_len..)?;
        let (src_port, dst_port) = if proto == 1 {
            (0, 0)
        } else {
            (
                u16::from_be_bytes([transport[0], transport[1]]),
                u16::from_be_bytes([transport[2], transport[3]]),
            )
        };
        Some(Self::Ipv4(Ipv4Packet {
            src_ip: u32::from_be_bytes(ip[12..16].try_into().ok()?),
            dst_ip: u32::from_be_bytes(ip[16..20].try_into().ok()?),
            proto,
            src_port,
            dst_port,
            tcp_flags: flags,
            payload_offset: (14 + ihl + header_len) as u16,
            payload_len: payload.len() as u16,
        }))
    }
}

/// Flow states advance strictly monotonically (no cycles).
#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum FlowState {
    New = 0,
    SynRecv = 1,
    Established = 2,
    Closing = 3,
    Expired = 4,
}

#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    Allow = 1,
    Drop = 2,
}

/// Canonicalized 5-tuple so both directions of a bidirectional flow
/// hash to the exact same single-writer conntrack shard.
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct FlowKey {
    pub ip_a: u32,
    pub ip_b: u32,
    pub port_a: u16,
    pub port_b: u16,
    pub proto: u8,
    pub _pad: [u8; 3],
}

impl FlowKey {
    #[inline]
    pub fn canonical(src_ip: u32, dst_ip: u32, src_port: u16, dst_port: u16, proto: u8) -> Self {
        if (src_ip, src_port) <= (dst_ip, dst_port) {
            Self {
                ip_a: src_ip,
                ip_b: dst_ip,
                port_a: src_port,
                port_b: dst_port,
                proto,
                _pad: [0; 3],
            }
        } else {
            Self {
                ip_a: dst_ip,
                ip_b: src_ip,
                port_a: dst_port,
                port_b: src_port,
                proto,
                _pad: [0; 3],
            }
        }
    }

    /// Hash each canonical endpoint field separately so either port affects the bucket bits.
    #[inline]
    pub fn symmetric_hash(&self) -> u32 {
        let mut h: u32 = 0x811c_9dc5;
        for &w in &[
            self.ip_a,
            self.ip_b,
            u32::from(self.port_a),
            u32::from(self.port_b),
            self.proto as u32,
        ] {
            h ^= w;
            h = h.wrapping_mul(0x0100_0193);
        }
        h
    }
}

/// Decision emitted by Ring 3 Conntrack -> Ring 3 POSIX Sandbox.
#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct ConntrackDecision {
    pub slot_idx: u32,
    pub eth_offset: u16,
    pub eth_len: u16,
    pub flow_id: u32,
    pub shard_id: u8,
    pub proto: u8,
    pub state: u8,
    pub verdict: u8,
    pub src_ip: u32,
    pub dst_ip: u32,
    pub src_port: u16,
    pub dst_port: u16,
    pub payload_offset: u16,
    pub payload_len: u16,
}

#[repr(C, align(64))]
pub struct PacketSlot {
    pub data: [u8; SLOT_SIZE],
}

/// Dual-mapped physical memory pool shared across:
///   - Ring 3 NIC Driver   (mapped at NIC_POOL_VADDR   = 0x4000_0000)
///   - Ring 3 Conntrack    (mapped at CT_POOL_VADDR    = 0x5000_0000)
///   - Ring 3 POSIX        (mapped at POSIX_POOL_VADDR = 0x6000_0000)
///
/// Every inter-stage edge in the DAG is a dedicated lock-free SPSC ring.
#[repr(C, align(4096))]
pub struct PacketPool {
    /// Readiness flags (bit 0 = NIC ready, bit 1 = CT ready, bit 2 = POSIX ready, bit 3 = done)
    pub ready_flags: AtomicU32,
    /// Physical base address of this pool (published by NIC driver for diagnostics)
    pub phys_base: AtomicU64,
    /// Counters for end-to-end verification (single-writer per counter)
    pub nic_rx_count: AtomicU32,
    pub nic_tx_count: AtomicU32,
    pub ct_processed: AtomicU32,
    pub ct_allowed: AtomicU32,
    pub ct_dropped: AtomicU32,
    pub posix_delivered: AtomicU32,

    /// Edge 1: NIC Driver (producer) -> Conntrack (consumer)
    pub rx_to_ct: SpscRing<PacketDesc, RING_CAP>,
    /// Edge 2: Conntrack (producer) -> POSIX Sandbox (consumer)
    pub ct_to_posix: SpscRing<ConntrackDecision, RING_CAP>,
    /// Edge 3: Conntrack (producer) -> NIC Driver (consumer) for dropped slot return
    pub ct_free_to_nic: SpscRing<u32, RING_CAP>,
    /// Edge 4: POSIX Sandbox (producer) -> NIC Driver (consumer) for consumed slot return
    pub posix_free_to_nic: SpscRing<u32, RING_CAP>,

    /// Zero-copy packet storage (DMA-mapped directly into virtio-net RX/TX rings)
    pub slots: [PacketSlot; NUM_SLOTS],
}

pub const READY_NIC: u32 = 1 << 0;
pub const READY_CT: u32 = 1 << 1;
pub const READY_POSIX: u32 = 1 << 2;
pub const STAGE_NIC_DONE: u32 = 1 << 3;
pub const STAGE_CT_DONE: u32 = 1 << 4;
pub const STAGE_ALL_DONE: u32 = 1 << 5;

pub const POOL_BYTES: usize = core::mem::size_of::<PacketPool>();
pub const POOL_PAGES: usize = (POOL_BYTES + PAGE_SIZE - 1) / PAGE_SIZE;

impl PacketPool {
    fn frame(&self, slot_idx: u32, offset: u16, len: u16) -> Option<&[u8]> {
        let slot = self.slots.get(slot_idx as usize)?;
        let start = usize::from(offset);
        slot.data.get(start..start + usize::from(len))
    }

    pub fn payload(&self, decision: &ConntrackDecision) -> Option<&[u8]> {
        let frame = self.frame(decision.slot_idx, decision.eth_offset, decision.eth_len)?;
        let start = usize::from(decision.payload_offset);
        frame.get(start..start + usize::from(decision.payload_len))
    }

    pub fn init(&self, phys_base: u64) {
        self.phys_base.store(phys_base, Ordering::Relaxed);
        self.nic_rx_count.store(0, Ordering::Relaxed);
        self.nic_tx_count.store(0, Ordering::Relaxed);
        self.ct_processed.store(0, Ordering::Relaxed);
        self.ct_allowed.store(0, Ordering::Relaxed);
        self.ct_dropped.store(0, Ordering::Relaxed);
        self.posix_delivered.store(0, Ordering::Relaxed);
        self.rx_to_ct.init();
        self.ct_to_posix.init();
        self.ct_free_to_nic.init();
        self.posix_free_to_nic.init();
        self.ready_flags.store(READY_NIC, Ordering::Release);
    }

    #[inline]
    pub fn slot_offset(slot_idx: usize) -> usize {
        core::mem::offset_of!(PacketPool, slots) + slot_idx * core::mem::size_of::<PacketSlot>()
    }

    #[inline]
    pub fn slot_phys(&self, slot_idx: usize) -> u64 {
        self.phys_base.load(Ordering::Relaxed) + Self::slot_offset(slot_idx) as u64
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv4_and_tcp_options_set_payload_bounds() {
        let mut frame = [0; 80];
        frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        frame[14] = 0x46;
        frame[16..18].copy_from_slice(&51u16.to_be_bytes());
        frame[23] = 6;
        frame[38..42].copy_from_slice(&[0, 80, 1, 0]);
        frame[50] = 0x60;
        frame[62..65].copy_from_slice(b"abc");
        let Some(ParsedFrame::Ipv4(packet)) = ParsedFrame::parse(&frame) else {
            panic!("expected TCP");
        };
        assert_eq!((packet.src_port, packet.dst_port), (80, 256));
        assert_eq!((packet.payload_offset, packet.payload_len), (62, 3));
        for len in 0..65 {
            assert!(ParsedFrame::parse(&frame[..len]).is_none());
        }
        frame[50] = 0x70;
        assert!(ParsedFrame::parse(&frame).is_none());
    }

    #[test]
    fn udp_requires_consistent_lengths_and_unfragmented_ip() {
        let mut frame = [0; 60];
        frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        frame[14] = 0x45;
        frame[17] = 28;
        frame[23] = 17;
        frame[39] = 8;
        let Some(ParsedFrame::Ipv4(packet)) = ParsedFrame::parse(&frame) else {
            panic!("expected UDP");
        };
        assert_eq!(packet.payload_len, 0);
        frame[20] = 0x20;
        assert!(ParsedFrame::parse(&frame).is_none());
        frame[20] = 0;
        frame[39] = 9;
        assert!(ParsedFrame::parse(&frame).is_none());
    }

    #[test]
    fn echo_payload_ends_before_ethernet_padding() {
        let mut frame = [0; 60];
        frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        frame[14] = 0x45;
        frame[17] = 43;
        frame[23] = 1;
        frame[42..57].copy_from_slice(b"ferrule-ping-v1");
        let Some(ParsedFrame::Ipv4(packet)) = ParsedFrame::parse(&frame) else {
            panic!("expected ICMP");
        };
        assert_eq!((packet.payload_offset, packet.payload_len), (42, 15));
    }
}
