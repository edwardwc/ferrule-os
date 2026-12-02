#![no_std]
#![no_main]

use core::panic::PanicInfo;
use core::sync::atomic::Ordering;

use shared::firewall::{
    AtomicFirewall, ConntrackShard, FirewallRule, RuleSet, STATE_ANY, STATE_CLOSING,
    STATE_ESTABLISHED, STATE_NEW, STATE_SYN_RECV,
};
use shared::packet::{
    ConntrackDecision, FlowKey, FlowState, PacketDesc, PacketPool, ParsedFrame, Verdict, READY_CT,
    READY_NIC, STAGE_CT_DONE, STAGE_NIC_DONE,
};
use shared::syscall::{
    current_cpl, sys_cap_find_shmem, sys_exit, sys_get_pid, sys_get_ticks, sys_shmem_map, sys_yield,
};
use shared::{uprintln, CT_POOL_VADDR};

const NUM_SHARDS: usize = 4;

static mut SHARDS: [ConntrackShard; NUM_SHARDS] = [
    ConntrackShard::new(),
    ConntrackShard::new(),
    ConntrackShard::new(),
    ConntrackShard::new(),
];

fn state_name(s: FlowState) -> &'static str {
    match s {
        FlowState::New => "NEW",
        FlowState::SynRecv => "SYN_RECV",
        FlowState::Established => "ESTABLISHED",
        FlowState::Closing => "CLOSING",
        FlowState::Expired => "EXPIRED",
    }
}

fn build_initial_ruleset() -> RuleSet {
    let mut rs = RuleSet::empty(1);
    // 1. Explicit drop: Telnet (TCP port 23) in any state
    rs.push(FirewallRule {
        src_net: 0,
        src_mask: 0,
        dst_net: 0,
        dst_mask: 0,
        proto: 6,
        state_mask: STATE_ANY,
        dst_port_min: 23,
        dst_port_max: 23,
        action: Verdict::Drop,
    });
    // 2. Fast-path allow: ESTABLISHED or CLOSING tracked flows (both directions)
    rs.push(FirewallRule {
        src_net: 0,
        src_mask: 0,
        dst_net: 0,
        dst_mask: 0,
        proto: 0,
        state_mask: STATE_ESTABLISHED | STATE_CLOSING,
        dst_port_min: 0,
        dst_port_max: 65535,
        action: Verdict::Allow,
    });
    // 3. Allow new HTTP (TCP :80) & HTTPS (TCP :443)
    rs.push(FirewallRule {
        src_net: 0,
        src_mask: 0,
        dst_net: 0x0A00_0200, // 10.0.2.0/24
        dst_mask: 0xFFFF_FF00,
        proto: 6,
        state_mask: STATE_NEW | STATE_SYN_RECV,
        dst_port_min: 80,
        dst_port_max: 80,
        action: Verdict::Allow,
    });
    rs.push(FirewallRule {
        src_net: 0,
        src_mask: 0,
        dst_net: 0x0A00_0200,
        dst_mask: 0xFFFF_FF00,
        proto: 6,
        state_mask: STATE_NEW | STATE_SYN_RECV,
        dst_port_min: 443,
        dst_port_max: 443,
        action: Verdict::Allow,
    });
    // 4. Allow new DNS (UDP :53) and ICMP (proto=1)
    rs.push(FirewallRule {
        src_net: 0,
        src_mask: 0,
        dst_net: 0x0A00_0200,
        dst_mask: 0xFFFF_FF00,
        proto: 17,
        state_mask: STATE_NEW,
        dst_port_min: 53,
        dst_port_max: 53,
        action: Verdict::Allow,
    });
    rs.push(FirewallRule {
        src_net: 0,
        src_mask: 0,
        dst_net: 0x0A00_0200,
        dst_mask: 0xFFFF_FF00,
        proto: 1,
        state_mask: STATE_ANY,
        dst_port_min: 0,
        dst_port_max: 65535,
        action: Verdict::Allow,
    });
    // 5. Implicit default-deny for everything else
    rs
}

fn classify(
    pool: &PacketPool,
    desc: PacketDesc,
    shards: &mut [ConntrackShard; NUM_SHARDS],
    firewall: &AtomicFirewall,
) -> Option<ConntrackDecision> {
    let packet = match ParsedFrame::parse(desc.frame(pool)?)? {
        ParsedFrame::Arp { payload_len } => {
            return Some(ConntrackDecision {
                slot_idx: desc.slot_idx,
                eth_offset: desc.eth_offset,
                eth_len: desc.eth_len,
                flow_id: 0,
                shard_id: 0,
                proto: 0,
                state: FlowState::Established as u8,
                verdict: Verdict::Allow as u8,
                src_ip: 0,
                dst_ip: 0,
                src_port: 0,
                dst_port: 0,
                payload_offset: 14,
                payload_len,
            });
        }
        ParsedFrame::Ipv4(packet) => packet,
    };
    let shared::packet::Ipv4Packet {
        src_ip,
        dst_ip,
        proto,
        src_port,
        dst_port,
        tcp_flags,
        payload_offset,
        payload_len,
    } = packet;
    let key = FlowKey::canonical(src_ip, dst_ip, src_port, dst_port, proto);
    let hash = key.symmetric_hash();
    let shard_id = (hash as usize & (NUM_SHARDS - 1)) as u8;
    let now = sys_get_ticks();
    let (flow_id, mut state, pkts) = shards[shard_id as usize]
        .lookup_or_insert(shard_id, key, hash, proto, tcp_flags, now);

    if proto == 17 && pkts >= 2 {
        state = FlowState::Established;
    }

    let (verdict, fw_gen) = firewall.evaluate(src_ip, dst_ip, proto, dst_port, state);

    let proto_str = match proto {
        6 => "TCP",
        17 => "UDP",
        1 => "ICMP",
        _ => "IP",
    };
    uprintln!(
        "[CT  R3] slot={} {} {}:{} -> {}:{} | shard={} flow={:#x} pkts={} state={} fw_gen={} -> {}",
        desc.slot_idx,
        proto_str,
        src_ip & 0xFF,
        src_port,
        dst_ip & 0xFF,
        dst_port,
        shard_id,
        flow_id,
        pkts,
        state_name(state),
        fw_gen,
        if verdict == Verdict::Allow {
            "ALLOW"
        } else {
            "DROP"
        }
    );

    (verdict == Verdict::Allow).then_some(ConntrackDecision {
        slot_idx: desc.slot_idx,
        eth_offset: desc.eth_offset,
        eth_len: desc.eth_len,
        flow_id,
        shard_id,
        proto,
        state: state as u8,
        verdict: verdict as u8,
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        payload_offset,
        payload_len,
    })
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start() -> ! {
    let cpl = current_cpl();
    let pid = sys_get_pid();
    uprintln!(
        "[CT  R3] started pid={} CPL={} (bounded open-addressed shards + AtomicFirewall)",
        pid,
        cpl
    );

    let cap_slot = loop {
        match sys_cap_find_shmem() {
            Ok(slot) => break slot,
            Err(_) => sys_yield(),
        }
    };
    let pool_vaddr = sys_shmem_map(cap_slot, CT_POOL_VADDR).expect("shmem_map failed");
    let pool = unsafe { &*(pool_vaddr as *const PacketPool) };
    while (pool.ready_flags.load(Ordering::Acquire) & READY_NIC) == 0 {
        sys_yield();
    }

    uprintln!(
        "[CT  R3] mapped granted cap_slot={} (phys={:#x}) at distinct vaddr={:#x}",
        cap_slot,
        pool.phys_base.load(Ordering::Acquire),
        pool_vaddr
    );
    pool.ready_flags.fetch_or(READY_CT, Ordering::Release);

    let shards = unsafe { &mut *(&raw mut SHARDS) };
    let firewall = AtomicFirewall::new(build_initial_ruleset());

    loop {
        if let Some(desc) = pool.rx_to_ct.try_pop() {
            pool.ct_processed.fetch_add(1, Ordering::Relaxed);
            if let Some(decision) = classify(pool, desc, shards, &firewall) {
                pool.ct_allowed.fetch_add(1, Ordering::Relaxed);
                while pool.ct_to_posix.try_push(decision).is_err() {
                    sys_yield();
                }
            } else {
                pool.ct_dropped.fetch_add(1, Ordering::Relaxed);
                // Only real slots can be returned to the NIC.
                if pool.slots.get(desc.slot_idx as usize).is_some() {
                    while pool.ct_free_to_nic.try_push(desc.slot_idx).is_err() {
                        sys_yield();
                    }
                }
            }
        } else {
            let flags = pool.ready_flags.load(Ordering::Acquire);
            if (flags & STAGE_NIC_DONE) != 0 && pool.rx_to_ct.is_empty() {
                break;
            }
            sys_yield();
        }
    }

    // Demonstrate lock-free atomic RuleSet snapshot hot-swap (gen 1 -> gen 2)
    let (v_before, gen_before) =
        firewall.evaluate(0x0A00_020F, 0x0A00_0202, 6, 8080, FlowState::SynRecv);
    let mut rs2 = build_initial_ruleset();
    rs2.push(FirewallRule {
        src_net: 0,
        src_mask: 0,
        dst_net: 0x0A00_0200,
        dst_mask: 0xFFFF_FF00,
        proto: 6,
        state_mask: STATE_NEW | STATE_SYN_RECV,
        dst_port_min: 8080,
        dst_port_max: 8080,
        action: Verdict::Allow,
    });
    let new_gen = firewall.publish(rs2);
    let (v_after, gen_after) =
        firewall.evaluate(0x0A00_020F, 0x0A00_0202, 6, 8080, FlowState::SynRecv);
    uprintln!(
        "[CT  R3] AtomicFirewall hot-swap gen {} -> {}: port 8080 {:?} -> {:?} (0 locks)",
        gen_before,
        new_gen,
        v_before,
        v_after
    );
    assert!(gen_after == 2 && v_before == Verdict::Drop && v_after == Verdict::Allow);

    // Live Ring 3 O(1) conntrack + atomic firewall benchmark (50,000 packets)
    const BENCH_PKTS: u64 = 50_000;
    let t0 = sys_get_ticks();
    let mut bench_allowed = 0u64;
    for i in 0..BENCH_PKTS {
        let sport = 10000 + (i as u16 & 0xFF);
        let key = FlowKey::canonical(0x0A00_020F, 0x0A00_0202, sport, 443, 6);
        let hash = key.symmetric_hash();
        let sid = (hash as usize) & (NUM_SHARDS - 1);
        let (_, st, _) = shards[sid].lookup_or_insert(sid as u8, key, hash, 6, 0x10, t0);
        let (v, _) = firewall.evaluate(0x0A00_020F, 0x0A00_0202, 6, 443, st);
        if v == Verdict::Allow {
            bench_allowed += 1;
        }
    }
    let dt = sys_get_ticks().saturating_sub(t0);
    uprintln!(
        "[CT  R3] live benchmark: {} pkts in {} cycles (~{} cycles/pkt, allowed={}, 0 locks, 0 copies)",
        BENCH_PKTS,
        dt,
        dt / BENCH_PKTS,
        bench_allowed
    );

    uprintln!(
        "[CT  R3] done: processed={} allowed={} dropped={} (0 spinlocks, 0 copies)",
        pool.ct_processed.load(Ordering::Relaxed),
        pool.ct_allowed.load(Ordering::Relaxed),
        pool.ct_dropped.load(Ordering::Relaxed)
    );
    pool.ready_flags.fetch_or(STAGE_CT_DONE, Ordering::Release);
    sys_exit(0);
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    uprintln!("[CT R3 PANIC] {}", info);
    sys_exit(1);
}
