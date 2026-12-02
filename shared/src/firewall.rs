use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use crate::packet::{FlowKey, FlowState, Verdict};

pub const SHARD_BUCKETS: usize = 256; // Power-of-2 O(1) open-addressed table per shard
pub const SHARD_MASK: usize = SHARD_BUCKETS - 1;
pub const MAX_RULES: usize = 16;
pub const FLOW_TIMEOUT_TICKS: u64 = 10_000_000_000;

pub const STATE_NEW: u8 = 1 << 0;
pub const STATE_SYN_RECV: u8 = 1 << 1;
pub const STATE_ESTABLISHED: u8 = 1 << 2;
pub const STATE_CLOSING: u8 = 1 << 3;
pub const STATE_ANY: u8 = 0xFF;

#[derive(Copy, Clone)]
pub struct FlowEntry {
    pub occupied: bool,
    pub hash: u32,
    pub flow_id: u32,
    pub key: FlowKey,
    pub state: FlowState,
    pub packets: u32,
    pub last_seen: u64,
}

impl FlowEntry {
    pub const fn empty() -> Self {
        Self {
            occupied: false,
            hash: 0,
            flow_id: 0,
            key: FlowKey {
                ip_a: 0,
                ip_b: 0,
                port_a: 0,
                port_b: 0,
                proto: 0,
                _pad: [0; 3],
            },
            state: FlowState::New,
            packets: 0,
            last_seen: 0,
        }
    }
}

/// Strictly monotonic state transitions along the flow DAG.
#[inline]
pub fn advance_state(cur: FlowState, proto: u8, tcp_flags: u8) -> FlowState {
    if proto == 6 {
        let syn = (tcp_flags & 0x02) != 0;
        let ack = (tcp_flags & 0x10) != 0;
        let fin_rst = (tcp_flags & 0x05) != 0;
        match cur {
            FlowState::New if syn && !ack => FlowState::SynRecv,
            FlowState::SynRecv if ack => FlowState::Established,
            FlowState::Established if fin_rst => FlowState::Closing,
            other => other,
        }
    } else {
        cur
    }
}

/// Single-writer O(1) open-addressed flow shard: zero spinlocks, zero cross-core contention.
pub struct ConntrackShard {
    next_local_id: u32,
    pub active_flows: usize,
    entries: [FlowEntry; SHARD_BUCKETS],
}

impl ConntrackShard {
    pub const fn new() -> Self {
        Self {
            next_local_id: 1,
            active_flows: 0,
            entries: [FlowEntry::empty(); SHARD_BUCKETS],
        }
    }

    #[inline]
    pub fn lookup_or_insert(
        &mut self,
        shard_id: u8,
        key: FlowKey,
        hash: u32,
        proto: u8,
        tcp_flags: u8,
        now: u64,
    ) -> (u32, FlowState, u32) {
        let (flow, _) = self.track(shard_id, key, hash, proto, tcp_flags, now, |_| {
            (Verdict::Allow, 0)
        });
        flow
    }

    /// Evaluate the candidate transition before committing it. Denied packets cannot
    /// create a flow, refresh its lifetime, or advance its state.
    pub fn track(
        &mut self,
        shard_id: u8,
        key: FlowKey,
        hash: u32,
        proto: u8,
        tcp_flags: u8,
        now: u64,
        evaluate: impl FnOnce(FlowState) -> (Verdict, u64),
    ) -> ((u32, FlowState, u32), (Verdict, u64)) {
        let start = (hash as usize) & SHARD_MASK;
        let mut first_free: Option<usize> = None;

        for probe in 0..SHARD_BUCKETS {
            let idx = (start + probe) & SHARD_MASK;
            let e = &mut self.entries[idx];
            if e.occupied && now.saturating_sub(e.last_seen) > FLOW_TIMEOUT_TICKS {
                e.state = FlowState::Expired;
                e.occupied = false;
                self.active_flows -= 1;
            }
            if !e.occupied {
                first_free.get_or_insert(idx);
                // A previously occupied bucket can have live collisions beyond it.
                if e.state != FlowState::Expired {
                    break;
                }
            } else if e.hash == hash && e.key == key {
                let candidate = if proto == 17 {
                    FlowState::Established
                } else {
                    advance_state(e.state, proto, tcp_flags)
                };
                let decision = evaluate(candidate);
                if decision.0 == Verdict::Allow {
                    e.packets = e.packets.saturating_add(1);
                    e.last_seen = now;
                    e.state = candidate;
                }
                return ((e.flow_id, e.state, e.packets), decision);
            }
        }

        // Reuse the first free bucket, or evict the start bucket if every entry is live.
        let init_state = advance_state(FlowState::New, proto, tcp_flags);
        let decision = evaluate(init_state);
        if decision.0 == Verdict::Drop {
            return ((0, init_state, 0), decision);
        }
        let target = first_free.unwrap_or(start);
        self.active_flows += usize::from(first_free.is_some());
        let flow_id = ((shard_id as u32) << 16) | self.next_local_id;
        self.next_local_id += 1;
        self.entries[target] = FlowEntry {
            occupied: true,
            hash,
            flow_id,
            key,
            state: init_state,
            packets: 1,
            last_seen: now,
        };
        ((flow_id, init_state, 1), decision)
    }
}

/// Compiled declarative firewall rule (evaluated top-to-bottom, default-deny).
#[repr(C)]
#[derive(Copy, Clone)]
pub struct FirewallRule {
    pub src_net: u32,
    pub src_mask: u32,
    pub dst_net: u32,
    pub dst_mask: u32,
    pub proto: u8,         // 0 = any, 6 = TCP, 17 = UDP, 1 = ICMP
    pub state_mask: u8,    // bitmask of STATE_*
    pub dst_port_min: u16, // inclusive
    pub dst_port_max: u16, // inclusive
    pub action: Verdict,
}

impl FirewallRule {
    pub const fn empty() -> Self {
        Self {
            src_net: 0,
            src_mask: 0,
            dst_net: 0,
            dst_mask: 0,
            proto: 0,
            state_mask: 0,
            dst_port_min: 0,
            dst_port_max: 0,
            action: Verdict::Drop,
        }
    }

    #[inline]
    pub fn matches(
        &self,
        src_ip: u32,
        dst_ip: u32,
        proto: u8,
        dst_port: u16,
        state: FlowState,
    ) -> bool {
        if self.proto != 0 && self.proto != proto {
            return false;
        }
        if (src_ip & self.src_mask) != (self.src_net & self.src_mask) {
            return false;
        }
        if (dst_ip & self.dst_mask) != (self.dst_net & self.dst_mask) {
            return false;
        }
        if dst_port < self.dst_port_min || dst_port > self.dst_port_max {
            return false;
        }
        let sbit = 1u8 << (state as u8);
        (self.state_mask & sbit) != 0
    }
}

/// Immutable compiled ruleset snapshot (default-deny if no rule matches).
#[derive(Copy, Clone)]
pub struct RuleSet {
    pub generation: u64,
    pub len: usize,
    pub rules: [FirewallRule; MAX_RULES],
}

impl RuleSet {
    pub const fn empty(generation: u64) -> Self {
        Self {
            generation,
            len: 0,
            rules: [FirewallRule::empty(); MAX_RULES],
        }
    }

    pub fn push(&mut self, rule: FirewallRule) -> bool {
        if self.len >= MAX_RULES {
            return false;
        }
        self.rules[self.len] = rule;
        self.len += 1;
        true
    }

    #[inline]
    pub fn evaluate(
        &self,
        src_ip: u32,
        dst_ip: u32,
        proto: u8,
        dst_port: u16,
        state: FlowState,
    ) -> Verdict {
        for rule in self.rules.iter().take(self.len) {
            if rule.matches(src_ip, dst_ip, proto, dst_port, state) {
                return rule.action;
            }
        }
        Verdict::Drop // default-deny
    }
}

/// Two reusable snapshots. A publisher may reuse a slot after its readers finish.
/// Publication tickets order concurrent writers; readers never wait for a writer to finish.
pub struct AtomicFirewall {
    generation: AtomicU64,
    next_ticket: AtomicU64,
    readers: [AtomicUsize; 2],
    slots: [UnsafeCell<RuleSet>; 2],
}

// Only the serving publisher writes, and only to an inactive, unpinned slot.
unsafe impl Sync for AtomicFirewall {}

struct FirewallSnapshot<'a> {
    rules: &'a RuleSet,
    readers: &'a AtomicUsize,
}

impl Drop for FirewallSnapshot<'_> {
    fn drop(&mut self) {
        self.readers.fetch_sub(1, Ordering::SeqCst);
    }
}

impl AtomicFirewall {
    pub const fn new(initial: RuleSet) -> Self {
        Self {
            generation: AtomicU64::new(initial.generation),
            next_ticket: AtomicU64::new(initial.generation),
            readers: [AtomicUsize::new(0), AtomicUsize::new(0)],
            slots: [UnsafeCell::new(initial), UnsafeCell::new(initial)],
        }
    }

    pub fn publish(&self, mut next: RuleSet) -> u64 {
        let ticket = self.next_ticket.fetch_add(1, Ordering::Relaxed);
        while self.generation.load(Ordering::SeqCst) != ticket {
            core::hint::spin_loop();
        }
        next.generation = ticket.wrapping_add(1);
        let idx = next.generation as usize & 1;
        while self.readers[idx].load(Ordering::SeqCst) != 0 {
            core::hint::spin_loop();
        }
        unsafe { *self.slots[idx].get() = next };
        self.generation.store(next.generation, Ordering::SeqCst);
        next.generation
    }

    #[inline]
    pub fn evaluate(
        &self,
        src_ip: u32,
        dst_ip: u32,
        proto: u8,
        dst_port: u16,
        state: FlowState,
    ) -> (Verdict, u64) {
        let snapshot = self.snapshot();
        let rules = snapshot.rules;
        (
            rules.evaluate(src_ip, dst_ip, proto, dst_port, state),
            rules.generation,
        )
    }

    fn snapshot(&self) -> FirewallSnapshot<'_> {
        loop {
            let generation = self.generation();
            let idx = generation as usize & 1;
            self.readers[idx].fetch_add(1, Ordering::SeqCst);
            // The pin and recheck must be ordered against both publication and the
            // next writer's reader-count check before taking a Rust reference.
            if self.generation() == generation {
                return FirewallSnapshot {
                    rules: unsafe { &*self.slots[idx].get() },
                    readers: &self.readers[idx],
                };
            }
            self.readers[idx].fetch_sub(1, Ordering::SeqCst);
        }
    }

    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::SeqCst)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sequential_client_ports_spread_across_buckets_in_both_address_orders() {
        for (client, server) in [(0x0a00_0202, 0x0a00_020f), (0x0a00_020f, 0x0a00_0202)] {
            let mut buckets = [false; SHARD_BUCKETS];
            for port in 10000..10000 + SHARD_BUCKETS as u16 {
                let key = FlowKey::canonical(client, server, port, 443, 6);
                let reverse = FlowKey::canonical(server, client, 443, port, 6);
                assert_eq!(key, reverse);
                buckets[key.symmetric_hash() as usize & SHARD_MASK] = true;
            }
            assert!(buckets.iter().all(|used| *used));
        }
    }

    #[test]
    fn open_addressed_shard_o1_lookup_and_collision() {
        let mut shard = ConntrackShard::new();
        for i in 0..100u16 {
            let key = FlowKey::canonical(0x0A00_020F, 0x0A00_0202, 10000 + i, 80, 6);
            let h = key.symmetric_hash();
            let (id1, st1, p1) = shard.lookup_or_insert(1, key, h, 6, 0x02, 100);
            assert_eq!(st1, FlowState::SynRecv);
            assert_eq!(p1, 1);
            let (id2, st2, p2) = shard.lookup_or_insert(1, key, h, 6, 0x12, 200);
            assert_eq!(id1, id2);
            assert_eq!(st2, FlowState::Established);
            assert_eq!(p2, 2);
        }
        assert_eq!(shard.active_flows, 100);
    }

    #[test]
    fn live_collision_survives_expiry_of_preceding_entry() {
        let mut shard = ConntrackShard::new();
        let first = FlowKey::canonical(1, 2, 100, 80, 6);
        let second = FlowKey::canonical(1, 2, 101, 80, 6);
        let hash = SHARD_MASK as u32;
        shard.lookup_or_insert(0, first, hash, 6, 2, 0);
        let (id, _, _) = shard.lookup_or_insert(0, second, hash, 6, 2, 1);
        let now = FLOW_TIMEOUT_TICKS + 1;
        for packets in 2..=3 {
            let (found, _, count) = shard.lookup_or_insert(0, second, hash, 6, 2, now);
            assert_eq!((found, count), (id, packets));
            assert_eq!(shard.active_flows, 1);
        }
    }

    #[test]
    fn only_admitted_packets_change_tracking_state() {
        let mut shard = ConntrackShard::new();
        let key = FlowKey::canonical(1, 2, 100, 53, 17);
        let hash = key.symmetric_hash();
        let deny = |_| (Verdict::Drop, 1);
        let allow = |_| (Verdict::Allow, 2);
        let (flow, _) = shard.track(0, key, hash, 17, 0, 0, deny);
        assert_eq!(flow, (0, FlowState::New, 0));
        assert_eq!(shard.active_flows, 0);
        let (first, _) = shard.track(0, key, hash, 17, 0, 1, allow);
        let (dropped, _) = shard.track(0, key, hash, 17, 0, 2, deny);
        assert_eq!(first, dropped);
        let (reply, _) = shard.track(0, key, hash, 17, 0, 3, allow);
        assert_eq!(reply, (first.0, FlowState::Established, 2));
        assert_eq!(advance_state(FlowState::New, 6, 0x10), FlowState::New);
    }

    #[test]
    fn full_shard_reuses_expired_bucket_before_evicting_live_flow() {
        let mut shard = ConntrackShard::new();
        let key = |port| FlowKey::canonical(1, 2, port, 80, 6);
        let (first, _, _) = shard.lookup_or_insert(0, key(0), 0, 6, 2, 1);
        for port in 1..SHARD_BUCKETS as u16 {
            shard.lookup_or_insert(0, key(port), 0, 6, 2, 0);
        }
        let now = FLOW_TIMEOUT_TICKS + 1;
        shard.lookup_or_insert(0, key(300), 0, 6, 2, now);
        assert_eq!(shard.active_flows, 2);
        assert_eq!(shard.lookup_or_insert(0, key(0), 0, 6, 2, now).0, first);
    }

    #[test]
    fn reader_can_finish_on_old_generation_while_next_generation_is_live() {
        extern crate std;
        use std::thread;

        let fw = AtomicFirewall::new(RuleSet::empty(0));
        let held = fw.snapshot();
        assert_eq!(fw.publish(RuleSet::empty(0)), 1);
        thread::scope(|scope| {
            let reuse = scope.spawn(|| fw.publish(RuleSet::empty(0)));
            while fw.next_ticket.load(Ordering::Relaxed) != 2 {
                thread::yield_now();
            }
            assert_eq!(fw.generation(), 1);
            assert_eq!(held.rules.generation, 0);
            drop(held);
            assert_eq!(reuse.join().unwrap(), 2);
        });
    }

    #[test]
    fn concurrent_publishers_issue_distinct_generations() {
        extern crate std;
        use std::sync::Barrier;
        use std::thread;

        let fw = AtomicFirewall::new(RuleSet::empty(0));
        let start = Barrier::new(3);
        thread::scope(|scope| {
            let publish = || {
                start.wait();
                fw.publish(RuleSet::empty(0))
            };
            let first = scope.spawn(publish);
            let second = scope.spawn(publish);
            start.wait();
            let mut generations = [first.join().unwrap(), second.join().unwrap()];
            generations.sort_unstable();
            assert_eq!(generations, [1, 2]);
        });
        assert_eq!(fw.generation(), 2);
    }

    #[test]
    fn atomic_firewall_hotswap_and_default_deny() {
        let mut v1 = RuleSet::empty(1);
        // 1. Drop Telnet :23
        v1.push(FirewallRule {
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
        // 2. Allow HTTP :80
        v1.push(FirewallRule {
            src_net: 0,
            src_mask: 0,
            dst_net: 0,
            dst_mask: 0,
            proto: 6,
            state_mask: STATE_ANY,
            dst_port_min: 80,
            dst_port_max: 80,
            action: Verdict::Allow,
        });

        let fw = AtomicFirewall::new(v1);
        assert_eq!(fw.evaluate(0x0A00020F, 0x0A000202, 6, 80, FlowState::SynRecv), (Verdict::Allow, 1));
        assert_eq!(fw.evaluate(0x0A00020F, 0x0A000202, 6, 23, FlowState::SynRecv), (Verdict::Drop, 1));
        // Default deny for port 8080
        assert_eq!(fw.evaluate(0x0A00020F, 0x0A000202, 6, 8080, FlowState::SynRecv), (Verdict::Drop, 1));

        // Atomic hot-swap to gen 2 that allows 8080
        let mut v2 = v1;
        v2.push(FirewallRule {
            src_net: 0,
            src_mask: 0,
            dst_net: 0,
            dst_mask: 0,
            proto: 6,
            state_mask: STATE_ANY,
            dst_port_min: 8080,
            dst_port_max: 8080,
            action: Verdict::Allow,
        });
        let gen = fw.publish(v2);
        assert_eq!(gen, 2);
        assert_eq!(fw.evaluate(0x0A00020F, 0x0A000202, 6, 8080, FlowState::SynRecv), (Verdict::Allow, 2));
    }
}
