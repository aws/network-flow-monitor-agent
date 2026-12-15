// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

use crate::events::SockCache;
use crate::events::SockOperationResult;
use crate::utils::conntrack_listener::ConntrackProvider;
use crate::utils::{Clock, ConntrackListener, SystemBootClock};
use nfm_common::SockContext;

use hashbrown::hash_map::Entry;
use hashbrown::HashMap;
use log::error;
use netlink_packet_netfilter::nfconntrack::nlas::ConnectionProperties;
use std::hash::Hash;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::rc::Rc;

// We use a ring buffer of maps to maintain NAT mappings beyond a single aggregation cycle.  This
// is because we're taking no reliance on which of our subsystems will be the first to see an event
// for a new socket: eBPF sock_ops vs netlink conntrack.
const RING_BUF_ENTRIES: usize = 3;

pub trait NatResolver {
    fn perform_aggregation_cycle(&mut self);
    fn perform_eviction(&mut self);
    fn get_beyond_nat_entry(&self, sock_context: &SockContext) -> Option<SockContext>;
    fn store_beyond_nat_entries(&self, sock_cache: &mut SockCache) -> SockOperationResult;
    fn num_entries(&self) -> usize;
    fn stats_summary(&self) -> String;
}

#[derive(Clone, Default)]
pub struct NatResolverNoOp;

impl NatResolver for NatResolverNoOp {
    fn perform_aggregation_cycle(&mut self) {}

    fn perform_eviction(&mut self) {}

    fn get_beyond_nat_entry(&self, _sock_context: &SockContext) -> Option<SockContext> {
        None
    }

    fn store_beyond_nat_entries(&self, _sock_cache: &mut SockCache) -> SockOperationResult {
        SockOperationResult::default()
    }

    fn num_entries(&self) -> usize {
        0
    }
    fn stats_summary(&self) -> String {
        String::new()
    }
}

/// The beyond-NAT tuples of one tuple's conntrack events, oldest first, each with the boot-clock
/// time (us) it was received. A client reusing a 5-tuple makes one entry per connection.
type Received = OneOrMany<(u64, Rc<ConnectionProperties>)>;
const _: () = assert!(std::mem::size_of::<Received>() == 16);

/// A key's values in insertion order. Most keys get one, which then needs no allocation; the
/// box keeps a map slot as small as one value.
#[allow(clippy::box_collection)]
enum OneOrMany<T> {
    One(T),
    Many(Box<Vec<T>>),
}

impl<T> OneOrMany<T> {
    fn as_slice(&self) -> &[T] {
        match self {
            Self::One(value) => std::slice::from_ref(value),
            Self::Many(values) => values,
        }
    }

    /// Appends `value` to the values of `key` in `map`.
    fn push<K: Eq + Hash>(map: &mut HashMap<K, Self>, key: K, value: T) {
        match map.entry(key) {
            Entry::Vacant(e) => {
                e.insert(Self::One(value));
            }
            Entry::Occupied(e) => {
                e.replace_entry_with(|_, values| match values {
                    Self::One(first) => Some(Self::Many(Box::new(vec![first, value]))),
                    Self::Many(mut all) => {
                        all.push(value);
                        Some(Self::Many(all))
                    }
                });
            }
        }
    }
}

pub struct NatResolverImpl {
    conntrack_listener: Box<dyn ConntrackProvider>,
    conntrack_ringbuf: [HashMap<Rc<ConnectionProperties>, Received>; RING_BUF_ENTRIES],
    ringbuf_index: usize,
    /// When each bucket was last cleared: the ring holds every event received since the oldest.
    cleared_us: [u64; RING_BUF_ENTRIES],
    clock: Box<dyn Clock>,
}

impl NatResolver for NatResolverImpl {
    fn num_entries(&self) -> usize {
        self.conntrack_ringbuf.iter().map(|m| m.len()).sum()
    }

    fn perform_aggregation_cycle(&mut self) {
        let new_entries = match self.conntrack_listener.get_new_entries() {
            Ok(n) => n,
            Err(error) => {
                error!(error; "Failed to retrieve conntrack changes");
                return;
            }
        };

        let now_us = self.clock.now_us();
        let entry_cache = &mut self.conntrack_ringbuf[self.ringbuf_index];
        for new_entry in new_entries.iter() {
            // For locally-initiated connections, eBPF sock_ops sees the original flow, pre-NAT.
            // For remote-initiated connections, eBPF sees the reply flow, post-NAT.  Hence, we key
            // by both sides to allow for either lookup.
            let orig_rc = Rc::new(new_entry.original);
            let reply_rc = Rc::new(new_entry.reply);
            OneOrMany::push(entry_cache, orig_rc.clone(), (now_us, reply_rc.clone()));
            OneOrMany::push(entry_cache, reply_rc, (now_us, orig_rc));
        }
    }

    fn perform_eviction(&mut self) {
        // Advance the head to where the tail currently is, then clear that slot.
        self.ringbuf_index = (self.ringbuf_index + 1) % self.conntrack_ringbuf.len();
        self.conntrack_ringbuf[self.ringbuf_index].clear();
        self.cleared_us[self.ringbuf_index] = self.clock.now_us();
    }

    // Gets a socket's properties as seen beyond NAT, meaning external to the local network
    // namespace.
    fn get_beyond_nat_entry(&self, sock_context: &SockContext) -> Option<SockContext> {
        if sock_context.is_valid() {
            let internal_info = Self::sock_context_to_egress_cxn_info(sock_context).unwrap();
            for bucket in &self.conntrack_ringbuf {
                if let Some((_, external_info)) =
                    bucket.get(&internal_info).and_then(|e| e.as_slice().last())
                {
                    return Some(Self::ingress_cxn_info_to_sock_context(
                        external_info,
                        sock_context.is_client,
                    ));
                }
            }
        }

        None
    }

    fn store_beyond_nat_entries(&self, sock_cache: &mut SockCache) -> SockOperationResult {
        let mut result = SockOperationResult::default();

        // Connect times of the client sockets per tuple: an event received after a later
        // socket on the tuple connected may be that socket's. Only sockets that connected since
        // the ring's oldest event, and since the oldest unresolved client socket, matter.
        let ring_from_us = self.cleared_us.iter().copied().min().unwrap_or(0);
        let from_us = sock_cache
            .iter_mut()
            .filter(|(_, s)| s.context_external.is_none() && s.context.is_client)
            .map(|(_, s)| s.agg_stats.stats.connect_start_us)
            .filter(|&c| c >= ring_from_us)
            .min()
            .unwrap_or(u64::MAX);
        let mut connects = HashMap::new();
        for (_key, sock_wrap) in sock_cache.iter_mut() {
            let connect_us = sock_wrap.agg_stats.stats.connect_start_us;
            if connect_us < from_us {
                continue;
            }
            if let Some(tuple) = Self::client_tuple(&sock_wrap.context, connect_us) {
                OneOrMany::push(&mut connects, tuple, connect_us);
            }
        }

        for (_key, sock_wrap) in sock_cache.iter_mut() {
            if sock_wrap.context_external.is_none() {
                let connect_us = sock_wrap.agg_stats.stats.connect_start_us;
                let entry = match Self::client_tuple(&sock_wrap.context, connect_us) {
                    // The ring may have lost the event of a socket that connected before it.
                    Some(_) if connect_us < ring_from_us => None,
                    // In `connects`: it connected at or after `from_us`.
                    Some(tuple) => {
                        let later = connects[&tuple].as_slice().iter();
                        let next = later.filter(|&&c| c > connect_us).min();
                        self.own_entry(&tuple, connect_us, next.copied().unwrap_or(u64::MAX))
                            .map(|e| Self::ingress_cxn_info_to_sock_context(&e, true))
                    }
                    None => self.get_beyond_nat_entry(&sock_wrap.context),
                };
                match entry {
                    Some(entry) => {
                        sock_wrap.context_external = Some(entry);
                        result.completed += 1;
                    }
                    _ => {
                        result.partial += 1;
                    }
                }
            }
        }

        result
    }

    fn stats_summary(&self) -> String {
        self.conntrack_listener.stats_summary()
    }
}

impl NatResolverImpl {
    pub fn initialize() -> Self {
        Self::with_parts(
            Box::new(ConntrackListener::initialize()),
            Box::new(SystemBootClock {}),
        )
    }

    fn with_parts(conntrack_listener: Box<dyn ConntrackProvider>, clock: Box<dyn Clock>) -> Self {
        let now_us = clock.now_us();
        Self {
            conntrack_listener,
            conntrack_ringbuf: std::array::from_fn(|_i| HashMap::with_capacity(4096)), // (1 + 8 + 16) * 4096 * RING_BUF_ENTRIES = ~0.3 MB upfront
            ringbuf_index: 0,
            cleared_us: [now_us; RING_BUF_ENTRIES],
            clock,
        }
    }

    /// The egress tuple of a client socket whose connect time (boot clock) is known.
    fn client_tuple(context: &SockContext, connect_us: u64) -> Option<ConnectionProperties> {
        if !context.is_client || connect_us == 0 || !context.is_valid() {
            return None;
        }
        Self::sock_context_to_egress_cxn_info(context).ok()
    }

    /// The conntrack entry a client socket's own SYN made: its SYN is sent after its connect
    /// time, so the first event of its tuple received at or after then, and before `until_us`,
    /// when a later socket on the tuple connected. None when two entries were received at that
    /// same time: no answer is better than another connection's backend.
    // shortcut: events are drained after the socket ring is read, so a later socket on the tuple
    // may not be in the cache yet; a socket with no event of its own can then take that later
    // socket's entry. Measured 0 such cases (reuse every 0.2 s, full cache, sampling 4); drain
    // before the ring read if it shows up.
    fn own_entry(
        &self,
        tuple: &ConnectionProperties,
        connect_us: u64,
        until_us: u64,
    ) -> Option<Rc<ConnectionProperties>> {
        let mut own: Option<&(u64, Rc<ConnectionProperties>)> = None;
        let mut tied = false;
        // A bucket stops receiving when the next one is cleared: skip those that stopped before
        // the connect.
        let n = self.conntrack_ringbuf.len();
        let events = (0..n)
            .filter(|&i| i == self.ringbuf_index || self.cleared_us[(i + 1) % n] >= connect_us)
            .filter_map(|i| self.conntrack_ringbuf[i].get(tuple));
        for event in events.flat_map(OneOrMany::as_slice) {
            if event.0 < connect_us || event.0 >= until_us {
                continue;
            }
            match own {
                Some(o) if event.0 > o.0 => {}
                Some(o) if event.0 == o.0 => tied |= o.1 != event.1,
                _ => (own, tied) = (Some(event), false),
            }
        }
        own.filter(|_| !tied).map(|o| o.1.clone())
    }

    /// BPF side will report ipv4 addresses as ipv6 wrapped addresses if the applications are developed in dual-stack support in mind
    /// and use wrapped format. i.e. ::ffff:192.168.1.1 rather than 192.168.1.1.
    /// But Netlink side always reports IP addresses in non-wrapped format and we store them as is.
    /// Thus stripping the pseudo ipv6 prefix in case it exists for ipv4 adresses, as this is the map query key.
    fn ipv6_to_ipaddr(addr: &[u8; 16]) -> IpAddr {
        if addr[..10] == [0; 10] && addr[10] == 0xff && addr[11] == 0xff {
            IpAddr::from(Ipv4Addr::from([addr[12], addr[13], addr[14], addr[15]]))
        } else {
            IpAddr::from(Ipv6Addr::from(*addr))
        }
    }

    fn sock_context_to_egress_cxn_info(
        sock_context: &SockContext,
    ) -> Result<ConnectionProperties, String> {
        let (local_addr, remote_addr) = match sock_context.address_family as i32 {
            libc::AF_INET => (
                IpAddr::from(Ipv4Addr::from_bits(sock_context.local_ipv4)),
                IpAddr::from(Ipv4Addr::from_bits(sock_context.remote_ipv4)),
            ),
            libc::AF_INET6 => (
                Self::ipv6_to_ipaddr(&sock_context.local_ipv6),
                Self::ipv6_to_ipaddr(&sock_context.remote_ipv6),
            ),
            _ => {
                return Err(format!(
                    "Unhandled address family: {} for sock_context={:?}",
                    sock_context.address_family, sock_context,
                ));
            }
        };
        Ok(ConnectionProperties {
            src_ip: local_addr,
            dst_ip: remote_addr,
            src_port: sock_context.local_port,
            dst_port: sock_context.remote_port,
            protocol: libc::IPPROTO_TCP.try_into().unwrap(),
        })
    }

    fn ingress_cxn_info_to_sock_context(
        cxn_info: &ConnectionProperties,
        is_client: bool,
    ) -> SockContext {
        match (cxn_info.src_ip, cxn_info.dst_ip) {
            (IpAddr::V4(src_addr), IpAddr::V4(dst_addr)) => SockContext {
                local_ipv4: dst_addr.to_bits(),
                remote_ipv4: src_addr.to_bits(),
                local_port: cxn_info.dst_port,
                remote_port: cxn_info.src_port,
                address_family: libc::AF_INET.try_into().unwrap(),
                is_client,
                ..Default::default()
            },
            (IpAddr::V6(src_addr), IpAddr::V6(dst_addr)) => SockContext {
                local_ipv6: dst_addr.octets(),
                remote_ipv6: src_addr.octets(),
                local_port: cxn_info.dst_port,
                remote_port: cxn_info.src_port,
                address_family: libc::AF_INET6.try_into().unwrap(),
                is_client,
                ..Default::default()
            },
            _ => panic!("Found NAT entry of differing IP families: {cxn_info:?}"),
        }
    }
}

#[cfg(test)]
mod test {
    use crate::events::{nat_resolver::RING_BUF_ENTRIES, SockCache, SockOperationResult};
    use crate::utils::conntrack_listener::{ConntrackEntry, ConntrackProvider};
    use crate::utils::FakeClock;
    use crate::{NatResolver, NatResolverImpl};
    use nfm_common::{SockContext, SockKey};

    use netlink_packet_netfilter::nfconntrack::nlas::ConnectionProperties;
    use std::collections::VecDeque;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::str::FromStr;

    struct ConntrackListenerSeeded {
        pub pending_replies: VecDeque<Vec<ConntrackEntry>>,
    }

    impl ConntrackProvider for ConntrackListenerSeeded {
        fn get_new_entries(&mut self) -> Result<Vec<ConntrackEntry>, String> {
            Ok(self.pending_replies.pop_front().unwrap())
        }
        fn stats_summary(&self) -> String {
            String::new()
        }
    }

    fn seeded_nat_resolver(conntrack_listener: ConntrackListenerSeeded) -> NatResolverImpl {
        NatResolverImpl::with_parts(Box::new(conntrack_listener), Box::new(FakeClock::default()))
    }

    fn cxn(src: &str, dst: &str, sport: u16, dport: u16) -> ConnectionProperties {
        ConnectionProperties {
            src_ip: IpAddr::from_str(src).unwrap(),
            dst_ip: IpAddr::from_str(dst).unwrap(),
            src_port: sport,
            dst_port: dport,
            protocol: libc::IPPROTO_TCP as u8,
        }
    }

    /// A conntrack entry of pod 10.0.0.1:40000 -> ClusterIP 172.20.0.10:80, DNAT'd to backend.
    fn reuse_entry(backend: &str) -> ConntrackEntry {
        ConntrackEntry {
            original: cxn("10.0.0.1", "172.20.0.10", 40000, 80),
            reply: cxn(backend, "10.0.0.1", 8080, 40000),
        }
    }

    fn ctx(is_client: bool) -> SockContext {
        SockContext {
            local_ipv4: Ipv4Addr::new(10, 0, 0, 1).to_bits(),
            remote_ipv4: Ipv4Addr::new(172, 20, 0, 10).to_bits(),
            local_port: 40000,
            remote_port: 80,
            address_family: libc::AF_INET.try_into().unwrap(),
            is_client,
            ..Default::default()
        }
    }

    /// A resolver that received each batch of entries at its time (us), in order.
    fn resolver_with_events(events: Vec<(u64, Vec<ConntrackEntry>)>) -> NatResolverImpl {
        let mut resolver = seeded_nat_resolver(ConntrackListenerSeeded {
            pending_replies: events.iter().map(|(_, e)| e.clone()).collect(),
        });
        for (at_us, _) in events {
            resolver.clock = Box::new(FakeClock { now_us: at_us });
            resolver.perform_aggregation_cycle();
        }
        resolver
    }

    /// Client sockets on the same tuple, one per connect time (us), keyed by their index.
    fn clients(connects: &[u64]) -> SockCache {
        let mut cache = SockCache::new();
        for (key, connect_us) in connects.iter().enumerate() {
            cache.add_context(key as SockKey, ctx(true), *connect_us);
        }
        for (key, sock) in cache.iter_mut() {
            sock.agg_stats.stats.connect_start_us = connects[*key as usize];
        }
        cache
    }

    fn backend(cache: &SockCache, key: SockKey) -> Option<Ipv4Addr> {
        let ext = cache.get(&key).unwrap().context_external?;
        Some(Ipv4Addr::from_bits(ext.remote_ipv4))
    }

    #[test]
    fn test_reused_tuple_takes_its_own_entry() {
        // Three connections on one tuple, 200 ms apart, each DNAT'd to another backend. The
        // first connected before the agent kept anything; its entry was received at 1.0 s.
        let mut resolver = resolver_with_events(vec![
            (1_000_000, vec![reuse_entry("10.0.9.1")]),
            (1_250_000, vec![reuse_entry("10.0.9.2")]),
            (1_450_000, vec![reuse_entry("10.0.9.3")]),
        ]);
        resolver.clock = Box::new(FakeClock { now_us: 1_500_000 });
        let mut cache = clients(&[1_200_000, 1_400_000]);
        assert_eq!(resolver.store_beyond_nat_entries(&mut cache).completed, 2);
        assert_eq!(backend(&cache, 0), Some(Ipv4Addr::new(10, 0, 9, 2)));
        assert_eq!(backend(&cache, 1), Some(Ipv4Addr::new(10, 0, 9, 3)));
    }

    #[test]
    fn test_socket_without_its_own_entry_takes_no_other() {
        // The socket that connected at 1.2 s has no event of its own (lost, or it rode the
        // tuple's existing entry): neither the earlier entry nor the next socket's is its own.
        let resolver = resolver_with_events(vec![
            (1_000_000, vec![reuse_entry("10.0.9.1")]),
            (1_450_000, vec![reuse_entry("10.0.9.3")]),
        ]);
        let mut cache = clients(&[1_200_000, 1_400_000]);
        assert_eq!(resolver.store_beyond_nat_entries(&mut cache).partial, 1);
        assert_eq!(backend(&cache, 0), None);
        assert_eq!(backend(&cache, 1), Some(Ipv4Addr::new(10, 0, 9, 3)));

        // Not yet received: undecided, then its own entry once it arrives.
        let mut resolver = resolver_with_events(vec![(1_000_000, vec![reuse_entry("10.0.9.1")])]);
        let mut cache = clients(&[1_200_000]);
        assert_eq!(resolver.store_beyond_nat_entries(&mut cache).partial, 1);
        resolver.conntrack_listener = Box::new(ConntrackListenerSeeded {
            pending_replies: VecDeque::from([vec![reuse_entry("10.0.9.2")]]),
        });
        resolver.clock = Box::new(FakeClock { now_us: 1_300_000 });
        resolver.perform_aggregation_cycle();
        assert_eq!(resolver.store_beyond_nat_entries(&mut cache).completed, 1);
        assert_eq!(backend(&cache, 0), Some(Ipv4Addr::new(10, 0, 9, 2)));
    }

    #[test]
    fn test_own_entry_in_older_bucket_and_resolved_later_socket() {
        // Its event is in the previous bucket once the ring advanced at 1.5 s.
        let mut resolver = resolver_with_events(vec![(1_300_000, vec![reuse_entry("10.0.9.2")])]);
        resolver.clock = Box::new(FakeClock { now_us: 1_500_000 });
        resolver.perform_eviction();
        let mut cache = clients(&[1_200_000]);
        assert_eq!(resolver.store_beyond_nat_entries(&mut cache).completed, 1);
        assert_eq!(backend(&cache, 0), Some(Ipv4Addr::new(10, 0, 9, 2)));

        // A later socket resolved in an earlier cycle still bounds one with no event of its own.
        let resolver = resolver_with_events(vec![(1_450_000, vec![reuse_entry("10.0.9.3")])]);
        let mut cache = clients(&[1_400_000]);
        assert_eq!(resolver.store_beyond_nat_entries(&mut cache).completed, 1);
        cache.add_context(1, ctx(true), 1_200_000);
        for (_, sock) in cache.iter_mut().filter(|(key, _)| **key == 1) {
            sock.agg_stats.stats.connect_start_us = 1_200_000;
        }
        assert_eq!(resolver.store_beyond_nat_entries(&mut cache).partial, 1);
        assert_eq!(backend(&cache, 1), None);
    }

    #[test]
    fn test_first_of_three_unresolved_sockets_is_bounded_by_the_second() {
        // The first has no event of its own: the second socket's connect time bounds it, not
        // only the latest socket's.
        let resolver = resolver_with_events(vec![
            (1_450_000, vec![reuse_entry("10.0.9.2")]),
            (1_650_000, vec![reuse_entry("10.0.9.3")]),
        ]);
        let mut cache = clients(&[1_200_000, 1_400_000, 1_600_000]);
        assert_eq!(resolver.store_beyond_nat_entries(&mut cache).completed, 2);
        assert_eq!(backend(&cache, 0), None);
        assert_eq!(backend(&cache, 1), Some(Ipv4Addr::new(10, 0, 9, 2)));
        assert_eq!(backend(&cache, 2), Some(Ipv4Addr::new(10, 0, 9, 3)));
    }

    #[test]
    fn test_two_entries_received_together_are_not_guessed() {
        let resolver = resolver_with_events(vec![(
            1_300_000,
            vec![reuse_entry("10.0.9.2"), reuse_entry("10.0.9.3")],
        )]);
        let mut cache = clients(&[1_200_000]);
        assert_eq!(resolver.store_beyond_nat_entries(&mut cache).partial, 1);
        assert_eq!(backend(&cache, 0), None);
    }

    #[test]
    fn test_socket_older_than_the_ring_is_not_reversed() {
        // Buckets cleared at 2, 3 and 4 s: events before 2 s are gone, the socket's own may be.
        let mut resolver = resolver_with_events(vec![]);
        for t in [2_000_000, 3_000_000, 4_000_000] {
            resolver.clock = Box::new(FakeClock { now_us: t });
            resolver.perform_eviction();
        }
        resolver.conntrack_listener = Box::new(ConntrackListenerSeeded {
            pending_replies: VecDeque::from([vec![reuse_entry("10.0.9.3")]]),
        });
        resolver.perform_aggregation_cycle();
        let mut cache = clients(&[1_900_000]);
        assert_eq!(resolver.store_beyond_nat_entries(&mut cache).partial, 1);
        let mut cache = clients(&[2_000_000]);
        assert_eq!(resolver.store_beyond_nat_entries(&mut cache).completed, 1);
    }

    #[test]
    fn test_server_and_unknown_connect_time_sockets_keep_the_latest_entry() {
        // As before this change: no connect time to match by, the bucket's latest entry.
        let resolver = resolver_with_events(vec![(
            1_000_000,
            vec![reuse_entry("10.0.9.1"), reuse_entry("10.0.9.2")],
        )]);
        let mut cache = clients(&[0]);
        assert_eq!(resolver.store_beyond_nat_entries(&mut cache).completed, 1);
        assert_eq!(backend(&cache, 0), Some(Ipv4Addr::new(10, 0, 9, 2)));

        // A server socket on the backend side looks up the entry's reply tuple.
        let server = SockContext {
            local_ipv4: Ipv4Addr::new(10, 0, 9, 2).to_bits(),
            remote_ipv4: Ipv4Addr::new(10, 0, 0, 1).to_bits(),
            local_port: 8080,
            remote_port: 40000,
            address_family: libc::AF_INET.try_into().unwrap(),
            is_client: false,
            ..Default::default()
        };
        let ext = resolver.get_beyond_nat_entry(&server).unwrap();
        assert_eq!(
            Ipv4Addr::from_bits(ext.remote_ipv4),
            Ipv4Addr::new(10, 0, 0, 1)
        );
        assert_eq!(
            Ipv4Addr::from_bits(ext.local_ipv4),
            Ipv4Addr::new(172, 20, 0, 10)
        );
    }

    #[test]
    fn test_nat_resolver_aggregation() {
        // Mirror reflection means NAT was not applied.
        let ct_entry = ConntrackEntry {
            original: ConnectionProperties {
                src_ip: IpAddr::from_str("1.2.3.4").unwrap(),
                dst_ip: IpAddr::from_str("5.6.7.8").unwrap(),
                src_port: 1234,
                dst_port: 5678,
                protocol: libc::IPPROTO_TCP as u8,
            },
            reply: ConnectionProperties {
                src_ip: IpAddr::from_str("9.10.11.12").unwrap(),
                dst_ip: IpAddr::from_str("1.2.3.4").unwrap(),
                src_port: 9876,
                dst_port: 1234,
                protocol: libc::IPPROTO_TCP as u8,
            },
        };

        let conntrack_listener = ConntrackListenerSeeded {
            pending_replies: VecDeque::from([vec![ct_entry]]),
        };
        let mut nat_resolver = seeded_nat_resolver(conntrack_listener);

        // Expect a cache entry for each direction.
        // Each entry from conntrack listener fed to resolver is now always a NATed one
        nat_resolver.perform_aggregation_cycle();
        assert_eq!(nat_resolver.num_entries(), 2);

        // Now try NAT resolution.
        let sock_ctx = SockContext {
            local_ipv4: Ipv4Addr::from_str("1.2.3.4").unwrap().to_bits(),
            remote_ipv4: Ipv4Addr::from_str("5.6.7.8").unwrap().to_bits(),
            local_ipv6: [0; 16],
            remote_ipv6: [0; 16],
            local_port: 1234,
            remote_port: 5678,
            address_family: libc::AF_INET.try_into().unwrap(),
            is_client: true,
            ..Default::default()
        };
        let actual_natd_ctx = nat_resolver.get_beyond_nat_entry(&sock_ctx).unwrap();
        let expected_natd_ctx = SockContext {
            local_ipv4: Ipv4Addr::from_str("1.2.3.4").unwrap().to_bits(),
            remote_ipv4: Ipv4Addr::from_str("9.10.11.12").unwrap().to_bits(),
            local_ipv6: [0; 16],
            remote_ipv6: [0; 16],
            local_port: 1234,
            remote_port: 9876,
            address_family: libc::AF_INET.try_into().unwrap(),
            is_client: true,
            ..Default::default()
        };
        assert_eq!(actual_natd_ctx, expected_natd_ctx);

        // Test the resolver updating the sock cache.
        let mut sock_cache = SockCache::new();
        let sock_key: SockKey = 1979;
        let now_us = 1997;
        sock_cache.add_context(sock_key, sock_ctx, now_us);
        let store_result = nat_resolver.store_beyond_nat_entries(&mut sock_cache);
        assert_eq!(
            store_result,
            SockOperationResult {
                completed: 1,
                partial: 0,
                failed: 0,
            }
        );
        assert_eq!(
            sock_cache.get(&sock_key).unwrap().context_external.unwrap(),
            expected_natd_ctx
        );

        // After evicting everything, there's nothing more to resolve.
        for _ in 0..RING_BUF_ENTRIES {
            nat_resolver.perform_eviction();
        }
        assert!(nat_resolver.get_beyond_nat_entry(&sock_ctx).is_none());
    }

    #[test]
    fn test_sock_context_to_egress_cxn_info_ipv4() {
        let ctx = SockContext {
            local_ipv4: Ipv4Addr::from_str("1.2.3.4").unwrap().to_bits(),
            remote_ipv4: Ipv4Addr::from_str("5.6.7.8").unwrap().to_bits(),
            local_ipv6: [0; 16],
            remote_ipv6: [0; 16],
            local_port: 99,
            remote_port: 100,
            address_family: libc::AF_INET.try_into().unwrap(),
            is_client: true,
            ..Default::default()
        };
        let expected_cxn_info = ConnectionProperties {
            src_ip: IpAddr::from_str("1.2.3.4").unwrap(),
            dst_ip: IpAddr::from_str("5.6.7.8").unwrap(),
            src_port: 99,
            dst_port: 100,
            protocol: libc::IPPROTO_TCP.try_into().unwrap(),
        };
        let actual_cxn_info = NatResolverImpl::sock_context_to_egress_cxn_info(&ctx).unwrap();
        assert_eq!(actual_cxn_info, expected_cxn_info);
    }

    #[test]
    fn test_sock_context_to_egress_cxn_info_ipv6() {
        let ctx = SockContext {
            local_ipv4: 0,
            remote_ipv4: 0,
            local_ipv6: Ipv6Addr::from_str("fe80::1979:4bff:febb:da61")
                .unwrap()
                .octets(),
            remote_ipv6: Ipv6Addr::from_str("fe80:2160::1997:4bff:febb:da61")
                .unwrap()
                .octets(),
            local_port: 99,
            remote_port: 100,
            address_family: libc::AF_INET6.try_into().unwrap(),
            is_client: true,
            ..Default::default()
        };
        let expected_cxn_info = ConnectionProperties {
            src_ip: IpAddr::from_str("fe80::1979:4bff:febb:da61").unwrap(),
            dst_ip: IpAddr::from_str("fe80:2160::1997:4bff:febb:da61").unwrap(),
            src_port: 99,
            dst_port: 100,
            protocol: libc::IPPROTO_TCP.try_into().unwrap(),
        };
        let actual_cxn_info = NatResolverImpl::sock_context_to_egress_cxn_info(&ctx).unwrap();
        assert_eq!(actual_cxn_info, expected_cxn_info);
    }

    #[test]
    fn test_sock_context_to_egress_cxn_info_pseudo_ipv6() {
        let ctx = SockContext {
            local_ipv4: 0,
            remote_ipv4: 0,
            local_ipv6: Ipv6Addr::from_str("::ffff:1.2.3.4").unwrap().octets(),
            remote_ipv6: Ipv6Addr::from_str("::ffff:1.2.3.5").unwrap().octets(),
            local_port: 99,
            remote_port: 100,
            address_family: libc::AF_INET6.try_into().unwrap(),
            is_client: true,
            ..Default::default()
        };
        let expected_cxn_info = ConnectionProperties {
            src_ip: IpAddr::from_str("1.2.3.4").unwrap(),
            dst_ip: IpAddr::from_str("1.2.3.5").unwrap(),
            src_port: 99,
            dst_port: 100,
            protocol: libc::IPPROTO_TCP.try_into().unwrap(),
        };
        let actual_cxn_info = NatResolverImpl::sock_context_to_egress_cxn_info(&ctx).unwrap();
        assert_eq!(actual_cxn_info, expected_cxn_info);
    }

    #[test]
    fn test_ingress_cxn_info_tp_sock_context_ipv4() {
        let cxn_info = ConnectionProperties {
            src_ip: IpAddr::from_str("1.2.3.4").unwrap(),
            dst_ip: IpAddr::from_str("5.6.7.8").unwrap(),
            src_port: 99,
            dst_port: 100,
            protocol: libc::IPPROTO_TCP.try_into().unwrap(),
        };
        let is_client = true;
        let expected_ctx = SockContext {
            local_ipv4: Ipv4Addr::from_str("5.6.7.8").unwrap().to_bits(),
            remote_ipv4: Ipv4Addr::from_str("1.2.3.4").unwrap().to_bits(),
            local_ipv6: [0; 16],
            remote_ipv6: [0; 16],
            local_port: 100,
            remote_port: 99,
            address_family: libc::AF_INET.try_into().unwrap(),
            is_client,
            ..Default::default()
        };
        let actual_ctx = NatResolverImpl::ingress_cxn_info_to_sock_context(&cxn_info, is_client);
        assert_eq!(actual_ctx, expected_ctx);
    }

    #[test]
    fn test_ingress_cxn_info_tp_sock_context_ipv6() {
        let cxn_info = ConnectionProperties {
            src_ip: IpAddr::from_str("fe80::1979:4bff:febb:da61").unwrap(),
            dst_ip: IpAddr::from_str("fe80:2160::1997:4bff:febb:da61").unwrap(),
            src_port: 99,
            dst_port: 100,
            protocol: libc::IPPROTO_TCP.try_into().unwrap(),
        };
        let is_client = true;
        let expected_ctx = SockContext {
            local_ipv4: 0,
            remote_ipv4: 0,
            local_ipv6: Ipv6Addr::from_str("fe80:2160::1997:4bff:febb:da61")
                .unwrap()
                .octets(),
            remote_ipv6: Ipv6Addr::from_str("fe80::1979:4bff:febb:da61")
                .unwrap()
                .octets(),
            local_port: 100,
            remote_port: 99,
            address_family: libc::AF_INET6.try_into().unwrap(),
            is_client,
            ..Default::default()
        };
        let actual_ctx = NatResolverImpl::ingress_cxn_info_to_sock_context(&cxn_info, is_client);
        assert_eq!(actual_ctx, expected_ctx);
    }
}
