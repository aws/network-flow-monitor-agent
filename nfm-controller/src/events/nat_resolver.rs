// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

use crate::events::SockCache;
use crate::events::SockOperationResult;
use crate::utils::conntrack_listener::ConntrackProvider;
use crate::utils::conntrack_query::{
    lookup_either_direction, ConntrackLookup, ConntrackLookupThread, Outcome, MAX_LOOKUPS,
};
use crate::utils::{Clock, ConntrackListener, SystemBootClock};
use nfm_common::network::SockStateFlags;
use nfm_common::{SockContext, SockKey};

use hashbrown::HashMap;
use log::error;
use netlink_packet_netfilter::nfconntrack::nlas::ConnectionProperties;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::rc::Rc;

// We use a ring buffer of maps to maintain NAT mappings beyond a single aggregation cycle.  This
// is because we're taking no reliance on which of our subsystems will be the first to see an event
// for a new socket: eBPF sock_ops vs netlink conntrack.
const RING_BUF_ENTRIES: usize = 3;

/// How long a destination (ClusterIP:port and the like) stays known as NAT'd after its last event.
const NAT_DESTINATION_TTL_US: u64 = 600_000_000;
/// Bound on the destinations kept; past it, new ones are not added until old ones expire.
// shortcut: a host DNATing to more distinct endpoints than this loses the lookup for the rest;
// raise or switch to an LRU if that shows up.
const NAT_DESTINATIONS_MAX: usize = 65_536;

/// A socket's own conntrack entry is created by its SYN, after the socket's connect time (BPF
/// stamp, same boot clock), and received at the next drain of the netlink socket (every 100 ms;
/// 214 ms worst measured). Events received in this window around a socket are its candidates.
const EVENT_EARLY_US: u64 = 1_000;
const EVENT_LAG_US: u64 = 250_000;
/// A server socket is reported when its handshake completes, after the SYN made the entry.
const SERVER_SYN_WINDOW_US: u64 = 1_000_000;
/// Sockets that connected this recently are checked for reusing a closed socket's tuple.
const RECENT_CONNECT_US: u64 = 5_000_000;

/// The events of one tuple in one ring bucket: the first and the last (with their receive
/// times) and how many. Two events in one socket's window mean its tuple was reused, and the
/// socket is not reversed rather than reversed to a guess.
struct Seen {
    first_us: u64,
    first: Rc<ConnectionProperties>,
    last_us: u64,
    last: Rc<ConnectionProperties>,
    count: u32,
}

impl Seen {
    fn new(at_us: u64, value: &Rc<ConnectionProperties>) -> Self {
        Seen {
            first_us: at_us,
            first: value.clone(),
            last_us: at_us,
            last: value.clone(),
            count: 1,
        }
    }

    fn push(&mut self, at_us: u64, value: &Rc<ConnectionProperties>) {
        self.last_us = at_us;
        self.last = value.clone();
        self.count = self.count.saturating_add(1);
    }

    /// Events in [from, to]: their number (2 meaning "two or more") and the one if exactly one.
    fn in_window(&self, from: u64, to: u64) -> (u32, Option<(u64, Rc<ConnectionProperties>)>) {
        let first_in = (from..=to).contains(&self.first_us);
        let last_in = (from..=to).contains(&self.last_us);
        match (self.count, first_in, last_in) {
            (1, true, _) => (1, Some((self.first_us, self.first.clone()))),
            (1, false, _) => (0, None),
            (_, true, true) => (2, None),
            (2, true, false) => (1, Some((self.first_us, self.first.clone()))),
            (2, false, true) => (1, Some((self.last_us, self.last.clone()))),
            // Events in between are not kept: assume one may be in the window.
            (_, false, false) if self.first_us < from && self.last_us > to => (2, None),
            (_, false, false) => (0, None),
            _ => (2, None),
        }
    }
}

pub trait NatResolver {
    /// Called right before the socket ring is read, so that what is decided this cycle rests
    /// only on events no newer than the sockets the cache can show.
    fn begin_cycle(&mut self) {}
    fn perform_aggregation_cycle(&mut self);
    fn perform_eviction(&mut self);
    fn get_beyond_nat_entry(&self, sock_context: &SockContext) -> Option<SockContext>;
    fn store_beyond_nat_entries(&mut self, sock_cache: &mut SockCache) -> SockOperationResult;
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

    fn store_beyond_nat_entries(&mut self, _sock_cache: &mut SockCache) -> SockOperationResult {
        SockOperationResult::default()
    }

    fn num_entries(&self) -> usize {
        0
    }
    fn stats_summary(&self) -> String {
        String::new()
    }
}

/// Event-based NAT resolution: every new conntrack entry on the host is received and kept for
/// RING_BUF_ENTRIES aggregation cycles (1.0-1.5 s), with the time it was received, and a socket
/// is matched with the one entry its own SYN made (see store_beyond_nat_entries). Matching by
/// tuple alone reverses a socket to whichever connection last used its tuple: with source ports
/// reused within a second, most sockets got another connection's backend.
///
/// Some NAT'd sockets have no event in the ring, and are looked up in conntrack directly (one
/// CT_GET each) instead:
/// - a socket that reaches the socket cache after its event left the ring: when the socket
///   cache is full the agent stops reading the BPF ring buffer, so socket properties queue there
///   for seconds;
/// - a socket that connected before the netlink receive buffer last overflowed;
/// - a client socket to a destination recently seen DNAT'd: a connect that reuses the 5-tuple
///   of an earlier attempt still in SYN_SENT (an unanswered SYN stays 120 s) rides that entry,
///   and no new entry or event is created.
///
/// Other sockets cost nothing extra: one that connected inside the window to a destination never
/// seen NAT'd is not NAT'd.
pub struct NatResolverImpl {
    conntrack_listener: Box<dyn ConntrackProvider>,
    conntrack_ringbuf: [HashMap<Rc<ConnectionProperties>, Seen>; RING_BUF_ENTRIES],
    ringbuf_index: usize,
    /// Boot-clock time (us) each bucket was last cleared: every event received since the oldest
    /// of these is still in the ring.
    cleared_us: [u64; RING_BUF_ENTRIES],
    /// Conntrack lookups for the sockets the ring cannot answer for; None when unavailable.
    lookup: Option<Box<dyn ConntrackLookup>>,
    /// Original destinations of recent NAT events, with the boot-clock time last seen.
    nat_destinations: HashMap<(IpAddr, u16), u64>,
    destinations_pruned_us: u64,
    clock: Box<dyn Clock>,
    late_socks: u64,
    nat_dest_socks: u64,
    late_lookups: u64,
    late_nat: u64,
    ambiguous: u64,
    rejected_lookups: u64,
    /// When the socket ring was last about to be read (0: unknown). A socket that connected
    /// later is not in the cache yet, while its event may already be in the ring.
    horizon_us: u64,
}

impl NatResolver for NatResolverImpl {
    fn begin_cycle(&mut self) {
        self.perform_aggregation_cycle();
        self.horizon_us = self.clock.now_us();
    }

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
            let mut keys = vec![
                (orig_rc.clone(), reply_rc.clone()),
                (reply_rc, orig_rc.clone()),
            ];
            if let Some(raw) = new_entry.raw_reply {
                // A server socket behind SNAT and DNAT (NodePort or load balancer with
                // externalTrafficPolicy Cluster) has the untranslated reply tuple.
                keys.push((Rc::new(raw), orig_rc));
            }
            for (key, value) in keys {
                entry_cache
                    .entry(key)
                    .and_modify(|s| s.push(now_us, &value))
                    .or_insert_with(|| Seen::new(now_us, &value));
            }
            if self.nat_destinations.len() < NAT_DESTINATIONS_MAX {
                let dst = (new_entry.original.dst_ip, new_entry.original.dst_port);
                self.nat_destinations.insert(dst, now_us);
            }
        }
    }

    fn perform_eviction(&mut self) {
        // Advance the head to where the tail currently is, then clear that slot.
        self.ringbuf_index = (self.ringbuf_index + 1) % self.conntrack_ringbuf.len();
        self.conntrack_ringbuf[self.ringbuf_index].clear();
        let now_us = self.clock.now_us();
        self.cleared_us[self.ringbuf_index] = now_us;
        if now_us.saturating_sub(self.destinations_pruned_us) > NAT_DESTINATION_TTL_US / 10 {
            let since = now_us.saturating_sub(NAT_DESTINATION_TTL_US);
            self.nat_destinations.retain(|_, seen_us| *seen_us >= since);
            self.destinations_pruned_us = now_us;
        }
    }

    // Gets a socket's properties as seen beyond NAT, meaning external to the local network
    // namespace.
    /// The latest mapping the ring holds for this socket's tuple, whichever connection it came
    /// from (store_beyond_nat_entries matches by time instead).
    fn get_beyond_nat_entry(&self, sock_context: &SockContext) -> Option<SockContext> {
        if !sock_context.is_valid() {
            return None;
        }
        let internal_info = Self::sock_context_to_egress_cxn_info(sock_context).unwrap();
        self.conntrack_ringbuf
            .iter()
            .filter_map(|bucket| bucket.get(&internal_info))
            .max_by_key(|seen| seen.last_us)
            .map(|seen| Self::ingress_cxn_info_to_sock_context(&seen.last, sock_context.is_client))
    }

    /// Matches each socket with the conntrack entry its own SYN made, by time: the one event of
    /// its tuple received between its connect and its handshake (or, if it never connected, its
    /// close). A tuple is reused as soon as its socket closes, often with a new random backend,
    /// so an event from outside that window, or two in it, is never taken. Sockets with no event
    /// of their own are looked up (see the type's comment), but only while the lookup can only
    /// return their own entry: a socket still open, or one closed so recently that the ring
    /// shows no newer entry for its tuple.
    fn store_beyond_nat_entries(&mut self, sock_cache: &mut SockCache) -> SockOperationResult {
        let mut result = SockOperationResult::default();

        let ring_from_us = self.cleared_us.iter().min().copied().unwrap_or(0);
        let loss_us = self.conntrack_listener.last_loss_us();
        let mut late: Vec<(SockKey, ConnectionProperties, bool, u64)> = Vec::new();
        let horizon_us = if self.horizon_us == 0 {
            u64::MAX
        } else {
            self.horizon_us
        };

        // The latest connect per tuple among recent sockets. A closed socket's tuple may be
        // reused at once, and the next connection's event can fall in the closed socket's window
        // (received after it closed): when a later socket on the tuple exists, or the event came
        // after the cache was read, such an event is not taken.
        let recent_from_us = self.clock.now_us().saturating_sub(RECENT_CONNECT_US);
        let mut latest_connect: HashMap<ConnectionProperties, u64> = HashMap::new();
        for (_, sock_wrap) in sock_cache.iter_mut() {
            let connect_us = sock_wrap.agg_stats.stats.connect_start_us;
            if connect_us >= recent_from_us && sock_wrap.context.is_valid() {
                if let Ok(t) = Self::sock_context_to_egress_cxn_info(&sock_wrap.context) {
                    let e = latest_connect.entry(t).or_insert(0);
                    *e = (*e).max(connect_us);
                }
            }
        }

        for (key, sock_wrap) in sock_cache.iter_mut() {
            if sock_wrap.context_external.is_some() {
                continue;
            }
            let st = &sock_wrap.agg_stats.stats;
            let connected_us = st.connect_start_us;
            if !sock_wrap.context.is_valid()
                || sock_wrap.nat_lookups >= MAX_LOOKUPS
                || connected_us == 0
            {
                result.partial += 1;
                continue;
            }
            let is_client = sock_wrap.context.is_client;
            let closed = st.is_closed();
            let established = st.state_flags.contains(SockStateFlags::ENTERED_ESTABLISH);
            if is_client && !established && !closed {
                // Still connecting: a retransmitted SYN may yet move to a new entry.
                result.partial += 1;
                continue;
            }
            let (from_us, to_us) = if is_client {
                let own_end_us = if established {
                    connected_us + st.connect_duration_us as u64
                } else {
                    st.last_touched_us.max(connected_us)
                };
                (
                    connected_us.saturating_sub(EVENT_EARLY_US),
                    own_end_us + EVENT_LAG_US,
                )
            } else {
                (
                    connected_us.saturating_sub(SERVER_SYN_WINDOW_US),
                    connected_us + EVENT_LAG_US,
                )
            };
            // Any overflow since the window opened may have dropped its own event.
            let lost = loss_us != 0 && loss_us >= from_us;
            let tuple = Self::sock_context_to_egress_cxn_info(&sock_wrap.context).unwrap();
            let (count, own) = self.events_in_window(&tuple, from_us, to_us);
            match (count, own) {
                (1, Some((seen_us, _)))
                    if !lost
                        && closed
                        && seen_us > st.last_touched_us
                        && (seen_us > horizon_us
                            || latest_connect
                                .get(&tuple)
                                .is_some_and(|&l| l > connected_us)) =>
                {
                    // Received after it closed, and maybe the next connection's.
                    self.ambiguous += 1;
                    sock_wrap.nat_lookups = MAX_LOOKUPS;
                    result.partial += 1;
                    continue;
                }
                (1, Some((_, ext))) if !lost => {
                    sock_wrap.context_external =
                        Some(Self::ingress_cxn_info_to_sock_context(&ext, is_client));
                    result.completed += 1;
                    continue;
                }
                (n, _) if n >= 2 => {
                    // Its tuple was reused within the window: which entry is its own is unknown.
                    self.ambiguous += 1;
                    sock_wrap.nat_lookups = MAX_LOOKUPS;
                    result.partial += 1;
                    continue;
                }
                _ => {}
            }

            // No event of its own: it made no new entry (not NAT'd, or it rode an existing one),
            // or the ring cannot tell (it connected before the oldest event kept, or events were
            // lost).
            let ring_covers = from_us >= ring_from_us && !lost;
            let worth_lookup = !ring_covers || self.is_nat_destination(&sock_wrap.context, &tuple);
            if self.lookup.is_none() || !worth_lookup {
                if ring_covers {
                    sock_wrap.nat_lookups = MAX_LOOKUPS;
                }
                result.partial += 1;
                continue;
            }
            if closed {
                // A lookup returns the tuple's current entry, which may already be a newer
                // connection's. Only trust it while the ring shows no event for the tuple since
                // this socket closed.
                let closed_us = st.last_touched_us;
                let newer = closed_us < ring_from_us
                    || loss_us >= closed_us
                    || self.events_in_window(&tuple, closed_us, u64::MAX).0 > 0;
                if newer {
                    self.rejected_lookups += 1;
                    sock_wrap.nat_lookups = MAX_LOOKUPS;
                    result.partial += 1;
                    continue;
                }
            }
            if sock_wrap.nat_lookups == 0 {
                if ring_covers {
                    self.nat_dest_socks += 1;
                } else {
                    self.late_socks += 1;
                }
            }
            let closed_us = if closed { st.last_touched_us.max(1) } else { 0 };
            late.push((*key, tuple, is_client, closed_us));
        }

        if !late.is_empty() {
            let looked_up = self.look_up_late(sock_cache, late);
            result.add(&looked_up);
        }
        result
    }

    fn stats_summary(&self) -> String {
        format!(
            "{}, late_socks:{}, nat_dest_socks:{}, late_lookups:{}, late_nat:{}, ambiguous:{}, rejected_lookups:{}",
            self.conntrack_listener.stats_summary(),
            self.late_socks,
            self.nat_dest_socks,
            self.late_lookups,
            self.late_nat,
            self.ambiguous,
            self.rejected_lookups
        )
    }
}

impl NatResolverImpl {
    /// Event-based resolver over any conntrack event source, with optional lookups for the
    /// sockets the ring cannot answer for.
    pub fn with_parts(
        conntrack_listener: Box<dyn ConntrackProvider>,
        lookup: Option<Box<dyn ConntrackLookup>>,
        clock: Box<dyn Clock>,
    ) -> Self {
        let now_us = clock.now_us();
        Self {
            conntrack_listener,
            conntrack_ringbuf: std::array::from_fn(|_i| HashMap::with_capacity(4096)), // (2 + 8 + 8) * 4096 * RING_BUF_ENTRIES = ~0.22 MB upfront
            ringbuf_index: 0,
            cleared_us: [now_us; RING_BUF_ENTRIES],
            lookup,
            nat_destinations: HashMap::new(),
            destinations_pruned_us: now_us,
            clock,
            late_socks: 0,
            nat_dest_socks: 0,
            late_lookups: 0,
            late_nat: 0,
            ambiguous: 0,
            rejected_lookups: 0,
            horizon_us: 0,
        }
    }

    /// Event-based resolver over any conntrack event source, without lookups.
    pub fn with_listener(conntrack_listener: Box<dyn ConntrackProvider>) -> Self {
        Self::with_parts(conntrack_listener, None, Box::new(SystemBootClock {}))
    }

    /// Must run before the agent drops its capabilities (the listener and the lookup thread need
    /// CAP_NET_ADMIN).
    pub fn initialize() -> Self {
        let listener = Box::new(ConntrackListener::initialize());
        let lookup = match ConntrackLookupThread::spawn() {
            Ok(l) => Some(Box::new(l) as Box<dyn ConntrackLookup>),
            Err(e) => {
                error!(error = e.to_string(); "Conntrack lookups unavailable: sockets that miss the event window stay unreversed");
                None
            }
        };
        Self::with_parts(listener, lookup, Box::new(SystemBootClock {}))
    }

    /// The events of a tuple received in [from_us, to_us], over all buckets: how many (2 meaning
    /// two or more) and the beyond-NAT tuple if exactly one.
    fn events_in_window(
        &self,
        tuple: &ConnectionProperties,
        from_us: u64,
        to_us: u64,
    ) -> (u32, Option<(u64, Rc<ConnectionProperties>)>) {
        let mut count = 0;
        let mut one = None;
        for seen in self.conntrack_ringbuf.iter().filter_map(|b| b.get(tuple)) {
            let (n, e) = seen.in_window(from_us, to_us);
            count += n;
            if n == 1 {
                one = e;
            }
        }
        (count.min(2), if count == 1 { one } else { None })
    }

    /// A client socket to a NAT'd destination can lack an event even inside the window: a
    /// connect that reuses the 5-tuple of an earlier attempt still in SYN_SENT is taken by the
    /// kernel as a retransmission of that SYN, and rides the old entry (and its DNAT) without a
    /// new one.
    fn is_nat_destination(&self, context: &SockContext, egress: &ConnectionProperties) -> bool {
        context.is_client
            && self
                .nat_destinations
                .contains_key(&(egress.dst_ip, egress.dst_port))
    }

    /// Looks up the conntrack entries of sockets that may have missed their event, and stores
    /// the beyond-NAT context of the NAT'd ones. A socket with no entry yet is retried on the
    /// next cycles, up to MAX_LOOKUPS lookups.
    fn look_up_late(
        &mut self,
        sock_cache: &mut SockCache,
        late: Vec<(SockKey, ConnectionProperties, bool, u64)>,
    ) -> SockOperationResult {
        let mut result = SockOperationResult::default();
        let Some(lookup) = self.lookup.as_mut() else {
            return result;
        };
        let socks: Vec<(ConnectionProperties, bool)> =
            late.iter().map(|(_, t, c, _)| (*t, *c)).collect();
        let lookup_us = self.clock.now_us();
        let (outcomes, sent, _) = lookup_either_direction(lookup.as_mut(), &socks);
        self.late_lookups += sent;
        // An entry a newer connection made on a tuple before the reply has its event queued by
        // now: take the events in, so that such an entry is seen before any reply is trusted.
        self.perform_aggregation_cycle();
        let loss_us = self.conntrack_listener.last_loss_us();

        for ((key, tuple, is_client, closed_us), outcome) in late.into_iter().zip(outcomes) {
            let Some(sock) = sock_cache.get_mut(&key) else {
                continue;
            };
            sock.nat_lookups += 1;
            // The reply is the tuple's current entry: a newer connection's if the tuple was
            // reused since this socket closed (or, for a socket the cache shows open, since the
            // lookup began: it may have closed and its tuple been reused since the cache was read).
            let since_us = if closed_us != 0 { closed_us } else { lookup_us };
            if (loss_us != 0 && loss_us >= since_us)
                || self.events_in_window(&tuple, since_us, u64::MAX).0 > 0
            {
                self.rejected_lookups += 1;
                sock.nat_lookups = MAX_LOOKUPS;
                result.partial += 1;
                continue;
            }
            if let Outcome::Found(orig, mut reply) = outcome {
                // Found: settled for good, NAT'd or not.
                sock.nat_lookups = MAX_LOOKUPS;
                let raw = reply;
                if self.conntrack_listener.keeps_entry(&orig, &mut reply) {
                    // Same matching as the ring, which is keyed by both tuples and by the
                    // untranslated reply.
                    let external = if tuple == orig {
                        Some(reply)
                    } else if tuple == reply || tuple == raw {
                        Some(orig)
                    } else {
                        None
                    };
                    if let Some(ext) = external {
                        sock.context_external =
                            Some(Self::ingress_cxn_info_to_sock_context(&ext, is_client));
                        self.late_nat += 1;
                        result.completed += 1;
                        continue;
                    }
                }
            }
            result.partial += 1;
        }
        result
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

    pub(crate) fn sock_context_to_egress_cxn_info(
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

    pub(crate) fn ingress_cxn_info_to_sock_context(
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
    use crate::events::{
        nat_resolver::{NAT_DESTINATION_TTL_US, RING_BUF_ENTRIES},
        SockCache, SockOperationResult,
    };
    use crate::utils::conntrack_listener::{
        ConnectionPropertiesHelpers, ConntrackEntry, ConntrackProvider,
    };
    use crate::utils::conntrack_query::{ConntrackLookup, Direction, Outcome, Query, MAX_LOOKUPS};
    use crate::utils::FakeClock;
    use crate::{NatResolver, NatResolverImpl};
    use nfm_common::network::SockStateFlags;
    use nfm_common::{SockContext, SockKey};
    use std::sync::{Arc, Mutex};

    use netlink_packet_netfilter::nfconntrack::nlas::ConnectionProperties;
    use std::collections::VecDeque;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::str::FromStr;

    struct ConntrackListenerSeeded {
        pub pending_replies: VecDeque<Vec<ConntrackEntry>>,
    }

    impl ConntrackProvider for ConntrackListenerSeeded {
        fn get_new_entries(&mut self) -> Result<Vec<ConntrackEntry>, String> {
            Ok(self.pending_replies.pop_front().unwrap_or_default())
        }
        fn stats_summary(&self) -> String {
            String::new()
        }
        fn keeps_entry(
            &self,
            original: &ConnectionProperties,
            reply: &mut ConnectionProperties,
        ) -> bool {
            !original.is_inverse_of(reply)
        }
    }

    fn seeded_nat_resolver(conntrack_listener: ConntrackListenerSeeded) -> NatResolverImpl {
        NatResolverImpl::with_listener(Box::new(conntrack_listener))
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
            raw_reply: None,
        };

        let conntrack_listener = ConntrackListenerSeeded {
            pending_replies: VecDeque::from([vec![ct_entry]]),
        };
        let connected_us = crate::utils::Clock::now_us(&crate::utils::SystemBootClock {});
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
        // The socket connected (and got its handshake) just before its conntrack event arrived.
        set_state(
            &mut sock_cache,
            sock_key,
            connected_us,
            0,
            SockStateFlags::ENTERED_ESTABLISH,
            connected_us,
        );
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

    /// No events; the overflow time is set by the test.
    struct QuietListener {
        last_loss_us: u64,
    }

    impl ConntrackProvider for QuietListener {
        fn get_new_entries(&mut self) -> Result<Vec<ConntrackEntry>, String> {
            Ok(vec![])
        }
        fn stats_summary(&self) -> String {
            String::new()
        }
        fn keeps_entry(
            &self,
            original: &ConnectionProperties,
            reply: &mut ConnectionProperties,
        ) -> bool {
            !original.is_inverse_of(reply)
        }
        fn last_loss_us(&self) -> u64 {
            self.last_loss_us
        }
    }

    /// Answers from a fixed conntrack table and records the queries.
    struct FakeLookup {
        entries: Vec<(ConnectionProperties, ConnectionProperties)>,
        calls: Arc<Mutex<Vec<Query>>>,
    }

    impl ConntrackLookup for FakeLookup {
        fn lookup(&mut self, queries: &[Query]) -> Vec<Outcome> {
            self.calls.lock().unwrap().extend_from_slice(queries);
            queries
                .iter()
                .map(|q| {
                    self.entries
                        .iter()
                        .find(|(o, r)| match q.direction {
                            Direction::Orig => *o == q.tuple,
                            Direction::Reply => *r == q.tuple,
                        })
                        .map_or(Outcome::NotFound, |(o, r)| Outcome::Found(*o, *r))
                })
                .collect()
        }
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

    /// A pod socket 10.0.0.1:40000 -> ClusterIP 172.20.0.10:80, DNAT'd to 10.0.9.9:8080.
    fn natd_entry() -> (ConnectionProperties, ConnectionProperties) {
        (
            cxn("10.0.0.1", "172.20.0.10", 40000, 80),
            cxn("10.0.9.9", "10.0.0.1", 8080, 40000),
        )
    }

    fn client_ctx() -> SockContext {
        SockContext {
            local_ipv4: Ipv4Addr::from_str("10.0.0.1").unwrap().to_bits(),
            remote_ipv4: Ipv4Addr::from_str("172.20.0.10").unwrap().to_bits(),
            local_port: 40000,
            remote_port: 80,
            address_family: libc::AF_INET as u16,
            is_client: true,
            ..Default::default()
        }
    }

    /// A resolver started at `start_us` over `entries`, and the queries it sends.
    fn resolver_with_lookup(
        entries: Vec<(ConnectionProperties, ConnectionProperties)>,
        start_us: u64,
        last_loss_us: u64,
    ) -> (NatResolverImpl, Arc<Mutex<Vec<Query>>>) {
        let calls = Arc::new(Mutex::new(vec![]));
        let lookup = FakeLookup {
            entries,
            calls: calls.clone(),
        };
        let resolver = NatResolverImpl::with_parts(
            Box::new(QuietListener { last_loss_us }),
            Some(Box::new(lookup)),
            Box::new(FakeClock { now_us: start_us }),
        );
        (resolver, calls)
    }

    /// A cache with one open, established client socket that connected at connected_us.
    fn cache_with_socket(key: SockKey, connected_us: u64) -> SockCache {
        let mut cache = SockCache::with_max_entries(16);
        cache.add_context(key, client_ctx(), connected_us);
        set_state(
            &mut cache,
            key,
            connected_us,
            1_000,
            SockStateFlags::ENTERED_ESTABLISH,
            connected_us,
        );
        cache
    }

    fn set_state(
        cache: &mut SockCache,
        key: SockKey,
        connected_us: u64,
        connect_duration_us: u32,
        flags: SockStateFlags,
        last_touched_us: u64,
    ) {
        let st = &mut cache.get_mut(&key).unwrap().agg_stats.stats;
        st.connect_start_us = connected_us;
        st.connect_duration_us = connect_duration_us;
        st.state_flags = flags;
        st.last_touched_us = last_touched_us;
    }

    #[test]
    fn test_late_socket_is_looked_up_and_reversed() {
        // The resolver keeps events since 10 s; the socket connected at 5 s, so its event, if
        // any, was never kept.
        let (mut resolver, calls) = resolver_with_lookup(vec![natd_entry()], 10_000_000, 0);
        let mut cache = cache_with_socket(1, 5_000_000);

        let result = resolver.store_beyond_nat_entries(&mut cache);
        assert_eq!(result.completed, 1);
        assert_eq!(calls.lock().unwrap().len(), 1);
        let ext = cache.get(&1).unwrap().context_external.unwrap();
        assert_eq!(
            ext.remote_ipv4,
            Ipv4Addr::from_str("10.0.9.9").unwrap().to_bits()
        );
        assert_eq!(ext.remote_port, 8080);
        assert_eq!(ext.local_port, 40000);

        // Settled: no more lookups.
        resolver.store_beyond_nat_entries(&mut cache);
        assert_eq!(calls.lock().unwrap().len(), 1);
        assert!(resolver
            .stats_summary()
            .ends_with("late_socks:1, nat_dest_socks:0, late_lookups:1, late_nat:1, ambiguous:0, rejected_lookups:0"));
    }

    #[test]
    fn test_socket_inside_the_window_is_not_looked_up() {
        // Connected at 11 s, after the window start (10 s) plus the handshake margin.
        let (mut resolver, calls) = resolver_with_lookup(vec![natd_entry()], 10_000_000, 0);
        let mut cache = cache_with_socket(1, 11_000_000);

        let result = resolver.store_beyond_nat_entries(&mut cache);
        assert_eq!(result.partial, 1);
        // Decided once: still trusted to the ring after the window has moved past it.
        resolver.clock = Box::new(FakeClock { now_us: 20_000_000 });
        for _ in 0..RING_BUF_ENTRIES {
            resolver.perform_eviction();
        }
        resolver.store_beyond_nat_entries(&mut cache);
        assert!(calls.lock().unwrap().is_empty());
        assert!(cache.get(&1).unwrap().context_external.is_none());
    }

    #[test]
    fn test_window_follows_eviction() {
        // Started at 0; evictions at 2, 3 and 4 s leave events kept since 2 s.
        let (mut resolver, calls) = resolver_with_lookup(vec![natd_entry()], 0, 0);
        for t in [2_000_000, 3_000_000, 4_000_000] {
            resolver.clock = Box::new(FakeClock { now_us: t });
            resolver.perform_eviction();
        }
        let mut inside = cache_with_socket(1, 3_000_000);
        resolver.store_beyond_nat_entries(&mut inside);
        assert!(calls.lock().unwrap().is_empty());

        let mut before = cache_with_socket(2, 1_000_000);
        assert_eq!(resolver.store_beyond_nat_entries(&mut before).completed, 1);
        assert_eq!(calls.lock().unwrap().len(), 1);
    }

    #[test]
    fn test_overflow_makes_earlier_sockets_looked_up() {
        // Inside the window, but connected before the kernel dropped events at 12 s.
        let (mut resolver, calls) =
            resolver_with_lookup(vec![natd_entry()], 10_000_000, 12_000_000);
        // The lookup runs after the loss was seen.
        resolver.clock = Box::new(FakeClock { now_us: 13_000_000 });
        let mut cache = cache_with_socket(1, 11_000_000);
        assert_eq!(resolver.store_beyond_nat_entries(&mut cache).completed, 1);
        assert_eq!(calls.lock().unwrap().len(), 1);
    }

    #[test]
    fn test_late_socket_without_entry_is_retried_then_given_up() {
        let (mut resolver, calls) = resolver_with_lookup(vec![], 10_000_000, 0);
        let mut cache = cache_with_socket(1, 5_000_000);
        for _ in 0..(MAX_LOOKUPS + 2) {
            assert_eq!(resolver.store_beyond_nat_entries(&mut cache).partial, 1);
        }
        // Each attempt asks under both directions.
        assert_eq!(calls.lock().unwrap().len(), 2 * MAX_LOOKUPS as usize);
    }

    #[test]
    fn test_late_socket_without_nat_is_settled() {
        let orig = cxn("10.0.0.1", "172.20.0.10", 40000, 80);
        let mirror = cxn("172.20.0.10", "10.0.0.1", 80, 40000);
        let (mut resolver, calls) = resolver_with_lookup(vec![(orig, mirror)], 10_000_000, 0);
        let mut cache = cache_with_socket(1, 5_000_000);
        resolver.store_beyond_nat_entries(&mut cache);
        resolver.store_beyond_nat_entries(&mut cache);
        assert_eq!(calls.lock().unwrap().len(), 1);
        assert!(cache.get(&1).unwrap().context_external.is_none());
    }

    #[test]
    fn test_socket_to_nat_destination_is_looked_up_inside_the_window() {
        // An event for another connection to 172.20.0.10:80 marks it as a NAT'd destination.
        let (other_orig, other_reply) = (
            cxn("10.0.0.1", "172.20.0.10", 39999, 80),
            cxn("10.0.9.8", "10.0.0.1", 8080, 39999),
        );
        let listener = ConntrackListenerSeeded {
            pending_replies: VecDeque::from([vec![ConntrackEntry {
                original: other_orig,
                reply: other_reply,
                raw_reply: None,
            }]]),
        };
        let calls = Arc::new(Mutex::new(vec![]));
        let lookup = FakeLookup {
            entries: vec![natd_entry()],
            calls: calls.clone(),
        };
        let mut resolver = NatResolverImpl::with_parts(
            Box::new(listener),
            Some(Box::new(lookup)),
            Box::new(FakeClock { now_us: 10_000_000 }),
        );
        resolver.perform_aggregation_cycle();

        // Connected inside the window, no event of its own (it rode an older entry).
        let mut cache = cache_with_socket(1, 11_000_000);
        assert_eq!(resolver.store_beyond_nat_entries(&mut cache).completed, 1);
        assert_eq!(calls.lock().unwrap().len(), 1);
        let ext = cache.get(&1).unwrap().context_external.unwrap();
        assert_eq!(
            ext.remote_ipv4,
            Ipv4Addr::from_str("10.0.9.9").unwrap().to_bits()
        );
        assert!(resolver
            .stats_summary()
            .ends_with("late_socks:0, nat_dest_socks:1, late_lookups:1, late_nat:1, ambiguous:0, rejected_lookups:0"));
    }

    #[test]
    fn test_nat_destinations_expire() {
        let listener = ConntrackListenerSeeded {
            pending_replies: VecDeque::from([vec![ConntrackEntry {
                original: natd_entry().0,
                reply: natd_entry().1,
                raw_reply: None,
            }]]),
        };
        let mut resolver = NatResolverImpl::with_parts(
            Box::new(listener),
            None,
            Box::new(FakeClock { now_us: 1_000_000 }),
        );
        resolver.perform_aggregation_cycle();
        assert_eq!(resolver.nat_destinations.len(), 1);
        resolver.clock = Box::new(FakeClock {
            now_us: 2_000_000 + NAT_DESTINATION_TTL_US,
        });
        resolver.perform_eviction();
        assert!(resolver.nat_destinations.is_empty());
    }

    /// NodePort with externalTrafficPolicy Cluster, backend on this node: client 10.0.9.5:40000
    /// dials node 10.0.1.10:31000; the node DNATs to pod 10.0.2.20:7000 and SNATs to its own
    /// address (port 1184). (original, untranslated reply)
    fn nodeport_cluster_entry() -> (ConnectionProperties, ConnectionProperties) {
        (
            cxn("10.0.9.5", "10.0.1.10", 40000, 31000),
            cxn("10.0.2.20", "10.0.1.10", 7000, 1184),
        )
    }

    fn server_ctx() -> SockContext {
        SockContext {
            local_ipv4: Ipv4Addr::from_str("10.0.2.20").unwrap().to_bits(),
            remote_ipv4: Ipv4Addr::from_str("10.0.1.10").unwrap().to_bits(),
            local_port: 7000,
            remote_port: 1184,
            address_family: libc::AF_INET as u16,
            is_client: false,
            ..Default::default()
        }
    }

    #[test]
    fn test_server_socket_behind_snat_and_dnat_is_reversed_from_events() {
        let (orig, raw) = nodeport_cluster_entry();
        // The listener removes the SNAT from the reply it keeps (classify_nat) and passes the
        // untranslated one along.
        let mut normalized = raw;
        normalized.dst_ip = orig.src_ip;
        normalized.dst_port = orig.src_port;
        let listener = ConntrackListenerSeeded {
            pending_replies: VecDeque::from([vec![ConntrackEntry {
                original: orig,
                reply: normalized,
                raw_reply: Some(raw),
            }]]),
        };
        let mut resolver = seeded_nat_resolver(listener);
        resolver.perform_aggregation_cycle();
        let ext = resolver.get_beyond_nat_entry(&server_ctx()).unwrap();
        // Beyond NAT: the client's own address, and the NodePort it dialed.
        assert_eq!(
            ext.remote_ipv4,
            Ipv4Addr::from_str("10.0.9.5").unwrap().to_bits()
        );
        assert_eq!(ext.remote_port, 40000);
        assert_eq!(
            ext.local_ipv4,
            Ipv4Addr::from_str("10.0.1.10").unwrap().to_bits()
        );
        assert_eq!(ext.local_port, 31000);
        assert!(!ext.is_client);
    }

    /// Like the agent's listener: keeps NAT'd entries and removes SNAT for VPC sources (10/8).
    struct VpcListener;

    impl ConntrackProvider for VpcListener {
        fn get_new_entries(&mut self) -> Result<Vec<ConntrackEntry>, String> {
            Ok(vec![])
        }
        fn stats_summary(&self) -> String {
            String::new()
        }
        fn keeps_entry(
            &self,
            original: &ConnectionProperties,
            reply: &mut ConnectionProperties,
        ) -> bool {
            let vpc = crate::utils::vpc_cidr_checker::VpcCidrChecker {
                vpc_cidrs_v4: vec![(0x0a000000, 0xff000000)],
                vpc_cidrs_v6: vec![],
            };
            crate::utils::conntrack_listener::classify_nat(original, reply, &vpc).is_kept()
        }
    }

    #[test]
    fn test_late_server_socket_behind_snat_and_dnat_is_looked_up_and_reversed() {
        let calls = Arc::new(Mutex::new(vec![]));
        let lookup = FakeLookup {
            entries: vec![nodeport_cluster_entry()],
            calls: calls.clone(),
        };
        let mut resolver = NatResolverImpl::with_parts(
            Box::new(VpcListener),
            Some(Box::new(lookup)),
            Box::new(FakeClock { now_us: 10_000_000 }),
        );
        let mut cache = SockCache::with_max_entries(16);
        cache.add_context(1, server_ctx(), 5_000_000);
        cache.get_mut(&1).unwrap().agg_stats.stats.connect_start_us = 5_000_000;
        assert_eq!(resolver.store_beyond_nat_entries(&mut cache).completed, 1);
        let ext = cache.get(&1).unwrap().context_external.unwrap();
        assert_eq!(
            ext.remote_ipv4,
            Ipv4Addr::from_str("10.0.9.5").unwrap().to_bits()
        );
        assert_eq!(ext.local_port, 31000);
    }

    /// natd_entry()'s tuple DNAT'd to the given backend.
    fn natd_to(backend: &str) -> ConntrackEntry {
        let (original, _) = natd_entry();
        ConntrackEntry {
            original,
            reply: cxn(backend, "10.0.0.1", 8080, 40000),
            raw_reply: None,
        }
    }

    /// A resolver over events received at the given times, and the queries it sends.
    fn resolver_with_events(
        events: Vec<(u64, ConntrackEntry)>,
        lookup_entries: Vec<(ConnectionProperties, ConnectionProperties)>,
    ) -> (NatResolverImpl, Arc<Mutex<Vec<Query>>>) {
        let calls = Arc::new(Mutex::new(vec![]));
        let lookup = FakeLookup {
            entries: lookup_entries,
            calls: calls.clone(),
        };
        let listener = ConntrackListenerSeeded {
            pending_replies: events.iter().map(|(_, e)| vec![e.clone()]).collect(),
        };
        let mut resolver = NatResolverImpl::with_parts(
            Box::new(listener),
            Some(Box::new(lookup)),
            Box::new(FakeClock { now_us: 1_000_000 }),
        );
        for (at_us, _) in &events {
            resolver.clock = Box::new(FakeClock { now_us: *at_us });
            resolver.perform_aggregation_cycle();
        }
        (resolver, calls)
    }

    fn backend_of(cache: &SockCache, key: SockKey) -> Option<Ipv4Addr> {
        cache
            .get(&key)
            .unwrap()
            .context_external
            .map(|e| Ipv4Addr::from_bits(e.remote_ipv4))
    }

    #[test]
    fn test_own_event_is_taken_over_an_earlier_connection_on_the_same_tuple() {
        // The tuple's previous connection (backend .7) made its entry at 1.5 s; this socket
        // connected at 2.0 s and its own entry (backend .9) arrived at 2.05 s.
        let (mut resolver, calls) = resolver_with_events(
            vec![
                (1_500_000, natd_to("10.0.9.7")),
                (2_050_000, natd_to("10.0.9.9")),
            ],
            vec![],
        );
        let mut cache = cache_with_socket(1, 2_000_000);
        set_state(
            &mut cache,
            1,
            2_000_000,
            1_000,
            SockStateFlags::ENTERED_ESTABLISH | SockStateFlags::CLOSED,
            2_002_000,
        );
        assert_eq!(resolver.store_beyond_nat_entries(&mut cache).completed, 1);
        assert_eq!(backend_of(&cache, 1), Some(Ipv4Addr::new(10, 0, 9, 9)));
        assert!(calls.lock().unwrap().is_empty());
    }

    #[test]
    fn test_tuple_reused_within_the_window_is_not_reversed() {
        // Two entries for the tuple within 0.2 s of this socket's handshake: the socket closed
        // at once and a new connection reused its port; which entry is this socket's is unknown.
        let (mut resolver, calls) = resolver_with_events(
            vec![
                (2_050_000, natd_to("10.0.9.9")),
                (2_150_000, natd_to("10.0.9.7")),
            ],
            vec![natd_entry()],
        );
        let mut cache = cache_with_socket(1, 2_000_000);
        set_state(
            &mut cache,
            1,
            2_000_000,
            1_000,
            SockStateFlags::ENTERED_ESTABLISH | SockStateFlags::CLOSED,
            2_002_000,
        );
        let result = resolver.store_beyond_nat_entries(&mut cache);
        assert_eq!((result.completed, result.partial), (0, 1));
        assert_eq!(backend_of(&cache, 1), None);
        // Decided: not looked up either, now or later.
        resolver.store_beyond_nat_entries(&mut cache);
        assert!(calls.lock().unwrap().is_empty());
        assert!(resolver.stats_summary().contains("ambiguous:1"));
    }

    #[test]
    fn test_newer_connection_event_is_not_taken_and_blocks_the_lookup() {
        // This socket connected at 2.0 s with no event of its own (it rode an existing entry)
        // and closed at 2.002 s; a newer connection on the tuple made an entry at 2.4 s. Neither
        // that event nor a lookup (which would return the newer entry) can be trusted.
        let (mut resolver, calls) =
            resolver_with_events(vec![(2_400_000, natd_to("10.0.9.7"))], vec![natd_entry()]);
        let mut cache = cache_with_socket(1, 2_000_000);
        set_state(
            &mut cache,
            1,
            2_000_000,
            1_000,
            SockStateFlags::ENTERED_ESTABLISH | SockStateFlags::CLOSED,
            2_002_000,
        );
        assert_eq!(resolver.store_beyond_nat_entries(&mut cache).completed, 0);
        assert_eq!(backend_of(&cache, 1), None);
        assert!(calls.lock().unwrap().is_empty());
        assert!(resolver.stats_summary().contains("rejected_lookups:1"));
    }

    #[test]
    fn test_next_connection_event_is_not_taken_by_a_socket_that_rode_an_entry() {
        // Socket 1 (2.0 s to 2.001 s) rode the tuple's existing entry, so it has no event; socket
        // 2 reused the tuple at 2.2 s and made a new entry (backend .7), inside socket 1's window.
        let (mut resolver, calls) =
            resolver_with_events(vec![(2_200_500, natd_to("10.0.9.7"))], vec![natd_entry()]);
        let mut cache = cache_with_socket(1, 2_000_000);
        set_state(
            &mut cache,
            1,
            2_000_000,
            500,
            SockStateFlags::ENTERED_ESTABLISH | SockStateFlags::CLOSED,
            2_001_000,
        );
        let sock = cache.get(&1).unwrap().context;
        cache.add_context(2, sock, 0);
        set_state(
            &mut cache,
            2,
            2_200_000,
            500,
            SockStateFlags::ENTERED_ESTABLISH,
            2_200_500,
        );
        let result = resolver.store_beyond_nat_entries(&mut cache);
        assert_eq!(result.completed, 1);
        assert_eq!(backend_of(&cache, 1), None);
        assert_eq!(backend_of(&cache, 2), Some(Ipv4Addr::new(10, 0, 9, 7)));
        assert!(resolver.stats_summary().contains("ambiguous:1"));
        assert!(calls.lock().unwrap().is_empty());
    }

    #[test]
    fn test_event_received_after_the_cache_was_read_is_not_taken_once_closed() {
        // Socket 1 closed at 2.001 s; the cache was read at 2.1 s. An event for its tuple received
        // at 2.2 s may be a connection that reused it after the read, not in the cache yet.
        let (mut resolver, _) = resolver_with_events(vec![], vec![]);
        resolver.clock = Box::new(FakeClock { now_us: 2_100_000 });
        resolver.begin_cycle();
        resolver.clock = Box::new(FakeClock { now_us: 2_200_000 });
        resolver.conntrack_listener = Box::new(ConntrackListenerSeeded {
            pending_replies: VecDeque::from(vec![vec![natd_to("10.0.9.7")]]),
        });
        resolver.perform_aggregation_cycle();
        let mut cache = cache_with_socket(1, 2_000_000);
        set_state(
            &mut cache,
            1,
            2_000_000,
            500,
            SockStateFlags::ENTERED_ESTABLISH | SockStateFlags::CLOSED,
            2_001_000,
        );
        assert_eq!(resolver.store_beyond_nat_entries(&mut cache).completed, 0);
        assert_eq!(backend_of(&cache, 1), None);
        assert!(resolver.stats_summary().contains("ambiguous:1"));
    }

    #[test]
    fn test_own_event_received_after_close_is_taken() {
        // A 1 ms connection: its own event is received 50 ms after it closed, before the cache
        // was read, and no later socket uses the tuple.
        let (mut resolver, _) =
            resolver_with_events(vec![(2_050_000, natd_to("10.0.9.7"))], vec![]);
        resolver.clock = Box::new(FakeClock { now_us: 2_100_000 });
        resolver.begin_cycle();
        let mut cache = cache_with_socket(1, 2_000_000);
        set_state(
            &mut cache,
            1,
            2_000_000,
            500,
            SockStateFlags::ENTERED_ESTABLISH | SockStateFlags::CLOSED,
            2_001_000,
        );
        assert_eq!(resolver.store_beyond_nat_entries(&mut cache).completed, 1);
        assert_eq!(backend_of(&cache, 1), Some(Ipv4Addr::new(10, 0, 9, 7)));
    }

    #[test]
    fn test_lookup_racing_a_newer_connection_is_not_trusted() {
        // This socket connected before the ring began (no event of its own) and closed at
        // 2.002 s. Right before the lookup a newer connection reused the tuple (backend .7):
        // the lookup returns its entry, and its event is still queued, not in the ring yet.
        let calls = Arc::new(Mutex::new(vec![]));
        let newer = natd_to("10.0.9.7");
        let lookup = FakeLookup {
            entries: vec![(newer.original, newer.reply)],
            calls: calls.clone(),
        };
        let listener = ConntrackListenerSeeded {
            pending_replies: VecDeque::from(vec![vec![], vec![newer]]),
        };
        let mut resolver = NatResolverImpl::with_parts(
            Box::new(listener),
            Some(Box::new(lookup)),
            Box::new(FakeClock { now_us: 1_000_000 }),
        );
        resolver.perform_aggregation_cycle();
        resolver.clock = Box::new(FakeClock { now_us: 3_000_000 });
        let mut cache = cache_with_socket(1, 500_000);
        set_state(
            &mut cache,
            1,
            500_000,
            1_000,
            SockStateFlags::ENTERED_ESTABLISH | SockStateFlags::CLOSED,
            2_002_000,
        );
        let result = resolver.store_beyond_nat_entries(&mut cache);
        assert_eq!((result.completed, result.partial), (0, 1));
        assert_eq!(backend_of(&cache, 1), None);
        assert_eq!(calls.lock().unwrap().len(), 1);
        assert!(resolver.stats_summary().contains("rejected_lookups:1"));
    }

    #[test]
    fn test_connecting_socket_waits_then_rides_a_stale_entry() {
        // A SYN to a backend that never answers left an entry (backend .5) 30 s ago; this socket
        // reuses the tuple and rides it, so it has no event of its own.
        let stale = natd_to("10.0.9.5");
        // Another connection to the same ClusterIP:port, so the destination is known as NAT'd.
        let other = ConntrackEntry {
            original: cxn("10.0.0.1", "172.20.0.10", 40001, 80),
            reply: cxn("10.0.9.8", "10.0.0.1", 8080, 40001),
            raw_reply: None,
        };
        let (mut resolver, calls) = resolver_with_events(
            vec![(32_000_000, other)],
            vec![(stale.original, stale.reply)],
        );
        let mut cache = cache_with_socket(1, 32_100_000);
        // Still in SYN_SENT: its retransmits could still land on a new entry. Not decided.
        set_state(
            &mut cache,
            1,
            32_100_000,
            0,
            SockStateFlags::empty(),
            33_100_000,
        );
        assert_eq!(resolver.store_beyond_nat_entries(&mut cache).partial, 1);
        assert!(calls.lock().unwrap().is_empty());
        assert_eq!(cache.get(&1).unwrap().nat_lookups, 0);
        // It gave up after 3 s (closed, never established); no newer entry since: looked up.
        set_state(
            &mut cache,
            1,
            32_100_000,
            0,
            SockStateFlags::TERMINATED_FROM_SYN | SockStateFlags::CLOSED,
            35_100_000,
        );
        resolver.clock = Box::new(FakeClock { now_us: 35_300_000 });
        assert_eq!(resolver.store_beyond_nat_entries(&mut cache).completed, 1);
        assert_eq!(backend_of(&cache, 1), Some(Ipv4Addr::new(10, 0, 9, 5)));
    }

    #[test]
    fn test_no_lookups_without_connect_time() {
        let (mut resolver, calls) = resolver_with_lookup(vec![natd_entry()], 10_000_000, 0);
        let mut cache = cache_with_socket(1, 0);
        resolver.store_beyond_nat_entries(&mut cache);
        assert!(calls.lock().unwrap().is_empty());
        // Undecided until the connect time is known.
        assert_eq!(cache.get(&1).unwrap().nat_lookups, 0);
    }
}
