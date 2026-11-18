// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//! Per-interval aggregation of DNS traffic, keyed by originating cgroup.
//!
//! A lookup is recorded from its response, which carries the question, rcode and answers. Queries
//! are tracked to measure latency, retries and lookups that never got a response. Responses are
//! recorded even without a matching query, since a local proxy (for example Istio's DNS proxy on
//! port 15053) can hide the query from a port 53 filter.
//!
//! Finished lookups wait in a short per-cgroup window before being aggregated, so that the
//! queries a resolver library generates from the resolv.conf search list can be grouped.
//!
//! All timestamps are CLOCK_BOOTTIME nanoseconds, the clock used by `bpf_ktime_get_boot_ns`.

use hashbrown::{HashMap, HashSet};
use log::debug;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::IpAddr;

use super::decode::DnsMessage;
use super::packet::Transport;
use crate::reports::report::{DnsCounters, MetricHistogram};

pub const NO_RESPONSE: &str = "NO_RESPONSE";

const MS: u64 = 1_000_000;
const SEC: u64 = 1_000_000_000;
/// How long a timed-out query is remembered, so that a late response can replace its NO_RESPONSE.
const LATE_RESPONSE_WINDOW: u64 = 60 * SEC;
/// Search-list queries of one resolution are expected within this window.
const CHAIN_WINDOW: u64 = 2 * SEC;
/// A and AAAA sent this close together from one socket count as a parallel lookup.
const PARALLEL_WINDOW: u64 = MS;
const TCP_FALLBACK_WINDOW: u64 = 5 * SEC;
/// Responses larger than this risk IP fragmentation (DNS Flag Day 2020 recommendation).
const LARGE_RESPONSE_BYTES: u32 = 1232;

const SEARCH_SUFFIXES: [&str; 5] = [
    "svc.cluster.local",
    "cluster.local",
    "compute.internal",
    "ec2.internal",
    "svc",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    Egress,
    Ingress,
}

/// How much detail to keep for successful lookups. Errors always keep full detail.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SuccessDetail {
    #[default]
    Full,
    /// Drop answers from NOERROR entries so they aggregate by name only.
    Names,
}

pub struct Observation<'a> {
    pub cgroup_id: u64,
    pub direction: Direction,
    pub transport: Transport,
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub src_port: u16,
    pub dst_port: u16,
    pub ts_ns: u64,
    pub msg: &'a DnsMessage,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, PartialOrd, Ord)]
pub struct LookupKey {
    pub cgroup_id: u64,
    pub name: String,
    pub qtype: String,
    pub rcode: String,
    pub answers: Vec<String>,
    /// Resolver address the query was sent to (or the response came from).
    pub server: Option<IpAddr>,
    /// Set when this query was generated from the search list for another name.
    pub expansion_of: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct LookupAgg {
    pub count: u64,
    pub latency_us: MetricHistogram,
    pub retries: u64,
    pub truncated: u64,
    pub tcp_fallbacks: u64,
    pub max_response_bytes: u32,
    pub edns_udp_size: Option<u16>,
    pub ttl_min: Option<u32>,
    pub ttl_max: Option<u32>,
    pub ede_codes: BTreeSet<u16>,
    /// Number of search-list resolutions this entry was the final answer of.
    pub resolutions: u64,
    /// Total queries those resolutions needed, including the final one.
    pub queries_in_resolutions: u64,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ResolverAgg {
    pub queries: u64,
    pub responses: u64,
    pub timeouts: u64,
    pub rcodes: BTreeMap<String, u64>,
    pub truncated: u64,
    pub icmp_unreachable: u64,
    pub latency_us: MetricHistogram,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ServedAgg {
    pub queries: u64,
    pub responses: u64,
    pub unanswered: u64,
    pub rcodes: BTreeMap<String, u64>,
    pub latency_us: MetricHistogram,
}

#[derive(Debug, Default)]
pub struct Interval {
    pub lookups: HashMap<LookupKey, LookupAgg>,
    pub resolvers: HashMap<IpAddr, ResolverAgg>,
    /// Server-side view, keyed by the cgroup that answered.
    pub served: HashMap<u64, ServedAgg>,
    pub counters: DnsCounters,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq)]
struct QueryKey {
    cgroup_id: u64,
    dns_id: u16,
    name: String,
    qtype: String,
}

/// Retries are tracked per resolver and socket, so neither a local caching resolver forwarding a
/// client's query nor concurrent lookups of one name from different sockets look like retries.
#[derive(Clone, Debug, Hash, PartialEq, Eq)]
struct AttemptKey {
    cgroup_id: u64,
    name: String,
    qtype: String,
    server: IpAddr,
    port: u16,
}

#[derive(Debug)]
struct Pending {
    ts_ns: u64,
    port: u16,
    server: IpAddr,
    edns_udp_size: Option<u16>,
    parallel: bool,
}

/// All queries for one (cgroup, name, qtype) until it is answered: the first one and the retries.
#[derive(Debug)]
struct Attempt {
    first_ns: u64,
    retries: u64,
    tcp_fallback: bool,
}

/// A finished lookup waiting for search-list classification.
#[derive(Debug)]
struct Completed {
    ts_ns: u64,
    name: String,
    qtype: String,
    rcode: String,
    answers: Vec<String>,
    server: Option<IpAddr>,
    latency_us: Option<u32>,
    retries: u64,
    truncated: bool,
    tcp_fallback: bool,
    size: u32,
    edns_udp_size: Option<u16>,
    ttl_min: Option<u32>,
    ttl_max: Option<u32>,
    ede_codes: Vec<u16>,
}

impl Completed {
    fn failed(&self) -> bool {
        self.rcode != "NOERROR"
    }
}

pub fn histogram_add(h: &mut MetricHistogram, value: u32) {
    if h.count == 0 {
        h.min = value;
        h.max = value;
    } else {
        h.min = h.min.min(value);
        h.max = h.max.max(value);
    }
    h.count += 1;
    h.sum += value as u64;
}

fn latency_us(from_ns: u64, to_ns: u64) -> u32 {
    (to_ns.saturating_sub(from_ns) / 1000).min(u32::MAX as u64) as u32
}

pub struct DnsAggregator {
    pending: HashMap<QueryKey, Pending>,
    attempts: HashMap<AttemptKey, Attempt>,
    expired: HashMap<QueryKey, u64>,
    chains: HashMap<u64, VecDeque<Completed>>,
    served_pending: HashMap<QueryKey, u64>,
    last_query_by_socket: HashMap<(u64, u16), (QueryKey, u64)>,
    recent_truncated: HashMap<AttemptKey, u64>,
    interval: Interval,
    timeout_ns: u64,
    success_detail: SuccessDetail,
}

impl DnsAggregator {
    pub fn new(timeout_ns: u64, success_detail: SuccessDetail) -> Self {
        Self {
            pending: HashMap::new(),
            attempts: HashMap::new(),
            expired: HashMap::new(),
            chains: HashMap::new(),
            served_pending: HashMap::new(),
            last_query_by_socket: HashMap::new(),
            recent_truncated: HashMap::new(),
            interval: Interval::default(),
            timeout_ns,
            success_detail,
        }
    }

    pub fn counters(&mut self) -> &mut DnsCounters {
        &mut self.interval.counters
    }

    pub fn observe(&mut self, o: &Observation) {
        match (o.msg.is_response, o.direction) {
            (false, Direction::Egress) => self.client_query(o),
            (true, Direction::Ingress) => self.client_response(o),
            // This cgroup is serving DNS (CoreDNS, NodeLocal DNSCache, a proxy).
            (false, Direction::Ingress) => self.served_query(o),
            (true, Direction::Egress) => self.served_response(o),
        }
    }

    /// Counts an ICMP port/host unreachable for a DNS query sent to `server`.
    pub fn icmp_unreachable(&mut self, server: IpAddr) {
        self.interval.counters.icmp_unreachable += 1;
        self.interval
            .resolvers
            .entry(server)
            .or_default()
            .icmp_unreachable += 1;
    }

    fn query_key(o: &Observation) -> QueryKey {
        QueryKey {
            cgroup_id: o.cgroup_id,
            dns_id: o.msg.id,
            name: o.msg.name.clone(),
            qtype: o.msg.qtype.clone(),
        }
    }

    fn attempt_key(o: &Observation, server: IpAddr, port: u16) -> AttemptKey {
        AttemptKey {
            cgroup_id: o.cgroup_id,
            name: o.msg.name.clone(),
            qtype: o.msg.qtype.clone(),
            server,
            port,
        }
    }

    fn client_query(&mut self, o: &Observation) {
        let c = &mut self.interval.counters;
        c.queries_sent += 1;
        let qk = Self::query_key(o);
        let ak = Self::attempt_key(o, o.dst_ip, o.src_port);

        let timeout = self.timeout_ns;
        let attempt = self.attempts.entry(ak.clone()).or_insert(Attempt {
            first_ns: o.ts_ns,
            retries: 0,
            tcp_fallback: false,
        });
        if attempt.first_ns != o.ts_ns {
            if o.ts_ns.saturating_sub(attempt.first_ns) < timeout {
                attempt.retries += 1;
                c.retransmits += 1;
            } else {
                *attempt = Attempt {
                    first_ns: o.ts_ns,
                    retries: 0,
                    tcp_fallback: false,
                };
            }
        }
        if o.transport == Transport::Tcp {
            // The TCP retry opens a new socket, so truncation is tracked without the port.
            let tc_key = AttemptKey {
                port: 0,
                ..ak.clone()
            };
            if let Some(t) = self.recent_truncated.remove(&tc_key) {
                if o.ts_ns.saturating_sub(t) < TCP_FALLBACK_WINDOW {
                    c.tcp_fallbacks += 1;
                    attempt.tcp_fallback = true;
                }
            }
        }

        // glibc sends A and AAAA back to back on one socket; conntrack can drop one of them.
        let mut parallel = false;
        let socket = (o.cgroup_id, o.src_port);
        if let Some((prev, prev_ts)) = self.last_query_by_socket.get(&socket) {
            let pair = [prev.qtype.as_str(), qk.qtype.as_str()];
            if prev.name == qk.name
                && (pair == ["A", "AAAA"] || pair == ["AAAA", "A"])
                && o.ts_ns.saturating_sub(*prev_ts) <= PARALLEL_WINDOW
            {
                parallel = true;
                if let Some(p) = self.pending.get_mut(prev) {
                    p.parallel = true;
                }
            }
        }
        self.last_query_by_socket
            .insert(socket, (qk.clone(), o.ts_ns));

        self.pending.insert(
            qk,
            Pending {
                ts_ns: o.ts_ns,
                port: o.src_port,
                server: o.dst_ip,
                edns_udp_size: o.msg.edns_udp_size,
                parallel,
            },
        );
        self.interval.resolvers.entry(o.dst_ip).or_default().queries += 1;
    }

    fn client_response(&mut self, o: &Observation) {
        let qk = Self::query_key(o);
        let msg = o.msg;
        let c = &mut self.interval.counters;

        let pending = self.pending.remove(&qk);
        let server = match &pending {
            Some(p) => {
                c.responses_matched += 1;
                // Egress sees the query after NAT, ingress sees the reply after NAT is reversed.
                if p.port != o.dst_port {
                    c.nat_port_rewrites += 1;
                }
                p.server
            }
            None => {
                if self.expired.remove(&qk).is_some() {
                    c.late_responses += 1;
                    // Replace the NO_RESPONSE if it has not been aggregated yet.
                    if let Some(chain) = self.chains.get_mut(&o.cgroup_id) {
                        if let Some(i) = chain.iter().position(|x| {
                            x.rcode == NO_RESPONSE && x.name == msg.name && x.qtype == msg.qtype
                        }) {
                            chain.remove(i);
                        }
                    }
                } else {
                    debug!(cgroup_id = o.cgroup_id, id = msg.id, name = msg.name.as_str(); "Unmatched DNS response");
                    c.responses_unmatched += 1;
                }
                o.src_ip
            }
        };

        // Retries of this lookup from the same socket are answered by this response.
        let port = pending.as_ref().map(|p| p.port).unwrap_or(o.dst_port);
        let ak = Self::attempt_key(o, server, port);
        self.pending.retain(|k, p| {
            !(k.cgroup_id == ak.cgroup_id
                && k.name == ak.name
                && k.qtype == ak.qtype
                && p.server == server
                && p.port == port)
        });
        let attempt = self.attempts.remove(&ak);
        let first_ns = attempt
            .as_ref()
            .map(|a| a.first_ns)
            .or(pending.as_ref().map(|p| p.ts_ns));
        let latency = first_ns.map(|t| latency_us(t, o.ts_ns));

        if msg.truncated {
            c.truncated_responses += 1;
            if o.transport == Transport::Udp {
                self.recent_truncated.insert(
                    AttemptKey {
                        port: 0,
                        ..ak.clone()
                    },
                    o.ts_ns,
                );
            }
        }
        if msg.size > LARGE_RESPONSE_BYTES {
            c.large_responses += 1;
        }

        let resolver = self.interval.resolvers.entry(server).or_default();
        resolver.responses += 1;
        *resolver.rcodes.entry(msg.rcode.clone()).or_default() += 1;
        if msg.truncated {
            resolver.truncated += 1;
        }
        if let Some(l) = latency {
            histogram_add(&mut resolver.latency_us, l);
        }

        let mut answers = msg.answers.clone();
        answers.sort();
        answers.dedup();
        self.push_completed(
            o.cgroup_id,
            Completed {
                ts_ns: o.ts_ns,
                name: msg.name.clone(),
                qtype: msg.qtype.clone(),
                rcode: msg.rcode.clone(),
                answers,
                server: Some(server),
                latency_us: latency,
                retries: attempt.as_ref().map(|a| a.retries).unwrap_or(0),
                truncated: msg.truncated,
                tcp_fallback: attempt.as_ref().map(|a| a.tcp_fallback).unwrap_or(false),
                size: msg.size,
                edns_udp_size: pending.and_then(|p| p.edns_udp_size),
                ttl_min: msg.ttl_min,
                ttl_max: msg.ttl_max,
                ede_codes: msg.ede_codes.clone(),
            },
        );
    }

    fn served_query(&mut self, o: &Observation) {
        self.interval.counters.served_queries += 1;
        self.interval.served.entry(o.cgroup_id).or_default().queries += 1;
        self.served_pending.insert(Self::query_key(o), o.ts_ns);
    }

    fn served_response(&mut self, o: &Observation) {
        self.interval.counters.served_responses += 1;
        let served = self.interval.served.entry(o.cgroup_id).or_default();
        served.responses += 1;
        *served.rcodes.entry(o.msg.rcode.clone()).or_default() += 1;
        if let Some(t) = self.served_pending.remove(&Self::query_key(o)) {
            histogram_add(&mut served.latency_us, latency_us(t, o.ts_ns));
        }
    }

    fn push_completed(&mut self, cgroup_id: u64, completed: Completed) {
        self.chains
            .entry(cgroup_id)
            .or_default()
            .push_back(completed);
    }

    /// Times out unanswered queries and aggregates lookups older than the search-list window.
    pub fn expire(&mut self, now_ns: u64) {
        let timeout = self.timeout_ns;
        let mut timed_out = Vec::new();
        self.pending.retain(|key, p| {
            if now_ns.saturating_sub(p.ts_ns) >= timeout {
                timed_out.push((key.clone(), p.server, p.port, p.parallel, p.edns_udp_size));
                false
            } else {
                true
            }
        });
        for (key, server, port, parallel, edns_udp_size) in timed_out {
            debug!(cgroup_id = key.cgroup_id, id = key.dns_id, name = key.name.as_str(); "DNS query timed out");
            let c = &mut self.interval.counters;
            c.queries_timed_out += 1;
            if parallel {
                c.parallel_af_timeouts += 1;
            }
            self.interval.resolvers.entry(server).or_default().timeouts += 1;
            self.expired.insert(key.clone(), now_ns);
            // A retry of the same lookup may still be pending; it will report the outcome.
            let still_pending = self.pending.iter().any(|(k, p)| {
                k.cgroup_id == key.cgroup_id
                    && k.name == key.name
                    && k.qtype == key.qtype
                    && p.server == server
                    && p.port == port
            });
            if still_pending {
                continue;
            }
            let attempt = self.attempts.remove(&AttemptKey {
                cgroup_id: key.cgroup_id,
                name: key.name.clone(),
                qtype: key.qtype.clone(),
                server,
                port,
            });
            self.push_completed(
                key.cgroup_id,
                Completed {
                    ts_ns: now_ns,
                    name: key.name,
                    qtype: key.qtype,
                    rcode: NO_RESPONSE.into(),
                    answers: vec![],
                    server: Some(server),
                    latency_us: None,
                    retries: attempt.as_ref().map(|a| a.retries).unwrap_or(0),
                    truncated: false,
                    tcp_fallback: false,
                    size: 0,
                    edns_udp_size,
                    ttl_min: None,
                    ttl_max: None,
                    ede_codes: vec![],
                },
            );
        }

        self.attempts
            .retain(|_, a| now_ns.saturating_sub(a.first_ns) < 2 * timeout);
        let mut unanswered: Vec<u64> = Vec::new();
        self.served_pending.retain(|k, t| {
            let keep = now_ns.saturating_sub(*t) < timeout;
            if !keep {
                unanswered.push(k.cgroup_id);
            }
            keep
        });
        for cgroup_id in unanswered {
            self.interval
                .served
                .entry(cgroup_id)
                .or_default()
                .unanswered += 1;
        }
        self.expired
            .retain(|_, t| now_ns.saturating_sub(*t) < LATE_RESPONSE_WINDOW);
        self.recent_truncated
            .retain(|_, t| now_ns.saturating_sub(*t) < TCP_FALLBACK_WINDOW);
        self.last_query_by_socket
            .retain(|_, (_, t)| now_ns.saturating_sub(*t) < SEC);

        self.flush_chains(now_ns.saturating_sub(CHAIN_WINDOW));
    }

    /// Aggregates finished lookups at or before `cutoff_ns`, grouping search-list queries.
    fn flush_chains(&mut self, cutoff_ns: u64) {
        let cgroups: Vec<u64> = self.chains.keys().copied().collect();
        for cgroup_id in cgroups {
            let Some(buffer) = self.chains.get_mut(&cgroup_id) else {
                continue;
            };
            let flush_count = buffer.iter().take_while(|c| c.ts_ns <= cutoff_ns).count();
            if flush_count == 0 {
                continue;
            }
            let classes = classify_chains(buffer, flush_count);
            let flushed: Vec<Completed> = buffer.drain(..flush_count).collect();
            if buffer.is_empty() {
                self.chains.remove(&cgroup_id);
            }
            for (item, class) in flushed.into_iter().zip(classes) {
                self.record(cgroup_id, item, class);
            }
        }
    }

    fn record(&mut self, cgroup_id: u64, c: Completed, class: ChainClass) {
        let coarse = self.success_detail == SuccessDetail::Names && !c.failed();
        let key = LookupKey {
            cgroup_id,
            name: c.name,
            qtype: c.qtype,
            rcode: c.rcode,
            answers: if coarse { vec![] } else { c.answers },
            server: c.server,
            expansion_of: match &class {
                ChainClass::Expansion(base) => Some(base.clone()),
                _ => None,
            },
        };
        let agg = self.interval.lookups.entry(key).or_default();
        agg.count += 1;
        if let Some(l) = c.latency_us {
            histogram_add(&mut agg.latency_us, l);
        }
        agg.retries += c.retries;
        agg.truncated += c.truncated as u64;
        agg.tcp_fallbacks += c.tcp_fallback as u64;
        agg.max_response_bytes = agg.max_response_bytes.max(c.size);
        agg.edns_udp_size = agg.edns_udp_size.max(c.edns_udp_size);
        if !coarse {
            agg.ttl_min = match (agg.ttl_min, c.ttl_min) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            };
            agg.ttl_max = agg.ttl_max.max(c.ttl_max);
        }
        agg.ede_codes.extend(c.ede_codes);
        if let ChainClass::Final(queries) = class {
            agg.resolutions += 1;
            agg.queries_in_resolutions += queries as u64;
        }
    }

    /// Returns the elapsed interval and resets it. Lookups younger than the search-list window
    /// and pending queries carry over to the next interval.
    pub fn take(&mut self, now_ns: u64) -> Interval {
        self.flush_chains(now_ns.saturating_sub(CHAIN_WINDOW));
        let mut interval = std::mem::take(&mut self.interval);
        interval.counters.pending_queries = self.pending.len() as u64;
        interval
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum ChainClass {
    Single,
    /// The answer the application got; the value is the number of queries it took.
    Final(usize),
    /// A failed search-list query for the given name.
    Expansion(String),
}

/// Candidate names `name` may have been expanded from: strips known search suffixes, and any
/// suffix whose remaining prefix was itself queried (covers arbitrary search domains).
fn candidate_bases<'a, 'b>(
    name: &'a str,
    names: &'b HashSet<&str>,
) -> impl Iterator<Item = &'a str> + use<'a, 'b> {
    name.match_indices('.').filter_map(move |(i, _)| {
        let prefix = &name[..i];
        let suffix = &name[i + 1..];
        let known = SEARCH_SUFFIXES.contains(&suffix)
            || suffix
                .split_once('.')
                .is_some_and(|(_, rest)| SEARCH_SUFFIXES.contains(&rest));
        (known || names.contains(prefix)).then_some(prefix)
    })
}

struct Group<'a> {
    members: Vec<usize>,
    first_name: &'a str,
    /// More than one distinct name, and at least one failure: the only groups that can be a chain.
    distinct: bool,
    failed: bool,
}

/// Classifies the first `flush_count` items. A chain is two or more distinct names in one cgroup,
/// within `CHAIN_WINDOW`, that share a base name and include at least one failure.
fn classify_chains(items: &VecDeque<Completed>, flush_count: usize) -> Vec<ChainClass> {
    let names: HashSet<&str> = items.iter().map(|c| c.name.as_str()).collect();
    let mut groups: HashMap<(&str, &str), Group> = HashMap::new();
    for (i, c) in items.iter().enumerate() {
        let name = c.name.as_str();
        for base in std::iter::once(name).chain(candidate_bases(name, &names)) {
            let g = groups.entry((c.qtype.as_str(), base)).or_insert(Group {
                members: Vec::new(),
                first_name: name,
                distinct: false,
                failed: false,
            });
            g.members.push(i);
            g.distinct |= g.first_name != name;
            g.failed |= c.failed();
        }
    }

    (0..flush_count)
        .map(|i| {
            let item = &items[i];
            let name = item.name.as_str();
            let mut best: Option<(&str, Vec<usize>)> = None;
            for base in candidate_bases(name, &names).chain(std::iter::once(name)) {
                let Some(g) = groups.get(&(item.qtype.as_str(), base)) else {
                    continue;
                };
                if !g.distinct || !g.failed {
                    continue;
                }
                let members: Vec<usize> = g
                    .members
                    .iter()
                    .copied()
                    .filter(|&j| items[j].ts_ns.abs_diff(item.ts_ns) <= CHAIN_WINDOW)
                    .collect();
                let distinct: HashSet<&str> =
                    members.iter().map(|&j| items[j].name.as_str()).collect();
                if distinct.len() < 2 || !members.iter().any(|&j| items[j].failed()) {
                    continue;
                }
                if best.as_ref().is_none_or(|(_, b)| members.len() > b.len()) {
                    best = Some((base, members));
                }
            }
            let Some((base, members)) = best else {
                return ChainClass::Single;
            };
            // The answer the application got: the first success, else the bare name, else the last.
            let final_idx = members
                .iter()
                .copied()
                .filter(|&j| !items[j].failed())
                .min_by_key(|&j| items[j].ts_ns)
                .or_else(|| members.iter().copied().find(|&j| items[j].name == base))
                .unwrap_or_else(|| *members.iter().max_by_key(|&&j| items[j].ts_ns).unwrap());
            if final_idx == i {
                ChainClass::Final(members.len())
            } else if name == base {
                // The bare name is never an expansion, for example a caching resolver's
                // upstream query for the same name in the same cgroup.
                ChainClass::Single
            } else {
                ChainClass::Expansion(base.to_string())
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    const SERVER: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 100, 0, 10));
    const CLIENT: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5));

    fn msg(id: u16, name: &str, qtype: &str, response: Option<&str>) -> DnsMessage {
        DnsMessage {
            id,
            is_response: response.is_some(),
            rcode: response.unwrap_or("NOERROR").into(),
            name: name.into(),
            qtype: qtype.into(),
            answers: vec![],
            truncated: false,
            size: 100,
            edns_udp_size: None,
            ede_codes: vec![],
            ttl_min: None,
            ttl_max: None,
        }
    }

    fn query(agg: &mut DnsAggregator, cg: u64, port: u16, m: &DnsMessage, ts: u64, t: Transport) {
        agg.observe(&Observation {
            cgroup_id: cg,
            direction: Direction::Egress,
            transport: t,
            src_ip: CLIENT,
            dst_ip: SERVER,
            src_port: port,
            dst_port: 53,
            ts_ns: ts,
            msg: m,
        });
    }

    fn respond(agg: &mut DnsAggregator, cg: u64, port: u16, m: &DnsMessage, ts: u64) {
        agg.observe(&Observation {
            cgroup_id: cg,
            direction: Direction::Ingress,
            transport: Transport::Udp,
            src_ip: SERVER,
            dst_ip: CLIENT,
            src_port: 53,
            dst_port: port,
            ts_ns: ts,
            msg: m,
        });
    }

    fn lookup(agg: &mut DnsAggregator, cg: u64, id: u16, name: &str, rcode: &str, ts: u64) {
        query(
            agg,
            cg,
            40000 + id,
            &msg(id, name, "A", None),
            ts,
            Transport::Udp,
        );
        respond(
            agg,
            cg,
            40000 + id,
            &msg(id, name, "A", Some(rcode)),
            ts + 2 * MS,
        );
    }

    fn agg() -> DnsAggregator {
        DnsAggregator::new(5 * SEC, SuccessDetail::Full)
    }

    #[test]
    fn test_lookup_latency_retries_and_resolver_stats() {
        let mut a = agg();
        let q = msg(1, "api.example.com", "A", None);
        query(&mut a, 7, 40000, &q, SEC, Transport::Udp);
        query(
            &mut a,
            7,
            40000,
            &msg(2, "api.example.com", "A", None),
            2 * SEC,
            Transport::Udp,
        );
        respond(
            &mut a,
            7,
            40000,
            &msg(2, "api.example.com", "A", Some("NOERROR")),
            2 * SEC + 3 * MS,
        );
        a.expire(10 * SEC);
        let i = a.take(10 * SEC);

        let (key, agg) = i.lookups.iter().next().unwrap();
        assert_eq!(key.server, Some(SERVER));
        assert_eq!(agg.retries, 1);
        // Latency is measured from the first attempt, as the application sees it.
        assert_eq!(agg.latency_us.max, 1_003_000);
        assert_eq!(i.counters.retransmits, 1);
        let r = &i.resolvers[&SERVER];
        assert_eq!((r.queries, r.responses, r.timeouts), (2, 1, 0));
    }

    #[test]
    fn test_nat_port_rewrite_still_matches() {
        let mut a = agg();
        query(
            &mut a,
            7,
            18060,
            &msg(6267, "x.example.com", "AAAA", None),
            SEC,
            Transport::Udp,
        );
        respond(
            &mut a,
            7,
            6786,
            &msg(6267, "x.example.com", "AAAA", Some("NXDOMAIN")),
            SEC + MS,
        );
        a.expire(20 * SEC);
        let i = a.take(20 * SEC);
        assert_eq!(i.counters.responses_matched, 1);
        assert_eq!(i.counters.nat_port_rewrites, 1);
        assert_eq!(i.counters.queries_timed_out, 0);
    }

    #[test]
    fn test_parallel_a_aaaa_timeout_and_late_response() {
        let mut a = agg();
        query(
            &mut a,
            7,
            40000,
            &msg(1, "x.example.com", "A", None),
            SEC,
            Transport::Udp,
        );
        query(
            &mut a,
            7,
            40000,
            &msg(2, "x.example.com", "AAAA", None),
            SEC + 100_000,
            Transport::Udp,
        );
        respond(
            &mut a,
            7,
            40000,
            &msg(1, "x.example.com", "A", Some("NOERROR")),
            SEC + MS,
        );
        a.expire(7 * SEC);
        // The AAAA answer arrives after the timeout, before the lookup is aggregated.
        respond(
            &mut a,
            7,
            40000,
            &msg(2, "x.example.com", "AAAA", Some("NOERROR")),
            8 * SEC,
        );
        a.expire(20 * SEC);
        let i = a.take(20 * SEC);
        assert_eq!(i.counters.parallel_af_timeouts, 1);
        assert_eq!(i.counters.late_responses, 1);
        assert!(i.lookups.keys().all(|k| k.rcode == "NOERROR"));
    }

    #[test]
    fn test_truncated_then_tcp_fallback() {
        let mut a = agg();
        let mut tc = msg(1, "big.example.com", "TXT", Some("NOERROR"));
        tc.truncated = true;
        query(
            &mut a,
            7,
            40000,
            &msg(1, "big.example.com", "TXT", None),
            SEC,
            Transport::Udp,
        );
        respond(&mut a, 7, 40000, &tc, SEC + MS);
        query(
            &mut a,
            7,
            40001,
            &msg(2, "big.example.com", "TXT", None),
            SEC + 2 * MS,
            Transport::Tcp,
        );
        respond(
            &mut a,
            7,
            40001,
            &msg(2, "big.example.com", "TXT", Some("NOERROR")),
            SEC + 5 * MS,
        );
        let i = a.take(10 * SEC);
        assert_eq!(i.counters.truncated_responses, 1);
        assert_eq!(i.counters.tcp_fallbacks, 1);
        let agg = &i.lookups.values().next().unwrap();
        assert_eq!((agg.count, agg.truncated, agg.tcp_fallbacks), (2, 1, 1));
    }

    #[test]
    fn test_search_list_chain_is_classified() {
        let mut a = agg();
        // ndots:5 with search "team-a.svc.cluster.local svc.cluster.local cluster.local".
        lookup(
            &mut a,
            7,
            1,
            "github.com.team-a.svc.cluster.local",
            "NXDOMAIN",
            SEC,
        );
        lookup(
            &mut a,
            7,
            2,
            "github.com.svc.cluster.local",
            "NXDOMAIN",
            SEC + 3 * MS,
        );
        lookup(
            &mut a,
            7,
            3,
            "github.com.cluster.local",
            "NXDOMAIN",
            SEC + 6 * MS,
        );
        lookup(&mut a, 7, 4, "github.com", "NOERROR", SEC + 9 * MS);
        let i = a.take(10 * SEC);

        let final_ = i
            .lookups
            .iter()
            .find(|(k, _)| k.name == "github.com")
            .unwrap();
        assert_eq!(final_.0.expansion_of, None);
        assert_eq!(
            (final_.1.resolutions, final_.1.queries_in_resolutions),
            (1, 4)
        );
        let expansions: Vec<_> = i
            .lookups
            .keys()
            .filter(|k| k.expansion_of.is_some())
            .collect();
        assert_eq!(expansions.len(), 3);
        assert!(expansions
            .iter()
            .all(|k| k.expansion_of.as_deref() == Some("github.com")));
    }

    #[test]
    fn test_direct_nxdomain_is_not_an_expansion() {
        let mut a = agg();
        for n in 0..50 {
            let name = format!("svc{n}.loadtest.svc.cluster.local");
            lookup(&mut a, 7, n, &name, "NXDOMAIN", SEC + n as u64 * MS);
        }
        let i = a.take(10 * SEC);
        assert_eq!(i.lookups.len(), 50);
        assert!(i.lookups.keys().all(|k| k.expansion_of.is_none()));
    }

    #[test]
    fn test_success_detail_names_keeps_errors_in_full() {
        let mut a = DnsAggregator::new(5 * SEC, SuccessDetail::Names);
        let mut ok = msg(1, "a.example.com", "A", Some("NOERROR"));
        ok.answers = vec!["10.0.0.1".into()];
        query(
            &mut a,
            7,
            40000,
            &msg(1, "a.example.com", "A", None),
            SEC,
            Transport::Udp,
        );
        respond(&mut a, 7, 40000, &ok, SEC + MS);
        let mut fail = msg(2, "b.example.com", "A", Some("SERVFAIL"));
        fail.ede_codes = vec![22];
        query(
            &mut a,
            7,
            40001,
            &msg(2, "b.example.com", "A", None),
            SEC,
            Transport::Udp,
        );
        respond(&mut a, 7, 40001, &fail, SEC + MS);
        let i = a.take(10 * SEC);
        let ok = i
            .lookups
            .iter()
            .find(|(k, _)| k.rcode == "NOERROR")
            .unwrap();
        assert!(ok.0.answers.is_empty());
        let fail = i
            .lookups
            .iter()
            .find(|(k, _)| k.rcode == "SERVFAIL")
            .unwrap();
        assert_eq!(
            fail.1.ede_codes.iter().copied().collect::<Vec<_>>(),
            vec![22]
        );
    }

    #[test]
    fn test_served_latency_and_unanswered() {
        let mut a = agg();
        let serve = |a: &mut DnsAggregator, dir, m: &DnsMessage, ts| {
            a.observe(&Observation {
                cgroup_id: 9,
                direction: dir,
                transport: Transport::Udp,
                src_ip: CLIENT,
                dst_ip: SERVER,
                src_port: 40000,
                dst_port: 53,
                ts_ns: ts,
                msg: m,
            })
        };
        serve(
            &mut a,
            Direction::Ingress,
            &msg(1, "a.example.com", "A", None),
            SEC,
        );
        serve(
            &mut a,
            Direction::Egress,
            &msg(1, "a.example.com", "A", Some("SERVFAIL")),
            SEC + 4 * MS,
        );
        serve(
            &mut a,
            Direction::Ingress,
            &msg(2, "b.example.com", "A", None),
            SEC,
        );
        a.expire(20 * SEC);
        let i = a.take(20 * SEC);
        let s = &i.served[&9];
        assert_eq!((s.queries, s.responses, s.unanswered), (2, 1, 1));
        assert_eq!(s.rcodes["SERVFAIL"], 1);
        assert_eq!(s.latency_us.max, 4000);
        assert!(i.lookups.is_empty());
    }

    #[test]
    fn test_local_stub_forwarding_is_not_a_retry() {
        let mut a = agg();
        let upstream: IpAddr = "172.16.0.2".parse().unwrap();
        // Client to the stub, then the stub (same cgroup) to its upstream.
        query(
            &mut a,
            7,
            40000,
            &msg(1, "x.example.com", "A", None),
            SEC,
            Transport::Udp,
        );
        a.observe(&Observation {
            cgroup_id: 7,
            direction: Direction::Egress,
            transport: Transport::Udp,
            src_ip: CLIENT,
            dst_ip: upstream,
            src_port: 50000,
            dst_port: 53,
            ts_ns: SEC + MS,
            msg: &msg(2, "x.example.com", "A", None),
        });
        a.observe(&Observation {
            cgroup_id: 7,
            direction: Direction::Ingress,
            transport: Transport::Udp,
            src_ip: upstream,
            dst_ip: CLIENT,
            src_port: 53,
            dst_port: 50000,
            ts_ns: SEC + 3 * MS,
            msg: &msg(2, "x.example.com", "A", Some("NOERROR")),
        });
        respond(
            &mut a,
            7,
            40000,
            &msg(1, "x.example.com", "A", Some("NOERROR")),
            SEC + 4 * MS,
        );
        let i = a.take(10 * SEC);
        assert_eq!(i.counters.retransmits, 0);
        assert_eq!(i.counters.responses_matched, 2);
        assert!(i.lookups.keys().all(|k| k.expansion_of.is_none()));
        assert!(i.lookups.values().all(|v| v.latency_us.count == 1));
    }

    #[test]
    fn test_concurrent_lookups_from_different_sockets_are_not_retries() {
        let mut a = agg();
        query(
            &mut a,
            7,
            40000,
            &msg(1, "x.example.com", "A", None),
            SEC,
            Transport::Udp,
        );
        query(
            &mut a,
            7,
            40001,
            &msg(2, "x.example.com", "A", None),
            SEC + 10_000,
            Transport::Udp,
        );
        respond(
            &mut a,
            7,
            40000,
            &msg(1, "x.example.com", "A", Some("NOERROR")),
            SEC + MS,
        );
        respond(
            &mut a,
            7,
            40001,
            &msg(2, "x.example.com", "A", Some("NOERROR")),
            SEC + MS,
        );
        let i = a.take(10 * SEC);
        assert_eq!(i.counters.retransmits, 0);
        assert_eq!(i.counters.responses_matched, 2);
        assert_eq!(i.lookups.values().next().unwrap().count, 2);
    }

    #[test]
    fn test_unmatched_response_is_still_a_lookup() {
        let mut a = agg();
        respond(
            &mut a,
            7,
            40000,
            &msg(1, "via-proxy.example.com", "A", Some("NOERROR")),
            SEC,
        );
        let i = a.take(10 * SEC);
        assert_eq!(i.counters.responses_unmatched, 1);
        assert_eq!(i.lookups.len(), 1);
    }
}

#[cfg(test)]
mod bench {
    use super::*;
    use std::net::Ipv4Addr;

    /// Simulates dnsperf at 10k qps for 10 s through the aggregator. Run with --ignored.
    #[test]
    #[ignore]
    fn bench_aggregator_10k_qps() {
        let server = IpAddr::V4(Ipv4Addr::new(10, 100, 0, 10));
        let client = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5));
        let mut a = DnsAggregator::new(15 * SEC, SuccessDetail::Full);
        let names: Vec<String> = (0..200)
            .map(|i| format!("svc{i}.loadtest.svc.cluster.local"))
            .collect();
        let start = std::time::Instant::now();
        let mut t = SEC;
        let mut next_expire = 2 * SEC;
        for i in 0..100_000u64 {
            let name = &names[(i % 200) as usize];
            let mut m = DnsMessage {
                id: i as u16,
                is_response: false,
                rcode: "NOERROR".into(),
                name: name.clone(),
                qtype: "A".into(),
                answers: vec![],
                truncated: false,
                size: 100,
                edns_udp_size: None,
                ede_codes: vec![],
                ttl_min: None,
                ttl_max: None,
            };
            let port = 30000 + (i % 20) as u16;
            let o = |m: &DnsMessage, dir, ts| Observation {
                cgroup_id: 7,
                direction: dir,
                transport: Transport::Udp,
                src_ip: client,
                dst_ip: server,
                src_port: port,
                dst_port: 53,
                ts_ns: ts,
                msg: unsafe { &*(m as *const DnsMessage) },
            };
            a.observe(&o(&m, Direction::Egress, t));
            m.is_response = true;
            m.rcode = "NXDOMAIN".into();
            a.observe(&o(&m, Direction::Ingress, t + 200_000));
            t += 100_000;
            if t >= next_expire {
                a.expire(t);
                next_expire += SEC;
            }
        }
        let i = a.take(t + 10 * SEC);
        let elapsed = start.elapsed();
        eprintln!(
            "100k lookups in {elapsed:?} ({:.1} µs/lookup), {} entries",
            elapsed.as_micros() as f64 / 100_000.0,
            i.lookups.len()
        );
    }
}
