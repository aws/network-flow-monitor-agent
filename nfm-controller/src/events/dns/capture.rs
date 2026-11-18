// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//! Loads the DNS `cgroup_skb` programs and reads their ring buffer on a dedicated thread.

use anyhow::{Context, Result};
use aya::{
    maps::{MapData, PerCpuArray, RingBuf},
    programs::{CgroupAttachMode, CgroupSkb, CgroupSkbAttachType},
    Ebpf,
};
use log::{error, info, warn};
use std::fs::File;
use std::net::IpAddr;
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use nfm_common::dns::{
    DnsBpfCounters, DnsEventMeta, DNS_DIR_EGRESS, DNS_EGRESS_PROGRAM_NAME,
    DNS_INGRESS_PROGRAM_NAME, NFM_DNS_COUNTERS_MAP_NAME, NFM_DNS_EVENTS_MAP_NAME,
};

use super::aggregator::{Direction, DnsAggregator, Observation, SuccessDetail};
use super::build_dns_stats;
use super::cgroup_resolver::CgroupResolver;
use super::decode::decode_message;
use super::packet::{
    parse_icmp_dns_unreachable, parse_packet, split_tcp_messages, PacketError, Transport,
};
use crate::kubernetes::kubernetes_metadata_collector::PodUidInfo;
use crate::reports::report::DnsStats;

const QUERY_TIMEOUT_NS: u64 = 15_000_000_000;
const POLL_TIMEOUT_MS: i32 = 100;
const EXPIRE_PERIOD: Duration = Duration::from_secs(1);
const META_LEN: usize = std::mem::size_of::<DnsEventMeta>();

pub struct DnsState {
    pub aggregator: DnsAggregator,
    pub resolver: CgroupResolver,
}

impl DnsState {
    pub fn new(cgroup_root: &str, retention: Duration, success_detail: SuccessDetail) -> Self {
        Self {
            aggregator: DnsAggregator::new(QUERY_TIMEOUT_NS, success_detail),
            resolver: CgroupResolver::new(cgroup_root, retention),
        }
    }

    /// Handles one ring buffer record: `DnsEventMeta` followed by the packet from its IP header.
    pub fn process_sample(&mut self, sample: &[u8], now: Instant) {
        self.aggregator.counters().records_read += 1;
        if sample.len() < META_LEN {
            self.aggregator.counters().packet_parse_errors += 1;
            return;
        }
        let meta: DnsEventMeta = unsafe { std::ptr::read_unaligned(sample.as_ptr() as *const _) };
        let end = (META_LEN + meta.captured_len as usize).min(sample.len());
        let raw_pkt = &sample[META_LEN..end];
        let pkt = match parse_packet(raw_pkt) {
            Ok(pkt) => pkt,
            Err(PacketError::UnsupportedL4) => {
                match parse_icmp_dns_unreachable(raw_pkt) {
                    Some(icmp) => self.aggregator.icmp_unreachable(icmp.original_dst),
                    None => self.aggregator.counters().packet_parse_errors += 1,
                }
                return;
            }
            Err(_) => {
                self.aggregator.counters().packet_parse_errors += 1;
                return;
            }
        };

        let messages = match pkt.transport {
            Transport::Udp => vec![pkt.payload],
            Transport::Tcp => {
                let split = split_tcp_messages(pkt.payload);
                self.aggregator.counters().tcp_messages += split.messages.len() as u64;
                if split.incomplete {
                    self.aggregator.counters().tcp_multi_segment += 1;
                }
                split.messages
            }
        };
        if messages.is_empty() {
            return;
        }

        if self.resolver.resolve(meta.cgroup_id, now).is_none() {
            self.aggregator.counters().cgroups_unresolved += 1;
        }
        let direction = if meta.direction == DNS_DIR_EGRESS {
            Direction::Egress
        } else {
            Direction::Ingress
        };
        for raw in messages {
            match decode_message(raw) {
                Ok(msg) => {
                    self.aggregator.counters().messages_decoded += 1;
                    self.aggregator.observe(&Observation {
                        cgroup_id: meta.cgroup_id,
                        direction,
                        transport: pkt.transport,
                        src_ip: pkt.src_ip,
                        dst_ip: pkt.dst_ip,
                        src_port: pkt.src_port,
                        dst_port: pkt.dst_port,
                        ts_ns: meta.timestamp_ns,
                        msg: &msg,
                    });
                }
                Err(_) => self.aggregator.counters().messages_decode_failed += 1,
            }
        }
    }
}

/// CLOCK_BOOTTIME in nanoseconds, the clock of `bpf_ktime_get_boot_ns`.
pub fn boot_time_ns() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut ts) };
    ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64
}

pub struct DnsCapture {
    state: Arc<Mutex<DnsState>>,
    bpf_counters: PerCpuArray<MapData, DnsBpfCounters>,
    bpf_counters_published: DnsBpfCounters,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl DnsCapture {
    /// Loads and attaches the programs. Needs CAP_BPF and CAP_NET_ADMIN (or CAP_SYS_ADMIN), so it
    /// must run before capabilities are dropped.
    pub fn start(
        ebpf: &mut Ebpf,
        cgroup: &str,
        retention: Duration,
        success_detail: SuccessDetail,
    ) -> Result<Self> {
        for (name, attach_type) in [
            (DNS_EGRESS_PROGRAM_NAME, CgroupSkbAttachType::Egress),
            (DNS_INGRESS_PROGRAM_NAME, CgroupSkbAttachType::Ingress),
        ] {
            let cgroup_file =
                File::open(cgroup).context(format!("cgroup file not found: {cgroup}"))?;
            let program: &mut CgroupSkb = ebpf
                .program_mut(name)
                .context(format!("Program {name} not found"))?
                .try_into()
                .context(format!("Program {name} is not cgroup_skb"))?;
            program
                .load()
                .context(format!("Failed to load {name} into the kernel"))?;
            // On kernels >= 5.7 aya attaches through a BPF link, which always coexists with other
            // programs on the cgroup and rejects any attach flags.
            program
                .attach(cgroup_file, attach_type, CgroupAttachMode::Single)
                .context(format!("Failed to attach {name} to cgroup {cgroup}"))?;
        }

        let events = RingBuf::try_from(
            ebpf.take_map(NFM_DNS_EVENTS_MAP_NAME)
                .context("DNS events map not found")?,
        )?;
        let bpf_counters = PerCpuArray::try_from(
            ebpf.take_map(NFM_DNS_COUNTERS_MAP_NAME)
                .context("DNS counters map not found")?,
        )?;
        info!("DNS capture attached");

        let state = Arc::new(Mutex::new(DnsState::new(cgroup, retention, success_detail)));
        let stop = Arc::new(AtomicBool::new(false));
        let thread = {
            let state = Arc::clone(&state);
            let stop = Arc::clone(&stop);
            std::thread::Builder::new()
                .name("nfm-dns".into())
                .spawn(move || read_loop(events, state, stop))?
        };

        Ok(Self {
            state,
            bpf_counters,
            bpf_counters_published: DnsBpfCounters::default(),
            stop,
            thread: Some(thread),
        })
    }

    fn bpf_counters_delta(&mut self) -> DnsBpfCounters {
        let mut total = DnsBpfCounters::default();
        match self.bpf_counters.get(&0, 0) {
            Ok(per_cpu) => {
                for c in per_cpu.iter() {
                    total.packets_matched += c.packets_matched;
                    total.packets_truncated += c.packets_truncated;
                    total.output_errors += c.output_errors;
                }
            }
            Err(e) => warn!("Failed to read DNS BPF counters: {e}"),
        }
        let prev = std::mem::replace(&mut self.bpf_counters_published, total);
        DnsBpfCounters {
            packets_matched: total.packets_matched.saturating_sub(prev.packets_matched),
            packets_truncated: total
                .packets_truncated
                .saturating_sub(prev.packets_truncated),
            output_errors: total.output_errors.saturating_sub(prev.output_errors),
        }
    }

    /// Returns the DNS stats of the elapsed interval, attributed to pods, and resets them.
    pub fn take_stats(
        &mut self,
        resolve_pod: impl Fn(&str) -> Option<PodUidInfo>,
        resolve_pod_ip: impl Fn(&IpAddr) -> Option<&'static str>,
    ) -> DnsStats {
        let bpf = self.bpf_counters_delta();
        let mut state = self.state.lock().unwrap();
        let interval = state.aggregator.take(boot_time_ns());
        // Drops cgroups that have been gone for longer than the retention.
        state.resolver.prune(Instant::now());
        let resolver_counters = state.resolver.counters();
        let mut stats = build_dns_stats(
            interval,
            |id| state.resolver.cached(id),
            resolve_pod,
            resolve_pod_ip,
        );
        drop(state);

        let counters = &mut stats.counters;
        counters.bpf_packets_matched = bpf.packets_matched;
        counters.bpf_packets_truncated = bpf.packets_truncated;
        counters.records_dropped = bpf.output_errors;
        counters.cgroup_scans = resolver_counters.scans;
        counters.cgroups_cached = resolver_counters.cached;
        counters.distinct_lookups = stats.lookups.len() as u64;
        counters.lookups_json_bytes = serde_json::to_vec(&stats.lookups)
            .map(|v| v.len() as u64)
            .unwrap_or_default();
        stats
    }
}

impl Drop for DnsCapture {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

fn read_loop(mut events: RingBuf<MapData>, state: Arc<Mutex<DnsState>>, stop: Arc<AtomicBool>) {
    let mut pollfd = libc::pollfd {
        fd: events.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    let mut last_expire = Instant::now();

    while !stop.load(Ordering::Relaxed) {
        let ret = unsafe { libc::poll(&mut pollfd, 1, POLL_TIMEOUT_MS) };
        if ret < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() != std::io::ErrorKind::Interrupted {
                error!("DNS ring buffer poll failed: {err}");
                std::thread::sleep(Duration::from_millis(POLL_TIMEOUT_MS as u64));
            }
            continue;
        }

        let now = Instant::now();
        {
            let mut st = state.lock().unwrap();
            while let Some(item) = events.next() {
                st.process_sample(&item, now);
            }
            if now.duration_since(last_expire) >= EXPIRE_PERIOD {
                st.aggregator.expire(boot_time_ns());
                last_expire = now;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::events::dns::decode::tests::{build_query, build_response};
    use crate::events::dns::packet::tests::ipv4_udp;
    use nfm_common::dns::DNS_DIR_INGRESS;
    use simple_dns::{rdata::RData, rdata::A, RCODE, TYPE};
    use std::os::unix::fs::MetadataExt;

    fn sample(cgroup_id: u64, direction: u8, pkt: &[u8], ts_ns: u64) -> Vec<u8> {
        let meta = DnsEventMeta {
            cgroup_id,
            timestamp_ns: ts_ns,
            pkt_len: pkt.len() as u32,
            captured_len: pkt.len() as u32,
            direction,
            _pad: [0; 7],
        };
        let mut out = unsafe {
            std::slice::from_raw_parts(&meta as *const _ as *const u8, META_LEN).to_vec()
        };
        out.extend_from_slice(pkt);
        // Ring buffer records are sized by bucket, so bytes follow the packet.
        out.extend_from_slice(&[0; 5]);
        out
    }

    #[test]
    fn test_process_sample_end_to_end() {
        let root = tempfile::tempdir().unwrap();
        let uid = "0f4d8b52-6e3a-4c1e-9b7a-1d2e3f4a5b6c";
        let dir = root.path().join(format!("kubepods/besteffort/pod{uid}"));
        std::fs::create_dir_all(&dir).unwrap();
        let cgroup_id = std::fs::metadata(&dir).unwrap().ino();

        let mut state = DnsState::new(
            root.path().to_str().unwrap(),
            Duration::from_secs(60),
            SuccessDetail::Full,
        );
        let now = Instant::now();
        let query = ipv4_udp(
            [10, 0, 0, 5],
            [172, 20, 0, 10],
            40000,
            53,
            &build_query(3, "db.internal.example", TYPE::A),
        );
        state.process_sample(
            &sample(cgroup_id, DNS_DIR_EGRESS, &query, 1_000_000_000),
            now,
        );
        let resp = ipv4_udp(
            [172, 20, 0, 10],
            [10, 0, 0, 5],
            53,
            40000,
            &build_response(
                3,
                "db.internal.example",
                TYPE::A,
                RCODE::NoError,
                vec![RData::A(A {
                    address: 0x0a000063,
                })],
            ),
        );
        state.process_sample(
            &sample(cgroup_id, DNS_DIR_INGRESS, &resp, 1_002_000_000),
            now,
        );
        // Garbage after a valid IP/UDP header counts as a decode failure.
        let junk = ipv4_udp([10, 0, 0, 5], [172, 20, 0, 10], 40001, 53, &[1, 2, 3]);
        state.process_sample(
            &sample(cgroup_id, DNS_DIR_EGRESS, &junk, 1_003_000_000),
            now,
        );

        let interval = state.aggregator.take(10_000_000_000);
        let counters = interval.counters;
        assert_eq!(counters.messages_decoded, 2);
        assert_eq!(counters.messages_decode_failed, 1);
        assert_eq!(counters.responses_matched, 1);
        assert_eq!(counters.cgroups_unresolved, 0);

        let stats = build_dns_stats(interval, |id| state.resolver.cached(id), |_| None, |_| None);
        assert_eq!(stats.lookups.len(), 1);
        let entry = &stats.lookups[0];
        assert_eq!(entry.origin.pod_uid.as_deref(), Some(uid));
        assert_eq!(entry.answers, vec!["10.0.0.99"]);
        // Latency comes from the BPF timestamps.
        assert_eq!(entry.latency_us.max, 2000);
        assert_eq!(entry.server.as_deref(), Some("172.20.0.10"));
        assert_eq!(stats.resolvers.len(), 1);
    }
}
