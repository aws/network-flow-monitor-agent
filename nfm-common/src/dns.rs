// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//! Types shared between the `cgroup_skb` DNS capture programs and user space.

pub const DNS_EGRESS_PROGRAM_NAME: &str = "nfm_dns_egress";
pub const DNS_INGRESS_PROGRAM_NAME: &str = "nfm_dns_ingress";
pub const NFM_DNS_EVENTS_MAP_NAME: &str = "NFM_DNS_EVENTS";
pub const NFM_DNS_COUNTERS_MAP_NAME: &str = "NFM_DNS_COUNTERS";

pub const DNS_PORT: u16 = 53;

pub const DNS_DIR_EGRESS: u8 = 0;
pub const DNS_DIR_INGRESS: u8 = 1;

/// Largest packet prefix copied to user space. DNS messages are at most 65535 bytes.
pub const DNS_MAX_CAPTURE_LEN: u32 = 65_535;

/// Default ring buffer size, overridden at load time. Must be a power of two.
pub const NFM_DNS_EVENTS_RB_BYTE_SIZE: u32 = 4 * 1024 * 1024;

/// Prepended by BPF to every captured packet. The packet bytes, starting at the IP header, follow.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DnsEventMeta {
    pub cgroup_id: u64,
    pub timestamp_ns: u64,
    pub pkt_len: u32,
    pub captured_len: u32,
    pub direction: u8,
    pub _pad: [u8; 7],
}

/// Per-CPU counters maintained by the DNS capture programs.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DnsBpfCounters {
    pub packets_matched: u64,
    pub packets_truncated: u64,
    pub output_errors: u64,
}
