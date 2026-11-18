// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//! `cgroup_skb` programs that forward DNS packets (port 53, UDP or TCP) to user space.
//! Packets start at the IP header. Every path returns 1 so traffic is never dropped.

use core::ffi::c_void;

use aya_ebpf::{
    helpers::{bpf_ktime_get_boot_ns, bpf_skb_cgroup_id, bpf_skb_load_bytes},
    macros::{cgroup_skb, map},
    maps::{PerCpuArray, RingBuf},
    programs::SkBuffContext,
};

use nfm_common::dns::{
    DnsBpfCounters, DnsEventMeta, DNS_DIR_EGRESS, DNS_DIR_INGRESS, DNS_MAX_CAPTURE_LEN, DNS_PORT,
    NFM_DNS_EVENTS_RB_BYTE_SIZE,
};

const SKB_PASS: i32 = 1;
const IPPROTO_ICMP: u8 = 1;
const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;
const IPPROTO_ICMPV6: u8 = 58;
const ICMP_DEST_UNREACH: u8 = 3;
const ICMPV6_DEST_UNREACH: u8 = 1;
const MAX_IPV6_EXT_HEADERS: usize = 6;

// Ring buffer records are reserved in power-of-two buckets, so most packets use little space while
// the largest bucket still holds a full 64 KiB DNS-over-TCP message.
const BUCKET_S: usize = 512;
const BUCKET_M: usize = 2048;
const BUCKET_L: usize = 8192;
const BUCKET_XL: usize = 65536;

#[repr(C)]
struct DnsRecord<const N: usize> {
    meta: DnsEventMeta,
    data: [u8; N],
}

#[map]
static NFM_DNS_EVENTS: RingBuf = RingBuf::with_byte_size(NFM_DNS_EVENTS_RB_BYTE_SIZE, 0);

#[map]
static NFM_DNS_COUNTERS: PerCpuArray<DnsBpfCounters> = PerCpuArray::with_max_entries(1, 0);

#[cgroup_skb(egress)]
pub fn nfm_dns_egress(ctx: SkBuffContext) -> i32 {
    handle(&ctx, DNS_DIR_EGRESS);
    SKB_PASS
}

#[cgroup_skb(ingress)]
pub fn nfm_dns_ingress(ctx: SkBuffContext) -> i32 {
    handle(&ctx, DNS_DIR_INGRESS);
    SKB_PASS
}

#[inline(always)]
fn handle(ctx: &SkBuffContext, direction: u8) {
    if !is_dns(ctx).unwrap_or(false) {
        return;
    }

    let pkt_len = ctx.len();
    let captured_len = if pkt_len > DNS_MAX_CAPTURE_LEN {
        DNS_MAX_CAPTURE_LEN
    } else {
        pkt_len
    };
    let meta = DnsEventMeta {
        cgroup_id: unsafe { bpf_skb_cgroup_id(ctx.skb.skb) },
        timestamp_ns: unsafe { bpf_ktime_get_boot_ns() },
        pkt_len,
        captured_len,
        direction,
        _pad: [0; 7],
    };

    let len = captured_len as usize;
    let ok = if len <= BUCKET_S {
        emit::<BUCKET_S>(ctx, &meta)
    } else if len <= BUCKET_M {
        emit::<BUCKET_M>(ctx, &meta)
    } else if len <= BUCKET_L {
        emit::<BUCKET_L>(ctx, &meta)
    } else {
        emit::<BUCKET_XL>(ctx, &meta)
    };

    if let Some(counters) = NFM_DNS_COUNTERS.get_ptr_mut(0) {
        let counters = unsafe { &mut *counters };
        counters.packets_matched += 1;
        if captured_len < pkt_len {
            counters.packets_truncated += 1;
        }
        if !ok {
            counters.output_errors += 1;
        }
    }
}

/// Copies the packet into a ring buffer record of `N` data bytes. `N` must be a power of two and
/// at least `meta.captured_len`. Returns false if the record could not be written.
#[inline(always)]
fn emit<const N: usize>(ctx: &SkBuffContext, meta: &DnsEventMeta) -> bool {
    let Some(mut entry) = NFM_DNS_EVENTS.reserve::<DnsRecord<N>>(0) else {
        return false;
    };
    let record = entry.as_mut_ptr();
    // Keeps the length in [1, N] in a form the verifier can track.
    let len = ((meta.captured_len.wrapping_sub(1) as usize) & (N - 1)) + 1;
    let ret = unsafe {
        (*record).meta = *meta;
        bpf_skb_load_bytes(
            ctx.skb.skb as *const c_void,
            0,
            (*record).data.as_mut_ptr() as *mut c_void,
            len as u32,
        )
    };
    if ret != 0 {
        entry.discard(0);
        return false;
    }
    entry.submit(0);
    true
}

#[inline(always)]
fn is_dns(ctx: &SkBuffContext) -> Result<bool, i64> {
    let first: u8 = ctx.load(0)?;
    let (proto, l4_offset) = match first >> 4 {
        4 => {
            let ihl = ((first & 0x0f) as usize) * 4;
            if ihl < 20 {
                return Ok(false);
            }
            // Non-first fragments carry no L4 header.
            let frag: [u8; 2] = ctx.load(6)?;
            if u16::from_be_bytes(frag) & 0x1fff != 0 {
                return Ok(false);
            }
            let proto: u8 = ctx.load(9)?;
            (proto, ihl)
        }
        6 => {
            let mut next: u8 = ctx.load(6)?;
            let mut offset: usize = 40;
            for _ in 0..MAX_IPV6_EXT_HEADERS {
                match next {
                    // Hop-by-hop, routing, destination options.
                    0 | 43 | 60 => {
                        let hdr: [u8; 2] = ctx.load(offset)?;
                        next = hdr[0];
                        offset += (hdr[1] as usize + 1) * 8;
                    }
                    // Fragment.
                    44 => {
                        let hdr: [u8; 4] = ctx.load(offset)?;
                        if u16::from_be_bytes([hdr[2], hdr[3]]) & 0xfff8 != 0 {
                            return Ok(false);
                        }
                        next = hdr[0];
                        offset += 8;
                    }
                    // Authentication header.
                    51 => {
                        let hdr: [u8; 2] = ctx.load(offset)?;
                        next = hdr[0];
                        offset += (hdr[1] as usize + 2) * 4;
                    }
                    _ => break,
                }
            }
            (next, offset)
        }
        _ => return Ok(false),
    };

    // ICMP errors quote the IP header and first 8 bytes of the packet that failed.
    if proto == IPPROTO_ICMP || proto == IPPROTO_ICMPV6 {
        let icmp_type: u8 = ctx.load(l4_offset)?;
        let inner = l4_offset + 8;
        let inner_ports = if proto == IPPROTO_ICMP {
            if icmp_type != ICMP_DEST_UNREACH {
                return Ok(false);
            }
            let first: u8 = ctx.load(inner)?;
            let inner_proto: u8 = ctx.load(inner + 9)?;
            if inner_proto != IPPROTO_UDP && inner_proto != IPPROTO_TCP {
                return Ok(false);
            }
            inner + ((first & 0x0f) as usize) * 4
        } else {
            if icmp_type != ICMPV6_DEST_UNREACH {
                return Ok(false);
            }
            let inner_next: u8 = ctx.load(inner + 6)?;
            if inner_next != IPPROTO_UDP && inner_next != IPPROTO_TCP {
                return Ok(false);
            }
            inner + 40
        };
        return has_dns_port(ctx, inner_ports);
    }

    if proto != IPPROTO_UDP && proto != IPPROTO_TCP {
        return Ok(false);
    }
    has_dns_port(ctx, l4_offset)
}

#[inline(always)]
fn has_dns_port(ctx: &SkBuffContext, l4_offset: usize) -> Result<bool, i64> {
    let ports: [u8; 4] = ctx.load(l4_offset)?;
    let sport = u16::from_be_bytes([ports[0], ports[1]]);
    let dport = u16::from_be_bytes([ports[2], ports[3]]);
    Ok(sport == DNS_PORT || dport == DNS_PORT)
}
