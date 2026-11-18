// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//! L3/L4 parsing of packets captured by `cgroup_skb` (they start at the IP header).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const IPPROTO_ICMP: u8 = 1;
const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;
const IPPROTO_ICMPV6: u8 = 58;
const MAX_IPV6_EXT_HEADERS: usize = 6;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transport {
    Udp,
    Tcp,
}

#[derive(Debug, PartialEq, Eq)]
pub struct ParsedPacket<'a> {
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub src_port: u16,
    pub dst_port: u16,
    pub transport: Transport,
    /// L4 payload. For TCP this still carries the 2-byte DNS length prefixes.
    pub payload: &'a [u8],
}

#[derive(Debug, PartialEq, Eq)]
pub enum PacketError {
    Truncated,
    UnsupportedL3,
    UnsupportedL4,
    Fragment,
}

fn be16(buf: &[u8], off: usize) -> Result<u16, PacketError> {
    buf.get(off..off + 2)
        .map(|b| u16::from_be_bytes([b[0], b[1]]))
        .ok_or(PacketError::Truncated)
}

fn byte(buf: &[u8], off: usize) -> Result<u8, PacketError> {
    buf.get(off).copied().ok_or(PacketError::Truncated)
}

pub fn parse_packet(pkt: &[u8]) -> Result<ParsedPacket<'_>, PacketError> {
    let version = byte(pkt, 0)? >> 4;
    let (src_ip, dst_ip, proto, l4_off, l3_end) = match version {
        4 => {
            let ihl = ((pkt[0] & 0x0f) as usize) * 4;
            if ihl < 20 || pkt.len() < ihl {
                return Err(PacketError::Truncated);
            }
            if be16(pkt, 6)? & 0x1fff != 0 {
                return Err(PacketError::Fragment);
            }
            let total_len = be16(pkt, 2)? as usize;
            let src = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
            let dst = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
            // GSO packets may report a zero total length.
            let end = if total_len == 0 {
                pkt.len()
            } else {
                total_len.min(pkt.len())
            };
            (IpAddr::V4(src), IpAddr::V4(dst), pkt[9], ihl, end)
        }
        6 => {
            if pkt.len() < 40 {
                return Err(PacketError::Truncated);
            }
            let payload_len = be16(pkt, 4)? as usize;
            let mut src = [0u8; 16];
            let mut dst = [0u8; 16];
            src.copy_from_slice(&pkt[8..24]);
            dst.copy_from_slice(&pkt[24..40]);
            let mut next = pkt[6];
            let mut off = 40usize;
            for _ in 0..MAX_IPV6_EXT_HEADERS {
                match next {
                    0 | 43 | 60 => {
                        let len = byte(pkt, off + 1)? as usize;
                        next = byte(pkt, off)?;
                        off += (len + 1) * 8;
                    }
                    44 => {
                        if be16(pkt, off + 2)? & 0xfff8 != 0 {
                            return Err(PacketError::Fragment);
                        }
                        next = byte(pkt, off)?;
                        off += 8;
                    }
                    51 => {
                        let len = byte(pkt, off + 1)? as usize;
                        next = byte(pkt, off)?;
                        off += (len + 2) * 4;
                    }
                    _ => break,
                }
            }
            let end = if payload_len == 0 {
                pkt.len()
            } else {
                (40 + payload_len).min(pkt.len())
            };
            (
                IpAddr::V6(Ipv6Addr::from(src)),
                IpAddr::V6(Ipv6Addr::from(dst)),
                next,
                off,
                end,
            )
        }
        _ => return Err(PacketError::UnsupportedL3),
    };

    let src_port = be16(pkt, l4_off)?;
    let dst_port = be16(pkt, l4_off + 2)?;
    let (transport, payload_off) = match proto {
        IPPROTO_UDP => (Transport::Udp, l4_off + 8),
        IPPROTO_TCP => {
            let data_off = ((byte(pkt, l4_off + 12)? >> 4) as usize) * 4;
            if data_off < 20 {
                return Err(PacketError::Truncated);
            }
            (Transport::Tcp, l4_off + data_off)
        }
        _ => return Err(PacketError::UnsupportedL4),
    };
    if payload_off > l3_end {
        return Err(PacketError::Truncated);
    }

    Ok(ParsedPacket {
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        transport,
        payload: &pkt[payload_off..l3_end],
    })
}

/// An ICMP destination-unreachable error about a DNS packet.
#[derive(Debug, PartialEq, Eq)]
pub struct IcmpDnsUnreachable {
    /// Destination of the original DNS packet: the resolver, for a query.
    pub original_dst: IpAddr,
    pub original_dst_port: u16,
}

/// Parses an ICMPv4/ICMPv6 destination-unreachable that quotes a UDP or TCP packet to or from
/// port 53. IPv6 extension headers inside the quoted packet are not handled.
pub fn parse_icmp_dns_unreachable(pkt: &[u8]) -> Option<IcmpDnsUnreachable> {
    let version = *pkt.first()? >> 4;
    let (icmp_off, unreachable, inner_v6) = match version {
        4 => {
            let ihl = ((pkt[0] & 0x0f) as usize) * 4;
            if *pkt.get(9)? != IPPROTO_ICMP {
                return None;
            }
            (ihl, *pkt.get(ihl)? == 3, false)
        }
        6 => {
            if *pkt.get(6)? != IPPROTO_ICMPV6 {
                return None;
            }
            (40, *pkt.get(40)? == 1, true)
        }
        _ => return None,
    };
    if !unreachable {
        return None;
    }
    let inner = pkt.get(icmp_off + 8..)?;
    let (dst, proto, l4) = if inner_v6 {
        let mut d = [0u8; 16];
        d.copy_from_slice(inner.get(24..40)?);
        (IpAddr::V6(Ipv6Addr::from(d)), *inner.get(6)?, 40)
    } else {
        let ihl = ((*inner.first()? & 0x0f) as usize) * 4;
        let d = inner.get(16..20)?;
        (
            IpAddr::V4(Ipv4Addr::new(d[0], d[1], d[2], d[3])),
            *inner.get(9)?,
            ihl,
        )
    };
    if proto != IPPROTO_UDP && proto != IPPROTO_TCP {
        return None;
    }
    let sport = be16(inner, l4).ok()?;
    let dport = be16(inner, l4 + 2).ok()?;
    (sport == 53 || dport == 53).then_some(IcmpDnsUnreachable {
        original_dst: dst,
        original_dst_port: dport,
    })
}

/// Result of splitting a TCP payload into DNS messages.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct TcpMessages<'a> {
    pub messages: Vec<&'a [u8]>,
    /// Set when the last message continues in a later segment.
    pub incomplete: bool,
}

/// Splits a TCP payload into length-prefixed DNS messages (RFC 1035 4.2.2). Only messages that
/// fit entirely in this segment are returned.
pub fn split_tcp_messages(payload: &[u8]) -> TcpMessages<'_> {
    let mut out = TcpMessages::default();
    let mut rest = payload;
    while !rest.is_empty() {
        if rest.len() < 2 {
            out.incomplete = true;
            break;
        }
        let len = u16::from_be_bytes([rest[0], rest[1]]) as usize;
        if rest.len() < 2 + len {
            out.incomplete = true;
            break;
        }
        out.messages.push(&rest[2..2 + len]);
        rest = &rest[2 + len..];
    }
    out
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub fn ipv4_udp(src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
        let total = 20 + 8 + payload.len();
        let mut p = vec![0x45, 0, 0, 0, 0, 0, 0x40, 0, 64, IPPROTO_UDP, 0, 0];
        p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        p.extend_from_slice(&src);
        p.extend_from_slice(&dst);
        p.extend_from_slice(&sport.to_be_bytes());
        p.extend_from_slice(&dport.to_be_bytes());
        p.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        p.extend_from_slice(&[0, 0]);
        p.extend_from_slice(payload);
        p
    }

    pub fn ipv6_udp_with_ext(sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
        let ext = [IPPROTO_UDP, 0, 0, 0, 0, 0, 0, 0]; // 8-byte destination options header
        let payload_len = ext.len() + 8 + payload.len();
        let mut p = vec![0x60, 0, 0, 0];
        p.extend_from_slice(&(payload_len as u16).to_be_bytes());
        p.push(60);
        p.push(64);
        p.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
        p.extend_from_slice(&"fd00::53".parse::<Ipv6Addr>().unwrap().octets());
        p.extend_from_slice(&ext);
        p.extend_from_slice(&sport.to_be_bytes());
        p.extend_from_slice(&dport.to_be_bytes());
        p.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        p.extend_from_slice(&[0, 0]);
        p.extend_from_slice(payload);
        p
    }

    #[test]
    fn test_parse_ipv4_udp() {
        let pkt = ipv4_udp([10, 0, 0, 1], [10, 0, 0, 2], 40000, 53, b"abc");
        let parsed = parse_packet(&pkt).unwrap();
        assert_eq!(parsed.src_ip, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        assert_eq!(parsed.dst_port, 53);
        assert_eq!(parsed.transport, Transport::Udp);
        assert_eq!(parsed.payload, b"abc");
    }

    #[test]
    fn test_parse_ipv6_with_extension_header() {
        let pkt = ipv6_udp_with_ext(53, 40000, b"xyz");
        let parsed = parse_packet(&pkt).unwrap();
        assert_eq!(parsed.src_ip, IpAddr::V6(Ipv6Addr::LOCALHOST));
        assert_eq!(parsed.src_port, 53);
        assert_eq!(parsed.payload, b"xyz");
    }

    #[test]
    fn test_parse_truncated_and_fragment() {
        let pkt = ipv4_udp([10, 0, 0, 1], [10, 0, 0, 2], 40000, 53, b"abc");
        assert_eq!(parse_packet(&pkt[..22]), Err(PacketError::Truncated));

        let mut frag = pkt.clone();
        frag[7] = 0x10; // non-zero fragment offset
        assert_eq!(parse_packet(&frag), Err(PacketError::Fragment));
    }

    #[test]
    fn test_parse_icmp_port_unreachable_for_dns() {
        let query = ipv4_udp([10, 0, 0, 5], [10, 0, 0, 9], 40000, 53, b"query");
        let mut icmp = vec![0x45, 0, 0, 0, 0, 0, 0, 0, 64, IPPROTO_ICMP, 0, 0];
        icmp.extend_from_slice(&[10, 0, 0, 9, 10, 0, 0, 5]);
        icmp.extend_from_slice(&[3, 3, 0, 0, 0, 0, 0, 0]);
        icmp.extend_from_slice(&query[..28]);
        let parsed = parse_icmp_dns_unreachable(&icmp).unwrap();
        assert_eq!(parsed.original_dst, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9)));
        assert_eq!(parsed.original_dst_port, 53);

        // Echo replies and non-DNS quoted packets are ignored.
        let mut echo = icmp.clone();
        echo[20] = 0;
        assert!(parse_icmp_dns_unreachable(&echo).is_none());
        let other = ipv4_udp([10, 0, 0, 5], [10, 0, 0, 9], 40000, 123, b"ntp");
        let mut icmp2 = icmp[..28].to_vec();
        icmp2.extend_from_slice(&other[..28]);
        assert!(parse_icmp_dns_unreachable(&icmp2).is_none());
    }

    #[test]
    fn test_split_tcp_messages() {
        let payload = [0, 2, 0xaa, 0xbb, 0, 1, 0xcc, 0, 5, 1];
        let split = split_tcp_messages(&payload);
        assert_eq!(split.messages, vec![&[0xaa, 0xbb][..], &[0xcc][..]]);
        assert!(split.incomplete);

        let whole = split_tcp_messages(&[0, 1, 0xcc]);
        assert_eq!(whole.messages.len(), 1);
        assert!(!whole.incomplete);
    }
}
