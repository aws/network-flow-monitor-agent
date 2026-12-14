// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//! Conntrack lookups: one CTNETLINK `IPCTNL_MSG_CT_GET` request per socket the conntrack event
//! window cannot answer for, sent in batches.
//!
//! nfnetlink checks CAP_NET_ADMIN on every request, both for the socket's opener and for the
//! sending task, so the requests are sent from one dedicated thread that is started before the
//! agent drops its capabilities, and that keeps CAP_NET_ADMIN and nothing else.

use std::io::ErrorKind;
use std::net::IpAddr;
use std::os::fd::AsRawFd;
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::thread;

use caps::{CapSet, Capability, CapsHashSet};
use log::{error, info};
use netlink_packet_core::{NetlinkMessage, NetlinkPayload};
use netlink_packet_netfilter::nfconntrack::nlas::ConnectionProperties;
use netlink_packet_netfilter::NetfilterMessage;
use netlink_sys::{constants::NETLINK_NETFILTER, Socket};

use super::ConntrackListener;

// Netlink and ctnetlink constants (linux/netlink.h, linux/netfilter/nfnetlink*.h).
const NLM_F_REQUEST: u16 = 0x1;
const NLMSG_ERROR: u16 = 0x2;
const NFNL_SUBSYS_CTNETLINK: u16 = 1;
const IPCTNL_MSG_CT_GET: u16 = 1;
const NLA_F_NESTED: u16 = 0x8000;
const CTA_TUPLE_ORIG: u16 = 1;
const CTA_TUPLE_REPLY: u16 = 2;
const CTA_TUPLE_IP: u16 = 1;
const CTA_TUPLE_PROTO: u16 = 2;
const CTA_IP_V4_SRC: u16 = 1;
const CTA_IP_V4_DST: u16 = 2;
const CTA_IP_V6_SRC: u16 = 3;
const CTA_IP_V6_DST: u16 = 4;
const CTA_PROTO_NUM: u16 = 1;
const CTA_PROTO_SRC_PORT: u16 = 2;
const CTA_PROTO_DST_PORT: u16 = 3;

/// Requests sent per `send()`. Each reply is ~200-300 bytes, so a batch's replies fit easily in
/// the socket's default receive buffer (rmem_default is 208 KiB).
const BATCH: usize = 64;
/// How long to wait for the replies of one batch before giving up on the rest of it.
// The timeout is in microseconds.
const RECV_TIMEOUT_MS: libc::suseconds_t = 200_000;
/// Receive buffer per datagram. A ctnetlink reply for one entry is 200-400 bytes.
const RX_SLOT: usize = 1024;

/// Which tuple of the conntrack entry the query names.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Direction {
    Orig,
    Reply,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Query {
    pub tuple: ConnectionProperties,
    pub direction: Direction,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    /// The entry's original and reply tuples.
    Found(ConnectionProperties, ConnectionProperties),
    /// No such entry (never created, or expired before the lookup).
    NotFound,
    /// The kernel refused the request (errno), or no reply came in time.
    Failed(i32),
}

/// Lookups per socket context before giving up on finding its conntrack entry.
pub const MAX_LOOKUPS: u8 = 3;

/// Something that answers a batch of conntrack queries, in order.
pub trait ConntrackLookup: Send {
    fn lookup(&mut self, queries: &[Query]) -> Vec<Outcome>;
}

/// Looks up the entries of sockets given as (egress tuple, is_client): first under the direction
/// the tuple has in the entry when the socket connected out (original) or was connected to
/// (reply), then under the other direction for those not found, since the event-based resolver
/// matches either tuple of an entry. Returns the outcomes in order, the requests sent and the
/// batches.
pub fn lookup_either_direction(
    lookup: &mut dyn ConntrackLookup,
    socks: &[(ConnectionProperties, bool)],
) -> (Vec<Outcome>, u64, u64) {
    if socks.is_empty() {
        return (Vec::new(), 0, 0);
    }
    let primary: Vec<Query> = socks
        .iter()
        .map(|(tuple, is_client)| Query {
            tuple: *tuple,
            direction: if *is_client {
                Direction::Orig
            } else {
                Direction::Reply
            },
        })
        .collect();
    let mut outcomes = lookup.lookup(&primary);
    let retry: Vec<usize> = (0..outcomes.len())
        .filter(|&i| outcomes[i] == Outcome::NotFound)
        .collect();
    let (mut sent, mut batches) = (primary.len() as u64, 1);
    if !retry.is_empty() {
        let second: Vec<Query> = retry
            .iter()
            .map(|&i| Query {
                tuple: primary[i].tuple,
                direction: match primary[i].direction {
                    Direction::Orig => Direction::Reply,
                    Direction::Reply => Direction::Orig,
                },
            })
            .collect();
        sent += second.len() as u64;
        batches += 1;
        for (i, outcome) in retry.into_iter().zip(lookup.lookup(&second)) {
            outcomes[i] = outcome;
        }
    }
    (outcomes, sent, batches)
}

fn put_attr(buf: &mut Vec<u8>, kind: u16, payload: &[u8]) {
    let len = 4 + payload.len();
    buf.extend_from_slice(&(len as u16).to_ne_bytes());
    buf.extend_from_slice(&kind.to_ne_bytes());
    buf.extend_from_slice(payload);
    buf.resize(buf.len() + (4 - len % 4) % 4, 0);
}

/// Start a nested attribute; returns its offset for `end_nested`.
fn begin_nested(buf: &mut Vec<u8>, kind: u16) -> usize {
    let at = buf.len();
    buf.extend_from_slice(&[0, 0]);
    buf.extend_from_slice(&(kind | NLA_F_NESTED).to_ne_bytes());
    at
}

fn end_nested(buf: &mut [u8], at: usize) {
    let len = (buf.len() - at) as u16;
    buf[at..at + 2].copy_from_slice(&len.to_ne_bytes());
}

/// Append one `IPCTNL_MSG_CT_GET` request for `query` to `buf`. Returns false (and appends
/// nothing) when the source and destination are of different address families.
pub fn encode_get(buf: &mut Vec<u8>, seq: u32, query: &Query) -> bool {
    let t = &query.tuple;
    let (family, src_kind, dst_kind, src, dst): (u8, u16, u16, Vec<u8>, Vec<u8>) =
        match (t.src_ip, t.dst_ip) {
            (IpAddr::V4(s), IpAddr::V4(d)) => (
                libc::AF_INET as u8,
                CTA_IP_V4_SRC,
                CTA_IP_V4_DST,
                s.octets().to_vec(),
                d.octets().to_vec(),
            ),
            (IpAddr::V6(s), IpAddr::V6(d)) => (
                libc::AF_INET6 as u8,
                CTA_IP_V6_SRC,
                CTA_IP_V6_DST,
                s.octets().to_vec(),
                d.octets().to_vec(),
            ),
            _ => return false,
        };
    let start = buf.len();
    // struct nlmsghdr: len (patched below), type, flags, seq, pid.
    buf.extend_from_slice(&0u32.to_ne_bytes());
    buf.extend_from_slice(&((NFNL_SUBSYS_CTNETLINK << 8) | IPCTNL_MSG_CT_GET).to_ne_bytes());
    buf.extend_from_slice(&NLM_F_REQUEST.to_ne_bytes());
    buf.extend_from_slice(&seq.to_ne_bytes());
    buf.extend_from_slice(&0u32.to_ne_bytes());
    // struct nfgenmsg: family, version, res_id (big endian).
    buf.extend_from_slice(&[family, 0, 0, 0]);

    let tuple_kind = match query.direction {
        Direction::Orig => CTA_TUPLE_ORIG,
        Direction::Reply => CTA_TUPLE_REPLY,
    };
    let tuple = begin_nested(buf, tuple_kind);
    let ip = begin_nested(buf, CTA_TUPLE_IP);
    put_attr(buf, src_kind, &src);
    put_attr(buf, dst_kind, &dst);
    end_nested(buf, ip);
    let proto = begin_nested(buf, CTA_TUPLE_PROTO);
    put_attr(buf, CTA_PROTO_NUM, &[t.protocol]);
    put_attr(buf, CTA_PROTO_SRC_PORT, &t.src_port.to_be_bytes());
    put_attr(buf, CTA_PROTO_DST_PORT, &t.dst_port.to_be_bytes());
    end_nested(buf, proto);
    end_nested(buf, tuple);

    let len = (buf.len() - start) as u32;
    buf[start..start + 4].copy_from_slice(&len.to_ne_bytes());
    true
}

/// Decode one netlink message (a reply to one request) into its sequence number and outcome.
pub fn decode_reply(msg: &[u8]) -> Option<(u32, Outcome)> {
    if msg.len() < 16 {
        return None;
    }
    let kind = u16::from_ne_bytes([msg[4], msg[5]]);
    let seq = u32::from_ne_bytes([msg[8], msg[9], msg[10], msg[11]]);
    if kind == NLMSG_ERROR {
        // struct nlmsgerr: int error, then the request's header.
        if msg.len() < 20 {
            return None;
        }
        let err = -i32::from_ne_bytes([msg[16], msg[17], msg[18], msg[19]]);
        return Some((
            seq,
            match err {
                libc::ENOENT => Outcome::NotFound,
                e => Outcome::Failed(e),
            },
        ));
    }
    let parsed = NetlinkMessage::<NetfilterMessage>::deserialize(msg).ok()?;
    if !matches!(parsed.payload, NetlinkPayload::InnerMessage(_)) {
        return None;
    }
    match ConntrackListener::parse_connection_properties(parsed) {
        Ok((orig, reply)) => Some((seq, Outcome::Found(orig, reply))),
        Err(_) => Some((seq, Outcome::Failed(libc::EBADMSG))),
    }
}

/// Blocking netlink socket sending CT_GET requests in batches.
pub struct NetlinkConntrackLookup {
    socket: Socket,
    tx_buf: Vec<u8>,
    rx_buf: Vec<u8>,
    next_seq: u32,
}

impl NetlinkConntrackLookup {
    pub fn open() -> std::io::Result<Self> {
        let mut socket = Socket::new(NETLINK_NETFILTER)?;
        socket.bind_auto()?;
        let timeout = libc::timeval {
            tv_sec: 0,
            tv_usec: RECV_TIMEOUT_MS,
        };
        // SAFETY: setsockopt with a valid fd and a correctly sized timeval.
        let ret = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                &timeout as *const libc::timeval as *const libc::c_void,
                std::mem::size_of::<libc::timeval>() as libc::socklen_t,
            )
        };
        if ret != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(Self {
            socket,
            tx_buf: Vec::with_capacity(BATCH * 96),
            rx_buf: vec![0; BATCH * RX_SLOT],
            next_seq: 1,
        })
    }

    fn lookup_batch(&mut self, queries: &[Query], out: &mut [Outcome]) {
        let base = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(queries.len() as u32 + 1);
        self.tx_buf.clear();
        let mut pending = 0;
        for (i, q) in queries.iter().enumerate() {
            if encode_get(&mut self.tx_buf, base.wrapping_add(i as u32), q) {
                pending += 1;
            } else {
                out[i] = Outcome::Failed(libc::EAFNOSUPPORT);
            }
        }
        if pending == 0 {
            return;
        }
        if let Err(e) = self.socket.send(&self.tx_buf, 0) {
            let errno = e.raw_os_error().unwrap_or(libc::EIO);
            out.iter_mut()
                .filter(|o| **o == Outcome::Failed(libc::ETIMEDOUT))
                .for_each(|o| *o = Outcome::Failed(errno));
            return;
        }
        // The kernel answers every request of the batch inside send(), one datagram each, so
        // recvmmsg usually collects the whole batch in one call.
        while pending > 0 {
            let lens = match self.recv_many() {
                Ok(lens) => lens,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                // WouldBlock/TimedOut: the rest stays Failed(ETIMEDOUT). Late replies carry
                // sequence numbers of this batch and are ignored by the next one.
                Err(_) => return,
            };
            for (k, &n) in lens.iter().enumerate() {
                let Some(n) = n else { continue };
                let dgram = &self.rx_buf[k * RX_SLOT..k * RX_SLOT + n];
                let mut off = 0;
                while off + 16 <= n {
                    let len = u32::from_ne_bytes(dgram[off..off + 4].try_into().unwrap()) as usize;
                    if len < 16 || off + len > n {
                        break;
                    }
                    if let Some((seq, outcome)) = decode_reply(&dgram[off..off + len]) {
                        let i = seq.wrapping_sub(base) as usize;
                        if i < queries.len() && out[i] == Outcome::Failed(libc::ETIMEDOUT) {
                            out[i] = outcome;
                            pending -= 1;
                        }
                    }
                    off += (len + 3) & !3;
                }
            }
        }
    }

    /// Receive up to BATCH datagrams, waiting for the first only. Returns one length per
    /// datagram, None for a truncated one (its request then stays Failed(ETIMEDOUT)).
    fn recv_many(&mut self) -> std::io::Result<Vec<Option<usize>>> {
        let mut iovs: Vec<libc::iovec> = self
            .rx_buf
            .chunks_mut(RX_SLOT)
            .map(|c| libc::iovec {
                iov_base: c.as_mut_ptr() as *mut libc::c_void,
                iov_len: c.len(),
            })
            .collect();
        let mut msgs: Vec<libc::mmsghdr> = iovs
            .iter_mut()
            .map(|iov| {
                // SAFETY: an all-zero mmsghdr is a valid empty header.
                let mut m: libc::mmsghdr = unsafe { std::mem::zeroed() };
                m.msg_hdr.msg_iov = iov as *mut libc::iovec;
                m.msg_hdr.msg_iovlen = 1;
                m
            })
            .collect();
        // SAFETY: msgs and the iovecs and buffers they point at outlive the call.
        let n = unsafe {
            libc::recvmmsg(
                self.socket.as_raw_fd(),
                msgs.as_mut_ptr(),
                msgs.len() as libc::c_uint,
                libc::MSG_WAITFORONE,
                std::ptr::null_mut(),
            )
        };
        if n < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(msgs[..n as usize]
            .iter()
            .map(|m| (m.msg_hdr.msg_flags & libc::MSG_TRUNC == 0).then_some(m.msg_len as usize))
            .collect())
    }
}

impl ConntrackLookup for NetlinkConntrackLookup {
    fn lookup(&mut self, queries: &[Query]) -> Vec<Outcome> {
        let mut out = vec![Outcome::Failed(libc::ETIMEDOUT); queries.len()];
        for (q, o) in queries.chunks(BATCH).zip(out.chunks_mut(BATCH)) {
            self.lookup_batch(q, o);
        }
        out
    }
}

/// Runs `NetlinkConntrackLookup` on its own thread, which keeps CAP_NET_ADMIN after the rest of
/// the agent drops it. Must be spawned before `drop_capabilities`.
pub struct ConntrackLookupThread {
    requests: SyncSender<Vec<Query>>,
    replies: Receiver<Vec<Outcome>>,
}

impl ConntrackLookupThread {
    pub fn spawn() -> std::io::Result<Self> {
        let (req_tx, req_rx) = mpsc::sync_channel::<Vec<Query>>(1);
        let (rep_tx, rep_rx) = mpsc::sync_channel::<Vec<Outcome>>(1);
        let (ready_tx, ready_rx) = mpsc::sync_channel::<std::io::Result<()>>(1);
        thread::Builder::new()
            .name("conntrack-lookup".into())
            .spawn(move || {
                let mut lookup =
                    match keep_only_net_admin().and_then(|_| NetlinkConntrackLookup::open()) {
                        Ok(l) => {
                            let _ = ready_tx.send(Ok(()));
                            l
                        }
                        Err(e) => {
                            let _ = ready_tx.send(Err(e));
                            return;
                        }
                    };
                while let Ok(queries) = req_rx.recv() {
                    if rep_tx.send(lookup.lookup(&queries)).is_err() {
                        return;
                    }
                }
            })?;
        ready_rx
            .recv()
            .map_err(|_| std::io::Error::other("conntrack lookup thread exited"))??;
        info!("Started conntrack lookup thread");
        Ok(Self {
            requests: req_tx,
            replies: rep_rx,
        })
    }
}

impl ConntrackLookup for ConntrackLookupThread {
    fn lookup(&mut self, queries: &[Query]) -> Vec<Outcome> {
        if queries.is_empty() {
            return Vec::new();
        }
        if self.requests.send(queries.to_vec()).is_err() {
            error!("conntrack lookup thread is gone");
            return vec![Outcome::Failed(libc::EPIPE); queries.len()];
        }
        self.replies
            .recv()
            .unwrap_or_else(|_| vec![Outcome::Failed(libc::EPIPE); queries.len()])
    }
}

/// Reduce the calling thread's capabilities to CAP_NET_ADMIN (capabilities are per thread).
fn keep_only_net_admin() -> std::io::Result<()> {
    let keep: CapsHashSet = [Capability::CAP_NET_ADMIN].into_iter().collect();
    for set in [CapSet::Effective, CapSet::Permitted, CapSet::Inheritable] {
        let current = caps::read(None, set).map_err(std::io::Error::other)?;
        let target: CapsHashSet = current.intersection(&keep).copied().collect();
        caps::set(None, set, &target).map_err(std::io::Error::other)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    fn tuple(src: &str, dst: &str, sport: u16, dport: u16) -> ConnectionProperties {
        ConnectionProperties {
            src_ip: IpAddr::from_str(src).unwrap(),
            dst_ip: IpAddr::from_str(dst).unwrap(),
            src_port: sport,
            dst_port: dport,
            protocol: libc::IPPROTO_TCP as u8,
        }
    }

    #[rustfmt::skip]
    #[test]
    fn encodes_ipv4_get_request() {
        let mut buf = vec![];
        let q = Query { tuple: tuple("1.2.3.4", "5.6.7.8", 0x162e, 0x01bb), direction: Direction::Orig };
        assert!(encode_get(&mut buf, 7, &q));
        let n = |v: u16| v.to_ne_bytes();
        let mut want = vec![];
        want.extend_from_slice(&72u32.to_ne_bytes());          // nlmsg_len
        want.extend_from_slice(&n(0x0101));                     // CTNETLINK << 8 | CT_GET
        want.extend_from_slice(&n(NLM_F_REQUEST));
        want.extend_from_slice(&7u32.to_ne_bytes());            // seq
        want.extend_from_slice(&0u32.to_ne_bytes());            // pid
        want.extend_from_slice(&[2, 0, 0, 0]);                  // AF_INET, v0, res_id
        want.extend_from_slice(&n(52)); want.extend_from_slice(&n(0x8001)); // TUPLE_ORIG
        want.extend_from_slice(&n(20)); want.extend_from_slice(&n(0x8001)); //   TUPLE_IP
        want.extend_from_slice(&n(8)); want.extend_from_slice(&n(1)); want.extend_from_slice(&[1, 2, 3, 4]);
        want.extend_from_slice(&n(8)); want.extend_from_slice(&n(2)); want.extend_from_slice(&[5, 6, 7, 8]);
        want.extend_from_slice(&n(28)); want.extend_from_slice(&n(0x8002)); //   TUPLE_PROTO
        want.extend_from_slice(&n(5)); want.extend_from_slice(&n(1)); want.extend_from_slice(&[6, 0, 0, 0]);
        want.extend_from_slice(&n(6)); want.extend_from_slice(&n(2)); want.extend_from_slice(&[0x16, 0x2e, 0, 0]);
        want.extend_from_slice(&n(6)); want.extend_from_slice(&n(3)); want.extend_from_slice(&[0x01, 0xbb, 0, 0]);
        assert_eq!(buf, want);
    }

    #[test]
    fn encodes_ipv6_reply_request_and_rejects_mixed_families() {
        let mut buf = vec![];
        let q = Query {
            tuple: tuple("fd00::1", "fd00::2", 1, 2),
            direction: Direction::Reply,
        };
        assert!(encode_get(&mut buf, 1, &q));
        assert_eq!(buf.len(), 20 + 4 + 4 + 20 + 20 + 28);
        assert_eq!(&buf[20..24], &[(buf.len() - 20) as u8, 0, 0x02, 0x80]); // TUPLE_REPLY nested
        assert_eq!(buf[16], libc::AF_INET6 as u8);

        let mixed = Query {
            tuple: tuple("1.2.3.4", "fd00::2", 1, 2),
            direction: Direction::Orig,
        };
        let before = buf.len();
        assert!(!encode_get(&mut buf, 2, &mixed));
        assert_eq!(buf.len(), before);
    }

    #[test]
    fn decodes_error_replies() {
        let mut msg = vec![];
        msg.extend_from_slice(&36u32.to_ne_bytes());
        msg.extend_from_slice(&NLMSG_ERROR.to_ne_bytes());
        msg.extend_from_slice(&0u16.to_ne_bytes());
        msg.extend_from_slice(&9u32.to_ne_bytes());
        msg.extend_from_slice(&0u32.to_ne_bytes());
        msg.extend_from_slice(&(-libc::ENOENT).to_ne_bytes());
        msg.extend_from_slice(&[0; 16]);
        assert_eq!(decode_reply(&msg), Some((9, Outcome::NotFound)));
        msg[16..20].copy_from_slice(&(-libc::EPERM).to_ne_bytes());
        assert_eq!(decode_reply(&msg), Some((9, Outcome::Failed(libc::EPERM))));
    }

    // Needs CAP_NET_ADMIN and nf_conntrack loaded: a lookup of a tuple nobody uses is answered
    // with ENOENT (not EPERM), which proves the request format is accepted by the kernel.
    #[test]
    #[cfg_attr(not(feature = "privileged"), ignore)]
    fn kernel_answers_lookup_of_unknown_tuple() {
        let mut l = NetlinkConntrackLookup::open().unwrap();
        let q = Query {
            tuple: tuple("192.0.2.1", "192.0.2.2", 1, 2),
            direction: Direction::Orig,
        };
        assert_eq!(
            l.lookup(&[q, q]),
            vec![Outcome::NotFound, Outcome::NotFound]
        );
    }
}
