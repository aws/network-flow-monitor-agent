// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

use log::{error, info};
use netlink_packet_core::{NetlinkMessage, NetlinkPayload};
use netlink_packet_netfilter::{
    constants::NFNLGRP_CONNTRACK_NEW,
    nfconntrack::{nlas::ConnectionProperties, ConnectionNla, NfConntrackMessage},
    NetfilterMessage, NetfilterMessageInner,
};
use netlink_sys::{constants::NETLINK_NETFILTER, Socket};
use std::convert::TryFrom;
use std::io::ErrorKind;
use std::os::fd::AsRawFd;

use super::vpc_cidr_checker::VpcCidrChecker;
use super::{Clock, SystemBootClock};

// Each raw netlink datagram in socket consumes 1280 bytes.
// Targeting to handle up to 100k new connections per second, we need a storage for 10k * 1280 = 12_800_000, i.e. 12.8MBytes (assuming 100msec agg period).
// Cost of reading, parsing and storing each entry is around 4us (host variant), so 100k entries will cost 400ms per second (40% load for a single core)
const SOCKET_RX_BUF_DESIRED_SIZE: usize = 12_800_000;

/// Sets the receive buffer via SO_RCVBUFFORCE, which bypasses net.core.rmem_max but needs CAP_NET_ADMIN.
/// Returns false if the kernel refused, so the caller can fall back to SO_RCVBUF.
fn set_rx_buf_sz_force(socket: &Socket, size: usize) -> bool {
    let value = libc::c_int::try_from(size).unwrap_or(libc::c_int::MAX);
    let ret = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVBUFFORCE,
            &value as *const libc::c_int as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if ret != 0 {
        let err = std::io::Error::last_os_error();
        info!(error:% = err; "SO_RCVBUFFORCE refused, falling back to SO_RCVBUF.");
        return false;
    }
    true
}

#[derive(Clone, Debug)]
pub struct ConntrackEntry {
    pub original: ConnectionProperties,
    pub reply: ConnectionProperties,
    /// The reply tuple as the kernel reported it, when `reply` had its SNAT removed (SNAT and DNAT
    /// of a VPC source): a server socket behind that NAT has this tuple, not `reply`.
    pub raw_reply: Option<ConnectionProperties>,
}

pub trait ConnectionPropertiesHelpers {
    fn is_inverse_of(&self, other: &ConnectionProperties) -> bool;
}

impl ConnectionPropertiesHelpers for ConnectionProperties {
    fn is_inverse_of(&self, other: &ConnectionProperties) -> bool {
        self.src_ip == other.dst_ip
            && self.dst_ip == other.src_ip
            && self.src_port == other.dst_port
            && self.dst_port == other.src_port
            && self.protocol == other.protocol
    }
}

pub trait ConntrackProvider {
    fn get_new_entries(&mut self) -> Result<Vec<ConntrackEntry>, String>;
    fn stats_summary(&self) -> String;
    /// Whether a conntrack entry found by a lookup is one this provider keeps as an event (see
    /// `classify_nat`), with `reply` normalized the same way.
    fn keeps_entry(
        &self,
        original: &ConnectionProperties,
        reply: &mut ConnectionProperties,
    ) -> bool;
    /// Boot-clock time (us) of the last receive overflow, when the kernel dropped events because
    /// the receive buffer was full; 0 if none.
    fn last_loss_us(&self) -> u64 {
        0
    }
}

pub struct ConntrackListener {
    socket: Socket,
    rx_buf: Vec<u8>,
    vpc_cidr_checker: VpcCidrChecker,

    // stats
    snat_overrides: u64,
    snat_skips: u64,
    non_nats: u64,
    non_tcps: u64,
    events: u64,
    overflows: u64,
    last_loss_us: u64,
}

impl ConntrackListener {
    pub fn initialize() -> Self {
        // Create our non-blocking socket.
        let mut socket = Socket::new(NETLINK_NETFILTER).expect("Failed to create netlink socket");
        socket
            .set_non_blocking(true)
            .expect("Failed to set netlink socket properties");

        let initial_rx_buf_size = socket
            .get_rx_buf_sz()
            .expect("Failed to get buf size of netlink socket");
        let desired_rx_buf_size = SOCKET_RX_BUF_DESIRED_SIZE;

        let forced = set_rx_buf_sz_force(&socket, desired_rx_buf_size);
        if !forced {
            // Without CAP_NET_ADMIN, take what net.core.rmem_max clamps us to.
            socket
                .set_rx_buf_sz(desired_rx_buf_size)
                .expect("Failed to set netlink socket buf size");
        }
        let actual_rx_buf_size = socket
            .get_rx_buf_sz()
            .expect("Failed to get buf size of netlink socket");

        let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) as usize };
        info!(page_size, initial_rx_buf_size, desired_rx_buf_size, actual_rx_buf_size, forced; "Configured conntrack socket buffer.");

        let rx_buf: Vec<u8> = vec![0; 2048]; // each netlink message consumes less than 256 bytes. But reserving more for possible future changes

        // Subscribe to conntrack events.
        socket.bind_auto().unwrap();
        socket.add_membership(NFNLGRP_CONNTRACK_NEW).unwrap();

        let vpc_cidr_checker = VpcCidrChecker::new();

        Self {
            socket,
            rx_buf,
            vpc_cidr_checker,
            snat_overrides: 0,
            non_nats: 0,
            non_tcps: 0,
            snat_skips: 0,
            events: 0,
            overflows: 0,
            last_loss_us: 0,
        }
    }

    pub(crate) fn parse_connection_properties(
        msg: NetlinkMessage<NetfilterMessage>,
    ) -> Result<(ConnectionProperties, ConnectionProperties), String> {
        let mut orig_opt: Option<ConnectionProperties> = None;
        let mut reply_opt: Option<ConnectionProperties> = None;

        if let NetlinkPayload::<NetfilterMessage>::InnerMessage(imsg) = msg.payload {
            if let NetfilterMessageInner::NfConntrack(NfConntrackMessage::ConnectionNew(nlas)) =
                imsg.inner
            {
                for nla in nlas {
                    match nla {
                        ConnectionNla::TupleOrig(tuple) => {
                            match ConnectionProperties::try_from(tuple) {
                                Ok(cxn) => orig_opt = Some(cxn),
                                Err(e) => {
                                    return Err(format!(
                                        "Failed to extract original connection properties: {e:?}"
                                    ));
                                }
                            }
                        }
                        ConnectionNla::TupleReply(tuple) => {
                            match ConnectionProperties::try_from(tuple) {
                                Ok(cxn) => {
                                    reply_opt = Some(cxn);
                                    // in general, orig is placed first inside the packet, then reply.
                                    // so if orig is already there by now (100% hit rate under normal operation), break eagerly and skipping extra parsing.
                                    if orig_opt.is_some() {
                                        break;
                                    }
                                }
                                Err(e) => {
                                    return Err(format!(
                                        "Failed to extract reply connection properties: {e:?}",
                                    ));
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
        }

        match (orig_opt, reply_opt) {
            (Some(orig), Some(reply)) => Ok((orig, reply)),
            _ => Err("Connection properties not found".to_string()),
        }
    }

    /// The entry to keep for a conntrack event, or None if it is ignored (see `classify_nat`).
    pub(crate) fn accept_event(
        &mut self,
        original: ConnectionProperties,
        mut reply: ConnectionProperties,
    ) -> Option<ConntrackEntry> {
        let raw = reply;
        self.filter_and_normalize_event(&original, &mut reply)
            .then(|| ConntrackEntry {
                original,
                reply,
                raw_reply: (raw != reply).then_some(raw),
            })
    }

    /// Decide whether to ignore the conntrack event or not (see `classify_nat`), counting why.
    /// Returns true if we should accept this event.
    fn filter_and_normalize_event(
        &mut self,
        original: &ConnectionProperties,
        reply: &mut ConnectionProperties,
    ) -> bool {
        match classify_nat(original, reply, &self.vpc_cidr_checker) {
            NatClass::NonTcp => self.non_tcps += 1,
            NatClass::NonNat => self.non_nats += 1,
            NatClass::SnatSkip => self.snat_skips += 1,
            NatClass::SnatOverride => {
                self.snat_overrides += 1;
                return true;
            }
            NatClass::Nat => return true,
        }
        false
    }
}

/// How a conntrack entry is treated for NAT reversal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NatClass {
    /// Not TCP: ignored.
    NonTcp,
    /// Reply is the mirror of the original: no NAT, ignored.
    NonNat,
    /// Only SNAT, and the source is a VPC IP: ignored.
    SnatSkip,
    /// SNAT and DNAT with a VPC source: kept, with the SNAT removed from `reply`.
    SnatOverride,
    /// Kept as is.
    Nat,
}

impl NatClass {
    pub fn is_kept(self) -> bool {
        matches!(self, NatClass::SnatOverride | NatClass::Nat)
    }
}

/// Decide whether a conntrack entry matters for NAT reversal.
/// Particularly we do not care when there is no NAT at all,
/// And also when theres only SNAT, but the original source is already a VPC CIDR IP.
/// When both SNAT and DNAT occur and original source is a VPC CIDR IP, we modify the reply to remove SNAT effects.
pub fn classify_nat(
    original: &ConnectionProperties,
    reply: &mut ConnectionProperties,
    vpc_cidr_checker: &VpcCidrChecker,
) -> NatClass {
    // NFM only operates on TCP. Ignore UDP falsely interfering with NAT logic.
    if original.protocol != libc::IPPROTO_TCP as u8 {
        return NatClass::NonTcp;
    }
    if original.is_inverse_of(reply) {
        return NatClass::NonNat;
    }

    let snat_occurred = original.src_ip != reply.dst_ip;
    if snat_occurred && vpc_cidr_checker.is_vpc_ip(&original.src_ip) {
        let dnat_occurred = original.dst_ip != reply.src_ip;
        if dnat_occurred {
            // If both SNAT and DNAT occurred, and source is VPC IP, remove SNAT effect
            reply.dst_ip = original.src_ip;
            reply.dst_port = original.src_port;
            return NatClass::SnatOverride;
        }
        // Skip if only SNAT occurred and source is VPC ENI IP
        return NatClass::SnatSkip;
    }

    NatClass::Nat
}

impl ConntrackProvider for ConntrackListener {
    fn get_new_entries(&mut self) -> Result<Vec<ConntrackEntry>, String> {
        let mut events = Vec::<ConntrackEntry>::new();

        loop {
            let flags: i32 = 0;
            match self.socket.recv(&mut &mut self.rx_buf[..], flags) {
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    break;
                }
                Err(e) if e.raw_os_error() == Some(libc::ENOBUFS) => {
                    // The receive buffer overflowed and the kernel dropped events. The socket stays
                    // usable and the queued events are still there: keep what was read, note when,
                    // and carry on.
                    self.overflows += 1;
                    self.last_loss_us = SystemBootClock {}.now_us();
                    continue;
                }
                Err(e) => {
                    // Keep the events read so far; the next drain retries the socket.
                    error!(error:? = e, events = events.len(); "Failed to read from netlink socket");
                    break;
                }
                _ => {}
            }

            let msg = match NetlinkMessage::<NetfilterMessage>::deserialize(&self.rx_buf[..]) {
                Ok(m) => m,
                Err(_) => {
                    // We failed to parse the netlink message.
                    // TODO: Should we track occurrences are record a throttled log messge?
                    continue;
                }
            };

            match Self::parse_connection_properties(msg) {
                Ok((original, reply)) => {
                    if let Some(entry) = self.accept_event(original, reply) {
                        events.push(entry);
                    }
                }
                Err(_) => {
                    // The message was not a valid pair of 5-tuples.
                    // TODO: Should we track occurrences are record a throttled log messge?
                }
            }
        }
        self.events += events.len() as u64;

        Ok(events)
    }

    fn stats_summary(&self) -> String {
        format!(
            "events:{}, snat_overrides:{}, snat_skips:{}, non_nats:{}, non_tcps:{}, overflows:{}",
            self.events,
            self.snat_overrides,
            self.snat_skips,
            self.non_nats,
            self.non_tcps,
            self.overflows
        )
    }

    fn last_loss_us(&self) -> u64 {
        self.last_loss_us
    }

    fn keeps_entry(
        &self,
        original: &ConnectionProperties,
        reply: &mut ConnectionProperties,
    ) -> bool {
        classify_nat(original, reply, &self.vpc_cidr_checker).is_kept()
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::utils::vpc_cidr_checker::VpcCidrChecker;

    fn rmem_max() -> usize {
        std::fs::read_to_string("/proc/sys/net/core/rmem_max")
            .unwrap()
            .trim()
            .parse()
            .unwrap()
    }

    // Kernel stores double the requested size.
    #[test]
    #[cfg_attr(not(feature = "privileged"), ignore)]
    fn test_rx_buf_force_bypasses_rmem_max() {
        assert!(
            rmem_max() < SOCKET_RX_BUF_DESIRED_SIZE,
            "test needs rmem_max below the desired size"
        );
        let socket = Socket::new(NETLINK_NETFILTER).unwrap();
        assert!(set_rx_buf_sz_force(&socket, SOCKET_RX_BUF_DESIRED_SIZE));
        assert_eq!(
            socket.get_rx_buf_sz().unwrap(),
            2 * SOCKET_RX_BUF_DESIRED_SIZE
        );
    }

    #[test]
    fn test_rx_buf_force_refused_without_net_admin() {
        if caps::has_cap(
            None,
            caps::CapSet::Effective,
            caps::Capability::CAP_NET_ADMIN,
        )
        .unwrap()
        {
            return;
        }
        let socket = Socket::new(NETLINK_NETFILTER).unwrap();
        let before = socket.get_rx_buf_sz().unwrap();
        assert!(!set_rx_buf_sz_force(&socket, SOCKET_RX_BUF_DESIRED_SIZE));
        assert_eq!(socket.get_rx_buf_sz().unwrap(), before);
    }

    use netlink_packet_core::NetlinkMessage;
    use netlink_packet_netfilter::{nfconntrack::nlas::ConnectionProperties, NetfilterMessage};
    use std::net::IpAddr;
    use std::str::FromStr;

    #[rustfmt::skip]
    static NL_NF_CONNTRACK_NEW_PKT: [u8; 196] = [
        // Start NetlinkHeader
        0xc4, 0x00, 0x00, 0x00,   // len
        0x00, 0x01,               // msg type NFNL_SUBSYS_* << 8 | <subtype>
                                  // e.g NFNL_SUBSYS_CTNETLINK << 8 | IPCTNL_MSG_CT_NEW == 256
        0x00, 0x06,               // flags
        0x00, 0x00, 0x00, 0x00,   // seq num
        0x00, 0x00, 0x00, 0x00,   // port id

        // Start NfGenMsg
        0x02,                     // addr family AF_INET* (ipv4)
        0x00,                     // nf_version
        0x00, 0x00,               // resource id

        0x34, 0x00,               // len
        0x01, 0x80,               // type NLA_F_NESTED | CTA_TUPLE_ORIG

        0x14, 0x00,               // len
        0x01, 0x80,               // type NLA_F_NESTED | CTA_TUPLE_IP
        0x08, 0x00,               // len
        0x01, 0x00,               // type CTA_IP_V4_SRC
        0x01, 0x02, 0x03, 0x04,   // val ip
        0x08, 0x00,               // len
        0x02, 0x00,               // type CTA_IP_V4_DST
        0x05, 0x06, 0x07, 0x08,   // val ip

        0x1c, 0x00,               // len
        0x02, 0x80,               // type CTA_TUPLE_PROTO
        0x05, 0x00,               // len
        0x01, 0x00,               // type CTA_PROTO_NUM
        0x06,                     // val TCP
        0x00, 0x00, 0x00,         // padding
        0x06, 0x00,               // len
        0x02, 0x00,               // type CTA_PROTO_SRC_PORT
        0x16, 0x2e,               // val port
        0x00, 0x00,               // padding
        0x06, 0x00,               // len
        0x03, 0x00,               // type CTA_PROTO_DST_PORT
        0x01, 0xbb,               // val port
        0x00, 0x00,               // padding

        0x34, 0x00,               // len
        0x02, 0x80,               // type NLA_F_NESTED | CTA_TUPLE_REPLY

        0x14, 0x00,               // len
        0x01, 0x80,               // type NLA_F_NESTED | CTA_TUPLE_IP
        0x08, 0x00,               // len
        0x01, 0x00,               // type CTA_IP_V4_SRC
        0x09, 0x08, 0x07, 0x06,   // val ip
        0x08, 0x00,               // len
        0x02, 0x00,               // type CTA_IP_V4_DST
        0x05, 0x04, 0x03, 0x02,   // val ip

        0x1c, 0x00,               // len
        0x02, 0x80,               // type CTA_TUPLE_PROTO
        0x05, 0x00,               // len
        0x01, 0x00,               // type CTA_PROTO_NUM
        0x06,                     // val TCP
        0x00, 0x00, 0x00,         // padding
        0x06, 0x00,               // len
        0x02, 0x00,               // type CTA_PROTO_SRC_PORT
        0x26, 0x94,               // val port
        0x00, 0x00,               // padding
        0x06, 0x00,               // len
        0x03, 0x00,               // type CTA_PROTO_DST_PORT
        0x04, 0xd2,               // val port
        0x00, 0x00,               // padding

        0x08, 0x00,               // len
        0x0c, 0x00,               // type CTA_ID
        0x44, 0x75, 0x09, 0x81,   //

        0x08, 0x00,               // len
        0x03, 0x00,               // type CTA_STATUS
        0x00, 0x00, 0x01, 0x88,

        0x08, 0x00,               // len
        0x07, 0x00,               // type CTA_TIMEOUT
        0x00, 0x00, 0x00, 0x78,   // val 120,sec

        0x30, 0x00,               // len
        0x04, 0x80,               // type NLA_F_NESTED | CTA_PROTOINFO
        0x2c, 0x00,               // len
        0x01, 0x80,               // type NLA_F_NESTED | CTA_PROTOINFO_TCP
        0x05, 0x00,               // len
        0x01, 0x00,               // type CTA_PROTOINFO_TCP_STATE
        0x01,                     // val (syn sent)
        0x00, 0x00, 0x00,         // padding
        0x05, 0x00,               // len
        0x02, 0x00,               // type CTA_PROTOINFO_TCP_FLAGS_ORIGINAL
        0x07,                     // val
        0x00, 0x00, 0x00,         // padding
        0x05, 0x00,               // len
        0x03, 0x00,               // type CTA_PROTOINFO_TCP_FLAGS_REPLY
        0x00,                     // val
        0x00, 0x00, 0x00,

        0x06, 0x00,               // len
        0x04, 0x00,
        0x03, 0x00,
        0x00, 0x00,               // padding

        0x06, 0x00,               // len
        0x05, 0x00,
        0x00, 0x00,
        0x00, 0x00,               // padding
    ];

    #[test]
    fn test_parse_conntrack_message_new() {
        let nlnf_message =
            NetlinkMessage::<NetfilterMessage>::deserialize(&NL_NF_CONNTRACK_NEW_PKT[..]).unwrap();

        let (actual_original, actual_reply) =
            ConntrackListener::parse_connection_properties(nlnf_message).unwrap();

        let expected_original = ConnectionProperties {
            src_ip: IpAddr::from_str("1.2.3.4").unwrap(),
            dst_ip: IpAddr::from_str("5.6.7.8").unwrap(),
            src_port: 5678,
            dst_port: 443,
            protocol: libc::IPPROTO_TCP as u8,
        };
        let expected_reply = ConnectionProperties {
            src_ip: IpAddr::from_str("9.8.7.6").unwrap(),
            dst_ip: IpAddr::from_str("5.4.3.2").unwrap(),
            src_port: 9876,
            dst_port: 1234,
            protocol: libc::IPPROTO_TCP as u8,
        };

        assert_eq!(actual_original, expected_original);
        assert_eq!(actual_reply, expected_reply);
    }

    #[test]
    fn test_netlink_deserialize_error() {
        #[rustfmt::skip]
        let mut rx_buf: [u8; 20] = [
            // Start NetlinkHeader
            0x15, 0x00, 0x00, 0x00,   // Specify a length 1 byte longer than the actual buffer
            0x00, 0x01,               // msg type
            0x00, 0x06,               // flags
            0x00, 0x00, 0x00, 0x00,   // seq num
            0x00, 0x00, 0x00, 0x00,   // port id

            // Start NfGenMsg
            0x02,                     // addr family AF_INET*
            0x00,                     // nf_version
            0x00, 0x00,               // resource id
        ];

        let nlnf_message = NetlinkMessage::<NetfilterMessage>::deserialize(&rx_buf[..]);
        assert!(nlnf_message.is_err());

        // Try again with the appropriate length.
        rx_buf[0] = rx_buf.len() as u8;
        let nlnf_message = NetlinkMessage::<NetfilterMessage>::deserialize(&rx_buf[..]);
        assert!(nlnf_message.is_ok());
    }

    #[test]
    fn test_conntrack_props_reverse() {
        let actual = ConnectionProperties {
            src_ip: IpAddr::from_str("1.2.3.4").unwrap(),
            dst_ip: IpAddr::from_str("5.6.7.8").unwrap(),
            src_port: 1234,
            dst_port: 5678,
            protocol: libc::IPPROTO_TCP as u8,
        };

        let mut reverse = ConnectionProperties {
            src_ip: IpAddr::from_str("5.6.7.8").unwrap(),
            dst_ip: IpAddr::from_str("1.2.3.4").unwrap(),
            src_port: 5678,
            dst_port: 1234,
            protocol: libc::IPPROTO_TCP as u8,
        };

        assert!(reverse.is_inverse_of(&actual));
        assert!(actual.is_inverse_of(&reverse));

        reverse.dst_port += 1;

        assert!(!reverse.is_inverse_of(&actual));
        assert!(!actual.is_inverse_of(&reverse));
    }

    #[test]
    #[cfg(feature = "requires-conntrack")]
    fn test_conntrack_listener_real_nat_entry() {
        use crate::utils::conntrack_listener::ConntrackProvider;
        use std::process::Command;
        use std::thread;
        use std::time::Duration;

        let original_src = "99.99.99.99";
        let original_src_udp = "99.99.99.100";
        let desired_dst = "11.11.11.11";
        let actual_dst = "5.5.5.5";
        let original_sport = 12345;
        let original_dport = 80;
        let reply_sport = 54321;

        // Create a ConntrackListener
        let mut listener = ConntrackListener::initialize();

        // Add a NAT entry to conntrack table using conntrack CLI
        // Original: 99.99.99.99:12345 -> 11.11.11.11:80
        // Reply: 5.5.5.5:80 -> 99.99.99.99:54321 (NAT applied)
        let output = Command::new("conntrack")
            .args(&[
                "-I",
                "-p",
                "tcp",
                "-s",
                original_src,
                "-d",
                desired_dst,
                "--sport",
                &original_sport.to_string(),
                "--dport",
                &original_dport.to_string(),
                "--reply-src",
                actual_dst,
                "--reply-dst",
                original_src,
                "--reply-port-src",
                &reply_sport.to_string(),
                "--reply-port-dst",
                &original_sport.to_string(),
                "-t",
                "120",
                "--state",
                "ESTABLISHED",
            ])
            .output();

        if output.is_err() || !output.as_ref().unwrap().status.success() {
            eprintln!("Failed to add conntrack entry. Make sure conntrack tool is installed and you have CAP_NET_ADMIN. Error: {output:?}");
            assert!(false);
        }

        // add another with UDP. Check that it is ignored
        let output = Command::new("conntrack")
            .args(&[
                "-I",
                "-p",
                "udp",
                "-s",
                original_src_udp,
                "-d",
                desired_dst,
                "--sport",
                &original_sport.to_string(),
                "--dport",
                &original_dport.to_string(),
                "--reply-src",
                actual_dst,
                "--reply-dst",
                original_src_udp,
                "--reply-port-src",
                &reply_sport.to_string(),
                "--reply-port-dst",
                &original_sport.to_string(),
                "-t",
                "120",
            ])
            .output();

        if output.is_err() || !output.as_ref().unwrap().status.success() {
            eprintln!("Failed to add conntrack entry. Make sure conntrack tool is installed and you have CAP_NET_ADMIN. Error: {output:?}");
            assert!(false);
        }

        // Give kernel time to generate the event
        thread::sleep(Duration::from_millis(100));

        // Read events from listener
        let entries = listener.get_new_entries().expect("Failed to get entries");

        // Cleanup: delete the conntrack entry
        Command::new("conntrack")
            .args(&[
                "-D",
                "-s",
                original_src,
                "-d",
                desired_dst,
                "--sport",
                &original_sport.to_string(),
                "--dport",
                &original_dport.to_string(),
                "-p",
                "tcp",
            ])
            .output()
            .ok();
        Command::new("conntrack")
            .args(&[
                "-D",
                "-s",
                original_src,
                "-d",
                desired_dst,
                "--sport",
                &original_sport.to_string(),
                "--dport",
                &original_dport.to_string(),
                "-p",
                "udp",
            ])
            .output()
            .ok();

        // Verify we got the NAT entry
        assert!(
            !entries.is_empty(),
            "Should have received at least one conntrack event"
        );

        let entry = entries.iter().find(|e| {
            e.original.src_ip == IpAddr::from_str(original_src).unwrap()
                && e.original.dst_ip == IpAddr::from_str(desired_dst).unwrap()
                && e.original.src_port == original_sport
                && e.original.dst_port == original_dport
                && e.original.protocol == libc::IPPROTO_TCP as u8
                && e.reply.src_ip == IpAddr::from_str(actual_dst).unwrap()
                && e.reply.dst_ip == IpAddr::from_str(original_src).unwrap()
                && e.reply.src_port == reply_sport
                && e.reply.dst_port == original_sport
                && e.reply.protocol == libc::IPPROTO_TCP as u8
        });

        assert!(entry.is_some(), "Should have found the inserted NAT entry");
        let entry = entry.unwrap();

        // Verify it's not an inverse (NAT was applied)
        assert!(!entry.original.is_inverse_of(&entry.reply));

        // check that udp entry is not there
        let entry = entries.iter().find(|e| {
            e.original.src_ip == IpAddr::from_str(original_src_udp).unwrap()
                && e.original.dst_ip == IpAddr::from_str(desired_dst).unwrap()
                && e.original.src_port == original_sport
                && e.original.dst_port == original_dport
                && e.original.protocol == libc::IPPROTO_UDP as u8
                && e.reply.src_ip == IpAddr::from_str(actual_dst).unwrap()
                && e.reply.dst_ip == IpAddr::from_str(original_src_udp).unwrap()
                && e.reply.src_port == reply_sport
                && e.reply.dst_port == original_sport
                && e.reply.protocol == libc::IPPROTO_UDP as u8
        });
        assert!(
            entry.is_none(),
            "Should NOT have found the inserted UDP NAT entry"
        );
    }

    #[test]
    fn test_process_conntrack_event_snat_and_dnat_with_vpc_ip() {
        let vpc_cidr_checker = VpcCidrChecker {
            vpc_cidrs_v4: vec![(0x0a000000, 0xff000000)], // 10.0.0.0/8
            vpc_cidrs_v6: vec![],
        };
        let mut listener = ConntrackListener {
            socket: Socket::new(NETLINK_NETFILTER).unwrap(),
            rx_buf: vec![],
            vpc_cidr_checker,
            snat_overrides: 0,
            non_nats: 0,
            non_tcps: 0,
            snat_skips: 0,
            events: 0,
            overflows: 0,
            last_loss_us: 0,
        };

        let orig_src = "10.0.1.5";

        // Only SNAT: dst unchanged, src changed, source is VPC IP -> should skip
        let original = ConnectionProperties {
            src_ip: IpAddr::from_str(orig_src).unwrap(),
            dst_ip: IpAddr::from_str("8.8.8.8").unwrap(),
            src_port: 5000,
            dst_port: 443,
            protocol: libc::IPPROTO_TCP as u8,
        };
        let mut reply = ConnectionProperties {
            src_ip: IpAddr::from_str("8.8.8.8").unwrap(),
            dst_ip: IpAddr::from_str("1.2.3.4").unwrap(), // SNAT applied
            src_port: 443,
            dst_port: 6000,
            protocol: libc::IPPROTO_TCP as u8,
        };
        assert_eq!(
            listener.filter_and_normalize_event(&original, &mut reply),
            false
        );

        // Only SNAT but source is NOT VPC IP -> should not skip
        let original_non_vpc = ConnectionProperties {
            src_ip: IpAddr::from_str("192.168.1.5").unwrap(),
            dst_ip: IpAddr::from_str("8.8.8.8").unwrap(),
            src_port: 5000,
            dst_port: 443,
            protocol: libc::IPPROTO_TCP as u8,
        };
        assert_eq!(
            listener.filter_and_normalize_event(&original_non_vpc, &mut reply),
            true
        );

        // Both SNAT and DNAT with VPC IP -> should accept with SNAT removed
        let original_both = ConnectionProperties {
            src_ip: IpAddr::from_str(orig_src).unwrap(),
            dst_ip: IpAddr::from_str("10.0.2.100").unwrap(), // ClusterIP
            src_port: 5000,
            dst_port: 80,
            protocol: libc::IPPROTO_TCP as u8,
        };
        let mut reply_both = ConnectionProperties {
            src_ip: IpAddr::from_str("192.168.10.10").unwrap(), // DNAT: actual pod IP
            dst_ip: IpAddr::from_str("1.2.3.4").unwrap(),       // SNAT: external IP
            src_port: 8080,
            dst_port: 6000,
            protocol: libc::IPPROTO_TCP as u8,
        };
        listener.filter_and_normalize_event(&original_both, &mut reply_both);
        // SNAT should be removed: reply.dst should be original.src
        assert_eq!(reply_both.dst_ip, IpAddr::from_str(orig_src).unwrap());
        assert_eq!(reply_both.dst_port, 5000);
        // DNAT should be preserved
        assert_eq!(
            reply_both.src_ip,
            IpAddr::from_str("192.168.10.10").unwrap()
        );
        assert_eq!(reply_both.src_port, 8080);

        // DNAT only (no SNAT) -> should accept without touching
        let reply_dnat = ConnectionProperties {
            src_ip: IpAddr::from_str("10.1.1.1").unwrap(), // DNAT: dst changed
            dst_ip: IpAddr::from_str(orig_src).unwrap(),   // No SNAT
            src_port: 443,
            dst_port: 5000,
            protocol: libc::IPPROTO_TCP as u8,
        };
        let mut reply_dnat_clone = reply_dnat.clone();
        listener.filter_and_normalize_event(&original, &mut reply_dnat_clone);
        assert_eq!(reply_dnat_clone, reply_dnat);

        assert_eq!(
            listener.stats_summary(),
            "events:0, snat_overrides:1, snat_skips:1, non_nats:0, non_tcps:0, overflows:0"
        );

        // The kept entry carries the untranslated reply only when SNAT was removed from it.
        let entry = listener
            .accept_event(original_both, reply_both_raw())
            .unwrap();
        assert_eq!(entry.raw_reply, Some(reply_both_raw()));
        assert_eq!(entry.reply.dst_ip, IpAddr::from_str(orig_src).unwrap());
        let entry = listener.accept_event(original, reply_dnat).unwrap();
        assert_eq!(entry.raw_reply, None);
        assert!(listener
            .accept_event(original, original.reverse_tuple())
            .is_none());
    }

    fn reply_both_raw() -> ConnectionProperties {
        ConnectionProperties {
            src_ip: IpAddr::from_str("192.168.10.10").unwrap(),
            dst_ip: IpAddr::from_str("1.2.3.4").unwrap(),
            src_port: 8080,
            dst_port: 6000,
            protocol: libc::IPPROTO_TCP as u8,
        }
    }

    trait Reverse {
        fn reverse_tuple(&self) -> ConnectionProperties;
    }

    impl Reverse for ConnectionProperties {
        fn reverse_tuple(&self) -> ConnectionProperties {
            ConnectionProperties {
                src_ip: self.dst_ip,
                dst_ip: self.src_ip,
                src_port: self.dst_port,
                dst_port: self.src_port,
                protocol: self.protocol,
            }
        }
    }
}
