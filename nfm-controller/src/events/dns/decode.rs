// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//! DNS message decoding.

use simple_dns::{rdata::RData, Packet, PacketFlag, RCODE};
use std::net::{Ipv4Addr, Ipv6Addr};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsMessage {
    pub id: u16,
    pub is_response: bool,
    pub rcode: String,
    /// The first question. Resolvers in practice send exactly one.
    pub name: String,
    pub qtype: String,
    /// A and AAAA addresses and CNAME targets, in message order.
    pub answers: Vec<String>,
    /// TC bit: the response did not fit and the client should retry over TCP.
    pub truncated: bool,
    /// Size of the DNS message in bytes.
    pub size: u32,
    /// UDP payload size advertised in the EDNS OPT record.
    pub edns_udp_size: Option<u16>,
    /// Extended DNS error info codes (RFC 8914).
    pub ede_codes: Vec<u16>,
    /// Lowest and highest TTL of the answer records.
    pub ttl_min: Option<u32>,
    pub ttl_max: Option<u32>,
}

const EDE_OPTION_CODE: u16 = 15;

#[derive(Debug, PartialEq, Eq)]
pub enum DecodeError {
    Malformed,
    NoQuestion,
}

pub fn decode_message(msg: &[u8]) -> Result<DnsMessage, DecodeError> {
    let packet = Packet::parse(msg).map_err(|_| DecodeError::Malformed)?;
    let question = packet.questions.first().ok_or(DecodeError::NoQuestion)?;

    let ttls = packet.answers.iter().map(|rr| rr.ttl);
    let ttl_min = ttls.clone().min();
    let ttl_max = ttls.max();
    let (edns_udp_size, ede_codes) = match packet.opt() {
        Some(opt) => (
            Some(opt.udp_packet_size),
            opt.opt_codes
                .iter()
                .filter(|o| o.code == EDE_OPTION_CODE && o.data.len() >= 2)
                .map(|o| u16::from_be_bytes([o.data[0], o.data[1]]))
                .collect(),
        ),
        None => (None, vec![]),
    };

    let answers = packet
        .answers
        .iter()
        .filter_map(|rr| match &rr.rdata {
            RData::A(a) => Some(Ipv4Addr::from(a.address).to_string()),
            RData::AAAA(a) => Some(Ipv6Addr::from(a.address).to_string()),
            RData::CNAME(cname) => Some(normalize_name(&cname.0.to_string())),
            _ => None,
        })
        .collect();

    Ok(DnsMessage {
        id: packet.id(),
        is_response: packet.has_flags(PacketFlag::RESPONSE),
        rcode: rcode_name(packet.rcode()),
        name: normalize_name(&question.qname.to_string()),
        qtype: qtype_name(u16::from(question.qtype)),
        answers,
        truncated: packet.has_flags(PacketFlag::TRUNCATION),
        size: msg.len() as u32,
        edns_udp_size,
        ede_codes,
        ttl_min,
        ttl_max,
    })
}

fn normalize_name(name: &str) -> String {
    name.trim_end_matches('.').to_ascii_lowercase()
}

pub fn rcode_name(rcode: RCODE) -> String {
    match rcode {
        RCODE::NoError => "NOERROR".into(),
        RCODE::FormatError => "FORMERR".into(),
        RCODE::ServerFailure => "SERVFAIL".into(),
        RCODE::NameError => "NXDOMAIN".into(),
        RCODE::NotImplemented => "NOTIMP".into(),
        RCODE::Refused => "REFUSED".into(),
        other => format!("{other:?}").to_ascii_uppercase(),
    }
}

pub fn qtype_name(qtype: u16) -> String {
    match qtype {
        1 => "A".into(),
        2 => "NS".into(),
        5 => "CNAME".into(),
        6 => "SOA".into(),
        12 => "PTR".into(),
        15 => "MX".into(),
        16 => "TXT".into(),
        28 => "AAAA".into(),
        33 => "SRV".into(),
        35 => "NAPTR".into(),
        64 => "SVCB".into(),
        65 => "HTTPS".into(),
        255 => "ANY".into(),
        other => format!("TYPE{other}"),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use simple_dns::{
        rdata::{A, AAAA, CNAME},
        Name, Question, ResourceRecord, CLASS, QCLASS, QTYPE, TYPE,
    };

    pub fn build_query(id: u16, name: &str, qtype: TYPE) -> Vec<u8> {
        let mut packet = Packet::new_query(id);
        packet.questions.push(Question::new(
            Name::new_unchecked(name),
            QTYPE::TYPE(qtype),
            QCLASS::CLASS(CLASS::IN),
            false,
        ));
        packet.build_bytes_vec_compressed().unwrap()
    }

    pub fn build_response(
        id: u16,
        name: &str,
        qtype: TYPE,
        rcode: RCODE,
        answers: Vec<RData<'static>>,
    ) -> Vec<u8> {
        let mut packet = Packet::new_reply(id);
        *packet.rcode_mut() = rcode;
        packet.questions.push(Question::new(
            Name::new_unchecked(name),
            QTYPE::TYPE(qtype),
            QCLASS::CLASS(CLASS::IN),
            false,
        ));
        let mut owner = Name::new_unchecked(name).into_owned();
        for rdata in answers {
            let next_owner = match &rdata {
                RData::CNAME(c) => Some(c.0.clone().into_owned()),
                _ => None,
            };
            packet
                .answers
                .push(ResourceRecord::new(owner.clone(), CLASS::IN, 30, rdata));
            if let Some(next) = next_owner {
                owner = next;
            }
        }
        packet.build_bytes_vec_compressed().unwrap()
    }

    #[test]
    fn test_decode_query() {
        let msg = decode_message(&build_query(7, "Example.COM", TYPE::AAAA)).unwrap();
        assert_eq!(msg.id, 7);
        assert!(!msg.is_response);
        assert_eq!(msg.name, "example.com");
        assert_eq!(msg.qtype, "AAAA");
        assert!(msg.answers.is_empty());
    }

    #[test]
    fn test_decode_cname_chain_with_compression() {
        let bytes = build_response(
            9,
            "www.example.com",
            TYPE::A,
            RCODE::NoError,
            vec![
                RData::CNAME(CNAME(Name::new_unchecked("edge.example.net"))),
                RData::CNAME(CNAME(Name::new_unchecked("a1.cdn.example.net"))),
                RData::A(A {
                    address: 0x0a000001,
                }),
                RData::A(A {
                    address: 0x0a000002,
                }),
            ],
        );
        let msg = decode_message(&bytes).unwrap();
        assert!(msg.is_response);
        assert_eq!(msg.rcode, "NOERROR");
        assert_eq!(
            msg.answers,
            vec![
                "edge.example.net",
                "a1.cdn.example.net",
                "10.0.0.1",
                "10.0.0.2"
            ]
        );
    }

    #[test]
    fn test_decode_aaaa_and_nxdomain() {
        let bytes = build_response(
            1,
            "v6.example.com",
            TYPE::AAAA,
            RCODE::NoError,
            vec![RData::AAAA(AAAA { address: 1 })],
        );
        assert_eq!(decode_message(&bytes).unwrap().answers, vec!["::1"]);

        let nx = build_response(
            2,
            "nope.svc.cluster.local",
            TYPE::A,
            RCODE::NameError,
            vec![],
        );
        assert_eq!(decode_message(&nx).unwrap().rcode, "NXDOMAIN");
    }

    #[test]
    fn test_decode_ttl_tc_and_ede() {
        let mut packet = Packet::new_reply(4);
        *packet.rcode_mut() = RCODE::ServerFailure;
        packet.set_flags(PacketFlag::TRUNCATION);
        packet.questions.push(Question::new(
            Name::new_unchecked("bad.example.com"),
            QTYPE::TYPE(TYPE::A),
            QCLASS::CLASS(CLASS::IN),
            false,
        ));
        for ttl in [30, 300] {
            packet.answers.push(ResourceRecord::new(
                Name::new_unchecked("bad.example.com"),
                CLASS::IN,
                ttl,
                RData::A(A { address: 1 }),
            ));
        }
        *packet.opt_mut() = Some(simple_dns::rdata::OPT {
            opt_codes: vec![simple_dns::rdata::OPTCode {
                code: 15,
                data: vec![0, 6].into(),
            }],
            udp_packet_size: 1232,
            version: 0,
        });
        let bytes = packet.build_bytes_vec_compressed().unwrap();
        let msg = decode_message(&bytes).unwrap();
        assert!(msg.truncated);
        assert_eq!((msg.ttl_min, msg.ttl_max), (Some(30), Some(300)));
        assert_eq!(msg.edns_udp_size, Some(1232));
        assert_eq!(msg.ede_codes, vec![6]);
        assert_eq!(msg.size as usize, bytes.len());
    }

    #[test]
    fn test_decode_truncated() {
        let bytes = build_query(7, "example.com", TYPE::A);
        assert_eq!(decode_message(&bytes[..8]), Err(DecodeError::Malformed));
        assert!(decode_message(&bytes[..bytes.len() - 3]).is_err());
    }
}
