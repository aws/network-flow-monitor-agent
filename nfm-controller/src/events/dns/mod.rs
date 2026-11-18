// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//! Per-pod DNS lookup capture from `cgroup_skb` programs attached to the root cgroup.

pub mod aggregator;
pub mod capture;
pub mod cgroup_resolver;
pub mod decode;
pub mod packet;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::kubernetes::kubernetes_metadata_collector::PodUidInfo;
use crate::reports::report::{
    DnsLookupEntry, DnsOrigin, DnsResolverStats, DnsServedStats, DnsStats,
};
use aggregator::Interval;
use cgroup_resolver::CgroupInfo;

const NODELOCAL_DNS: IpAddr = IpAddr::V4(Ipv4Addr::new(169, 254, 20, 10));
const VPC_RESOLVER_LINK_LOCAL: IpAddr = IpAddr::V4(Ipv4Addr::new(169, 254, 169, 253));
const VPC_RESOLVER_V6: IpAddr = IpAddr::V6(Ipv6Addr::new(0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x253));

fn has_suffix(name: &str, suffix: &str) -> bool {
    name.len() > suffix.len()
        && name.ends_with(suffix)
        && name.as_bytes()[name.len() - suffix.len() - 1] == b'.'
}

/// Well-known resolver addresses. Pod resolvers are identified by `resolve_pod_ip`.
pub fn static_resolver_role(ip: &IpAddr) -> Option<&'static str> {
    match ip {
        ip if *ip == NODELOCAL_DNS => Some("nodelocaldns"),
        ip if *ip == VPC_RESOLVER_LINK_LOCAL || *ip == VPC_RESOLVER_V6 => Some("vpc_resolver"),
        IpAddr::V4(v4) if v4.octets()[..3] == [127, 0, 0] && v4.octets()[3] >= 53 => {
            Some("systemd_resolved")
        }
        _ => None,
    }
}

fn origin(
    cgroup_id: u64,
    resolve_cgroup: &impl Fn(u64) -> Option<CgroupInfo>,
    resolve_pod: &impl Fn(&str) -> Option<PodUidInfo>,
) -> DnsOrigin {
    match resolve_cgroup(cgroup_id) {
        None => DnsOrigin {
            source: "unknown".into(),
            cgroup_path: Some(format!("id:{cgroup_id}")),
            ..Default::default()
        },
        Some(CgroupInfo {
            pod_uid: Some(uid), ..
        }) => {
            let pod = resolve_pod(&uid);
            DnsOrigin {
                source: match pod.as_ref().and_then(|p| p.dns_role) {
                    Some(role) => format!("{role}_upstream"),
                    None => "pod".into(),
                },
                pod_name: pod.as_ref().map(|p| p.name.clone()),
                pod_namespace: pod.map(|p| p.namespace),
                pod_uid: Some(uid),
                cgroup_path: None,
            }
        }
        Some(CgroupInfo { path, .. }) => DnsOrigin {
            source: "host".into(),
            cgroup_path: Some(if path.is_empty() { "/".into() } else { path }),
            ..Default::default()
        },
    }
}

/// Turns an aggregated interval into report entries, attributed to pods or host cgroups.
pub fn build_dns_stats(
    interval: Interval,
    resolve_cgroup: impl Fn(u64) -> Option<CgroupInfo>,
    resolve_pod: impl Fn(&str) -> Option<PodUidInfo>,
    resolve_pod_ip: impl Fn(&IpAddr) -> Option<&'static str>,
) -> DnsStats {
    let role = |ip: &IpAddr| {
        static_resolver_role(ip)
            .or_else(|| resolve_pod_ip(ip))
            .map(String::from)
    };

    let mut lookups: Vec<DnsLookupEntry> = interval
        .lookups
        .into_iter()
        .map(|(key, agg)| DnsLookupEntry {
            origin: origin(key.cgroup_id, &resolve_cgroup, &resolve_pod),
            cluster_local: has_suffix(&key.name, "cluster.local"),
            search_expansion: key.expansion_of.is_some(),
            expansion_of: key.expansion_of,
            server_role: key.server.as_ref().and_then(role),
            server: key.server.map(|ip| ip.to_string()),
            name: key.name,
            qtype: key.qtype,
            rcode: key.rcode,
            answers: key.answers,
            count: agg.count,
            latency_us: agg.latency_us,
            retries: agg.retries,
            truncated: agg.truncated,
            tcp_fallbacks: agg.tcp_fallbacks,
            max_response_bytes: agg.max_response_bytes,
            edns_udp_size: agg.edns_udp_size,
            ttl_min: agg.ttl_min,
            ttl_max: agg.ttl_max,
            ede_codes: agg.ede_codes.into_iter().collect(),
            resolutions: agg.resolutions,
            queries_in_resolutions: agg.queries_in_resolutions,
        })
        .collect();
    lookups.sort();

    let mut resolvers: Vec<DnsResolverStats> = interval
        .resolvers
        .into_iter()
        .map(|(ip, r)| DnsResolverStats {
            role: role(&ip),
            server: ip.to_string(),
            queries: r.queries,
            responses: r.responses,
            timeouts: r.timeouts,
            rcodes: r.rcodes,
            truncated: r.truncated,
            icmp_unreachable: r.icmp_unreachable,
            latency_us: r.latency_us,
        })
        .collect();
    resolvers.sort();

    let mut served: Vec<DnsServedStats> = interval
        .served
        .into_iter()
        .map(|(cgroup_id, s)| DnsServedStats {
            origin: origin(cgroup_id, &resolve_cgroup, &resolve_pod),
            queries: s.queries,
            responses: s.responses,
            unanswered: s.unanswered,
            rcodes: s.rcodes,
            latency_us: s.latency_us,
        })
        .collect();
    served.sort();

    DnsStats {
        lookups,
        resolvers,
        served,
        counters: interval.counters,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aggregator::{LookupAgg, LookupKey, ResolverAgg};

    fn key(cgroup_id: u64, name: &str, rcode: &str, expansion_of: Option<&str>) -> LookupKey {
        LookupKey {
            cgroup_id,
            name: name.into(),
            qtype: "A".into(),
            rcode: rcode.into(),
            answers: vec![],
            server: Some("10.100.0.10".parse().unwrap()),
            expansion_of: expansion_of.map(String::from),
        }
    }

    #[test]
    fn test_build_dns_stats_attribution() {
        let mut interval = Interval::default();
        let count = |n| LookupAgg {
            count: n,
            ..Default::default()
        };
        for (cg, name, rcode, exp, n) in [
            (1, "api.example.com", "NOERROR", None, 3),
            (2, "example.com", "NOERROR", None, 1),
            (3, "s3.amazonaws.com", "NOERROR", None, 1),
            (4, "github.com", "NOERROR", None, 1),
            (
                1,
                "github.com.default.svc.cluster.local",
                "NXDOMAIN",
                Some("github.com"),
                2,
            ),
        ] {
            interval.lookups.insert(key(cg, name, rcode, exp), count(n));
        }
        interval
            .resolvers
            .insert(NODELOCAL_DNS, ResolverAgg::default());
        interval
            .resolvers
            .insert("192.168.5.7".parse().unwrap(), ResolverAgg::default());

        let cgroups = std::collections::HashMap::from([
            (
                1u64,
                CgroupInfo {
                    path: "kubepods/podA".into(),
                    pod_uid: Some("a".into()),
                },
            ),
            (
                2,
                CgroupInfo {
                    path: "system.slice/kubelet.service".into(),
                    pod_uid: None,
                },
            ),
            (
                3,
                CgroupInfo {
                    path: "kubepods/podC".into(),
                    pod_uid: Some("coredns".into()),
                },
            ),
        ]);
        let pods = std::collections::HashMap::from([
            (
                "a".to_string(),
                PodUidInfo {
                    name: "web".into(),
                    namespace: "shop".into(),
                    dns_role: None,
                },
            ),
            (
                "coredns".to_string(),
                PodUidInfo {
                    name: "coredns-1".into(),
                    namespace: "kube-system".into(),
                    dns_role: Some("coredns"),
                },
            ),
        ]);

        let stats = build_dns_stats(
            interval,
            |id| cgroups.get(&id).cloned(),
            |uid| pods.get(uid).cloned(),
            |ip| (ip.to_string() == "192.168.5.7").then_some("coredns"),
        );
        let by_name = |n: &str| stats.lookups.iter().find(|e| e.name == n).unwrap();

        let web = by_name("api.example.com");
        assert_eq!(web.origin.source, "pod");
        assert_eq!(web.origin.pod_name.as_deref(), Some("web"));
        assert_eq!(web.count, 3);

        let expansion = by_name("github.com.default.svc.cluster.local");
        assert!(expansion.cluster_local && expansion.search_expansion);
        assert_eq!(expansion.expansion_of.as_deref(), Some("github.com"));

        let host = by_name("example.com");
        assert_eq!(host.origin.source, "host");
        assert_eq!(
            host.origin.cgroup_path.as_deref(),
            Some("system.slice/kubelet.service")
        );

        assert_eq!(
            by_name("s3.amazonaws.com").origin.source,
            "coredns_upstream"
        );
        assert_eq!(by_name("github.com").origin.source, "unknown");

        let roles: Vec<_> = stats.resolvers.iter().map(|r| r.role.as_deref()).collect();
        assert!(roles.contains(&Some("nodelocaldns")) && roles.contains(&Some("coredns")));
    }

    #[test]
    fn test_static_resolver_roles() {
        let role = |s: &str| static_resolver_role(&s.parse().unwrap());
        assert_eq!(role("169.254.169.253"), Some("vpc_resolver"));
        assert_eq!(role("fd00:ec2::253"), Some("vpc_resolver"));
        assert_eq!(role("127.0.0.53"), Some("systemd_resolved"));
        assert_eq!(role("10.100.0.10"), None);
    }

    #[test]
    fn test_has_suffix_requires_label_boundary() {
        assert!(has_suffix("a.cluster.local", "cluster.local"));
        assert!(!has_suffix("mycluster.local", "cluster.local"));
        assert!(!has_suffix("cluster.local", "cluster.local"));
    }
}
