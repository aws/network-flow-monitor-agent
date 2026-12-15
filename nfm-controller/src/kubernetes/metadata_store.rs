// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//! Pod and EndpointSlice stores behind the Kubernetes flow metadata, and the lookup that joins
//! them.
//!
//! Each watcher owns one store and is its only writer: the pod watcher writes the [`PodStore`],
//! the EndpointSlice watcher the [`SliceStore`]. Nothing is copied between them.
//!
//! The watchers decode only the fields listed in `slim_objects`: a field read here must be kept
//! there too.
//!
//! A lookup of an IP ([`Site`]) gathers its candidates once: the store pods there (a pod-network
//! IP's one holder, or a node IP's hostNetwork pods) and every slice listing of the IP, each with
//! its provenance (uid, resourceVersion, ports). Each listing gets one verdict ([`Claim`]), from
//! the first filter that matches:
//! - no pod behind it: user-managed, names a Service only;
//! - it names a store pod at the IP: verified;
//! - it may name a pod known gone (tombstones), or the store has that pod elsewhere, finished, or
//!   as a newer incarnation: stale;
//! - otherwise the pod has not reached the store: ahead, valid.
//!
//! Temporary names are accepted where they clear with the next event the cluster already wrote:
//! a slice listing a pod the pod watch never delivered before a relist is ahead until the slice
//! drops it, and an older holder of an IP is named until the newer pod's event arrives.
//!
//! An ahead listing contests the IP: the store is behind, and its holder is not named. Every answer then follows one rule: if
//! the valid candidates name one pod, that pod (its latest listing, as main's last writer); if
//! not, the namespace and Service every candidate is listed under, with an empty pod name; else
//! nothing.

use std::cmp::Reverse;
use std::collections::hash_map::DefaultHasher;
use std::collections::VecDeque;
use std::collections::{HashMap as StdHashMap, HashSet as StdHashSet};
use std::hash::{Hash, Hasher};
use std::net::IpAddr;
use std::num::NonZeroU64;
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use hashbrown::{HashMap, HashSet};
use k8s_openapi::api::core::v1::Pod;
use k8s_openapi::api::discovery::v1::EndpointSlice;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
use kube::runtime::watcher::Event;
use kube::ResourceExt;

use crate::kubernetes::kubernetes_metadata_collector::{KubernetesMetadataCollector, PodInfo};

/// A Kubernetes uid in 16 bytes, `None` when the object has none.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Uid(NonZeroU64, u64);

impl Uid {
    /// The UUID's value, or for any other text a hash of it with the top bit set (API server
    /// uids are version-4 UUIDs, whose top bit is clear). The nil UUID's high word is stored as 1.
    fn parse(uid: Option<&str>) -> Option<Uid> {
        let uid = uid.filter(|uid| !uid.is_empty())?;
        let hex = uid.replace('-', "");
        let value = match u128::from_str_radix(&hex, 16) {
            Ok(value) if hex.len() == 32 => value,
            _ => {
                let mut hasher = DefaultHasher::new();
                uid.hash(&mut hasher);
                (1 << 127) | u128::from(hasher.finish())
            }
        };
        let high = NonZeroU64::new((value >> 64) as u64).unwrap_or(NonZeroU64::MIN);
        Some(Uid(high, value as u64))
    }
}

/// One shared copy of each namespace (or Service) name.
#[derive(Debug, Default)]
struct Interner {
    values: HashSet<Arc<str>>,
    /// Size after the last prune; the next prune runs when the set has doubled.
    pruned_at: usize,
}

impl Interner {
    fn get(&mut self, value: &str) -> Arc<str> {
        if let Some(existing) = self.values.get(value) {
            return Arc::clone(existing);
        }
        // Drop names nothing uses any more (deleted namespaces and Services).
        if self.values.len() >= 2 * self.pruned_at.max(16) {
            self.values.retain(|value| Arc::strong_count(value) > 1);
            self.pruned_at = self.values.len();
        }
        let value: Arc<str> = value.into();
        self.values.insert(Arc::clone(&value));
        value
    }
}

/// Index entries start with room for one: most IPs belong to one pod or slice.
fn push_one<T>(index: &mut HashMap<IpAddr, Vec<T>>, ip: IpAddr, item: T) {
    index
        .entry(ip)
        .or_insert_with(|| Vec::with_capacity(1))
        .push(item);
}

fn resource_version(metadata: &ObjectMeta) -> Option<u64> {
    metadata.resource_version.as_deref()?.parse().ok()
}

/// How long a gone pod is remembered, and at most how many: the endpoints
/// controller drops a deleted pod from its slices within seconds, and a slice watcher that misses
/// that relists. About 100 B each.
const TOMBSTONE_TTL: Duration = Duration::from_secs(300);
const TOMBSTONE_CAP: usize = 50_000;

fn expired(len: usize, at: Instant, now: Instant) -> bool {
    len > TOMBSTONE_CAP || now.duration_since(at) >= TOMBSTONE_TTL
}

// ------------------------------------------------------------------------------- pods

/// A pod. Kept also without an IP (pending, or finished), so a slice that still lists it at an
/// old IP is known to be stale.
#[derive(Clone, Debug)]
pub(crate) struct PodRecord {
    uid: Option<Uid>,
    name: Arc<str>,
    namespace: Arc<str>,
    /// All of status.podIPs and status.podIP; none for a finished pod.
    ips: Box<[IpAddr]>,
    /// Declared TCP container ports, sorted; empty when it declares none.
    ports: Box<[i32]>,
    host_network: bool,
    /// Phase `Succeeded` or `Failed`.
    finished: bool,
    /// `deletionTimestamp` set: its IP may already have been given to a new pod.
    terminating: bool,
    /// When the store first saw this uid with these IPs: of the pods on one pod-network IP, the
    /// latest got it last.
    seq: u32,
    /// Bit `1 << min(i, 1)`: `ips[i]` was released to a later pod for good (at most one IP per
    /// family).
    lost: u8,
    /// resourceVersion of the latest event, or of the first that showed it terminating; 0 when
    /// not a number.
    rv: u64,
}

/// `seq_of` an IP the pod does not hold.
const LOST: u32 = 0;

impl PodRecord {
    fn ip_bit(&self, ip: &IpAddr) -> u8 {
        self.ips
            .iter()
            .position(|own| own == ip)
            .map_or(0, |index| 1 << index.min(1))
    }

    fn seq_of(&self, ip: &IpAddr) -> u32 {
        match self.ip_bit(ip) {
            0 => LOST,
            bit if self.lost & bit != 0 => LOST,
            _ => self.seq,
        }
    }

    /// Main's map held one entry per declared port, or port 0 for a pod that declares none.
    fn claims_port(&self, port: i32) -> bool {
        match *self.ports {
            [] => port == 0,
            _ => self.ports.contains(&port),
        }
    }
}

fn finished(pod: &Pod) -> bool {
    let phase = pod
        .status
        .as_ref()
        .and_then(|status| status.phase.as_deref());
    matches!(phase, Some("Succeeded") | Some("Failed"))
}

/// All of status.podIPs and status.podIP, without duplicates.
fn status_ips(pod: &Pod) -> Box<[IpAddr]> {
    let Some(status) = pod.status.as_ref() else {
        return Box::default();
    };
    let listed = status
        .pod_ips
        .iter()
        .flatten()
        .map(|pod_ip| pod_ip.ip.as_str());
    let mut ips: Vec<IpAddr> = vec![];
    for ip in listed.chain(status.pod_ip.as_deref()) {
        match IpAddr::from_str(ip) {
            Ok(ip) if !ips.contains(&ip) => ips.push(ip),
            _ => {}
        }
    }
    ips.into_boxed_slice()
}

#[derive(Debug, Default)]
pub(crate) struct Pods {
    by_name: HashMap<Arc<str>, HashMap<Arc<str>, Arc<PodRecord>>>,
    /// A node IP lists its hostNetwork pods, a pod-network IP its one holder.
    by_ip: HashMap<IpAddr, Vec<Arc<PodRecord>>>,
}

impl Pods {
    fn is_empty(&self) -> bool {
        self.by_name.is_empty()
    }

    fn get(&self, namespace: &str, name: &str) -> Option<&Arc<PodRecord>> {
        self.by_name.get(namespace).and_then(|pods| pods.get(name))
    }

    fn remove(&mut self, namespace: &str, name: &str) {
        let Some(pods) = self.by_name.get_mut(namespace) else {
            return;
        };
        let Some(old) = pods.remove(name) else {
            return;
        };
        if pods.is_empty() {
            self.by_name.remove(namespace);
        }
        for ip in old.ips.iter() {
            if let Some(records) = self.by_ip.get_mut(ip) {
                records.retain(|record| !Arc::ptr_eq(record, &old));
                if records.is_empty() {
                    self.by_ip.remove(ip);
                }
            }
        }
    }

    /// An Apply is the pod's whole state. A pod-network IP goes to the pod that got it last, a
    /// pod that is not terminating before one that is (it can only have got the IP after); the
    /// others lose it for good.
    fn upsert(&mut self, mut record: Arc<PodRecord>) {
        self.remove(&record.namespace, &record.name);
        let rank = |pod: &PodRecord, ip: &IpAddr| (!pod.terminating, pod.seq_of(ip));
        for ip in record.ips.clone().iter() {
            if record.host_network || record.seq_of(ip) == LOST {
                continue;
            }
            let others = self.by_ip.get(ip).into_iter().flatten();
            let others: Vec<Arc<PodRecord>> =
                others.filter(|pod| !pod.host_network).cloned().collect();
            if others.iter().any(|pod| rank(pod, ip) > rank(&record, ip)) {
                let mut losing = PodRecord::clone(&record);
                losing.lost |= record.ip_bit(ip);
                record = Arc::new(losing);
            } else {
                others.iter().for_each(|pod| self.lose(pod, ip));
            }
        }
        for ip in record.ips.iter() {
            if record.host_network || record.seq_of(ip) != LOST {
                push_one(&mut self.by_ip, *ip, Arc::clone(&record));
            }
        }
        let names = self.by_name.entry(Arc::clone(&record.namespace));
        names.or_default().insert(Arc::clone(&record.name), record);
    }

    /// `old` released `ip` to a later pod: a copy that lost it takes its place.
    fn lose(&mut self, old: &Arc<PodRecord>, ip: &IpAddr) {
        let mut new = PodRecord::clone(old);
        new.lost |= old.ip_bit(ip);
        let new = Arc::new(new);
        for own in old.ips.iter() {
            let Some(records) = self.by_ip.get_mut(own) else {
                continue;
            };
            if new.seq_of(own) == LOST {
                records.retain(|record| !Arc::ptr_eq(record, old));
            }
            for record in records.iter_mut().filter(|record| Arc::ptr_eq(record, old)) {
                *record = Arc::clone(&new);
            }
            if records.is_empty() {
                self.by_ip.remove(own);
            }
        }
        if let Some(slot) = self
            .by_name
            .get_mut(&*old.namespace)
            .and_then(|pods| pods.get_mut(&*old.name))
            .filter(|slot| Arc::ptr_eq(slot, old))
        {
            *slot = new;
        }
    }
}

/// A name's gone incarnation: uid, the IPs it held, a resourceVersion it was gone by (0 when
/// unknown).
type Gone = (Option<Uid>, Box<[IpAddr]>, u64);

/// Recently gone pods by namespace/name, oldest first.
#[derive(Debug, Default)]
struct Tombstones {
    order: VecDeque<(Instant, Arc<str>, Arc<str>)>,
    by_name: HashMap<Arc<str>, HashMap<Arc<str>, Vec<Gone>>>,
}

impl Tombstones {
    fn add(&mut self, now: Instant, namespace: Arc<str>, name: Arc<str>, gone: Gone) {
        while let Some((at, oldest_ns, oldest)) = self.order.front() {
            if !expired(self.order.len(), *at, now) {
                break;
            }
            if let Some(names) = self.by_name.get_mut(oldest_ns) {
                // A name's entries are in the order's order: the expiring one is its first.
                if let Some(entries) = names.get_mut(oldest).filter(|e| !e.is_empty()) {
                    entries.remove(0);
                    if entries.is_empty() {
                        names.remove(oldest);
                    }
                }
                if names.is_empty() {
                    self.by_name.remove(oldest_ns);
                }
            }
            self.order.pop_front();
        }
        let names = self.by_name.entry(Arc::clone(&namespace)).or_default();
        names.entry(Arc::clone(&name)).or_default().push(gone);
        self.order.push_back((now, namespace, name));
    }

    fn of(&self, namespace: &str, name: &str) -> &[Gone] {
        let entries = self
            .by_name
            .get(namespace)
            .and_then(|names| names.get(name));
        entries.map(Vec::as_slice).unwrap_or_default()
    }

    /// An incarnation of the name was gone by a resourceVersion above the slice's.
    fn gone_after(&self, namespace: &str, name: &str, slice_rv: u64) -> bool {
        slice_rv != 0
            && self
                .of(namespace, name)
                .iter()
                .any(|gone| slice_rv < gone.2)
    }

    /// The pod a targetRef names at `ip`, in a slice at `slice_rv`, may be a gone one: equal
    /// uids; else, with both resourceVersions, the slice is older than that deletion (names are
    /// unique); else a targetRef without uid when that incarnation held `ip`, or a Delete
    /// without uid.
    fn may_list(
        &self,
        namespace: &str,
        name: &str,
        uid: Option<Uid>,
        ip: &IpAddr,
        rv: u64,
    ) -> bool {
        let matches = |(gone, ips, gone_by): &Gone| match (gone, uid) {
            (Some(gone), Some(uid)) if *gone == uid => true,
            _ if rv != 0 && *gone_by != 0 => rv < *gone_by,
            (Some(_), Some(_)) => false,
            (_, None) => ips.contains(ip),
            (None, Some(_)) => true,
        };
        self.of(namespace, name).iter().any(matches)
    }
}

/// Pods by namespace/name, indexed by IP. Written only by the pod watcher.
#[derive(Debug, Default)]
pub(crate) struct PodStore {
    live: Pods,
    /// The store a relist rebuilds, swapped in at `InitDone`.
    pending: Option<Pods>,
    deleted: Tombstones,
    next_seq: u32,
    namespaces: Interner,
}

impl PodStore {
    fn record(&mut self, pod: &Pod) -> Arc<PodRecord> {
        let ips = if finished(pod) {
            Box::default()
        } else {
            status_ips(pod)
        };
        let containers = pod.spec.iter().flat_map(|spec| spec.containers.iter());
        let declared = containers.flat_map(|container| container.ports.iter().flatten());
        let tcp = declared.filter(|port| port.protocol.as_deref() == Some("TCP"));
        let mut ports: Vec<i32> = tcp.map(|port| port.container_port).collect();
        ports.sort_unstable();
        ports.dedup();
        let uid = Uid::parse(pod.metadata.uid.as_deref());
        let namespace = pod.metadata.namespace.as_deref().unwrap_or_default();
        let name = pod.name_any();
        let old = self.live.get(namespace, &name).filter(|old| old.uid == uid);
        // An IP this incarnation released stays released.
        let lost = old.map_or(0, |old| {
            let released = |ip: &IpAddr| old.ips.contains(ip) && old.seq_of(ip) == LOST;
            let bits = ips.iter().enumerate().filter(|(_, ip)| released(ip));
            bits.fold(0, |bits, (index, _)| bits | 1 << index.min(1))
        });
        let seq = match old {
            _ if ips.is_empty() => LOST,
            Some(old) if ips.iter().all(|ip| old.ips.contains(ip)) => old.seq,
            _ => {
                self.next_seq = self.next_seq.wrapping_add(1).max(LOST + 1);
                self.next_seq
            }
        };
        let terminating = pod.metadata.deletion_timestamp.is_some();
        // Known as of when it started terminating: it may let its IP go any time after.
        let rv = match old {
            Some(old) if old.terminating && terminating => old.rv,
            _ => resource_version(&pod.metadata).unwrap_or_default(),
        };
        let spec = pod.spec.as_ref();
        Arc::new(PodRecord {
            uid,
            name: name.into(),
            namespace: self.namespaces.get(namespace),
            ips,
            ports: ports.into_boxed_slice(),
            host_network: spec.and_then(|spec| spec.host_network).unwrap_or_default(),
            finished: finished(pod),
            terminating,
            seq,
            lost,
            rv,
        })
    }

    pub(crate) fn handle(&mut self, event: Event<Pod>) {
        let now = Instant::now();
        match event {
            // A listed pod is visible at once, as in main; during a relist it also goes to the
            // store swapped in at InitDone, so what the list does not hold is dropped then.
            Event::Apply(pod) | Event::InitApply(pod) => {
                let record = self.record(&pod);
                // A new incarnation replaces the old one, which was gone before it was created.
                if let Some(old) = self.live.get(&record.namespace, &record.name) {
                    if old.uid != record.uid {
                        let gone = (old.uid, old.ips.clone(), record.rv);
                        let (namespace, name) = (Arc::clone(&old.namespace), Arc::clone(&old.name));
                        self.deleted.add(now, namespace, name, gone);
                    }
                }
                if let Some(pending) = self.pending.as_mut() {
                    pending.upsert(Arc::clone(&record));
                }
                self.live.upsert(record);
            }
            // Removes the stored pod only when it is the deleted one (`Option` equality of
            // uids): a successor with the same name is never removed, a leftover goes at the
            // next relist.
            Event::Delete(pod) => {
                let namespace = pod.metadata.namespace.as_deref().unwrap_or_default();
                let name = pod.name_any();
                let uid = Uid::parse(pod.metadata.uid.as_deref());
                let stored = self.live.get(namespace, &name).cloned();
                for store in self.pending.iter_mut().chain([&mut self.live]) {
                    if store.get(namespace, &name).is_some_and(|o| o.uid == uid) {
                        store.remove(namespace, &name);
                    }
                }
                let mut ips = status_ips(&pod).into_vec();
                // A Delete that leaves the stored pod is of an earlier incarnation: when it went
                // is not known.
                let mut gone_by = 0;
                if self.live.get(namespace, &name).is_none() {
                    gone_by = resource_version(&pod.metadata).unwrap_or_default();
                    for ip in stored.iter().flat_map(|old| old.ips.iter()) {
                        if !ips.contains(ip) {
                            ips.push(*ip);
                        }
                    }
                }
                let gone = (uid, ips.into_boxed_slice(), gone_by);
                let namespace = self.namespaces.get(namespace);
                self.deleted.add(now, namespace, name.as_str().into(), gone);
            }
            // The first list builds the live store directly: with nothing to drop at InitDone,
            // the store swapped in then would be a second copy of it.
            Event::Init => self.pending = (!self.live.is_empty()).then(Pods::default),
            Event::InitDone => {
                let Some(pending) = self.pending.take() else {
                    return;
                };
                // Pods the relist no longer has went while the watch was down, when is unknown.
                let old = std::mem::replace(&mut self.live, pending);
                for pod in old.by_name.values().flat_map(|pods| pods.values()) {
                    let kept = self.live.get(&pod.namespace, &pod.name);
                    if kept.is_none_or(|new| new.uid != pod.uid) {
                        let gone = (pod.uid, pod.ips.clone(), 0);
                        let name = (Arc::clone(&pod.namespace), Arc::clone(&pod.name));
                        self.deleted.add(now, name.0, name.1, gone);
                    }
                }
            }
        }
    }
}

// ------------------------------------------------------------------------------ slices

/// The pod an endpoint points to, when its targetRef is a pod. Its name is the endpoint's.
#[derive(Debug)]
struct PodRef {
    namespace: Arc<str>,
    uid: Option<Uid>,
}

#[derive(Debug)]
struct EndpointRecord {
    addresses: Box<[IpAddr]>,
    /// targetRef.name, or empty, as main reported it.
    name: Box<str>,
    pod: Option<PodRef>,
}

#[derive(Debug)]
pub(crate) struct SliceRecord {
    namespace: Arc<str>,
    service: Arc<str>,
    /// TCP ports.
    ports: Box<[i32]>,
    endpoints: Box<[EndpointRecord]>,
    /// Order of the last Apply: the latest slice wins an ip:port, as main's last writer.
    seq: u64,
    /// resourceVersion (etcd revisions, shared by all resources), 0 when not a number.
    rv: u64,
}

/// Flag in a slice IP index entry, above the endpoint index (a slice has at most 1000
/// endpoints): the slice lists this IP for two live pods.
const SHARED: u32 = 1 << 31;
const INDEX: u32 = SHARED - 1;

/// The IPs a slice lists for two pods neither of which is terminating. The endpoints controller
/// writes a slice from the pods it sees at one moment, and two live pods share an IP only on a
/// node: a pod-network IP changes hands only after its holder started terminating.
fn shared_ips(slice: &EndpointSlice, terminating: &[bool]) -> Vec<IpAddr> {
    let slice_namespace = slice.metadata.namespace.as_deref().unwrap_or_default();
    let mut first: HashMap<IpAddr, (&str, &str)> = HashMap::default();
    let mut shared = vec![];
    for (endpoint, terminating) in slice.endpoints.iter().flatten().zip(terminating) {
        let target = endpoint.target_ref.as_ref().filter(|_| !*terminating);
        let Some(name) = target
            .and_then(|t| t.name.as_deref())
            .filter(|n| !n.is_empty())
        else {
            continue;
        };
        let namespace = target
            .and_then(|t| t.namespace.as_deref())
            .filter(|ns| !ns.is_empty());
        let pod = (namespace.unwrap_or(slice_namespace), name);
        for ip in endpoint.addresses.iter().filter_map(|a| a.parse().ok()) {
            match first.get(&ip) {
                Some(other) if *other != pod && !shared.contains(&ip) => shared.push(ip),
                Some(_) => {}
                None => {
                    first.insert(ip, pod);
                }
            }
        }
    }
    shared
}

/// The store key of a slice. A slice without a name (main never sees one) is keyed by its
/// content, so a Delete with the same content still finds it.
fn slice_key(slice: &EndpointSlice) -> Box<str> {
    let namespace = slice.metadata.namespace.as_deref().unwrap_or_default();
    if let Some(name) = slice.metadata.name.as_deref() {
        return format!("{namespace}/{name}").into();
    }
    let mut hasher = DefaultHasher::new();
    for endpoint in slice.endpoints.iter().flatten() {
        endpoint.addresses.hash(&mut hasher);
    }
    KubernetesMetadataCollector::get_tcp_ports_from_endpoint_slice(slice).hash(&mut hasher);
    KubernetesMetadataCollector::get_service_name_from_endpoint_slice(slice).hash(&mut hasher);
    format!("{namespace}/~{:x}", hasher.finish()).into()
}

#[derive(Debug, Default)]
pub(crate) struct Slices {
    slices: HashMap<Box<str>, Arc<SliceRecord>>,
    by_ip: HashMap<IpAddr, Vec<(Arc<SliceRecord>, u32)>>,
}

impl Slices {
    fn is_empty(&self) -> bool {
        self.slices.is_empty()
    }

    fn remove(&mut self, key: &str) {
        let Some(old) = self.slices.remove(key) else {
            return;
        };
        for ip in old.endpoints.iter().flat_map(|e| e.addresses.iter()) {
            if let Some(claims) = self.by_ip.get_mut(ip) {
                claims.retain(|(slice, _)| !Arc::ptr_eq(slice, &old));
                if claims.is_empty() {
                    self.by_ip.remove(ip);
                }
            }
        }
    }

    fn upsert(&mut self, key: Box<str>, record: &Arc<SliceRecord>, shared: &[IpAddr]) {
        self.remove(&key);
        for (index, endpoint) in record.endpoints.iter().enumerate() {
            for ip in endpoint.addresses.iter() {
                let entry = index as u32 | if shared.contains(ip) { SHARED } else { 0 };
                push_one(&mut self.by_ip, *ip, (Arc::clone(record), entry));
            }
        }
        self.slices.insert(key, Arc::clone(record));
    }
}

/// EndpointSlices by namespace/name, indexed by endpoint IP. Written only by the slice watcher.
#[derive(Debug, Default)]
pub(crate) struct SliceStore {
    live: Slices,
    pending: Option<Slices>,
    next_seq: u64,
    names: Interner,
}

impl SliceStore {
    fn record(&mut self, slice: &EndpointSlice) -> Arc<SliceRecord> {
        self.next_seq += 1;
        let namespace = slice.metadata.namespace.as_deref().unwrap_or_default();
        let namespace = self.names.get(namespace);
        let mut endpoints = vec![];
        for endpoint in slice.endpoints.iter().flatten() {
            let target = endpoint.target_ref.as_ref();
            let name: Box<str> = target
                .and_then(|t| t.name.as_deref())
                .unwrap_or_default()
                .into();
            let kind = target.and_then(|target| target.kind.as_deref());
            let is_pod = kind.is_none_or(|kind| kind.eq_ignore_ascii_case("pod"));
            let pod = target
                .filter(|_| is_pod && !name.is_empty())
                .map(|target| PodRef {
                    namespace: match target.namespace.as_deref() {
                        Some(ns) if !ns.is_empty() => self.names.get(ns),
                        _ => Arc::clone(&namespace),
                    },
                    uid: Uid::parse(target.uid.as_deref()),
                });
            let addresses = endpoint.addresses.iter();
            let addresses = addresses.filter_map(|address| IpAddr::from_str(address).ok());
            endpoints.push(EndpointRecord {
                addresses: addresses.collect(),
                name,
                pod,
            });
        }
        let service = KubernetesMetadataCollector::get_service_name_from_endpoint_slice(slice);
        Arc::new(SliceRecord {
            service: self.names.get(&service),
            namespace,
            ports: KubernetesMetadataCollector::get_tcp_ports_from_endpoint_slice(slice).into(),
            endpoints: endpoints.into(),
            seq: self.next_seq,
            rv: resource_version(&slice.metadata).unwrap_or_default(),
        })
    }

    pub(crate) fn handle(&mut self, event: Event<EndpointSlice>) {
        match event {
            // As for pods: visible at once, and kept at InitDone only if listed.
            Event::Apply(slice) | Event::InitApply(slice) => {
                let key = slice_key(&slice);
                let record = self.record(&slice);
                let conditions = slice
                    .endpoints
                    .iter()
                    .flatten()
                    .map(|e| e.conditions.as_ref());
                let terminating = conditions.map(|c| c.and_then(|c| c.terminating) == Some(true));
                let shared = shared_ips(&slice, &terminating.collect::<Vec<bool>>());
                if let Some(pending) = self.pending.as_mut() {
                    pending.upsert(key.clone(), &record, &shared);
                }
                self.live.upsert(key, &record, &shared);
            }
            Event::Delete(slice) => {
                let key = slice_key(&slice);
                for store in self.pending.iter_mut().chain([&mut self.live]) {
                    store.remove(&key);
                }
            }
            Event::Init => self.pending = (!self.live.is_empty()).then(Slices::default),
            Event::InitDone => {
                if let Some(pending) = self.pending.take() {
                    self.live = pending;
                }
            }
        }
    }
}

// ------------------------------------------------------------------------------ lookups

/// What one lookup answers.
#[derive(Clone, Copy)]
enum Entry<'a> {
    Slice(&'a SliceRecord, &'a EndpointRecord),
    Pod(&'a PodRecord),
    /// Several pods could be the one, all behind this slice's Service: the namespace and Service
    /// are certain, the pod is not (empty name, as main reports a user-managed endpoint).
    Service(&'a SliceRecord),
}

impl<'a> Entry<'a> {
    /// (name, namespace, Service) as reported.
    fn fields(self) -> (&'a str, &'a str, &'a str) {
        match self {
            Entry::Slice(slice, endpoint) => (&endpoint.name, &slice.namespace, &slice.service),
            Entry::Pod(pod) => (&pod.name, &pod.namespace, ""),
            Entry::Service(slice) => ("", &slice.namespace, &slice.service),
        }
    }

    fn pod_info(self) -> PodInfo {
        let (name, namespace, service) = self.fields();
        PodInfo {
            name: name.to_string(),
            namespace: namespace.to_string(),
            service_name: service.to_string(),
        }
    }
}

/// The verdict on one slice listing, for one IP.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Claim {
    /// No pod behind it (no targetRef, or another kind): names a Service only.
    NonPod,
    /// Its pod is a store pod at this IP.
    Owner,
    /// Its pod has not reached the pod store: the slice is ahead of the store. (After a pod
    /// relist, also a pod created and deleted in the watch gap, until the slice drops it.)
    Ahead,
    /// It lists a pod that is gone, finished, or elsewhere.
    Stale,
}

#[derive(Clone, Copy)]
struct Listing<'a> {
    slice: &'a SliceRecord,
    endpoint: &'a EndpointRecord,
    claim: Claim,
}

impl Listing<'_> {
    fn valid(self) -> bool {
        matches!(self.claim, Claim::NonPod | Claim::Owner | Claim::Ahead)
    }

    fn has_pod(self) -> bool {
        self.endpoint.pod.is_some()
    }

    fn lists(self, port: i32) -> bool {
        self.slice.ports.contains(&port)
    }

    /// Names pod `namespace/name`, as reported (slice namespace, endpoint name).
    fn names(self, namespace: &str, name: &str) -> bool {
        *self.slice.namespace == *namespace && *self.endpoint.name == *name
    }

    /// Points to pod `namespace/name` (targetRef namespace).
    fn points_to(self, namespace: &str, name: &str) -> bool {
        let pod = self.endpoint.pod.as_ref();
        *self.endpoint.name == *name && pod.is_some_and(|pod| *pod.namespace == *namespace)
    }
}

/// Verdicts kept inline: most IPs have one or two listings.
const INLINE: usize = 4;

fn listing((slice, entry): &(Arc<SliceRecord>, u32), claim: Claim) -> Listing<'_> {
    let endpoint = &slice.endpoints[(entry & INDEX) as usize];
    Listing {
        slice,
        endpoint,
        claim,
    }
}

/// Everything both stores hold for one IP, with each listing's verdict.
struct Site<'a> {
    store: &'a PodStore,
    ip: IpAddr,
    /// The store pods at this IP: its holder, or the node's hostNetwork pods.
    owners: &'a [Arc<PodRecord>],
    /// A node IP: a store pod here is hostNetwork, or with none here, a slice lists the IP for
    /// two live pods.
    host: bool,
    /// The slice listings at this IP, and their verdicts (the first few inline).
    index: &'a [(Arc<SliceRecord>, u32)],
    claims: [Claim; INLINE],
    more_claims: Vec<Claim>,
    /// A slice gives the IP to a pod the store has not seen: an `Ahead` listing.
    contested: bool,
    /// Pod-network IP whose holder is contested: the store is behind.
    behind: bool,
}

impl<'a> Site<'a> {
    fn new(
        store: &'a PodStore,
        ip: IpAddr,
        owners: &'a [Arc<PodRecord>],
        index: &'a [(Arc<SliceRecord>, u32)],
    ) -> Self {
        let host = match owners {
            [] => index.iter().any(|(_, entry)| entry & SHARED != 0),
            pods => pods.iter().any(|pod| pod.host_network),
        };
        let mut site = Site {
            store,
            ip,
            owners,
            host,
            index,
            claims: [Claim::NonPod; INLINE],
            // Past `INLINE` listings, all verdicts live here.
            more_claims: match index.len() {
                0..=INLINE => Vec::new(),
                len => vec![Claim::NonPod; len],
            },
            contested: false,
            behind: false,
        };
        for (index, entry) in index.iter().enumerate() {
            let claim = site.claim(listing(entry, Claim::NonPod));
            site.contested |= claim == Claim::Ahead;
            site.set_claim(index, claim);
        }
        site.behind = !host && !owners.is_empty() && site.contested;
        // While the store is behind, its pod is not named through its listings either when a
        // contesting listing names another pod.
        let behind = if site.behind { index.len() } else { 0 };
        for index in 0..behind {
            let listing = site.listing(index);
            let namespace = listing.endpoint.pod.as_ref().map(|pod| &*pod.namespace);
            let rival = |other: Listing| {
                other.claim == Claim::Ahead
                    && !other.points_to(namespace.unwrap_or_default(), &listing.endpoint.name)
            };
            if listing.claim == Claim::Owner && site.listings().any(rival) {
                site.set_claim(index, Claim::Stale);
            }
        }
        site
    }

    fn set_claim(&mut self, index: usize, claim: Claim) {
        match self.more_claims.is_empty() {
            true => self.claims[index] = claim,
            false => self.more_claims[index] = claim,
        }
    }

    fn verdicts(&self) -> &[Claim] {
        match self.more_claims.is_empty() {
            true => &self.claims[..self.index.len()],
            false => &self.more_claims,
        }
    }

    fn listing(&self, index: usize) -> Listing<'a> {
        let entries: &'a [(Arc<SliceRecord>, u32)] = self.index;
        listing(&entries[index], self.verdicts()[index])
    }

    fn listings(&self) -> impl Iterator<Item = Listing<'a>> + '_ {
        let entries: &'a [(Arc<SliceRecord>, u32)] = self.index;
        let verdicts = self.verdicts().iter();
        entries
            .iter()
            .zip(verdicts)
            .map(|(entry, claim)| listing(entry, *claim))
    }

    /// The store pod at this IP a listing names: equal uids; without a uid on either side,
    /// namespace + name, unless an incarnation of the name went after the slice was written.
    fn owner_of(&self, slice: &SliceRecord, endpoint: &EndpointRecord, pod_ref: &PodRef) -> bool {
        let deleted = &self.store.deleted;
        self.owners.iter().any(|pod| match (pod.uid, pod_ref.uid) {
            (Some(pod_uid), Some(ref_uid)) => pod_uid == ref_uid,
            _ => {
                *pod.name == *endpoint.name
                    && pod.namespace == pod_ref.namespace
                    && !deleted.gone_after(&pod_ref.namespace, &endpoint.name, slice.rv)
            }
        })
    }

    /// The verdict on one listing: the first filter that matches decides.
    fn claim(&self, listing: Listing) -> Claim {
        let (slice, endpoint) = (listing.slice, listing.endpoint);
        let Some(pod_ref) = &endpoint.pod else {
            return Claim::NonPod;
        };
        let (namespace, name) = (&*pod_ref.namespace, &*endpoint.name);
        if self.owner_of(slice, endpoint, pod_ref) {
            return Claim::Owner;
        }
        if (self.store.deleted).may_list(namespace, name, pod_ref.uid, &self.ip, slice.rv) {
            return Claim::Stale;
        }
        let ahead = match self.store.live.get(namespace, name) {
            None => true,
            // The same incarnation: ahead only while it has no IP yet (Pending).
            Some(pod) if pod.uid == pod_ref.uid || pod_ref.uid.is_none() => {
                pod.ips.is_empty() && !pod.finished
            }
            // Another incarnation: one the store has not seen yet, unless the slice is older
            // than the stored one (then it lists a gone one).
            Some(pod) => !(slice.rv != 0 && pod.rv != 0 && slice.rv < pod.rv),
        };
        match ahead {
            true => Claim::Ahead,
            false => Claim::Stale,
        }
    }

    /// The store's holder of this pod-network IP, unless the store is behind.
    fn holder(&self) -> Option<&'a PodRecord> {
        let holder = self.owners.first()?;
        (!self.contested).then_some(&**holder)
    }

    /// The namespace and Service every candidate (each pod the listings `keep` names, and each
    /// of `pods`) is listed under by those listings, from the latest such slice.
    fn shared_service(
        &self,
        keep: impl Fn(Listing) -> bool,
        pods: &[Arc<PodRecord>],
    ) -> Option<Entry<'a>> {
        let claims = || self.listings().filter(|listing| keep(*listing));
        let lists = |service: &SliceRecord, namespace: &str, name: &str| {
            claims().any(|claim| {
                claim.has_pod()
                    && claim.names(namespace, name)
                    && claim.slice.namespace == service.namespace
                    && claim.slice.service == service.service
            })
        };
        let covers = |service: &SliceRecord| {
            let named = claims().filter(|claim| claim.has_pod());
            let mut candidates = named.map(|c| (&*c.slice.namespace, &*c.endpoint.name));
            let mut pods = pods.iter().map(|pod| (&*pod.namespace, &*pod.name));
            candidates.all(|(ns, name)| lists(service, ns, name))
                && pods.all(|(ns, name)| lists(service, ns, name))
        };
        claims()
            .filter(|claim| !claim.slice.service.is_empty() && covers(claim.slice))
            .max_by_key(|claim| claim.slice.seq)
            .map(|claim| Entry::Service(claim.slice))
    }

    /// The pod serving this IP on `port`: the valid listings on the port when there are any,
    /// else the store's pods.
    fn resolve(&self, port: i32) -> Option<Entry<'a>> {
        // A user-managed endpoint names a Service, not a pod: next to a pod listing it does not
        // compete; alone it is used as is, as in main.
        let any_pod = self
            .listings()
            .any(|l| l.valid() && l.has_pod() && l.lists(port));
        let keep = |l: Listing| l.valid() && l.lists(port) && (l.has_pod() || !any_pod);
        let claims = || self.listings().filter(move |listing| keep(*listing));
        let Some(top) = claims().max_by_key(|listing| listing.slice.seq) else {
            return self.store_answer(port);
        };
        // A hostNetwork pod declaring the port that no listing names is a candidate no Service
        // can cover.
        let unnamed_declaring = self.host
            && self.owners.iter().any(|pod| {
                pod.ports.contains(&port)
                    && !claims().any(|c| c.has_pod() && c.names(&pod.namespace, &pod.name))
            });
        if unnamed_declaring {
            return None;
        }
        let one_pod = claims().all(|c| c.names(&top.slice.namespace, &top.endpoint.name));
        if one_pod || claims().all(|claim| !claim.has_pod()) {
            return Some(Entry::Slice(top.slice, top.endpoint));
        }
        // While the IP is contested, the store's pod may be the one too.
        let store_pod = usize::from(self.contested).min(self.owners.len());
        self.shared_service(keep, &self.owners[..store_pod])
    }

    /// The answer on a port no valid listing lists: a pod-network IP identifies its holder
    /// whatever the port; a node IP the one hostNetwork pod claiming it.
    fn store_answer(&self, port: i32) -> Option<Entry<'a>> {
        if !self.host {
            return self.holder().map(Entry::Pod);
        }
        let mut candidates = self.owners.iter().filter(|pod| pod.claims_port(port));
        match (candidates.next(), candidates.next()) {
            (Some(pod), None) => Some(Entry::Pod(pod)),
            _ => None,
        }
    }

    /// The entry for the end of a flow whose port is unknown: the one pod the store's owner and
    /// the valid pod listings name.
    fn single_pod(&self) -> Option<Entry<'a>> {
        let pod_claim = |l: Listing| l.valid() && l.has_pod() && !l.slice.ports.is_empty();
        let owner = match self.owners {
            _ if !self.host => self.holder(),
            [] => None,
            [pod] => Some(&**pod),
            pods => return self.shared_service(pod_claim, pods),
        };
        let owner_slice = &self.owners[..usize::from(owner.is_some())];
        let mut pod = owner.map(|owner| (&*owner.namespace, &*owner.name));
        // A user-managed endpoint does not compete with a pod; it is used when nothing else is.
        let only_user_managed = owner.is_none() && !self.listings().any(pod_claim);
        // The listing at the lowest port, latest slice first.
        let mut best: Option<((i32, Reverse<u64>), Entry<'a>)> = None;
        for listing in self.listings() {
            if !listing.valid() || !(listing.has_pod() || only_user_managed) {
                continue;
            }
            let Some(&port) = listing.slice.ports.iter().min() else {
                continue;
            };
            let this = (&*listing.slice.namespace, &*listing.endpoint.name);
            if pod.is_some_and(|pod| pod != this) {
                return self.shared_service(pod_claim, owner_slice);
            }
            pod = Some(this);
            let rank = (port, Reverse(listing.slice.seq));
            if best.is_none_or(|(best, _)| rank < best) {
                best = Some((rank, Entry::Slice(listing.slice, listing.endpoint)));
            }
        }
        pod?;
        best.map(|(_, entry)| entry).or(owner.map(Entry::Pod))
    }

    /// The valid listings' ports; they may repeat.
    fn listed_ports(&self) -> impl Iterator<Item = i32> + '_ {
        let listed = self.listings().filter(|listing| listing.valid());
        listed.flat_map(|listing| listing.slice.ports.iter().copied())
    }

    /// The store pods' declared ports, port 0 for a pod declaring none; they may repeat.
    fn declared_ports(&self) -> impl Iterator<Item = i32> + '_ {
        let ports = self.owners.iter().map(|pod| match *pod.ports {
            [] => &[0],
            _ => &pod.ports[..],
        });
        ports.flatten().copied()
    }

    /// The entries main's map would hold for this IP, by port.
    #[cfg(test)]
    fn entries(&self) -> Vec<(i32, Entry<'a>)> {
        let mut ports: Vec<i32> = self.listed_ports().chain(self.declared_ports()).collect();
        ports.sort_unstable();
        ports.dedup();
        let resolved = ports
            .into_iter()
            .map(|port| Some((port, self.resolve(port)?)));
        resolved.flatten().collect()
    }

    /// The IP mapping's pods here: the valid listings, each port's answer, the store's pods.
    fn pod_infos(&self) -> StdHashSet<PodInfo> {
        // Entries repeat: one is turned into a PodInfo only when it is not in the set yet.
        let mut infos = StdHashSet::with_capacity(self.index.len() + 1);
        let add = |infos: &mut StdHashSet<PodInfo>, entry: Entry| {
            let fields = entry.fields();
            let same = |i: &PodInfo| (&*i.name, &*i.namespace, &*i.service_name) == fields;
            if infos.is_empty() || !infos.iter().any(same) {
                infos.insert(entry.pod_info());
            }
        };
        // Every valid listing with ports, unless pod listings on a pod-network IP name different
        // pods (then only what the ports resolve to). A headless slice names no port, as main.
        let with_ports = || {
            self.listings()
                .filter(|l| l.valid() && !l.slice.ports.is_empty())
        };
        let mut named = with_ports().filter(|listing| listing.has_pod());
        let first = named.next();
        let agree = self.host
            || named.all(|l| first.is_some_and(|f| l.names(&f.slice.namespace, &f.endpoint.name)));
        for listing in with_ports().filter(|listing| !listing.has_pod() || agree) {
            add(&mut infos, Entry::Slice(listing.slice, listing.endpoint));
        }
        // Each port's answer, except a partial one: other pods here may not be behind its
        // Service. A listed port's answer is one of the valid listings, so only needed when they
        // disagree; a declared port no valid listing lists is answered by the store pods.
        let resolve = |infos: &mut StdHashSet<PodInfo>, port: i32| match self.resolve(port) {
            Some(Entry::Service(_)) | None => {}
            Some(entry) => add(infos, entry),
        };
        if !agree {
            let mut ports: Vec<i32> = self.listed_ports().collect();
            ports.sort_unstable();
            ports.dedup();
            ports.into_iter().for_each(|port| resolve(&mut infos, port));
        }
        for (index, port) in self.declared_ports().enumerate() {
            let listed = self.listings().any(|l| l.valid() && l.lists(port));
            if listed || self.declared_ports().take(index).any(|p| p == port) {
                continue;
            }
            if let Some(entry) = self.store_answer(port) {
                add(&mut infos, entry);
            }
        }
        // Store pods no entry names.
        for pod in if self.behind { &[] } else { self.owners } {
            if !infos
                .iter()
                .any(|i| *i.name == *pod.name && *i.namespace == *pod.namespace)
            {
                add(&mut infos, Entry::Pod(pod));
            }
        }
        infos
    }
}

/// Read access to both stores at once, for lookups.
pub(crate) struct MetadataView<'a> {
    pub(crate) pods: &'a PodStore,
    pub(crate) slices: &'a SliceStore,
}

impl MetadataView<'_> {
    /// Reported addresses can be IPv4 wrapped in IPv6 (`::ffff:a.b.c.d`). Use the IPv4 address
    /// when only that one is known, as main did.
    pub(crate) fn normalize(&self, ip: IpAddr) -> IpAddr {
        let known =
            |ip| self.pods.live.by_ip.contains_key(ip) || self.slices.live.by_ip.contains_key(ip);
        match ip {
            IpAddr::V6(v6) if !known(&ip) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
            _ => ip,
        }
    }

    fn site(&self, ip: IpAddr) -> Site<'_> {
        let owners = self.pods.live.by_ip.get(&ip);
        self.site_with(ip, owners.map(Vec::as_slice).unwrap_or_default())
    }

    /// `site`, with the pod index entry at hand.
    fn site_with<'s>(&'s self, ip: IpAddr, owners: &'s [Arc<PodRecord>]) -> Site<'s> {
        let index = self.slices.live.by_ip.get(&ip);
        let index = index.map(Vec::as_slice).unwrap_or_default();
        Site::new(self.pods, ip, owners, index)
    }

    /// The pod at `ip` when every candidate there names it; for the end of a flow whose port is
    /// unknown.
    pub(crate) fn single_pod(&self, ip: &IpAddr) -> Option<PodInfo> {
        self.site(*ip).single_pod().map(Entry::pod_info)
    }

    /// The pod serving `ip:port`.
    pub(crate) fn pod_at_port(&self, ip: &IpAddr, port: i32) -> Option<PodInfo> {
        self.site(*ip).resolve(port).map(Entry::pod_info)
    }

    /// Main's `ip -> port -> PodInfo` map as the stores answer it, for tests.
    #[cfg(test)]
    pub(crate) fn port_map(&self) -> StdHashMap<IpAddr, StdHashMap<i32, PodInfo>> {
        let mut ips: HashSet<IpAddr> = self.pods.live.by_ip.keys().copied().collect();
        ips.extend(self.slices.live.by_ip.keys().copied());
        let ports = |ip| -> StdHashMap<i32, PodInfo> {
            let entries = self.site(ip).entries().into_iter();
            entries
                .map(|(port, entry)| (port, entry.pod_info()))
                .collect()
        };
        let maps = ips.into_iter().map(|ip| (ip, ports(ip)));
        maps.filter(|(_, ports)| !ports.is_empty()).collect()
    }

    /// Distinct pod infos per IP, as main's `get_ip_to_pod_mapping`.
    pub(crate) fn ip_to_pods(
        &self,
        ip_filter: &[IpAddr],
    ) -> StdHashMap<IpAddr, StdHashSet<PodInfo>> {
        let pods = &self.pods.live.by_ip;
        let capacity = if ip_filter.is_empty() {
            pods.len()
        } else {
            ip_filter.len()
        };
        let mut mapping = StdHashMap::with_capacity(capacity);
        let mut add = |site: Site<'_>| {
            let infos = site.pod_infos();
            if !infos.is_empty() {
                mapping.insert(site.ip, infos);
            }
        };
        if !ip_filter.is_empty() {
            ip_filter.iter().for_each(|ip| add(self.site(*ip)));
            return mapping;
        }
        let mut with_listings = 0;
        for (ip, owners) in pods {
            let site = self.site_with(*ip, owners);
            with_listings += usize::from(!site.index.is_empty());
            add(site);
        }
        // IPs only slices list, unless every slice IP was a pod IP.
        if with_listings < self.slices.live.by_ip.len() {
            for ip in self
                .slices
                .live
                .by_ip
                .keys()
                .filter(|ip| !pods.contains_key(*ip))
            {
                add(self.site_with(*ip, &[]));
            }
        }
        mapping
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_uid() {
        assert_eq!(Uid::parse(None), None);
        assert_eq!(Uid::parse(Some("")), None);
        assert_eq!(
            Uid::parse(Some("0000000a-0000-4000-8000-00000000000b")),
            Some(Uid(
                NonZeroU64::new(0x0000000a_0000_4000).unwrap(),
                0x8000_0000_0000_000b
            ))
        );
        // Not a UUID: hashed, stable, top bit set.
        let other = Uid::parse(Some("not-a-uuid")).unwrap();
        assert_eq!(other.0.get() >> 63, 1);
        assert_eq!(Some(other), Uid::parse(Some("not-a-uuid")));
        assert_ne!(Some(other), Uid::parse(Some("not-a-uuid-2")));
    }

    #[test]
    fn test_first_list_fills_the_live_store_and_a_relist_builds_a_new_one() {
        use k8s_openapi::api::core::v1::PodStatus;
        let pod = |name: &str| Pod {
            metadata: ObjectMeta {
                name: Some(name.into()),
                namespace: Some("ns".into()),
                ..Default::default()
            },
            status: Some(PodStatus {
                pod_ip: Some("10.0.0.1".into()),
                ..Default::default()
            }),
            ..Default::default()
        };
        let mut store = PodStore::default();
        store.handle(Event::Init);
        assert!(store.pending.is_none());
        store.handle(Event::InitApply(pod("a")));
        store.handle(Event::InitDone);
        assert!(store.live.get("ns", "a").is_some());
        // The relist has to drop what it does not list.
        store.handle(Event::Init);
        assert!(store.pending.is_some());
        store.handle(Event::InitApply(pod("b")));
        store.handle(Event::InitDone);
        assert!(store.live.get("ns", "a").is_none() && store.live.get("ns", "b").is_some());
    }

    #[test]
    fn test_interner_shares_and_prunes_unused_names() {
        let mut interner = Interner::default();
        let kept = interner.get("kept");
        assert!(Arc::ptr_eq(&kept, &interner.get("kept")));
        for i in 0..1000 {
            // Each name is dropped right away, as for a namespace that was deleted.
            interner.get(&format!("gone-{i}"));
        }
        assert!(
            interner.values.len() < 64,
            "{} names kept",
            interner.values.len()
        );
        assert!(Arc::ptr_eq(&kept, &interner.get("kept")));
    }
}
