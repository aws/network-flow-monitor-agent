// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//! Pod and EndpointSlice stores behind the Kubernetes flow metadata.
//!
//! Each watcher owns one store and is its only writer: the pod watcher writes the
//! [`PodStore`], the EndpointSlice watcher the [`SliceStore`]. Nothing is copied between them.
//! [`MetadataView`] joins the two at lookup time, so a delete only ever touches its own store
//! and an entry can never outlive the object that produced it.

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
use k8s_openapi::api::core::v1::{Container, Pod};
use k8s_openapi::api::discovery::v1::EndpointSlice;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
use kube::runtime::watcher::Event;
use kube::ResourceExt;

use crate::kubernetes::kubernetes_metadata_collector::{KubernetesMetadataCollector, PodInfo};

/// A Kubernetes uid in 16 bytes, `None` when the object has none.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Uid(NonZeroU64, u64);

impl Uid {
    /// The UUID's value, or for any other text a hash of it (top bit set, so it cannot equal
    /// a UUID whose top bit is clear; API server uids are version-4 UUIDs).
    fn parse(uid: Option<&str>) -> Option<Uid> {
        let uid = uid.filter(|uid| !uid.is_empty())?;
        let hex: String = uid.chars().filter(|c| *c != '-').collect();
        let value = match u128::from_str_radix(&hex, 16) {
            Ok(value) if hex.len() == 32 => value,
            _ => {
                let mut hasher = DefaultHasher::new();
                uid.hash(&mut hasher);
                (1 << 127) | u128::from(hasher.finish())
            }
        };
        // Two words with a non-zero high one, so `Option<Uid>` is 16 bytes aligned to 8; a
        // high word of 0 (the nil UUID) is stored as 1, which no v4 UUID has.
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
        // Drop names nothing uses any more (deleted namespaces and Services), so short-lived
        // names do not pile up. Amortized O(1) per insert.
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

/// A pod. It is kept even when it owns no IP (pending, or finished), so a slice that still
/// lists it at an old IP is known to be stale.
#[derive(Clone, Debug)]
pub(crate) struct PodRecord {
    uid: Option<Uid>,
    name: Arc<str>,
    namespace: Arc<str>,
    ips: Box<[IpAddr]>,
    /// Declared TCP container ports. Empty when the pod declares none.
    ports: Box<[i32]>,
    /// `spec.hostNetwork`: the pod shares its node's IP.
    host_network: bool,
    /// Phase `Succeeded` or `Failed`: it owns no IP any more.
    finished: bool,
    /// `metadata.deletionTimestamp` is set: its IP may already have been given to a new pod.
    terminating: bool,
    /// When the store first saw this pod (this uid) with these IPs: of the pods with one
    /// pod-network IP, the latest got it last.
    seq: u32,
    /// Bit `i` (`ips[i]`, the second bit for any later one: a pod has at most one IP per
    /// family): another pod got that IP later, so this one released it for good.
    lost: u8,
    /// resourceVersion of the latest event for this pod, or of the first one that showed it
    /// terminating; 0 when not a number.
    rv: u64,
}

/// `seq_of` an IP the pod does not hold: not one of its IPs, or released to a later pod.
const LOST: u32 = 0;

impl PodRecord {
    fn ip_bit(&self, ip: &IpAddr) -> Option<u8> {
        let index = self.ips.iter().position(|own| own == ip)?;
        Some(1 << index.min(1))
    }

    fn seq_of(&self, ip: &IpAddr) -> u32 {
        match self.ip_bit(ip) {
            Some(bit) if self.lost & bit == 0 => self.seq,
            _ => LOST,
        }
    }

    /// This pod with `ip` released to a later pod.
    fn losing(&self, ip: &IpAddr) -> PodRecord {
        let mut record = self.clone();
        record.lost |= self.ip_bit(ip).unwrap_or_default();
        record
    }
}

impl PodRecord {
    /// Main's map held one entry per declared port, or a virtual port 0 for a pod that
    /// declares none.
    fn claims_port(&self, port: i32) -> bool {
        if self.ports.is_empty() {
            port == 0
        } else {
            self.ports.contains(&port)
        }
    }
}

/// Get all the TCP ports this specific container serves from.
fn tcp_ports_of_container(container: &Container) -> impl Iterator<Item = i32> + '_ {
    container
        .ports
        .iter()
        .flatten()
        .filter(|port| port.protocol.as_deref().unwrap_or_default() == "TCP")
        .map(|port| port.container_port)
}

/// The IPs a pod owns: all of status.podIPs and status.podIP. Empty when it owns none: no IP
/// yet, or finished (a finished pod keeps status.podIP after the CNI released it for reuse).
fn pod_ips(pod: &Pod) -> Box<[IpAddr]> {
    let finished = pod.status.as_ref().is_some_and(|status| {
        matches!(status.phase.as_deref(), Some("Succeeded") | Some("Failed"))
    });
    if finished {
        return Box::default();
    }
    status_ips(pod)
}

/// All of status.podIPs and status.podIP, finished or not.
fn status_ips(pod: &Pod) -> Box<[IpAddr]> {
    let Some(status) = pod.status.as_ref() else {
        return Box::default();
    };
    let mut ips: Vec<IpAddr> = vec![];
    for ip in status
        .pod_ips
        .iter()
        .flatten()
        .map(|pod_ip| pod_ip.ip.as_str())
        .chain(status.pod_ip.as_deref())
    {
        if let Ok(ip) = IpAddr::from_str(ip) {
            if !ips.contains(&ip) {
                ips.push(ip);
            }
        }
    }
    ips.into_boxed_slice()
}

#[derive(Debug, Default)]
pub(crate) struct PodStoreInner {
    pods: HashMap<Arc<str>, HashMap<Arc<str>, Arc<PodRecord>>>,
    by_ip: HashMap<IpAddr, Vec<Arc<PodRecord>>>,
}

impl PodStoreInner {
    fn get(&self, namespace: &str, name: &str) -> Option<&Arc<PodRecord>> {
        self.pods.get(namespace).and_then(|pods| pods.get(name))
    }

    /// A Delete: removes the stored pod only when it is the deleted one. With uids on both
    /// sides they must be equal. A Delete without a uid removes only a stored pod without a uid,
    /// and a Delete with a uid never removes a stored pod without one: neither can tell the
    /// deleted pod from a successor with the same name (a StatefulSet recreate), and a
    /// successor must never be removed. A pod left over this way goes at the next relist.
    fn remove(&mut self, namespace: &str, name: &str, uid: Option<Uid>) {
        if self.get(namespace, name).is_some_and(|old| old.uid == uid) {
            self.force_remove(namespace, name);
        }
    }

    /// Remove whatever pod is stored under namespace/name.
    fn force_remove(&mut self, namespace: &str, name: &str) {
        let Some(pods) = self.pods.get_mut(namespace) else {
            return;
        };
        let Some(old) = pods.remove(name) else {
            return;
        };
        if pods.is_empty() {
            self.pods.remove(namespace);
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

    /// An Apply is the pod's whole current state, whatever uid was stored before.
    fn upsert(&mut self, namespace: &str, name: &str, record: Option<Arc<PodRecord>>) {
        self.force_remove(namespace, name);
        let Some(mut record) = record else {
            return;
        };
        // A pod-network IP is held by one pod at a time: the one that got it last, and a pod
        // that is not terminating before one that is (it can only have got the IP after).
        // A pod that had it before released it for good: it does not get it back when the
        // later pod goes away, nor by an update of its own.
        let rank = |pod: &PodRecord, ip: &IpAddr| (!pod.terminating, pod.seq_of(ip));
        if !record.host_network {
            for ip in record.ips.clone().iter() {
                if record.seq_of(ip) == LOST {
                    continue;
                }
                let others: Vec<Arc<PodRecord>> = self
                    .by_ip
                    .get(ip)
                    .into_iter()
                    .flatten()
                    .filter(|pod| !pod.host_network)
                    .cloned()
                    .collect();
                if others.iter().any(|pod| rank(pod, ip) > rank(&record, ip)) {
                    record = Arc::new(record.losing(ip));
                } else {
                    for pod in others {
                        self.replace(&pod, pod.losing(ip));
                    }
                }
            }
        }
        for ip in record.ips.iter() {
            if record.host_network || record.seq_of(ip) != LOST {
                push_one(&mut self.by_ip, *ip, Arc::clone(&record));
            }
        }
        self.pods
            .entry(Arc::clone(&record.namespace))
            .or_default()
            .insert(Arc::clone(&record.name), record);
    }

    /// Put `new` where `old` is, in the IP index only at the IPs it still holds.
    fn replace(&mut self, old: &Arc<PodRecord>, new: PodRecord) {
        let new = Arc::new(new);
        for ip in old.ips.iter() {
            let Some(records) = self.by_ip.get_mut(ip) else {
                continue;
            };
            if !new.host_network && new.seq_of(ip) == LOST {
                records.retain(|record| !Arc::ptr_eq(record, old));
            } else {
                for record in records.iter_mut().filter(|record| Arc::ptr_eq(record, old)) {
                    *record = Arc::clone(&new);
                }
            }
            if records.is_empty() {
                self.by_ip.remove(ip);
            }
        }
        if let Some(slot) = self
            .pods
            .get_mut(&*old.namespace)
            .and_then(|pods| pods.get_mut(&*old.name))
            .filter(|slot| Arc::ptr_eq(slot, old))
        {
            *slot = new;
        }
    }
}

/// Pods by namespace/name, indexed by IP. Written only by the pod watcher.
#[derive(Debug, Default)]
pub(crate) struct PodStore {
    live: PodStoreInner,
    /// The store being rebuilt by a relist, swapped in at `InitDone`.
    pending: Option<PodStoreInner>,
    /// Pods deleted recently, so a slice still listing one is known to be stale.
    deleted: Tombstones,
    /// Wraps after 4 billion pod IP assignments; the order then restarts, harmlessly for
    /// pods that do not share an IP across the wrap.
    next_seq: u32,
    /// A full pod list has completed at least once.
    listed: bool,
    /// The highest resourceVersion of any pod event delivered so far.
    max_rv: Option<u64>,
    /// `max_rv` when the last relist after a watch gap completed: a lower bound of that list's
    /// resourceVersion. A pod created and deleted during the gap was never delivered; a slice
    /// older than this listing a pod the store has not seen may name such a pod.
    gap_rv: Option<u64>,
    /// The highest slice resourceVersion applied when the current pod list started.
    list_floor: Option<u64>,
    namespaces: Interner,
}

/// How long a deleted pod is remembered. The endpoints controller drops a deleted pod from its
/// slices within seconds; a slice watcher that misses that update relists, which replaces
/// the slice. Five minutes covers a slow controller and watch backoff with a wide margin.
const TOMBSTONE_TTL: Duration = Duration::from_secs(300);
/// Upper bound on remembered deletes, so a mass delete cannot grow memory without limit
/// (about 100 B each). Past it the oldest are forgotten early.
const TOMBSTONE_CAP: usize = 50_000;

/// Recently deleted pods, by namespace/name with their uid, oldest first.
#[derive(Debug, Default)]
struct Tombstones {
    /// (deleted at, namespace, name, uid), oldest first.
    order: VecDeque<Tombstone>,
    /// namespace -> name -> uids of its deleted incarnations.
    by_name: HashMap<Arc<str>, HashMap<Arc<str>, DeletedUids>>,
}

/// A name's deleted incarnations: uid, the IPs it held, and a resourceVersion it was gone by
/// (0 when unknown).
type DeletedUids = Vec<(Option<Uid>, Box<[IpAddr]>, u64)>;

#[derive(Debug)]
struct Tombstone {
    at: Instant,
    namespace: Arc<str>,
    name: Arc<str>,
    uid: Option<Uid>,
}

impl Tombstones {
    fn add(
        &mut self,
        now: Instant,
        namespace: Arc<str>,
        name: Arc<str>,
        uid: Option<Uid>,
        ips: Box<[IpAddr]>,
        gone_by_rv: u64,
    ) {
        self.expire(now);
        self.by_name
            .entry(Arc::clone(&namespace))
            .or_default()
            .entry(Arc::clone(&name))
            .or_default()
            .push((uid, ips, gone_by_rv));
        self.order.push_back(Tombstone {
            at: now,
            namespace,
            name,
            uid,
        });
    }

    fn expire(&mut self, now: Instant) {
        while let Some(oldest) = self.order.front() {
            if self.order.len() <= TOMBSTONE_CAP && now.duration_since(oldest.at) < TOMBSTONE_TTL {
                break;
            }
            let oldest = self.order.pop_front().unwrap();
            if let Some(names) = self.by_name.get_mut(&oldest.namespace) {
                if let Some(uids) = names.get_mut(&oldest.name) {
                    if let Some(index) = uids.iter().position(|(uid, _, _)| *uid == oldest.uid) {
                        uids.remove(index);
                    }
                    if uids.is_empty() {
                        names.remove(&oldest.name);
                    }
                }
                if names.is_empty() {
                    self.by_name.remove(&oldest.namespace);
                }
            }
        }
    }

    /// An incarnation of the name was deleted after a slice at `slice_rv` was written (both
    /// resourceVersions known).
    fn gone_after(&self, namespace: &str, name: &str, slice_rv: u64) -> bool {
        slice_rv != 0
            && self
                .by_name
                .get(namespace)
                .and_then(|names| names.get(name))
                .is_some_and(|uids| uids.iter().any(|(_, _, gone_by)| slice_rv < *gone_by))
    }

    /// The pod a targetRef names at `ip`, in a slice at resourceVersion `slice_rv` (0 when
    /// unknown), may be one known deleted. With equal uids it is. Otherwise, with both
    /// resourceVersions, it is when the slice is older than that deletion: names are
    /// unique, so the slice lists the deleted incarnation or an earlier one. Without them, a
    /// targetRef without uid is taken for a deleted incarnation that held `ip` (the pod
    /// stream delivers in order, so one that never had the IP is not the one listed there).
    fn may_list_deleted(
        &self,
        namespace: &str,
        name: &str,
        uid: Option<Uid>,
        ip: &IpAddr,
        slice_rv: u64,
    ) -> bool {
        self.by_name
            .get(namespace)
            .and_then(|names| names.get(name))
            .is_some_and(|uids| {
                uids.iter()
                    .any(|(deleted, ips, gone_by)| match (deleted, uid) {
                        (Some(deleted), Some(uid)) if *deleted == uid => true,
                        _ if slice_rv != 0 && *gone_by != 0 => slice_rv < *gone_by,
                        (Some(_), Some(_)) => false,
                        (_, None) => ips.contains(ip),
                        (None, Some(_)) => true,
                    })
            })
    }
}

impl PodStore {
    fn record(&mut self, pod: &Pod) -> Option<Arc<PodRecord>> {
        let ips = pod_ips(pod);
        let mut ports: Vec<i32> = pod
            .spec
            .iter()
            .flat_map(|spec| spec.containers.iter())
            .flat_map(tcp_ports_of_container)
            .collect();
        ports.sort_unstable();
        ports.dedup();
        let uid = Uid::parse(pod.metadata.uid.as_deref());
        let namespace = pod.metadata.namespace.as_deref().unwrap_or_default();
        let old = self
            .live
            .get(namespace, &pod.name_any())
            .filter(|old| old.uid == uid)
            .cloned();
        // An IP this incarnation released stays released.
        let lost = old.as_ref().map_or(0, |old| {
            ips.iter()
                .enumerate()
                .filter(|(_, ip)| old.ips.contains(ip) && old.seq_of(ip) == LOST)
                .fold(0, |bits, (index, _)| bits | 1 << index.min(1))
        });
        let seq = match &old {
            _ if ips.is_empty() => LOST,
            Some(old) if ips.iter().all(|ip| old.ips.contains(ip)) => old.seq,
            _ => {
                self.next_seq = self.next_seq.wrapping_add(1).max(LOST + 1);
                self.next_seq
            }
        };
        let terminating = pod.metadata.deletion_timestamp.is_some();
        // A terminating pod is known as of when it started terminating: it may let its IP go
        // any time after (`Site::superseded`).
        let rv = match &old {
            Some(old) if old.terminating && terminating => old.rv,
            _ => resource_version(&pod.metadata).unwrap_or_default(),
        };
        Some(Arc::new(PodRecord {
            uid,
            seq,
            lost,
            rv,
            terminating,
            name: pod.name_any().into(),
            namespace: self
                .namespaces
                .get(pod.metadata.namespace.as_deref().unwrap_or_default()),
            ips,
            ports: ports.into_boxed_slice(),
            host_network: pod
                .spec
                .as_ref()
                .and_then(|spec| spec.host_network)
                .unwrap_or_default(),
            finished: matches!(
                pod.status
                    .as_ref()
                    .and_then(|status| status.phase.as_deref()),
                Some("Succeeded") | Some("Failed")
            ),
        }))
    }

    /// Before a pod `Init`: the highest resourceVersion the slice store has applied. The
    /// watcher sends its list request after `Init` is handled, so the list is at least that
    /// new (from a watch cache that lags, it may miss a live pod: that pod then names nothing
    /// until its event arrives, never a wrong pod).
    pub(crate) fn start_list(&mut self, slice_rv: Option<u64>) {
        self.list_floor = slice_rv;
    }

    pub(crate) fn handle(&mut self, event: Event<Pod>) {
        if let Event::Apply(pod) | Event::InitApply(pod) | Event::Delete(pod) = &event {
            if let Some(rv) = resource_version(&pod.metadata) {
                self.max_rv = Some(self.max_rv.map_or(rv, |max| max.max(rv)));
            }
        }
        match event {
            // A listed pod is current state like an applied one: it is visible at once, as in
            // main. During a relist it also goes to the store swapped in at InitDone, so what
            // the list does not contain is dropped then.
            Event::Apply(pod) | Event::InitApply(pod) => {
                let namespace = pod.metadata.namespace.as_deref().unwrap_or_default();
                let name = pod.name_any();
                let record = self.record(&pod);
                // A new incarnation of the name replaces the old one: the old uid is gone, as
                // after its Delete, and was gone before the new one was created.
                if let (Some(old), Some(new)) = (self.live.get(namespace, &name), &record) {
                    if old.uid != new.uid {
                        let (namespace, name, uid, ips) = (
                            Arc::clone(&old.namespace),
                            Arc::clone(&old.name),
                            old.uid,
                            old.ips.clone(),
                        );
                        self.deleted
                            .add(Instant::now(), namespace, name, uid, ips, new.rv);
                    }
                }
                if let Some(pending) = self.pending.as_mut() {
                    pending.upsert(namespace, &name, record.clone());
                }
                self.live.upsert(namespace, &name, record);
            }
            Event::Delete(pod) => {
                let namespace = pod.metadata.namespace.as_deref().unwrap_or_default();
                let name = pod.name_any();
                let uid = Uid::parse(pod.metadata.uid.as_deref());
                let stored = self.live.get(namespace, &name).cloned();
                if let Some(pending) = self.pending.as_mut() {
                    pending.remove(namespace, &name, uid);
                }
                self.live.remove(namespace, &name, uid);
                let survivor = self.live.get(namespace, &name).is_some();
                let mut ips = status_ips(&pod).into_vec();
                if let Some(old) = stored.filter(|_| !survivor) {
                    for ip in old.ips.iter() {
                        if !ips.contains(ip) {
                            ips.push(*ip);
                        }
                    }
                }
                // A Delete event carries the resourceVersion of the deletion. One that leaves
                // the stored pod in place (another or an unknown incarnation, delivered late)
                // is of an incarnation gone before the stored one: when is not known.
                let gone_by = match survivor {
                    true => 0,
                    false => resource_version(&pod.metadata).unwrap_or_default(),
                };
                self.deleted.add(
                    Instant::now(),
                    self.namespaces.get(namespace),
                    name.as_str().into(),
                    uid,
                    ips.into_boxed_slice(),
                    gone_by,
                );
            }
            Event::Init => self.pending = Some(PodStoreInner::default()),
            Event::InitDone => {
                let now = Instant::now();
                if self.listed {
                    self.gap_rv = self.max_rv.max(self.list_floor.take());
                }
                self.listed = true;
                if let Some(pending) = self.pending.take() {
                    // Pods the relist no longer has were deleted while the watch was down: a
                    // slice still listing one is stale, as after a Delete event.
                    for (namespace, pods) in &self.live.pods {
                        for (name, old) in pods {
                            if pending
                                .get(namespace, name)
                                .is_none_or(|new| new.uid != old.uid)
                            {
                                // When in the gap it went is not known.
                                self.deleted.add(
                                    now,
                                    Arc::clone(namespace),
                                    Arc::clone(name),
                                    old.uid,
                                    old.ips.clone(),
                                    0,
                                );
                            }
                        }
                    }
                    self.live = pending;
                }
            }
        }
    }
}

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
    /// TCP ports of the slice.
    ports: Box<[i32]>,
    endpoints: Box<[EndpointRecord]>,
    /// Order of the last Apply: the latest slice wins an ip:port, as the last writer did in main.
    seq: u64,
    /// `metadata.resourceVersion`, when it is a number (etcd revisions, shared by all
    /// resources of one API server); 0 when not.
    rv: u64,
}

fn resource_version(metadata: &ObjectMeta) -> Option<u64> {
    metadata.resource_version.as_deref()?.parse().ok()
}

/// Flag in a slice IP index entry: the endpoint is terminating. A slice holds at most 1000
/// endpoints, so the index never reaches this bit.
const TERMINATING: u32 = 1 << 31;

/// Per endpoint: it has the terminating condition (its pod is being deleted).
fn endpoints_terminating(slice: &EndpointSlice) -> Vec<bool> {
    slice
        .endpoints
        .iter()
        .flatten()
        .map(|endpoint| {
            endpoint
                .conditions
                .as_ref()
                .and_then(|conditions| conditions.terminating)
                .unwrap_or_default()
        })
        .collect()
}

/// The IPs a slice lists for two pods neither of which is terminating. The endpoints
/// controller writes a slice from the pods it sees at one moment, and two live pods share an
/// IP only on a node (hostNetwork pods); a pod-network IP changes hands only after its holder
/// started terminating.
fn shared_ips(slice: &EndpointSlice) -> Vec<IpAddr> {
    let mut first: HashMap<IpAddr, (&str, &str)> = HashMap::default();
    let mut shared: Vec<IpAddr> = vec![];
    let slice_namespace = slice.metadata.namespace.as_deref().unwrap_or_default();
    for endpoint in slice.endpoints.iter().flatten() {
        let terminating = endpoint
            .conditions
            .as_ref()
            .and_then(|conditions| conditions.terminating)
            .unwrap_or_default();
        let Some(target) = endpoint.target_ref.as_ref().filter(|_| !terminating) else {
            continue;
        };
        let Some(name) = target.name.as_deref().filter(|name| !name.is_empty()) else {
            continue;
        };
        let pod = (
            target
                .namespace
                .as_deref()
                .filter(|ns| !ns.is_empty())
                .unwrap_or(slice_namespace),
            name,
        );
        for ip in endpoint
            .addresses
            .iter()
            .filter_map(|address| IpAddr::from_str(address).ok())
        {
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
    match slice.metadata.name.as_deref() {
        Some(name) => format!("{namespace}/{name}").into(),
        None => {
            let mut hasher = DefaultHasher::new();
            for endpoint in slice.endpoints.iter().flatten() {
                endpoint.addresses.hash(&mut hasher);
            }
            KubernetesMetadataCollector::get_tcp_ports_from_endpoint_slice(slice).hash(&mut hasher);
            KubernetesMetadataCollector::get_service_name_from_endpoint_slice(slice)
                .hash(&mut hasher);
            format!("{namespace}/~{:x}", hasher.finish()).into()
        }
    }
}

#[derive(Debug, Default)]
pub(crate) struct SliceStoreInner {
    slices: HashMap<Box<str>, Arc<SliceRecord>>,
    by_ip: HashMap<IpAddr, Vec<(Arc<SliceRecord>, u32)>>,
    /// Node IPs by the slices that list two live pods there (`shared_ips`). Kept apart from
    /// the records: few slices have one.
    shared: HashMap<IpAddr, Vec<Arc<SliceRecord>>>,
}

impl SliceStoreInner {
    fn remove(&mut self, key: &str) {
        let Some(old) = self.slices.remove(key) else {
            return;
        };
        for endpoint in old.endpoints.iter() {
            for ip in endpoint.addresses.iter() {
                if let Some(claims) = self.by_ip.get_mut(ip) {
                    claims.retain(|(slice, _)| !Arc::ptr_eq(slice, &old));
                    if claims.is_empty() {
                        self.by_ip.remove(ip);
                    }
                }
                if let Some(slices) = self.shared.get_mut(ip) {
                    slices.retain(|slice| !Arc::ptr_eq(slice, &old));
                    if slices.is_empty() {
                        self.shared.remove(ip);
                    }
                }
            }
        }
    }

    /// `terminating[i]`: endpoint `i` has the terminating condition, kept in its IP index
    /// entries (`TERMINATING`).
    fn upsert(
        &mut self,
        key: Box<str>,
        record: Arc<SliceRecord>,
        shared_ips: &[IpAddr],
        terminating: &[bool],
    ) {
        self.remove(&key);
        for (index, endpoint) in record.endpoints.iter().enumerate() {
            let entry = match terminating.get(index) {
                Some(true) => index as u32 | TERMINATING,
                _ => index as u32,
            };
            for ip in endpoint.addresses.iter() {
                push_one(&mut self.by_ip, *ip, (Arc::clone(&record), entry));
            }
        }
        for ip in shared_ips {
            push_one(&mut self.shared, *ip, Arc::clone(&record));
        }
        self.slices.insert(key, record);
    }
}

/// EndpointSlices by namespace/name, indexed by endpoint IP. Written only by the slice watcher.
#[derive(Debug, Default)]
pub(crate) struct SliceStore {
    live: SliceStoreInner,
    pending: Option<SliceStoreInner>,
    /// The highest resourceVersion of any slice event applied so far.
    max_rv: Option<u64>,
    next_seq: u64,
    names: Interner,
    released: Released,
}

/// Pods slices stopped listing at an IP recently: per IP, the one listed last. A pod-network
/// IP holder listed before it may have released the IP to it (`Site::superseded`).
/// Bounded like the pod tombstones.
#[derive(Debug, Default)]
pub(crate) struct Released {
    order: VecDeque<(Instant, IpAddr)>,
    by_ip: HashMap<IpAddr, ReleasedClaim>,
}

#[derive(Debug)]
pub(crate) struct ReleasedClaim {
    at: Instant,
    namespace: Arc<str>,
    name: Box<str>,
    uid: Option<Uid>,
    /// resourceVersion of the slice version that listed it.
    rv: u64,
    /// That listing had the terminating condition.
    terminating: bool,
}

impl Released {
    fn add(&mut self, now: Instant, ip: IpAddr, endpoint: &EndpointRecord, rv: u64, ended: bool) {
        self.expire(now);
        let Some(pod) = &endpoint.pod else {
            return;
        };
        if rv == 0 || self.by_ip.get(&ip).is_some_and(|claim| claim.rv >= rv) {
            return;
        }
        let claim = ReleasedClaim {
            at: now,
            namespace: Arc::clone(&pod.namespace),
            name: endpoint.name.clone(),
            uid: pod.uid,
            rv,
            terminating: ended,
        };
        self.by_ip.insert(ip, claim);
        self.order.push_back((now, ip));
    }

    fn expire(&mut self, now: Instant) {
        while let Some(&(at, ip)) = self.order.front() {
            if self.order.len() <= TOMBSTONE_CAP && now.duration_since(at) < TOMBSTONE_TTL {
                break;
            }
            self.order.pop_front();
            if self.by_ip.get(&ip).is_some_and(|claim| claim.at == at) {
                self.by_ip.remove(&ip);
            }
        }
    }
}

impl SliceStore {
    fn record(&mut self, slice: &EndpointSlice) -> Arc<SliceRecord> {
        self.next_seq += 1;
        let namespace = self
            .names
            .get(slice.metadata.namespace.as_deref().unwrap_or_default());
        let endpoints = slice
            .endpoints
            .iter()
            .flatten()
            .map(|endpoint| {
                let target = endpoint.target_ref.as_ref();
                let name: Box<str> = target
                    .and_then(|target| target.name.as_deref())
                    .unwrap_or_default()
                    .into();
                let is_pod = target
                    .and_then(|target| target.kind.as_deref())
                    .is_none_or(|kind| kind.eq_ignore_ascii_case("pod"));
                let pod = target
                    .filter(|_| is_pod && !name.is_empty())
                    .map(|target| PodRef {
                        namespace: match target.namespace.as_deref() {
                            Some(ns) if !ns.is_empty() => self.names.get(ns),
                            _ => Arc::clone(&namespace),
                        },
                        uid: Uid::parse(target.uid.as_deref()),
                    });
                EndpointRecord {
                    addresses: endpoint
                        .addresses
                        .iter()
                        .filter_map(|address| IpAddr::from_str(address).ok())
                        .collect(),
                    name,
                    pod,
                }
            })
            .collect();
        Arc::new(SliceRecord {
            service: self
                .names
                .get(&KubernetesMetadataCollector::get_service_name_from_endpoint_slice(slice)),
            namespace,
            ports: KubernetesMetadataCollector::get_tcp_ports_from_endpoint_slice(slice)
                .into_boxed_slice(),
            endpoints,
            seq: self.next_seq,
            rv: resource_version(&slice.metadata).unwrap_or_default(),
        })
    }

    pub(crate) fn max_rv(&self) -> Option<u64> {
        self.max_rv
    }

    /// Remember the pods `old` lists that `new` (its next version, if any) no longer lists at
    /// that IP, and whether that listing was terminating.
    fn release(&mut self, old: &Arc<SliceRecord>, new: Option<&SliceRecord>) {
        let now = Instant::now();
        for (index, endpoint) in old.endpoints.iter().enumerate() {
            let Some(pod) = &endpoint.pod else {
                continue;
            };
            for ip in endpoint.addresses.iter() {
                let ended = self
                    .live
                    .by_ip
                    .get(ip)
                    .into_iter()
                    .flatten()
                    .any(|(slice, entry)| {
                        Arc::ptr_eq(slice, old) && *entry == index as u32 | TERMINATING
                    });
                let lists = |other: &EndpointRecord| {
                    *other.name == *endpoint.name
                        && other
                            .pod
                            .as_ref()
                            .is_some_and(|o| o.namespace == pod.namespace)
                        && other.addresses.contains(ip)
                };
                // Endpoints mostly keep their place in a slice: look there first.
                let kept = new.is_some_and(|new| {
                    new.endpoints.get(index).is_some_and(lists) || new.endpoints.iter().any(lists)
                });
                if !kept {
                    self.released.add(now, *ip, endpoint, old.rv, ended);
                }
            }
        }
    }

    pub(crate) fn handle(&mut self, event: Event<EndpointSlice>) {
        if let Event::Apply(slice) | Event::InitApply(slice) | Event::Delete(slice) = &event {
            if let Some(rv) = resource_version(&slice.metadata) {
                self.max_rv = Some(self.max_rv.map_or(rv, |max| max.max(rv)));
            }
        }
        match event {
            // As for pods: visible at once, and kept at InitDone only if listed.
            Event::Apply(slice) | Event::InitApply(slice) => {
                let key = slice_key(&slice);
                let record = self.record(&slice);
                let shared = shared_ips(&slice);
                let terminating = endpoints_terminating(&slice);
                if let Some(old) = self.live.slices.get(&key).cloned() {
                    self.release(&old, Some(&record));
                }
                if let Some(pending) = self.pending.as_mut() {
                    pending.upsert(key.clone(), Arc::clone(&record), &shared, &terminating);
                }
                self.live.upsert(key, record, &shared, &terminating);
            }
            Event::Delete(slice) => {
                let key = slice_key(&slice);
                if let Some(old) = self.live.slices.get(&key).cloned() {
                    self.release(&old, None);
                }
                if let Some(pending) = self.pending.as_mut() {
                    pending.remove(&key);
                }
                self.live.remove(&key);
            }
            Event::Init => self.pending = Some(SliceStoreInner::default()),
            Event::InitDone => {
                if let Some(pending) = self.pending.take() {
                    self.live = pending;
                }
            }
        }
    }
}

/// The PodInfos of `entries`. Entries repeat (one per port, plus the claims and owners
/// behind them): duplicates are skipped before a PodInfo is built.
fn pod_infos_of(entries: &[Entry]) -> StdHashSet<PodInfo> {
    let mut infos = StdHashSet::with_capacity(entries.len());
    for (index, entry) in entries.iter().enumerate() {
        let fields = entry.fields();
        if !entries[..index].iter().any(|seen| seen.fields() == fields) {
            infos.insert(entry.pod_info());
        }
    }
    infos
}

/// What one ip:port resolves to.
#[derive(Clone, Copy)]
enum Entry<'a> {
    Slice(&'a SliceRecord, &'a EndpointRecord),
    Pod(&'a PodRecord),
    /// Several pods could be the one, all behind this slice's Service: the namespace and
    /// Service are certain, the pod is not (empty name, as main reports a user-managed
    /// endpoint).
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
}

impl Entry<'_> {
    fn same_pod(&self, pod: &PodRecord) -> bool {
        match self {
            Entry::Slice(slice, endpoint) => {
                *endpoint.name == *pod.name && *slice.namespace == *pod.namespace
            }
            Entry::Pod(other) => other.name == pod.name && other.namespace == pod.namespace,
            Entry::Service(_) => false,
        }
    }

    fn pod_info(&self) -> PodInfo {
        let (name, namespace, service) = self.fields();
        PodInfo {
            name: name.to_string(),
            namespace: namespace.to_string(),
            service_name: service.to_string(),
        }
    }
}

/// Read access to both stores at once, for lookups.
pub(crate) struct MetadataView<'a> {
    pub(crate) pods: &'a PodStore,
    pub(crate) slices: &'a SliceStore,
}

impl MetadataView<'_> {
    fn knows(&self, ip: &IpAddr) -> bool {
        self.pods.live.by_ip.contains_key(ip) || self.slices.live.by_ip.contains_key(ip)
    }

    /// Reported addresses can be IPv4 wrapped in IPv6 (`::ffff:a.b.c.d`). Use the IPv4
    /// address when only that one is known, as main did.
    pub(crate) fn normalize(&self, ip: IpAddr) -> IpAddr {
        if let IpAddr::V6(v6) = ip {
            if !self.knows(&ip) {
                if let Some(v4) = v6.to_ipv4_mapped() {
                    return IpAddr::V4(v4);
                }
            }
        }
        ip
    }

    /// Everything both stores hold for one IP, looked up once.
    fn site(&self, ip: IpAddr) -> Site<'_> {
        let pods = self
            .pods
            .live
            .by_ip
            .get(&ip)
            .map(Vec::as_slice)
            .unwrap_or_default();
        self.site_with(ip, pods)
    }

    /// `site`, with the pod index entry for `ip` already at hand.
    fn site_with<'s>(&'s self, ip: IpAddr, pods: &'s [Arc<PodRecord>]) -> Site<'s> {
        let claims = self
            .slices
            .live
            .by_ip
            .get(&ip)
            .map(Vec::as_slice)
            .unwrap_or_default();
        // Looked up only when they can matter (each lookup hashes the IP again): `shared` with
        // slice claims and no pod here, `released` with anything here.
        let shared = pods.is_empty()
            && !claims.is_empty()
            && !self.slices.live.shared.is_empty()
            && self.slices.live.shared.contains_key(&ip);
        let released =
            match (pods.is_empty() && claims.is_empty()) || self.slices.released.by_ip.is_empty() {
                true => None,
                false => self.slices.released.by_ip.get(&ip),
            };
        Site::new(self.pods, ip, pods, claims, shared, released)
    }

    /// The pod at `ip` when every entry there names the same pod; for the end of a flow whose
    /// port is unknown.
    pub(crate) fn single_pod(&self, ip: &IpAddr) -> Option<PodInfo> {
        self.site(*ip).single_pod().map(|entry| entry.pod_info())
    }

    /// The pod serving `ip:port`.
    pub(crate) fn pod_at_port(&self, ip: &IpAddr, port: i32) -> Option<PodInfo> {
        self.site(*ip).resolve(port).map(|entry| entry.pod_info())
    }

    /// Main's `ip -> port -> PodInfo` map as the stores answer it, for tests.
    #[cfg(test)]
    pub(crate) fn port_map(&self) -> StdHashMap<IpAddr, StdHashMap<i32, PodInfo>> {
        let mut ips: HashSet<IpAddr> = self.pods.live.by_ip.keys().copied().collect();
        ips.extend(self.slices.live.by_ip.keys().copied());
        ips.into_iter()
            .filter_map(|ip| {
                let ports: StdHashMap<i32, PodInfo> = self
                    .site(ip)
                    .entries()
                    .iter()
                    .map(|(port, entry)| (*port, entry.pod_info()))
                    .collect();
                (!ports.is_empty()).then_some((ip, ports))
            })
            .collect()
    }

    /// Distinct pod infos per IP, as main's `get_ip_to_pod_mapping`.
    pub(crate) fn ip_to_pods(
        &self,
        ip_filter: &[IpAddr],
    ) -> StdHashMap<IpAddr, StdHashSet<PodInfo>> {
        let mut mapping = StdHashMap::with_capacity(match ip_filter {
            [] => self.pods.live.by_ip.len(),
            ips => ips.len(),
        });
        let mut add = |site: Site<'_>| {
            let pods = site.pod_infos();
            if !pods.is_empty() {
                mapping.insert(site.ip, pods);
            }
        };
        if ip_filter.is_empty() {
            // Each IP with its pods, without looking the pod index up again for it.
            let mut with_claims = 0;
            for (ip, pods) in self.pods.live.by_ip.iter() {
                let site = self.site_with(*ip, pods);
                with_claims += usize::from(!site.claims.is_empty());
                add(site);
            }
            // IPs only slices list, unless every slice IP was among the pod IPs.
            if with_claims < self.slices.live.by_ip.len() {
                for ip in self.slices.live.by_ip.keys() {
                    if !self.pods.live.by_ip.contains_key(ip) {
                        add(self.site_with(*ip, &[]));
                    }
                }
            }
        } else {
            for ip in ip_filter {
                add(self.site(*ip));
            }
        }
        mapping
    }
}

struct Site<'a> {
    pod_store: &'a PodStore,
    ip: IpAddr,
    /// The pods that own this IP. A pod-network IP is held by one pod at a time, so it is the
    /// pod that got the IP last; an earlier one has released it, terminating or not. A node IP
    /// is shared by all its hostNetwork pods.
    owners: &'a [Arc<PodRecord>],
    host_network: bool,
    claims: &'a [(Arc<SliceRecord>, u32)],
    /// The pod slices stopped listing at this IP last, if recently.
    released: Option<&'a ReleasedClaim>,
    /// One pod-network pod here and only its own listings (`Site::new`): the claim checks
    /// have nothing to find.
    sole: bool,
    /// A slice gives this pod-network IP to a pod the store has not seen yet (computed on
    /// first use).
    contested: std::cell::OnceCell<bool>,
    /// `owner_superseded`, and `claim` of the first listings, computed on first use.
    superseded_owner: std::cell::OnceCell<bool>,
    first_claims: [std::cell::OnceCell<Claim>; 4],
}

/// How a slice endpoint stands against the pod store, for one IP.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Claim {
    /// No pod behind it (no targetRef, or another kind): used as is, as main.
    NonPod,
    /// Its pod owns the IP in the pod store.
    Owner,
    /// Its pod (this uid) has not reached the pod store yet: without a watch gap the pod
    /// stream delivers in order, so the slice is ahead of the store, not behind it.
    Ahead,
    /// Could name a pod that is gone or one not delivered yet: `Ahead`, but the slice is older
    /// than the relist that closed a pod watch gap (the uid may be a pod created and deleted
    /// in the gap), or a targetRef without uid whose name was deleted. It names no pod, and
    /// its ip:port is given to no other pod, until its pod shows up on the pod stream or the
    /// slice is updated.
    Unsure,
    /// Its pod was deleted, finished, or is in the store elsewhere.
    Stale,
}

impl<'a> Site<'a> {
    fn new(
        pod_store: &'a PodStore,
        ip: IpAddr,
        pods: &'a [Arc<PodRecord>],
        claims: &'a [(Arc<SliceRecord>, u32)],
        shared_by_slice: bool,
        released: Option<&'a ReleasedClaim>,
    ) -> Self {
        // The IP index keeps only the latest pod on a pod-network IP (`PodStoreInner::upsert`).
        // Before any pod at the IP is in the store, a slice listing two live pods there tells
        // a node IP.
        let host_network = if pods.is_empty() {
            shared_by_slice
        } else {
            pods.iter().any(|pod| pod.host_network)
        };
        // The common case: one pod-network pod holds the IP, no dropped listing is recorded
        // here, and every listing names that pod by uid. No other pod is listed, so nothing
        // supersedes or contests it, and every listing is its `Owner` claim.
        let sole = match pods {
            [pod] if !host_network && released.is_none() && pod.uid.is_some() => {
                claims.iter().all(|(slice, entry)| {
                    let endpoint = &slice.endpoints[(*entry & !TERMINATING) as usize];
                    endpoint.pod.as_ref().is_some_and(|pod_ref| {
                        pod_ref.uid == pod.uid
                            && *endpoint.name == *pod.name
                            && pod_ref.namespace == pod.namespace
                    })
                })
            }
            _ => false,
        };
        Site {
            pod_store,
            ip,
            owners: pods,
            host_network,
            claims,
            released,
            sole,
            contested: std::cell::OnceCell::new(),
            superseded_owner: std::cell::OnceCell::new(),
            first_claims: Default::default(),
        }
    }

    /// Pod `namespace/name`, known at this pod-network IP as of resourceVersion `rv`, released
    /// the IP for good: a slice listed another pod here at a higher resourceVersion, live
    /// (that pod had the IP then), or, when `terminating` (this one may have let the IP go
    /// since it started terminating, at `rv`), terminating too. Evidence the pod store
    /// overrides does not count: a listed pod the store has with the IP lost, or with others.
    /// Without resourceVersions nothing counts, as main.
    /// `by_listings`: present listings count too (not only dropped ones).
    fn superseded(
        &self,
        namespace: &str,
        name: &str,
        rv: u64,
        terminating: bool,
        by_listings: bool,
    ) -> bool {
        if self.host_network || rv == 0 {
            return false;
        }
        let counts = |other_namespace: &str,
                      other_name: &str,
                      uid: Option<Uid>,
                      other_rv: u64,
                      ended: bool| {
            (other_namespace != namespace || other_name != name)
                && other_rv > rv
                && (!ended || terminating)
                && !self.store_says_released(other_namespace, other_name, uid)
        };
        (by_listings
            && self.listings().any(|(slice, endpoint, ended)| {
                endpoint.pod.as_ref().is_some_and(|pod| {
                    counts(&pod.namespace, &endpoint.name, pod.uid, slice.rv, ended)
                })
            }))
            || self.released.is_some_and(|other| {
                counts(
                    &other.namespace,
                    &other.name,
                    other.uid,
                    other.rv,
                    other.terminating,
                )
            })
    }

    /// The store's pod on this pod-network IP is not terminating and known as of a
    /// resourceVersion above this slice's, and the endpoint lists another pod: the store's pod
    /// held the IP alone then, so it got it after that listing, which is older.
    fn older_than_live_holder(
        &self,
        slice: &SliceRecord,
        endpoint: &EndpointRecord,
        pod_ref: &PodRef,
    ) -> bool {
        self.owners.first().is_some_and(|owner| {
            !self.host_network
                && !owner.terminating
                && slice.rv != 0
                && slice.rv < owner.rv
                && (*owner.name != *endpoint.name || owner.namespace != pod_ref.namespace)
                && !self.owner_superseded()
        })
    }

    /// The pod store has this pod (this uid, when both are known) with IPs, but not this one
    /// (released to a later pod, or a listing older than the pod's IPs).
    fn store_says_released(&self, namespace: &str, name: &str, uid: Option<Uid>) -> bool {
        self.pod_store
            .live
            .get(namespace, name)
            .filter(|pod| pod.uid.is_none() || uid.is_none() || pod.uid == uid)
            .is_some_and(|pod| !pod.ips.is_empty() && pod.seq_of(&self.ip) == LOST)
    }

    /// The owning pod an endpoint names, if any.
    fn owner_of(
        &self,
        slice: &SliceRecord,
        endpoint: &EndpointRecord,
        pod_ref: &PodRef,
    ) -> Option<&'a PodRecord> {
        self.owners
            .iter()
            .find(|pod| match (pod.uid, pod_ref.uid) {
                // Uids are unique across the cluster: equal uids are the same pod.
                (Some(pod_uid), Some(ref_uid)) => pod_uid == ref_uid,
                // A targetRef (or a pod) without a uid: the pod is identified by namespace,
                // name and owning this IP, which is all the slice says, unless the slice may
                // list an incarnation of the name deleted since.
                _ => {
                    *pod.name == *endpoint.name
                        && *pod.namespace == *pod_ref.namespace
                        && !self.pod_store.deleted.gone_after(
                            &pod_ref.namespace,
                            &endpoint.name,
                            slice.rv,
                        )
                }
            })
            .map(|pod| &**pod)
    }

    fn may_list_deleted(
        &self,
        slice: &SliceRecord,
        endpoint: &EndpointRecord,
        pod_ref: &PodRef,
    ) -> bool {
        self.pod_store.deleted.may_list_deleted(
            &pod_ref.namespace,
            &endpoint.name,
            pod_ref.uid,
            &self.ip,
            slice.rv,
        )
    }

    fn claim(&self, slice: &SliceRecord, endpoint: &EndpointRecord) -> Claim {
        let Some(pod_ref) = &endpoint.pod else {
            return Claim::NonPod;
        };
        // With no pod here in the store, the IP may be a node IP, where a later listing of
        // another pod does not compete: `resolve` keeps such listings as candidates instead.
        if self.superseded(
            &pod_ref.namespace,
            &endpoint.name,
            slice.rv,
            false,
            !self.owners.is_empty(),
        ) {
            return Claim::Stale;
        }
        if self.older_than_live_holder(slice, endpoint, pod_ref) {
            return Claim::Stale;
        }
        if self.owner_of(slice, endpoint, pod_ref).is_some() {
            return Claim::Owner;
        }
        if self.may_list_deleted(slice, endpoint, pod_ref) {
            return Claim::Stale;
        }
        let ahead = match self.pod_store.live.get(&pod_ref.namespace, &endpoint.name) {
            None => true,
            // The same incarnation: ahead only while its IP has not been delivered yet
            // (Pending); a finished pod, or one with other IPs, does not own this one.
            Some(pod) if pod.uid == pod_ref.uid || pod_ref.uid.is_none() => {
                pod.ips.is_empty() && !pod.finished
            }
            // Another incarnation of the name: one the store has not seen yet, unless the
            // slice is older than what the store has of this one. Names are unique, so an
            // incarnation listed by an older slice is gone, and its Service is not this one's.
            Some(pod) => !(slice.rv != 0 && pod.rv != 0 && slice.rv < pod.rv),
        };
        // After a relist that closed a pod watch gap, a slice older than that list may name a
        // pod created and deleted in the gap: the list would have had it otherwise. A slice
        // newer than the list can only name a pod created since, which the pod stream will
        // deliver. Without resourceVersions to compare, the slice is trusted, as main.
        // resourceVersions are unique across objects, so a slice at the list floor is older.
        let before_gap = slice.rv != 0 && self.pod_store.gap_rv.is_some_and(|gap| slice.rv <= gap);
        match (ahead, before_gap) {
            (false, _) => Claim::Stale,
            (true, false) => Claim::Ahead,
            (true, true) => Claim::Unsure,
        }
    }

    fn claims_in(
        &self,
        wanted: fn(Claim) -> bool,
    ) -> impl Iterator<Item = (&'a SliceRecord, &'a EndpointRecord)> + '_ {
        self.listings()
            .enumerate()
            .filter(move |(index, (slice, endpoint, _))| {
                wanted(self.claim_at(*index, slice, endpoint))
            })
            .map(|(_, (slice, endpoint, _))| (slice, endpoint))
    }

    /// `claim` of listing `index`, kept for the first listings (most IPs have one or two).
    fn claim_at(&self, index: usize, slice: &SliceRecord, endpoint: &EndpointRecord) -> Claim {
        if self.sole {
            debug_assert!(self.claim(slice, endpoint) == Claim::Owner);
            return Claim::Owner;
        }
        match self.first_claims.get(index) {
            Some(cell) => *cell.get_or_init(|| self.claim(slice, endpoint)),
            None => self.claim(slice, endpoint),
        }
    }

    /// Every slice endpoint at this IP, and whether it is terminating.
    fn listings(&self) -> impl Iterator<Item = (&'a SliceRecord, &'a EndpointRecord, bool)> + '_ {
        self.claims.iter().map(|(slice, entry)| {
            let endpoint = &slice.endpoints[(*entry & !TERMINATING) as usize];
            (&**slice, endpoint, *entry & TERMINATING != 0)
        })
    }

    /// With no pod at this IP in the store (and not known as a node IP): a live listing of a
    /// pod the claims on `port` do not name, on other ports, newer than those claims (or
    /// without resourceVersions to tell). On a pod-network IP that pod got the IP later; on a
    /// node IP it would not compete for `port`, but which one this is cannot be told yet.
    fn listed_elsewhere_later<I>(&self, port: i32, claims: impl Fn() -> I) -> bool
    where
        I: Iterator<Item = (&'a SliceRecord, &'a EndpointRecord)>,
    {
        if !self.owners.is_empty() || self.host_network {
            return false;
        }
        let Some(newest) = claims()
            .filter(|(_, endpoint)| endpoint.pod.is_some())
            .map(|(slice, _)| slice.rv)
            .max()
        else {
            return false;
        };
        self.listings().any(|(slice, endpoint, ended)| {
            !ended
                && !slice.ports.contains(&port)
                && endpoint.pod.as_ref().is_some_and(|pod| {
                    !claims().any(|(other_slice, other)| {
                        *other.name == *endpoint.name
                            && other
                                .pod
                                .as_ref()
                                .is_some_and(|o| o.namespace == pod.namespace)
                            && other_slice.ports.contains(&port)
                    })
                })
                && (slice.rv == 0 || newest == 0 || slice.rv > newest)
        })
    }

    /// The claims that can name their pod.
    /// While a slice gives a pod-network IP to another pod the store has not seen (an `Ahead`
    /// claim, or an `Unsure` one that contests the IP), the store's pod there is not named,
    /// also not through the slices that list it.
    fn valid_claims(&self) -> impl Iterator<Item = (&'a SliceRecord, &'a EndpointRecord)> + '_ {
        let behind = self.store_behind();
        self.listings()
            .enumerate()
            .filter(move |(index, (slice, endpoint, _))| {
                match self.claim_at(*index, slice, endpoint) {
                    Claim::NonPod | Claim::Ahead => true,
                    Claim::Owner => {
                        !(behind && (self.has_rival(endpoint) || self.owner_superseded()))
                    }
                    Claim::Unsure | Claim::Stale => false,
                }
            })
            .map(|(_, (slice, endpoint, _))| (slice, endpoint))
    }

    /// A claim the store has not seen names another pod than the one `endpoint` names.
    fn has_rival(&self, endpoint: &EndpointRecord) -> bool {
        let Some(pod_ref) = &endpoint.pod else {
            return false;
        };
        let other = |(_, other): &(&SliceRecord, &EndpointRecord)| {
            *other.name != *endpoint.name
                || other
                    .pod
                    .as_ref()
                    .is_some_and(|other| other.namespace != pod_ref.namespace)
        };
        self.claims_in(|claim| claim == Claim::Ahead)
            .any(|claim| other(&claim))
            || (self.unsure_contests()
                && self
                    .claims_in(|claim| claim == Claim::Unsure)
                    .any(|claim| other(&claim)))
    }

    fn store_behind(&self) -> bool {
        !self.host_network && !self.owners.is_empty() && self.pod_network_owner().is_none()
    }

    /// The pod the store has for this pod-network IP, unless a slice gives the IP to a pod the
    /// store has not seen yet: then the store is behind (the IP was reused) and only the
    /// slice can name it.
    fn pod_network_owner(&self) -> Option<&'a PodRecord> {
        let owner = self.owners.first()?;
        (!self.has_unseen_claimant() && !self.owner_superseded()).then_some(&**owner)
    }

    /// The store's pod on this pod-network IP released it: a slice listed another pod there
    /// later than the store knows this one (live, or since dropped).
    fn owner_superseded(&self) -> bool {
        if self.sole {
            debug_assert!(self.owners.iter().all(|owner| !self.superseded(
                &owner.namespace,
                &owner.name,
                owner.rv,
                owner.terminating,
                true
            )));
            return false;
        }
        *self.superseded_owner.get_or_init(|| {
            self.owners.first().is_some_and(|owner| {
                self.superseded(
                    &owner.namespace,
                    &owner.name,
                    owner.rv,
                    owner.terminating,
                    true,
                )
            })
        })
    }

    /// A slice gives this IP to a pod (or incarnation) the store has not seen yet. The
    /// store's pods on the IP are then not used: the store is behind.
    fn has_unseen_claimant(&self) -> bool {
        if self.sole {
            // Every listing is the owner's claim (checked in `claim_at`): none is `Ahead` or
            // `Unsure`.
            return false;
        }
        *self.contested.get_or_init(|| {
            self.claims_in(|claim| claim == Claim::Ahead)
                .next()
                .is_some()
                || self.unsure_contests()
        })
    }

    /// An `Unsure` claim names a pod that was not in the list that closed a pod watch gap,
    /// from a slice older than that list: the pod went before the list. A store pod holding
    /// the IP and not terminating got it after that pod, so the claim does not contest it.
    /// With no such pod here (none, or terminating ones, whose IP may have been given to the
    /// claimed pod since), it names nobody, and its ip:port is given to no one else either.
    fn unsure_contests(&self) -> bool {
        self.owners.iter().all(|pod| pod.terminating)
            && self
                .claims_in(|claim| claim == Claim::Unsure)
                .next()
                .is_some()
    }

    fn resolve(&self, port: i32) -> Option<Entry<'a>> {
        if self.unsure_contests()
            && self
                .claims_in(|claim| claim == Claim::Unsure)
                .any(|(slice, _)| slice.ports.contains(&port))
        {
            return None;
        }
        // A user-managed endpoint names a Service, not a pod: next to a pod's claim it does
        // not compete; alone it is used as is, as in main.
        let any_pod = self
            .valid_claims()
            .any(|(slice, endpoint)| endpoint.pod.is_some() && slice.ports.contains(&port));
        let claims = || {
            self.valid_claims().filter(move |(slice, endpoint)| {
                slice.ports.contains(&port) && (endpoint.pod.is_some() || !any_pod)
            })
        };
        if let Some((slice, endpoint)) = claims().max_by_key(|(slice, _)| slice.seq) {
            let same = |(s, e): &(&SliceRecord, &EndpointRecord)| {
                *s.namespace == *slice.namespace && *e.name == *endpoint.name
            };
            if self.listed_elsewhere_later(port, claims) {
                return None;
            }
            // One pod, or only user-managed endpoints (no pod behind any): the latest slice
            // wins, as the last writer did in main.
            // A hostNetwork pod declaring the port that no claim names is a candidate too.
            let declaring: Vec<&PodRecord> = if self.host_network {
                self.owners
                    .iter()
                    .filter(|pod| pod.ports.contains(&port))
                    .map(|pod| &**pod)
                    .collect()
            } else {
                vec![]
            };
            let unnamed_declaring = declaring.iter().any(|pod| {
                !claims().any(|(slice, endpoint)| {
                    endpoint.pod.is_some()
                        && *endpoint.name == *pod.name
                        && *slice.namespace == *pod.namespace
                })
            });
            if !unnamed_declaring
                && (claims().all(|claim| same(&claim))
                    || claims().all(|(_, endpoint)| endpoint.pod.is_none()))
            {
                return Some(Entry::Slice(slice, endpoint));
            }
            if unnamed_declaring {
                return self.shared_service(claims().collect(), &declaring);
            }
            // Slices give this ip:port to different pods (an IP changing hands, an endpoint
            // still listed while terminating): only a pod the store confirms as an owner of
            // the IP can be named, only if it is the one, and not while a slice gives the IP
            // to a pod the store has not seen yet (the store may be the one behind).
            if self.has_unseen_claimant() {
                let store_pod = self.owners.first().map(|pod| &**pod);
                return self.shared_service(claims().collect(), store_pod.as_slice());
            }
            let confirmed = || {
                claims().filter(|(slice, endpoint)| {
                    endpoint
                        .pod
                        .as_ref()
                        .is_some_and(|pod_ref| self.owner_of(slice, endpoint, pod_ref).is_some())
                })
            };
            let (slice, endpoint) = confirmed().max_by_key(|(slice, _)| slice.seq)?;
            let same = |(s, e): &(&SliceRecord, &EndpointRecord)| {
                *s.namespace == *slice.namespace && *e.name == *endpoint.name
            };
            if confirmed().all(|claim| same(&claim)) {
                return Some(Entry::Slice(slice, endpoint));
            }
            // Several hostNetwork pods on the node IP are listed on this port.
            return self.shared_service(claims().collect(), &declaring);
        }

        if !self.host_network {
            // A pod-network IP identifies its pod whatever the port (undeclared ports, mesh
            // redirect ports).
            return self.pod_network_owner().map(Entry::Pod);
        }
        let mut candidates = self.owners.iter().filter(|pod| pod.claims_port(port));
        match (candidates.next(), candidates.next()) {
            (Some(pod), None) => Some(Entry::Pod(pod)),
            // Two hostNetwork pods claim the same port: never guess.
            _ => None,
        }
    }

    /// The IP mapping's PodInfos for this IP: its entries', plus owners no entry names.
    fn pod_infos(&self) -> StdHashSet<PodInfo> {
        if self.sole {
            let fast = self.sole_pod_infos();
            debug_assert!(fast == pod_infos_of(&self.pods_here()));
            return fast;
        }
        pod_infos_of(&self.pods_here())
    }

    /// `pod_infos` when `sole`: the owner's listings with ports (each port resolves to its
    /// latest listing there, which is among them), and the owner itself when one of its
    /// ports (port 0 when it declares none) is listed nowhere or no listing names it.
    fn sole_pod_infos(&self) -> StdHashSet<PodInfo> {
        let pod = &*self.owners[0];
        let mut infos = StdHashSet::with_capacity(self.claims.len() + 1);
        let mut named = false;
        for (slice, endpoint, _) in self.listings() {
            if !slice.ports.is_empty() {
                let entry = Entry::Slice(slice, endpoint);
                named |= entry.same_pod(pod);
                infos.insert(entry.pod_info());
            }
        }
        let listed = |port: &i32| {
            self.listings()
                .any(|(slice, _, _)| slice.ports.contains(port))
        };
        let uncovered = match &*pod.ports {
            [] => !listed(&0),
            ports => !ports.iter().all(listed),
        };
        if uncovered || !named {
            infos.insert(Entry::Pod(pod).pod_info());
        }
        infos
    }

    /// The pods this IP's entries name, plus owners no entry names (for the IP mapping).
    fn pods_here(&self) -> Vec<Entry<'a>> {
        // A by-port partial answer (several candidates on that port) is not listed: other
        // pods at the IP may not be behind its Service.
        let mut out: Vec<Entry<'a>> = self
            .entries()
            .into_iter()
            .map(|(_, entry)| entry)
            .filter(|entry| !matches!(entry, Entry::Service(_)))
            .collect();
        // Every claim that can name its pod is at this IP, also one a port does not resolve
        // to (several Services on one ip:port).
        // A slice without ports (headless) puts no Service on any port, as in main. On a
        // pod-network IP, slices naming different pods disagree about the one owner: then
        // only what the ports resolve to is listed.
        let named = || {
            self.valid_claims()
                .filter(|(slice, _)| !slice.ports.is_empty())
                .filter(|(_, endpoint)| endpoint.pod.is_some())
        };
        let agree = self.host_network
            || named().all(|(slice, endpoint)| {
                named().all(|(other_slice, other)| {
                    *other.name == *endpoint.name && *other_slice.namespace == *slice.namespace
                })
            });
        for (slice, endpoint) in self.valid_claims() {
            if !slice.ports.is_empty() && (endpoint.pod.is_none() || agree) {
                out.push(Entry::Slice(slice, endpoint));
            }
        }
        let owners: &[Arc<PodRecord>] = if self.store_behind() {
            &[]
        } else {
            self.owners
        };
        for pod in owners {
            if !out.iter().any(|entry| entry.same_pod(pod)) {
                out.push(Entry::Pod(pod));
            }
        }
        out
    }

    /// The entries main's map would hold for this IP, by port.
    fn entries(&self) -> Vec<(i32, Entry<'a>)> {
        let mut ports: Vec<i32> = self
            .valid_claims()
            .flat_map(|(slice, _)| slice.ports.iter().copied())
            .collect();
        for pod in self.owners {
            if pod.ports.is_empty() {
                ports.push(0);
            } else {
                ports.extend_from_slice(&pod.ports);
            }
        }
        ports.sort_unstable();
        ports.dedup();
        ports
            .into_iter()
            .filter_map(|port| self.resolve(port).map(|entry| (port, entry)))
            .collect()
    }

    /// When several pods could be the one (each pod a claim names, and each of `pods`, store
    /// pods that may be it): a namespace and Service every one of them is listed under, from
    /// the latest such slice. Otherwise nothing is certain.
    fn shared_service(
        &self,
        claims: Vec<(&'a SliceRecord, &'a EndpointRecord)>,
        pods: &[&PodRecord],
    ) -> Option<Entry<'a>> {
        let mut candidates: Vec<(&str, &str)> = claims
            .iter()
            .filter(|(_, endpoint)| endpoint.pod.is_some())
            .map(|(slice, endpoint)| (&*slice.namespace, &*endpoint.name))
            .chain(pods.iter().map(|pod| (&*pod.namespace, &*pod.name)))
            .collect();
        candidates.sort_unstable();
        candidates.dedup();
        let lists = |service: &SliceRecord, (namespace, name): (&str, &str)| {
            claims.iter().any(|(slice, endpoint)| {
                endpoint.pod.is_some()
                    && *endpoint.name == *name
                    && *slice.namespace == *namespace
                    && slice.namespace == service.namespace
                    && slice.service == service.service
            })
        };
        claims
            .iter()
            .filter(|(slice, _)| !slice.service.is_empty())
            .filter(|(slice, _)| candidates.iter().all(|pod| lists(slice, *pod)))
            .max_by_key(|(slice, _)| slice.seq)
            .map(|(slice, _)| Entry::Service(slice))
    }

    /// The entry for the end of a flow whose port is unknown: the one pod at this IP, when
    /// every entry here names the same pod (namespace and name). `None` when several pods own
    /// the IP (hostNetwork, portless ones included): the flow could come from any of them.
    fn single_pod(&self) -> Option<Entry<'a>> {
        // The claims that name a pod here, for when several pods could be the one.
        let pod_claims = || {
            self.valid_claims()
                .filter(|(slice, endpoint)| endpoint.pod.is_some() && !slice.ports.is_empty())
        };
        let owner = if self.host_network {
            match self.owners {
                [] => None,
                [pod] => Some(&**pod),
                pods => {
                    let pods: Vec<&PodRecord> = pods.iter().map(|pod| &**pod).collect();
                    return self.shared_service(pod_claims().collect(), &pods);
                }
            }
        } else {
            self.pod_network_owner()
        };
        let mut pod: Option<(&str, &str)> = owner.map(|pod| (&*pod.namespace, &*pod.name));
        // The slice entry at the lowest port, latest slice first.
        let mut best: Option<(i32, Reverse<u64>, Entry<'a>)> = None;
        // A user-managed endpoint names a Service, not a pod: it does not compete with one,
        // and is used as main does when nothing else is here.
        let only_user_managed = owner.is_none() && pod_claims().next().is_none();
        for (slice, endpoint) in self
            .valid_claims()
            .filter(|(_, endpoint)| endpoint.pod.is_some() || only_user_managed)
        {
            let Some(&port) = slice.ports.iter().min() else {
                continue;
            };
            let this = (&*slice.namespace, &*endpoint.name);
            match pod {
                Some(pod) if pod != this => {
                    return self.shared_service(pod_claims().collect(), owner.as_slice());
                }
                _ => pod = Some(this),
            }
            let rank = (port, Reverse(slice.seq));
            if best.is_none_or(|(p, seq, _)| rank < (p, seq)) {
                best = Some((port, Reverse(slice.seq), Entry::Slice(slice, endpoint)));
            }
        }
        // Claims that cannot name their pod (stale, or older than the last gap relist) are
        // older than what the store has: they do not contest the IP.
        pod?;
        best.map(|(_, _, entry)| entry)
            .or_else(|| owner.map(Entry::Pod))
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
