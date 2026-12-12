// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Instant;

use futures::{Stream, StreamExt};
use k8s_openapi::api::core::v1::Pod;
use k8s_openapi::api::discovery::v1::EndpointSlice;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
use k8s_openapi::Metadata;
use k8s_openapi::Resource;
use kube::runtime::utils::StreamBackoff;
use kube::runtime::watcher::{DefaultBackoff, Error, Event};
use kube::runtime::{watcher, WatchStreamExt};
use kube::ResourceExt;
use kube::{Api, Client};
use log::info;
use serde::de::DeserializeOwned;
use serde::Deserialize;
use std::fmt::Debug;
use tokio::runtime::Runtime;

use crate::events::network_event::AggregateResults;
use crate::kubernetes::flow_metadata::FlowMetadata;
use crate::kubernetes::metadata_store::{MetadataView, PodStore, SliceStore};
use crate::utils::crypto::ensure_default_crypto_provider_exists;

#[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq, PartialOrd, Default)]
pub struct PodInfo {
    pub name: String,
    pub namespace: String,
    pub service_name: String,
}

/// Kubernetes metadata for flows. The pod watcher writes only `pods` and the EndpointSlice
/// watcher writes only `slices`; lookups join the two (see `metadata_store`).
pub struct KubernetesMetadataCollector {
    pub(crate) enriched_flows: AtomicU64,
    pub(crate) refresher_runtime: Arc<Mutex<Option<Runtime>>>,
    pods: Arc<RwLock<PodStore>>,
    slices: Arc<RwLock<SliceStore>>,
}

impl Default for KubernetesMetadataCollector {
    fn default() -> Self {
        Self::new()
    }
}

impl KubernetesMetadataCollector {
    pub fn new() -> Self {
        Self {
            enriched_flows: AtomicU64::new(0),
            refresher_runtime: Arc::new(Mutex::new(None)),
            pods: Arc::new(RwLock::new(PodStore::default())),
            slices: Arc::new(RwLock::new(SliceStore::default())),
        }
    }

    /// Extract what ports the service serves from, using endpoint slice.
    /// We only care for TCP ports right now, in future we can add others.
    pub(crate) fn get_tcp_ports_from_endpoint_slice(endpoint_slice: &EndpointSlice) -> Vec<i32> {
        endpoint_slice
            .ports
            .as_ref()
            .map_or_else(Vec::new, |endpoint_ports| {
                endpoint_ports
                    .iter()
                    .filter_map(|port| {
                        match port.protocol.as_deref() {
                            Some("TCP") => port.port, // can be None, but it will be filtered out in that case
                            _ => None,
                        }
                    })
                    .collect()
            })
    }

    /// Handle a Pod event. Pod events are sent by kubernetes api server when a new pod is added, removed or modified.
    fn apply_pod_event(
        pods: &RwLock<PodStore>,
        slices: &RwLock<SliceStore>,
        pod_event_result: Result<Event<Pod>, Error>,
    ) {
        match pod_event_result {
            Ok(event) => {
                // Read before taking the pod lock: the two locks are never held together here.
                let slice_rv = matches!(event, Event::Init)
                    .then(|| slices.read().unwrap().max_rv())
                    .flatten();
                let mut pods = pods.write().unwrap();
                if matches!(event, Event::Init) {
                    pods.start_list(slice_rv);
                }
                pods.handle(event)
            }
            Err(err) => {
                info!(message = err.to_string(); "watcher encountered an error, will autorecover in next poll")
            }
        }
    }

    /// Handle an EndpointSlice event. An EndpointSlice is a group of endpoints (thus Pods) that
    /// share the same service and port.
    fn apply_endpoint_slice_event(
        slices: &RwLock<SliceStore>,
        slice_event_result: Result<Event<EndpointSlice>, Error>,
    ) {
        // a communication error might occur, stream will autorecover
        if let Ok(event) = slice_event_result {
            slices.write().unwrap().handle(event);
        }
    }

    /// Feed one pod watcher event, exactly as the pod watcher does.
    #[cfg(test)]
    pub(crate) fn handle_pod_event(&self, pod_event_result: Result<Event<Pod>, Error>) {
        Self::apply_pod_event(&self.pods, &self.slices, pod_event_result);
    }

    /// Feed one EndpointSlice watcher event, exactly as the EndpointSlice watcher does.
    #[cfg(test)]
    pub(crate) fn handle_endpoint_slice_event(
        &self,
        slice_event_result: Result<Event<EndpointSlice>, Error>,
    ) {
        Self::apply_endpoint_slice_event(&self.slices, slice_event_result);
    }

    /// Main's `ip -> port -> PodInfo` map, as the two stores now answer it. Test-only adapter
    /// so main's tests read the same structure they did.
    #[cfg(test)]
    pub(crate) fn pod_info_map(&self) -> HashMap<IpAddr, HashMap<i32, PodInfo>> {
        self.with_view(|view| view.port_map())
    }

    /// Test-only adapter for main's tests, which set the map directly: replace both stores
    /// with what the two watchers would have seen for it. Each named pod becomes a pod on
    /// every IP it appears at, and each entry an EndpointSlice of its Service at that port, so
    /// each entry reads back as given. Several pods on one IP is what hostNetwork pods on a
    /// node IP look like, so such pods are hostNetwork pods.
    #[cfg(test)]
    pub(crate) fn seed_pod_info(&mut self, pod_info: HashMap<IpAddr, HashMap<i32, PodInfo>>) {
        use k8s_openapi::api::core::v1::{ObjectReference, PodIP, PodStatus};
        use k8s_openapi::api::discovery::v1::{Endpoint, EndpointPort};
        use std::collections::BTreeMap;

        self.pods = Arc::new(RwLock::new(PodStore::default()));
        self.slices = Arc::new(RwLock::new(SliceStore::default()));
        let mut pods: BTreeMap<(String, String), Vec<String>> = BTreeMap::new();
        let mut index = 0;
        for (ip, ports) in pod_info {
            for (port, info) in ports {
                let ips = pods
                    .entry((info.namespace.clone(), info.name.clone()))
                    .or_default();
                if !ips.contains(&ip.to_string()) {
                    ips.push(ip.to_string());
                }
                index += 1;
                self.handle_endpoint_slice_event(Ok(Event::Apply(EndpointSlice {
                    metadata: ObjectMeta {
                        name: Some(format!("seed-{index}")),
                        namespace: Some(info.namespace.clone()),
                        labels: Some(BTreeMap::from([(
                            "kubernetes.io/service-name".to_string(),
                            info.service_name.clone(),
                        )])),
                        ..Default::default()
                    },
                    address_type: "IPv4".to_string(),
                    endpoints: Some(vec![Endpoint {
                        addresses: vec![ip.to_string()],
                        target_ref: Some(ObjectReference {
                            kind: Some("Pod".to_string()),
                            name: Some(info.name.clone()),
                            namespace: Some(info.namespace.clone()),
                            ..Default::default()
                        }),
                        ..Default::default()
                    }]),
                    ports: Some(vec![EndpointPort {
                        port: Some(port),
                        protocol: Some("TCP".to_string()),
                        ..Default::default()
                    }]),
                })));
            }
        }
        let mut names_per_ip: HashMap<String, usize> = HashMap::new();
        for ips in pods.values() {
            for ip in ips {
                *names_per_ip.entry(ip.clone()).or_default() += 1;
            }
        }
        for ((namespace, name), ips) in pods {
            let host_network = ips.iter().any(|ip| names_per_ip[ip] > 1);
            self.handle_pod_event(Ok(Event::Apply(Pod {
                spec: Some(k8s_openapi::api::core::v1::PodSpec {
                    host_network: Some(host_network),
                    ..Default::default()
                }),
                metadata: ObjectMeta {
                    name: Some(name),
                    namespace: Some(namespace),
                    ..Default::default()
                },
                status: Some(PodStatus {
                    pod_ip: ips.first().cloned(),
                    pod_ips: Some(ips.into_iter().map(|ip| PodIP { ip }).collect()),
                    ..Default::default()
                }),
            })));
        }
    }

    /// Convenience function, to get a watcher stream for a given resource type, like Pod or EndpointSlice
    async fn create_watcher_stream<K>(
    ) -> StreamBackoff<impl Stream<Item = Result<Event<K>, Error>> + Send, DefaultBackoff>
    where
        K: Resource + Clone + DeserializeOwned + Debug + Send + 'static + Metadata<Ty = ObjectMeta>,
    {
        let client = Client::try_default()
            .await
            .expect("Failed to create Kubernetes client, perhaps you are running with '-k on' in a non kubernetes environment?");
        let api = Api::all(client);
        watcher(api, watcher::Config::default().page_size(150)).default_backoff()
    }

    /// Start a watcher for pod changes. This will run forever
    async fn start_pod_watcher(pods: Arc<RwLock<PodStore>>, slices: Arc<RwLock<SliceStore>>) {
        let pod_stream = Self::create_watcher_stream::<Pod>().await;
        pod_stream
            .for_each(|pod_event| async { Self::apply_pod_event(&pods, &slices, pod_event) })
            .await;
    }

    /// Start a watcher for endpoint slice changes. This will run forever
    async fn start_endpoint_slice_watcher(slices: Arc<RwLock<SliceStore>>) {
        let endpoints_stream = Self::create_watcher_stream::<EndpointSlice>().await;
        endpoints_stream
            .for_each(|slice_result| async {
                Self::apply_endpoint_slice_event(&slices, slice_result)
            })
            .await;
    }

    /// Create two tasks running forever, with main goals of listening pod and endpoint slice updates
    pub fn setup_watchers(&self) {
        let mut runtime_guard = self.refresher_runtime.lock().unwrap();
        if runtime_guard.is_none() {
            *runtime_guard = Some(tokio::runtime::Runtime::new().unwrap());
        } else {
            // the watchers are already running, no need to do anything
            return;
        }
        ensure_default_crypto_provider_exists();
        let runtime = runtime_guard.as_ref().unwrap();
        runtime.spawn(Self::start_pod_watcher(
            Arc::clone(&self.pods),
            Arc::clone(&self.slices),
        ));
        runtime.spawn(Self::start_endpoint_slice_watcher(Arc::clone(&self.slices)));
    }

    /// Run `f` with read access to both stores. Always pods first, then slices.
    fn with_view<T>(&self, f: impl FnOnce(&MetadataView) -> T) -> T {
        let pods = self.pods.read().unwrap();
        let slices = self.slices.read().unwrap();
        f(&MetadataView {
            pods: &pods,
            slices: &slices,
        })
    }

    /// Get given set of flows and enrich them with kubernetes metadata
    pub fn enrich_flows(&self, agg_flows: &mut [AggregateResults]) -> u64 {
        let start = Instant::now();
        let mut enriched_this_run: u64 = 0;

        self.with_view(|view| {
            // Flows share their ends (a node's pods, the Services they call): each distinct
            // lookup is answered once per call. Both stores stay read-locked throughout, so
            // the answers cannot change in between.
            // Sized for the distinct ends of a typical publish, so they rarely grow.
            let capacity = agg_flows.len().min(4096);
            let mut by_ip: HashMap<IpAddr, Option<PodInfo>> = HashMap::with_capacity(capacity);
            let mut by_port: HashMap<(IpAddr, i32), Option<PodInfo>> =
                HashMap::with_capacity(capacity);
            let mut single_pod = |ip: IpAddr| {
                by_ip
                    .entry(ip)
                    .or_insert_with(|| view.single_pod(&ip))
                    .clone()
            };
            let mut pod_at_port = |ip: IpAddr, port: i32| {
                by_port
                    .entry((ip, port))
                    .or_insert_with(|| view.pod_at_port(&ip, port))
                    .clone()
            };
            for agg_flow in agg_flows.iter_mut() {
                let flow = &agg_flow.flow;
                let local_ip = view.normalize(flow.local_address);
                let remote_ip = view.normalize(flow.remote_address);

                // The end whose port is elided can only be named when its IP has one pod.
                let (local_pod_info, remote_pod_info) = if flow.is_client_flow() {
                    (
                        single_pod(local_ip),
                        pod_at_port(remote_ip, flow.remote_port.into()),
                    )
                } else {
                    (
                        pod_at_port(local_ip, flow.local_port.into()),
                        single_pod(remote_ip),
                    )
                };

                if local_pod_info.is_some() || remote_pod_info.is_some() {
                    agg_flow.flow.kubernetes_metadata = Some(FlowMetadata {
                        local: local_pod_info,
                        remote: remote_pod_info,
                    });
                    enriched_this_run += 1;
                }
            }
        });

        self.enriched_flows
            .fetch_add(enriched_this_run, Ordering::Relaxed);
        info!(
            duration_micro = (Instant::now() - start).as_micros(),
            total_flows = agg_flows.len(),
            enriched_flows = enriched_this_run;
            "Flow enrichment completed."
        );
        enriched_this_run
    }

    /// Get the name of the service representing the endpoint slice
    pub(crate) fn get_service_name_from_endpoint_slice(endpoint_slice: &EndpointSlice) -> String {
        // regular service names are stored under a metadata label, first try that
        let service_name_from_labels = match endpoint_slice.metadata.labels.as_ref() {
            Some(labels) => labels.get("kubernetes.io/service-name").cloned(),
            None => None,
        };

        // if not, check owner references which denotes the owner service of this endpoint
        match service_name_from_labels {
            Some(service_name) => service_name.to_string(),
            None => match endpoint_slice.owner_references().first() {
                Some(owner_reference) => owner_reference.name.clone(),
                None => "".to_string(),
            },
        }
    }

    /// Get the total count of flows that have been enriched with Kubernetes metadata
    pub fn get_enriched_flows_count(&self) -> u64 {
        self.enriched_flows.load(Ordering::Relaxed)
    }

    /// Returns a map from Ips to a list of Pods associated. The vector can have more than one pod for the
    /// hostNetwork pods.
    /// If ip_filter is empty, returns all mappings. Otherwise, only returns mappings for the specified IP addresses.
    pub fn get_ip_to_pod_mapping(&self, ip_filter: &[IpAddr]) -> HashMap<IpAddr, HashSet<PodInfo>> {
        self.with_view(|view| view.ip_to_pods(ip_filter))
    }
}

#[cfg(test)]
mod tests {
    use std::{
        collections::HashMap,
        net::IpAddr,
        panic::{self, AssertUnwindSafe},
        str::FromStr,
        sync::atomic::{AtomicBool, Ordering},
        time::Duration,
    };

    use crate::{
        events::network_event::{AggregateResults, FlowProperties, InetProtocol, NetworkStats},
        kubernetes::flow_metadata::FlowMetadata,
    };
    use k8s_openapi::{
        api::{
            core::v1::{Container, ContainerPort, ObjectReference, PodSpec, PodStatus},
            discovery::v1::EndpointSlice,
        },
        apimachinery::pkg::apis::meta::v1::OwnerReference,
    };
    use kube::{api::ObjectMeta, core::Status};

    use super::*;
    use super::{KubernetesMetadataCollector, PodInfo};

    static TEST_POD_PORT: i32 = 100;

    #[test]
    fn test_no_data() {
        assert!(true);
    }

    #[test]
    fn test_get_service_name_from_endpoint_slice() {
        let slice = EndpointSlice {
            metadata: kube::api::ObjectMeta {
                namespace: Some("test".to_string()),
                labels: Some(std::collections::BTreeMap::from([(
                    "kubernetes.io/service-name".to_string(),
                    "test-service".to_string(),
                )])),
                ..Default::default()
            },
            ..Default::default()
        };
        let service_name =
            KubernetesMetadataCollector::get_service_name_from_endpoint_slice(&slice);
        assert_eq!(service_name, "test-service");

        // test with owner references
        let slice = EndpointSlice {
            metadata: ObjectMeta {
                namespace: Some("test".to_string()),
                owner_references: Some(vec![OwnerReference {
                    name: "test-service-owner".to_string(),
                    ..Default::default()
                }]),
                ..Default::default()
            },
            ..Default::default()
        };
        let service_name =
            KubernetesMetadataCollector::get_service_name_from_endpoint_slice(&slice);
        assert_eq!(service_name, "test-service-owner");
    }

    fn get_flow(agg_results: AggregateResults) -> FlowMetadata {
        agg_results.flow.kubernetes_metadata.unwrap()
    }

    #[test]
    fn test_setup_watchers_sanity() {
        let result = panic::catch_unwind(AssertUnwindSafe(|| {
            let collector = KubernetesMetadataCollector::new();
            collector.setup_watchers();
        }));

        assert!(
            result.is_ok(),
            "setup_watchers() must not panic under any case"
        );
    }

    fn create_pod_info(name: &str, ns: &str, srv: &str) -> PodInfo {
        PodInfo {
            name: name.to_string(),
            namespace: ns.to_string(),
            service_name: srv.to_string(),
        }
    }

    fn create_agg_results(
        local_port: u16,
        remote_port: u16,
        local_ip: Option<IpAddr>,
        remote_ip: Option<IpAddr>,
    ) -> AggregateResults {
        AggregateResults {
            flow: FlowProperties {
                local_address: local_ip.unwrap_or("255.255.255.255".parse::<IpAddr>().unwrap()),
                remote_address: remote_ip.unwrap_or("255.255.255.254".parse::<IpAddr>().unwrap()),
                local_port,
                remote_port,
                kubernetes_metadata: None,
                protocol: InetProtocol::TCP,
            },
            stats: NetworkStats {
                ..Default::default()
            },
        }
    }

    #[test]
    fn test_enrich_flows() {
        let pod_local = IpAddr::from_str("10.0.0.1").unwrap();
        let pod_remote = IpAddr::from_str("10.0.0.2").unwrap();
        let pod_local_mapped = IpAddr::from_str("::ffff:10.0.0.1").unwrap();
        let pod_remote_mapped = IpAddr::from_str("::ffff:10.0.0.2").unwrap();
        let pod_info_local = create_pod_info("pod-1", "ns-1", "service-1");
        let pod_info_remote = create_pod_info("pod-2", "ns-2", "service-2");
        let pod_info: HashMap<IpAddr, HashMap<i32, PodInfo>> = HashMap::from([
            (pod_local, HashMap::from([(6666, pod_info_local.clone())])),
            (pod_remote, HashMap::from([(6666, pod_info_remote.clone())])),
        ]);
        let mut flows: Vec<AggregateResults> = vec![
            create_agg_results(0, 6666, Some(pod_local), Some(pod_remote)),
            create_agg_results(0, 6666, None, Some(pod_remote)),
            create_agg_results(0, 6666, Some(pod_local_mapped), None),
            create_agg_results(0, 6666, None, Some(pod_remote_mapped)),
        ];

        let mut collector = KubernetesMetadataCollector::new();
        collector.seed_pod_info(pod_info);
        assert_eq!(collector.enrich_flows(&mut flows), 4);
        let local_flow = get_flow(flows[0].clone()).local.unwrap();
        let remote_flow = get_flow(flows[0].clone()).remote.unwrap();
        assert_eq!(local_flow, pod_info_local);
        assert_eq!(remote_flow, pod_info_remote);

        let local_flow_mapped = get_flow(flows[2].clone()).local.unwrap();
        let remote_flow_mapped = get_flow(flows[3].clone()).remote.unwrap();
        assert_eq!(local_flow_mapped, pod_info_local);
        assert_eq!(remote_flow_mapped, pod_info_remote);
    }

    /**
     * Do following verifications:
     * 1. For a client flow, the remote pod is ALWAYS resolved if we have its pod info.
     * 2. For a server flow, the local pod is ALWAYS resolved if we have its pod info.
     * 3. For a client flow, if the local ip IP has a single port registered, local pod can be resolved.
     * 4. For a server flow, if the remote ip IP has a single port registered, remote pod can be resolved.
     * 5. For a client flow, if the local ip IP has multiple ports registered, we cant resolve the local pod
     * 6. For a server flow, if the remote ip IP has multiple ports registered, we cant resolve the remote pod
     */
    #[test]
    fn test_enrich_flows_multi_scenario() {
        let mut collector = KubernetesMetadataCollector::new();
        // Scenario 1: Verify, For a client flow, the remote pod is ALWAYS resolved if we have its pod info.
        let pod_local = IpAddr::from_str("10.0.0.1").unwrap();
        let pod_remote = IpAddr::from_str("10.0.0.2").unwrap();
        let pod_info_local = create_pod_info("p-1", "ns-1", "s-1");
        let pod_info_remote = create_pod_info("p-2", "ns-2", "s-2");
        let polluter_pod_info = create_pod_info("x", "x", "x");
        let pod_info: HashMap<IpAddr, HashMap<i32, PodInfo>> = HashMap::from([(
            pod_remote,
            HashMap::from([
                // register multiple ports under this IP.
                // we should still be able to resolve the 6666 one correctly
                (6666, pod_info_remote.clone()),
                (5555, polluter_pod_info.clone()),
                (4444, polluter_pod_info.clone()),
            ]),
        )]);
        // create a single client flow towards remote pod port 6666
        let mut flows: Vec<AggregateResults> = vec![create_agg_results(
            0,
            6666,
            Some(pod_local),
            Some(pod_remote),
        )];
        collector.seed_pod_info(pod_info);
        assert_eq!(collector.enrich_flows(&mut flows), 1);
        assert_eq!(get_flow(flows[0].clone()).remote.unwrap(), pod_info_remote);

        // Scenario 2: Verify, For a server flow, the local pod is ALWAYS resolved if we have its pod info.
        let pod_info: HashMap<IpAddr, HashMap<i32, PodInfo>> = HashMap::from([(
            pod_local,
            HashMap::from([
                // register multiple ports under this IP.
                // we should still be able to resolve the 1111 one correctly
                (1111, pod_info_local.clone()),
                (2222, polluter_pod_info.clone()),
                (3333, polluter_pod_info.clone()),
            ]),
        )]);
        // create a single client flow towards our (local) pod port 1111
        let mut flows: Vec<AggregateResults> =
            vec![create_agg_results(1111, 0, Some(pod_local), None)];
        collector.seed_pod_info(pod_info);
        assert_eq!(collector.enrich_flows(&mut flows), 1);
        assert_eq!(get_flow(flows[0].clone()).local.unwrap(), pod_info_local);

        // Scenario 3: For a client flow, if the local ip IP has a single port registered, local pod can be resolved.
        let pod_info: HashMap<IpAddr, HashMap<i32, PodInfo>> = HashMap::from([
            (
                pod_local,
                HashMap::from([
                    // register a single port under this IP.
                    // we should still be able to resolve this one correctly in a client flow
                    // because its the only one that could originate the flow
                    (1111, pod_info_local.clone()),
                ]),
            ),
            (
                pod_remote,
                HashMap::from([
                    // register multiple ports under this IP.
                    // we should still be able to resolve the 6666 one correctly
                    (6666, pod_info_remote.clone()),
                    (5555, polluter_pod_info.clone()),
                    (4444, polluter_pod_info.clone()),
                ]),
            ),
        ]);
        // create a single client flow towards remote pod port 6666
        let mut flows: Vec<AggregateResults> = vec![create_agg_results(
            0,
            6666,
            Some(pod_local),
            Some(pod_remote),
        )];
        collector.seed_pod_info(pod_info);
        assert_eq!(collector.enrich_flows(&mut flows), 1);
        assert_eq!(get_flow(flows[0].clone()).local.unwrap(), pod_info_local);
        assert_eq!(get_flow(flows[0].clone()).remote.unwrap(), pod_info_remote);

        // Scenario 4: For a server flow, if the remote ip IP has a single port registered, remote pod can be resolved.
        let pod_info: HashMap<IpAddr, HashMap<i32, PodInfo>> = HashMap::from([
            (
                pod_local,
                HashMap::from([
                    // register multiple ports under this IP.
                    // we should still be able to resolve the 1111 one correctly
                    (1111, pod_info_local.clone()),
                    (2222, polluter_pod_info.clone()),
                    (3333, polluter_pod_info.clone()),
                ]),
            ),
            (
                pod_remote,
                HashMap::from([
                    // register a single port under this IP.
                    // we should still be able to resolve this one correctly in a server flow
                    // because its the only one that could be on the remote end of flow
                    (6666, pod_info_remote.clone()),
                ]),
            ),
        ]);
        let mut flows: Vec<AggregateResults> = vec![create_agg_results(
            1111,
            0,
            Some(pod_local),
            Some(pod_remote),
        )];
        collector.seed_pod_info(pod_info);
        assert_eq!(collector.enrich_flows(&mut flows), 1);
        assert_eq!(get_flow(flows[0].clone()).local.unwrap(), pod_info_local);
        assert_eq!(get_flow(flows[0].clone()).remote.unwrap(), pod_info_remote);

        // Scenario 5: For a client flow, if the local ip IP has multiple ports registered, we cant resolve the local pod
        let pod_info: HashMap<IpAddr, HashMap<i32, PodInfo>> = HashMap::from([
            (
                pod_local,
                HashMap::from([
                    // register multiple ports under this IP.
                    // Since this is a client flow,
                    // there is no way for us to know whether 1111 initiated the connection or 2222 or 3333 etc.
                    // So we shouldnt resolve local pod under this case
                    (1111, pod_info_local.clone()),
                    (2222, polluter_pod_info.clone()),
                    (3333, polluter_pod_info.clone()),
                ]),
            ),
            (
                pod_remote,
                HashMap::from([
                    // register multiple ports under this IP.
                    // we should still be able to resolve the 6666 one correctly
                    (6666, pod_info_remote.clone()),
                    (5555, polluter_pod_info.clone()),
                    (4444, polluter_pod_info.clone()),
                ]),
            ),
        ]);
        collector.seed_pod_info(pod_info);
        let mut flows: Vec<AggregateResults> = vec![create_agg_results(
            0,
            6666,
            Some(pod_local),
            Some(pod_remote),
        )];
        assert_eq!(collector.enrich_flows(&mut flows), 1);
        assert_eq!(get_flow(flows[0].clone()).local, None);
        assert_eq!(get_flow(flows[0].clone()).remote.unwrap(), pod_info_remote);

        // Scenario 6: For a server flow, if the remote ip IP has multiple ports registered, we cant resolve the remote pod
        let mut flows: Vec<AggregateResults> = vec![create_agg_results(
            1111,
            0,
            Some(pod_local),
            Some(pod_remote),
        )];
        assert_eq!(collector.enrich_flows(&mut flows), 1);
        assert_eq!(get_flow(flows[0].clone()).local.unwrap(), pod_info_local);
        assert_eq!(get_flow(flows[0].clone()).remote, None);
    }

    /**
     * Test that when multiple ports belong to the same pod, we can still resolve it.
     * Scenario 7: For a client flow, if local IP has multiple ports but all belong to same pod, resolve local pod.
     * Scenario 8: For a server flow, if remote IP has multiple ports but all belong to same pod, resolve remote pod.
     */
    #[test]
    fn test_enrich_flows_multiple_ports_same_pod() {
        let mut collector = KubernetesMetadataCollector::new();
        let pod_local = IpAddr::from_str("10.0.0.1").unwrap();
        let pod_remote = IpAddr::from_str("10.0.0.2").unwrap();
        let pod_info_local = create_pod_info("p-1", "ns-1", "s-1");
        let pod_info_remote = create_pod_info("p-2", "ns-2", "s-2");

        // Scenario 7: Client flow with multiple ports on local IP, all from same pod
        let pod_info: HashMap<IpAddr, HashMap<i32, PodInfo>> = HashMap::from([
            (
                pod_local,
                HashMap::from([
                    (80, pod_info_local.clone()),
                    (443, pod_info_local.clone()),
                    (8080, pod_info_local.clone()),
                ]),
            ),
            (pod_remote, HashMap::from([(6666, pod_info_remote.clone())])),
        ]);
        let mut flows: Vec<AggregateResults> = vec![create_agg_results(
            0,
            6666,
            Some(pod_local),
            Some(pod_remote),
        )];
        collector.seed_pod_info(pod_info);
        assert_eq!(collector.enrich_flows(&mut flows), 1);
        assert_eq!(get_flow(flows[0].clone()).local.unwrap(), pod_info_local);
        assert_eq!(get_flow(flows[0].clone()).remote.unwrap(), pod_info_remote);

        // Scenario 8: Server flow with multiple ports on remote IP, all from same pod
        let pod_info: HashMap<IpAddr, HashMap<i32, PodInfo>> = HashMap::from([
            (pod_local, HashMap::from([(1111, pod_info_local.clone())])),
            (
                pod_remote,
                HashMap::from([
                    (80, pod_info_remote.clone()),
                    (443, pod_info_remote.clone()),
                    (8080, pod_info_remote.clone()),
                ]),
            ),
        ]);
        let mut flows: Vec<AggregateResults> = vec![create_agg_results(
            1111,
            0,
            Some(pod_local),
            Some(pod_remote),
        )];
        collector.seed_pod_info(pod_info);
        assert_eq!(collector.enrich_flows(&mut flows), 1);
        assert_eq!(get_flow(flows[0].clone()).local.unwrap(), pod_info_local);
        assert_eq!(get_flow(flows[0].clone()).remote.unwrap(), pod_info_remote);
    }

    fn adress_to_podname(address: IpAddr) -> String {
        format!("{}/{}", "pod-1", address.to_string())
    }

    fn create_test_pod(address: IpAddr) -> Pod {
        Pod {
            metadata: ObjectMeta {
                name: Some(adress_to_podname(address)),
                namespace: Some("default".to_string()),
                ..Default::default()
            },
            spec: Some(PodSpec {
                containers: vec![Container {
                    name: "test-container".to_string(),
                    ports: Some(vec![
                        ContainerPort {
                            container_port: TEST_POD_PORT,
                            name: Some("test-port".to_string()),
                            protocol: Some("TCP".to_string()),
                            ..Default::default()
                        },
                        ContainerPort {
                            container_port: TEST_POD_PORT + 1,
                            name: Some("test-port".to_string()),
                            protocol: Some("UDP".to_string()), // to verify that this is ignored
                            ..Default::default()
                        },
                    ]),
                    ..Default::default()
                }],
                ..Default::default()
            }),
            status: Some(PodStatus {
                pod_ip: Some(address.to_string()),
                ..Default::default()
            }),
        }
    }

    fn create_test_slice(address: IpAddr) -> EndpointSlice {
        let mut endpoints = vec![];
        endpoints.push(k8s_openapi::api::discovery::v1::Endpoint {
            addresses: vec![address.to_string()],
            conditions: None,
            hostname: None,
            target_ref: Some(ObjectReference {
                api_version: Some("v1".to_string()),
                kind: Some("pod".to_string()),
                name: Some(adress_to_podname(address)),
                namespace: Some("default".to_string()),
                ..Default::default()
            }),
            node_name: None,
            zone: None,
            hints: None,
            deprecated_topology: None,
        });

        EndpointSlice {
            metadata: ObjectMeta {
                namespace: Some("default".to_string()),
                owner_references: Some(vec![OwnerReference {
                    name: "test-service".to_string(),
                    ..Default::default()
                }]),
                ..Default::default()
            },
            address_type: "IPv4".to_string(),
            endpoints: Some(endpoints),
            ports: Some(vec![
                k8s_openapi::api::discovery::v1::EndpointPort {
                    name: Some("test-port".to_string()),
                    port: Some(TEST_POD_PORT),
                    protocol: Some("TCP".to_string()),
                    app_protocol: None,
                },
                k8s_openapi::api::discovery::v1::EndpointPort {
                    name: Some("test-port2".to_string()),
                    port: Some(TEST_POD_PORT),
                    protocol: Some("UDP".to_string()), // UDP should be disregarded, for now at least
                    app_protocol: None,
                },
                k8s_openapi::api::discovery::v1::EndpointPort {
                    name: Some("test-port2".to_string()),
                    port: Some(TEST_POD_PORT + 1),
                    protocol: Some("UDP".to_string()), // UDP should be disregarded, for now at least
                    app_protocol: None,
                },
            ]),
        }
    }

    #[test]
    fn test_handle_endpoint_slice_event() {
        let collector = KubernetesMetadataCollector::new();
        let adress = IpAddr::from_str("192.168.1.1").unwrap();
        let slice = create_test_slice(adress);

        // add the endpoint
        let event = Ok(Event::Apply(slice.clone()));
        collector.handle_endpoint_slice_event(event);

        // keep these scoped so that they unlock after using, otherwise the next "handle_endpoint_slice will wait for lock forever"
        {
            let pod_info = collector.pod_info_map();
            assert_eq!(
                pod_info.get(&adress).unwrap().get(&TEST_POD_PORT),
                Some(&PodInfo {
                    name: adress_to_podname(adress),
                    namespace: "default".to_string(),
                    service_name: "test-service".to_string(),
                })
            );
        }

        // now delete it
        let event = Ok(Event::Delete(slice));
        collector.handle_endpoint_slice_event(event);

        {
            let pod_info = collector.pod_info_map();
            assert!(!pod_info.contains_key(&adress));
        }

        // and do a final test to see if it is still empty after a no-op event
        collector.handle_endpoint_slice_event(Err(watcher::Error::NoResourceVersion));

        // Verify that the function returns early and doesn't modify the maps
        {
            let pod_info = collector.pod_info_map();
            assert!(pod_info.is_empty());
        }
    }

    #[test]
    fn test_handle_pod_event() {
        let collector = KubernetesMetadataCollector::new();
        let adress = IpAddr::from_str("192.168.1.1").unwrap();
        let pod = create_test_pod(adress);

        // add the endpoint
        let event = Ok(Event::Apply(pod.clone()));
        collector.handle_pod_event(event);
        let pod_info = collector.pod_info_map();
        assert!(!pod_info.is_empty());
        assert!(pod_info.iter().next().unwrap().1.len() == 1); // should only contain 1 port, no UDP
    }

    fn clone_resource_event<K>(event: &Result<Event<K>, Error>) -> Result<Event<K>, Error>
    where
        K: Resource + Clone + DeserializeOwned + Debug + Send + 'static + Metadata<Ty = ObjectMeta>,
    {
        match event {
            Ok(Event::Apply(pod)) => Ok(Event::Apply(pod.clone())),
            Ok(Event::Delete(pod)) => Ok(Event::Delete(pod.clone())),
            Ok(Event::InitApply(pod)) => Ok(Event::InitApply(pod.clone())),
            Ok(Event::Init) => Ok(Event::Init),
            Ok(Event::InitDone) => Ok(Event::InitDone),
            Err(_) => Err(watcher::Error::WatchError(
                Status::failure("1", "2").with_code(404).boxed(),
            )),
        }
    }

    #[test]
    fn test_both_watchers_deadlock_free() {
        let collector = Arc::new(KubernetesMetadataCollector::new());
        let adress = IpAddr::from_str("192.168.1.1").unwrap();
        let adress2 = IpAddr::from_str("192.168.1.2").unwrap();
        let pod = create_test_pod(adress);
        let pod2 = create_test_pod(adress2);
        let slice = create_test_slice(adress);
        let slice2 = create_test_slice(adress2);

        let duration = Duration::from_millis(400);
        let start = Instant::now();
        let is_pod_watcher_finished = Arc::new(AtomicBool::new(false));
        let is_pod_watcher_finished_clone = is_pod_watcher_finished.clone();

        // start pod watcher and run events in a loop rapidly
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let pod_event_vector = vec![
            Ok(Event::Apply(pod.clone())),
            Ok(Event::Delete(pod.clone())),
            Ok(Event::Delete(pod2.clone())),
            Ok(Event::InitApply(pod2.clone())),
            Err(watcher::Error::WatchError(
                Status::failure("1", "2").with_code(404).boxed(),
            )),
            Ok(Event::Delete(pod2.clone())),
            Ok(Event::InitApply(pod.clone())),
            Ok(Event::Apply(pod2.clone())),
            Ok(Event::Init),
            Err(watcher::Error::NoResourceVersion),
        ];
        let w1_pod_info_arc = collector.clone();
        let pod_handle = runtime.spawn(async move {
            while start.elapsed() < duration {
                for pod_event in &pod_event_vector {
                    w1_pod_info_arc.handle_pod_event(clone_resource_event(pod_event));
                }
            }
            is_pod_watcher_finished.store(true, Ordering::SeqCst); // so that we can make sure slice ran after this
        });

        // start endpoint slice watcher and run events in a loop rapidly
        let slice_event_vector = vec![
            Ok(Event::Apply(slice.clone())),
            Ok(Event::Delete(slice.clone())),
            Ok(Event::Delete(slice2.clone())),
            Ok(Event::InitApply(slice2.clone())),
            Err(watcher::Error::WatchError(
                Status::failure("1", "2").with_code(404).boxed(),
            )),
            Ok(Event::Delete(slice2.clone())),
            Ok(Event::InitApply(slice.clone())),
            Ok(Event::Apply(slice2.clone())),
            Ok(Event::Init),
            Err(watcher::Error::NoResourceVersion),
        ];
        let w2_pod_info_arc = collector.clone();
        let slice_handle = runtime.spawn(async move {
            // make sure slices run one last time after pods watcher, otherwise pods watcher can remove & reinsert
            // port entries for TEST_POD_PORT, depending on order of execution. Which would remove namespace & service_name fields from pod_info
            loop {
                let last_run = is_pod_watcher_finished_clone.load(Ordering::SeqCst);
                for slice_event in &slice_event_vector {
                    w2_pod_info_arc.handle_endpoint_slice_event(clone_resource_event(slice_event));
                }
                if last_run {
                    break;
                }
            }
        });

        loop {
            if pod_handle.is_finished() && slice_handle.is_finished() {
                break;
            }
        }
        // now we are sure both concluded. We can check what data remains.
        // we apply items last, so we must verify that they exist
        let pod_info = collector.pod_info_map();
        assert_eq!(pod_info.len(), 2);
        assert_eq!(
            pod_info.get(&adress).unwrap().get(&TEST_POD_PORT),
            Some(&PodInfo {
                name: adress_to_podname(adress),
                namespace: "default".to_string(),
                service_name: "test-service".to_string(),
            })
        );
        assert_eq!(
            pod_info.get(&adress2).unwrap().get(&TEST_POD_PORT),
            Some(&PodInfo {
                name: adress_to_podname(adress2),
                namespace: "default".to_string(),
                service_name: "test-service".to_string(),
            })
        );
    }
}

#[cfg(test)]
mod store_tests {
    use std::{collections::BTreeMap, str::FromStr, time::Duration};

    use crate::events::network_event::{FlowProperties, InetProtocol, NetworkStats};
    use k8s_openapi::{
        api::{
            core::v1::{Container, ContainerPort, ObjectReference, PodIP, PodSpec, PodStatus},
            discovery::v1::{Endpoint, EndpointPort},
        },
        apimachinery::pkg::apis::meta::v1::Time,
        jiff::Timestamp,
    };
    use kube::core::Status;

    use super::*;

    static TEST_POD_PORT: i32 = 100;

    fn ip(s: &str) -> IpAddr {
        IpAddr::from_str(s).unwrap()
    }

    fn info(name: &str, namespace: &str, service: &str) -> PodInfo {
        PodInfo {
            name: name.to_string(),
            namespace: namespace.to_string(),
            service_name: service.to_string(),
        }
    }

    /// A Running pod with TCP `ports` (plus one UDP port, ignored) on `ips`.
    fn pod(namespace: &str, name: &str, uid: &str, ips: &[&str], ports: &[i32]) -> Pod {
        let mut container_ports: Vec<ContainerPort> = ports
            .iter()
            .map(|port| ContainerPort {
                container_port: *port,
                protocol: Some("TCP".to_string()),
                ..Default::default()
            })
            .collect();
        container_ports.push(ContainerPort {
            container_port: 9999,
            protocol: Some("UDP".to_string()),
            ..Default::default()
        });
        Pod {
            metadata: ObjectMeta {
                name: Some(name.to_string()),
                namespace: Some(namespace.to_string()),
                uid: Some(uid.to_string()).filter(|uid| !uid.is_empty()),
                ..Default::default()
            },
            spec: Some(PodSpec {
                containers: vec![Container {
                    name: "c".to_string(),
                    ports: Some(container_ports),
                    ..Default::default()
                }],
                ..Default::default()
            }),
            status: Some(PodStatus {
                phase: Some("Running".to_string()),
                pod_ip: ips.first().map(|ip| ip.to_string()),
                pod_ips: Some(ips.iter().map(|ip| PodIP { ip: ip.to_string() }).collect()),
                ..Default::default()
            }),
        }
    }

    /// `pod`, on the node's network.
    fn host_pod(namespace: &str, name: &str, uid: &str, ips: &[&str], ports: &[i32]) -> Pod {
        let mut pod = pod(namespace, name, uid, ips, ports);
        pod.spec.as_mut().unwrap().host_network = Some(true);
        pod
    }

    /// An EndpointSlice of `service` with TCP `ports` (plus one UDP port, ignored). Each
    /// endpoint is an address and, optionally, the pod (name, uid) it points to.
    fn slice(
        namespace: &str,
        name: &str,
        service: &str,
        ports: &[i32],
        endpoints: &[(&str, Option<(&str, &str)>)],
    ) -> EndpointSlice {
        let mut slice_ports: Vec<EndpointPort> = ports
            .iter()
            .map(|port| EndpointPort {
                port: Some(*port),
                protocol: Some("TCP".to_string()),
                ..Default::default()
            })
            .collect();
        slice_ports.push(EndpointPort {
            port: Some(9999),
            protocol: Some("UDP".to_string()),
            ..Default::default()
        });
        EndpointSlice {
            metadata: ObjectMeta {
                name: Some(name.to_string()),
                namespace: Some(namespace.to_string()),
                labels: Some(BTreeMap::from([(
                    "kubernetes.io/service-name".to_string(),
                    service.to_string(),
                )])),
                ..Default::default()
            },
            address_type: "IPv4".to_string(),
            endpoints: Some(
                endpoints
                    .iter()
                    .map(|(address, target)| Endpoint {
                        addresses: vec![address.to_string()],
                        target_ref: target.map(|(pod, uid)| ObjectReference {
                            kind: Some("Pod".to_string()),
                            name: Some(pod.to_string()),
                            namespace: Some(namespace.to_string()),
                            uid: Some(uid.to_string()).filter(|uid| !uid.is_empty()),
                            ..Default::default()
                        }),
                        ..Default::default()
                    })
                    .collect(),
            ),
            ports: Some(slice_ports),
        }
    }

    fn apply_pod(collector: &KubernetesMetadataCollector, pod: &Pod) {
        collector.handle_pod_event(Ok(Event::Apply(pod.clone())));
    }

    fn delete_pod(collector: &KubernetesMetadataCollector, pod: &Pod) {
        collector.handle_pod_event(Ok(Event::Delete(pod.clone())));
    }

    fn apply_slice(collector: &KubernetesMetadataCollector, slice: &EndpointSlice) {
        collector.handle_endpoint_slice_event(Ok(Event::Apply(slice.clone())));
    }

    /// A collector whose pod store has seen a full list (an empty one), as after startup.
    fn synced_collector() -> KubernetesMetadataCollector {
        let collector = KubernetesMetadataCollector::new();
        collector.handle_pod_event(Ok(Event::Init));
        collector.handle_pod_event(Ok(Event::InitDone));
        collector
    }

    fn flow(local_port: u16, remote_port: u16, local: IpAddr, remote: IpAddr) -> AggregateResults {
        AggregateResults {
            flow: FlowProperties {
                local_address: local,
                remote_address: remote,
                local_port,
                remote_port,
                kubernetes_metadata: None,
                protocol: InetProtocol::TCP,
            },
            stats: NetworkStats {
                ..Default::default()
            },
        }
    }

    const NOWHERE: &str = "255.255.255.255";

    /// (local, remote) pod infos of a client flow from `local` to `remote:port`.
    fn client(
        collector: &KubernetesMetadataCollector,
        local: &str,
        remote: &str,
        port: u16,
    ) -> (Option<PodInfo>, Option<PodInfo>) {
        let mut flows = vec![flow(0, port, ip(local), ip(remote))];
        collector.enrich_flows(&mut flows);
        match flows[0].flow.kubernetes_metadata.clone() {
            Some(metadata) => (metadata.local, metadata.remote),
            None => (None, None),
        }
    }

    /// (local, remote) pod infos of a server flow from `remote` to `local:port`.
    fn server(
        collector: &KubernetesMetadataCollector,
        local: &str,
        port: u16,
        remote: &str,
    ) -> (Option<PodInfo>, Option<PodInfo>) {
        let mut flows = vec![flow(port, 0, ip(local), ip(remote))];
        collector.enrich_flows(&mut flows);
        match flows[0].flow.kubernetes_metadata.clone() {
            Some(metadata) => (metadata.local, metadata.remote),
            None => (None, None),
        }
    }

    fn served_by(
        collector: &KubernetesMetadataCollector,
        address: &str,
        port: u16,
    ) -> Option<PodInfo> {
        client(collector, NOWHERE, address, port).1
    }

    #[test]
    fn test_ip_to_pod_mapping_matches_main_entries() {
        let collector = synced_collector();
        // A pod with no declared ports behind a Service: main held {0: pod, 80: pod+service}.
        apply_pod(&collector, &pod("ns", "web", "u1", &["10.0.0.1"], &[]));
        apply_slice(
            &collector,
            &slice(
                "ns",
                "svc-a",
                "svc",
                &[80],
                &[("10.0.0.1", Some(("web", "u1")))],
            ),
        );
        apply_pod(
            &collector,
            &pod("ns", "other", "u2", &["10.0.0.2"], &[8080]),
        );

        assert_eq!(
            collector.get_ip_to_pod_mapping(&[]),
            HashMap::from([
                (
                    ip("10.0.0.1"),
                    HashSet::from([info("web", "ns", ""), info("web", "ns", "svc")])
                ),
                (ip("10.0.0.2"), HashSet::from([info("other", "ns", "")])),
            ])
        );
        assert_eq!(
            collector.get_ip_to_pod_mapping(&[ip("10.0.0.2"), ip("10.9.9.9")]),
            HashMap::from([(ip("10.0.0.2"), HashSet::from([info("other", "ns", "")]))])
        );
        // The end without a port prefers the entry that carries the Service.
        assert_eq!(
            client(&collector, "10.0.0.1", NOWHERE, 1).0,
            Some(info("web", "ns", "svc"))
        );
    }

    /// The srv-noport repro: a pod that does not declare its Service's targetPort.
    #[test]
    fn test_deleted_pod_without_declared_target_port_is_not_named() {
        let collector = synced_collector();
        let web = pod("ns", "srv-noport", "u1", &["10.0.0.1"], &[]);
        apply_pod(&collector, &web);
        apply_slice(
            &collector,
            &slice(
                "ns",
                "svc-a",
                "svc",
                &[80],
                &[("10.0.0.1", Some(("srv-noport", "u1")))],
            ),
        );
        assert_eq!(
            served_by(&collector, "10.0.0.1", 80),
            Some(info("srv-noport", "ns", "svc"))
        );

        // Only the pod delete arrives; the slice still lists the endpoint.
        delete_pod(&collector, &web);
        assert_eq!(served_by(&collector, "10.0.0.1", 80), None);
        assert_eq!(client(&collector, "10.0.0.1", NOWHERE, 1).0, None);
        assert!(collector.get_ip_to_pod_mapping(&[]).is_empty());
    }

    #[test]
    fn test_endpoint_leaving_slice_is_dropped() {
        let collector = synced_collector();
        apply_pod(&collector, &pod("ns", "web", "u1", &["10.0.0.1"], &[]));
        let with = slice(
            "ns",
            "svc-a",
            "svc",
            &[80],
            &[("10.0.0.1", Some(("web", "u1")))],
        );
        apply_slice(&collector, &with);
        assert!(served_by(&collector, "10.0.0.1", 80).is_some());

        // The last endpoint leaves; the slice's ports become unset too.
        let mut without = with.clone();
        without.endpoints = None;
        without.ports = None;
        apply_slice(&collector, &without);
        // The Service name is gone; the pod-network IP still names its pod.
        assert_eq!(
            served_by(&collector, "10.0.0.1", 80),
            Some(info("web", "ns", ""))
        );
        // The pod itself is still known, without the Service.
        assert_eq!(
            client(&collector, "10.0.0.1", NOWHERE, 1).0,
            Some(info("web", "ns", ""))
        );
    }

    #[test]
    fn test_ip_reused_by_new_pod_before_slice_update() {
        let collector = synced_collector();
        let old = pod("ns", "old", "u1", &["10.0.0.1"], &[]);
        apply_pod(&collector, &old);
        apply_slice(
            &collector,
            &slice(
                "ns",
                "svc-a",
                "svc",
                &[80],
                &[("10.0.0.1", Some(("old", "u1")))],
            ),
        );
        delete_pod(&collector, &old);
        // A new pod, in no Service, gets the IP and declares the port.
        apply_pod(&collector, &pod("ns", "new", "u2", &["10.0.0.1"], &[80]));

        assert_eq!(
            served_by(&collector, "10.0.0.1", 80),
            Some(info("new", "ns", ""))
        );
        // Without a port too: the old pod's slice entry is stale (V6).
        assert_eq!(
            client(&collector, "10.0.0.1", NOWHERE, 1).0,
            Some(info("new", "ns", ""))
        );
        apply_slice(&collector, &slice("ns", "svc-a", "svc", &[80], &[]));
        assert_eq!(
            client(&collector, "10.0.0.1", NOWHERE, 1).0,
            Some(info("new", "ns", ""))
        );
    }

    #[test]
    fn test_recreated_pod_with_same_name_and_new_uid() {
        let collector = synced_collector();
        let old = pod("ns", "db-0", "u1", &["10.0.0.1"], &[5432]);
        apply_pod(&collector, &old);
        apply_slice(
            &collector,
            &slice(
                "ns",
                "db-a",
                "db",
                &[5432],
                &[("10.0.0.1", Some(("db-0", "u1")))],
            ),
        );
        // The StatefulSet recreates db-0 on another IP before the old Delete is seen.
        let new = pod("ns", "db-0", "u2", &["10.0.0.2"], &[5432]);
        apply_pod(&collector, &new);
        assert_eq!(served_by(&collector, "10.0.0.1", 5432), None);
        assert_eq!(
            served_by(&collector, "10.0.0.2", 5432),
            Some(info("db-0", "ns", ""))
        );

        // The late Delete of the old pod keeps the new one.
        delete_pod(&collector, &old);
        assert_eq!(
            served_by(&collector, "10.0.0.2", 5432),
            Some(info("db-0", "ns", ""))
        );

        // The slice moves to the new pod.
        apply_slice(
            &collector,
            &slice(
                "ns",
                "db-a",
                "db",
                &[5432],
                &[("10.0.0.2", Some(("db-0", "u2")))],
            ),
        );
        assert_eq!(
            served_by(&collector, "10.0.0.2", 5432),
            Some(info("db-0", "ns", "db"))
        );
    }

    #[test]
    fn test_statefulset_recreate_late_delete_after_new_pod() {
        // Order: old Apply, new Apply (same name, new uid), then the old pod's Delete.
        let collector = synced_collector();
        let old = pod("ns", "db-0", "u1", &["10.0.0.1"], &[5432]);
        let new = pod("ns", "db-0", "u2", &["10.0.0.2"], &[5432]);
        apply_pod(&collector, &old);
        apply_pod(&collector, &new);
        delete_pod(&collector, &old);
        assert_eq!(served_by(&collector, "10.0.0.1", 5432), None);
        assert_eq!(
            served_by(&collector, "10.0.0.2", 5432),
            Some(info("db-0", "ns", ""))
        );
    }

    #[test]
    fn test_statefulset_recreate_delete_before_new_pod_then_replayed() {
        // Order: old Apply, old Delete, new Apply, then the old Delete again (a replay).
        let collector = synced_collector();
        let old = pod("ns", "db-0", "u1", &["10.0.0.1"], &[5432]);
        let new = pod("ns", "db-0", "u2", &["10.0.0.2"], &[5432]);
        apply_pod(&collector, &old);
        delete_pod(&collector, &old);
        assert_eq!(served_by(&collector, "10.0.0.1", 5432), None);
        apply_pod(&collector, &new);
        delete_pod(&collector, &old);
        assert_eq!(
            served_by(&collector, "10.0.0.2", 5432),
            Some(info("db-0", "ns", ""))
        );
    }

    #[test]
    fn test_delete_without_uid_never_removes_pod_with_uid() {
        let collector = synced_collector();
        let new = pod("ns", "db-0", "u2", &["10.0.0.2"], &[5432]);
        apply_pod(&collector, &new);
        // A Delete that carries no uid cannot tell the deleted pod from this one.
        delete_pod(&collector, &pod("ns", "db-0", "", &["10.0.0.1"], &[5432]));
        assert_eq!(
            served_by(&collector, "10.0.0.2", 5432),
            Some(info("db-0", "ns", ""))
        );

        // Without uids on either side, namespace/name is the identity.
        let bare = pod("ns", "web", "", &["10.0.0.3"], &[80]);
        apply_pod(&collector, &bare);
        delete_pod(&collector, &bare);
        assert_eq!(served_by(&collector, "10.0.0.3", 80), None);
    }

    #[test]
    fn test_target_ref_without_uid_matches_by_name_namespace_and_ip() {
        let collector = synced_collector();
        apply_pod(&collector, &pod("ns", "web", "u1", &["10.0.0.1"], &[]));
        apply_slice(
            &collector,
            &slice(
                "ns",
                "svc-a",
                "svc",
                &[80],
                &[("10.0.0.1", Some(("web", "")))],
            ),
        );
        assert_eq!(
            served_by(&collector, "10.0.0.1", 80),
            Some(info("web", "ns", "svc"))
        );

        // Same name in another namespace (a pod on another IP), or the right pod on another
        // IP: no match.
        apply_pod(&collector, &pod("other", "web", "u9", &["10.0.0.5"], &[]));
        apply_slice(
            &collector,
            &slice(
                "other",
                "svc-b",
                "svc",
                &[81],
                &[("10.0.0.1", Some(("web", "")))],
            ),
        );
        // The claim is rejected; the pod-network IP still names its own pod.
        assert_eq!(
            served_by(&collector, "10.0.0.1", 81),
            Some(info("web", "ns", ""))
        );
        apply_slice(
            &collector,
            &slice(
                "ns",
                "svc-c",
                "svc",
                &[82],
                &[("10.0.0.9", Some(("web", "")))],
            ),
        );
        assert_eq!(served_by(&collector, "10.0.0.9", 82), None);
    }

    #[test]
    fn test_non_uuid_uids_are_compared() {
        let collector = synced_collector();
        apply_pod(
            &collector,
            &pod("ns", "web", "custom-uid-1", &["10.0.0.1"], &[]),
        );
        apply_slice(
            &collector,
            &slice(
                "ns",
                "svc-a",
                "svc",
                &[80],
                &[("10.0.0.1", Some(("web", "custom-uid-1")))],
            ),
        );
        apply_slice(
            &collector,
            &slice(
                "ns",
                "svc-b",
                "svc",
                &[81],
                &[("10.0.0.1", Some(("web", "custom-uid-2")))],
            ),
        );
        assert_eq!(
            served_by(&collector, "10.0.0.1", 80),
            Some(info("web", "ns", "svc"))
        );
        // custom-uid-2 is an incarnation the pod store has not seen: the slice is ahead.
        assert_eq!(
            served_by(&collector, "10.0.0.1", 81),
            Some(info("web", "ns", "svc"))
        );
        // A Delete with another non-UUID uid keeps the pod, and makes that uid's claim stale.
        delete_pod(
            &collector,
            &pod("ns", "web", "custom-uid-2", &["10.0.0.1"], &[]),
        );
        assert_eq!(
            served_by(&collector, "10.0.0.1", 80),
            Some(info("web", "ns", "svc"))
        );
        assert_eq!(
            served_by(&collector, "10.0.0.1", 81),
            Some(info("web", "ns", ""))
        );
        delete_pod(
            &collector,
            &pod("ns", "web", "custom-uid-1", &["10.0.0.1"], &[]),
        );
        assert_eq!(served_by(&collector, "10.0.0.1", 80), None);
    }

    /// Pod and slice for one Service backend, delivered in `order`, through a full list
    /// (`Init`/`InitApply`/`InitDone`) or watch Applies, before or after the pod store syncs.
    fn run_event_order(slice_first: bool, listed: bool, pods_synced_first: bool) {
        let collector = KubernetesMetadataCollector::new();
        let web = pod("ns", "web", "u1", &["10.0.0.1"], &[]);
        let svc = slice(
            "ns",
            "svc-a",
            "svc",
            &[80],
            &[("10.0.0.1", Some(("web", "u1")))],
        );
        if pods_synced_first {
            collector.handle_pod_event(Ok(Event::Init));
            collector.handle_pod_event(Ok(Event::InitDone));
        }
        let pod_events = || {
            if listed && !pods_synced_first {
                vec![Event::Init, Event::InitApply(web.clone()), Event::InitDone]
            } else {
                vec![Event::Apply(web.clone())]
            }
        };
        let slice_events = || {
            if listed {
                vec![Event::Init, Event::InitApply(svc.clone()), Event::InitDone]
            } else {
                vec![Event::Apply(svc.clone())]
            }
        };
        let expected = Some(info("web", "ns", "svc"));
        if slice_first {
            for event in slice_events() {
                collector.handle_endpoint_slice_event(Ok(event));
            }
            for event in pod_events() {
                collector.handle_pod_event(Ok(event));
            }
        } else {
            for event in pod_events() {
                collector.handle_pod_event(Ok(event));
            }
            for event in slice_events() {
                collector.handle_endpoint_slice_event(Ok(event));
            }
        }
        let what = format!(
            "slice_first={slice_first} listed={listed} pods_synced_first={pods_synced_first}"
        );
        assert_eq!(served_by(&collector, "10.0.0.1", 80), expected, "{what}");
        assert_eq!(
            server(&collector, "10.0.0.1", 80, NOWHERE).0,
            expected,
            "{what}"
        );
        assert_eq!(
            client(&collector, "10.0.0.1", NOWHERE, 1).0,
            expected,
            "{what}"
        );
    }

    #[test]
    fn test_event_orders_slice_before_pod() {
        for listed in [false, true] {
            for pods_synced_first in [false, true] {
                run_event_order(true, listed, pods_synced_first);
            }
        }
    }

    #[test]
    fn test_event_orders_pod_before_slice() {
        for listed in [false, true] {
            for pods_synced_first in [false, true] {
                run_event_order(false, listed, pods_synced_first);
            }
        }
    }

    // F1: a node IP is named by IP only when no other pod, portless ones included, shares it.
    #[test]
    fn test_node_ip_not_named_after_the_only_port_declaring_pod() {
        let collector = synced_collector();
        apply_pod(
            &collector,
            &host_pod("ns-a", "web-0", "u1", &["10.1.0.1"], &[]),
        );
        apply_pod(
            &collector,
            &host_pod("ns-a", "api-0", "u2", &["10.1.0.1"], &[8080]),
        );
        apply_pod(
            &collector,
            &host_pod("ns-a", "web-1", "u3", &["10.1.0.1"], &[]),
        );
        assert_eq!(client(&collector, "10.1.0.1", NOWHERE, 1).0, None);
        assert_eq!(server(&collector, "10.1.0.1", 8080, NOWHERE).1, None);
        // By port the declaring pod is still named.
        assert_eq!(
            served_by(&collector, "10.1.0.1", 8080),
            Some(info("api-0", "ns-a", ""))
        );
    }

    // F3: portless hostNetwork pods are listed in the IP mapping.
    #[test]
    fn test_portless_host_network_pods_in_mapping() {
        let collector = synced_collector();
        apply_pod(
            &collector,
            &host_pod("ns-a", "web-0", "u1", &["10.1.0.1"], &[]),
        );
        apply_pod(
            &collector,
            &host_pod("ns-a", "web-1", "u2", &["10.1.0.1"], &[]),
        );
        assert_eq!(
            collector.get_ip_to_pod_mapping(&[ip("10.1.0.1")]),
            HashMap::from([(
                ip("10.1.0.1"),
                HashSet::from([info("web-0", "ns-a", ""), info("web-1", "ns-a", "")])
            )])
        );
    }

    // KB8: same-name hostNetwork pods in two namespaces are two pods.
    #[test]
    fn test_same_name_host_network_pods_in_two_namespaces() {
        let collector = synced_collector();
        apply_pod(
            &collector,
            &host_pod("ns-a", "web-0", "u1", &["10.1.0.1"], &[80]),
        );
        apply_pod(
            &collector,
            &host_pod("ns-b", "web-0", "u2", &["10.1.0.1"], &[81]),
        );
        assert_eq!(client(&collector, "10.1.0.1", NOWHERE, 1).0, None);
        assert_eq!(
            served_by(&collector, "10.1.0.1", 81),
            Some(info("web-0", "ns-b", ""))
        );
    }

    // F4: a terminating dual-stack pod loses its secondary IP to the pod that got it later.
    #[test]
    fn test_terminating_dual_stack_pod_loses_reused_secondary_ip() {
        let collector = synced_collector();
        let mut old = pod("ns-b", "web-0", "u1", &["10.0.0.2", "fd00::2"], &[80]);
        apply_pod(&collector, &old);
        old.metadata.deletion_timestamp = Some(Time(Timestamp::UNIX_EPOCH));
        apply_pod(&collector, &old);
        apply_pod(
            &collector,
            &pod("ns-a", "api-0", "u2", &["10.0.0.4", "fd00::2"], &[8080]),
        );
        assert_eq!(
            served_by(&collector, "fd00::2", 80),
            Some(info("api-0", "ns-a", ""))
        );
        assert_eq!(
            client(&collector, "fd00::2", NOWHERE, 1).0,
            Some(info("api-0", "ns-a", ""))
        );
        // Its primary IP is still its own.
        assert_eq!(
            served_by(&collector, "10.0.0.2", 80),
            Some(info("web-0", "ns-b", ""))
        );
        // An update of the old pod does not take the IP back, nor does the new pod leaving.
        apply_pod(&collector, &old);
        assert_eq!(
            served_by(&collector, "fd00::2", 80),
            Some(info("api-0", "ns-a", ""))
        );
        delete_pod(&collector, &pod("ns-a", "api-0", "u2", &[], &[]));
        assert_eq!(served_by(&collector, "fd00::2", 80), None);
    }

    // F5 / G1: a pod-network IP names its pod on any port (undeclared, mesh redirect ports).
    #[test]
    fn test_pod_network_ip_names_its_pod_on_any_port() {
        let collector = synced_collector();
        apply_pod(&collector, &pod("ns-a", "api-0", "u1", &["10.0.0.1"], &[]));
        let with = slice(
            "ns-a",
            "web-a",
            "web",
            &[8080],
            &[("10.0.0.1", Some(("api-0", "u1")))],
        );
        apply_slice(&collector, &with);
        assert_eq!(
            served_by(&collector, "10.0.0.1", 8080),
            Some(info("api-0", "ns-a", "web"))
        );
        for port in [15006, 15008] {
            assert_eq!(
                served_by(&collector, "10.0.0.1", port),
                Some(info("api-0", "ns-a", ""))
            );
        }
        // The slice drops it; the pod still runs.
        apply_slice(&collector, &slice("ns-a", "web-a", "web", &[8080], &[]));
        assert_eq!(
            served_by(&collector, "10.0.0.1", 8080),
            Some(info("api-0", "ns-a", ""))
        );
    }

    // F6: an old pod's late Added after the new pod's slice does not name the old pod.
    #[test]
    fn test_late_added_of_old_pod_after_new_pods_slice() {
        let collector = synced_collector();
        // The slice stream is ahead: the IP's new pod is listed, its pod event not seen yet.
        apply_slice(
            &collector,
            &slice(
                "ns-a",
                "web-a",
                "web",
                &[80],
                &[("fd00::1", Some(("web-1", "u2")))],
            ),
        );
        // The pod stream is behind: the old pod's Added arrives now.
        apply_pod(&collector, &pod("ns-a", "web-0", "u1", &["fd00::1"], &[80]));
        assert_eq!(
            served_by(&collector, "fd00::1", 80),
            Some(info("web-1", "ns-a", "web"))
        );
        assert_eq!(served_by(&collector, "fd00::1", 9090), None);
        assert_eq!(
            client(&collector, "fd00::1", NOWHERE, 1).0,
            Some(info("web-1", "ns-a", "web"))
        );
        assert_eq!(
            collector.get_ip_to_pod_mapping(&[ip("fd00::1")]),
            HashMap::from([(ip("fd00::1"), HashSet::from([info("web-1", "ns-a", "web")]))])
        );
    }

    // F2 variant / F11: a recreated pod (same name and IP); the old incarnation's Added arrives
    // after the new slice. The slice is ahead of the pod store: name and Service stay.
    #[test]
    fn test_old_incarnation_added_after_new_slice() {
        let collector = synced_collector();
        apply_slice(
            &collector,
            &slice(
                "ns-a",
                "web-a",
                "web",
                &[80],
                &[("10.0.0.1", Some(("api-0", "u2")))],
            ),
        );
        apply_pod(
            &collector,
            &pod("ns-a", "api-0", "u1", &["10.0.0.1"], &[80]),
        );
        assert_eq!(
            served_by(&collector, "10.0.0.1", 80),
            Some(info("api-0", "ns-a", "web"))
        );
        apply_pod(&collector, &pod("ns-a", "api-0", "u2", &["10.0.0.1"], &[]));
        assert_eq!(
            served_by(&collector, "10.0.0.1", 80),
            Some(info("api-0", "ns-a", "web"))
        );
    }

    // F9: two recreated hostNetwork pods listed by a slice; the pod stream still has a stale
    // Pending record of one of them. The node IP is shared: no pod is named, only the
    // namespace and Service they all share (V2 ruling).
    #[test]
    fn test_slice_ahead_of_stale_pending_record_on_node_ip() {
        let collector = synced_collector();
        apply_slice(
            &collector,
            &slice(
                "ns-a",
                "web-a",
                "web",
                &[80],
                &[
                    ("10.1.0.1", Some(("web-1", "u3"))),
                    ("10.1.0.1", Some(("web-0", "u2"))),
                ],
            ),
        );
        apply_pod(
            &collector,
            &host_pod("ns-a", "web-0", "u2", &["10.1.0.1"], &[]),
        );
        // The old, Pending incarnation of web-1 (no IP) arrives late.
        apply_pod(&collector, &pod("ns-a", "web-1", "u1", &[], &[]));
        let web = Some(info("", "ns-a", "web"));
        assert_eq!(client(&collector, "10.1.0.1", NOWHERE, 1).0, web);
        assert_eq!(served_by(&collector, "10.1.0.1", 80), web);
        // The new incarnation arrives: still two pods on the node IP.
        apply_pod(
            &collector,
            &host_pod("ns-a", "web-1", "u3", &["10.1.0.1"], &[]),
        );
        assert_eq!(client(&collector, "10.1.0.1", NOWHERE, 1).0, web);
        assert_eq!(served_by(&collector, "10.1.0.1", 80), web);
    }

    // F10: a slice gives a pod-network IP to a recreated pod the store holds only as an old
    // Pending record, while a terminating pod still has the IP in the store.
    #[test]
    fn test_slice_ahead_names_new_pod_not_terminating_one() {
        let collector = synced_collector();
        let mut api = pod("ns-a", "api-0", "u1", &["10.0.0.1"], &[]);
        apply_slice(
            &collector,
            &slice(
                "ns-a",
                "web-a",
                "web",
                &[80],
                &[("10.0.0.1", Some(("web-0", "u3")))],
            ),
        );
        apply_pod(&collector, &api);
        api.metadata.deletion_timestamp = Some(Time(Timestamp::UNIX_EPOCH));
        apply_pod(&collector, &api);
        apply_pod(&collector, &pod("ns-a", "web-0", "u2", &[], &[]));
        assert_eq!(
            served_by(&collector, "10.0.0.1", 80),
            Some(info("web-0", "ns-a", "web"))
        );
        assert_eq!(served_by(&collector, "10.0.0.1", 9090), None);
        assert_eq!(
            client(&collector, "10.0.0.1", NOWHERE, 1).0,
            Some(info("web-0", "ns-a", "web"))
        );
    }

    // V1: two selector-less Services list the same ip:port without a targetRef: the latest
    // slice wins, as the last writer did in main.
    #[test]
    fn test_user_managed_endpoints_on_one_ip_port() {
        let collector = synced_collector();
        apply_slice(
            &collector,
            &slice("ns-b", "ext-b", "ext", &[80], &[("10.0.0.2", None)]),
        );
        apply_slice(
            &collector,
            &slice("ns-a", "ext-a", "ext", &[80], &[("10.0.0.2", None)]),
        );
        assert_eq!(
            served_by(&collector, "10.0.0.2", 80),
            Some(info("", "ns-a", "ext"))
        );
        // Without a port, two Services in two namespaces cannot be told apart.
        assert_eq!(client(&collector, "10.0.0.2", NOWHERE, 1).0, None);
        // The IP mapping lists both.
        assert_eq!(
            collector.get_ip_to_pod_mapping(&[ip("10.0.0.2")]),
            HashMap::from([(
                ip("10.0.0.2"),
                HashSet::from([info("", "ns-a", "ext"), info("", "ns-b", "ext")])
            )])
        );
    }

    /// The pod watch has a gap: api-0 (u1) is created and deleted, and api-0 (u2) created,
    /// while it is down; the relist shows only u2, whose Delete then arrives. A slice listing
    /// u1, which the pod stream never delivered, arrives last.
    fn relist_gap_then_slice_for_undelivered_uid() -> KubernetesMetadataCollector {
        // resourceVersions: slice listing u1 written at 2 (delivered late), u1 deleted and u2
        // created during the gap, relist at 5, u2 deleted at 6.
        let collector = synced_collector();
        let u2 = with_rv(pod("ns-a", "api-0", "u2", &["10.0.0.1"], &[]), 5);
        for event in [Event::Init, Event::InitApply(u2.clone()), Event::InitDone] {
            collector.handle_pod_event(Ok(event));
        }
        delete_pod(&collector, &with_rv(u2, 6));
        apply_slice(
            &collector,
            &with_rv(
                slice(
                    "ns-a",
                    "web-a",
                    "web",
                    &[80],
                    &[("10.0.0.1", Some(("api-0", "u1")))],
                ),
                2,
            ),
        );
        collector
    }

    fn with_rv<K: k8s_openapi::Metadata<Ty = ObjectMeta>>(mut object: K, rv: u64) -> K {
        object.metadata_mut().resource_version = Some(rv.to_string());
        object
    }

    // A slice written after the relist lists a pod the pod stream has not delivered yet: it
    // is newer than the list, so valid.
    #[test]
    fn test_unseen_uid_in_slice_newer_than_relist_is_valid() {
        let collector = synced_collector();
        for event in [Event::Init, Event::InitDone] {
            collector.handle_pod_event(Ok(event));
        }
        collector.handle_pod_event(Ok(Event::Apply(with_rv(
            pod("ns-a", "other", "u8", &["10.0.0.9"], &[]),
            5,
        ))));
        for event in [Event::Init, Event::InitDone] {
            collector.handle_pod_event(Ok(event));
        }
        apply_slice(
            &collector,
            &with_rv(
                slice(
                    "ns-a",
                    "web-a",
                    "web",
                    &[80],
                    &[("10.0.0.1", Some(("web-0", "u1")))],
                ),
                7,
            ),
        );
        assert_eq!(
            served_by(&collector, "10.0.0.1", 80),
            Some(info("web-0", "ns-a", "web"))
        );
        assert_eq!(
            client(&collector, "10.0.0.1", NOWHERE, 1).0,
            Some(info("web-0", "ns-a", "web"))
        );
    }

    // F12: a slice lists a pod never delivered; the pod is deleted during a gap and a relist
    // follows: the slice (older than the relist) names no pod.
    #[test]
    fn test_undelivered_pod_deleted_in_gap_names_no_pod() {
        let collector = synced_collector();
        apply_slice(
            &collector,
            &with_rv(
                slice(
                    "ns-a",
                    "web-a",
                    "web",
                    &[80],
                    &[("10.0.0.1", Some(("web-0", "u1")))],
                ),
                2,
            ),
        );
        assert_eq!(
            served_by(&collector, "10.0.0.1", 80),
            Some(info("web-0", "ns-a", "web"))
        );
        let sentinel = with_rv(pod("zz", "s", "u0", &["10.9.0.1"], &[]), 4);
        for event in [Event::Init, Event::InitApply(sentinel), Event::InitDone] {
            collector.handle_pod_event(Ok(event));
        }
        assert_eq!(served_by(&collector, "10.0.0.1", 80), None);
        assert_eq!(client(&collector, "10.0.0.1", NOWHERE, 1).0, None);
        assert!(collector
            .get_ip_to_pod_mapping(&[ip("10.0.0.1")])
            .is_empty());
    }

    // Q1, strict ruling: after a relist, a uid the pod stream never delivered names no pod.
    #[test]
    fn test_undelivered_uid_after_relist_names_no_pod() {
        let collector = relist_gap_then_slice_for_undelivered_uid();
        assert_eq!(served_by(&collector, "10.0.0.1", 80), None);
        assert_eq!(client(&collector, "10.0.0.1", NOWHERE, 1).0, None);
        assert!(collector
            .get_ip_to_pod_mapping(&[ip("10.0.0.1")])
            .is_empty());

        // Its Service is not given to another pod on the IP either: that pod, which got the
        // IP since, is named without it (V5).
        apply_pod(
            &collector,
            &pod("ns-b", "other", "u9", &["10.0.0.1"], &[80]),
        );
        let other = Some(info("other", "ns-b", ""));
        assert_eq!(served_by(&collector, "10.0.0.1", 80), other);
        assert_eq!(client(&collector, "10.0.0.1", NOWHERE, 1).0, other);

        // Once the uid shows up on the pod stream it is named.
        apply_pod(&collector, &pod("ns-a", "api-0", "u1", &["10.0.0.1"], &[]));
        assert_eq!(
            served_by(&collector, "10.0.0.1", 80),
            Some(info("api-0", "ns-a", "web"))
        );
    }

    #[test]
    fn test_undelivered_uid_after_relist_until_slice_updates() {
        let collector = relist_gap_then_slice_for_undelivered_uid();
        apply_pod(&collector, &pod("ns-b", "other", "u9", &["10.0.0.1"], &[]));
        assert_eq!(
            served_by(&collector, "10.0.0.1", 80),
            Some(info("other", "ns-b", ""))
        );
        apply_slice(&collector, &slice("ns-a", "web-a", "web", &[80], &[]));
        assert_eq!(
            served_by(&collector, "10.0.0.1", 80),
            Some(info("other", "ns-b", ""))
        );
    }

    // Without a relist, the same slice is ahead of the pod store and names its pod.
    #[test]
    fn test_undelivered_uid_without_relist_is_newer() {
        let collector = synced_collector();
        let u2 = pod("ns-a", "api-0", "u2", &["10.0.0.1"], &[]);
        apply_pod(&collector, &u2);
        delete_pod(&collector, &u2);
        apply_slice(
            &collector,
            &slice(
                "ns-a",
                "web-a",
                "web",
                &[80],
                &[("10.0.0.1", Some(("api-0", "u3")))],
            ),
        );
        assert_eq!(
            served_by(&collector, "10.0.0.1", 80),
            Some(info("api-0", "ns-a", "web"))
        );
        assert_eq!(
            client(&collector, "10.0.0.1", NOWHERE, 1).0,
            Some(info("api-0", "ns-a", "web"))
        );
    }

    // FINDINGS-b230439 relist-gap hunt: as F12, but the relist is empty, so no pod
    // resourceVersion bounds it: the slice applied before the list started does.
    #[test]
    fn test_undelivered_pod_deleted_in_gap_empty_relist_names_no_pod() {
        let collector = synced_collector();
        apply_slice(
            &collector,
            &with_rv(
                slice(
                    "ns-a",
                    "web-a",
                    "web",
                    &[80],
                    &[("10.0.0.1", Some(("web-0", "u1")))],
                ),
                2,
            ),
        );
        for event in [Event::Init, Event::InitDone] {
            collector.handle_pod_event(Ok(event));
        }
        assert_eq!(served_by(&collector, "10.0.0.1", 80), None);
        assert_eq!(client(&collector, "10.0.0.1", NOWHERE, 1).0, None);
        assert!(collector
            .get_ip_to_pod_mapping(&[ip("10.0.0.1")])
            .is_empty());

        // A slice written after that list may name a pod created since: valid.
        apply_slice(
            &collector,
            &with_rv(
                slice(
                    "ns-a",
                    "web-a",
                    "web",
                    &[80],
                    &[("10.0.0.1", Some(("web-1", "u2")))],
                ),
                3,
            ),
        );
        assert_eq!(
            served_by(&collector, "10.0.0.1", 80),
            Some(info("web-1", "ns-a", "web"))
        );
    }

    // F14 and the local Reused hunt: api-0 finished on 10.0.0.1; web-0, deleted once while
    // Pending (never had the IP), is recreated there and a slice lists it without a uid before
    // the pod stream delivers it. The claim is not the deleted incarnation's: web-0 is named,
    // and api-0 is not listed through its old slice.
    #[test]
    fn test_uidless_claim_not_matched_to_deleted_incarnation_without_the_ip() {
        let collector = synced_collector();
        let api = pod("ns-a", "api-0", "u1", &["10.0.0.1"], &[]);
        apply_pod(&collector, &api);
        apply_slice(
            &collector,
            &slice(
                "ns-a",
                "web-a",
                "web",
                &[80],
                &[("10.0.0.1", Some(("api-0", "u1")))],
            ),
        );
        let web = pod("ns-a", "web-0", "u2", &[], &[]);
        apply_pod(&collector, &web);
        delete_pod(&collector, &web);
        let mut finished = api.clone();
        finished.status.get_or_insert_default().phase = Some("Succeeded".into());
        apply_pod(&collector, &finished);
        apply_slice(
            &collector,
            &slice(
                "ns-a",
                "api-a",
                "api",
                &[80],
                &[("10.0.0.1", Some(("web-0", "")))],
            ),
        );
        let web_api = Some(info("web-0", "ns-a", "api"));
        assert_eq!(served_by(&collector, "10.0.0.1", 80), web_api);
        assert_eq!(client(&collector, "10.0.0.1", NOWHERE, 1).0, web_api);
        assert_eq!(
            collector.get_ip_to_pod_mapping(&[ip("10.0.0.1")]),
            HashMap::from([(
                ip("10.0.0.1"),
                HashSet::from([info("web-0", "ns-a", "api")])
            )])
        );

        // web-0 arrives on the pod stream with the IP: it is still named.
        apply_pod(&collector, &pod("ns-a", "web-0", "u3", &["10.0.0.1"], &[]));
        assert_eq!(
            served_by(&collector, "10.0.0.1", 80),
            Some(info("web-0", "ns-a", "api"))
        );
    }

    fn two_on_node_ip(namespaces: [&str; 2], pods_first: bool) -> KubernetesMetadataCollector {
        let collector = synced_collector();
        let pods = [
            host_pod(namespaces[0], "web-0", "u1", &["10.1.0.1"], &[]),
            host_pod(namespaces[1], "web-1", "u2", &["10.1.0.1"], &[]),
        ];
        let slices: Vec<EndpointSlice> = if namespaces[0] == namespaces[1] {
            vec![slice(
                namespaces[0],
                "web-a",
                "web",
                &[80],
                &[
                    ("10.1.0.1", Some(("web-0", "u1"))),
                    ("10.1.0.1", Some(("web-1", "u2"))),
                ],
            )]
        } else {
            vec![
                slice(
                    namespaces[0],
                    "web-a",
                    "web",
                    &[80],
                    &[("10.1.0.1", Some(("web-0", "u1")))],
                ),
                slice(
                    namespaces[1],
                    "web-a",
                    "web",
                    &[80],
                    &[("10.1.0.1", Some(("web-1", "u2")))],
                ),
            ]
        };
        if pods_first {
            pods.iter().for_each(|pod| apply_pod(&collector, pod));
            slices
                .iter()
                .for_each(|slice| apply_slice(&collector, slice));
        } else {
            slices
                .iter()
                .for_each(|slice| apply_slice(&collector, slice));
            pods.iter().for_each(|pod| apply_pod(&collector, pod));
        }
        collector
    }

    // V2 ruling: two hostNetwork pods listed on one ip:port; neither is named, the namespace
    // and Service they share are; before the pods arrive too.
    #[test]
    fn test_two_pods_on_one_ip_port_name_only_shared_service() {
        for pods_first in [true, false] {
            let collector = two_on_node_ip(["ns-a", "ns-a"], pods_first);
            let web = Some(info("", "ns-a", "web"));
            assert_eq!(served_by(&collector, "10.1.0.1", 80), web);
            assert_eq!(client(&collector, "10.1.0.1", NOWHERE, 1).0, web);
        }
        let collector = synced_collector();
        apply_slice(
            &collector,
            &slice(
                "ns-a",
                "web-a",
                "web",
                &[80],
                &[
                    ("10.1.0.1", Some(("web-0", "u1"))),
                    ("10.1.0.1", Some(("web-1", "u2"))),
                ],
            ),
        );
        let web = Some(info("", "ns-a", "web"));
        assert_eq!(served_by(&collector, "10.1.0.1", 80), web);
        assert_eq!(client(&collector, "10.1.0.1", NOWHERE, 1).0, web);
    }

    // One of the pods is also behind a second Service on that port: the Service both are
    // behind is the certain part.
    #[test]
    fn test_two_pods_on_one_ip_port_name_the_service_common_to_both() {
        let collector = two_on_node_ip(["ns-a", "ns-a"], true);
        apply_slice(
            &collector,
            &slice(
                "ns-a",
                "api-a",
                "api",
                &[80],
                &[("10.1.0.1", Some(("web-0", "u1")))],
            ),
        );
        let web = Some(info("", "ns-a", "web"));
        assert_eq!(served_by(&collector, "10.1.0.1", 80), web);
        assert_eq!(client(&collector, "10.1.0.1", NOWHERE, 1).0, web);
    }

    // Same, but the pods are in two namespaces (KB8 shape): nothing is certain.
    #[test]
    fn test_two_pods_on_one_ip_port_in_two_namespaces_name_nothing() {
        for pods_first in [true, false] {
            let collector = two_on_node_ip(["ns-a", "ns-b"], pods_first);
            assert_eq!(served_by(&collector, "10.1.0.1", 80), None);
            assert_eq!(client(&collector, "10.1.0.1", NOWHERE, 1).0, None);
        }
    }

    // F13: web-1 was deleted while Pending (it never had the node IP); web-0 and a new web-1
    // run hostNetwork there, listed by a slice without uids before the pods arrive. The stale
    // web-1 events do not make web-0 the one pod.
    #[test]
    fn test_uidless_claims_on_node_ip_after_stale_delete() {
        let collector = synced_collector();
        apply_slice(
            &collector,
            &slice(
                "ns-a",
                "web-a",
                "web",
                &[80],
                &[
                    ("10.1.0.1", Some(("web-1", ""))),
                    ("10.1.0.1", Some(("web-0", ""))),
                ],
            ),
        );
        let stale = pod("ns-a", "web-1", "u1", &[], &[]);
        apply_pod(&collector, &stale);
        delete_pod(&collector, &stale);
        let web = Some(info("", "ns-a", "web"));
        assert_eq!(client(&collector, "10.1.0.1", NOWHERE, 1).0, web);
        assert_eq!(served_by(&collector, "10.1.0.1", 80), web);
    }

    // V4: a user-managed endpoint on a pod's IP names a Service, not a pod: it does not block
    // naming the pod, by IP or on a port both list.
    #[test]
    fn test_user_managed_endpoint_does_not_block_pod() {
        let collector = synced_collector();
        apply_slice(
            &collector,
            &slice("ns-a", "ext-a", "ext", &[80, 8080], &[("10.0.0.1", None)]),
        );
        apply_slice(
            &collector,
            &slice(
                "ns-a",
                "web-a",
                "web",
                &[8080],
                &[("10.0.0.1", Some(("web-0", "u1")))],
            ),
        );
        let web = Some(info("web-0", "ns-a", "web"));
        assert_eq!(served_by(&collector, "10.0.0.1", 8080), web);
        apply_pod(&collector, &pod("ns-a", "web-0", "u1", &["10.0.0.1"], &[]));
        assert_eq!(served_by(&collector, "10.0.0.1", 8080), web);
        assert_eq!(client(&collector, "10.0.0.1", NOWHERE, 1).0, web);
        // Alone on its port, the user-managed endpoint is used as main does.
        assert_eq!(
            served_by(&collector, "10.0.0.1", 80),
            Some(info("", "ns-a", "ext"))
        );
    }

    // V5: a slice older than the gap relist lists a uid deleted in the gap; the relist has
    // the name's new incarnation on the IP. That pod is named (without the old claim's
    // Service), and kept in the IP mapping.
    #[test]
    fn test_gap_claim_does_not_hide_listed_owner() {
        let collector = synced_collector();
        let u2 = with_rv(pod("ns-a", "web-0", "u2", &["10.0.0.1"], &[]), 5);
        for event in [Event::Init, Event::InitApply(u2), Event::InitDone] {
            collector.handle_pod_event(Ok(event));
        }
        apply_slice(
            &collector,
            &with_rv(
                slice(
                    "ns-a",
                    "web-a",
                    "web",
                    &[80],
                    &[("10.0.0.1", Some(("web-0", "u1")))],
                ),
                2,
            ),
        );
        let bare = Some(info("web-0", "ns-a", ""));
        assert_eq!(client(&collector, "10.0.0.1", NOWHERE, 1).0, bare);
        assert_eq!(served_by(&collector, "10.0.0.1", 80), bare);
        assert_eq!(
            collector.get_ip_to_pod_mapping(&[ip("10.0.0.1")]),
            HashMap::from([(ip("10.0.0.1"), HashSet::from([info("web-0", "ns-a", "")]))])
        );
    }

    // F15: a slice without uids lists api-0 at 10.0.0.2; api-0 is deleted and recreated
    // there before the slice update. The slice predates the new incarnation: its Service
    // is not given to it.
    #[test]
    fn test_uidless_claim_older_than_incarnation_is_stale() {
        let collector = synced_collector();
        let old = with_rv(pod("ns-b", "api-0", "u1", &["10.0.0.2"], &[]), 1);
        apply_pod(&collector, &old);
        apply_slice(
            &collector,
            &with_rv(
                slice(
                    "ns-b",
                    "web-a",
                    "web",
                    &[80],
                    &[("10.0.0.2", Some(("api-0", "")))],
                ),
                2,
            ),
        );
        delete_pod(&collector, &with_rv(old, 3));
        apply_pod(
            &collector,
            &with_rv(pod("ns-b", "api-0", "u2", &["10.0.0.2"], &[]), 4),
        );
        let bare = Some(info("api-0", "ns-b", ""));
        assert_eq!(served_by(&collector, "10.0.0.2", 80), bare);
        assert_eq!(client(&collector, "10.0.0.2", NOWHERE, 1).0, bare);

        // The slice is rewritten for the new incarnation: its Service is back.
        apply_slice(
            &collector,
            &with_rv(
                slice(
                    "ns-b",
                    "web-a",
                    "web",
                    &[80],
                    &[("10.0.0.2", Some(("api-0", "")))],
                ),
                5,
            ),
        );
        assert_eq!(
            served_by(&collector, "10.0.0.2", 80),
            Some(info("api-0", "ns-b", "web"))
        );
    }

    // F16: hostNetwork web-0 declares 80; a Service lists hostNetwork web-1 (another
    // namespace) on 80 of the same node IP. Two candidates that share nothing: no answer.
    #[test]
    fn test_declared_host_port_and_slice_pod_on_one_port_name_nothing() {
        let collector = synced_collector();
        apply_pod(
            &collector,
            &host_pod("ns-a", "web-0", "u1", &["10.1.0.1"], &[80]),
        );
        apply_pod(
            &collector,
            &host_pod("ns-b", "web-1", "u2", &["10.1.0.1"], &[8080]),
        );
        apply_slice(
            &collector,
            &slice(
                "ns-b",
                "web-a",
                "web",
                &[80],
                &[("10.1.0.1", Some(("web-1", "u2")))],
            ),
        );
        assert_eq!(served_by(&collector, "10.1.0.1", 80), None);
        assert_eq!(
            served_by(&collector, "10.1.0.1", 8080),
            Some(info("web-1", "ns-b", ""))
        );
    }

    // random/1698: a late Delete without uid of an earlier web-0 (it leaves the stored web-0
    // in place) does not make a slice without uids that lists the stored one stale.
    #[test]
    fn test_late_uidless_delete_keeps_service_of_survivor() {
        let collector = synced_collector();
        apply_pod(
            &collector,
            &with_rv(pod("ns-a", "web-0", "u2", &["10.0.0.2"], &[]), 5),
        );
        apply_slice(
            &collector,
            &with_rv(
                slice(
                    "ns-a",
                    "web-1",
                    "web",
                    &[80],
                    &[("10.0.0.2", Some(("web-0", "")))],
                ),
                6,
            ),
        );
        let mut late = with_rv(pod("ns-a", "web-0", "", &["fd00::1"], &[]), 9);
        late.metadata.uid = None;
        delete_pod(&collector, &late);
        let web = Some(info("web-0", "ns-a", "web"));
        assert_eq!(served_by(&collector, "10.0.0.2", 80), web);
        assert_eq!(client(&collector, "10.0.0.2", NOWHERE, 1).0, web);
    }

    // M2: ns-b/web-1 terminates at 10.0.0.3; ns-a/web-1 gets the IP and is deleted. The
    // terminating pod released the IP for good: an update of it does not take it back.
    #[test]
    fn test_pod_that_lost_its_ip_does_not_get_it_back() {
        let collector = synced_collector();
        let mut old = pod("ns-b", "web-1", "u1", &["10.0.0.3"], &[]);
        apply_pod(&collector, &old);
        old.metadata.deletion_timestamp = Some(Time(Timestamp::UNIX_EPOCH));
        apply_pod(&collector, &old);
        let new = pod("ns-a", "web-1", "u2", &["10.0.0.3"], &[]);
        apply_pod(&collector, &new);
        assert_eq!(
            served_by(&collector, "10.0.0.3", 80),
            Some(info("web-1", "ns-a", ""))
        );
        delete_pod(&collector, &new);
        apply_pod(&collector, &old);
        assert_eq!(served_by(&collector, "10.0.0.3", 80), None);
        assert_eq!(client(&collector, "10.0.0.3", NOWHERE, 1).0, None);
        assert!(collector
            .get_ip_to_pod_mapping(&[ip("10.0.0.3")])
            .is_empty());
    }

    // A relist shows two pods on one pod-network IP, the terminating one listed last: the one
    // not terminating got it after, and holds it.
    #[test]
    fn test_listed_pod_not_terminating_holds_ip_over_terminating_one() {
        let collector = synced_collector();
        let mut old = pod("ns-b", "web-1", "u1", &["10.0.0.3"], &[]);
        old.metadata.deletion_timestamp = Some(Time(Timestamp::UNIX_EPOCH));
        let new = pod("ns-a", "web-1", "u2", &["10.0.0.3"], &[]);
        for event in [
            Event::Init,
            Event::InitApply(new),
            Event::InitApply(old),
            Event::InitDone,
        ] {
            collector.handle_pod_event(Ok(event));
        }
        assert_eq!(
            served_by(&collector, "10.0.0.3", 80),
            Some(info("web-1", "ns-a", ""))
        );
    }

    // Watch-failures hunt: web-0 is recreated during a pod watch gap and the store has the
    // new incarnation at 10.0.0.2; a slice older than it lists an earlier incarnation at
    // 10.0.0.1. That incarnation is gone: 10.0.0.1 names nobody.
    #[test]
    fn test_slice_older_than_stored_incarnation_lists_a_gone_one() {
        let collector = synced_collector();
        for event in [Event::Init, Event::InitDone] {
            collector.handle_pod_event(Ok(event));
        }
        apply_pod(
            &collector,
            &with_rv(pod("ns-a", "web-0", "u3", &["10.0.0.2"], &[]), 9),
        );
        apply_slice(
            &collector,
            &with_rv(
                slice(
                    "ns-a",
                    "web-a",
                    "web",
                    &[80],
                    &[("10.0.0.1", Some(("web-0", "u1")))],
                ),
                4,
            ),
        );
        assert_eq!(served_by(&collector, "10.0.0.1", 80), None);
        assert_eq!(client(&collector, "10.0.0.1", NOWHERE, 1).0, None);
        // A slice newer than the stored incarnation lists one the store has not seen yet.
        apply_slice(
            &collector,
            &with_rv(
                slice(
                    "ns-a",
                    "web-a",
                    "web",
                    &[80],
                    &[("10.0.0.1", Some(("web-0", "u4")))],
                ),
                11,
            ),
        );
        assert_eq!(
            served_by(&collector, "10.0.0.1", 80),
            Some(info("web-0", "ns-a", "web"))
        );
    }

    // V2 map: a slice lists two live pods on one IP before the pods arrive (a node IP): the
    // IP mapping keeps both.
    #[test]
    fn test_slice_listing_two_live_pods_on_one_ip_keeps_both_in_mapping() {
        let collector = synced_collector();
        apply_slice(
            &collector,
            &slice(
                "ns-a",
                "web-a",
                "web",
                &[80],
                &[
                    ("10.1.0.1", Some(("web-0", "u1"))),
                    ("10.1.0.1", Some(("web-1", "u2"))),
                ],
            ),
        );
        let mapping = collector.get_ip_to_pod_mapping(&[ip("10.1.0.1")]);
        let pods = mapping.get(&ip("10.1.0.1")).unwrap();
        assert!(pods.contains(&info("web-0", "ns-a", "web")));
        assert!(pods.contains(&info("web-1", "ns-a", "web")));
        assert!(pods
            .iter()
            .all(|pod| pod.name.is_empty() || pod.service_name == "web"));
    }

    // Relist-gap hunt (M2 through slices): ns-a/web-1 is listed at 10.0.0.4, then ns-b/web-1
    // is listed there by a later slice version, which then stops listing it. ns-a/web-1
    // released the IP: it is not named, also once its own (older) pod events arrive.
    #[test]
    fn test_pod_listed_before_a_later_holder_left_its_slice_is_not_named() {
        let collector = synced_collector();
        let ns_a = |rv| {
            with_rv(
                slice(
                    "ns-a",
                    "web-a",
                    "web",
                    &[80],
                    &[("10.0.0.4", Some(("web-1", "u1")))],
                ),
                rv,
            )
        };
        apply_slice(&collector, &ns_a(2));
        let ns_b = |rv, eps: &[(&str, Option<(&str, &str)>)]| {
            with_rv(slice("ns-b", "web-b", "web", &[80], eps), rv)
        };
        apply_slice(&collector, &ns_b(5, &[("10.0.0.4", Some(("web-1", "u2")))]));
        apply_slice(&collector, &ns_b(7, &[("10.0.0.1", Some(("web-0", "u3")))]));
        assert_eq!(served_by(&collector, "10.0.0.4", 80), None);
        assert_eq!(client(&collector, "10.0.0.4", NOWHERE, 1).0, None);
        let mut old = with_rv(pod("ns-a", "web-1", "u1", &["10.0.0.4"], &[]), 3);
        old.metadata.deletion_timestamp = Some(Time(Timestamp::UNIX_EPOCH));
        apply_pod(&collector, &old);
        assert_eq!(served_by(&collector, "10.0.0.4", 80), None);
        assert_eq!(client(&collector, "10.0.0.4", NOWHERE, 1).0, None);
        assert!(collector
            .get_ip_to_pod_mapping(&[ip("10.0.0.4")])
            .is_empty());
        // The later holder reaches the pod store: it is named.
        apply_pod(
            &collector,
            &with_rv(pod("ns-b", "web-1", "u2", &["10.0.0.4"], &[]), 4),
        );
        assert_eq!(
            served_by(&collector, "10.0.0.4", 80),
            Some(info("web-1", "ns-b", ""))
        );
    }

    // Relist-gap hunt: a gap claim (ns-b/web-1, gone before the list) contests the listed,
    // terminating ns-a/web-1 at 10.0.0.4: it is not named through its own slice either.
    #[test]
    fn test_contested_store_pod_not_named_through_its_slice() {
        let collector = synced_collector();
        apply_slice(
            &collector,
            &with_rv(
                slice(
                    "ns-a",
                    "web-a",
                    "web",
                    &[80],
                    &[("10.0.0.4", Some(("web-1", "u1")))],
                ),
                2,
            ),
        );
        apply_slice(
            &collector,
            &with_rv(
                slice(
                    "ns-b",
                    "web-b",
                    "web",
                    &[8080],
                    &[("10.0.0.4", Some(("web-1", "u4")))],
                ),
                5,
            ),
        );
        let mut old = with_rv(pod("ns-a", "web-1", "u1", &["10.0.0.4"], &[]), 3);
        old.metadata.deletion_timestamp = Some(Time(Timestamp::UNIX_EPOCH));
        for event in [Event::Init, Event::InitApply(old), Event::InitDone] {
            collector.handle_pod_event(Ok(event));
        }
        assert_eq!(client(&collector, "10.0.0.4", NOWHERE, 1).0, None);
        assert_eq!(served_by(&collector, "10.0.0.4", 80), None);
        assert_eq!(served_by(&collector, "10.0.0.4", 8080), None);
        assert!(collector
            .get_ip_to_pod_mapping(&[ip("10.0.0.4")])
            .is_empty());
    }

    fn terminating(mut slice: EndpointSlice) -> EndpointSlice {
        for endpoint in slice.endpoints.iter_mut().flatten() {
            endpoint.conditions = Some(k8s_openapi::api::discovery::v1::EndpointConditions {
                terminating: Some(true),
                ready: Some(false),
                ..Default::default()
            });
        }
        slice
    }

    // Reused hunt: ns-b/web-1 is listed on 80 at 10.0.0.3; later api-0 is listed there on
    // the mesh ports; no pod reached the store. ns-b/web-1 may have released the IP: 80 is
    // not given to it.
    #[test]
    fn test_older_listing_on_other_port_not_named_after_newer_listing() {
        let collector = synced_collector();
        apply_slice(
            &collector,
            &with_rv(
                slice(
                    "ns-b",
                    "web-b",
                    "web",
                    &[80],
                    &[("10.0.0.3", Some(("web-1", "u1")))],
                ),
                2,
            ),
        );
        apply_slice(
            &collector,
            &with_rv(
                slice(
                    "ns-a",
                    "web-a",
                    "web",
                    &[15006, 15008],
                    &[("10.0.0.3", Some(("api-0", "u2")))],
                ),
                5,
            ),
        );
        assert_eq!(served_by(&collector, "10.0.0.3", 80), None);
        assert_eq!(client(&collector, "10.0.0.3", NOWHERE, 1).0, None);
        assert_eq!(
            served_by(&collector, "10.0.0.3", 15006),
            Some(info("api-0", "ns-a", "web"))
        );
    }

    // Relist-gap hunt: the store has ns-a/web-1, terminating, at 10.0.0.4; a slice lists
    // ns-b/web-1 there, live, later than the store knows ns-a/web-1. ns-a/web-1 is not named.
    #[test]
    fn test_terminating_store_pod_superseded_by_live_listing() {
        let collector = synced_collector();
        apply_slice(
            &collector,
            &with_rv(
                slice(
                    "ns-a",
                    "web-a",
                    "web",
                    &[80],
                    &[("10.0.0.4", Some(("web-1", "u1")))],
                ),
                2,
            ),
        );
        let mut old = with_rv(pod("ns-a", "web-1", "u1", &["10.0.0.4"], &[]), 3);
        old.metadata.deletion_timestamp = Some(Time(Timestamp::UNIX_EPOCH));
        apply_pod(&collector, &old);
        apply_slice(
            &collector,
            &with_rv(
                slice(
                    "ns-b",
                    "web-b",
                    "web",
                    &[80],
                    &[("10.0.0.4", Some(("web-1", "u2")))],
                ),
                5,
            ),
        );
        // ns-b/web-1 is deleted before the pod stream delivers it.
        let gone = with_rv(pod("ns-b", "web-1", "u2", &["10.0.0.4"], &[]), 6);
        delete_pod(&collector, &gone);
        assert_eq!(served_by(&collector, "10.0.0.4", 80), None);
        assert_eq!(client(&collector, "10.0.0.4", NOWHERE, 1).0, None);
        assert!(collector
            .get_ip_to_pod_mapping(&[ip("10.0.0.4")])
            .is_empty());
    }

    // V6 guard: the old holder's endpoint, terminating, is re-listed after the new holder got
    // the IP: a terminating listing does not supersede the new holder.
    #[test]
    fn test_terminating_listing_does_not_supersede_new_holder() {
        let collector = synced_collector();
        let mut old = with_rv(pod("ns-b", "web-0", "u1", &["10.0.0.3"], &[]), 1);
        apply_pod(&collector, &old);
        old.metadata.deletion_timestamp = Some(Time(Timestamp::UNIX_EPOCH));
        apply_pod(&collector, &with_rv(old, 2));
        apply_pod(
            &collector,
            &with_rv(pod("ns-a", "web-0", "u2", &["10.0.0.3"], &[]), 3),
        );
        apply_slice(
            &collector,
            &with_rv(
                slice(
                    "ns-a",
                    "api-a",
                    "api",
                    &[80],
                    &[("10.0.0.3", Some(("web-0", "u2")))],
                ),
                4,
            ),
        );
        apply_slice(
            &collector,
            &with_rv(
                terminating(slice(
                    "ns-b",
                    "web-b",
                    "web",
                    &[8080],
                    &[("10.0.0.3", Some(("web-0", "u1")))],
                )),
                7,
            ),
        );
        let api = Some(info("web-0", "ns-a", "api"));
        assert_eq!(client(&collector, "10.0.0.3", NOWHERE, 1).0, api);
        assert_eq!(served_by(&collector, "10.0.0.3", 80), api);
        assert_eq!(
            served_by(&collector, "10.0.0.3", 8080),
            Some(info("web-0", "ns-a", ""))
        );
    }

    // Relist-gap hunt: a slice written before web-0 got 10.0.0.3 lists web-1 there (never on
    // the pod stream, deleted in a gap) and arrives after web-0's Added. web-0, live, holds the
    // IP since: the older listing names nobody.
    #[test]
    fn test_listing_older_than_live_holder_is_stale() {
        let collector = synced_collector();
        for event in [Event::Init, Event::InitDone] {
            collector.handle_pod_event(Ok(event));
        }
        apply_pod(
            &collector,
            &with_rv(pod("ns-a", "web-0", "u2", &["10.0.0.3"], &[]), 10),
        );
        apply_slice(
            &collector,
            &with_rv(
                slice(
                    "ns-a",
                    "web-a",
                    "web",
                    &[80],
                    &[("10.0.0.3", Some(("web-1", "u1")))],
                ),
                6,
            ),
        );
        let web = Some(info("web-0", "ns-a", ""));
        assert_eq!(served_by(&collector, "10.0.0.3", 80), web);
        assert_eq!(client(&collector, "10.0.0.3", NOWHERE, 1).0, web);
    }

    // random/1792: ns-a/web-0 took 10.0.0.3 from the terminating ns-b/api-0, then started
    // terminating itself; api-0 is listed there again, terminating. The store knows api-0
    // lost the IP: web-0 is still named.
    #[test]
    fn test_listing_of_pod_known_to_have_lost_the_ip_does_not_supersede() {
        let collector = synced_collector();
        let mut api = with_rv(pod("ns-b", "api-0", "u1", &["10.0.0.3"], &[]), 1);
        apply_pod(&collector, &api);
        api.metadata.deletion_timestamp = Some(Time(Timestamp::UNIX_EPOCH));
        apply_pod(&collector, &with_rv(api, 2));
        let mut web = with_rv(pod("ns-a", "web-0", "u2", &["10.0.0.3"], &[80]), 3);
        apply_pod(&collector, &web);
        web.metadata.deletion_timestamp = Some(Time(Timestamp::UNIX_EPOCH));
        apply_pod(&collector, &with_rv(web, 5));
        apply_slice(
            &collector,
            &with_rv(
                terminating(slice(
                    "ns-b",
                    "api-b",
                    "api",
                    &[80],
                    &[("10.0.0.3", Some(("api-0", "u1")))],
                )),
                7,
            ),
        );
        let web = Some(info("web-0", "ns-a", ""));
        assert_eq!(served_by(&collector, "10.0.0.3", 80), web);
        assert_eq!(client(&collector, "10.0.0.3", NOWHERE, 1).0, web);
    }

    // Relist-gap hunt: ns-b/web-1 (never on the pod stream) was listed at 10.0.0.4, the last
    // time terminating, after ns-a/web-1 there started terminating; the slice then drops it.
    // ns-a/web-1 may have let the IP go to it: not named.
    #[test]
    fn test_terminating_store_pod_superseded_by_dropped_terminating_listing() {
        let collector = synced_collector();
        apply_slice(
            &collector,
            &with_rv(
                slice(
                    "ns-a",
                    "web-a",
                    "web",
                    &[80],
                    &[("10.0.0.4", Some(("web-1", "u1")))],
                ),
                2,
            ),
        );
        let mut old = with_rv(pod("ns-a", "web-1", "u1", &["10.0.0.4"], &[]), 3);
        old.metadata.deletion_timestamp = Some(Time(Timestamp::UNIX_EPOCH));
        apply_pod(&collector, &old);
        let ns_b = |rv, eps: &[(&str, Option<(&str, &str)>)]| {
            with_rv(slice("ns-b", "web-b", "web", &[80], eps), rv)
        };
        apply_slice(
            &collector,
            &terminating(ns_b(5, &[("10.0.0.4", Some(("web-1", "u2")))])),
        );
        apply_slice(&collector, &ns_b(8, &[]));
        apply_pod(
            &collector,
            &with_rv(pod("ns-b", "web-1", "u3", &["10.0.0.1"], &[]), 7),
        );
        assert_eq!(served_by(&collector, "10.0.0.4", 80), None);
        assert_eq!(client(&collector, "10.0.0.4", NOWHERE, 1).0, None);
    }

    // Ambiguous hunt: three hostNetwork pods on the node IP, a Service lists two of them on
    // 80. By port the shared Service is the answer; the IP mapping lists the pods, not that
    // partial answer (the third pod is not behind the Service).
    #[test]
    fn test_ip_mapping_lists_pods_not_a_port_partial_answer() {
        let collector = two_on_node_ip(["ns-a", "ns-a"], true);
        apply_pod(
            &collector,
            &host_pod("ns-a", "api-0", "u9", &["10.1.0.1"], &[]),
        );
        assert_eq!(
            served_by(&collector, "10.1.0.1", 80),
            Some(info("", "ns-a", "web"))
        );
        let mapping = collector.get_ip_to_pod_mapping(&[ip("10.1.0.1")]);
        let pods = mapping.get(&ip("10.1.0.1")).unwrap();
        assert!(pods.iter().all(|pod| !pod.name.is_empty()));
        assert!(pods.contains(&info("api-0", "ns-a", "")));
    }

    // After a gap relist, a claim of a pod gone before the list contests a terminating
    // holder of the IP (the claimed pod may have got the IP from it since): nobody is named.
    #[test]
    fn test_gap_claim_contests_terminating_holder() {
        let collector = synced_collector();
        apply_slice(
            &collector,
            &with_rv(
                slice(
                    "ns-a",
                    "web-a",
                    "web",
                    &[80],
                    &[("10.0.0.1", Some(("web-0", "u1")))],
                ),
                2,
            ),
        );
        let mut old = with_rv(pod("ns-b", "api-0", "u7", &["10.0.0.1"], &[]), 1);
        old.metadata.deletion_timestamp = Some(Time(Timestamp::UNIX_EPOCH));
        for event in [Event::Init, Event::InitApply(old), Event::InitDone] {
            collector.handle_pod_event(Ok(event));
        }
        assert_eq!(served_by(&collector, "10.0.0.1", 80), None);
        assert_eq!(served_by(&collector, "10.0.0.1", 8080), None);
        assert_eq!(client(&collector, "10.0.0.1", NOWHERE, 1).0, None);
    }

    #[test]
    fn test_init_without_init_done_keeps_listed_objects_visible() {
        // A relist that never completes (main's watcher test sends Init last).
        let collector = KubernetesMetadataCollector::new();
        let web = pod("ns", "web", "u1", &["10.0.0.1"], &[]);
        let svc = slice(
            "ns",
            "svc-a",
            "svc",
            &[80],
            &[("10.0.0.1", Some(("web", "u1")))],
        );
        collector.handle_pod_event(Ok(Event::Init));
        collector.handle_endpoint_slice_event(Ok(Event::Init));
        collector.handle_pod_event(Ok(Event::InitApply(web)));
        collector.handle_endpoint_slice_event(Ok(Event::InitApply(svc)));
        assert_eq!(
            served_by(&collector, "10.0.0.1", 80),
            Some(info("web", "ns", "svc"))
        );
    }

    #[test]
    fn test_finished_pod_owns_no_ip() {
        let collector = synced_collector();
        let mut done = pod("ns", "job", "u1", &["10.0.0.1"], &[]);
        done.status.as_mut().unwrap().phase = Some("Succeeded".to_string());
        apply_pod(&collector, &done);
        assert!(collector.get_ip_to_pod_mapping(&[]).is_empty());

        apply_pod(&collector, &pod("ns", "web", "u2", &["10.0.0.1"], &[]));
        assert_eq!(
            client(&collector, "10.0.0.1", NOWHERE, 1).0,
            Some(info("web", "ns", ""))
        );

        // A Running pod that finishes leaves its IP.
        let mut finished = pod("ns", "web", "u2", &["10.0.0.1"], &[]);
        finished.status.as_mut().unwrap().phase = Some("Failed".to_string());
        apply_pod(&collector, &finished);
        assert!(collector.get_ip_to_pod_mapping(&[]).is_empty());
    }

    #[test]
    fn test_terminating_pod_loses_ip_to_new_pod() {
        let collector = synced_collector();
        let mut old = pod("ns", "old", "u1", &["10.0.0.1"], &[80]);
        old.metadata.deletion_timestamp = Some(Time(Timestamp::UNIX_EPOCH));
        apply_pod(&collector, &old);
        assert_eq!(
            served_by(&collector, "10.0.0.1", 80),
            Some(info("old", "ns", ""))
        );

        apply_pod(&collector, &pod("ns", "new", "u2", &["10.0.0.1"], &[80]));
        assert_eq!(
            served_by(&collector, "10.0.0.1", 80),
            Some(info("new", "ns", ""))
        );
    }

    #[test]
    fn test_host_network_pods_resolved_by_port_only() {
        let collector = synced_collector();
        apply_pod(
            &collector,
            &host_pod("kube-system", "exporter", "u1", &["10.0.0.9"], &[9100]),
        );
        apply_pod(
            &collector,
            &host_pod("kube-system", "proxy", "u2", &["10.0.0.9"], &[8080]),
        );

        assert_eq!(
            served_by(&collector, "10.0.0.9", 9100),
            Some(info("exporter", "kube-system", ""))
        );
        assert_eq!(
            served_by(&collector, "10.0.0.9", 8080),
            Some(info("proxy", "kube-system", ""))
        );
        assert_eq!(served_by(&collector, "10.0.0.9", 22), None);
        // Several pods on the node IP: the end without a port is not named.
        assert_eq!(client(&collector, "10.0.0.9", NOWHERE, 1).0, None);

        // Two pods claiming one port: never guess.
        apply_pod(
            &collector,
            &host_pod("kube-system", "exporter-2", "u3", &["10.0.0.9"], &[9100]),
        );
        assert_eq!(served_by(&collector, "10.0.0.9", 9100), None);
        // The IP mapping still lists every pod on the node IP.
        assert_eq!(
            collector.get_ip_to_pod_mapping(&[]).get(&ip("10.0.0.9")),
            Some(&HashSet::from([
                info("exporter", "kube-system", ""),
                info("exporter-2", "kube-system", ""),
                info("proxy", "kube-system", ""),
            ]))
        );
    }

    #[test]
    fn test_relist_drops_deletes_missed_while_disconnected() {
        let collector = KubernetesMetadataCollector::new();
        let a = pod("ns", "a", "u1", &["10.0.0.1"], &[80]);
        let b = pod("ns", "b", "u2", &["10.0.0.2"], &[80]);
        let slice_a = slice(
            "ns",
            "svc-a",
            "svc",
            &[80],
            &[("10.0.0.1", Some(("a", "u1")))],
        );
        let slice_b = slice(
            "ns",
            "svc-b",
            "svc",
            &[80],
            &[("10.0.0.2", Some(("b", "u2")))],
        );
        for event in [Event::Init, Event::InitApply(a.clone()), Event::InitDone] {
            collector.handle_pod_event(Ok(event));
        }
        for event in [
            Event::Init,
            Event::InitApply(slice_a.clone()),
            Event::InitDone,
        ] {
            collector.handle_endpoint_slice_event(Ok(event));
        }
        assert_eq!(
            served_by(&collector, "10.0.0.1", 80),
            Some(info("a", "ns", "svc"))
        );

        // Reconnect: a and its slice were deleted while the watch was down.
        collector.handle_pod_event(Ok(Event::Init));
        collector.handle_pod_event(Ok(Event::InitApply(b.clone())));
        collector.handle_endpoint_slice_event(Ok(Event::Init));
        collector.handle_endpoint_slice_event(Ok(Event::InitApply(slice_b.clone())));
        // Until the list is complete the old state is kept; listed objects show at once.
        assert_eq!(
            served_by(&collector, "10.0.0.1", 80),
            Some(info("a", "ns", "svc"))
        );
        assert_eq!(
            served_by(&collector, "10.0.0.2", 80),
            Some(info("b", "ns", "svc"))
        );

        collector.handle_pod_event(Ok(Event::InitDone));
        collector.handle_endpoint_slice_event(Ok(Event::InitDone));
        assert_eq!(served_by(&collector, "10.0.0.1", 80), None);
        assert_eq!(
            served_by(&collector, "10.0.0.2", 80),
            Some(info("b", "ns", "svc"))
        );
    }

    #[test]
    fn test_pod_in_two_services() {
        let collector = synced_collector();
        apply_pod(&collector, &pod("ns", "web", "u1", &["10.0.0.1"], &[]));
        let target = [("10.0.0.1", Some(("web", "u1")))];
        let first = slice("ns", "first-a", "first", &[80], &target);
        let second = slice("ns", "second-a", "second", &[80], &target);
        apply_slice(&collector, &first);
        apply_slice(&collector, &second);
        // The slice applied last wins, as the last writer did in main.
        assert_eq!(
            served_by(&collector, "10.0.0.1", 80),
            Some(info("web", "ns", "second"))
        );

        let mut second_without = second.clone();
        second_without.endpoints = None;
        apply_slice(&collector, &second_without);
        assert_eq!(
            served_by(&collector, "10.0.0.1", 80),
            Some(info("web", "ns", "first"))
        );
    }

    fn run_endpoint_move_between_slices(new_slice_first: bool) {
        let collector = synced_collector();
        apply_pod(&collector, &pod("ns", "a", "u1", &["10.0.0.1"], &[]));
        apply_pod(&collector, &pod("ns", "b", "u2", &["10.0.0.2"], &[]));
        let a = ("10.0.0.1", Some(("a", "u1")));
        let b = ("10.0.0.2", Some(("b", "u2")));
        apply_slice(&collector, &slice("ns", "svc-1", "svc", &[80], &[a]));
        apply_slice(&collector, &slice("ns", "svc-2", "svc", &[80], &[b]));

        let old_without = slice("ns", "svc-1", "svc", &[80], &[]);
        let new_with = slice("ns", "svc-2", "svc", &[80], &[b, a]);
        if new_slice_first {
            apply_slice(&collector, &new_with);
            apply_slice(&collector, &old_without);
        } else {
            apply_slice(&collector, &old_without);
            apply_slice(&collector, &new_with);
        }
        assert_eq!(
            served_by(&collector, "10.0.0.1", 80),
            Some(info("a", "ns", "svc"))
        );

        collector.handle_endpoint_slice_event(Ok(Event::Delete(new_with)));
        // No Service any more; the pods still own their IPs.
        assert_eq!(
            served_by(&collector, "10.0.0.1", 80),
            Some(info("a", "ns", ""))
        );
        assert_eq!(
            served_by(&collector, "10.0.0.2", 80),
            Some(info("b", "ns", ""))
        );
    }

    #[test]
    fn test_endpoint_moves_between_slices_new_slice_first() {
        run_endpoint_move_between_slices(true);
    }

    #[test]
    fn test_endpoint_moves_between_slices_old_slice_first() {
        run_endpoint_move_between_slices(false);
    }

    #[test]
    fn test_dual_stack_pod() {
        let collector = synced_collector();
        apply_pod(
            &collector,
            &pod("ns", "web", "u1", &["10.0.0.1", "fd00::1"], &[]),
        );
        let mut v6 = slice(
            "ns",
            "svc-v6",
            "svc",
            &[80],
            &[("fd00::1", Some(("web", "u1")))],
        );
        v6.address_type = "IPv6".to_string();
        apply_slice(&collector, &v6);

        assert_eq!(
            served_by(&collector, "fd00::1", 80),
            Some(info("web", "ns", "svc"))
        );
        assert_eq!(
            client(&collector, "10.0.0.1", NOWHERE, 1).0,
            Some(info("web", "ns", ""))
        );
        assert_eq!(
            client(&collector, "fd00::1", NOWHERE, 1).0,
            Some(info("web", "ns", "svc"))
        );
    }

    #[test]
    fn test_slice_for_unseen_pod_is_used_until_the_pod_is_deleted() {
        let collector = synced_collector();
        let svc = slice(
            "ns",
            "svc-a",
            "svc",
            &[80],
            &[("10.0.0.1", Some(("web", "u1")))],
        );
        // The slice can arrive before its pod: a pod the store has never had is trusted.
        apply_slice(&collector, &svc);
        assert_eq!(
            served_by(&collector, "10.0.0.1", 80),
            Some(info("web", "ns", "svc"))
        );

        let web = pod("ns", "web", "u1", &["10.0.0.1"], &[]);
        apply_pod(&collector, &web);
        assert_eq!(
            served_by(&collector, "10.0.0.1", 80),
            Some(info("web", "ns", "svc"))
        );

        // Once deleted, a slice that still lists it is stale.
        delete_pod(&collector, &web);
        assert_eq!(served_by(&collector, "10.0.0.1", 80), None);
        // Re-applying the stale slice changes nothing.
        apply_slice(&collector, &svc);
        assert_eq!(served_by(&collector, "10.0.0.1", 80), None);

        // A recreated pod with the same name and a new uid is not the deleted one.
        apply_slice(
            &collector,
            &slice(
                "ns",
                "svc-a",
                "svc",
                &[80],
                &[("10.0.0.2", Some(("web", "u2")))],
            ),
        );
        assert_eq!(
            served_by(&collector, "10.0.0.2", 80),
            Some(info("web", "ns", "svc"))
        );
    }

    #[test]
    fn test_non_pod_endpoints_are_used_as_is() {
        let collector = synced_collector();
        apply_slice(
            &collector,
            &slice(
                "ns",
                "external-a",
                "external",
                &[443],
                &[("192.0.2.10", None)],
            ),
        );
        assert_eq!(
            served_by(&collector, "192.0.2.10", 443),
            Some(info("", "ns", "external"))
        );
    }

    #[test]
    fn test_slice_without_name_is_removed_by_content() {
        let collector = KubernetesMetadataCollector::new();
        let mut a = slice("ns", "x", "svc", &[80], &[("10.0.0.1", Some(("a", "")))]);
        let mut b = slice("ns", "x", "svc", &[80], &[("10.0.0.2", Some(("b", "")))]);
        a.metadata.name = None;
        b.metadata.name = None;
        apply_slice(&collector, &a);
        apply_slice(&collector, &b);
        assert!(served_by(&collector, "10.0.0.1", 80).is_some());
        assert!(served_by(&collector, "10.0.0.2", 80).is_some());

        collector.handle_endpoint_slice_event(Ok(Event::Delete(a)));
        assert_eq!(served_by(&collector, "10.0.0.1", 80), None);
        assert!(served_by(&collector, "10.0.0.2", 80).is_some());
    }

    fn clone_resource_event<K: Clone>(event: &Result<Event<K>, Error>) -> Result<Event<K>, Error> {
        match event {
            Ok(event) => Ok(event.clone()),
            Err(_) => Err(watcher::Error::WatchError(
                Status::failure("1", "2").with_code(404).boxed(),
            )),
        }
    }

    #[test]
    fn test_watchers_and_lookups_concurrently() {
        let collector = Arc::new(KubernetesMetadataCollector::new());
        let pod1 = pod("default", "pod-1", "u1", &["192.168.1.1"], &[TEST_POD_PORT]);
        let pod2 = pod("default", "pod-2", "u2", &["192.168.1.2"], &[TEST_POD_PORT]);
        let target1 = [("192.168.1.1", Some(("pod-1", "u1")))];
        let target2 = [("192.168.1.2", Some(("pod-2", "u2")))];
        let slice1 = slice(
            "default",
            "svc-1",
            "test-service",
            &[TEST_POD_PORT],
            &target1,
        );
        let slice2 = slice(
            "default",
            "svc-2",
            "test-service",
            &[TEST_POD_PORT],
            &target2,
        );

        let duration = Duration::from_millis(400);
        let start = Instant::now();
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let pod_events = vec![
            Ok(Event::Apply(pod1.clone())),
            Ok(Event::Delete(pod1.clone())),
            Ok(Event::Delete(pod2.clone())),
            Ok(Event::InitApply(pod2.clone())),
            Err(watcher::Error::NoResourceVersion),
            Ok(Event::Delete(pod2.clone())),
            Ok(Event::InitApply(pod1.clone())),
            Ok(Event::Apply(pod2.clone())),
            Ok(Event::Init),
            Ok(Event::InitApply(pod1.clone())),
            Ok(Event::InitApply(pod2.clone())),
            Ok(Event::InitDone),
        ];
        let slice_events = vec![
            Ok(Event::Apply(slice1.clone())),
            Ok(Event::Delete(slice1.clone())),
            Ok(Event::Delete(slice2.clone())),
            Ok(Event::InitApply(slice2.clone())),
            Err(watcher::Error::NoResourceVersion),
            Ok(Event::Delete(slice2.clone())),
            Ok(Event::InitApply(slice1.clone())),
            Ok(Event::Apply(slice2.clone())),
            Ok(Event::Init),
            Ok(Event::InitDone),
            Ok(Event::Apply(slice1.clone())),
        ];

        let pod_collector = Arc::clone(&collector);
        let pod_handle = runtime.spawn(async move {
            while start.elapsed() < duration {
                for event in &pod_events {
                    pod_collector.handle_pod_event(clone_resource_event(event));
                }
            }
            pod_collector.handle_pod_event(Ok(Event::Apply(pod1.clone())));
            pod_collector.handle_pod_event(Ok(Event::Apply(pod2.clone())));
        });
        let slice_collector = Arc::clone(&collector);
        let slice_handle = runtime.spawn(async move {
            while start.elapsed() < duration {
                for event in &slice_events {
                    slice_collector.handle_endpoint_slice_event(clone_resource_event(event));
                }
            }
            // Leave both slices in place, however many passes ran (a slow or busy host can
            // start this task after the deadline).
            slice_collector.handle_endpoint_slice_event(Ok(Event::Apply(slice1.clone())));
            slice_collector.handle_endpoint_slice_event(Ok(Event::Apply(slice2.clone())));
        });
        let flow_collector = Arc::clone(&collector);
        let flow_handle = runtime.spawn(async move {
            let mut flows = vec![flow(
                0,
                TEST_POD_PORT as u16,
                ip("192.168.1.1"),
                ip("192.168.1.2"),
            )];
            while start.elapsed() < duration {
                flow_collector.enrich_flows(&mut flows);
                flow_collector.get_ip_to_pod_mapping(&[]);
            }
        });
        runtime.block_on(async {
            pod_handle.await.unwrap();
            slice_handle.await.unwrap();
            flow_handle.await.unwrap();
        });

        // Each watcher ended on a full list or Apply of both objects.
        for (address, name) in [("192.168.1.1", "pod-1"), ("192.168.1.2", "pod-2")] {
            assert_eq!(
                served_by(&collector, address, TEST_POD_PORT as u16),
                Some(info(name, "default", "test-service"))
            );
        }
    }
}
