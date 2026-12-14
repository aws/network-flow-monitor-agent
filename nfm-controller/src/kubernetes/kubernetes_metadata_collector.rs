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
use crate::kubernetes::slim_objects::{into_full, SlimEndpointSlice, SlimPod};
use crate::utils::crypto::ensure_default_crypto_provider_exists;

#[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq, PartialOrd, Default)]
pub struct PodInfo {
    pub name: String,
    pub namespace: String,
    pub service_name: String,
}

/// Page size of the initial list and of every relist. The watcher reads a whole page body into
/// memory and decodes it at once: 50 pods of 150 KiB is about 7.5 MiB of body.
const LIST_PAGE_SIZE: u32 = 50;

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
    fn apply_pod_event(pods: &RwLock<PodStore>, pod_event_result: Result<Event<Pod>, Error>) {
        match pod_event_result {
            Ok(event) => pods.write().unwrap().handle(event),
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

    /// Convenience function, to get a watcher stream for a given resource type, like Pod or EndpointSlice
    async fn create_watcher_stream<K>(
    ) -> StreamBackoff<impl Stream<Item = Result<Event<K>, Error>> + Send, DefaultBackoff>
    where
        K: kube::Resource<DynamicType = ()> + Clone + DeserializeOwned + Debug + Send + 'static,
    {
        let client = Client::try_default()
            .await
            .expect("Failed to create Kubernetes client, perhaps you are running with '-k on' in a non kubernetes environment?");
        let api = Api::all(client);
        watcher(api, watcher::Config::default().page_size(LIST_PAGE_SIZE)).default_backoff()
    }

    /// Start a watcher for pod changes. This will run forever
    async fn start_pod_watcher(pods: Arc<RwLock<PodStore>>) {
        let pod_stream = Self::create_watcher_stream::<SlimPod>().await;
        pod_stream
            .for_each(|pod_event| async {
                Self::apply_pod_event(&pods, into_full::<_, Pod>(pod_event))
            })
            .await;
    }

    /// Start a watcher for endpoint slice changes. This will run forever
    async fn start_endpoint_slice_watcher(slices: Arc<RwLock<SliceStore>>) {
        let endpoints_stream = Self::create_watcher_stream::<SlimEndpointSlice>().await;
        endpoints_stream
            .for_each(|slice_result| async {
                let slice_result = into_full::<_, EndpointSlice>(slice_result);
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
        runtime.spawn(Self::start_pod_watcher(Arc::clone(&self.pods)));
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

/// Test-only access for main's tests and the store tests: feed watcher events, read main's map,
/// seed both stores from main's map.
#[cfg(test)]
mod test_adapters {
    use super::*;
    use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;

    impl KubernetesMetadataCollector {
        /// Feed one pod watcher event, exactly as the pod watcher does.
        pub(crate) fn handle_pod_event(&self, pod_event_result: Result<Event<Pod>, Error>) {
            Self::apply_pod_event(&self.pods, pod_event_result);
        }

        /// Feed one EndpointSlice watcher event, exactly as the EndpointSlice watcher does.
        pub(crate) fn handle_endpoint_slice_event(
            &self,
            slice_event_result: Result<Event<EndpointSlice>, Error>,
        ) {
            Self::apply_endpoint_slice_event(&self.slices, slice_event_result);
        }

        /// Main's `ip -> port -> PodInfo` map, as the two stores now answer it. Test-only adapter
        /// so main's tests read the same structure they did.
        pub(crate) fn pod_info_map(&self) -> HashMap<IpAddr, HashMap<i32, PodInfo>> {
            self.with_view(|view| view.port_map())
        }

        /// Test-only adapter for main's tests, which set the map directly: replace both stores
        /// with what the two watchers would have seen for it. Each named pod becomes a pod on
        /// every IP it appears at, and each entry an EndpointSlice of its Service at that port, so
        /// each entry reads back as given. Several pods on one IP is what hostNetwork pods on a
        /// node IP look like, so such pods are hostNetwork pods.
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
    use k8s_openapi::{Metadata, Resource};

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
            discovery::v1::{Endpoint, EndpointConditions, EndpointPort},
        },
        apimachinery::pkg::apis::meta::v1::Time,
        jiff::Timestamp,
    };
    use kube::core::Status;

    use super::*;
    use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
    use Step::*;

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

    /// `slice`, written short: `"namespace/name"`, and each endpoint as `"address"` (no
    /// targetRef), `"address=pod"` (a targetRef without uid) or `"address=pod/uid"`.
    fn s(slice_name: &str, service: &str, ports: &[i32], endpoints: &[&str]) -> EndpointSlice {
        let (namespace, name) = slice_name.split_once('/').unwrap();
        let endpoints: Vec<_> = endpoints
            .iter()
            .map(|endpoint| match endpoint.split_once('=') {
                None => (*endpoint, None),
                Some((address, pod)) => (address, Some(pod.split_once('/').unwrap_or((pod, "")))),
            })
            .collect();
        slice(namespace, name, service, ports, &endpoints)
    }

    trait Edit: Sized {
        fn rv(self, rv: u64) -> Self;
    }

    impl<K: k8s_openapi::Metadata<Ty = ObjectMeta>> Edit for K {
        /// The object at resourceVersion `rv`.
        fn rv(mut self, rv: u64) -> Self {
            self.metadata_mut().resource_version = Some(rv.to_string());
            self
        }
    }

    trait Terminating {
        /// A pod being deleted; a slice whose endpoints are all terminating.
        fn terminating(self) -> Self;
    }

    impl Terminating for Pod {
        fn terminating(mut self) -> Self {
            self.metadata.deletion_timestamp = Some(Time(Timestamp::UNIX_EPOCH));
            self
        }
    }

    impl Terminating for EndpointSlice {
        fn terminating(mut self) -> Self {
            for endpoint in self.endpoints.iter_mut().flatten() {
                endpoint.conditions = Some(EndpointConditions {
                    terminating: Some(true),
                    ready: Some(false),
                    ..Default::default()
                });
            }
            self
        }
    }

    fn phase(mut pod: Pod, phase: &str) -> Pod {
        pod.status.get_or_insert_default().phase = Some(phase.to_string());
        pod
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

    /// One step of a test: an event for the collector, or a probe of what it answers.
    #[derive(Clone)]
    enum Step {
        /// Start over on a new collector, with a synced (`synced_collector`) or unsynced pod
        /// store. Every test starts `Synced`.
        Synced,
        Unsynced,
        ApplyPod(Pod),
        DeletePod(Pod),
        /// A full pod list: `Init`, an `InitApply` per pod, `InitDone`.
        ListPods(Vec<Pod>),
        PodEvent(Event<Pod>),
        ApplySlice(EndpointSlice),
        DeleteSlice(EndpointSlice),
        ListSlices(Vec<EndpointSlice>),
        SliceEvent(Event<EndpointSlice>),
        /// `served_by(address, port)` is the given answer, or is some answer.
        Served(&'static str, u16, Option<PodInfo>),
        ServedSome(&'static str, u16),
        /// `client(address, NOWHERE, 1).0`: the end at `address`, without a port.
        ByIp(&'static str, Option<PodInfo>),
        /// `server(address, port, NOWHERE).0`: the end at `address:port`.
        Server(&'static str, u16, Option<PodInfo>),
        /// `get_ip_to_pod_mapping(&[address])` lists these pods; none: the IP is not in it.
        Mapped(&'static str, Vec<PodInfo>),
        /// `get_ip_to_pod_mapping(&[])` is empty.
        NothingMapped,
        /// Any other probe, given the step's label for its messages.
        Check(fn(&KubernetesMetadataCollector, &str)),
    }

    fn run(steps: Vec<Step>) {
        run_labeled("", steps);
    }

    /// Runs `steps` on a synced collector; a failing probe names its step after `label`.
    fn run_labeled(label: &str, steps: Vec<Step>) {
        let mut c = synced_collector();
        for (i, step) in steps.into_iter().enumerate() {
            let at = format!("{label}step {i}");
            match step {
                Synced => c = synced_collector(),
                Unsynced => c = KubernetesMetadataCollector::new(),
                ApplyPod(pod) => apply_pod(&c, &pod),
                DeletePod(pod) => delete_pod(&c, &pod),
                ListPods(pods) => {
                    c.handle_pod_event(Ok(Event::Init));
                    pods.into_iter()
                        .for_each(|pod| c.handle_pod_event(Ok(Event::InitApply(pod))));
                    c.handle_pod_event(Ok(Event::InitDone));
                }
                PodEvent(event) => c.handle_pod_event(Ok(event)),
                ApplySlice(slice) => apply_slice(&c, &slice),
                DeleteSlice(slice) => c.handle_endpoint_slice_event(Ok(Event::Delete(slice))),
                ListSlices(slices) => {
                    c.handle_endpoint_slice_event(Ok(Event::Init));
                    slices.into_iter().for_each(|slice| {
                        c.handle_endpoint_slice_event(Ok(Event::InitApply(slice)))
                    });
                    c.handle_endpoint_slice_event(Ok(Event::InitDone));
                }
                SliceEvent(event) => c.handle_endpoint_slice_event(Ok(event)),
                Served(address, port, want) => {
                    assert_eq!(served_by(&c, address, port), want, "{at}")
                }
                ServedSome(address, port) => {
                    assert!(served_by(&c, address, port).is_some(), "{at}")
                }
                ByIp(address, want) => {
                    assert_eq!(client(&c, address, NOWHERE, 1).0, want, "{at}")
                }
                Server(address, port, want) => {
                    assert_eq!(server(&c, address, port, NOWHERE).0, want, "{at}")
                }
                Mapped(address, pods) => {
                    let want = if pods.is_empty() {
                        HashMap::new()
                    } else {
                        HashMap::from([(ip(address), pods.into_iter().collect())])
                    };
                    assert_eq!(c.get_ip_to_pod_mapping(&[ip(address)]), want, "{at}");
                }
                NothingMapped => assert!(c.get_ip_to_pod_mapping(&[]).is_empty(), "{at}"),
                Check(check) => check(&c, &at),
            }
        }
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

    // ---- Slice membership, event orders and relists of one backend.

    /// The srv-noport repro: a pod that does not declare its Service's targetPort.
    #[test]
    fn test_deleted_pod_without_declared_target_port_is_not_named() {
        let web = || pod("ns", "srv-noport", "u1", &["10.0.0.1"], &[]);
        run(vec![
            ApplyPod(web()),
            ApplySlice(s("ns/svc-a", "svc", &[80], &["10.0.0.1=srv-noport/u1"])),
            Served("10.0.0.1", 80, Some(info("srv-noport", "ns", "svc"))),
            // Only the pod delete arrives; the slice still lists the endpoint.
            DeletePod(web()),
            Served("10.0.0.1", 80, None),
            ByIp("10.0.0.1", None),
            NothingMapped,
        ]);
    }

    #[test]
    fn test_endpoint_leaving_slice_is_dropped() {
        let with = s("ns/svc-a", "svc", &[80], &["10.0.0.1=web/u1"]);
        // The last endpoint leaves; the slice's ports become unset too.
        let mut without = with.clone();
        without.endpoints = None;
        without.ports = None;
        run(vec![
            ApplyPod(pod("ns", "web", "u1", &["10.0.0.1"], &[])),
            ApplySlice(with),
            ServedSome("10.0.0.1", 80),
            ApplySlice(without),
            // The Service name is gone; the pod-network IP still names its pod.
            Served("10.0.0.1", 80, Some(info("web", "ns", ""))),
            // The pod itself is still known, without the Service.
            ByIp("10.0.0.1", Some(info("web", "ns", ""))),
        ]);
    }

    /// Pod and slice for one Service backend, delivered in `order`, through a full list
    /// (`Init`/`InitApply`/`InitDone`) or watch Applies, before or after the pod store syncs.
    fn run_event_order(test: &str, slice_first: bool) {
        for listed in [false, true] {
            for pods_synced_first in [false, true] {
                let web = pod("ns", "web", "u1", &["10.0.0.1"], &[]);
                let svc = s("ns/svc-a", "svc", &[80], &["10.0.0.1=web/u1"]);
                let pods = if listed && !pods_synced_first {
                    ListPods(vec![web])
                } else {
                    ApplyPod(web)
                };
                let slices = if listed {
                    ListSlices(vec![svc])
                } else {
                    ApplySlice(svc)
                };
                let events = if slice_first {
                    [slices, pods]
                } else {
                    [pods, slices]
                };
                let start = if pods_synced_first { Synced } else { Unsynced };
                let want = Some(info("web", "ns", "svc"));
                let probes = [
                    Served("10.0.0.1", 80, want.clone()),
                    Server("10.0.0.1", 80, want.clone()),
                    ByIp("10.0.0.1", want),
                ];
                run_labeled(
                    &format!("{test} listed={listed} pods_synced_first={pods_synced_first}: "),
                    [vec![start], events.into(), probes.into()].concat(),
                );
            }
        }
    }

    #[test]
    fn test_event_orders_slice_before_pod() {
        run_event_order("test_event_orders_slice_before_pod", true);
    }

    #[test]
    fn test_event_orders_pod_before_slice() {
        run_event_order("test_event_orders_pod_before_slice", false);
    }

    // F5 / G1: a pod-network IP names its pod on any port (undeclared, mesh redirect ports).
    #[test]
    fn test_pod_network_ip_names_its_pod_on_any_port() {
        run(vec![
            ApplyPod(pod("ns-a", "api-0", "u1", &["10.0.0.1"], &[])),
            ApplySlice(s("ns-a/web-a", "web", &[8080], &["10.0.0.1=api-0/u1"])),
            Served("10.0.0.1", 8080, Some(info("api-0", "ns-a", "web"))),
            Served("10.0.0.1", 15006, Some(info("api-0", "ns-a", ""))),
            Served("10.0.0.1", 15008, Some(info("api-0", "ns-a", ""))),
            // The slice drops it; the pod still runs.
            ApplySlice(s("ns-a/web-a", "web", &[8080], &[])),
            Served("10.0.0.1", 8080, Some(info("api-0", "ns-a", ""))),
        ]);
    }

    #[test]
    fn test_init_without_init_done_keeps_listed_objects_visible() {
        // A relist that never completes (main's watcher test sends Init last).
        run(vec![
            Unsynced,
            PodEvent(Event::Init),
            SliceEvent(Event::Init),
            PodEvent(Event::InitApply(pod("ns", "web", "u1", &["10.0.0.1"], &[]))),
            SliceEvent(Event::InitApply(s(
                "ns/svc-a",
                "svc",
                &[80],
                &["10.0.0.1=web/u1"],
            ))),
            Served("10.0.0.1", 80, Some(info("web", "ns", "svc"))),
        ]);
    }

    #[test]
    fn test_relist_drops_deletes_missed_while_disconnected() {
        let a = pod("ns", "a", "u1", &["10.0.0.1"], &[80]);
        let b = pod("ns", "b", "u2", &["10.0.0.2"], &[80]);
        let slice_a = s("ns/svc-a", "svc", &[80], &["10.0.0.1=a/u1"]);
        let slice_b = s("ns/svc-b", "svc", &[80], &["10.0.0.2=b/u2"]);
        run(vec![
            Unsynced,
            ListPods(vec![a]),
            ListSlices(vec![slice_a]),
            Served("10.0.0.1", 80, Some(info("a", "ns", "svc"))),
            // Reconnect: a and its slice were deleted while the watch was down.
            PodEvent(Event::Init),
            PodEvent(Event::InitApply(b)),
            SliceEvent(Event::Init),
            SliceEvent(Event::InitApply(slice_b)),
            // Until the list is complete the old state is kept; listed objects show at once.
            Served("10.0.0.1", 80, Some(info("a", "ns", "svc"))),
            Served("10.0.0.2", 80, Some(info("b", "ns", "svc"))),
            PodEvent(Event::InitDone),
            SliceEvent(Event::InitDone),
            Served("10.0.0.1", 80, None),
            Served("10.0.0.2", 80, Some(info("b", "ns", "svc"))),
        ]);
    }

    #[test]
    fn test_pod_in_two_services() {
        let second = s("ns/second-a", "second", &[80], &["10.0.0.1=web/u1"]);
        let mut second_without = second.clone();
        second_without.endpoints = None;
        run(vec![
            ApplyPod(pod("ns", "web", "u1", &["10.0.0.1"], &[])),
            ApplySlice(s("ns/first-a", "first", &[80], &["10.0.0.1=web/u1"])),
            ApplySlice(second),
            // The slice applied last wins, as the last writer did in main.
            Served("10.0.0.1", 80, Some(info("web", "ns", "second"))),
            ApplySlice(second_without),
            Served("10.0.0.1", 80, Some(info("web", "ns", "first"))),
        ]);
    }

    fn run_endpoint_move_between_slices(new_slice_first: bool) {
        let old_without = ApplySlice(s("ns/svc-1", "svc", &[80], &[]));
        let new_with = s(
            "ns/svc-2",
            "svc",
            &[80],
            &["10.0.0.2=b/u2", "10.0.0.1=a/u1"],
        );
        let moves = if new_slice_first {
            [ApplySlice(new_with.clone()), old_without]
        } else {
            [old_without, ApplySlice(new_with.clone())]
        };
        let before = vec![
            ApplyPod(pod("ns", "a", "u1", &["10.0.0.1"], &[])),
            ApplyPod(pod("ns", "b", "u2", &["10.0.0.2"], &[])),
            ApplySlice(s("ns/svc-1", "svc", &[80], &["10.0.0.1=a/u1"])),
            ApplySlice(s("ns/svc-2", "svc", &[80], &["10.0.0.2=b/u2"])),
        ];
        let after = vec![
            Served("10.0.0.1", 80, Some(info("a", "ns", "svc"))),
            DeleteSlice(new_with),
            // No Service any more; the pods still own their IPs.
            Served("10.0.0.1", 80, Some(info("a", "ns", ""))),
            Served("10.0.0.2", 80, Some(info("b", "ns", ""))),
        ];
        run([before, moves.into(), after].concat());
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
        let mut v6 = s("ns/svc-v6", "svc", &[80], &["fd00::1=web/u1"]);
        v6.address_type = "IPv6".to_string();
        run(vec![
            ApplyPod(pod("ns", "web", "u1", &["10.0.0.1", "fd00::1"], &[])),
            ApplySlice(v6),
            Served("fd00::1", 80, Some(info("web", "ns", "svc"))),
            ByIp("10.0.0.1", Some(info("web", "ns", ""))),
            ByIp("fd00::1", Some(info("web", "ns", "svc"))),
        ]);
    }

    #[test]
    fn test_finished_pod_owns_no_ip() {
        run(vec![
            ApplyPod(phase(
                pod("ns", "job", "u1", &["10.0.0.1"], &[]),
                "Succeeded",
            )),
            NothingMapped,
            ApplyPod(pod("ns", "web", "u2", &["10.0.0.1"], &[])),
            ByIp("10.0.0.1", Some(info("web", "ns", ""))),
            // A Running pod that finishes leaves its IP.
            ApplyPod(phase(pod("ns", "web", "u2", &["10.0.0.1"], &[]), "Failed")),
            NothingMapped,
        ]);
    }

    // ---- Same-name recreates, uid-less identities, slices ahead of the pod store.

    #[test]
    fn test_recreated_pod_with_same_name_and_new_uid() {
        let old = || pod("ns", "db-0", "u1", &["10.0.0.1"], &[5432]);
        run(vec![
            ApplyPod(old()),
            ApplySlice(s("ns/db-a", "db", &[5432], &["10.0.0.1=db-0/u1"])),
            // The StatefulSet recreates db-0 on another IP before the old Delete is seen.
            ApplyPod(pod("ns", "db-0", "u2", &["10.0.0.2"], &[5432])),
            Served("10.0.0.1", 5432, None),
            Served("10.0.0.2", 5432, Some(info("db-0", "ns", ""))),
            // The late Delete of the old pod keeps the new one.
            DeletePod(old()),
            Served("10.0.0.2", 5432, Some(info("db-0", "ns", ""))),
            // The slice moves to the new pod.
            ApplySlice(s("ns/db-a", "db", &[5432], &["10.0.0.2=db-0/u2"])),
            Served("10.0.0.2", 5432, Some(info("db-0", "ns", "db"))),
        ]);
    }

    #[test]
    fn test_statefulset_recreate_late_delete_after_new_pod() {
        // Order: old Apply, new Apply (same name, new uid), then the old pod's Delete.
        let old = || pod("ns", "db-0", "u1", &["10.0.0.1"], &[5432]);
        run(vec![
            ApplyPod(old()),
            ApplyPod(pod("ns", "db-0", "u2", &["10.0.0.2"], &[5432])),
            DeletePod(old()),
            Served("10.0.0.1", 5432, None),
            Served("10.0.0.2", 5432, Some(info("db-0", "ns", ""))),
        ]);
    }

    #[test]
    fn test_statefulset_recreate_delete_before_new_pod_then_replayed() {
        // Order: old Apply, old Delete, new Apply, then the old Delete again (a replay).
        let old = || pod("ns", "db-0", "u1", &["10.0.0.1"], &[5432]);
        run(vec![
            ApplyPod(old()),
            DeletePod(old()),
            Served("10.0.0.1", 5432, None),
            ApplyPod(pod("ns", "db-0", "u2", &["10.0.0.2"], &[5432])),
            DeletePod(old()),
            Served("10.0.0.2", 5432, Some(info("db-0", "ns", ""))),
        ]);
    }

    #[test]
    fn test_delete_without_uid_never_removes_pod_with_uid() {
        let bare = || pod("ns", "web", "", &["10.0.0.3"], &[80]);
        run(vec![
            ApplyPod(pod("ns", "db-0", "u2", &["10.0.0.2"], &[5432])),
            // A Delete that carries no uid cannot tell the deleted pod from this one.
            DeletePod(pod("ns", "db-0", "", &["10.0.0.1"], &[5432])),
            Served("10.0.0.2", 5432, Some(info("db-0", "ns", ""))),
            // Without uids on either side, namespace/name is the identity.
            ApplyPod(bare()),
            DeletePod(bare()),
            Served("10.0.0.3", 80, None),
        ]);
    }

    #[test]
    fn test_target_ref_without_uid_matches_by_name_namespace_and_ip() {
        run(vec![
            ApplyPod(pod("ns", "web", "u1", &["10.0.0.1"], &[])),
            ApplySlice(s("ns/svc-a", "svc", &[80], &["10.0.0.1=web"])),
            Served("10.0.0.1", 80, Some(info("web", "ns", "svc"))),
            // Same name in another namespace (a pod on another IP), or the right pod on another
            // IP: no match.
            ApplyPod(pod("other", "web", "u9", &["10.0.0.5"], &[])),
            ApplySlice(s("other/svc-b", "svc", &[81], &["10.0.0.1=web"])),
            // The claim is rejected; the pod-network IP still names its own pod.
            Served("10.0.0.1", 81, Some(info("web", "ns", ""))),
            ApplySlice(s("ns/svc-c", "svc", &[82], &["10.0.0.9=web"])),
            Served("10.0.0.9", 82, None),
        ]);
    }

    #[test]
    fn test_non_uuid_uids_are_compared() {
        let web = |uid| pod("ns", "web", uid, &["10.0.0.1"], &[]);
        run(vec![
            ApplyPod(web("custom-uid-1")),
            ApplySlice(s("ns/svc-a", "svc", &[80], &["10.0.0.1=web/custom-uid-1"])),
            ApplySlice(s("ns/svc-b", "svc", &[81], &["10.0.0.1=web/custom-uid-2"])),
            Served("10.0.0.1", 80, Some(info("web", "ns", "svc"))),
            // custom-uid-2 is an incarnation the pod store has not seen: the slice is ahead.
            Served("10.0.0.1", 81, Some(info("web", "ns", "svc"))),
            // A Delete with another non-UUID uid keeps the pod, and makes that uid's claim stale.
            DeletePod(web("custom-uid-2")),
            Served("10.0.0.1", 80, Some(info("web", "ns", "svc"))),
            Served("10.0.0.1", 81, Some(info("web", "ns", ""))),
            DeletePod(web("custom-uid-1")),
            Served("10.0.0.1", 80, None),
        ]);
    }

    #[test]
    fn test_slice_for_unseen_pod_is_used_until_the_pod_is_deleted() {
        let svc = || s("ns/svc-a", "svc", &[80], &["10.0.0.1=web/u1"]);
        let web = || pod("ns", "web", "u1", &["10.0.0.1"], &[]);
        run(vec![
            // The slice can arrive before its pod: a pod the store has never had is trusted.
            ApplySlice(svc()),
            Served("10.0.0.1", 80, Some(info("web", "ns", "svc"))),
            ApplyPod(web()),
            Served("10.0.0.1", 80, Some(info("web", "ns", "svc"))),
            // Once deleted, a slice that still lists it is stale.
            DeletePod(web()),
            Served("10.0.0.1", 80, None),
            // Re-applying the stale slice changes nothing.
            ApplySlice(svc()),
            Served("10.0.0.1", 80, None),
            // A recreated pod with the same name and a new uid is not the deleted one.
            ApplySlice(s("ns/svc-a", "svc", &[80], &["10.0.0.2=web/u2"])),
            Served("10.0.0.2", 80, Some(info("web", "ns", "svc"))),
        ]);
    }

    // F6: an old pod's late Added after the new pod's slice does not name the old pod.
    #[test]
    fn test_late_added_of_old_pod_after_new_pods_slice() {
        run(vec![
            // The slice stream is ahead: the IP's new pod is listed, its pod event not seen yet.
            ApplySlice(s("ns-a/web-a", "web", &[80], &["fd00::1=web-1/u2"])),
            // The pod stream is behind: the old pod's Added arrives now.
            ApplyPod(pod("ns-a", "web-0", "u1", &["fd00::1"], &[80])),
            Served("fd00::1", 80, Some(info("web-1", "ns-a", "web"))),
            Served("fd00::1", 9090, None),
            ByIp("fd00::1", Some(info("web-1", "ns-a", "web"))),
            Mapped("fd00::1", vec![info("web-1", "ns-a", "web")]),
        ]);
    }

    // F2 variant / F11: a recreated pod (same name and IP); the old incarnation's Added arrives
    // after the new slice. The slice is ahead of the pod store: name and Service stay.
    #[test]
    fn test_old_incarnation_added_after_new_slice() {
        run(vec![
            ApplySlice(s("ns-a/web-a", "web", &[80], &["10.0.0.1=api-0/u2"])),
            ApplyPod(pod("ns-a", "api-0", "u1", &["10.0.0.1"], &[80])),
            Served("10.0.0.1", 80, Some(info("api-0", "ns-a", "web"))),
            ApplyPod(pod("ns-a", "api-0", "u2", &["10.0.0.1"], &[])),
            Served("10.0.0.1", 80, Some(info("api-0", "ns-a", "web"))),
        ]);
    }

    // F10: a slice gives a pod-network IP to a recreated pod the store holds only as an old
    // Pending record, while a terminating pod still has the IP in the store.
    #[test]
    fn test_slice_ahead_names_new_pod_not_terminating_one() {
        let api = || pod("ns-a", "api-0", "u1", &["10.0.0.1"], &[]);
        run(vec![
            ApplySlice(s("ns-a/web-a", "web", &[80], &["10.0.0.1=web-0/u3"])),
            ApplyPod(api()),
            ApplyPod(api().terminating()),
            ApplyPod(pod("ns-a", "web-0", "u2", &[], &[])),
            Served("10.0.0.1", 80, Some(info("web-0", "ns-a", "web"))),
            Served("10.0.0.1", 9090, None),
            ByIp("10.0.0.1", Some(info("web-0", "ns-a", "web"))),
        ]);
    }

    // F14 and the local Reused hunt: api-0 finished on 10.0.0.1; web-0, deleted once while
    // Pending (never had the IP), is recreated there and a slice lists it without a uid before
    // the pod stream delivers it. The claim is not the deleted incarnation's: web-0 is named,
    // and api-0 is not listed through its old slice.
    #[test]
    fn test_uidless_claim_not_matched_to_deleted_incarnation_without_the_ip() {
        let api = || pod("ns-a", "api-0", "u1", &["10.0.0.1"], &[]);
        let web = || pod("ns-a", "web-0", "u2", &[], &[]);
        run(vec![
            ApplyPod(api()),
            ApplySlice(s("ns-a/web-a", "web", &[80], &["10.0.0.1=api-0/u1"])),
            ApplyPod(web()),
            DeletePod(web()),
            ApplyPod(phase(api(), "Succeeded")),
            ApplySlice(s("ns-a/api-a", "api", &[80], &["10.0.0.1=web-0"])),
            Served("10.0.0.1", 80, Some(info("web-0", "ns-a", "api"))),
            ByIp("10.0.0.1", Some(info("web-0", "ns-a", "api"))),
            Mapped("10.0.0.1", vec![info("web-0", "ns-a", "api")]),
            // web-0 arrives on the pod stream with the IP: it is still named.
            ApplyPod(pod("ns-a", "web-0", "u3", &["10.0.0.1"], &[])),
            Served("10.0.0.1", 80, Some(info("web-0", "ns-a", "api"))),
        ]);
    }

    // F15: a slice without uids lists api-0 at 10.0.0.2; api-0 is deleted and recreated
    // there before the slice update. The slice predates the new incarnation: its Service
    // is not given to it.
    #[test]
    fn test_uidless_claim_older_than_incarnation_is_stale() {
        let old = || pod("ns-b", "api-0", "u1", &["10.0.0.2"], &[]);
        let web = || s("ns-b/web-a", "web", &[80], &["10.0.0.2=api-0"]);
        run(vec![
            ApplyPod(old().rv(1)),
            ApplySlice(web().rv(2)),
            DeletePod(old().rv(3)),
            ApplyPod(pod("ns-b", "api-0", "u2", &["10.0.0.2"], &[]).rv(4)),
            Served("10.0.0.2", 80, Some(info("api-0", "ns-b", ""))),
            ByIp("10.0.0.2", Some(info("api-0", "ns-b", ""))),
            // The slice is rewritten for the new incarnation: its Service is back.
            ApplySlice(web().rv(5)),
            Served("10.0.0.2", 80, Some(info("api-0", "ns-b", "web"))),
        ]);
    }

    // random/1698: a late Delete without uid of an earlier web-0 (it leaves the stored web-0
    // in place) does not make a slice without uids that lists the stored one stale.
    #[test]
    fn test_late_uidless_delete_keeps_service_of_survivor() {
        run(vec![
            ApplyPod(pod("ns-a", "web-0", "u2", &["10.0.0.2"], &[]).rv(5)),
            ApplySlice(s("ns-a/web-1", "web", &[80], &["10.0.0.2=web-0"]).rv(6)),
            DeletePod(pod("ns-a", "web-0", "", &["fd00::1"], &[]).rv(9)),
            Served("10.0.0.2", 80, Some(info("web-0", "ns-a", "web"))),
            ByIp("10.0.0.2", Some(info("web-0", "ns-a", "web"))),
        ]);
    }

    // ---- Relist gaps: slices listing uids the pod stream never delivered.

    /// The pod watch has a gap: api-0 (u1) is created and deleted, and api-0 (u2) created,
    /// while it is down; the relist shows only u2, whose Delete then arrives. A slice listing
    /// u1, which the pod stream never delivered, arrives last.
    fn relist_gap_then_slice_for_undelivered_uid() -> Vec<Step> {
        // resourceVersions: slice listing u1 written at 2 (delivered late), u1 deleted and u2
        // created during the gap, relist at 5, u2 deleted at 6.
        let u2 = || pod("ns-a", "api-0", "u2", &["10.0.0.1"], &[]);
        vec![
            ListPods(vec![u2().rv(5)]),
            DeletePod(u2().rv(6)),
            ApplySlice(s("ns-a/web-a", "web", &[80], &["10.0.0.1=api-0/u1"]).rv(2)),
        ]
    }

    // A slice written after the relist lists a pod the pod stream has not delivered yet: it
    // is newer than the list, so valid.
    #[test]
    fn test_unseen_uid_in_slice_newer_than_relist_is_valid() {
        run(vec![
            ListPods(vec![]),
            ApplyPod(pod("ns-a", "other", "u8", &["10.0.0.9"], &[]).rv(5)),
            ListPods(vec![]),
            ApplySlice(s("ns-a/web-a", "web", &[80], &["10.0.0.1=web-0/u1"]).rv(7)),
            Served("10.0.0.1", 80, Some(info("web-0", "ns-a", "web"))),
            ByIp("10.0.0.1", Some(info("web-0", "ns-a", "web"))),
        ]);
    }

    // F12: a slice lists a pod never delivered; the pod is deleted during a gap and a relist
    // follows: the slice names it until the endpoints controller's update arrives.
    #[test]
    fn test_undelivered_pod_deleted_in_gap_named_until_the_slice_updates() {
        run(vec![
            ApplySlice(s("ns-a/web-a", "web", &[80], &["10.0.0.1=web-0/u1"]).rv(2)),
            Served("10.0.0.1", 80, Some(info("web-0", "ns-a", "web"))),
            ListPods(vec![pod("zz", "s", "u0", &["10.9.0.1"], &[]).rv(4)]),
            Served("10.0.0.1", 80, Some(info("web-0", "ns-a", "web"))),
            ApplySlice(s("ns-a/web-a", "web", &[80], &[]).rv(5)),
            Served("10.0.0.1", 80, None),
            ByIp("10.0.0.1", None),
            Mapped("10.0.0.1", vec![]),
        ]);
    }

    // Q1, strict ruling: after a relist, a uid the pod stream never delivered names no pod.
    #[test]
    fn test_undelivered_uid_after_relist_names_no_pod() {
        let then = vec![
            Served("10.0.0.1", 80, None),
            ByIp("10.0.0.1", None),
            Mapped("10.0.0.1", vec![]),
            // Its Service is not given to another pod on the IP either: that pod, which got the
            // IP since, is named without it (V5).
            ApplyPod(pod("ns-b", "other", "u9", &["10.0.0.1"], &[80])),
            Served("10.0.0.1", 80, Some(info("other", "ns-b", ""))),
            ByIp("10.0.0.1", Some(info("other", "ns-b", ""))),
            // Once the uid shows up on the pod stream it is named.
            ApplyPod(pod("ns-a", "api-0", "u1", &["10.0.0.1"], &[])),
            Served("10.0.0.1", 80, Some(info("api-0", "ns-a", "web"))),
        ];
        run([relist_gap_then_slice_for_undelivered_uid(), then].concat());
    }

    #[test]
    fn test_undelivered_uid_after_relist_until_slice_updates() {
        let then = vec![
            ApplyPod(pod("ns-b", "other", "u9", &["10.0.0.1"], &[])),
            Served("10.0.0.1", 80, Some(info("other", "ns-b", ""))),
            ApplySlice(s("ns-a/web-a", "web", &[80], &[])),
            Served("10.0.0.1", 80, Some(info("other", "ns-b", ""))),
        ];
        run([relist_gap_then_slice_for_undelivered_uid(), then].concat());
    }

    // Without a relist, the same slice is ahead of the pod store and names its pod.
    #[test]
    fn test_undelivered_uid_without_relist_is_newer() {
        let u2 = || pod("ns-a", "api-0", "u2", &["10.0.0.1"], &[]);
        run(vec![
            ApplyPod(u2()),
            DeletePod(u2()),
            ApplySlice(s("ns-a/web-a", "web", &[80], &["10.0.0.1=api-0/u3"])),
            Served("10.0.0.1", 80, Some(info("api-0", "ns-a", "web"))),
            ByIp("10.0.0.1", Some(info("api-0", "ns-a", "web"))),
        ]);
    }

    // FINDINGS-b230439 relist-gap hunt: as F12, with an empty relist.
    #[test]
    fn test_undelivered_pod_deleted_in_gap_empty_relist_named_until_the_slice_updates() {
        run(vec![
            ApplySlice(s("ns-a/web-a", "web", &[80], &["10.0.0.1=web-0/u1"]).rv(2)),
            ListPods(vec![]),
            Served("10.0.0.1", 80, Some(info("web-0", "ns-a", "web"))),
            ByIp("10.0.0.1", Some(info("web-0", "ns-a", "web"))),
            Mapped("10.0.0.1", vec![info("web-0", "ns-a", "web")]),
            // A slice written after that list may name a pod created since: valid.
            ApplySlice(s("ns-a/web-a", "web", &[80], &["10.0.0.1=web-1/u2"]).rv(3)),
            Served("10.0.0.1", 80, Some(info("web-1", "ns-a", "web"))),
        ]);
    }

    // V5: a slice older than the gap relist lists a uid deleted in the gap; the relist has
    // the name's new incarnation on the IP. That pod is named (without the old claim's
    // Service), and kept in the IP mapping.
    #[test]
    fn test_gap_claim_does_not_hide_listed_owner() {
        run(vec![
            ListPods(vec![pod("ns-a", "web-0", "u2", &["10.0.0.1"], &[]).rv(5)]),
            ApplySlice(s("ns-a/web-a", "web", &[80], &["10.0.0.1=web-0/u1"]).rv(2)),
            ByIp("10.0.0.1", Some(info("web-0", "ns-a", ""))),
            Served("10.0.0.1", 80, Some(info("web-0", "ns-a", ""))),
            Mapped("10.0.0.1", vec![info("web-0", "ns-a", "")]),
        ]);
    }

    // Watch-failures hunt: web-0 is recreated during a pod watch gap and the store has the
    // new incarnation at 10.0.0.2; a slice older than it lists an earlier incarnation at
    // 10.0.0.1. That incarnation is gone: 10.0.0.1 names nobody.
    #[test]
    fn test_slice_older_than_stored_incarnation_lists_a_gone_one() {
        run(vec![
            ListPods(vec![]),
            ApplyPod(pod("ns-a", "web-0", "u3", &["10.0.0.2"], &[]).rv(9)),
            ApplySlice(s("ns-a/web-a", "web", &[80], &["10.0.0.1=web-0/u1"]).rv(4)),
            Served("10.0.0.1", 80, None),
            ByIp("10.0.0.1", None),
            // A slice newer than the stored incarnation lists one the store has not seen yet.
            ApplySlice(s("ns-a/web-a", "web", &[80], &["10.0.0.1=web-0/u4"]).rv(11)),
            Served("10.0.0.1", 80, Some(info("web-0", "ns-a", "web"))),
        ]);
    }

    // Relist-gap hunt: a slice written before web-0 got 10.0.0.3 lists web-1 there (never on
    // the pod stream, deleted in a gap) and arrives after web-0's Added. Until the slice
    // update, web-1 is named (temporary mislabel); then web-0.
    #[test]
    fn test_listing_older_than_live_holder_named_until_the_slice_updates() {
        run(vec![
            ListPods(vec![]),
            ApplyPod(pod("ns-a", "web-0", "u2", &["10.0.0.3"], &[]).rv(10)),
            ApplySlice(s("ns-a/web-a", "web", &[80], &["10.0.0.3=web-1/u1"]).rv(6)),
            Served("10.0.0.3", 80, Some(info("web-1", "ns-a", "web"))),
            ByIp("10.0.0.3", Some(info("web-1", "ns-a", "web"))),
            ApplySlice(s("ns-a/web-a", "web", &[80], &[]).rv(11)),
            Served("10.0.0.3", 80, Some(info("web-0", "ns-a", ""))),
            ByIp("10.0.0.3", Some(info("web-0", "ns-a", ""))),
        ]);
    }

    // After a gap relist, a claim of a pod gone before the list is taken as ahead of the pod
    // store: it is named, and contests the terminating holder, until the slice drops it.
    #[test]
    fn test_gap_claim_contests_terminating_holder_until_the_slice_drops_it() {
        run(vec![
            ApplySlice(s("ns-a/web-a", "web", &[80], &["10.0.0.1=web-0/u1"]).rv(2)),
            ListPods(vec![pod("ns-b", "api-0", "u7", &["10.0.0.1"], &[])
                .terminating()
                .rv(1)]),
            Served("10.0.0.1", 80, Some(info("web-0", "ns-a", "web"))),
            Served("10.0.0.1", 8080, None),
            ByIp("10.0.0.1", Some(info("web-0", "ns-a", "web"))),
            ApplySlice(s("ns-a/web-a", "web", &[80], &[]).rv(3)),
            Served("10.0.0.1", 80, Some(info("api-0", "ns-b", ""))),
            ByIp("10.0.0.1", Some(info("api-0", "ns-b", ""))),
        ]);
    }

    // Relist-gap hunt: after a pod relist, a slice still lists ns-b/web-1 (gone before the
    // list) at 10.0.0.4, where the store has ns-a/web-1, terminating. The listing is taken as
    // ahead of the pod store until the endpoints controller drops it (temporary mislabel).
    #[test]
    fn test_gap_claim_named_until_the_slice_drops_it() {
        run(vec![
            ApplySlice(s("ns-a/web-a", "web", &[80], &["10.0.0.4=web-1/u1"]).rv(2)),
            ApplySlice(s("ns-b/web-b", "web", &[8080], &["10.0.0.4=web-1/u4"]).rv(5)),
            ListPods(vec![pod("ns-a", "web-1", "u1", &["10.0.0.4"], &[])
                .terminating()
                .rv(3)]),
            ByIp("10.0.0.4", Some(info("web-1", "ns-b", "web"))),
            Served("10.0.0.4", 80, None),
            Served("10.0.0.4", 8080, Some(info("web-1", "ns-b", "web"))),
            Mapped("10.0.0.4", vec![info("web-1", "ns-b", "web")]),
            // The controller drops the gone pod: the store's pod is named again.
            ApplySlice(s("ns-b/web-b", "web", &[8080], &[]).rv(6)),
            ByIp("10.0.0.4", Some(info("web-1", "ns-a", "web"))),
            Served("10.0.0.4", 80, Some(info("web-1", "ns-a", "web"))),
            Served("10.0.0.4", 8080, Some(info("web-1", "ns-a", ""))),
        ]);
    }

    // ---- Terminating pods and listings, and who holds a reused IP (F4, M2, V6).

    // F4: a terminating dual-stack pod loses its secondary IP to the pod that got it later.
    #[test]
    fn test_terminating_dual_stack_pod_loses_reused_secondary_ip() {
        let old = || pod("ns-b", "web-0", "u1", &["10.0.0.2", "fd00::2"], &[80]);
        run(vec![
            ApplyPod(old()),
            ApplyPod(old().terminating()),
            ApplyPod(pod(
                "ns-a",
                "api-0",
                "u2",
                &["10.0.0.4", "fd00::2"],
                &[8080],
            )),
            Served("fd00::2", 80, Some(info("api-0", "ns-a", ""))),
            ByIp("fd00::2", Some(info("api-0", "ns-a", ""))),
            // Its primary IP is still its own.
            Served("10.0.0.2", 80, Some(info("web-0", "ns-b", ""))),
            // An update of the old pod does not take the IP back, nor does the new pod leaving.
            ApplyPod(old().terminating()),
            Served("fd00::2", 80, Some(info("api-0", "ns-a", ""))),
            DeletePod(pod("ns-a", "api-0", "u2", &[], &[])),
            Served("fd00::2", 80, None),
        ]);
    }

    #[test]
    fn test_terminating_pod_loses_ip_to_new_pod() {
        run(vec![
            ApplyPod(pod("ns", "old", "u1", &["10.0.0.1"], &[80]).terminating()),
            Served("10.0.0.1", 80, Some(info("old", "ns", ""))),
            ApplyPod(pod("ns", "new", "u2", &["10.0.0.1"], &[80])),
            Served("10.0.0.1", 80, Some(info("new", "ns", ""))),
        ]);
    }

    #[test]
    fn test_ip_reused_by_new_pod_before_slice_update() {
        let old = || pod("ns", "old", "u1", &["10.0.0.1"], &[]);
        run(vec![
            ApplyPod(old()),
            ApplySlice(s("ns/svc-a", "svc", &[80], &["10.0.0.1=old/u1"])),
            DeletePod(old()),
            // A new pod, in no Service, gets the IP and declares the port.
            ApplyPod(pod("ns", "new", "u2", &["10.0.0.1"], &[80])),
            Served("10.0.0.1", 80, Some(info("new", "ns", ""))),
            // Without a port too: the old pod's slice entry is stale (V6).
            ByIp("10.0.0.1", Some(info("new", "ns", ""))),
            ApplySlice(s("ns/svc-a", "svc", &[80], &[])),
            ByIp("10.0.0.1", Some(info("new", "ns", ""))),
        ]);
    }

    // M2: ns-b/web-1 terminates at 10.0.0.3; ns-a/web-1 gets the IP and is deleted. The
    // terminating pod released the IP for good: an update of it does not take it back.
    #[test]
    fn test_pod_that_lost_its_ip_does_not_get_it_back() {
        let old = || pod("ns-b", "web-1", "u1", &["10.0.0.3"], &[]);
        let new = || pod("ns-a", "web-1", "u2", &["10.0.0.3"], &[]);
        run(vec![
            ApplyPod(old()),
            ApplyPod(old().terminating()),
            ApplyPod(new()),
            Served("10.0.0.3", 80, Some(info("web-1", "ns-a", ""))),
            DeletePod(new()),
            ApplyPod(old().terminating()),
            Served("10.0.0.3", 80, None),
            ByIp("10.0.0.3", None),
            Mapped("10.0.0.3", vec![]),
        ]);
    }

    // A relist shows two pods on one pod-network IP, the terminating one listed last: the one
    // not terminating got it after, and holds it.
    #[test]
    fn test_listed_pod_not_terminating_holds_ip_over_terminating_one() {
        run(vec![
            ListPods(vec![
                pod("ns-a", "web-1", "u2", &["10.0.0.3"], &[]),
                pod("ns-b", "web-1", "u1", &["10.0.0.3"], &[]).terminating(),
            ]),
            Served("10.0.0.3", 80, Some(info("web-1", "ns-a", ""))),
        ]);
    }

    // Relist-gap hunt (M2 through slices): ns-a/web-1 is listed at 10.0.0.4, then ns-b/web-1
    // is listed there by a later slice version, which then stops listing it. ns-a/web-1 is
    // named (temporary mislabel) until the later holder reaches the pod store.
    #[test]
    fn test_pod_listed_before_a_later_holder_named_until_that_holder_arrives() {
        run(vec![
            ApplySlice(s("ns-a/web-a", "web", &[80], &["10.0.0.4=web-1/u1"]).rv(2)),
            ApplySlice(s("ns-b/web-b", "web", &[80], &["10.0.0.4=web-1/u2"]).rv(5)),
            ApplySlice(s("ns-b/web-b", "web", &[80], &["10.0.0.1=web-0/u3"]).rv(7)),
            Served("10.0.0.4", 80, Some(info("web-1", "ns-a", "web"))),
            ByIp("10.0.0.4", Some(info("web-1", "ns-a", "web"))),
            ApplyPod(
                pod("ns-a", "web-1", "u1", &["10.0.0.4"], &[])
                    .terminating()
                    .rv(3),
            ),
            Served("10.0.0.4", 80, Some(info("web-1", "ns-a", "web"))),
            // The later holder reaches the pod store: it is named.
            ApplyPod(pod("ns-b", "web-1", "u2", &["10.0.0.4"], &[]).rv(4)),
            Served("10.0.0.4", 80, Some(info("web-1", "ns-b", ""))),
            ByIp("10.0.0.4", Some(info("web-1", "ns-b", ""))),
        ]);
    }

    // Reused hunt: ns-b/web-1 is listed on 80 at 10.0.0.3; later api-0 is listed there on
    // the mesh ports; no pod reached the store. Port 80 stays ns-b/web-1's until its slice
    // drops it (temporary mislabel when it released the IP to api-0).
    #[test]
    fn test_older_listing_on_other_port_named_until_its_slice_drops_it() {
        run(vec![
            ApplySlice(s("ns-b/web-b", "web", &[80], &["10.0.0.3=web-1/u1"]).rv(2)),
            ApplySlice(s("ns-a/web-a", "web", &[15006, 15008], &["10.0.0.3=api-0/u2"]).rv(5)),
            Served("10.0.0.3", 80, Some(info("web-1", "ns-b", "web"))),
            ByIp("10.0.0.3", None),
            Served("10.0.0.3", 15006, Some(info("api-0", "ns-a", "web"))),
            ApplySlice(s("ns-b/web-b", "web", &[80], &[]).rv(6)),
            Served("10.0.0.3", 80, None),
            ByIp("10.0.0.3", Some(info("api-0", "ns-a", "web"))),
        ]);
    }

    // Relist-gap hunt: the store has ns-a/web-1, terminating, at 10.0.0.4; a slice lists
    // ns-b/web-1 there, live, later than the store knows ns-a/web-1, and ns-b/web-1 is deleted
    // before the pod stream delivers it (a watch gap). ns-a/web-1 is named until it finishes
    // terminating (a mislabel bounded by its grace period, if it had let the IP go).
    #[test]
    fn test_terminating_store_pod_named_after_a_later_holder_was_deleted() {
        run(vec![
            ApplySlice(s("ns-a/web-a", "web", &[80], &["10.0.0.4=web-1/u1"]).rv(2)),
            ApplyPod(
                pod("ns-a", "web-1", "u1", &["10.0.0.4"], &[])
                    .terminating()
                    .rv(3),
            ),
            ApplySlice(s("ns-b/web-b", "web", &[80], &["10.0.0.4=web-1/u2"]).rv(5)),
            // ns-b/web-1 is deleted before the pod stream delivers it.
            DeletePod(pod("ns-b", "web-1", "u2", &["10.0.0.4"], &[]).rv(6)),
            Served("10.0.0.4", 80, Some(info("web-1", "ns-a", "web"))),
            ByIp("10.0.0.4", Some(info("web-1", "ns-a", "web"))),
            // ns-a/web-1 finishes terminating: gone from the store and its slice.
            DeletePod(
                pod("ns-a", "web-1", "u1", &["10.0.0.4"], &[])
                    .terminating()
                    .rv(8),
            ),
            ApplySlice(s("ns-a/web-a", "web", &[80], &[]).rv(9)),
            Served("10.0.0.4", 80, None),
            ByIp("10.0.0.4", None),
        ]);
    }

    // V6 guard: the old holder's endpoint, terminating, is re-listed after the new holder got
    // the IP: a terminating listing does not supersede the new holder.
    #[test]
    fn test_terminating_listing_does_not_supersede_new_holder() {
        let old = || pod("ns-b", "web-0", "u1", &["10.0.0.3"], &[]);
        let old_listing = s("ns-b/web-b", "web", &[8080], &["10.0.0.3=web-0/u1"]);
        run(vec![
            ApplyPod(old().rv(1)),
            ApplyPod(old().terminating().rv(2)),
            ApplyPod(pod("ns-a", "web-0", "u2", &["10.0.0.3"], &[]).rv(3)),
            ApplySlice(s("ns-a/api-a", "api", &[80], &["10.0.0.3=web-0/u2"]).rv(4)),
            ApplySlice(old_listing.terminating().rv(7)),
            ByIp("10.0.0.3", Some(info("web-0", "ns-a", "api"))),
            Served("10.0.0.3", 80, Some(info("web-0", "ns-a", "api"))),
            Served("10.0.0.3", 8080, Some(info("web-0", "ns-a", ""))),
        ]);
    }

    // random/1792: ns-a/web-0 took 10.0.0.3 from the terminating ns-b/api-0, then started
    // terminating itself; api-0 is listed there again, terminating. The store knows api-0
    // lost the IP: web-0 is still named.
    #[test]
    fn test_listing_of_pod_known_to_have_lost_the_ip_does_not_supersede() {
        let api = || pod("ns-b", "api-0", "u1", &["10.0.0.3"], &[]);
        let web = || pod("ns-a", "web-0", "u2", &["10.0.0.3"], &[80]);
        let api_listing = s("ns-b/api-b", "api", &[80], &["10.0.0.3=api-0/u1"]);
        run(vec![
            ApplyPod(api().rv(1)),
            ApplyPod(api().terminating().rv(2)),
            ApplyPod(web().rv(3)),
            ApplyPod(web().terminating().rv(5)),
            ApplySlice(api_listing.terminating().rv(7)),
            Served("10.0.0.3", 80, Some(info("web-0", "ns-a", ""))),
            ByIp("10.0.0.3", Some(info("web-0", "ns-a", ""))),
        ]);
    }

    // Relist-gap hunt: ns-b/web-1 (never on the pod stream) was listed at 10.0.0.4, the last
    // time terminating, after ns-a/web-1 there started terminating; the slice then drops it.
    // ns-a/web-1 may have let the IP go to it, but nothing else claims the IP now: it is named
    // until it finishes terminating.
    #[test]
    fn test_terminating_store_pod_after_dropped_terminating_listing() {
        let ns_b = |endpoints: &[&str]| s("ns-b/web-b", "web", &[80], endpoints);
        let ns_a = || pod("ns-a", "web-1", "u1", &["10.0.0.4"], &[]).terminating();
        run(vec![
            ApplySlice(s("ns-a/web-a", "web", &[80], &["10.0.0.4=web-1/u1"]).rv(2)),
            ApplyPod(ns_a().rv(3)),
            ApplySlice(ns_b(&["10.0.0.4=web-1/u2"]).rv(5).terminating()),
            ApplySlice(ns_b(&[]).rv(8)),
            ApplyPod(pod("ns-b", "web-1", "u3", &["10.0.0.1"], &[]).rv(7)),
            Served("10.0.0.4", 80, Some(info("web-1", "ns-a", "web"))),
            ByIp("10.0.0.4", Some(info("web-1", "ns-a", "web"))),
            DeletePod(ns_a().rv(9)),
            ApplySlice(s("ns-a/web-a", "web", &[80], &[]).rv(10)),
            Served("10.0.0.4", 80, None),
            ByIp("10.0.0.4", None),
        ]);
    }

    // ---- Several pods on one IP: hostNetwork pods on a node IP (F1, F3, KB8, F9, F13, F16)
    // and the V2 ruling.

    // F1: a node IP is named by IP only when no other pod, portless ones included, shares it.
    #[test]
    fn test_node_ip_not_named_after_the_only_port_declaring_pod() {
        run(vec![
            ApplyPod(host_pod("ns-a", "web-0", "u1", &["10.1.0.1"], &[])),
            ApplyPod(host_pod("ns-a", "api-0", "u2", &["10.1.0.1"], &[8080])),
            ApplyPod(host_pod("ns-a", "web-1", "u3", &["10.1.0.1"], &[])),
            ByIp("10.1.0.1", None),
            Check(|c, at| assert_eq!(server(c, "10.1.0.1", 8080, NOWHERE).1, None, "{at}")),
            // By port the declaring pod is still named.
            Served("10.1.0.1", 8080, Some(info("api-0", "ns-a", ""))),
        ]);
    }

    // F3: portless hostNetwork pods are listed in the IP mapping.
    #[test]
    fn test_portless_host_network_pods_in_mapping() {
        run(vec![
            ApplyPod(host_pod("ns-a", "web-0", "u1", &["10.1.0.1"], &[])),
            ApplyPod(host_pod("ns-a", "web-1", "u2", &["10.1.0.1"], &[])),
            Mapped(
                "10.1.0.1",
                vec![info("web-0", "ns-a", ""), info("web-1", "ns-a", "")],
            ),
        ]);
    }

    // KB8: same-name hostNetwork pods in two namespaces are two pods.
    #[test]
    fn test_same_name_host_network_pods_in_two_namespaces() {
        run(vec![
            ApplyPod(host_pod("ns-a", "web-0", "u1", &["10.1.0.1"], &[80])),
            ApplyPod(host_pod("ns-b", "web-0", "u2", &["10.1.0.1"], &[81])),
            ByIp("10.1.0.1", None),
            Served("10.1.0.1", 81, Some(info("web-0", "ns-b", ""))),
        ]);
    }

    #[test]
    fn test_host_network_pods_resolved_by_port_only() {
        let system = |name, uid, port| host_pod("kube-system", name, uid, &["10.0.0.9"], &[port]);
        run(vec![
            ApplyPod(system("exporter", "u1", 9100)),
            ApplyPod(system("proxy", "u2", 8080)),
            Served("10.0.0.9", 9100, Some(info("exporter", "kube-system", ""))),
            Served("10.0.0.9", 8080, Some(info("proxy", "kube-system", ""))),
            Served("10.0.0.9", 22, None),
            // Several pods on the node IP: the end without a port is not named.
            ByIp("10.0.0.9", None),
            // Two pods claiming one port: never guess.
            ApplyPod(system("exporter-2", "u3", 9100)),
            Served("10.0.0.9", 9100, None),
            // The IP mapping still lists every pod on the node IP.
            Check(|c, at| {
                assert_eq!(
                    c.get_ip_to_pod_mapping(&[]).get(&ip("10.0.0.9")),
                    Some(&HashSet::from([
                        info("exporter", "kube-system", ""),
                        info("exporter-2", "kube-system", ""),
                        info("proxy", "kube-system", ""),
                    ])),
                    "{at}"
                )
            }),
        ]);
    }

    // F16: hostNetwork web-0 declares 80; a Service lists hostNetwork web-1 (another
    // namespace) on 80 of the same node IP. Two candidates that share nothing: no answer.
    #[test]
    fn test_declared_host_port_and_slice_pod_on_one_port_name_nothing() {
        run(vec![
            ApplyPod(host_pod("ns-a", "web-0", "u1", &["10.1.0.1"], &[80])),
            ApplyPod(host_pod("ns-b", "web-1", "u2", &["10.1.0.1"], &[8080])),
            ApplySlice(s("ns-b/web-a", "web", &[80], &["10.1.0.1=web-1/u2"])),
            Served("10.1.0.1", 80, None),
            Served("10.1.0.1", 8080, Some(info("web-1", "ns-b", ""))),
        ]);
    }

    // F9: two recreated hostNetwork pods listed by a slice; the pod stream still has a stale
    // Pending record of one of them. The node IP is shared: no pod is named, only the
    // namespace and Service they all share (V2 ruling).
    #[test]
    fn test_slice_ahead_of_stale_pending_record_on_node_ip() {
        let listed = ["10.1.0.1=web-1/u3", "10.1.0.1=web-0/u2"];
        run(vec![
            ApplySlice(s("ns-a/web-a", "web", &[80], &listed)),
            ApplyPod(host_pod("ns-a", "web-0", "u2", &["10.1.0.1"], &[])),
            // The old, Pending incarnation of web-1 (no IP) arrives late.
            ApplyPod(pod("ns-a", "web-1", "u1", &[], &[])),
            ByIp("10.1.0.1", Some(info("", "ns-a", "web"))),
            Served("10.1.0.1", 80, Some(info("", "ns-a", "web"))),
            // The new incarnation arrives: still two pods on the node IP.
            ApplyPod(host_pod("ns-a", "web-1", "u3", &["10.1.0.1"], &[])),
            ByIp("10.1.0.1", Some(info("", "ns-a", "web"))),
            Served("10.1.0.1", 80, Some(info("", "ns-a", "web"))),
        ]);
    }

    // F13: web-1 was deleted while Pending (it never had the node IP); web-0 and a new web-1
    // run hostNetwork there, listed by a slice without uids before the pods arrive. The stale
    // web-1 events do not make web-0 the one pod.
    #[test]
    fn test_uidless_claims_on_node_ip_after_stale_delete() {
        let stale = || pod("ns-a", "web-1", "u1", &[], &[]);
        run(vec![
            ApplySlice(s(
                "ns-a/web-a",
                "web",
                &[80],
                &["10.1.0.1=web-1", "10.1.0.1=web-0"],
            )),
            ApplyPod(stale()),
            DeletePod(stale()),
            ByIp("10.1.0.1", Some(info("", "ns-a", "web"))),
            Served("10.1.0.1", 80, Some(info("", "ns-a", "web"))),
        ]);
    }

    /// hostNetwork web-0 and web-1 on 10.1.0.1 in `namespaces`, each listed on 80 by a
    /// `web` slice of its namespace (one slice when both share it), pods or slices first.
    fn two_on_node_ip(namespaces: [&str; 2], pods_first: bool) -> Vec<Step> {
        let pods = vec![
            ApplyPod(host_pod(namespaces[0], "web-0", "u1", &["10.1.0.1"], &[])),
            ApplyPod(host_pod(namespaces[1], "web-1", "u2", &["10.1.0.1"], &[])),
        ];
        let (web_0, web_1) = ("10.1.0.1=web-0/u1", "10.1.0.1=web-1/u2");
        let web = |namespace, endpoints: &[&str]| {
            ApplySlice(s(&format!("{namespace}/web-a"), "web", &[80], endpoints))
        };
        let slices = if namespaces[0] == namespaces[1] {
            vec![web(namespaces[0], &[web_0, web_1])]
        } else {
            vec![web(namespaces[0], &[web_0]), web(namespaces[1], &[web_1])]
        };
        if pods_first {
            [vec![Synced], pods, slices].concat()
        } else {
            [vec![Synced], slices, pods].concat()
        }
    }

    // V2 ruling: two hostNetwork pods listed on one ip:port; neither is named, the namespace
    // and Service they share are; before the pods arrive too.
    #[test]
    fn test_two_pods_on_one_ip_port_name_only_shared_service() {
        let named = || {
            vec![
                Served("10.1.0.1", 80, Some(info("", "ns-a", "web"))),
                ByIp("10.1.0.1", Some(info("", "ns-a", "web"))),
            ]
        };
        let listed = ["10.1.0.1=web-0/u1", "10.1.0.1=web-1/u2"];
        run([
            two_on_node_ip(["ns-a", "ns-a"], true),
            named(),
            two_on_node_ip(["ns-a", "ns-a"], false),
            named(),
            vec![Synced, ApplySlice(s("ns-a/web-a", "web", &[80], &listed))],
            named(),
        ]
        .concat());
    }

    // One of the pods is also behind a second Service on that port: the Service both are
    // behind is the certain part.
    #[test]
    fn test_two_pods_on_one_ip_port_name_the_service_common_to_both() {
        let then = vec![
            ApplySlice(s("ns-a/api-a", "api", &[80], &["10.1.0.1=web-0/u1"])),
            Served("10.1.0.1", 80, Some(info("", "ns-a", "web"))),
            ByIp("10.1.0.1", Some(info("", "ns-a", "web"))),
        ];
        run([two_on_node_ip(["ns-a", "ns-a"], true), then].concat());
    }

    // Same, but the pods are in two namespaces (KB8 shape): nothing is certain.
    #[test]
    fn test_two_pods_on_one_ip_port_in_two_namespaces_name_nothing() {
        let nothing = || vec![Served("10.1.0.1", 80, None), ByIp("10.1.0.1", None)];
        run([
            two_on_node_ip(["ns-a", "ns-b"], true),
            nothing(),
            two_on_node_ip(["ns-a", "ns-b"], false),
            nothing(),
        ]
        .concat());
    }

    // V2 map: a slice lists two live pods on one IP before the pods arrive (a node IP): the
    // IP mapping keeps both.
    #[test]
    fn test_slice_listing_two_live_pods_on_one_ip_keeps_both_in_mapping() {
        let listed = ["10.1.0.1=web-0/u1", "10.1.0.1=web-1/u2"];
        run(vec![
            ApplySlice(s("ns-a/web-a", "web", &[80], &listed)),
            Check(|c, at| {
                let mapping = c.get_ip_to_pod_mapping(&[ip("10.1.0.1")]);
                let pods = mapping.get(&ip("10.1.0.1")).unwrap();
                assert!(pods.contains(&info("web-0", "ns-a", "web")), "{at}");
                assert!(pods.contains(&info("web-1", "ns-a", "web")), "{at}");
                assert!(
                    pods.iter()
                        .all(|pod| pod.name.is_empty() || pod.service_name == "web"),
                    "{at}"
                );
            }),
        ]);
    }

    // Ambiguous hunt: three hostNetwork pods on the node IP, a Service lists two of them on
    // 80. By port the shared Service is the answer; the IP mapping lists the pods, not that
    // partial answer (the third pod is not behind the Service).
    #[test]
    fn test_ip_mapping_lists_pods_not_a_port_partial_answer() {
        let then = vec![
            ApplyPod(host_pod("ns-a", "api-0", "u9", &["10.1.0.1"], &[])),
            Served("10.1.0.1", 80, Some(info("", "ns-a", "web"))),
            Check(|c, at| {
                let mapping = c.get_ip_to_pod_mapping(&[ip("10.1.0.1")]);
                let pods = mapping.get(&ip("10.1.0.1")).unwrap();
                assert!(pods.iter().all(|pod| !pod.name.is_empty()), "{at}");
                assert!(pods.contains(&info("api-0", "ns-a", "")), "{at}");
            }),
        ];
        run([two_on_node_ip(["ns-a", "ns-a"], true), then].concat());
    }

    // ---- User-managed endpoints (no targetRef) and slices without a name.

    // V1: two selector-less Services list the same ip:port without a targetRef: the latest
    // slice wins, as the last writer did in main.
    #[test]
    fn test_user_managed_endpoints_on_one_ip_port() {
        run(vec![
            ApplySlice(s("ns-b/ext-b", "ext", &[80], &["10.0.0.2"])),
            ApplySlice(s("ns-a/ext-a", "ext", &[80], &["10.0.0.2"])),
            Served("10.0.0.2", 80, Some(info("", "ns-a", "ext"))),
            // Without a port, two Services in two namespaces cannot be told apart.
            ByIp("10.0.0.2", None),
            // The IP mapping lists both.
            Mapped(
                "10.0.0.2",
                vec![info("", "ns-a", "ext"), info("", "ns-b", "ext")],
            ),
        ]);
    }

    // V4: a user-managed endpoint on a pod's IP names a Service, not a pod: it does not block
    // naming the pod, by IP or on a port both list.
    #[test]
    fn test_user_managed_endpoint_does_not_block_pod() {
        run(vec![
            ApplySlice(s("ns-a/ext-a", "ext", &[80, 8080], &["10.0.0.1"])),
            ApplySlice(s("ns-a/web-a", "web", &[8080], &["10.0.0.1=web-0/u1"])),
            Served("10.0.0.1", 8080, Some(info("web-0", "ns-a", "web"))),
            ApplyPod(pod("ns-a", "web-0", "u1", &["10.0.0.1"], &[])),
            Served("10.0.0.1", 8080, Some(info("web-0", "ns-a", "web"))),
            ByIp("10.0.0.1", Some(info("web-0", "ns-a", "web"))),
            // Alone on its port, the user-managed endpoint is used as main does.
            Served("10.0.0.1", 80, Some(info("", "ns-a", "ext"))),
        ]);
    }

    #[test]
    fn test_non_pod_endpoints_are_used_as_is() {
        run(vec![
            ApplySlice(s("ns/external-a", "external", &[443], &["192.0.2.10"])),
            Served("192.0.2.10", 443, Some(info("", "ns", "external"))),
        ]);
    }

    #[test]
    fn test_slice_without_name_is_removed_by_content() {
        let unnamed = |mut slice: EndpointSlice| {
            slice.metadata.name = None;
            slice
        };
        let a = unnamed(s("ns/x", "svc", &[80], &["10.0.0.1=a"]));
        run(vec![
            Unsynced,
            ApplySlice(a.clone()),
            ApplySlice(unnamed(s("ns/x", "svc", &[80], &["10.0.0.2=b"]))),
            ServedSome("10.0.0.1", 80),
            ServedSome("10.0.0.2", 80),
            DeleteSlice(a),
            Served("10.0.0.1", 80, None),
            ServedSome("10.0.0.2", 80),
        ]);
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
