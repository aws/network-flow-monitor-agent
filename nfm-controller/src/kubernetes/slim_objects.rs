// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//! Watch-side views of Pod and EndpointSlice that deserialize only the fields the metadata
//! stores read. serde skips every other field (managedFields, annotations, other labels, env,
//! volumes, container statuses, ...) without allocating it. On a large cluster those make up
//! most of each object, and the watchers decode every pod in the cluster.
//!
//! Each view converts into the k8s-openapi type with only those fields set, so the stores take
//! the same types as before. A field `metadata_store` starts reading must be kept here too: the
//! test below decodes the same objects both ways and compares what the stores answer.

use std::borrow::Cow;
use std::collections::BTreeMap;

use k8s_openapi::api::core::v1::{
    Container, ContainerPort, ObjectReference, Pod, PodIP, PodSpec, PodStatus,
};
use k8s_openapi::api::discovery::v1::{Endpoint, EndpointConditions, EndpointPort, EndpointSlice};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::{ObjectMeta, OwnerReference, Time};
use kube::runtime::watcher::{Error, Event};
use serde::de::{IgnoredAny, MapAccess, Visitor};
use serde::{Deserialize, Deserializer};

/// The label an EndpointSlice carries its Service name in.
const SERVICE_NAME_LABEL: &str = "kubernetes.io/service-name";

/// Only the Service-name entry of a label map: the other labels are skipped without allocating.
fn service_label<'de, D: Deserializer<'de>>(
    d: D,
) -> Result<Option<BTreeMap<String, String>>, D::Error> {
    struct Labels;
    impl<'de> Visitor<'de> for Labels {
        type Value = Option<BTreeMap<String, String>>;

        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("a map of labels")
        }

        fn visit_unit<E>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            let mut service = None;
            while let Some(key) = map.next_key::<Cow<str>>()? {
                if key == SERVICE_NAME_LABEL {
                    service = Some(map.next_value::<String>()?);
                } else {
                    map.next_value::<IgnoredAny>()?;
                }
            }
            Ok(service.map(|service| BTreeMap::from([(SERVICE_NAME_LABEL.to_string(), service)])))
        }
    }
    d.deserialize_any(Labels)
}

/// The pod store reads no labels and no owner references.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SlimPodMeta {
    name: Option<String>,
    generate_name: Option<String>,
    namespace: Option<String>,
    uid: Option<String>,
    resource_version: Option<String>,
    deletion_timestamp: Option<Time>,
}

/// ObjectMeta with the identity fields, resourceVersion and deletionTimestamp.
fn pod_meta<'de, D: Deserializer<'de>>(d: D) -> Result<ObjectMeta, D::Error> {
    let meta = SlimPodMeta::deserialize(d)?;
    Ok(ObjectMeta {
        name: meta.name,
        generate_name: meta.generate_name,
        namespace: meta.namespace,
        uid: meta.uid,
        resource_version: meta.resource_version,
        deletion_timestamp: meta.deletion_timestamp,
        ..Default::default()
    })
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SlimSliceMeta {
    name: Option<String>,
    namespace: Option<String>,
    resource_version: Option<String>,
    #[serde(default, deserialize_with = "service_label")]
    labels: Option<BTreeMap<String, String>>,
    owner_references: Option<Vec<OwnerReference>>,
}

/// ObjectMeta with the name, namespace, resourceVersion, the service-name label and owner
/// references.
fn slice_meta<'de, D: Deserializer<'de>>(d: D) -> Result<ObjectMeta, D::Error> {
    let meta = SlimSliceMeta::deserialize(d)?;
    Ok(ObjectMeta {
        name: meta.name,
        namespace: meta.namespace,
        resource_version: meta.resource_version,
        labels: meta.labels,
        owner_references: meta.owner_references,
        ..Default::default()
    })
}

#[derive(Clone, Debug, Deserialize)]
struct SlimContainer {
    ports: Option<Vec<ContainerPort>>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SlimPodSpec {
    #[serde(default)]
    containers: Vec<SlimContainer>,
    host_network: Option<bool>,
}

#[derive(Clone, Debug, Deserialize)]
struct SlimPodStatus {
    phase: Option<String>,
    #[serde(rename = "podIP")]
    pod_ip: Option<String>,
    #[serde(rename = "podIPs")]
    pod_ips: Option<Vec<PodIP>>,
}

/// A Pod as the pod store reads it.
#[derive(Clone, Debug, Deserialize, kube::Resource)]
#[resource(inherit = Pod)]
pub struct SlimPod {
    #[serde(deserialize_with = "pod_meta")]
    metadata: ObjectMeta,
    spec: Option<SlimPodSpec>,
    status: Option<SlimPodStatus>,
}

impl From<SlimPod> for Pod {
    fn from(pod: SlimPod) -> Self {
        let container = |c: SlimContainer| Container {
            ports: c.ports,
            ..Default::default()
        };
        Pod {
            metadata: pod.metadata,
            spec: pod.spec.map(|spec| PodSpec {
                containers: spec.containers.into_iter().map(container).collect(),
                host_network: spec.host_network,
                ..Default::default()
            }),
            status: pod.status.map(|status| PodStatus {
                phase: status.phase,
                pod_ip: status.pod_ip,
                pod_ips: status.pod_ips,
                ..Default::default()
            }),
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SlimEndpoint {
    #[serde(default)]
    addresses: Vec<String>,
    conditions: Option<EndpointConditions>,
    target_ref: Option<ObjectReference>,
}

/// An EndpointSlice as the slice store reads it.
#[derive(Clone, Debug, Deserialize, kube::Resource)]
#[resource(inherit = EndpointSlice)]
#[serde(rename_all = "camelCase")]
pub struct SlimEndpointSlice {
    #[serde(deserialize_with = "slice_meta")]
    metadata: ObjectMeta,
    #[serde(default)]
    address_type: String,
    endpoints: Option<Vec<SlimEndpoint>>,
    ports: Option<Vec<EndpointPort>>,
}

impl From<SlimEndpointSlice> for EndpointSlice {
    fn from(slice: SlimEndpointSlice) -> Self {
        let endpoint = |e: SlimEndpoint| Endpoint {
            addresses: e.addresses,
            conditions: e.conditions,
            target_ref: e.target_ref,
            ..Default::default()
        };
        EndpointSlice {
            metadata: slice.metadata,
            address_type: slice.address_type,
            endpoints: slice
                .endpoints
                .map(|endpoints| endpoints.into_iter().map(endpoint).collect()),
            ports: slice.ports,
        }
    }
}

/// A watch event of a slim view as an event of the k8s-openapi type the stores take.
pub(crate) fn into_full<S, K: From<S>>(event: Result<Event<S>, Error>) -> Result<Event<K>, Error> {
    event.map(|event| match event {
        Event::Apply(object) => Event::Apply(object.into()),
        Event::Delete(object) => Event::Delete(object.into()),
        Event::InitApply(object) => Event::InitApply(object.into()),
        Event::Init => Event::Init,
        Event::InitDone => Event::InitDone,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kubernetes::metadata_store::{MetadataView, PodStore, SliceStore};
    use serde::de::DeserializeOwned;
    use serde_json::{json, Value};
    use std::net::IpAddr;

    /// Overlay `extra` onto `base`: objects merge, `null` removes, anything else replaces.
    fn merge(mut base: Value, extra: Value) -> Value {
        match (&mut base, extra) {
            (Value::Object(object), Value::Object(extra)) => {
                for (key, value) in extra {
                    let old = object.remove(&key).unwrap_or(Value::Null);
                    if !value.is_null() {
                        object.insert(key, merge(old, value));
                    }
                }
                base
            }
            (_, extra) => extra,
        }
    }

    const UID: &str = "0000000a-0000-4000-8000-00000000000";

    /// A pod as an API server sends it, with fields the stores do not read filled in.
    fn pod(name: &str, n: u8, ip: &str, extra: Value) -> Value {
        merge(
            json!({
                "apiVersion": "v1", "kind": "Pod",
                "metadata": {
                    "name": name, "generateName": "web-", "namespace": "shop", "uid": format!("{UID}{n}"),
                    "resourceVersion": "4242", "labels": {"app": "web"}, "annotations": {"big": "x".repeat(4096)},
                    "ownerReferences": [{"apiVersion": "apps/v1", "kind": "ReplicaSet", "name": "rs", "uid": "rs"}],
                    "managedFields": [{"manager": "kubelet"}]
                },
                "spec": {
                    "containers": [
                        {"name": "app", "image": "i", "env": [{"name": "A", "value": "B"}],
                         "ports": [{"containerPort": 8080, "protocol": "TCP"}, {"containerPort": 53, "protocol": "UDP"},
                                   {"containerPort": 9090, "protocol": "TCP"}]},
                        {"name": "sidecar", "image": "i", "ports": [{"containerPort": 8080, "protocol": "TCP"}]}
                    ],
                    "initContainers": [{"name": "init", "ports": [{"containerPort": 7000, "protocol": "TCP"}]}],
                    "volumes": [{"name": "v", "emptyDir": {}}]
                },
                "status": {"phase": "Running", "podIP": ip, "podIPs": [{"ip": ip}, {"ip": "fd00::7"}],
                           "containerStatuses": [{"name": "app", "ready": true, "restartCount": 0, "image": "i", "imageID": ""}]}
            }),
            extra,
        )
    }

    fn target(name: &str, n: u8) -> Value {
        json!({"kind": "Pod", "name": name, "namespace": "shop", "uid": format!("{UID}{n}")})
    }

    fn slice(name: &str, endpoints: Value, extra: Value) -> Value {
        merge(
            json!({
                "apiVersion": "discovery.k8s.io/v1", "kind": "EndpointSlice", "addressType": "IPv4",
                "metadata": {
                    "name": name, "namespace": "shop", "resourceVersion": "4300",
                    "labels": {"kubernetes.io/service-name": "svc", "other": "x"},
                    "ownerReferences": [{"apiVersion": "v1", "kind": "Service", "name": "svc-owner", "uid": "u"}],
                    "annotations": {"big": "y".repeat(4096)}, "managedFields": [{"manager": "kcm"}]
                },
                "endpoints": endpoints,
                "ports": [{"port": 8080, "protocol": "TCP"}, {"port": 53, "protocol": "UDP"}, {"port": 9090, "protocol": "TCP"}]
            }),
            extra,
        )
    }

    /// Pod and slice watch events covering every field the stores read.
    type Events = Vec<(char, Value)>;

    fn script() -> (Events, Events) {
        let terminating = json!({"metadata": {"deletionTimestamp": "2026-12-14T10:00:00Z"}});
        let host = json!({"spec": {"hostNetwork": true}});
        let host_port = json!({"spec": {"hostNetwork": true, "containers": [
            {"name": "c", "ports": [{"containerPort": 7070, "protocol": "TCP"}]}]}});
        let unnamed = json!({"metadata": {"name": null, "uid": null},
            "spec": {"containers": [{"name": "c"}]}, "status": {"podIPs": null}});
        let bare = json!({"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "bare"}});
        let rv = |rv: &str| json!({"metadata": {"resourceVersion": rv}});
        let web2 = pod("web-2", 2, "10.0.0.8", terminating);
        let pods = vec![
            ('I', pod("web-1", 1, "10.0.0.7", json!({}))),
            // web-2 is terminating: web-4 holds the IP although listed first.
            ('I', pod("web-4", 7, "10.0.0.8", json!({}))),
            ('I', web2.clone()),
            // hostNetwork pods share the node IP; one declares its own port.
            ('I', pod("agent-a", 3, "10.0.0.9", host)),
            ('I', pod("agent-b", 4, "10.0.0.9", host_port)),
            (
                'I',
                pod(
                    "job-1",
                    5,
                    "10.0.0.11",
                    json!({"status": {"phase": "Succeeded"}}),
                ),
            ),
            // generateName only, no uid, no ports, podIP only.
            ('I', pod("", 0, "10.0.0.12", unnamed)),
            ('I', bare),
            // Newer than the slice listing another incarnation of it.
            ('I', pod("web-3", 6, "10.0.0.15", rv("6000"))),
            ('A', pod("web-1", 1, "10.0.0.20", rv("5000"))),
            ('D', web2),
        ];
        let svc = json!([
            {"addresses": ["10.0.0.7"], "conditions": {"ready": true}, "nodeName": "n1",
             "hints": {"forZones": [{"name": "a"}]}, "targetRef": target("web-1", 1)},
            {"addresses": ["10.0.0.8"], "targetRef": target("web-2", 2)},
            {"addresses": ["10.0.0.9"], "targetRef": {"kind": "Node", "name": "n1"}},
            {"addresses": ["10.0.0.10"]}
        ]);
        // Two pods on one IP, one terminating, and an old incarnation of web-3.
        let owned = json!([
            {"addresses": ["10.0.0.13"], "targetRef": {"kind": "Pod", "name": "ghost"}},
            {"addresses": ["10.0.0.14"], "conditions": {"terminating": true},
             "targetRef": {"kind": "Pod", "name": "ghost-a"}},
            {"addresses": ["10.0.0.14"], "targetRef": {"kind": "Pod", "name": "ghost-b"}},
            {"addresses": ["10.0.0.15"], "targetRef": target("web-3", 9)}
        ]);
        let web1 =
            || json!([{"addresses": ["10.0.0.7", "fd00::7"], "targetRef": target("web-1", 1)}]);
        // No service-name label: the Service is the owner.
        let no_label = json!({"metadata": {"labels": null}});
        let slices = vec![
            ('A', slice("svc", svc, json!({}))),
            ('A', slice("headless", web1(), json!({"ports": null}))),
            ('A', slice("v6", web1(), json!({"addressType": "IPv6"}))),
            ('A', slice("owned", owned, no_label)),
            ('D', slice("v6", json!([]), json!({}))),
        ];
        (pods, slices)
    }

    fn event<S: DeserializeOwned, K: DeserializeOwned + From<S>>(
        slim: bool,
        kind: char,
        value: &Value,
    ) -> Event<K> {
        fn wrap<T>(kind: char, object: T) -> Event<T> {
            match kind {
                'I' => Event::InitApply(object),
                'A' => Event::Apply(object),
                _ => Event::Delete(object),
            }
        }
        if !slim {
            return wrap(kind, serde_json::from_value(value.clone()).unwrap());
        }
        let slim: S = serde_json::from_value(value.clone()).unwrap();
        into_full(Ok(wrap(kind, slim))).unwrap()
    }

    /// Every answer the stores give for every IP the objects mention, after each event.
    fn answers(slim: bool) -> Vec<String> {
        let (pod_events, slice_events) = script();
        let (mut pods, mut slices) = (PodStore::default(), SliceStore::default());
        pods.handle(into_full::<SlimPod, Pod>(Ok(Event::Init)).unwrap());
        let mut out = vec![];
        let mut look = |pods: &PodStore, slices: &SliceStore| {
            let view = MetadataView { pods, slices };
            let ips = (7..=20)
                .map(|i| format!("10.0.0.{i}"))
                .chain(["fd00::7".into()]);
            for ip in ips.map(|ip| ip.parse::<IpAddr>().unwrap()) {
                let mut mapping: Vec<_> = view.ip_to_pods(&[ip]).into_values().flatten().collect();
                mapping.sort_by(|a, b| a.partial_cmp(b).unwrap());
                out.push(format!("{ip} {mapping:?} {:?}", view.single_pod(&ip)));
                for port in [0, 53, 7000, 7070, 8080, 9090] {
                    out.push(format!("{ip}:{port} {:?}", view.pod_at_port(&ip, port)));
                }
            }
        };
        let (listed, updates): (Vec<_>, Vec<_>) = pod_events.iter().partition(|(k, _)| *k == 'I');
        for (kind, value) in listed {
            pods.handle(event::<SlimPod, Pod>(slim, *kind, value));
        }
        pods.handle(into_full::<SlimPod, Pod>(Ok(Event::InitDone)).unwrap());
        for (kind, value) in &slice_events {
            slices.handle(event::<SlimEndpointSlice, EndpointSlice>(
                slim, *kind, value,
            ));
            look(&pods, &slices);
        }
        for (kind, value) in updates {
            pods.handle(event::<SlimPod, Pod>(slim, *kind, value));
            look(&pods, &slices);
        }
        out
    }

    #[test]
    fn slim_objects_give_the_stores_the_same_answers() {
        let want = answers(false);
        assert_eq!(answers(true), want);
        let named = |name: &str| want.iter().any(|answer| answer.contains(name));
        assert!(named("web-1") && named("svc-owner") && named("agent-b") && named("web-3"));
    }

    #[test]
    fn slim_objects_drop_what_the_stores_do_not_read() {
        let (pods, slices) = script();
        let pod: Pod = SlimPod::deserialize(&pods[0].1).unwrap().into();
        let spec = pod.spec.unwrap();
        assert!(pod.metadata.annotations.is_none() && pod.metadata.managed_fields.is_none());
        assert!(pod.metadata.labels.is_none() && spec.init_containers.is_none());
        assert!(spec.containers[0].env.is_none() && spec.volumes.is_none());
        assert!(pod.status.unwrap().container_statuses.is_none());
        let slice: EndpointSlice = SlimEndpointSlice::deserialize(&slices[0].1).unwrap().into();
        let labels = slice.metadata.labels.unwrap();
        assert_eq!(
            labels,
            BTreeMap::from([(SERVICE_NAME_LABEL.into(), "svc".into())])
        );
        assert!(slice.metadata.annotations.is_none());
        assert!(slice.endpoints.unwrap()[0].hints.is_none());
    }
}
