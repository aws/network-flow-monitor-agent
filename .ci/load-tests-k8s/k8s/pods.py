#!/usr/bin/env python3
"""The fill pods: 20k pods on the kwok fake nodes, then churn.

  MODE=fill   delete every pod in namespace "fill", then create PODS pods over NODES fake nodes,
              THREADS requests at a time. PAD_KB grows each pod by env vars.
  MODE=churn  every 1/RATE s, delete a random fill pod and create its replacement under a new name
              on the same node with the same IP, as a ReplicaSet and the node's IPAM would.

Each pod is created bound to its node and then given a Running, Ready status with its own pod IP,
the two writes a kubelet's pod would cause. kwok only keeps the fake nodes Ready: its pod stages
stalled on some nodes, and the scheduler and ReplicaSet controller of a fresh EKS control plane
create only a few pods per second.

The pods carry realistic metadata (labels, annotations, env, two ports) in 1000 "apps" (label
app=app-NNN); the driver puts a Service on every other app. Runs in the cluster with its
service account token."""
import concurrent.futures as cf
import ipaddress, json, os, random, ssl, time, urllib.error, urllib.request
from datetime import datetime, timezone

NS = "fill"
SA = "/var/run/secrets/kubernetes.io/serviceaccount"
API = f"https://{os.environ['KUBERNETES_SERVICE_HOST']}:{os.environ['KUBERNETES_SERVICE_PORT']}"
CTX = ssl.create_default_context(cafile=f"{SA}/ca.crt")
# 20 pods per app: EndpointSlice updates (logged with their body in the audit log) stay small.
APPS = 1000
PAD_KB = int(os.environ.get("PAD_KB", "0"))


def call(method, path, body=None, ctype="application/json"):
    with open(f"{SA}/token") as f:
        tok = f.read()
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(API + path, data=data, method=method,
                                 headers={"Authorization": f"Bearer {tok}", "Content-Type": ctype})
    deadline = time.monotonic() + 600
    while True:
        try:
            with urllib.request.urlopen(req, context=CTX, timeout=60) as r:
                return json.load(r)
        except urllib.error.HTTPError as e:
            # The API server's priority and fairness queues push back on a fresh (small) control
            # plane: wait as told and try again.
            if e.code != 429 or time.monotonic() > deadline:
                raise
            time.sleep(float(e.headers.get("Retry-After") or 1))


def node_cidr(i):
    """The fake node's own /20 (the driver sets the same podCIDR on the Node)."""
    return ipaddress.ip_network(f"{ipaddress.ip_address('10.128.0.0') + i * 4096}/20")


def create(app, node, ip):
    name = f"app-{app:04d}"
    env = [{"name": f"APP_SETTING_{k:02d}", "value": f"value-{k}-" + "x" * 24} for k in range(15)]
    # 16 KiB per value: execve caps one env string at 128 KiB.
    for k in range(0, PAD_KB, 16):
        env.append({"name": f"APP_BIG_CONFIG_{k // 16}", "value": "e" * (min(16, PAD_KB - k) * 1024)})
    pod = call("POST", f"/api/v1/namespaces/{NS}/pods", {
        "apiVersion": "v1", "kind": "Pod",
        "metadata": {
            "generateName": f"{name}-", "namespace": NS,
            "labels": {"app": name, "team": f"team-{app % 17}", "tier": ["web", "api", "worker"][app % 3],
                       "app.kubernetes.io/name": name, "app.kubernetes.io/part-of": f"suite-{app % 9}",
                       "app.kubernetes.io/version": "1.42.7"},
            "annotations": {"prometheus.io/scrape": "true", "prometheus.io/port": "8080",
                            "example.com/config-checksum": "sha256:" + "ab" * 32,
                            "example.com/description": "synthetic workload for the NFM agent perf test " * 6},
        },
        "spec": {
            "nodeName": node,
            "tolerations": [{"key": "kwok.x-k8s.io/node", "operator": "Exists", "effect": "NoSchedule"}],
            "terminationGracePeriodSeconds": 0,
            "containers": [{"name": "app", "image": "registry.k8s.io/pause:3.10",
                            "ports": [{"name": "http", "containerPort": 8080, "protocol": "TCP"},
                                      {"name": "metrics", "containerPort": 9090, "protocol": "TCP"}],
                            "env": env}],
        },
    })
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    cond = lambda t: {"type": t, "status": "True", "lastTransitionTime": now}
    call("PATCH", f"/api/v1/namespaces/{NS}/pods/{pod['metadata']['name']}/status", {"status": {
        "phase": "Running", "startTime": now, "podIP": ip, "podIPs": [{"ip": ip}],
        "conditions": [cond("PodScheduled"), cond("Initialized"), cond("ContainersReady"), cond("Ready")],
        "containerStatuses": [{"name": "app", "image": "registry.k8s.io/pause:3.10", "imageID": "",
                               "ready": True, "started": True, "restartCount": 0,
                               "state": {"running": {"startedAt": now}}}],
    }}, ctype="application/merge-patch+json")


def pods():
    out, cont = [], ""
    while True:
        d = call("GET", f"/api/v1/namespaces/{NS}/pods?labelSelector=app&limit=500&continue={cont}")
        out += [(p["metadata"]["name"], p["metadata"]["labels"]["app"], p["spec"]["nodeName"],
                 p["status"].get("podIP")) for p in d["items"]]
        cont = d["metadata"].get("continue")
        if not cont:
            return out


def retry(fn, *args):
    for attempt in range(5):
        try:
            return fn(*args)
        except Exception:
            if attempt == 4:
                raise
            time.sleep(1 + attempt)


def fill():
    total, nodes = int(os.environ["PODS"]), int(os.environ["NODES"])
    t0 = time.time()
    while pods():
        call("DELETE", f"/api/v1/namespaces/{NS}/pods?labelSelector=app&gracePeriodSeconds=0")
        time.sleep(2)

    def one(i):
        n = i % nodes
        retry(create, i % APPS, f"kwok-{n:03d}", str(node_cidr(n)[1 + i // nodes]))

    with cf.ThreadPoolExecutor(int(os.environ.get("THREADS", "32"))) as ex:
        list(ex.map(one, range(total)))
    print(f"created {total} pods ({PAD_KB} KiB pad) in {time.time() - t0:.0f} s", flush=True)


def churn():
    rate = float(os.environ["RATE"])
    done, t0 = 0, time.monotonic()
    while True:
        current = pods()
        random.shuffle(current)
        end = time.monotonic() + 60
        for name, app, node, ip in current:
            if time.monotonic() > end:
                break
            try:
                call("DELETE", f"/api/v1/namespaces/{NS}/pods/{name}?gracePeriodSeconds=0")
                if ip:
                    create(int(app.split("-")[1]), node, ip)
                done += 1
            except Exception:
                pass
            sleep = t0 + done / rate - time.monotonic()
            if sleep > 0:
                time.sleep(sleep)
        print(f"{time.time():.0f} replaced={done} rate={done / (time.monotonic() - t0):.1f}/s", flush=True)


if __name__ == "__main__":
    {"fill": fill, "churn": churn}[os.environ["MODE"]]()
