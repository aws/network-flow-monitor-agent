#!/usr/bin/env python3
"""EKS perf test driver: a base and a head build of the agent in alternating blocks on the same nodes.

Runs on the driver host in the perf clusters' VPC (their API endpoints are private), as root.

  perf.py lock|release <holder>       the run lock on every cluster; lock prints held or busy <holder>
  perf.py prepare <holder>            kwok with 50 fake nodes, echo servers, load clients, 20k fill pods
  perf.py blocks <holder> <out-dir>   the blocks, both clusters at once; one JSON row per block and node
  perf.py teardown

Env: CLUSTERS (space separated), REGION, IMAGE_PREFIX (images <prefix>-<base|head>-<amd64|arm64>), BLOCKS (6).

Each cluster has one tainted node per agent node type (label nfm-perf/node-type), all measured at once.
Block k runs one build on every node, in the order base, head, head, base, base, head, so blocks 2i-1
and 2i are a base/head pair on the same node under the same load. A block installs the chart fresh,
waits for every agent's pod watch (the end of its initial list), warms up and measures 60 s.
"""
import base64, concurrent.futures as cf, hashlib, ipaddress, json, os, random, re, ssl
import statistics, subprocess, sys, threading, time, urllib.error, urllib.request
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
NS = "nfm-perf"
CLUSTERS = os.environ.get("CLUSTERS", "").split()
FAKE_NODES, PODS, APPS = 50, 20000, 1000  # 400 fill pods per fake node, 20 per app
# pad: KiB of env added to each fill pod (100 = ~105 KiB pods); churn: pods replaced per second (every
# write of a large pod is a large API request, so fewer of them).
SCENARIOS = {
    "small": {"pad": 0, "om": "off", "churn": 20},
    "small-om": {"pad": 0, "om": "on", "churn": 20},
    "big": {"pad": 100, "om": "off", "churn": 5},
    "big-om": {"pad": 100, "om": "on", "churn": 5},
}
ORDER = ["base", "head", "head", "base", "base", "head"]
WARMUP, MEASURE, LOCK_TTL = 30, 60, 1800
PY_IMAGE = "public.ecr.aws/docker/library/python:3.12-alpine"
TOOLS = [  # url, sha256, file
    ("https://dl.k8s.io/release/v1.35.0/bin/linux/amd64/kubectl",
     "a2e984a18a0c063279d692533031c1eff93a262afcc0afdc517375432d060989", "kubectl"),
    ("https://get.helm.sh/helm-v3.20.1-linux-amd64.tar.gz",
     "0165ee4a2db012cc657381001e593e981f42aa5707acdd50658326790c9d0dc3", "helm.tgz"),
    ("https://github.com/kubernetes-sigs/kwok/releases/download/v0.8.0/kwok.yaml",
     "a4c16e6431e382dcb5c1903139344b7a68652f16a6460337fe17a678a426f405", "kwok.yaml"),
    ("https://github.com/kubernetes-sigs/kwok/releases/download/v0.8.0/stage-fast.yaml",
     "2f28d95564ec43056c0873f7a25ac7d2a5bba4c8496c72f8b3ee73fd4f54ee24", "stage-fast.yaml"),
]
TOOLS_DIR = os.path.join(HERE, ".tools")


def log(c, msg):
    print(f"{datetime.utcnow():%H:%M:%S} [{c}] {msg}", flush=True)


def ts(s):
    return datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()


def tools():
    if os.path.exists(os.path.join(TOOLS_DIR, "helm")):
        return
    os.makedirs(TOOLS_DIR, exist_ok=True)
    for url, sha, name in TOOLS:
        path = os.path.join(TOOLS_DIR, name)
        data = urllib.request.urlopen(url, timeout=120).read()
        assert hashlib.sha256(data).hexdigest() == sha, f"checksum of {url}"
        if name.endswith(".yaml"):
            # EKS refuses kwok's FlowSchema (exempt priority level), and kwok's pod stages are not needed:
            # kwok only keeps the fake nodes Ready, fill() sets the pods' status itself.
            docs = data.decode().replace("cidr: 10.0.0.0/24", "cidr: 10.200.0.0/16").split("\n---\n")
            data = "\n---\n".join(d for d in docs if "kind: FlowSchema" not in d and "kind: Pod" not in d).encode()
        with open(path, "wb") as f:
            f.write(data)
    subprocess.run(["tar", "-xzf", "helm.tgz", "--strip-components=1", "linux-amd64/helm"], cwd=TOOLS_DIR, check=True)
    os.chmod(os.path.join(TOOLS_DIR, "kubectl"), 0o755)


class Cluster:
    def __init__(self, name):
        self.name, self.kubeconfig = name, os.path.join(TOOLS_DIR, f"kubeconfig-{name}")
        subprocess.run(["aws", "eks", "update-kubeconfig", "--name", name, "--region", os.environ["REGION"],
                        "--kubeconfig", self.kubeconfig], check=True, capture_output=True)
        self.env = {**os.environ, "KUBECONFIG": self.kubeconfig, "PATH": f"{TOOLS_DIR}:{os.environ['PATH']}"}
        raw = json.loads(self.kc("config", "view", "--raw", "-o", "json"))["clusters"][0]["cluster"]
        self.server = raw["server"]
        self.ssl = ssl.create_default_context(cadata=base64.b64decode(raw["certificate-authority-data"]).decode())
        self.token, self.token_at = None, 0

    def kc(self, *args, input=None, check=True):
        for _ in range(8):  # an idle control plane scales up under the fill and stops answering briefly
            r = subprocess.run(["kubectl", *args], input=input, capture_output=True, text=True, env=self.env)
            if not r.returncode or not re.search(r"Unable to connect|handshake timeout|Too Many Requests", r.stderr):
                break
            time.sleep(15)
        if check and r.returncode:
            raise RuntimeError(f"{self.name}: kubectl {' '.join(args[:3])}: {r.stderr[-400:]}")
        return r.stdout

    def kj(self, *args):
        return json.loads(self.kc(*args, "-o", "json"))

    def apply(self, objs):
        self.kc("apply", "--server-side", "--force-conflicts", "-f", "-",
                input=json.dumps({"apiVersion": "v1", "kind": "List", "items": objs}))

    def api(self, method, path, body=None, ctype="application/json"):
        """Direct API call, for the 20k pod writes (a kubectl per pod would be far too slow)."""
        if time.time() - self.token_at > 600:
            out = subprocess.run(["aws", "eks", "get-token", "--cluster-name", self.name, "--region",
                                  os.environ["REGION"]], check=True, capture_output=True, text=True).stdout
            self.token, self.token_at = json.loads(out)["status"]["token"], time.time()
        req = urllib.request.Request(self.server + path, data=json.dumps(body).encode() if body else None,
                                     method=method, headers={"Authorization": f"Bearer {self.token}",
                                                             "Content-Type": ctype})
        deadline = time.time() + 900  # an idle control plane throttles (429) until it has scaled up
        while True:
            try:
                with urllib.request.urlopen(req, context=self.ssl, timeout=60) as r:
                    return json.load(r)
            except (urllib.error.URLError, OSError) as e:
                if getattr(e, "code", 429) not in (429, 500, 503) or time.time() > deadline:
                    raise
                time.sleep(float(getattr(e, "headers", None) and e.headers.get("Retry-After") or 2))

    def agent_nodes(self):
        """{node type: (arch, instance type)}"""
        return {n["metadata"]["labels"]["nfm-perf/node-type"]: (n["metadata"]["labels"]["kubernetes.io/arch"],
                                                                n["metadata"]["labels"]["node.kubernetes.io/instance-type"])
                for n in self.kj("get", "nodes", "-l", "nfm-perf/role=agent")["items"]}


# --- lock --------------------------------------------------------------------------------------------

def lock(c, holder, action):
    """Lease kube-system/nfm-perf-lock. Free when unset or not renewed for LOCK_TTL. Each write carries
    the resourceVersion it read, so two runs racing for a free lease cannot both win."""
    out = c.kc("get", "lease", "nfm-perf-lock", "-n", "kube-system", "-o", "json", check=False)
    lease = json.loads(out) if out else {"apiVersion": "coordination.k8s.io/v1", "kind": "Lease",
                                         "metadata": {"name": "nfm-perf-lock", "namespace": "kube-system"}}
    spec, now = lease.get("spec", {}), datetime.now(timezone.utc)
    current = spec.get("holderIdentity", "")
    if current and ts(spec["renewTime"]) + spec["leaseDurationSeconds"] < now.timestamp():
        current = ""  # lapsed
    if action == "release":
        if current == holder:
            lease["spec"] = {}
            c.kc("replace", "-f", "-", input=json.dumps(lease), check=False)
        return True
    if current not in ("", holder) or (action == "renew" and current != holder):
        return current
    stamp = now.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    lease["spec"] = {"holderIdentity": holder, "leaseDurationSeconds": LOCK_TTL, "renewTime": stamp,
                     "acquireTime": spec.get("acquireTime", stamp) if current == holder else stamp}
    r = subprocess.run(["kubectl", "replace" if out else "create", "-f", "-"], input=json.dumps(lease),
                       capture_output=True, text=True, env=c.env)
    return True if r.returncode == 0 else (current or "?")


def renew(clusters, holder, stop):
    """While prepare and blocks run. Between them (the builds) the lease lasts LOCK_TTL on its own."""
    while not stop.wait(60):
        for c in clusters:
            lock(c, holder, "renew")


# --- cluster contents ----------------------------------------------------------------------------------

def deployment(name, args, node_selector, replicas=1):
    return {"apiVersion": "apps/v1", "kind": "Deployment",
            "metadata": {"name": name, "namespace": NS, "labels": {"app": args[0]}},
            "spec": {"replicas": replicas, "selector": {"matchLabels": {"name": name}}, "template": {
                "metadata": {"labels": {"name": name}}, "spec": {
                    "nodeSelector": node_selector, "tolerations": [{"operator": "Exists"}],
                    "containers": [{"name": "lg", "image": PY_IMAGE, "command": ["python3", "-u", "/s/lg.py", *args],
                                    "env": [{"name": "POD_IP", "valueFrom": {"fieldRef": {"fieldPath": "status.podIP"}}}],
                                    "resources": {"requests": {"cpu": "100m", "memory": "64Mi"}},
                                    "volumeMounts": [{"name": "s", "mountPath": "/s"}]}],
                    "volumes": [{"name": "s", "configMap": {"name": "lg"}}]}}}}


def teardown(c):
    for r in c.kc("get", "ds", "-n", NS, "-o", "name", check=False).split():
        uninstall(c, r.split("/")[1])
    for ns in ("fill", NS):
        c.kc("delete", "namespace", ns, "--ignore-not-found", "--timeout=900s", check=False)
    c.kc("delete", "nodes", "-l", "type=kwok", "--ignore-not-found", check=False)


def prepare(c, pad):
    agents = int(os.environ["AGENT_NODES"])  # agent node groups per cluster
    for _ in range(90):  # the node groups were just scaled up
        if c.kc("get", "nodes", "-l", "nfm-perf/role", "--no-headers", check=False).count(" Ready ") > agents:
            break
        time.sleep(10)
    teardown(c)
    for ns in (NS, "fill"):
        c.kc("create", "namespace", ns, check=False)
    c.kc("apply", "-f", "-", input=c.kc("create", "configmap", "lg", "-n", NS, f"--from-file={HERE}/lg.py",
                                        "--dry-run=client", "-o", "yaml"))
    for f in ("kwok.yaml", "stage-fast.yaml"):  # forced: the previous run's patch below owns the controller's args
        c.kc("apply", "--server-side", "--force-conflicts", "-f", os.path.join(TOOLS_DIR, f))
    # On the load node, and serving on its pod IP rather than every interface (upstream: 0.0.0.0:10247).
    c.kc("patch", "deploy", "kwok-controller", "-n", "kube-system", "--type", "strategic", "-p", json.dumps(
        {"spec": {"template": {"spec": {"nodeSelector": {"nfm-perf/role": "load"}, "containers": [
            {"name": "kwok-controller", "args": ["--config=/root/.kwok/kwok.yaml", "--node-ip=$(POD_IP)",
                                                 "--server-address=$(POD_IP):10247"]}]}}}}))
    c.apply([{"apiVersion": "v1", "kind": "Node",  # each with its own /20, outside the VPC range
              "metadata": {"name": f"kwok-{i:03d}", "labels": {"type": "kwok"},
                           "annotations": {"kwok.x-k8s.io/node": "fake", "node.alpha.kubernetes.io/ttl": "0"}},
              "spec": {"podCIDR": str(node_cidr(i)), "podCIDRs": [str(node_cidr(i))],
                       "taints": [{"key": "kwok.x-k8s.io/node", "value": "fake", "effect": "NoSchedule"}]},
              "status": {"allocatable": {"cpu": "64", "memory": "512Gi", "pods": "500"},
                         "capacity": {"cpu": "64", "memory": "512Gi", "pods": "500"}}} for i in range(FAKE_NODES)]
            + [deployment("echo", ["server"], {"nfm-perf/role": "load"}, replicas=6),
               {"apiVersion": "v1", "kind": "Service", "metadata": {"name": "echo", "namespace": NS},
                "spec": {"selector": {"name": "echo"}, "ports": [{"port": 7000}]}}]
            + [deployment(f"lg-{t}", ["client", f"echo.{NS}.svc.cluster.local"], {"nfm-perf/node-type": t})
               for t in c.agent_nodes()]
            # A Service on every other app, so EndpointSlices cover about half the fill pods.
            + [{"apiVersion": "v1", "kind": "Service", "metadata": {"name": f"app-{i:04d}", "namespace": "fill"},
                "spec": {"selector": {"app": f"app-{i:04d}"}, "ports": [{"port": 80, "targetPort": 8080}]}}
               for i in range(0, APPS, 2)])
    c.kc("rollout", "status", "deploy/kwok-controller", "-n", "kube-system", "--timeout=300s")
    fill(c, pad)


def node_cidr(i):
    return ipaddress.ip_network(f"{ipaddress.ip_address('10.128.0.0') + i * 4096}/20")


def create_pod(c, app, node, ip, pad):
    """A pod bound to a fake node, then given a Running, Ready status with its IP: the two writes a
    kubelet's pod causes. (The scheduler and ReplicaSet controller of a small control plane create a
    few pods per second; kwok's pod stages stalled on some nodes.)"""
    env = [{"name": f"APP_SETTING_{k:02d}", "value": f"value-{k}-" + "x" * 24} for k in range(15)]
    env += [{"name": f"APP_BIG_CONFIG_{k}", "value": "e" * 16384} for k in range(pad // 16)]  # 16 KiB each
    name = f"app-{app:04d}"
    pod = c.api("POST", "/api/v1/namespaces/fill/pods", {"apiVersion": "v1", "kind": "Pod", "metadata": {
        "generateName": f"{name}-", "labels": {"app": name, "team": f"team-{app % 17}", "tier": ["web", "api"][app % 2],
                                                "app.kubernetes.io/part-of": f"suite-{app % 9}"},
        "annotations": {"prometheus.io/scrape": "true", "example.com/checksum": "sha256:" + "ab" * 32}},
        "spec": {"nodeName": node, "terminationGracePeriodSeconds": 0, "tolerations": [{"operator": "Exists"}],
                 "containers": [{"name": "app", "image": "registry.k8s.io/pause:3.10", "env": env,
                                 "ports": [{"containerPort": 8080}, {"containerPort": 9090}]}]}})
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    c.api("PATCH", f"/api/v1/namespaces/fill/pods/{pod['metadata']['name']}/status", {"status": {
        "phase": "Running", "startTime": now, "podIP": ip, "podIPs": [{"ip": ip}],
        "conditions": [{"type": t, "status": "True", "lastTransitionTime": now}
                       for t in ("PodScheduled", "Initialized", "ContainersReady", "Ready")],
        "containerStatuses": [{"name": "app", "image": "registry.k8s.io/pause:3.10", "imageID": "", "ready": True,
                               "started": True, "restartCount": 0, "state": {"running": {"startedAt": now}}}]}},
        ctype="application/merge-patch+json")
    return pod["metadata"]["name"]


def fill_pods(c):
    out, cont = [], ""
    while True:
        d = c.api("GET", f"/api/v1/namespaces/fill/pods?limit=500&continue={cont}")
        out += [(p["metadata"]["name"], p["metadata"]["labels"]["app"], p["spec"]["nodeName"],
                 p["status"].get("podIP")) for p in d["items"]]
        if not (cont := d["metadata"].get("continue")):
            return out


def fill(c, pad):
    t0 = time.time()
    while fill_pods(c):
        c.api("DELETE", "/api/v1/namespaces/fill/pods?gracePeriodSeconds=0")
        time.sleep(2)
    with cf.ThreadPoolExecutor(16) as ex:
        list(ex.map(lambda i: create_pod(c, i % APPS, f"kwok-{i % FAKE_NODES:03d}",
                                         str(node_cidr(i % FAKE_NODES)[1 + i // FAKE_NODES]), pad), range(PODS)))
    c.pad = pad
    log(c.name, f"{PODS} pods with {pad} KiB pad in {time.time() - t0:.0f} s")


def churn(c, rate, stop):
    """Replace `rate` random fill pods per second under new names, on the same node and IP."""
    pods, done, t0 = fill_pods(c), 0, time.monotonic()
    while not stop.is_set():
        i = random.randrange(len(pods))
        name, app, node, ip = pods[i]
        try:
            c.api("DELETE", f"/api/v1/namespaces/fill/pods/{name}?gracePeriodSeconds=0")
            pods[i] = (create_pod(c, int(app.split("-")[1]), node, ip, c.pad), app, node, ip)
        except Exception:
            pass
        done += 1
        time.sleep(max(0, t0 + done / rate - time.monotonic()))


# --- measurement ----------------------------------------------------------------------------------------

METRIC = re.compile(r'^(apiserver_request_total|apiserver_response_sizes_sum|apiserver_longrunning_requests)'
                    r'\{([^}]*)\} (\S+)$', re.M)


def apiserver(c, scrapes=8):
    """{replica: {(metric, resource, verb): value}} for cluster-wide pod and EndpointSlice requests.
    The endpoint balances over the API server replicas and each counts only what it served, so a
    handful of parallel scrapes (one connection each) collects every replica, keyed by its start time."""
    def one(_):
        text = c.kc("get", "--raw", "/metrics", check=False)
        start = re.search(r"^process_start_time_seconds (\S+)$", text, re.M)
        vals = {}
        for name, labels, v in METRIC.findall(text):
            lb = dict(re.findall(r'(\w+)="([^"]*)"', labels))
            if lb.get("scope") == "cluster" and lb.get("resource") in ("pods", "endpointslices") \
                    and lb.get("subresource") == "" and lb.get("verb") in ("LIST", "WATCH"):
                if name != "apiserver_request_total" or lb.get("code") == "200":
                    key = (name, lb["resource"], lb["verb"])
                    vals[key] = vals.get(key, 0) + float(v)
        return (start.group(1) if start else None), vals
    with cf.ThreadPoolExecutor(scrapes) as ex:
        return {k: v for k, v in ex.map(one, range(scrapes)) if k}


def delta(before, after, key):
    if not before or set(before) != set(after):
        return None  # a replica not seen both times
    return sum(after[r].get(key, 0) - before[r].get(key, 0) for r in after)


def release_name(variant, t):
    return f"nfm-{variant}-{t}"


def install(c, variant, t, arch, om):
    r = release_name(variant, t)
    cmd = ["helm", "upgrade", "--install", r, os.path.join(HERE, "../../charts/amazon-network-flow-monitor-agent"),
           "-n", NS, "--set", f"image.override={os.environ['IMAGE_PREFIX']}-{variant}-{arch}",
           *[f"--set={k}={r}" for k in ("daemonSet.name", "serviceAccount.name", "clusterRole.name",
                                        "clusterRoleBinding.name")],
           f"--set=nodeSelector.nfm-perf/node-type={t}", "--set=env.DISABLE_PUBLISHING=true",
           f"--set=env.OPEN_METRICS={om}", "--set=env.OPEN_METRICS_ADDRESS=127.0.0.1",
           "--set=resources.limits.memory=1Gi"]  # above the chart's 200Mi: show growth, not OOM kills
    for _ in range(4):  # the API server of the large-pod cluster times out now and then
        p = subprocess.run(cmd, capture_output=True, text=True, env=c.env)
        if not p.returncode:
            return
        log(c.name, f"helm {r}: {p.stderr.strip()[-300:]}")
        time.sleep(10)
    raise RuntimeError(f"helm install {r} failed")


def uninstall(c, r):
    subprocess.run(["helm", "uninstall", r, "-n", NS, "--wait", "--timeout", "120s"], capture_output=True, env=c.env)
    for _ in range(60):  # helm waits for the DaemonSet only; the next block may reuse the release name
        if not c.kc("get", "pods", "-n", NS, "-l", f"name={r}", "-o", "name", check=False).strip():
            return
        time.sleep(2)


def sample(c, pod, container, om):
    """The agent container's own cgroup; with OpenMetrics on, also scrape it as Prometheus would."""
    cmd = "cat /sys/fs/cgroup/cpu.stat /sys/fs/cgroup/memory.stat /sys/fs/cgroup/memory.peak"
    if om == "on":
        cmd += "; curl -s -o /dev/null 127.0.0.1:9109/metrics"
    out = c.kc("exec", "-n", NS, pod, "-c", container, "--", "sh", "-c", cmd, check=False)
    kv = dict(l.split() for l in out.splitlines() if len(l.split()) == 2)
    peak = next((l for l in out.splitlines() if l.strip().isdigit()), None)
    return time.time(), int(kv.get("usage_usec", -1)), int(kv.get("anon", -1)), int(peak or -1)


def block(c, scen, k, variant, nodes):
    cfg = SCENARIOS[scen]
    watches = ("apiserver_longrunning_requests", "pods", "WATCH")
    before = apiserver(c)
    base_watches = sum(r.get(watches, 0) for r in before.values())
    with cf.ThreadPoolExecutor(8) as ex:
        list(ex.map(lambda t: install(c, variant, t, nodes[t][0], cfg["om"]), nodes))
    # Every agent opens its pod watch when its initial list is done (agents are unattributed here).
    pods, synced, deadline = {}, None, time.time() + 300
    while time.time() < deadline:
        for t in nodes:
            items = [p for p in c.kj("get", "pods", "-n", NS, "-l", f"name={release_name(variant, t)}")["items"]
                     if not p["metadata"].get("deletionTimestamp")]
            st = (items[0]["status"].get("containerStatuses") or [{}])[0].get("state", {}) if items else {}
            if "running" in st:
                pods[t] = (items[0]["metadata"]["name"], ts(st["running"]["startedAt"]))
        if len(pods) == len(nodes) and synced is None:
            now = apiserver(c, 4)
            if sum(r.get(watches, 0) for r in now.values()) - base_watches >= len(nodes):
                synced = time.time() - max(s for _, s in pods.values())
        if synced is not None:
            break
        time.sleep(3)
    c.kc("rollout", "restart", "deploy", "-n", NS, "-l", "app=client")  # reopen client connections
    time.sleep(WARMUP)
    t0, samples = time.time(), {t: [] for t in pods}
    while time.time() < t0 + MEASURE:
        tick = time.time()
        with cf.ThreadPoolExecutor(8) as ex:
            for t, s in zip(pods, ex.map(lambda t: sample(c, pods[t][0], release_name(variant, t), cfg["om"]), pods)):
                samples[t].append(s)
        time.sleep(max(0, 10 - (time.time() - tick)))
    rows = []
    for t, (pod, _) in pods.items():
        ss = [s for s in samples[t] if s[1] >= 0]
        info = c.kc("get", "pod", "-n", NS, pod, "-o", "json", check=False)
        restarts = sum(x.get("restartCount", 0) for x in json.loads(info)["status"]["containerStatuses"]) if info else None
        logs = c.kc("logs", "-n", NS, pod, f"--since-time={datetime.utcfromtimestamp(t0):%Y-%m-%dT%H:%M:%SZ}", check=False)
        enriched = [int(m) for m in re.findall(r'enriched_flows"?[=:]\s*"?(\d+)', logs)]
        row = {"cluster": c.name, "scenario": scen, "block": k, "variant": variant, "node_type": t,
               "instance_type": nodes[t][1], "arch": nodes[t][0], "valid": restarts == 0 and len(ss) >= 3,
               "sync_s": synced, "pod_kib": round(cfg["pad"] + 4.4)}
        if len(ss) >= 2:
            row.update(cpu_mcores=(ss[-1][1] - ss[0][1]) / (ss[-1][0] - ss[0][0]) / 1000,
                       rss_mb=statistics.median(s[2] for s in ss) / 2**20, peak_mb=ss[-1][3] / 2**20)
        if enriched:
            row["enriched_per_publish"] = statistics.mean(enriched)
        rows.append(row)
    with cf.ThreadPoolExecutor(8) as ex:
        list(ex.map(lambda t: uninstall(c, release_name(variant, t)), nodes))
    after = apiserver(c)
    for res in ("pods", "endpointslices"):  # per agent: every agent of the block ran the same build
        n = delta(before, after, ("apiserver_request_total", res, "LIST"))
        b = delta(before, after, ("apiserver_response_sizes_sum", res, "LIST"))
        for row in rows:
            row[f"lists_{res}"] = n / len(nodes) if n is not None else None
            row[f"list_mb_{res}"] = b / len(nodes) / 2**20 if b is not None else None
    return rows


def run(c, scenarios, out, blocks):
    nodes = c.agent_nodes()
    c.pad = SCENARIOS[scenarios[0]]["pad"]  # prepare() filled for the first scenario
    for scen in scenarios:
        if SCENARIOS[scen]["pad"] != c.pad:
            fill(c, SCENARIOS[scen]["pad"])
        stop = threading.Event()
        threading.Thread(target=churn, args=(c, SCENARIOS[scen]["churn"], stop), daemon=True).start()
        for k in range(blocks):
            log(c.name, f"{scen}: block {k + 1}/{blocks} {ORDER[k % 6]}")
            rows = block(c, scen, k + 1, ORDER[k % 6], nodes)
            with open(out, "a") as f:  # as it goes, so a later failure keeps what was measured
                f.writelines(json.dumps(r) + "\n" for r in rows)
        stop.set()


def main():
    """perf.py lock|release <holder>, perf.py prepare|teardown [holder], perf.py blocks <holder> <out-dir>"""
    cmd, args = sys.argv[1], sys.argv[2:]
    tools()
    clusters = [Cluster(n) for n in CLUSTERS]
    if cmd in ("lock", "release"):
        for c in (clusters if cmd == "lock" else clusters[::-1]):  # fixed order, hold while waiting: no deadlock
            got = lock(c, args[0], cmd)
            if got is not True:
                return print(f"busy {got}")
        return print("held" if cmd == "lock" else "released")
    stop = threading.Event()
    if args:
        threading.Thread(target=renew, args=(clusters, args[0], stop), daemon=True).start()
    # Small-pod scenarios on the first cluster, large-pod ones on the second.
    names = list(SCENARIOS)
    plan = [names[:2], names[2:]]
    jobs = {"prepare": lambda c, s: prepare(c, SCENARIOS[s[0]]["pad"]), "teardown": lambda c, s: teardown(c),
            "blocks": lambda c, s: run(c, s, os.path.join(args[1], f"{c.name}.jsonl"), int(os.environ.get("BLOCKS") or 6))}
    if cmd == "blocks":
        os.makedirs(args[1], exist_ok=True)
    with cf.ThreadPoolExecutor(len(clusters)) as ex:
        for f in [ex.submit(jobs[cmd], c, s) for c, s in zip(clusters, plan)]:
            f.result()
    stop.set()


if __name__ == "__main__":
    main()
