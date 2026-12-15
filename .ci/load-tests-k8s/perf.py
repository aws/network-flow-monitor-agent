#!/usr/bin/env python3
"""EKS perf test of the agent: a base build (main for a PR) vs a head build (the PR) in alternating
blocks on the same nodes.

Runs on the driver host inside the clusters' VPC (the API endpoints are private), with kubectl and
helm on PATH and KUBECONFIG set to one cluster. run-perf runs one perf.py per cluster.

  perf.py lock try|renew|release <holder>   the run lock, a Lease in kube-system (see lock())
  perf.py setup                 kwok, 50 fake nodes, echo server, Services, load, OpenMetrics scrapers
  perf.py fill <pad-kb>         the 20k fill pods and churn (k8s/pods.py)
  perf.py run <out.jsonl>       every scenario in $SCENARIOS, $BLOCKS blocks each, then the audit log
  perf.py teardown              delete all of it

Each agent node type (node label nfm-perf/node-type) runs one agent at a time. Block k runs the same
build on every node type, in the order base, head, head, base, base, head, ... so blocks 2i-1 and 2i
are a base/head pair on the same node under the same load. Every block installs the agent fresh, waits
WARMUP seconds and measures MEASURE seconds. One JSON row per (scenario, block, node type).

Environment: IMAGE_PREFIX (images are <prefix>-<base|head>-<amd64|arm64>), CHART, REGION, CLUSTER,
SCENARIOS (comma separated, default all), BLOCKS (6), MEASURE (60).
"""
import concurrent.futures as cf
import ipaddress, json, os, re, statistics, subprocess, sys, time
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
NS = "nfm-perf"
FAKE_NODES = 50  # 400 fill pods each
PODS = 20000
SCENARIOS = {
    # pad: KiB of env added to every fill pod (~110 KiB pods at 100); om: OpenMetrics on.
    # Every scenario runs the same load: live connections plus NAT fast reuse (set_load).
    "small": {"pad": 0, "om": "off", "warmup": 40},
    "small-om": {"pad": 0, "om": "on", "warmup": 40},
    "big": {"pad": 100, "om": "off", "warmup": 45},
    "big-om": {"pad": 100, "om": "on", "warmup": 45},
}
LOCK_TTL = 900  # s; the run renews every 60 s, so a crashed run frees the clusters within 15 min
ORDER = ["base", "head", "head", "base", "base", "head"]
PY_IMAGE = "public.ecr.aws/docker/library/python:3.12-alpine"


TRANSIENT = ("Unable to connect to the server", "TLS handshake timeout", "connection refused",
             "the server is currently unable", "Too Many Requests", "i/o timeout")


def kc(*args, input=None, check=True):
    # The control plane of a cluster that sat idle scales up under the fill load, and stops
    # answering for a minute or two while it does.
    for attempt in range(8):
        r = subprocess.run(["kubectl", *args], input=input, capture_output=True, text=True)
        if not r.returncode or not any(t in r.stderr for t in TRANSIENT):
            break
        time.sleep(15)
    if check and r.returncode:
        raise RuntimeError(f"kubectl {' '.join(args[:3])}: {r.stderr[-500:]}")
    return r.stdout


def kj(*args):
    return json.loads(kc(*args, "-o", "json"))


def apply(objs):
    kc("apply", "--server-side", "--force-conflicts", "-f", "-",
       input=json.dumps({"apiVersion": "v1", "kind": "List", "items": objs}))


def log(msg):
    print(f"{datetime.utcnow():%H:%M:%S} {msg}", flush=True)


def agent_nodes():
    """{node type: (node name, arch, instance type)} for the agent nodes."""
    out = {}
    for n in kj("get", "nodes", "-l", "nfm-perf/role=agent")["items"]:
        lb = n["metadata"]["labels"]
        out[lb["nfm-perf/node-type"]] = (n["metadata"]["name"], lb["kubernetes.io/arch"],
                                         lb.get("node.kubernetes.io/instance-type", ""))
    return dict(sorted(out.items()))


def deployment(name, ns, cmd_mode, env, node_selector, replicas=1, host_network=False, sa=None, app=None):
    spec = {
        "nodeSelector": node_selector,
        "tolerations": [{"operator": "Exists"}],
        "hostNetwork": host_network,
        "containers": [{
            "name": name, "image": PY_IMAGE,
            "command": ["python3", "-u", "/scripts/pods.py"] if cmd_mode == "pods"
            else ["python3", "-u", "/scripts/lg.py", cmd_mode],
            "env": [{"name": k, "value": str(v)} for k, v in env.items()],
            "resources": {"requests": {"cpu": "100m", "memory": "64Mi"}},
            "volumeMounts": [{"name": "scripts", "mountPath": "/scripts"}],
        }],
        "volumes": [{"name": "scripts", "configMap": {"name": "perf-scripts"}}],
    }
    if sa:
        spec["serviceAccountName"] = sa
    return {"apiVersion": "apps/v1", "kind": "Deployment",
            "metadata": {"name": name, "namespace": ns, "labels": {"app": app or name}},
            "spec": {"replicas": replicas, "selector": {"matchLabels": {"name": name}},
                     "template": {"metadata": {"labels": {"name": name}}, "spec": spec}}}


def setup():
    for ns in (NS, "fill"):
        kc("create", "namespace", ns, check=False)
    scripts = [f"--from-file={HERE}/k8s/{f}" for f in ("lg.py", "pods.py")]
    kc("apply", "-f", "-", input=kc("create", "configmap", "perf-scripts", "-n", NS, *scripts,
                                    "--dry-run=client", "-o", "yaml"))

    # kwok runs on the load node and keeps every node annotated kwok.x-k8s.io/node=fake Ready.
    kc("apply", "--server-side", "-f", f"{HERE}/.kwok/kwok.yaml")
    kc("apply", "--server-side", "-f", f"{HERE}/.kwok/stage-fast.yaml")
    kc("patch", "deploy", "kwok-controller", "-n", "kube-system", "--type", "merge", "-p",
       json.dumps({"spec": {"template": {"spec": {"nodeSelector": {"nfm-perf/role": "load"}}}}}))
    nodes = []
    for i in range(FAKE_NODES):
        # Each fake node gets its own /20 (outside the VPC range); k8s/pods.py takes pod IPs from it.
        cidr = f"{ipaddress.ip_address('10.128.0.0') + i * 4096}/20"
        nodes.append({
            "apiVersion": "v1", "kind": "Node",
            "metadata": {"name": f"kwok-{i:03d}",
                         "annotations": {"kwok.x-k8s.io/node": "fake", "node.alpha.kubernetes.io/ttl": "0"},
                         "labels": {"type": "kwok", "kubernetes.io/hostname": f"kwok-{i:03d}"}},
            "spec": {"podCIDR": cidr, "podCIDRs": [cidr],
                     "taints": [{"key": "kwok.x-k8s.io/node", "value": "fake", "effect": "NoSchedule"}]},
            "status": {"allocatable": {"cpu": "64", "memory": "512Gi", "pods": "500"},
                       "capacity": {"cpu": "64", "memory": "512Gi", "pods": "500"}},
        })
    apply(nodes)

    load = {"nfm-perf/role": "load"}
    # The filler (fill Job and churn, in nfm-perf) creates and deletes the pods in namespace fill.
    apply([
        {"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": "filler", "namespace": NS}},
        {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role", "metadata": {"name": "filler", "namespace": "fill"},
         "rules": [{"apiGroups": [""], "resources": ["pods"], "verbs": ["list", "create", "delete", "deletecollection"]},
                   {"apiGroups": [""], "resources": ["pods/status"], "verbs": ["patch"]}]},
        {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding", "metadata": {"name": "filler", "namespace": "fill"},
         "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "filler"},
         "subjects": [{"kind": "ServiceAccount", "name": "filler", "namespace": NS}]},
        deployment("echo", NS, "server", {}, load, replicas=6),
        {"apiVersion": "v1", "kind": "Service", "metadata": {"name": "echo", "namespace": NS},
         "spec": {"selector": {"name": "echo"}, "ports": [{"port": 7000, "targetPort": 7000, "protocol": "TCP"}]}},
    ] + [  # A Service on every other app, so EndpointSlices cover about half the fill pods.
        {"apiVersion": "v1", "kind": "Service", "metadata": {"name": f"app-{i:04d}", "namespace": "fill"},
         "spec": {"selector": {"app": f"app-{i:04d}"},
                  "ports": [{"name": "http", "port": 80, "targetPort": 8080, "protocol": "TCP"}]}}
        for i in range(0, 1000, 2)])
    # One OpenMetrics scraper per agent node (it only finds an agent in OpenMetrics blocks).
    apply([deployment(f"scrape-{t}", NS, "scrape", {"INTERVAL": 15},
                      {"nfm-perf/node-type": t}, host_network=True) for t in agent_nodes()])
    kc("rollout", "status", "deploy/kwok-controller", "-n", "kube-system", "--timeout=300s")
    kc("rollout", "status", "deploy/echo", "-n", NS, "--timeout=300s")
    set_load(agent_nodes())


def teardown():
    for r in subprocess.run(["helm", "list", "-n", NS, "-q"], capture_output=True, text=True).stdout.split():
        subprocess.run(["helm", "uninstall", r, "-n", NS, "--wait"], capture_output=True)
    for ns in ("fill", NS):
        kc("delete", "namespace", ns, "--ignore-not-found", "--timeout=900s", check=False)
    kc("delete", "nodes", "-l", "type=kwok", "--ignore-not-found", check=False)
    for f in ("stage-fast.yaml", "kwok.yaml"):
        kc("delete", "-f", f"{HERE}/.kwok/{f}", "--ignore-not-found", check=False)


def fill_pods(pad_kb):
    """Replace the fill pods with PODS pods of pad_kb KiB extra env (k8s/pods.py), then start churn."""
    kc("delete", "deploy/churn", "job/fill", "-n", NS, "--ignore-not-found", "--wait=true")
    # The churn pod outlives its Deployment for a moment and would add pods while fill deletes them.
    kc("wait", "--for=delete", "pod", "-l", "name=churn", "-n", NS, "--timeout=120s", check=False)
    env = {"MODE": "fill", "PODS": PODS, "NODES": FAKE_NODES, "PAD_KB": pad_kb}
    job = deployment("fill", NS, "pods", env, {"nfm-perf/role": "load"}, sa="filler")
    job["apiVersion"], job["kind"] = "batch/v1", "Job"
    job["spec"] = {"backoffLimit": 2, "template": job["spec"]["template"]}
    job["spec"]["template"]["spec"]["restartPolicy"] = "Never"
    apply([job])
    deadline = time.time() + 1800
    while time.time() < deadline:
        st = kj("get", "job/fill", "-n", NS)["status"]
        if st.get("succeeded") or st.get("failed", 0) > 2:
            break
        time.sleep(10)
    log(kc("logs", "job/fill", "-n", NS, check=False).strip())
    if not st.get("succeeded"):
        raise RuntimeError(f"fill job did not complete: {st}")
    deadline = time.time() + 900
    while time.time() < deadline:
        running = len(kc("get", "pods", "-n", "fill", "--field-selector=status.phase=Running", "--no-headers").splitlines())
        if running >= PODS * 0.99:
            break
        log(f"fill pods: {running} running of {PODS}")
        time.sleep(15)
    else:
        raise RuntimeError("fill pods did not start")
    # The audit log records every pod write with its body: 20 large pods/s would add ~25 GB an hour.
    rate = 20 if pad_kb == 0 else 5
    apply([deployment("churn", NS, "pods", {"MODE": "churn", "RATE": rate, "PAD_KB": pad_kb},
                      {"nfm-perf/role": "load"}, sa="filler")])


def current_pad():
    """PAD_KB of the fill pods in place (fill_pods ran in a previous step), or None."""
    out = kc("get", "deploy/churn", "-n", NS, "-o", "json", check=False)
    if not out:
        return None
    env = json.loads(out)["spec"]["template"]["spec"]["containers"][0]["env"]
    return next(int(e["value"]) for e in env if e["name"] == "PAD_KB")


def set_load(nodes):
    """Two clients on every agent node to the echo ClusterIP: 2000 long-lived + 500 new conns/s,
    and 100 fixed source ports reconnecting every 0.2 s with an RST close (NAT fast reuse)."""
    target = {"TARGET": f"echo.{NS}.svc.cluster.local"}
    apply([deployment(f"lg-{mode}-{t}", NS, mode, {**target, **env}, {"nfm-perf/node-type": t}, app="lg")
           for t in nodes
           for mode, env in (("client", {"CONC": 2000, "RATE": 500}), ("reuse", {"PORTS": 100, "INTERVAL": 0.2}))])
    for d in kc("get", "deploy", "-n", NS, "-l", "app=lg", "-o", "name").split():
        kc("rollout", "status", d, "-n", NS, "--timeout=300s")


def lock(action, holder):
    """The run lock of this cluster: Lease kube-system/nfm-perf-lock. A holder renews it every 60 s;
    an expired lease is free. Every write sends the resourceVersion it read, so two runs that race
    for a free lease cannot both win. Prints "held <holder>" or "busy <current holder>"."""
    now = datetime.now(timezone.utc)
    stamp = now.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    out = kc("get", "lease", "nfm-perf-lock", "-n", "kube-system", "-o", "json", check=False)
    lease = json.loads(out) if out else None
    spec = (lease or {}).get("spec", {})
    current = spec.get("holderIdentity", "")
    renewed = ts(spec["renewTime"]) if spec.get("renewTime") else 0
    free = not current or renewed + spec.get("leaseDurationSeconds", 0) < now.timestamp()
    if action == "release":
        if lease and current == holder:
            lease["spec"] = {}
            kc("replace", "-f", "-", input=json.dumps(lease), check=False)
        print("released")
        return
    if (current != holder and not free) or (action == "renew" and current != holder):
        # A renew never takes back a lease that lapsed and went to someone else.
        print(f"busy {current or '-'}")
        return
    body = lease or {"apiVersion": "coordination.k8s.io/v1", "kind": "Lease",
                     "metadata": {"name": "nfm-perf-lock", "namespace": "kube-system"}}
    acquire = stamp if current != holder else spec.get("acquireTime", stamp)
    body["spec"] = {"holderIdentity": holder, "leaseDurationSeconds": LOCK_TTL,
                    "acquireTime": acquire, "renewTime": stamp}
    r = subprocess.run(["kubectl", "replace" if lease else "create", "-f", "-"],
                       input=json.dumps(body), capture_output=True, text=True)
    print(f"held {holder}" if r.returncode == 0 else f"busy {current or '-'}")


def list_bytes():
    """Bytes of one full JSON list of pods and of endpointslices (what one agent full list costs)."""
    out = {}
    for res, path in (("pods", "/api/v1/pods"), ("endpointslices", "/apis/discovery.k8s.io/v1/endpointslices")):
        total, cont = 0, ""
        while True:
            body = kc("get", "--raw", f"{path}?limit=500" + (f"&continue={cont}" if cont else ""))
            total += len(body)
            cont = json.loads(body)["metadata"].get("continue", "")
            if not cont:
                break
        out[res] = total
    return out


def release(variant, t):
    return f"nfm-{variant}-{t}"


def install(variant, t, arch, om):
    r = release(variant, t)
    image = f"{os.environ['IMAGE_PREFIX']}-{variant}-{arch}"
    subprocess.run([
        "helm", "upgrade", "--install", r, os.environ["CHART"], "-n", NS,
        "--set", f"image.override={image}",
        "--set", f"daemonSet.name={r}", "--set", f"serviceAccount.name={r}",
        "--set", f"clusterRole.name={r}", "--set", f"clusterRoleBinding.name={r}",
        "--set", f"nodeSelector.nfm-perf/node-type={t}",
        "--set", "env.DISABLE_PUBLISHING=true", "--set", f"env.OPEN_METRICS={om}",
        "--set", "env.OPEN_METRICS_ADDRESS=127.0.0.1",
        # Above the chart's 200Mi so growth shows up instead of an OOM kill.
        "--set", "resources.limits.memory=1Gi",
    ], check=True, capture_output=True)


def uninstall(variant, t):
    r = release(variant, t)
    subprocess.run(["helm", "uninstall", r, "-n", NS, "--wait", "--timeout", "120s"], capture_output=True)
    # helm waits for the DaemonSet only. The next block may install the same release, so wait for
    # its pod to be gone too, or that block would measure a terminating agent.
    for _ in range(60):
        if not kc("get", "pods", "-n", NS, "-l", f"name={r}", "-o", "name", check=False).strip():
            return
        time.sleep(2)


def cgroup(pod, container):
    """The agent container's own cgroup (the pod has a private cgroup namespace)."""
    out = kc("exec", "-n", NS, pod, "-c", container, "--", "cat", "/sys/fs/cgroup/cpu.stat",
             "/sys/fs/cgroup/memory.stat", "/sys/fs/cgroup/memory.peak", check=False)
    kv = {}
    for line in out.splitlines():
        p = line.split()
        if len(p) == 2:
            kv[p[0]] = int(p[1])
        elif len(p) == 1 and p[0].isdigit():
            kv["peak"] = int(p[0])
    return {"t": time.time(), "usage_usec": kv.get("usage_usec"), "anon": kv.get("anon"), "peak": kv.get("peak")}


def ts(s):
    return datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()


def run_block(scen, cfg, block, variant, nodes, measure):
    with cf.ThreadPoolExecutor(8) as ex:
        list(ex.map(lambda t: install(variant, t[0], t[1][1], cfg["om"]), nodes.items()))
    pods = {}
    deadline = time.time() + 300
    while time.time() < deadline and len(pods) < len(nodes):
        for t in nodes:
            items = [p for p in kj("get", "pods", "-n", NS, "-l", f"name={release(variant, t)}")["items"]
                     if not p["metadata"].get("deletionTimestamp")]
            st = items[0]["status"].get("containerStatuses", []) if items else []
            if st and st[0].get("state", {}).get("running"):
                pods[t] = (items[0]["metadata"]["name"], ts(st[0]["state"]["running"]["startedAt"]))
        time.sleep(3)
    # Reopen client connections so the agent sees them from their start.
    kc("rollout", "restart", "deploy", "-n", NS, "-l", "app=lg")
    time.sleep(cfg["warmup"])
    t0 = time.time()
    samples = {t: [] for t in pods}
    while pods and time.time() < t0 + measure:
        t_sample = time.time()
        with cf.ThreadPoolExecutor(8) as ex:
            for t, s in zip(pods, ex.map(lambda t: cgroup(pods[t][0], release(variant, t)), pods)):
                samples[t].append(s)
        time.sleep(max(0, 10 - (time.time() - t_sample)))
    t1 = time.time()
    rows = []
    for t, (pod, started) in pods.items():
        ss = [s for s in samples[t] if s["usage_usec"] is not None]
        out = kc("get", "pod", "-n", NS, pod, "-o", "json", check=False)
        # A pod that is gone (evicted, node lost) makes the block invalid for this node.
        restarts = (sum(c.get("restartCount", 0) for c in json.loads(out)["status"].get("containerStatuses", []))
                    if out else None)
        logs = kc("logs", "-n", NS, pod, f"--since-time={datetime.utcfromtimestamp(t0):%Y-%m-%dT%H:%M:%SZ}", check=False)
        enriched = [int(m) for m in re.findall(r'enriched_flows"?[=:]\s*"?(\d+)', logs)]
        row = {"scenario": scen, "block": block, "variant": variant, "node_type": t,
               "instance_type": nodes[t][2], "arch": nodes[t][1], "pod": pod, "started": started,
               "t0": t0, "t1": t1, "restarts": restarts, "samples": len(ss),
               "valid": restarts == 0 and len(ss) >= 3}
        if len(ss) >= 2:
            row["cpu_mcores"] = (ss[-1]["usage_usec"] - ss[0]["usage_usec"]) / (ss[-1]["t"] - ss[0]["t"]) / 1000
            row["rss_mb"] = statistics.median(s["anon"] for s in ss) / 2**20
            row["peak_mb"] = ss[-1]["peak"] / 2**20
        if enriched:
            row["enriched_per_publish"] = statistics.mean(enriched)
        rows.append(row)
    with cf.ThreadPoolExecutor(8) as ex:
        list(ex.map(lambda t: uninstall(variant, t), nodes))
    return rows


def insights(start, end, query):
    lg = f"/aws/eks/{os.environ['CLUSTER']}/cluster"
    aws = ["aws", "logs", "--region", os.environ["REGION"]]
    qid = subprocess.run(aws + ["start-query", "--log-group-name", lg, "--start-time", str(int(start)),
                                "--end-time", str(int(end) + 1), "--query-string", query,
                                "--query", "queryId", "--output", "text"],
                         check=True, capture_output=True, text=True).stdout.strip()
    for _ in range(120):
        time.sleep(2)
        r = json.loads(subprocess.run(aws + ["get-query-results", "--query-id", qid], check=True,
                                      capture_output=True, text=True).stdout)
        if r["status"] in ("Complete", "Failed", "Cancelled", "Timeout"):
            return [{f["field"]: f["value"] for f in row} for row in r.get("results", [])]
    return []


def audit(rows, sizes):
    """LIST count, full lists, LIST bytes and time to first sync, per agent and block, from the
    control plane audit log. Run after the last block: audit events arrive a minute or two late."""
    def one(row):
        user = f"system:serviceaccount:{NS}:{release(row['variant'], row['node_type'])}"
        q = (f'filter user.username = "{user}" and objectRef.resource in ["pods", "endpointslices"] '
             'and ((verb = "list" and stage = "ResponseComplete") or (verb = "watch" and stage = "ResponseStarted")) '
             '| fields objectRef.resource as res, verb, requestURI, requestReceivedTimestamp as rt | limit 10000')
        events = insights(row["started"] - 5, row["t1"], q)
        lists = [e for e in events if e["verb"] == "list"]
        full = [e for e in lists if "continue=" not in e["requestURI"]]
        row["lists"] = len(lists)
        row["full_lists"] = len(full)
        row["list_mb"] = sum(sizes[row["scenario"]].get(e["res"], 0) for e in full) / 2**20
        watches = sorted(ts(e["rt"]) for e in events if e["verb"] == "watch" and e["res"] == "pods")
        if watches:
            row["sync_s"] = watches[0] - row["started"]

    # Logs Insights runs up to 30 queries at a time per account.
    with cf.ThreadPoolExecutor(8) as ex:
        list(ex.map(one, rows))


def run(out):
    nodes = agent_nodes()
    # The workflow exports these empty when not set.
    blocks = int(os.environ.get("BLOCKS") or 6)
    measure = int(os.environ.get("MEASURE") or 60)
    names = [s for s in (os.environ.get("SCENARIOS") or ",".join(SCENARIOS)).split(",") if s]
    unknown = set(names) - set(SCENARIOS)
    if unknown:
        raise SystemExit(f"unknown scenarios: {sorted(unknown)}")
    rows, sizes, size = [], {}, None
    pad = current_pad()
    for scen in names:
        cfg = SCENARIOS[scen]
        if cfg["pad"] != pad:
            log(f"{scen}: fill pods with {cfg['pad']} KiB pad")
            fill_pods(cfg["pad"])
            pad, size = cfg["pad"], None
        if size is None:  # one list of 20k large pods takes a minute: once per population
            size = list_bytes()
            size["pod_bytes"] = len(json.dumps(kj("get", "pods", "-n", "fill", "-l", "app=app-0000")["items"][0]))
        sizes[scen] = size
        log(f"{scen}: list sizes {sizes[scen]}")
        with open(os.path.join(os.path.dirname(out), "sizes.json"), "w") as f:
            json.dump(sizes, f)
        for b in range(blocks):
            variant = ORDER[b % len(ORDER)]
            log(f"{scen}: block {b + 1}/{blocks} {variant}")
            new = run_block(scen, cfg, b + 1, variant, nodes, measure)
            rows += new
            # Written as it goes, so a later failure keeps the blocks already measured.
            with open(out, "a") as f:
                f.writelines(json.dumps(r) + "\n" for r in new)
    time.sleep(60)  # audit events arrive up to a minute late
    audit(rows, sizes)
    with open(out, "w") as f:
        f.writelines(json.dumps(r) + "\n" for r in rows)


if __name__ == "__main__":
    cmd, args = sys.argv[1], sys.argv[2:]
    {"setup": setup, "teardown": teardown, "run": lambda: run(args[0]),
     "fill": lambda: fill_pods(int(args[0])), "lock": lambda: lock(args[0], args[1])}[cmd]()
