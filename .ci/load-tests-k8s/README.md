# EKS performance test

`.github/workflows/load-tests-k8s.yml` runs two builds of the agent, base and head, on the same EKS
nodes one at a time and reports head's change vs base. It is a report: it never fails a PR.

| Trigger | Base | Head |
|---|---|---|
| every PR (except changes to `*.md`, `docs/`, `LICENSE`, `NOTICE` and other workflows) | main | the PR |
| nightly | the latest release | main |
| workflow_dispatch | any ref (default main) | any ref (default the ref it runs on) |

## Clusters

`nfm-perf-k8s-a` and `nfm-perf-k8s-b`, identical, managed by CDK (`GithubPerfEksStack` in
`NetworkSonarMonitoringAgentReleaseStressTestCDK`). Each has:

| Node group | Instance | Memory | Arch | Role |
|---|---|---|---|---|
| `m6a-large` | m6a.large | 8 GiB | amd64 | agent |
| `m6a-xlarge` | m6a.xlarge | 16 GiB | amd64 | agent (also in the EC2 load test) |
| `m6a-4xlarge` | m6a.4xlarge | 64 GiB | amd64 | agent (also in the EC2 load test) |
| `m7g-xlarge` | m7g.xlarge | 16 GiB | arm64 | agent |
| `load` | m6a.2xlarge | 32 GiB | amd64 | kwok, echo servers, churn |

Agent nodes are tainted (`nfm-perf/agent`), so only the agent, the load clients and the node add-ons
run there. Every node group is at 0 nodes between runs. The Kubernetes version is one CDK value
(`perfEks.version`); the clusters use standard support only, so EKS upgrades them at its end
instead of charging for extended support.

The API endpoints are private. The workflow launches a driver host in the clusters' VPC and runs
`run-perf` there over SSM; only the driver role has Kubernetes access.

## A run

1. In parallel: build the agent image (`Dockerfile.k8s`) for base and head, amd64 and arm64; and
   launch the driver, take the lock, update the node groups and scale them up, and prepare both
   clusters (kwok with 50 fake nodes, echo servers, load clients, 20k fill pods, churn).
2. The blocks, both clusters at once, all node types at once within a cluster:

   | Cluster | Scenarios |
   |---|---|
   | a | `small` (20k pods of ~4 KiB), `small-om` (same, OpenMetrics on, scraped every 15 s) |
   | b | `big` (20k pods of ~110 KiB), `big-om` (same, OpenMetrics on) |

   Every scenario has the same load: churn of 20 pods/s, and per agent node 2000 long-lived plus 500
   new connections/s to a ClusterIP, and 100 source ports reconnecting every 0.2 s with an RST close
   (NAT fast reuse); churn is 20 pods/s with small pods and 5 pods/s with large ones (every pod
   write lands in the audit log with its body). Each scenario is 6 blocks: base, head, head, base,
   base, head. A block installs the chart fresh on every agent node, reopens the client
   connections, waits 40 s (45 s with large pods) and measures 60 s.
3. The audit log gives each agent's LIST and WATCH requests; `report` writes the PR comment.
4. Cleanup (always): empty the clusters, scale to 0, free the lock, terminate the driver.

Metrics per block: CPU from the agent container's cgroup `cpu.stat`, RSS as the cgroup's anon memory
(median of 10 s samples) and `memory.peak`, time from container start to the first pod WATCH (the
end of the initial list), LIST requests and full lists (bytes = full lists × the size of one full
JSON list), and enriched flows per report from the agent log. Blocks 2i-1 and 2i are a base/head
pair. The comment shows the mean of the per-pair differences with its 95% confidence interval and
flags a change only when the interval excludes 0.

## Lock and queue

A run holds a Lease (`kube-system/nfm-perf-lock`) in each cluster, taken in a fixed order (a, then
b) so two runs never deadlock, and renewed every minute by the driver. A run that crashes frees it
15 minutes after it stops renewing; cleanup frees it at once. A run that finds the clusters busy
waits, posts one comment on its PR naming the holder, and edits it when it starts. After 150 minutes
it gives up with an error. A new push to the same PR cancels its older run, whose cleanup still runs.

## Updates

Before scaling up, `ci/nodegroups up` moves each node group to the latest EKS AL2023 AMI for its
cluster's version if it is behind. At 0 nodes this replaces nothing and takes a minute or two, only
on runs after EKS publishes an AMI, so every run starts on current AMIs without a separate schedule.
It also brings node groups to a new cluster version after a CDK or automatic cluster upgrade.

EKS Auto Mode would remove the node group handling (AMI updates and scale to zero come with it),
but it adds a management fee of about 12% of the instance price, runs only its own Bottlerocket-based
AMI (unlike the AL2023 nodes the agent's users mostly run), and its consolidation can replace a node
in the middle of a block unless disruption is turned off. Managed node groups keep the nodes fixed
during a run, so this uses them.

## Time and cost

Measured in a dry run in a separate account (us-west-2), one run:

| Step | Time |
|---|---|
| Image builds (4 in parallel, c6a.8xlarge / c7g.8xlarge) | 6-9 min |
| Driver, lock, AMI check and scale-up (in parallel with the builds) | 2.5 min |
| Prepare: kwok, load, 20k pods (small ~5 min; large ~10 min, the critical path) | ~10 min |
| Blocks: 12 per cluster, both clusters at once, plus the audit log | ~30 min |
| Report | <1 min |
| Cleanup (after the comment): empty, scale to 0, free the lock | 2.5 min |

About 42 min from push to comment with two clusters. On one cluster the same blocks run one after
the other (plus a refill to large pods), about 75 min.

| Item | Cost per run |
|---|---|
| 10 nodes for ~45 min | ~$2.1 |
| 4 builders for ~10 min | ~$0.7 |
| Audit log ingestion, ~10 GB at $0.50/GB (every pod write is logged with its body: the 20k large pods and their churn are most of it) | ~$5 |
| Driver, Logs Insights | <$0.1 |
| Total | ~$8 |

Idle, the two clusters cost their control planes (2 × $73) plus one NAT gateway and its IP
(~$36): about $180 a month.

Queue: a run holds both clusters for about 45 min, so with N PRs pushed at once the last one
waits about (N-1) × 45 min. An adaptive mode (with two runs queued, each takes one cluster and
runs all four scenarios, ~75 min) would finish both in ~75 min instead of ~90; it is a follow-up.
A second pair of clusters (~$180 a month idle) pays off once runs queue most days, i.e. more than
about one PR push an hour during working hours.
