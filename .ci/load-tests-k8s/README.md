# EKS performance test

`.github/workflows/load-tests-k8s.yml` runs a base and a head build of the agent on the same EKS
nodes and comments head's change vs base on the PR. Report only. Runs on every PR (except changes
to `*.md`, `docs/`, `LICENSE`, `NOTICE`, other workflows), nightly (main vs the latest release) and
by hand (any two refs). Until the clusters exist it skips.

**Clusters.** `nfm-perf-k8s-a` and `-b` (CDK: `GithubPerfEksStack`), private API endpoints, each with
one tainted node per agent type (m6a.large 8 GiB, m6a.xlarge 16 GiB, m6a.4xlarge 64 GiB, m7g.xlarge
16 GiB arm64) and a load node (m6a.2xlarge), all at 0 between runs. A driver host in their VPC runs
`perf.py` over SSM.

**A run.** While the images build (`Dockerfile.k8s`, base and head, both arches), the run launches the
driver, takes the lock, moves the node groups to the latest AL2023 AMI if they are behind, scales
them to 1, and fills each cluster with kwok fake nodes and 20k pods. Then the blocks: cluster a runs
small pods (~4 KiB) with OpenMetrics off and on, cluster b ~105 KiB pods off and on, all node types
at once. Load on every agent node: 2000 long-lived + 500 new connections/s to a ClusterIP and 100
source ports reused every 0.2 s with an RST close (NAT fast reuse), plus pod churn. Each scenario is
6 blocks (base, head, head, base, base, head); a block installs the chart fresh, waits for every
agent's initial list, warms up 30 s and measures 60 s.

**Metrics.** CPU, RSS (cgroup anon, median) and peak from the agent container's cgroup; enriched flows
from its log. From the API server's metrics (`apiserver_request_total`, `apiserver_response_sizes`,
`apiserver_longrunning_requests`, summed over replicas, before and after each block): pod LIST
requests and bytes, and the time until every agent's pod watch is open. These have no client label,
so they are per block (all agents of a block run the same build), not per node.

**Lock.** A Lease per cluster, taken in a fixed order, renewed every minute by the driver, lapsing
15 min after a crash, freed by cleanup. A waiting run comments on its PR and gives up after 150 min.

**Time and cost.** ~40 min from push to comment; a run holds the clusters ~40 min, so with N PRs at
once the last waits ~(N-1) × 40 min. ~$3 per run (10 nodes ~45 min, 4 builders ~10 min). Idle: two
control planes and a NAT gateway, ~$180 a month.
