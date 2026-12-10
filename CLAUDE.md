# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Overview

Network Flow Monitor Agent: an on-host Linux agent (kernel 5.8+) that passively collects TCP performance stats via an eBPF `sock_ops` program and publishes them in OpenTelemetry format to an ingestion endpoint (CloudWatch Network Flow Monitor). Runs on EC2 (systemd/RPM/deb/SSM extension) and EKS (Helm DaemonSet).

When working on DNS capture (`nfm-bpf/src/dns.rs`, `nfm-controller/src/events/dns/`), read `docs/dns-capture-poc-review.md` first and address its open items.

## Commands

Requires a C compiler, Rust toolchain, and `bpf-linker` (`.ci/common/scripts/install-bpf-linker.sh`; `build.rs` will `cargo install` it if missing).

```bash
cargo build --release                       # builds agent + embedded eBPF object
cargo clippy -- -D warnings                 # lint (CI)
cargo fmt --all -- --check                  # format check (CI), max_width = 100
cargo test --release                        # unit tests (CI)
cargo test --release -p nfm-controller <test_name>   # single test
sudo -E cargo test --features privileged    # tests that need root/CAP_BPF
cargo audit                                 # dependency audit (CI)
```

Other feature flags on `nfm-controller`: `open-metrics` (Prometheus/OpenMetrics server + interface/EFA metrics), `requires-conntrack` (tests needing the `conntrack` CLI), `dhat` (heap profiling). Coverage in CI runs tarpaulin with `--features open-metrics,requires-conntrack` as root.

Docker integration tests (needs the agent and `report-verifier` release binaries built first):

```bash
cargo build --release && cargo build --release --package report-verifier
docker build -t integration-test -f .ci/common/tests/Dockerfile.test .
docker run --privileged -t integration-test
```

Running locally (root or `CAP_BPF`, after mounting a cgroup2 at `/mnt/cgroup-nfm`):

```bash
target/release/network-flow-monitor-agent --cgroup /mnt/cgroup-nfm --publish-reports off --log-reports on
```

## Architecture

Workspace crates (`default-members` are `nfm-controller` and `nfm-common`):

- **`nfm-bpf`** - `no_std` eBPF program (`sock_ops` hook). Not a regular workspace member: it is built by `nfm-controller/build.rs` for target `bpfel-unknown-none` with `-Z build-std=core` (via `RUSTC_BOOTSTRAP`) into `target/ebpf/`, and its path is exposed as `BPF_OBJECT_PATH` for the controller to embed/load. The eBPF build is skipped under tarpaulin.
- **`nfm-common`** - code shared between kernel and user space. With feature `bpf` it uses real Aya eBPF maps (`ebpf_actuals.rs`); without it, `ebpf_mocks.rs` provides user-space stand-ins with the same API. This lets the sock-ops logic (`sock_ops_handler.rs`) be unit tested as normal Rust. Any change to map APIs must be mirrored in both files. `network.rs` holds the `#[repr(C)]` types shared across the BPF boundary.
- **`nfm-controller`** - user-space binary `network-flow-monitor-agent` (lib `nfm_agent`). The version in its `Cargo.toml` is the release source of truth.
- **`verifiers/report-verifier`** - validates agent report output in integration tests.
- **`.ci/load-tests/tcp-tester*`** - load-test traffic generator.

Controller runtime flow (`nfm-controller/src/lib.rs`):

1. `on_load` checks kernel version, loads the eBPF object and attaches to the cgroup (`EventProviderEbpf`), initializes the NAT resolver (needs `CAP_NET_ADMIN`), then **drops capabilities**. Anything requiring privileges must be initialized before `drop_capabilities()`.
2. `do_work` is a single-threaded loop driven by `EventTimer` with events: aggregate (`--aggregate-msecs`), publish (`--publish-secs` with jitter), and optional NAT resolution.
3. Aggregation: drain the `NFM_SK_PROPS` ring buffer (new sockets) and per-CPU `NFM_SK_STATS` hash map, compute deltas per socket, roll up into flows, evict stale sockets. Sampling interval is adjusted via the `NFM_CONTROL` map under pressure.
4. Publish: build `NfmReport` (flows filtered by `EventFilterTopLoss` top-k, process/usage stats, env metadata from ENI/host/runtime providers, host stats), optionally enriched with Kubernetes metadata, then send via `MultiPublisher`.

Key modules in `nfm-controller/src`:

- `events/` - eBPF event provider, socket cache, flow aggregation, top-loss filter, NAT resolver (conntrack netlink in `utils/conntrack_listener.rs`).
- `reports/` - report model, OTLP conversion (`report_otlp.rs`), publishers: log, OTLP endpoint (protobuf, SigV4-signed, gzip), Amazon Managed Prometheus remote write.
- `metadata/` - IMDS-based EC2/ENI metadata and runtime environment detection (EC2 vs K8s/EKS).
- `kubernetes/` - pod metadata watchers via `kube`, pod-resources gRPC (EFA), remote NAT resolution.
- `open_metrics/` - feature-gated Prometheus-compatible HTTP server and metric providers.

Traits (`EventProvider`, `NatResolver`, `ReportPublisher`, `MultiMetadataProvider`, `HostStatsProvider`, clocks) are used so `do_work` and components can be tested with fakes.

## Packaging and deployment

- `packaging/linux/` - RPM spec, systemd unit, start script.
- `packaging/ssm-extension/` - SSM distributor package with lifecycle scripts (install/uninstall/start/stop/health_check).
- `charts/amazon-network-flow-monitor-agent/` - Helm chart; `Dockerfile.k8s` builds the container image.

## Versioning

Semver tags `vX.Y.Z` are created automatically by the `tag-release` workflow when `nfm-controller/Cargo.toml` version changes on `main`. The `version-sync` workflow keeps `Chart.yaml` `version` in sync and resets `values.yaml` `image.tag` to `vX.Y.Z-eksbuild.1`. For Helm-only changes, bump only the `eksbuild` number by exactly 1; the base version must match `Cargo.toml`.
