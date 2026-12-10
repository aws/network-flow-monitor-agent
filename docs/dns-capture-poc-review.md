# DNS capture POC review

Review of commit `449f6e5` ("POC: per-pod DNS capture with cgroup_skb"). Agents working on DNS capture (`nfm-bpf/src/dns.rs`, `nfm-controller/src/events/dns/`) should address or keep in mind the items below.

DNS unit tests pass (31 passed) and `bench_aggregator_10k_qps` runs at about 1.8 µs per lookup. The bench only covers answered queries.

## Blockers

- [ ] **DNS thread keeps root capabilities.** `nfm-dns` is spawned in `DnsCapture::start` (`nfm-controller/src/events/dns/capture.rs:189`) before `drop_capabilities()` (`nfm-controller/src/lib.rs:323`). `caps::set(None, ...)` only affects the calling thread, so this thread keeps CAP_SYS_ADMIN, CAP_NET_ADMIN and CAP_PERFMON. Fix: spawn the read loop after the drop, or drop capabilities inside the thread.
- [ ] **No limit on distinct lookups.** Nothing caps how many lookups are tracked or reported. In `full` mode (the default) `answers` is part of `LookupKey` (`aggregator.rs`), so names whose returned IPs change between lookups (S3, ELB) create a new entry each time. A pod querying random subdomains grows the aggregator maps and the report without limit. Needs a top-k or per-cgroup cap, and probably `names` as the default for `--dns-success-detail`.

## Risks

- [ ] **Slows down when DNS is failing.** `client_response` (`aggregator.rs:390`) and `expire` (`aggregator.rs:500`) loop over every pending query, once per response and once per timed-out query. During a resolver outage, pending grows to about qps x 15 s, so the work grows with the square of that. The read thread falls behind and the ring buffer drops records during the outage. Fix: index pending by (cgroup, name, qtype, server, port).
- [ ] **Slow DNS-role lookups.** `get_dns_role_by_ip` (`nfm-controller/src/kubernetes/kubernetes_metadata_collector.rs:137`) scans every pod under a lock. It runs for every lookup and resolver entry at publish time, and the pod watcher uses `Api::all` (line 382), so the list holds every pod in the cluster.
- [ ] **Cgroup scans block the reader.** Each new cgroup id triggers a full hierarchy walk in `CgroupResolver::scan`, inside the read loop, while the state lock is held.
- [ ] **Per-packet cost on all traffic.** `is_dns` (`nfm-bpf/src/dns.rs`) runs on every packet of every cgroup and makes 3-4 `bpf_skb_load_bytes` calls each time. Direct packet access would likely be cheaper (not yet checked against the verifier).
- [ ] **ICMP-unreachable path may never fire.** The cgroup ingress hook may not see ICMP errors aimed at UDP sockets (unverified). Test on a real host.
- [ ] **Query names and answers go to the backend.** Likely needs a data-classification review.

## Nits

- [ ] The comment at `nfm-controller/src/lib.rs:296` says "perf buffers need CAP_PERFMON", but this uses a ring buffer and the attach needs CAP_NET_ADMIN/CAP_BPF.
- [ ] The `PerOrigin` OTLP layout in `report_otlp.rs` is unused, and its attribute building duplicates the `PerLookup` path.

## Looks correct

NAT port-rewrite matching, hostNetwork ClusterIP vs pod IP handling, retention of deleted cgroups and pods, the one-page ring buffer when capture is off, and the verifier-safe length mask in `emit`.
