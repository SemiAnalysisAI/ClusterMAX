# Kubernetes scheduling evidence

The full and orchestration profiles run `k8s_scheduling` on the Kubernetes
harness (`CLUSTERMAX_AUDIT_HARNESS=k8s`). The collector reads nodes, namespaces,
Kueue queues, resource flavors, topologies, cohorts, admission checks,
workloads, workload priority classes, MultiKueue configs and clusters,
provisioning request configs, resource quotas, limit ranges, priority classes,
runtime classes, and Kueue controller deployments with their referenced
`config.kueue.x-k8s.io` ConfigMaps. Collection is read-only and does not change
cluster state.

`CLUSTERMAX_AUDIT_TENANT_NAMESPACE` selects the namespace for namespace-scoped
resources (`localQueues`, `workloads`, `resourceQuotas`, and `limitRanges`),
falling back to `K8S_NAMESPACE` and then `default`. Controller deployments are
queried across all namespaces, and referenced ConfigMaps are read from each
controller's namespace while skipping `kube-root-ca.crt`.

Each resource entry records `collected`, `empty`, `absent`, `forbidden`, or
`error` along with a `complete` flag. Collection uses a 12-second `kubectl`
request timeout and a 15-second subprocess timeout, and bounds retained items to
1024 entries and 1 MiB for nodes, 192 KiB for each other resource and controller
ConfigMap YAML, and 16 controller ConfigMaps. Findings are evaluated over the
full selected lists before retention truncation. Secret-like configuration keys
(`password`, `token`, `credential`, `secret`, `private_key`) are replaced with
`[redacted]`, and Secrets are never queried. Review collected infrastructure
metadata before sharing audit output.

`k8s_scheduling.status` is `warning` when findings are recorded and `pass`
otherwise. Findings cover incomplete or truncated inventories, hard node taints
(effects other than `PreferNoSchedule`, which is retained in inventory without
emitting a finding), cordoned nodes, zero visible nodes, queues with a
`stopPolicy` other than `None` or a zero `nominalQuota` (where cohort borrowing
can still permit admission), and absent, unreadable, or excess controller
ConfigMaps. The report surfaces `k8s_scheduling.status` as a configuration
review finding. A placement restriction does not prove a provider defect. The
test suite runs the packaged collector with a fake `kubectl`, merges its JSON,
and verifies the rendered findings.
