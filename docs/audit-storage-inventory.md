# All-node storage inventory

The full and storage profiles run `cmax/scripts/1-audit/checks/system/storage_config.py`
to collect mount tables across hosts. Standalone mode and Slurm workers (`srun`
fan-out within an active `SLURM_JOB_ID` allocation) run `df -hTP`. Kubernetes
probes discover GPU nodes through `_fanout.py`, create a short-lived privileged
`hostPID` pod on each selected node using the `CLUSTERMAX_AUDIT_K8S_*`
host-check settings (`CLUSTERMAX_AUDIT_K8S_NAMESPACE`,
`CLUSTERMAX_AUDIT_K8S_HOST_CHECK_IMAGE`,
`CLUSTERMAX_AUDIT_K8S_HOST_CHECK_PULL_POLICY`, and
`CLUSTERMAX_AUDIT_K8S_MAX_HOST_CHECKS`), run `nsenter -t 1 -m -- df -hT`, and
delete the pod afterward.

After filtering pseudo-filesystems and node-local container or kubelet mount
prefixes, the collector compares mount presence and filesystem types across
usable reporting nodes and checks mount utilization against
`CLUSTERMAX_AUDIT_STORAGE_USAGE_WARN_PCT` (default `90%`). A mount present on at
least half of usable reporting nodes is required on all of them; missing shared
mounts and differing filesystem types produce a failure, while high utilization
produces a warning. Unreachable nodes, partial reporting, and per-node `df`
errors are recorded as warnings separately from mismatches. Collection does not
create files on the tested mounts.

Transport errors appear in the aggregate message and `storage_config.status`
findings. Zero reports yield an `unknown` verdict with the collection error.
Usable reports paired with a transport error or node-count cap yield a
`warning`, unless a confirmed mount or filesystem-type mismatch requires `fail`.

The `storage_config` JSON preserves per-node evidence, including device source,
filesystem type, size, used, available, utilization percentage, mount target,
and per-node errors. The terminal report shows the aggregate status and names
affected nodes. `tests/audit/test_storage_config.py` covers missing mounts, high
utilization, wrapped `df` lines, per-node `df` errors, Slurm transport, and
Kubernetes transport using mock worker responses.
