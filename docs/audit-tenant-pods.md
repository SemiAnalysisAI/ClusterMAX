# Tenant pod defaults

On Kubernetes clusters with GPU nodes, the `full` and `orchestration` profiles
test an ordinary unprivileged GPU pod and a tuned pod in the tenant namespace.
Other harnesses and clusters with no GPU nodes return `not_applicable`.
The `security` profile does not create these pods.
The check (`cmax/scripts/1-audit/checks/system/tenant_pod_defaults.py`) measures
`RLIMIT_MEMLOCK`, `/dev/shm`, effective capabilities, RDMA devices
(`/dev/infiniband`), and GDRCopy (`/dev/gdrdrv`).
When the default pod returns facts, the tuned pod requests `IPC_LOCK`, a
memory-backed `/dev/shm` `emptyDir` volume, and an advertised RDMA extended
resource when available. Both pods are deleted after collection.

`CLUSTERMAX_AUDIT_TENANT_NAMESPACE` selects the tenant namespace and defaults to
`default`, separate from `CLUSTERMAX_AUDIT_K8S_NAMESPACE` used by privileged host
checks. A namespace with `pod-security.kubernetes.io/enforce: privileged` cannot
establish ordinary tenant admission behavior and grades `tunedPodAdmission` as
`unknown`. An unreadable namespace policy leaves admission acceptance `unknown`:
permission errors, timeouts, and malformed responses set
`namespaceEnforcesPrivileged` to `null` and prevent a `pass`. Measured warnings
retain priority over an unknown policy in the aggregate result.

Environment overrides:

- `CLUSTERMAX_AUDIT_TENANT_POD_CHECK=0`: disables the check and grades `unknown`.
- `CLUSTERMAX_AUDIT_TENANT_MEMLOCK_MIN_MB`: `RLIMIT_MEMLOCK` warning minimum in MiB (default `65536`; `unlimited` or `CAP_IPC_LOCK` passes).
- `CLUSTERMAX_AUDIT_TENANT_SHM_MIN_MB`: `/dev/shm` warning minimum in MiB (default `1024`).
- `CLUSTERMAX_AUDIT_TENANT_TUNED_SHM`: tuned pod `/dev/shm` size limit (default `8Gi`).
- `CLUSTERMAX_AUDIT_TENANT_POD_WAIT_S`: per-pod `Ready` timeout in seconds (default `180`).
- `CLUSTERMAX_AUDIT_K8S_GPU_IMAGE`: check pod image (default `nvcr.io/nvidia/cuda:12.6.0-base-ubuntu22.04`).
- `CLUSTERMAX_AUDIT_K8S_GPU_CHECK_PULL_POLICY`: check pod image pull policy (default `IfNotPresent`).

All findings grade at most `warning`. A failed or unavailable probe does not
prove that devices are absent, and clusters exposing RDMA only through DRA
device classes grade `rdmaDevices` as `unknown`. Device absence warnings also
require host evidence: `rdmaDevices` requires active host RDMA ports
(`networking.hostRdma.activePorts > 0`), and `gdrcopyDevice` requires the host
`gdrdrv` module (`gpus.gdrcopy.gdrdrvLoaded`).
Tests (`tests/audit/test_tenant_pod_defaults.py` and
`tests/audit/test_tenant_namespace_policy.py`) use fixed local fixtures and
mocks and do not contact a provider cluster.
