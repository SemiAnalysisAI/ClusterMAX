# Security fleet collection and grading

This document describes how ClusterMAX collects multi-host security evidence, grades host-level software and firmware versions, and evaluates cluster and tenant isolation checks.

## Single-collector architecture

Each supported harness uses one collector script:

- `cmax/scripts/1-audit/cluster-audit-k8s.sh`
- `cmax/scripts/1-audit/cluster-audit-slurm.sh`
- `cmax/scripts/1-audit/cluster-audit-standalone.sh`

Every collector inspects the sampled GPU worker, sources `cmax/scripts/1-audit/security-fleet.sh`, and runs `merge_security_fleet <harness> <sampled_host_output>` before writing the final audit JSON. Both `cmax audit` and `cmax audit security` execute this same collector pipeline so both commands grade identical evidence. Audit profiles in `cmax/scripts/1-audit/run_checks.py` (`full`, `security`, `versions`, `isolation`, and others) filter which check scripts run and which findings appear in the report.

On standalone targets, `merge_security_fleet` records the sampled host's `security.pciePassthrough` summary and returns without multi-host fan-out.

## Fleet host grading

`cmax/scripts/1-audit/security_fleet.py` merges per-host verdicts from all GPU hosts over the sampled worker's baseline blocks.

Host-scoped keys merged across GPU hosts:

- `securityVersions`: `nvidiaDriver`, `amdDriver`, `nvidiaContainerToolkit`, `runc`, `containerd`, `docker`, `connectxFirmware`, `dcgm`
- `security`: `badEpoll`, `fragnesia`, `ubuntuNobleKernelMinimum`, `januscape`

Cluster-scoped checks (`dcgmExporter`, CUDA runtime pods, BlueField Virtio-Net, SNAP-4, and DPU host isolation) retain their own collector scope.

### Worst-host reporting and coverage rules

`security_fleet.py` ranks host statuses worst-first:

| Rank | Status values |
| --- | --- |
| 4 (worst) | `fail`, `host-patch-required`, `vulnerable`, `exposed` |
| 3 | `unknown`, `coverage-incomplete`, `provider_attestation_required`, unrecognized strings |
| 2 | `warning` |
| 1 | `pass`, `patched`, `not-exposed` |
| 0 | `not_applicable`, `not-applicable`, `not-installed` |

Key merge rules:

- The worst-ranked host supplies the fleet verdict and attaches a `fleet` metadata block (`scope: "every-gpu-host"`, `hostsTotal`, `hostsChecked`, `coverageComplete`, `unassessedHosts`, `worstHost`, and per-host summaries).
- When any GPU host is unread or missing (`hostsChecked < hostsTotal`), any clean verdict (rank 1 or lower) is downgraded to `unknown` and any active `gracePeriod` is removed. Confirmed failures stay `fail`.
- If `security_fleet.py` fails to run, `apply_security_host_fleet` sets non-failing host-scoped version checks to `unknown`.
- For `connectxFirmware`, device entries from all read hosts are combined and prefixed with `<node>/` on multi-host clusters.
- For `nvidiaDriver`, per-CVE findings in `cveFindings` are merged with `require_coverage=True` so missing CVE evidence blocks a clean driver rollup.

### Host limits and execution paths

- Default GPU host cap: `CLUSTERMAX_AUDIT_SECURITY_HOST_LIMIT` defaults to `32` (invalid or non-positive values reset to `32`). GPU hosts above the cap are recorded as unchecked, which marks otherwise passing host-level checks `unknown` due to incomplete coverage.
- Slurm fan-out: `collect_slurm_security_host_fleet` reads GPU nodes in concurrent batches (`CLUSTERMAX_AUDIT_SECURITY_CONCURRENCY`, default `8`; host-kernel fleet checks use `CLUSTERMAX_AUDIT_PWNESCAPE_CONCURRENCY`, default `16`). Nodes inside the active `SLURM_JOB_ID` allocation run as overlapping `srun` steps. Nodes outside the allocation run short allocations with `srun --gres=gpu:1 --immediate=30` (`--time=5:00` for `host-check.sh`, `--time=2:00` for `container-check.sh`) so busy or unavailable nodes time out quickly without stalling the audit.
- Kubernetes host-root pod reuse: `collect_k8s_host_fleet` creates one privileged pod per registered node (`hostPID: true`, `hostNetwork: true`, `/` mounted at `/host`, commands run under `chroot /host`) and deletes the prior pod before moving to the next node. That single pod visit collects host-kernel advisory facts, runs `host-check.sh` and `container-check.sh` on GPU nodes within `CLUSTERMAX_AUDIT_SECURITY_HOST_LIMIT`, and runs the BMC/IPMI probe on worker nodes within `CLUSTERMAX_AUDIT_K8S_BMC_NODE_LIMIT`.

## Component version grading rules

`cmax/scripts/1-audit/security_version_audit.py` reads all thresholds, advisory URLs, and CVE lists from `minimum-versions.json` via `minimum_versions.py`. When the minimum table is missing or unreadable, every component grades `unknown`.

### `containerd` per-branch minimums and kubelet fallback

- `_containerd_release` extracts the `major.minor.patch` version from `containerd --version` output (skipping Go module path tokens such as `/v2`) or from `containerd://X.Y.Z`. Non-containerd runtimes such as `cri-o://...` return `unknown`.
- `containerd_verdict` grades against the `major.minor` branch ladder with `enforce_ranges=True`. A release must meet its branch minimum and fall outside every `advisoryRanges` entry, so retired branches whose last fix remains affected by newer advisories fail and report the nearest unaffected branch minimum.
- On Kubernetes, `resolve_containerd_version` falls back to the node's `.status.nodeInfo.containerRuntimeVersion` (`containerd://...`) whenever the host read returns `unknown` or `not-installed` (for example on K3s or RKE2 where `containerd` lives outside `PATH`).

### BlueField SNAP-4 per-release-train grading

- `snap4_verdict` maps each observed version to its `major.minor` release train in `snap4Container.lines`.
- Versions on a listed train must meet that train's fixed release. Versions newer than the highest listed fix pass. Versions below or between listed trains fail with the next higher fixed release as the target.
- `snap4_container_result` selects the worst observed DPU reading. Any `fail` stands regardless of coverage. A `pass` requires a complete scan state (`version`, `not_installed`, `not_running`, or `not_applicable`). Absent BlueField-3 (`not_applicable`), absent SNAP-4 (`not_installed`), and NIC mode (`not_running`) grade `not_applicable`.

### ConnectX firmware ranges

- `connectx_firmware_verdict` parses `<family>.<train>.<patch>`.
- When `<train>` appears in `connectxFirmware.trains`, `<patch>` must meet that train's fixed patch.
- When `<train>` is unlisted, the version passes only when the first field maps to a known hardware family (`22` ConnectX-6 DX/DE, `24` BlueField-2, `26` ConnectX-6 LX, `28` ConnectX-7, `32` BlueField-3, `40` ConnectX-8) and satisfies an explicit `"or-newer"` entry in `gaRanges` that covers every product for that family. All other unlisted trains grade `unknown`.
- `aggregate_connectx` requires `inventory_complete=True` to emit `pass` or `not_applicable`.

### Virtio-Net and DPU host policy (RShim)

- `virtio_net_verdict` evaluates BlueField Virtio-Net controller firmware against release-line minimums (`virtioNetBluefield`) and tracks `exposure` (`live`, `latent`, `none`, `unknown`) separately from `status`.
- Absent BlueField hardware grades `not_applicable`. Verified `nic` mode disables the active controller, so current exposure grades `pass` (`assessmentBasis: "current-nic-mode"`). Below-minimum or ungraded stored firmware on a NIC-mode card carries `latent` exposure (`WARNING` in `cmax/security.py`), while below-minimum firmware in DPU mode carries `live` exposure (`CRITICAL`). Incomplete coverage converts clean verdicts to `unknown` while keeping proven failures intact with a coverage caveat.
- `dpu_host_isolation_verdict` grades configured host-to-BlueField RShim isolation (`INTERNAL_CPU_RSHIM=1`, no `/dev/rshim0`, no `tmfifo_net0`) without attempting DPU login.
- Presence of `/dev/rshim0` or `tmfifo_net0` fails immediately even when the PCI inventory scan is incomplete.
- On a completed scan with BlueField-3 present, `INTERNAL_CPU_RSHIM=0` (`rshimRestricted=False`) fails in both modes. DPU mode remediation uses `mlxprivhost -d <device> r --disable_rshim --disable_tracer --disable_counter_rd --disable_port_owner`. NIC mode remediation uses `mlxconfig -d <device> s INTERNAL_CPU_RSHIM=1` followed by a cold reboot, or keeping tenant host root off the BlueField and re-imaging from a known-good BFB between tenants. Passing requires `rshimRestricted=True` with both interface paths absent; unreadable `mlxconfig` state grades `unknown`.

### Absent tools versus unreadable tools

| Component | Absent tool value | Absent grade | Unreadable value | Unreadable grade |
| --- | --- | --- | --- | --- |
| Docker Engine (`docker_verdict`) | `not-installed` (binary absent in host scope) | `not_applicable` | `unknown`, `not-found`, `none`, `n/a`, empty (for example daemon unreachable) | `unknown` |
| CUDA Toolkit (`cuda_toolkit_verdict`) | `not-installed`, `not-found` (`nvcc` absent) | `not_applicable` | `unknown`, `none`, `n/a`, empty (version parse failed) | `unknown` |

In `container-check.sh`, the Docker client binary version never substitutes for an unreachable Docker daemon; an installed binary with an unreachable daemon emits `unknown`.

## Cluster and tenant isolation checks

`cmax/security.py` grades cluster-level isolation and runtime exposure evidence into `PASS`, `WARNING`, `CRITICAL`, or `NOT_APPLICABLE`.

### BMC and IPMI (`bmc-ipmi`)

The check tests one path to the BMC: the in-band host interface. This interface is a motherboard bus between the host and its BMC (KCS or SSIF). The kernel shows it as `/dev/ipmi0`, and a process that can open the device needs no BMC login. The check does not test the BMC management network (IPMI over LAN on UDP port 623, Redfish on TCP port 443).

The BMC must refuse in-band requests from the node, including requests from host root. A pass therefore needs evidence from host root. A block of an unprivileged account is not that evidence.

`bmc_ipmi_probe` in `host-check.sh` is the one probe for all three harnesses, and `bmc_ipmi.py` builds the `security.bmcIpmi` record from its facts. The probe:

- Records the uid and user name that run it, and the owner, group, and mode of `/dev/ipmi0`, `/dev/ipmi/0`, and `/dev/ipmidev/0`.
- Records which kernel IPMI drivers are present (`/sys/module/ipmi_devintf`, `ipmi_si`, `ipmi_ssif`) and how many interfaces the kernel registered (`/sys/class/ipmi/ipmi*`).
- Runs `ipmitool mc info` and `ipmitool chassis status` with a 5 second limit. It runs no other IPMI command, does not write to the BMC, and does not load a kernel module.
- Runs the same two commands through `sudo -n` when the probe identity is not root and passwordless sudo is available.

| Harness | Probe identity (`probes[].accessPath`) | Nodes |
|---|---|---|
| Kubernetes | root in a privileged pod that mounts the host root (`privileged-host-root-pod`) | Each worker node up to `CLUSTERMAX_AUDIT_K8S_BMC_NODE_LIMIT` (default `32`). An ordinary workload pod is not tested (`ordinaryPodExposureTested: false`). |
| Slurm | the account that runs the audit (`audit-account`), then root through `sudo -n` (`sudo`), in an `srun` step | Each GPU compute node up to `CLUSTERMAX_AUDIT_SECURITY_HOST_LIMIT` (default `32`). Compute nodes without a GPU are not tested. |
| Standalone | the account that runs the audit (`audit-account`), then root through `sudo -n` (`sudo`) | The local host |

The Kubernetes collector runs the probe in its `BMC and IPMI in-band access` section through a pod in the audit namespace. `collect_k8s_host_fleet` then runs the same probe in the pod that it has on each node, and that record replaces the first one when the pod starts.

On Slurm, `collect_slurm_security_host_fleet` already runs `host-check.sh` on each GPU compute node, and the probe is part of that script. `apply_slurm_bmc_fleet` builds one record for each node from that output. A node above the host limit and a node where `srun` could not start are `not-assessed` with the reason. When `sinfo` lists no GPU node, the record of the sampled compute node stays.

Each command has one outcome:

| Outcome | Meaning |
|---|---|
| `allowed` | The command exited 0 and returned BMC data. |
| `blocked` | The operating system refused the identity. `reason: device-node-mode` means that an IPMI device node exists and its mode does not let the identity open it. |
| `error-response` | The identity ran the command, and the BMC answered with completion code `0xff` and no data. |
| `no-device` | `ipmitool` could not open a device, and no IPMI character device exists. |
| `timeout` | No reply came in 5 seconds. |
| `unknown` | `ipmitool` failed with an error that the audit does not recognize. |
| `not-run` | The command did not run. `reason` is `ipmitool-not-installed`, `no-passwordless-sudo`, or `sudo-refused-command`. |

`ipmitool` tries the three device paths in order and prints the error of the last path. A device node that refuses the identity therefore prints "No such file or directory". The probe does not use that text. It decides between `blocked` and `no-device` from the device nodes. A sudo policy that refuses `ipmitool` is `not-run`, because root did not run the command.

Each host has one `result`, and the fleet takes the worst result of its hosts:

| `result` | Condition | Grade |
|---|---|---|
| `read-allowed` | A command returned BMC data to an identity. Host root through sudo or a privileged pod counts. | `CRITICAL` |
| `no-data-returned` | A host root identity ran both commands, and each identity that ran them got `blocked` or `error-response` for both. Root inside a container is not host root. | `PASS` when no host is `not-assessed` |
| `no-in-band-interface` | No IPMI device node exists, `ipmi_devintf` and one of `ipmi_si` and `ipmi_ssif` are present, and the kernel registered no interface. The host has no in-band path to the BMC. | `PASS` when no host is `not-assessed` |
| `not-assessed` | No evidence from host root. See the reasons below. | `WARNING` |
| `not-applicable` | No IPMI device node is visible, and the target is a virtual machine or a standalone container. | `NOT_APPLICABLE` when this is the result of each host |

A host is `not-assessed` for one of these reasons (`reason`):

- `host-root-not-tested`: an unprivileged identity, or root inside a container, ran the commands and got no BMC data, and host root did not run them.
- `ipmi-drivers-not-present`: no device node is visible, and the kernel does not have `ipmi_devintf` with `ipmi_si` or `ipmi_ssif`. The audit does not load kernel modules.
- `no-ipmi-device-node`: the kernel registered an interface, but no device node exists.
- `no-ipmi-device-in-container`: the kernel registered an interface, and the container that the probe ran in has no device node.
- `ipmitool-not-installed`: a device node exists and `ipmitool` is not installed, so no command was sent. The audit has no other tool that sends an IPMI command.
- `command-timeout` and `unrecognized-command-error`.
- The probe did not run on the node (`error`).

A cluster node can run inside a container, for example a Slurm compute node that runs as a pod on a bare-metal host. The probe marks such a node (`target: container`, from `/.dockerenv`, `/run/.containerenv`, or the cgroup of process 1) and names its identities "inside a container". The `/dev` of the container is its own, so a missing device node there says nothing about the host, and the node is not `not-applicable`. `/sys/module` and `/sys/class/ipmi` show the host kernel, so `no-in-band-interface` stays valid. A read from inside the container is `read-allowed`. On a virtual machine (`systemd-detect-virt --vm`, or the hypervisor CPU flag) the result is `not-applicable`. The Kubernetes probe runs in the host root with the host process tree, so it does not see itself as a container.

A result of `not-assessed` is not a pass. The record keeps the device node and driver facts so that a reader can see that `/dev/ipmi0` exists on a host where no command was sent.

Kubernetes and Slurm write a fleet record: `harness`, `accessMode`, `accessPaths`, `nodesTotal`, `nodesChecked`, `nodeCoverageComplete`, `exposedNodes`, `noDataNodes`, `noInterfaceNodes`, `notApplicableNodes`, `unassessedNodes`, `identities`, and `hosts`. `identities` has one entry for each probe identity with the nodes where that identity read the BMC (`readNodes`), was blocked (`blockedNodes`), got a `0xff` error (`errorResponseNodes`), got no conclusive outcome (`inconclusiveNodes`), or did not run the commands (`notRunNodes`). The finding and the console take the node counts of each identity from this list, so a read through sudo is not reported as a read by the audit user. On Slurm, `notTested` contains `other-compute-nodes` only while the probe did not run on a GPU compute node.

The older keys stay in the record. `exposed` is `true` for `read-allowed`, `"unknown"` for `not-assessed`, and `false` for the other results. The fleet record applies the same rule to the fleet `result`. `userAccess` and `mcInfoAccess` are the `mc info` outcome of the probe identity, which can be root, and `sudoAccess` is the `chassis status` outcome through sudo. On Kubernetes the top-level `userAccess`, `sudoAccess`, `ipmitoolInstalled`, and `ipmitoolPath` describe the sampled node only, and `sampledNode` names that node and its probe identity.

An artifact that has no `result` field still grades. Its collector recorded each failed command as `blocked`, also a timeout and an absent device. A read in such an artifact is `CRITICAL`, and each other record is `not-assessed`.

### NVLink boundary (`nvlink-boundary`)

`security.nvlinkBoundary` records `nvlinkExposed`, `topologyChecked`, `topologyCoverageComplete`, `targetIsVm`, `domainExclusive`, and `allHostGpusVisible`:

- Completed inventories with no NVIDIA GPUs, or bare-metal targets with complete coverage and no NVLink path, grade `NOT_APPLICABLE`.
- `domainExclusive=false` with `nvlinkExposed=true` grades `CRITICAL`.
- Setting `CLUSTERMAX_NVLINK_DOMAIN_EXCLUSIVE_ATTESTED=true` records operator attestation of physical domain exclusivity. This grades `PASS` when `topologyChecked` and `topologyCoverageComplete` are both true, or `WARNING` when topology coverage is incomplete.
- Visible NVLink without exclusive attestation, partial GPU visibility on a shared host, VM targets (where cross-VM physical NVLink cannot be ruled out from inside the guest), and incomplete topology scans grade `WARNING`.

### Kubernetes `nodes/proxy` RBAC (`kubernetes-nodes-proxy`)

- The inventory excludes grants Kubernetes and kubeadm create: `system:masters` on the bootstrap `cluster-admin` binding, the `generic-garbage-collector` and `namespace-controller` service accounts on their bootstrap `system:controller:*` bindings, and kubeadm's `kubeadm:apiserver-kubelet-client` and `kubeadm:cluster-admins` bindings. Upstream defaults must carry the `kubernetes.io/bootstrapping=rbac-defaults` label, and each exclusion matches the binding, role, and subject exactly. The collector checks each other subject and retains node restrictions. It does not resolve group membership or determine effective access for the current identity.
- `checks/system/kubernetes_nodes_proxy.py` inventories `ClusterRoleBinding` grants allowing `GET` on core `nodes/proxy` (matching `nodes/proxy`, `*/proxy`, or `*`).
- Any valid matching grant grades `CRITICAL`. A complete inventory with no matching grants and no errors grades `PASS`. Missing or incomplete RBAC evidence grades `WARNING`.

### `ingress-nginx` CVE-2025-1974 (`ingress-nginx-cve-2025-1974`)

- `checks/system/ingress_nginx_cve_2025_1974.py` inspects declared pod image tags for `ingress-nginx` controllers without active webhook probes.
- Any controller carrying an affected image tag grades `CRITICAL`. A complete inventory with no identified controllers grades `NOT_APPLICABLE`. A complete inventory where every controller meets the fixed release grades `PASS`. Incomplete inventory or unidentifiable tags grade `WARNING`.

### Stealthium passive checks

`checks/system/gpu_runtime_exposure.py` collects passive host and Kubernetes evidence for five checks graded in `cmax/security.py`:

| Check ID | Scope | `CRITICAL` | `WARNING` | `PASS` | `NOT_APPLICABLE` |
| --- | --- | --- | --- | --- | --- |
| `mig-side-channel` | Multi-instance MIG (`>= 2` instances per GPU) | None | Shared MIG on non-Ampere (Hopper/Blackwell) GPUs, or incomplete GPU reads | Shared MIG on Ampere GPUs only | No GPU has more than one MIG instance |
| `gpu-ecc-rowhammer` | GDDR GPU ECC (GPUBreach Rowhammer mitigation) | None | Any GDDR GPU with ECC disabled, or incomplete GPU reads | ECC enabled on every read GDDR GPU | No GDDR GPU present (HBM-only) |
| `nvidia-cdi-hook-monitoring` | `nvidia-cdi-hook` CDI specs and exec monitors | Hook sets `LD_PRELOAD`, `LD_AUDIT`, or `LD_LIBRARY_PATH` | Active CDI hook or GPU Operator CDI with no Falco, Tetragon, Tracee, or matching `auditd` execve rule; or unreadable specs | Exec monitor covers every host with `nvidia-cdi-hook` specs (or cluster CDI) | No CDI spec invokes `nvidia-cdi-hook` |
| `ray-dashboard-exposure` | Ray dashboard / Jobs API port `8265` (CVE-2023-48022) | Non-loopback listener or exposed Kubernetes Service without `RAY_AUTH_MODE=token` | Ray head without recorded token auth and unread bind address, or Ray older than `2.52.0` | Loopback-only or `RAY_AUTH_MODE=token` on Ray `>= 2.52.0` | No Ray dashboard found |
| `aistore` | AIStore processes and pods against `minimum-versions.json` (CVE-2026-65162) | Any deployment below the published minimum version | Running deployment with unreadable version, or missing check data | Every deployment meets the published minimum version | No AIStore node found |

### SSH post-quantum key exchange and host keys

`checks/system/ssh_pq_kex.py` reads the methods that sshd offers on the standalone host, on the Slurm login node and every allocated worker, and on each Kubernetes GPU node through a privileged host pod. It reads the server KEXINIT on the local SSH port first. If it cannot, it uses `sshd -T` and then an explicit `KexAlgorithms` list in `sshd_config` and the files it includes. A `HostKeyAlgorithms` list from `sshd -T` proves PQ-only host keys only when every entry is post-quantum. Both checks never grade `CRITICAL`.

| Check ID | `PASS` | `WARNING` | `NOT_APPLICABLE` |
| --- | --- | --- | --- |
| `ssh-pq-kex` | Every host offers only hybrid post-quantum key exchange (`mlkem768x25519-sha256`, `mlkem768nistp256-sha256`, `mlkem1024nistp384-sha384`, `sntrup761x25519-sha512`) | A host also offers a classical method, or the check cannot read a host. An unread host asks for provider attestation. | No host runs sshd |
| `ssh-pq-host-key` | Every host offers only `ssh-mldsa*` host keys (OpenSSH 10.6 `ssh-mldsa44-ed25519`) | A host also offers a classical host key, or the check cannot read a host. An unread host asks for provider attestation. | No host runs sshd |

The `ext-info-s` and `kex-strict-s-v00@openssh.com` markers are not key exchange methods, so the check ignores them.

### TLS post-quantum key exchange, protocol versions, and cipher suites

`checks/system/tls_endpoints.py` probes TLS endpoints from the audit host. On Kubernetes it probes the API server in the kubeconfig and the kubelet on each GPU node InternalIP. On a standalone host and a Slurm login node it probes local non-loopback listeners on 443, 2379, 2380, 6443, 8443, and 10250. It sends four ClientHellos per endpoint and reads only the first server reply. The TLS 1.3 hellos carry an empty `key_share`, so the server names its group in a HelloRetryRequest. The check sends no credentials and no key material. An endpoint that cannot be reached, including a kubelet outside the audit host's network, or that rejects all four hellos, is unread and needs provider attestation. An endpoint that stops answering after the first hello still warns on what it showed, but it cannot pass. Both checks never grade `CRITICAL`.

| Check ID | `PASS` | `WARNING` | `NOT_APPLICABLE` |
| --- | --- | --- | --- |
| `tls-pq-kex` | Every endpoint negotiates an ML-KEM group (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, or another IANA ML-KEM group) and rejects every classical group and TLS 1.2 or older | An endpoint also accepts a classical key exchange, or the check cannot read an endpoint. An unread endpoint asks for provider attestation. | No TLS endpoint was found |
| `tls-legacy` | Every endpoint refuses TLS 1.0, TLS 1.1, and NULL, anonymous, EXPORT, RC2, RC4, IDEA, DES, and 3DES cipher suites | An endpoint accepts one of them, or the check cannot read an endpoint. An unread endpoint asks for provider attestation. | No TLS endpoint was found |
