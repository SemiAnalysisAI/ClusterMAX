# Host role detection and target selection

`cmax` separates the target (what a command runs against) from the host role
(where the command is invoked). Target resolution lives in `cmax/security.py`,
host role classification and guard prompts live in `cmax/host_role.py`,
interactive and non-interactive confirmation live in `cmax/target_selection.py`,
and CLI registration and parser invariants live in `cmax/cli.py` and
`cmax/audit_cli.py`.

## Target selection and auto-detection

### Explicit target flags

Every target-selecting command accepts one mutually exclusive target flag
(`cmax/audit_cli.py`, `cmax/security.py:detect_target`):

| Flag | Harness | Environment | Notes |
| --- | --- | --- | --- |
| `--local` | `standalone` | Detected by `local_environment()` | Marks target `explicit=True` |
| `--vm` | `standalone` | `vm` | Uses `vm` for host-type checks |
| `--container` | `standalone` | `container` | Uses `container` for host-type checks |
| `--standalone` | `standalone` | `bare-metal` | Uses `bare-metal` for host-type checks |
| `--slurm` | `slurm` | `slurm` | Targets the reachable Slurm cluster |
| `--k8s` | `k8s` | `k8s` | Targets the active `kubectl` context |

When an explicit standalone flag differs from `local_environment()`,
`target_selection._local_details` prints a warning with the detected host type
and corresponding flag while keeping the selected flag for host-type checks.

### Auto-detection order

When no target flag is passed, `security.detect_target` evaluates candidates in
this order:

1. `CLUSTERMAX_HARNESS` environment variable (trimmed, lowercased; accepts
   `slurm`, `k8s`, or `standalone`, raising `SecurityAuditError` on any other
   value). `slurm` and `k8s` return an explicit target immediately; `standalone`
   skips cluster probing and falls through to the local fallback with
   `explicit=True`.
2. `SLURM_JOB_ID` environment variable set: selects `slurm`.
3. `KUBERNETES_SERVICE_HOST` environment variable set: runs `_slurm_login_pod()`,
   which checks for `sbatch` and `scontrol` in `PATH` and `scontrol ping`
   exiting `0` (5 s timeout). A passing check selects `slurm` for Slurm on
   Kubernetes (Slinky) login pods; otherwise `k8s` is selected.
4. `sbatch` in `PATH`: selects `slurm`.
5. `kubectl` in `PATH` and `kubectl cluster-info` exiting `0` (5 s timeout):
   selects `k8s`.
6. Local fallback (`harness="standalone"`): classifies `environment` via
   `security.local_environment()`:
   - `container`: `/.dockerenv` or `/run/.containerenv` exists,
     `/proc/1/cgroup` or `/proc/self/cgroup` contains `docker`, `containerd`,
     `kubepods`, `libpod`, or `lxc`, or the `container` environment variable is
     set.
   - `vm`: `systemd-detect-virt --quiet --vm` exits `0` (exit `1` short-circuits
     to false); when unavailable or inconclusive, `/sys/class/dmi/id/product_name`,
     `sys_vendor`, and `board_vendor` are checked for hypervisor and cloud VM
     markers.
   - `local`: `platform.system() == "Darwin"`.
   - `bare-metal`: default fallback when none of the above match.

## Host role detection

`host_role.collect` inspects `/proc/<pid>/comm` for `WATCHED_PROCESSES`
(`slurmd`, `slurmctld`, `kubelet`, `k3s-server`, `k3s-agent`), checks `PATH` for
`sbatch`, `scontrol`, and `kubectl`, checks host and pod filesystem markers, and
reads the environment. When `scontrol` is in `PATH`, neither `slurmd` nor
`slurmctld` is visible, and `SLURMD_NODENAME` is unset, it runs
`scontrol show node -o <short-hostname>` (5 s timeout) so a compute node is
still identified when a job PID namespace hides `slurmd`.

`host_role._classify` assigns the first matching role:

| Role | Signals |
| --- | --- |
| `slurm-login` | `slurmctld` process running (covers single-node head nodes running both `slurmctld` and `slurmd`) |
| `slurm-compute` | `SLURMD_NODENAME` set, `slurmd` running, or `scontrol show node -o <hostname>` returns `NodeName=<hostname> ` |
| `k8s-node` | `kubelet`, `k3s-server`, or `k3s-agent` running, or any kubelet file exists (`/var/lib/kubelet/config.yaml`, `/var/lib/kubelet/kubeconfig`, `/etc/kubernetes/kubelet.conf`, `/etc/rancher/k3s/k3s.yaml`, `/etc/rancher/rke2/rke2.yaml`) |
| `slurm-login` | `sbatch` or `scontrol` in `PATH` (evaluated before `KUBERNETES_SERVICE_HOST` so Slinky login pods classify as `slurm-login`) |
| `k8s-pod` | `KUBERNETES_SERVICE_HOST` set |
| `unknown` | None of the above |

`host_role.classify` records runtime context separately on `HostRole.context`:

- `Kubernetes pod`: `KUBERNETES_SERVICE_HOST` is set or
  `/var/run/secrets/kubernetes.io/serviceaccount` exists (covers Slinky pods
  running with `enableServiceLinks: false`).
- `Kubernetes node`: a Kubernetes node process is running or a kubelet file
  exists (recorded when `Kubernetes pod` did not match).
- `container`: `/.dockerenv` or `/run/.containerenv` exists, or the `container`
  environment variable is set.

### Local kind, minikube, and k3d kubelet note

Containerized local clusters (kind, minikube, k3d) expose a `kubelet` process on
the host while keeping kubelet configuration files inside the container. When
`harness == "standalone"`, `role.kind == "k8s-node"`, and `role.evidence` is
exclusively `("kubelet is running",)`, `host_role.guard` appends a note advising
the operator to pass `--run-here` or `--yes` if that kubelet belongs to a local
cluster on the host.

## Host role guard and overrides

### Guard rules

`host_role.guard` triggers on five `(harness, role)` pairs:

| Target harness | Detected host role | Suggested command |
| --- | --- | --- |
| `standalone` | `slurm-compute` | `<command> --slurm` from a Slurm login node |
| `standalone` | `slurm-login` | `<command> --slurm` from this login node |
| `standalone` | `k8s-node` | `<command> --k8s` from a host with `kubectl` access |
| `standalone` | `k8s-pod` | `<command> --k8s` from a host with `kubectl` access |
| `slurm` | `slurm-compute` | `<command> --slurm` from a Slurm login node |

Any target flag already present in `command` is stripped before formatting the
suggested command.

### Mismatch menu and exit behavior

When a guard triggers without an override in an interactive terminal,
`prepare_target` replaces the standard target confirmation prompt with
`host_role.confirm`:

- `[Enter]` (or `n`, `no`, `q`, `quit`, `EOF`, `KeyboardInterrupt`): raises
  `HostRoleCancelled`, mapped to `TargetSelectionCancelled`. `cmax/cli.py`
  prints `cmax: <noun> canceled` to stderr and exits with `AUDIT_CANCEL_EXIT`
  (`130`).
- `[c]` (`continue`): prompts a second explicit `[y/N]` confirmation. `y` or
  `yes` proceeds; any other answer cancels with exit code `130`.
- `[r]` (`report`): runs `host_role.report_preview` and returns to the menu.
  The preview filters `role.evidence` and `role.context` through fixed signal
  allowlists, prints only the target, detected role label, allowed signal
  labels, allowed runtime context, review guidance, and the issue URL
  (`ISSUE_URL`), and uploads nothing. Raw environment values, hostnames, cluster
  names, credentials, and logs are excluded.

In a non-interactive session with no override, `host_role.confirm` raises
`HostRoleRefused`, mapped to `TargetSelectionError`, and `cmax/cli.py` exits
through `parser.error` (exit code `2`).

### Override paths

Three paths accept a host-role mismatch (both interactively and
non-interactively). In all three cases, the warning and evidence still print
alongside `Host role check: accepted with <option>`:

1. `--run-here` (or its hidden compatibility alias `--allow-cluster-node`,
   omitted from `--help`): sets `run_here=True` and accepts the mismatch.
2. Explicit target flag (`--local`, `--vm`, `--container`, `--standalone`,
   `--slurm`, `--k8s`, or `CLUSTERMAX_HARNESS`): accepted when the chosen target
   is the initial explicit target (`target.explicit and choice is target`). A
   target chosen later from an interactive menu does not satisfy this path.
3. `-y` / `--yes`: accepts target confirmation, mixed-interface auto-detection,
   and host-role mismatches.

## Mixed-interface handling (Slurm on Kubernetes / Slinky)

`host_role.may_have_both_interfaces(role)` returns true when either:

- `role.kind` is `slurm-login` or `slurm-compute` and `role.context` contains a
  `Kubernetes*` entry, or
- both `scontrol` and `kubectl` are present in `PATH`.

When the target was auto-detected as `slurm` or `k8s` and
`may_have_both_interfaces` is true, `target_selection.prepare_target` probes
both `_slurm_details` (`scontrol ping`) and `_kubernetes_details` (`kubectl
config current-context` and `kubectl --request-timeout=8s cluster-info`):

- Both reachable, with `--yes`: keeps the auto-detected harness and prints a
  note that `--slurm` or `--k8s` selects explicitly.
- Both reachable, non-interactive without `--yes`: raises
  `TargetSelectionError` requesting `--slurm`, `--k8s`, or `--yes`.
- Both reachable, interactive without `--yes`: prompts
  `Cluster interface: [s] Slurm, [k] Kubernetes, [Enter] cancel:`. Selecting `s`
  or `k` updates the target for the current shell without moving execution to a
  login node; canceling exits with `130`.
- Only one reachable: non-interactive runs accept the sole reachable interface
  automatically when no host-role mismatch applies.

## Parser-tree guard invariant

Every target-running CLI command registers its confirmation flags through
`cli._add_target_confirmation_options(parser, noun=...)`, which sets
`host_role_noun` and adds `-y`/`--yes`, `--run-here`, and hidden
`--allow-cluster-node`, and resolves its target through
`target_selection.prepare_target`.

Commands that execute no work against a target are listed in
`cli.HOST_ROLE_EXEMPT_COMMANDS` (currently `{"cmax audit review"}`).
`cli.host_role_unguarded_commands(parser)` traverses every subparser below the
root `cmax` parser and reports:

- any subcommand missing `--run-here` and absent from
  `HOST_ROLE_EXEMPT_COMMANDS`, and
- any entry in `HOST_ROLE_EXEMPT_COMMANDS` that matches no parser command
  (`<name> (exempt, but no such command)`).

`tests/audit/test_host_role.py` enforces
`cli.host_role_unguarded_commands(cli.build_parser()) == []` and
`host_role.TARGET_FLAGS == {f"--{name}" for name in cli.AUDIT_TARGET_NAMES}`.
