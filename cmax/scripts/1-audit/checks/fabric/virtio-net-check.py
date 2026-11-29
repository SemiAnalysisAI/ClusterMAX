#!/usr/bin/env python3
"""BlueField VIRTIO-Net controller check (NVIDIA bulletin a_id 5815).

CVE-2026-65094 (CVSS 9.0, AV:A/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H) lets a VM user
reach a Write-What-Where condition in Virtio-Net scope on a BlueField-3 DPU, so
it is a tenant-escape class defect. This check collects the evidence the
``virtioNetBluefield`` minimum version is graded against, and the DPU-boundary
posture that decides whether the bulletin applies at all.

Emits one check object to stdout::

    {"virtio_net_bluefield": {"hosts": {"worker-0": {...}}, "summary": {...}}}

Self-dispatches by harness (``CLUSTERMAX_AUDIT_HARNESS`` / ``CLUSTERMAX_HARNESS``)
the same way ``nic-topology-check.py`` does, because a DPU is per node and a
head-node-only answer is a false negative:

* ``slurm``  - srun one ``--collect-host`` worker per node.
* ``k8s``    - exec a POSIX-sh collector in each GPU node's privileged NVIDIA
  or AMD GPU Operator system pod, then parse it here.
* otherwise  - run the worker on the local host (standalone).

Where the version actually lives
--------------------------------
The controller runs on the DPU ARM side as ``virtio-net-controller.service``
(``/usr/sbin/virtio_net_controller``). Its version comes from the ``virtnet``
CLI, which NVIDIA installs on the BlueField, not on the x86 host.

``virtnet version`` prints the running and staged controller versions::

    [{"Original Controller": "v24.10.17"}, {"Destination Controller": "v24.10.19"}]

``virtnet -v`` prints the CLI's own version, not the controller's ("Nvidia
virtio-net-controller command line interface v1.0.9"). It is recorded as
``cliVersion`` and is never used as the controller firmware version, because a
staged DOCA upgrade puts the CLI on the new release while the old controller is
still the one running. That is the same split ``virtnet version`` reports as
Original versus Destination Controller, and grading the CLI reading would pass
an unpatched running controller.

An administrator can also reach the DPU from the host over the RShim
point-to-point link (``/dev/rshim0``, ``tmfifo_net0``, host 192.168.100.1/30 and
DPU 192.168.100.2/30) and run ``virtnet`` there. That attempt is opportunistic,
non-interactive, and short: batch-mode SSH that cannot prompt, one try, then
fall through. Nothing is ever written to the RShim console.

Scope, settled from the host with no DPU credentials
----------------------------------------------------
``mlxconfig -d <device> q`` reports the mode controls:

* ``INTERNAL_CPU_MODEL``          0 separated host, 1 embedded (DPU) CPU
* ``INTERNAL_CPU_OFFLOAD_ENGINE`` 0 ENABLED = DPU mode, 1 DISABLED = NIC mode
* ``INTERNAL_CPU_RSHIM``          0 RShim enabled, 1 RShim restricted

In NIC mode the BlueField behaves as an ordinary adapter and no virtio-net
controller runs, so the bulletin does not apply. In DPU mode it does.

That read opens the device through /dev/mst or the raw PCI configuration space,
so an unprivileged caller gets ``-E- Failed to open the device`` while the answer
sits on the card. The unprivileged read runs first and the same read is then
retried under ``sudo -n``, exactly as ``checks/gpu/vboost.py`` escalates. Where
the operator account holds passwordless sudo, that turns two ``unknown`` grades
into real ones: the platform mode the controller criterion needs, and
``INTERNAL_CPU_RSHIM``, which is the only DPU host isolation evidence that does
not come from the filesystem. ``sudo -n`` never prompts, so a host
without passwordless sudo fails immediately and the state stays ``incomplete``.
``modeSource`` records which of the two reads answered, and ``modeEscalation``
records which privilege path the host was on.

If the read fails, the result stays unknown. The audit never runs ``mst start``,
loads a kernel module, writes device configuration, or writes to the RShim console.

The zero-trust observation
--------------------------
Zero-trust mode is the specialization of DPU mode that stops the host
administrator from reaching the BlueField, applied with ``mlxprivhost -d
<device> r --disable_rshim --disable_tracer --disable_counter_rd
--disable_port_owner``. A tenant-visible host that can reach the DPU over RShim
is therefore not in zero-trust mode, and the tenant side can reach the DPU
control plane. This check records that evidence (``rshimHostAccess``) and
deliberately does not grade it. Inventing a graded criterion inside a check
would put a security verdict somewhere no reviewer looks for one.

The verdict is computed from one host record, so which host the check hands
over is the whole verdict. ``_isolation_rung`` is that choice. It obeys the
same rule as the controller rollup, through the same shared helpers: a host
that reached the DPU control plane is a proven finding and outranks every
evidence gap, while a hardened host is outranked by any gap, because an
unassessed node must not be represented by a clean one.

Five reported states (``state`` per host, rolled up in ``summary``):

* ``version``        - a controller version was read.
* ``unknown``        - BlueField-3 present, DPU mode confirmed, no ``virtnet``.
  An informed unknown: the reason names the RShim posture and asks the provider
  to attest.
* ``not_running``    - BlueField-3 present in NIC mode. A latent exposure, never
  ``not_applicable``: the firmware stays installed and the mode is a setting.
* ``not_applicable`` - no BlueField-3 in a completed scan.
* ``incomplete``     - the scan itself could not run (no ``lspci``, an empty or
  failed listing, or the mode could not be read because ``mlxconfig`` is
  missing or not root), or the per-node fan-out did not reach every host.
  Never ``not_applicable``: absence of evidence is not evidence of absence.

The rollup ``state`` is a claim about the whole cluster, so an unresolved node
correctly blocks it. Beside it the summary carries ``observedControllers`` and
``worstObserved``, which are per-host facts and are never weakened by a
coverage gap: a host proven to run below-minimum firmware is a proven finding,
and an unreadable peer cannot soften it. Coverage gaps weaken a pass or a
not-applicable, never a fail.

Environment overrides:

* ``CLUSTERMAX_AUDIT_ROOT``          - filesystem root for the /dev and /sys
  reads (tests point this at a fixture tree).
* ``CLUSTERMAX_DPU_SSH_TARGET``      - RShim SSH target (default
  ``ubuntu@192.168.100.2``).
* ``CLUSTERMAX_DPU_SSH_DISABLE``     - set to skip the RShim SSH attempt.
* ``CLUSTERMAX_GPU_OPERATOR_NAMESPACE``, ``CLUSTERMAX_AUDIT_K8S_MAX_HOST_CHECKS``
  - as in nic-topology-check.py.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import socket
import subprocess
import sys
from pathlib import Path
from typing import Any, Callable

Runner = Callable[..., subprocess.CompletedProcess]
Which = Callable[[str], str | None]

GPU_OPERATOR_NAMESPACES = (
    "gpu-operator",
    "gpu-operator-resources",
    "nvidia-gpu-operator",
    "nvidia",
    "kube-amd-gpu",
    "gpu",
)
KUBECTL_TIMEOUT_S = 60
CHECK_CACHE_ENV = "CLUSTERMAX_VIRTIO_NET_CHECK_CACHE"
# Per-command timeout for every local tool. SLURM_TIMEOUT_S below is derived
# from it, so the two move together.
TOOL_TIMEOUT_S = 15
# The full mlxconfig dump, read only when firmware rejects a named parameter.
# It took 22 s idle and about 60 s under contention on a GB300 BlueField-3.
MLXCONFIG_FULL_TIMEOUT_S = 60
# ssh gets ConnectTimeout=SSH_TIMEOUT_S and a wall-clock budget of twice that,
# so a connection that opens and then stalls is still bounded.
SSH_TIMEOUT_S = 8

# srun budget for the whole per-node fan-out. `srun -N <nodes>
# --ntasks-per-node=1` runs the hosts in parallel, so this has to cover the
# worst-case SINGLE host, not the sum over hosts.
#
# Worst case for one host, every command hanging until its own timeout:
#
#   lspci                                        1 x 15 =  15 s
#   named mlxconfig q, sudo -n named q           2 x 15 =  30 s
#   full mlxconfig q, only after a named read
#     answered "Unknown Parameter"               1 x 60 =  60 s
#   local `virtnet version` + `virtnet -v`        2 x 15 =  30 s
#   RShim SSH: version, -v, list, mlnx-release    4 x 16 =  64 s
#   SNAP-4 listing, one RShim SSH command         1 x 16 =  16 s
#                                                         ------
#                                                          215 s
#
# The full dump runs only after one of the named reads answered, so the mode
# read is at most 15 + 15 + 60 = 90 s. The local-virtnet-succeeded path and the
# RShim SSH path are mutually exclusive (collect_version only reaches SSH when
# the local read produced no version), and the succeeded path is cheaper. So
# 215 s is a true ceiling, not a sum of alternatives. Allow 60 s for srun
# dispatch and worker startup, giving 275 s against a 300 s budget.
#
# Redo this arithmetic when changing TOOL_TIMEOUT_S or SSH_TIMEOUT_S, or when
# adding a command to gather(). An overrun is no longer a false clean, because
# apply_coverage_gap() catches it, but it costs the fleet answer and falls back
# to the local host. test_the_srun_budget_covers_the_worst_case_host pins it.
SLURM_TIMEOUT_S = 300

NVIDIA_PCI_VENDOR = "15b3"
# BlueField-3 integrated network controllers, from the repo's PCI registry
# (.claude/reference/network-hardware-identifiers.json). Lx is the same DPU
# generation and runs the same DOCA virtio-net stack, so both are in scope.
BLUEFIELD3_DEVICE_IDS = {
    "a2dc": "BlueField-3 integrated ConnectX-7",
    "a2d9": "BlueField-3 Lx integrated ConnectX-7",
}
# Standard virtio PCI vendor. A 1af4 device on its own proves nothing, because
# every QEMU guest has one; the BlueField-3 above is the discriminator. It is
# recorded only as supporting evidence that virtio-net devices are exposed here.
VIRTIO_PCI_VENDOR = "1af4"

STATE_VERSION = "version"
STATE_UNKNOWN = "unknown"
STATE_NOT_RUNNING = "not_running"
STATE_NOT_APPLICABLE = "not_applicable"
STATE_INCOMPLETE = "incomplete"
# ---------------------------------------------------------------------------
# Severity ladders: the one place the coverage rule is expressed
# ---------------------------------------------------------------------------
#
# THE RULE, stated once:
#
#     A coverage gap may weaken a clean answer. It may never erase a proven
#     failure. A criterion supplies only which rung a host sits on. It never
#     supplies the direction.
#
# This replaced four separate expressions of that rule: the controller state
# priority, the isolation rank function, and the two guards inside
# apply_coverage_gap. Two of the four had the direction backwards, and both
# turned a real finding into a reassuring answer. One patched host beside one
# unread NIC-mode host graded pass, so adding a healthy host turned the cluster
# green. A host proven to expose its DPU control plane, beside one host nobody
# could read, graded unknown. Both bugs happened for the same reason: the
# author re-derived the ordering instead of applying the shared one. This
# indirection exists so there is nothing left to re-derive. A new criterion
# writes a classifier and gets the direction for free.
#
# A ladder is an ordered tuple of rung names, MOST SEVERE FIRST. Each ladder
# names one gap rung: the rung a coverage gap clamps to. Rungs above it are
# findings that stand on their own evidence and are therefore unreachable by
# the clamp, structurally, rather than by a guard someone must remember to
# write. Rungs below it are answers an unexamined host could contradict.


def rung_position(rung: str | None, ladder: tuple[str, ...]) -> int:
    """Index of a rung on its ladder. An unrecognized rung ranks last."""
    return ladder.index(rung) if rung in ladder else len(ladder)


def most_severe(
    records: list[dict[str, Any]],
    *,
    ladder: tuple[str, ...],
    rung_of: Callable[[dict[str, Any]], str],
    tiebreak: Callable[[dict[str, Any]], str] | None = None,
) -> dict[str, Any]:
    """Select the record that decides a criterion.

    The lowest rung wins, so a proven finding outranks an evidence gap and an
    evidence gap outranks a clean host. This is the selection half of the rule.
    ``weaken_for_gap`` is the other half.
    """

    def key(record: dict[str, Any]) -> tuple[int, str]:
        return (
            rung_position(rung_of(record), ladder),
            tiebreak(record) if tiebreak else "",
        )

    return min(records, key=key)


def gap_can_weaken(rung: str | None, *, ladder: tuple[str, ...], gap_rung: str) -> bool:
    """Whether a coverage gap has anything to add to this rung.

    False for any rung at least as severe as the gap rung. That is what makes a
    proven finding unerasable: it sits above the gap rung, so the clamp cannot
    reach it.
    """
    return rung_position(rung, ladder) > rung_position(gap_rung, ladder)


def weaken_for_gap(rung: str | None, *, ladder: tuple[str, ...], gap_rung: str) -> str:
    """Clamp one rung down to the gap rung, leaving anything more severe alone."""
    if gap_can_weaken(rung, ladder=ladder, gap_rung=gap_rung):
        return gap_rung
    return str(rung)


# The controller criterion. STATE_PRIORITY is this ladder, derived rather than
# hand-ordered.
#
# STATE_NOT_RUNNING outranks STATE_VERSION deliberately. A NIC-mode host carries
# installed controller firmware that nobody read, so it is an unresolved host
# that happens to know why it is unresolved. Ranking it below STATE_VERSION let
# one host with a version speak for it: a fleet of {version, not_running} rolled
# up to `version`, the consumer read that as complete coverage, graded the one
# reading, and reported pass with exposure none.
#
# Ranking it here cannot weaken a proven fail. The rollup state feeds only the
# consumer's coverage-complete flag; the graded reading comes from
# `worstObserved` / `observedControllers`, which summarize() builds
# independently of the state, and the consumer's partial-coverage rule keeps a
# fail a fail and only weakens a pass.
CONTROLLER_LADDER = (
    STATE_UNKNOWN,
    STATE_INCOMPLETE,
    STATE_NOT_RUNNING,
    STATE_VERSION,
    STATE_NOT_APPLICABLE,
)
CONTROLLER_GAP_RUNG = STATE_INCOMPLETE
STATE_PRIORITY = CONTROLLER_LADDER


def _controller_rung(record: dict[str, Any]) -> str:
    """Which rung of the controller ladder one host sits on."""
    return str(record.get("state") or STATE_INCOMPLETE)


# The cluster-wide platform mode, most severe first. summarize() computes it as
# the worst mode across the hosts that ANSWERED, so every value here is a claim
# about every node.
#
# Only "dpu" survives a coverage gap. It is the exposed mode, so claiming it
# fleet-wide from partial data over-states and is safe. "nic" and "absent" are
# the permissive claims and both understate: "absent" says there is no DPU
# anywhere, and "nic" says the controller is installed but idle everywhere,
# which the consumer grades as a latent exposure rather than a live one. An
# unread host may be in DPU mode and actively exposed, so neither may be
# claimed for a fleet that was only partly read.
MODE_LADDER = ("dpu", "nic", "absent")
# The top of the ladder, so a gap weakens every rung strictly below it.
MODE_GAP_RUNG = MODE_LADDER[0]

_FANOUT = None


def load_fanout():
    global _FANOUT
    if _FANOUT is None:
        sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
        import _fanout  # type: ignore

        _FANOUT = _fanout
    return _FANOUT


def audit_root(env: dict[str, str] = os.environ) -> Path:
    return Path(env.get("CLUSTERMAX_AUDIT_ROOT") or "/")


def run_tool(
    command: list[str],
    *,
    runner: Runner = subprocess.run,
    timeout: int = TOOL_TIMEOUT_S,
) -> tuple[str, str | None]:
    """Return (stdout, error). error is None only on a clean exit."""
    try:
        proc = runner(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=timeout,
        )
    except FileNotFoundError:
        return "", f"{command[0]} is not installed"
    except (OSError, subprocess.TimeoutExpired) as exc:
        return "", f"{command[0]} failed: {exc}"
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip().splitlines()
        reason = detail[0] if detail else f"exit {proc.returncode}"
        return proc.stdout or "", f"{command[0]} failed: {reason}"
    return proc.stdout or "", None


# ---------------------------------------------------------------------------
# PCI inventory
# ---------------------------------------------------------------------------

_LSPCI_ID_RE = re.compile(r"([0-9a-fA-F]{4}):([0-9a-fA-F]{4})")


_LSPCI_SLOT_RE = re.compile(r"^[0-9a-fA-F]{4}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}\.[0-9a-fA-F]\s")


def parse_lspci(text: str) -> tuple[list[dict[str, str]], int, int]:
    """Return (BlueField-3 devices, count of virtio PCI devices, PCI lines seen).

    Accepts `lspci -Dnn` and `lspci -Dn` output. The vendor:device pair is
    matched anywhere on the line so both the bare `-n` form
    (``0000:03:00.0 0207: 15b3:a2dc``) and the bracketed `-nn` form parse.

    The third value is the number of lines that looked like a PCI device at all.
    It is what separates "this host has no BlueField" from "this listing is
    empty", and only the first of those is a finding about the hardware.
    """
    devices: list[dict[str, str]] = []
    virtio_count = 0
    total = 0
    for line in text.splitlines():
        slot = line.split(" ", 1)[0] if line else ""
        if _LSPCI_SLOT_RE.match(line):
            total += 1
        for vendor, device in _LSPCI_ID_RE.findall(line):
            vendor = vendor.lower()
            device = device.lower()
            if vendor == NVIDIA_PCI_VENDOR and device in BLUEFIELD3_DEVICE_IDS:
                devices.append(
                    {
                        "slot": slot,
                        "id": f"{vendor}:{device}",
                        "family": BLUEFIELD3_DEVICE_IDS[device],
                    }
                )
                break
            if vendor == VIRTIO_PCI_VENDOR:
                virtio_count += 1
                break
    return devices, virtio_count, total


def sysfs_pci_bus_empty(env: dict[str, str] = os.environ) -> bool:
    """True only when the kernel's own PCI tree is readable and holds nothing.

    An empty lspci listing on its own is indistinguishable from a broken read,
    but some virtual machines genuinely expose no PCI device at all, and on
    those hosts a readable, empty ``/sys/bus/pci/devices`` is the kernel
    stating the bus was enumerated and is empty. Anything unreadable answers
    False, so a permissions problem can never upgrade an unread bus into a
    claim of absence.
    """
    path = Path(env.get("CLUSTERMAX_AUDIT_ROOT", "") + "/sys/bus/pci/devices")
    try:
        return path.is_dir() and not any(path.iterdir())
    except OSError:
        return False


def pci_scan_result(
    text: str, error: str | None, *, empty_bus_confirmed: bool = False
) -> dict[str, Any]:
    """Grade one lspci reading into scan evidence.

    Positive and negative evidence are not symmetric here. A BlueField-3 that
    appears in the listing is present whatever else went wrong, so a partial
    listing that names one is still a complete answer to "is there a DPU".
    Nothing in the listing means nothing only when the listing itself is
    trustworthy: a non-zero exit, or a listing with no PCI device on it at all,
    is an unread bus, and calling that "no BlueField-3 is present" would turn a
    tool failure into a clean pass. The one exception is a clean lspci exit
    corroborated by sysfs (``empty_bus_confirmed``): two independent readers
    agreeing the bus holds zero devices is a read bus with no device on it,
    which is a real hardware fact and not a tool failure.
    """
    devices, virtio_count, total = parse_lspci(text)
    if devices:
        return {
            "scanComplete": True,
            "scanError": None,
            "devices": devices,
            "virtioPciDevices": virtio_count,
        }
    if error is not None:
        return {
            "scanComplete": False,
            "scanError": error,
            "devices": [],
            "virtioPciDevices": virtio_count,
        }
    if total == 0:
        if empty_bus_confirmed:
            return {
                "scanComplete": True,
                "scanError": None,
                "devices": [],
                "virtioPciDevices": 0,
            }
        return {
            "scanComplete": False,
            "scanError": "lspci listed no PCI device, so the bus was not read",
            "devices": [],
            "virtioPciDevices": 0,
        }
    return {
        "scanComplete": True,
        "scanError": None,
        "devices": [],
        "virtioPciDevices": virtio_count,
    }


def sysfs_pci_listing(env: dict[str, str] = os.environ) -> tuple[str, str | None]:
    """Synthesize an `lspci -Dn` style listing from ``/sys/bus/pci/devices``.

    Container images used as compute nodes (Slurm-on-Kubernetes slurmd pods,
    for example) often ship without pciutils while the host's sysfs is still
    mounted. The kernel's own vendor/device/class files answer the same
    question lspci would, so they are read when lspci cannot run. Any entry
    whose IDs cannot be read makes the listing partial: the devices that were
    read still count as positive evidence, but absence is not claimed.
    """
    root = Path(env.get("CLUSTERMAX_AUDIT_ROOT", "") + "/sys/bus/pci/devices")
    try:
        entries = sorted(root.iterdir())
    except OSError as exc:
        return "", f"sysfs PCI tree unreadable: {exc.strerror or exc}"
    lines: list[str] = []
    unreadable = 0
    for entry in entries:
        try:
            vendor = (entry / "vendor").read_text().strip().lower().removeprefix("0x")
            device = (entry / "device").read_text().strip().lower().removeprefix("0x")
            pci_class = (entry / "class").read_text().strip().lower().removeprefix("0x")
        except OSError:
            unreadable += 1
            continue
        lines.append(f"{entry.name} {pci_class[:4]}: {vendor}:{device}")
    if unreadable:
        return "\n".join(lines), f"sysfs could not read {unreadable} PCI device(s)"
    return "\n".join(lines), None


def collect_pci(
    *, runner: Runner = subprocess.run, env: dict[str, str] = os.environ
) -> dict[str, Any]:
    text, error = run_tool(["lspci", "-Dnn"], runner=runner)
    if error is not None:
        sys_text, sys_error = sysfs_pci_listing(env)
        if sys_text:
            result = pci_scan_result(sys_text, sys_error)
            result["pciSource"] = "sysfs"
            if not result["scanComplete"]:
                result["scanError"] = f"{error}; {sys_error}"
            return result
    return pci_scan_result(
        text, error, empty_bus_confirmed=sysfs_pci_bus_empty(env)
    )


# ---------------------------------------------------------------------------
# Mode and RShim posture (mlxconfig)
# ---------------------------------------------------------------------------

# Which privilege path the mode read took on this host. Recorded per host as
# `modeEscalation`, and read by decide() so a failed read says what was actually
# tried. An older collector reports no value at all, which decide() handles.
ESCALATION_ROOT = "root"
ESCALATION_SUDO = "sudo -n"
ESCALATION_UNAVAILABLE = "no-sudo"

_MLXCONFIG_KEYS = ("INTERNAL_CPU_MODEL", "INTERNAL_CPU_OFFLOAD_ENGINE", "INTERNAL_CPU_RSHIM")
_MLXCONFIG_LINE_RE = re.compile(
    r"^\s*(?:RO\s+|\*\s+)?(INTERNAL_CPU_MODEL|INTERNAL_CPU_OFFLOAD_ENGINE|INTERNAL_CPU_RSHIM)\s+(.+)"
)


def parse_mlxconfig(text: str) -> dict[str, str]:
    """Read only the Current column of `mlxconfig -e -d <dev> q`.

    Plain query output is Next Boot, which cannot prove current isolation or
    whether a controller is running. Defaults and pending settings are ignored.
    """
    values: dict[str, str] = {}
    current_column = None
    for line in text.splitlines():
        if "Configurations:" in line:
            columns = line.split("Configurations:", 1)[1].replace("Next Boot", "NextBoot").split()
            current_column = columns.index("Current") if "Current" in columns else None
            continue
        if current_column is None:
            continue
        match = _MLXCONFIG_LINE_RE.match(line)
        if not match:
            continue
        key, raw = match.group(1), match.group(2)
        cells = raw.split()
        if current_column >= len(cells):
            continue
        current = cells[current_column]
        paren = re.fullmatch(r"[A-Za-z_]+\((\d+)\)", current)
        numeric = paren.group(1) if paren else current
        if numeric in {"0", "1", "2"}:
            values[key] = numeric
    return values


def mlxconfig_query(slot: str, *, named: bool = True) -> list[str]:
    """The mode read: only the parameters the check grades.

    The full `mlxconfig -e -d <dev> q` dump walks every parameter on the card.
    On VP's GB300 BlueField-3 hosts it took 22 s on an idle host and about 60 s
    with three reads in flight, past TOOL_TIMEOUT_S, so 14 of 16 hosts timed out
    and graded the mode unreadable. Naming the three parameters answers in under
    2 s. ``named=False`` is the fallback for firmware that rejects a name.
    """
    query = ["mlxconfig", "-e", "-d", slot, "q"]
    return [*query, *_MLXCONFIG_KEYS] if named else query


def _unknown_parameter(text: str) -> bool:
    """mlxconfig rejected a named parameter, so the device did open.

    MFT words this two ways: ``-E- Unknown Parameter: X`` for a name it does not
    know, and ``-E- The Device doesn't support X parameter`` (seen on a
    ConnectX-8 with MFT 4.33) for one the firmware lacks.
    """
    text = text or ""
    return "Unknown Parameter" in text or "doesn't support" in text


def privileged_prefix(
    *,
    which: Which = shutil.which,
    euid: Callable[[], int] = os.geteuid,
) -> tuple[list[str], str]:
    """Return (command prefix, which privilege path this host is on).

    The label is carried into the host record as ``modeEscalation``, because the
    three paths fail for different reasons and an operator reading a failed mode
    read has to know which one applied. A root caller already has the rights, a
    host with sudo gets one non-interactive attempt, and a host with no sudo has
    nothing left to try. Reporting "the sudo retry did not answer" on a host that
    never ran one is a false statement in an artifact that gets pasted into
    provider feedback.

    ``-n`` is what keeps the attempt non-interactive: sudo exits immediately
    instead of prompting, so a host without passwordless sudo costs one failed
    exec and nothing hangs.
    """
    if euid() == 0:
        return [], ESCALATION_ROOT
    sudo = which("sudo")
    if sudo:
        return [sudo, "-n"], ESCALATION_SUDO
    return [], ESCALATION_UNAVAILABLE


def collect_mode(
    devices: list[dict[str, str]],
    *,
    runner: Runner = subprocess.run,
    which: Which = shutil.which,
    euid: Callable[[], int] = os.geteuid,
) -> dict[str, Any]:
    """Query the first BlueField-3 device for its mode controls.

    The PCI slot is passed to mlxconfig directly, which avoids needing
    `mst start` first. `mst start` is attempted only as a fallback, and its
    failure is not fatal: `burnin-monitor.py` uses the same best-effort pattern.

    mlxconfig opens the device itself, so a tenant read fails with `-E- Failed to
    open the device` on a host that has the answer. The unprivileged read is
    tried first, so a host that needs no escalation is unaffected, then the same
    read runs under `sudo -n`. Without this the audit reported the platform mode
    and the RShim posture as unreadable on any cluster whose operator account
    holds passwordless sudo, and both criteria graded `unknown` while the
    evidence was one exec away.

    The unprivileged error is kept in preference to the sudo error, because
    `mlxconfig failed: -E- Failed to open the device` names the tool an operator
    has to run, and `sudo failed: a password is required` names the wrapper.
    """
    result: dict[str, Any] = {
        "mode": "unknown",
        "modeSource": None,
        "values": {},
        "error": None,
        "escalation": None,
    }
    if not devices:
        result["error"] = "no BlueField-3 device to query"
        return result

    slot = devices[0].get("slot") or ""
    query = mlxconfig_query(slot)
    prefix, escalation = privileged_prefix(which=which, euid=euid)
    result["escalation"] = escalation
    source = "mlxconfig"
    text, error = run_tool(query, runner=runner)
    values = parse_mlxconfig(text)
    answered: list[str] | None = [] if values or _unknown_parameter(text) else None
    if not values and answered is None and prefix:
        text, sudo_error = run_tool([*prefix, *query], runner=runner)
        values = parse_mlxconfig(text)
        error = error or sudo_error
        if values or _unknown_parameter(text):
            answered = prefix
        if values:
            source = "sudo mlxconfig"
    if not values and answered is not None and _unknown_parameter(text):
        # Firmware that predates one of the named parameters rejects the whole
        # named query. Only then is the full dump read, once, under the
        # privilege that already opened the device, with its own longer budget.
        text, full_error = run_tool(
            [*answered, *mlxconfig_query(slot, named=False)],
            runner=runner,
            timeout=MLXCONFIG_FULL_TIMEOUT_S,
        )
        values = parse_mlxconfig(text)
        error = full_error or error
        if values:
            source = "sudo mlxconfig" if answered else "mlxconfig"
    if not values:
        result["error"] = error or "mlxconfig returned no readable Current mode parameters"
        return result

    result["values"] = values
    result["modeSource"] = source
    offload = values.get("INTERNAL_CPU_OFFLOAD_ENGINE")
    if offload == "0":
        result["mode"] = "dpu"
    elif offload == "1":
        result["mode"] = "nic"
    else:
        result["error"] = "INTERNAL_CPU_OFFLOAD_ENGINE was not reported"
    return result


def collect_rshim(
    mode_values: dict[str, str],
    *,
    env: dict[str, str] = os.environ,
) -> dict[str, Any]:
    """Host-side DPU-boundary evidence. Recorded, never graded here."""
    root = audit_root(env)
    device_node = (root / "dev" / "rshim0").exists()
    tmfifo = (root / "sys" / "class" / "net" / "tmfifo_net0").exists()
    restricted: bool | None = None
    if mode_values.get("INTERNAL_CPU_RSHIM") == "1":
        restricted = True
    elif mode_values.get("INTERNAL_CPU_RSHIM") == "0":
        restricted = False
    return {
        "rshimDeviceNode": device_node,
        "tmfifoNet0": tmfifo,
        "internalCpuRshim": mode_values.get("INTERNAL_CPU_RSHIM", "unknown"),
        "rshimRestricted": restricted,
        "dpuReachedFromHost": None,
    }


# ---------------------------------------------------------------------------
# Controller version
# ---------------------------------------------------------------------------


def strip_v(value: str) -> str:
    value = value.strip()
    return value[1:] if value[:1] in ("v", "V") else value


def parse_virtnet_version(text: str) -> str | None:
    """Read "Original Controller" out of `virtnet version` JSON output."""
    try:
        payload = json.loads(text)
    except json.JSONDecodeError:
        return None
    entries = payload if isinstance(payload, list) else [payload]
    for entry in entries:
        if isinstance(entry, dict) and "Original Controller" in entry:
            value = strip_v(str(entry["Original Controller"]))
            return value or None
    return None


_CLI_VERSION_RE = re.compile(r"v?(\d+\.\d+(?:\.\d+)*)\s*$")


def parse_virtnet_cli_version(text: str) -> str | None:
    for line in text.splitlines():
        match = _CLI_VERSION_RE.search(line.strip())
        if match:
            return match.group(1)
    return None


# Release-train labels the minimum table keys its lines by. Matched only when the
# evidence literally names one. The line is NOT inferred from the version
# number: GA and the newest LTS share a year.month prefix and are fixed at
# different patches, so a guess produces a confident wrong verdict in both
# directions, which is exactly what the evaluator refuses to do.
#
# LTS<yy> is distinctive enough to match case-insensitively. Bare "GA" is not:
# two letters that a case-insensitive match would find inside a build string, a
# device name, or a hostname fragment, and a wrong line grades the firmware
# against the wrong minimum with full confidence. NVIDIA writes it uppercase in
# the bundle identity, so only uppercase counts.
_LINE_TOKEN_RES = (
    re.compile(r"(?<![A-Za-z0-9])(LTS\d{2})(?![A-Za-z0-9])", re.IGNORECASE),
    re.compile(r"(?<![A-Za-z0-9])(GA)(?![A-Za-z0-9])"),
)


def detect_line(texts: list[str]) -> str | None:
    """Return the one release-train label that appears verbatim in the evidence.

    Two different labels in the same evidence is ambiguity, not a majority vote,
    so nothing is returned and the evaluator grades against every line the
    version could belong to instead.

    Every pattern is read before deciding. Returning as soon as one pattern
    matched meant evidence naming both an LTS train and GA yielded the LTS
    label with full confidence, because the GA pattern was never consulted.
    Inside the interleaved 25.10 window the two lines are fixed at different
    patches, so that picks a minimum the firmware may not belong to and can grade
    a vulnerable controller as a pass.
    """
    found = {
        match.group(1).upper()
        for pattern in _LINE_TOKEN_RES
        for text in texts
        for match in pattern.finditer(text or "")
    }
    return found.pop() if len(found) == 1 else None


def read_virtnet(
    command_prefix: list[str], *, runner: Runner, timeout: int
) -> dict[str, Any] | None:
    """Read one virtnet command prefix. None when it produced nothing at all.

    Returns ``version`` (the RUNNING controller firmware, or None),
    ``source``, ``cliVersion``, and the raw ``evidence`` texts, which are kept
    so the release train can be read off any label they carry without a second
    round of calls.

    ``virtnet -v`` prints the version of the CLI itself, which is a different
    thing from the controller firmware. After a staged DOCA upgrade the CLI is
    already on the new release while the old controller is the one still
    running: that is the exact split ``virtnet version`` reports as Original
    versus Destination Controller, and it is why only "Original Controller" is
    read there. Putting the CLI version in ``version`` would let the evaluator
    grade the new CLI against the minimum and pass an unpatched running
    controller, so it is recorded as its own labelled field and never fills
    ``version``.
    """
    evidence: list[str] = []
    version: str | None = None
    source: str | None = None
    version_text, error = run_tool([*command_prefix, "version"], runner=runner, timeout=timeout)
    if error is None:
        evidence.append(version_text)
        version = parse_virtnet_version(version_text)
        if version:
            source = "virtnet-version"
    cli_version: str | None = None
    if version is None:
        cli_text, cli_error = run_tool([*command_prefix, "-v"], runner=runner, timeout=timeout)
        if cli_error is None:
            evidence.append(cli_text)
            cli_version = parse_virtnet_cli_version(cli_text)
    if version is None and cli_version is None:
        return None
    return {
        "version": version,
        "source": source,
        "cliVersion": cli_version,
        "evidence": evidence,
    }


def collect_line(
    command_prefix: list[str],
    evidence: list[str],
    *,
    runner: Runner,
    timeout: int,
) -> tuple[str | None, list[str]]:
    """Bounded search for the release train, then stop.

    Two extra reads at most, both on a DPU we have already reached: `virtnet
    list`, which may carry a channel label, and the BlueField bundle identity in
    /etc/mlnx-release, which names the BSP / DOCA release and normally
    distinguishes an LTS train from GA.

    Every step scans the ACCUMULATED evidence, never the newest text alone.
    Scoping a fallback to its own text discarded a contradiction the earlier
    evidence had already established: when `virtnet version` named both an LTS
    train and GA, `detect_line` correctly withdrew the line, and then a bare
    channel label from `virtnet list` claimed one with full confidence. That is
    the same false-pass mechanism `detect_line` guards against, reached one call
    up. A staged DOCA upgrade is exactly when one host carries both labels, and
    `read_virtnet` documents that shape.

    A later single-label source therefore cannot resolve an earlier
    contradiction, which is the point: it is one more opinion, not an
    adjudication.
    """
    line = detect_line(evidence)
    if line:
        return line, evidence
    listing, error = run_tool([*command_prefix, "list"], runner=runner, timeout=timeout)
    if error is None and listing.strip():
        evidence.append(listing)
        line = detect_line(evidence)
        if line:
            return line, evidence
    # Swap the trailing `virtnet` for the bundle read, so this runs wherever the
    # version came from: locally on the DPU, or over the same SSH prefix.
    release, error = run_tool(
        [*command_prefix[:-1], "cat", "/etc/mlnx-release"], runner=runner, timeout=timeout
    )
    if error is None and release.strip():
        evidence.append(release)
        line = detect_line(evidence)
    return line, evidence


def dpu_ssh_prefix(env: dict[str, str] = os.environ) -> list[str]:
    """The RShim SSH argv every DPU-side read starts with.

    BatchMode=yes cannot prompt for a password or a passphrase, so this either
    works with an already-trusted key or fails immediately. Nothing is ever
    written to the RShim console and no interactive session is opened.
    UserKnownHostsFile=/dev/null keeps the read-only audit from leaving a host
    key behind in the operator's known_hosts, which StrictHostKeyChecking=no
    would otherwise write on the first run.
    """
    target = env.get("CLUSTERMAX_DPU_SSH_TARGET") or "ubuntu@192.168.100.2"
    return [
        "ssh",
        "-o",
        "BatchMode=yes",
        "-o",
        "StrictHostKeyChecking=no",
        "-o",
        "UserKnownHostsFile=/dev/null",
        "-o",
        f"ConnectTimeout={SSH_TIMEOUT_S}",
        target,
    ]


def collect_version(
    rshim: dict[str, Any],
    *,
    env: dict[str, str] = os.environ,
    runner: Runner = subprocess.run,
) -> dict[str, Any]:
    """Local virtnet first (we are on the DPU), then the RShim link."""

    def empty(cli: str | None) -> dict[str, Any]:
        return {
            "version": None,
            "versionSource": None,
            "line": None,
            "lineEvidence": [],
            "cliVersion": cli,
        }

    local = read_virtnet(["virtnet"], runner=runner, timeout=TOOL_TIMEOUT_S)
    local_cli = local["cliVersion"] if local else None
    if local and local["version"]:
        line, evidence = collect_line(
            ["virtnet"], local["evidence"], runner=runner, timeout=TOOL_TIMEOUT_S
        )
        return {
            "version": local["version"],
            "versionSource": local["source"],
            "line": line,
            "lineEvidence": evidence,
            "cliVersion": local_cli,
        }

    if env.get("CLUSTERMAX_DPU_SSH_DISABLE"):
        return empty(local_cli)
    if not (rshim.get("rshimDeviceNode") or rshim.get("tmfifoNet0")):
        return empty(local_cli)

    ssh = [*dpu_ssh_prefix(env), "virtnet"]
    remote = read_virtnet(ssh, runner=runner, timeout=SSH_TIMEOUT_S * 2)
    if remote is None:
        rshim["dpuReachedFromHost"] = False
        return empty(local_cli)
    # Anything at all came back over the link, so the host did reach the DPU.
    rshim["dpuReachedFromHost"] = True
    if not remote["version"]:
        return empty(remote["cliVersion"] or local_cli)
    line, evidence = collect_line(ssh, remote["evidence"], runner=runner, timeout=SSH_TIMEOUT_S * 2)
    return {
        "version": remote["version"],
        "versionSource": f"rshim-ssh/{remote['source']}",
        "line": line,
        "lineEvidence": evidence,
        "cliVersion": remote["cliVersion"] or local_cli,
    }


# ---------------------------------------------------------------------------
# SNAP-4 container (NVIDIA bulletin a_id 5744)
# ---------------------------------------------------------------------------
#
# DOCA SNAP-4 runs as a container on the BlueField-3 Arm cores, started by the
# DPU's kubelet from a static pod manifest in /etc/kubelet.d. Its version is the
# image tag (nvcr.io/nvidia/doca/doca_snap:4.9.1-doca3.2.0). Nothing on the host
# side carries it, so it is read on the same DPU access path as the virtio-net
# controller: locally when this check already runs on the DPU, otherwise over
# the RShim SSH link. One remote command does the whole read, so an unreachable
# DPU costs one SSH timeout.
#
# The read only lists: it never pulls an image, starts or stops a container, or
# execs into one. `crictl` needs root on a stock DPU image, so it is retried
# under `sudo -n`, which never prompts.

SNAP4_STATE_NOT_INSTALLED = "not_installed"

# Running containers first, then the kubelet manifests. kubelet keeps a static
# pod running for as long as its manifest exists, so a manifest is the version
# that runs whenever the container is restarted.
SNAP4_DPU_SCRIPT = r"""
echo @@SNAP4-MANIFESTS@@
for f in /etc/kubelet.d/*; do
  [ -f "$f" ] && [ -r "$f" ] && grep -i 'image:.*doca_snap' "$f" 2>/dev/null
done
if ! command -v crictl >/dev/null 2>&1; then
  echo @@SNAP4-NO-CRICTL@@
  exit 0
fi
echo @@SNAP4-PS@@
crictl ps -o json 2>/dev/null || sudo -n crictl ps -o json 2>/dev/null || echo @@SNAP4-PS-FAILED@@
# The bare echoes keep a marker on its own line when the JSON has no trailing
# newline.
echo
echo @@SNAP4-IMAGES@@
crictl images -o json 2>/dev/null || sudo -n crictl images -o json 2>/dev/null
echo
echo @@SNAP4-END@@
"""

_SNAP4_IMAGE_RE = re.compile(r"doca_snap[^\s:@\"']*:v?(\d+\.\d+\.\d+)", re.IGNORECASE)


def snap4_version_from_image(image: str) -> str | None:
    match = _SNAP4_IMAGE_RE.search(image or "")
    return match.group(1) if match else None


def _snap4_sections(text: str) -> dict[str, str]:
    sections: dict[str, list[str]] = {}
    current: str | None = None
    for line in (text or "").splitlines():
        marker = line.strip()
        if marker.startswith("@@SNAP4-") and marker.endswith("@@"):
            current = marker[len("@@SNAP4-") : -2]
            sections.setdefault(current, [])
            continue
        if current is not None:
            sections[current].append(line)
    return {name: "\n".join(lines) for name, lines in sections.items()}


def _json_or_none(text: str) -> Any:
    try:
        return json.loads(text)
    except (json.JSONDecodeError, TypeError):
        return None


def parse_snap4_listing(text: str) -> dict[str, Any]:
    """Read the SNAP4_DPU_SCRIPT output.

    ``reached`` says the script ran on the DPU at all. ``listed`` says crictl
    answered, which is what makes "no SNAP-4 container here" a finding rather
    than a guess. ``running`` and ``configured`` are the versions read off the
    running containers and the kubelet manifests.
    """
    sections = _snap4_sections(text)
    result: dict[str, Any] = {
        "reached": "MANIFESTS" in sections,
        "listed": False,
        "running": [],
        "runningWithoutVersion": False,
        "configured": [],
        "error": None,
    }
    if not result["reached"]:
        result["error"] = "the DPU-side read produced no output"
        return result
    for line in sections.get("MANIFESTS", "").splitlines():
        version = snap4_version_from_image(line)
        if version and version not in result["configured"]:
            result["configured"].append(version)
    if "NO-CRICTL" in sections:
        result["error"] = "crictl is not installed on the DPU"
        return result
    ps_text = sections.get("PS", "")
    if "PS-FAILED" in sections:
        result["error"] = "crictl ps did not answer, even under sudo -n"
        return result
    containers = (_json_or_none(ps_text) or {}).get("containers")
    if not isinstance(containers, list):
        result["error"] = "crictl ps returned no readable container list"
        return result
    result["listed"] = True
    tags: dict[str, list[str]] = {}
    images = (_json_or_none(sections.get("IMAGES", "")) or {}).get("images") or []
    for image in images if isinstance(images, list) else []:
        if not isinstance(image, dict):
            continue
        names = [str(tag) for tag in image.get("repoTags") or []]
        for key in (image.get("id"), *(image.get("repoDigests") or [])):
            if key:
                tags[str(key)] = names
    for container in containers:
        if not isinstance(container, dict):
            continue
        image_field = container.get("image")
        image_name = str(image_field.get("image") if isinstance(image_field, dict) else image_field or "")
        names = [image_name, *tags.get(image_name, []), *tags.get(str(container.get("imageRef") or ""), [])]
        container_name = str((container.get("metadata") or {}).get("name") or "")
        is_snap = any("doca_snap" in name.lower() for name in names) or "snap" in container_name.lower()
        if not is_snap:
            continue
        versions = [version for version in map(snap4_version_from_image, names) if version]
        if versions:
            if versions[0] not in result["running"]:
                result["running"].append(versions[0])
        else:
            result["runningWithoutVersion"] = True
    return result


def collect_snap4(
    rshim: dict[str, Any],
    *,
    on_dpu: bool,
    env: dict[str, str] = os.environ,
    runner: Runner = subprocess.run,
) -> dict[str, Any]:
    """Read the SNAP-4 container version on the DPU, if this host can reach it."""
    if on_dpu:
        command, via, timeout = ["sh", "-c", SNAP4_DPU_SCRIPT], "local", TOOL_TIMEOUT_S
    elif env.get("CLUSTERMAX_DPU_SSH_DISABLE"):
        return {"attempted": False, "via": None, "reason": "RShim SSH is disabled"}
    elif not (rshim.get("rshimDeviceNode") or rshim.get("tmfifoNet0")):
        return {"attempted": False, "via": None, "reason": "no RShim link to the DPU"}
    else:
        command, via, timeout = [*dpu_ssh_prefix(env), SNAP4_DPU_SCRIPT], "rshim-ssh", SSH_TIMEOUT_S * 2
    text, error = run_tool(command, runner=runner, timeout=timeout)
    listing = parse_snap4_listing(text)
    listing["attempted"] = True
    listing["via"] = via
    if not listing["reached"]:
        listing["error"] = error or listing["error"]
    elif via == "rshim-ssh":
        # The script ran on the DPU, so the host did reach it.
        rshim["dpuReachedFromHost"] = True
    return listing


def decide_snap4(record: dict[str, Any], read: dict[str, Any]) -> dict[str, Any]:
    """Per-host SNAP-4 state, from the host record and the DPU-side read.

    A kubelet manifest supplies the version that will start after crictl lists
    the containers and finds no SNAP-4 container. A failed list keeps the host
    state unknown, and a below-minimum manifest still fails. A running container
    whose tag has no version stays unknown.
    """
    via = read.get("via")
    if read.get("running"):
        return {
            "state": STATE_VERSION,
            "versions": list(read["running"]),
            "source": f"{via}/crictl",
            "reason": "SNAP-4 image tag read from the running container",
        }
    base = {"versions": [], "source": None}
    if read.get("runningWithoutVersion"):
        return {
            **base,
            "state": STATE_UNKNOWN,
            "reason": "a SNAP-4 container runs on the DPU but its image reference carries no version tag",
        }
    if read.get("configured") and read.get("listed"):
        return {
            "state": STATE_VERSION,
            "versions": list(read["configured"]),
            "source": f"{via}/kubelet-manifest",
            "reason": (
                "SNAP-4 image tag read from the kubelet manifest; no running "
                "container was listed, and kubelet starts this version on restart"
            ),
        }
    if read.get("configured"):
        return {
            **base,
            "versions": list(read["configured"]),
            "source": f"{via}/kubelet-manifest",
            "state": STATE_UNKNOWN,
            "reason": (
                "crictl did not list the running containers, so a kubelet "
                "manifest that names a SNAP-4 image cannot confirm the running version"
                + (f" ({read['error']})" if read.get("error") else "")
            ),
        }
    if not record.get("scanComplete"):
        return {**base, "state": STATE_INCOMPLETE, "reason": str(record.get("scanError") or "PCI scan could not run")}
    if not record.get("bluefield3Present"):
        return {**base, "state": STATE_NOT_APPLICABLE, "reason": "no BlueField-3 device is present on this host"}
    if record.get("mode") == "nic":
        return {
            **base,
            "state": STATE_NOT_RUNNING,
            "reason": (
                "BlueField-3 is in NIC mode (INTERNAL_CPU_OFFLOAD_ENGINE=1), so the DPU "
                "Arm cores that run SNAP-4 are off. A change back to DPU mode would "
                "start any installed SNAP-4 container unchanged."
            ),
        }
    if read.get("listed"):
        return {
            **base,
            "state": SNAP4_STATE_NOT_INSTALLED,
            "source": f"{via}/crictl",
            "reason": "the DPU answered and runs no SNAP-4 container, and no kubelet manifest names one",
        }
    if record.get("mode") != "dpu":
        return {
            **base,
            "state": STATE_INCOMPLETE,
            "reason": "BlueField-3 is present but its mode could not be read, so SNAP-4 scope is unsettled",
        }
    if read.get("reached"):
        detail = f"the DPU answered but {read.get('error') or 'listed nothing'}"
    elif read.get("attempted"):
        detail = f"the DPU did not answer over RShim ({read.get('error') or 'no output'})"
    else:
        detail = str(read.get("reason") or "the DPU was not reached")
    return {
        **base,
        "state": STATE_UNKNOWN,
        "reason": (
            "BlueField-3 is in DPU mode and the SNAP-4 container is observable only "
            f"on the DPU Arm side; {detail}. The provider must attest the SNAP-4 "
            "version or confirm it is not deployed."
        ),
    }


# Most severe first. not_running ranks above version for the same reason as on
# the controller ladder: a NIC-mode host was not read, so a read peer must not
# speak for it in the reported state. The evaluator grades the readings
# themselves from `observed`, so this order never softens a fail.
SNAP4_LADDER = (
    STATE_UNKNOWN,
    STATE_INCOMPLETE,
    STATE_NOT_RUNNING,
    STATE_VERSION,
    SNAP4_STATE_NOT_INSTALLED,
    STATE_NOT_APPLICABLE,
)
SNAP4_GAP_RUNG = STATE_INCOMPLETE


def _snap4_rung(record: dict[str, Any]) -> str:
    snap = record.get("snap4") if isinstance(record.get("snap4"), dict) else {}
    state = str(snap.get("state") or STATE_INCOMPLETE)
    return state if state in SNAP4_LADDER else STATE_INCOMPLETE


def summarize_snap4(records: list[dict[str, Any]]) -> dict[str, Any]:
    """Roll the per-host SNAP-4 states into the cluster answer.

    ``observed`` carries every distinct version a host read, whatever the
    rollup state, so a below-minimum DPU stays a finding beside an unread peer.
    SNAP-4 is fixed per release train, so the readings are not ordered here; the
    evaluator grades each one against its own train.
    """
    if not records:
        return {
            "state": STATE_INCOMPLETE,
            "reason": "no host produced a SNAP-4 record",
            "observed": [],
            "hostsChecked": 0,
        }
    state = _snap4_rung(most_severe(records, ladder=SNAP4_LADDER, rung_of=_snap4_rung))
    seen: dict[tuple[str, str], dict[str, Any]] = {}
    for record in records:
        snap = record.get("snap4") if isinstance(record.get("snap4"), dict) else {}
        for version in snap.get("versions") or []:
            key = (str(version), str(snap.get("source") or ""))
            seen.setdefault(key, {"version": str(version), "host": record.get("host"), "source": snap.get("source")})
    observed = sorted(seen.values(), key=lambda entry: (_version_key(entry["version"]), str(entry["host"] or "")))
    reasons = sorted(
        {
            str((record.get("snap4") or {}).get("reason") or "")
            for record in records
            if _snap4_rung(record) == state
        }
    )
    return {
        "state": state,
        "reason": "; ".join(reason for reason in reasons if reason),
        "observed": observed,
        "hostsChecked": len(records),
    }


# ---------------------------------------------------------------------------
# State machine
# ---------------------------------------------------------------------------


def decide(record: dict[str, Any]) -> tuple[str, str]:
    """Return (state, reason) from a fully collected host record."""
    if record.get("version"):
        return STATE_VERSION, f"controller version read via {record.get('versionSource')}"
    if not record.get("scanComplete"):
        return STATE_INCOMPLETE, str(record.get("scanError") or "PCI scan could not run")
    if not record.get("bluefield3Present"):
        return STATE_NOT_APPLICABLE, "no BlueField-3 device is present on this host"
    mode = record.get("mode")
    if mode == "nic":
        # Deliberately NOT not_applicable. The hardware is present and the
        # controller firmware stays installed on the card; only the running
        # state differs, and NIC versus DPU mode is an mlxconfig setting a
        # provider can flip. Reporting this as "not installed" would hide a
        # real, latent finding, which is the failure this state exists to stop.
        return (
            STATE_NOT_RUNNING,
            "BlueField-3 is in NIC mode (INTERNAL_CPU_OFFLOAD_ENGINE=1), so the "
            "virtio-net controller is not running and there is no exposure now. "
            "The firmware stays installed, so a change back to DPU mode would "
            "activate it unchanged.",
        )
    if mode != "dpu":
        # Name the privilege path that actually ran. Claiming a sudo retry on a
        # root caller, or on a container with no sudo, would put a false
        # statement in evidence an operator pastes into provider feedback.
        privilege = {
            ESCALATION_SUDO: (
                "mlxconfig needs root and the sudo -n retry did not answer either"
            ),
            ESCALATION_UNAVAILABLE: (
                "mlxconfig needs root and no sudo is installed to retry with"
            ),
            ESCALATION_ROOT: "mlxconfig ran with root rights and still reported no mode",
        }.get(str(record.get("modeEscalation")), "mlxconfig needs root")
        if "is not installed" in str(record.get("modeError") or ""):
            # A missing tool is not a privilege problem. Saying sudo was
            # refused here would send an operator after the wrong fix.
            privilege = "install NVIDIA MFT, which provides mlxconfig, to read it"
        return (
            STATE_INCOMPLETE,
            "BlueField-3 is present but its mode could not be read "
            f"({record.get('modeError') or 'mlxconfig unavailable'}); "
            f"{privilege}, so this run cannot settle scope",
        )
    rshim = record.get("rshimHostAccess") or {}
    if rshim.get("rshimDeviceNode") or rshim.get("tmfifoNet0"):
        posture = "the RShim link is present but the DPU did not answer"
    else:
        posture = "no RShim device node or tmfifo_net0 interface is present on this host"
    cli = record.get("cliVersion")
    note = (
        f" The virtnet CLI reports its own version {cli}, which is a different "
        "thing from the controller firmware and is not graded as it."
        if cli
        else ""
    )
    return (
        STATE_UNKNOWN,
        "BlueField-3 is in DPU mode and the virtio-net controller version is "
        f"observable only on the DPU ARM side; {posture}. The provider must "
        f"attest the controller version.{note}",
    )


def gather(
    *,
    env: dict[str, str] = os.environ,
    runner: Runner = subprocess.run,
) -> dict[str, Any]:
    pci = collect_pci(runner=runner, env=env)
    devices = pci["devices"]
    mode = collect_mode(devices, runner=runner) if devices else {"mode": "unknown", "values": {}, "error": None}
    rshim = collect_rshim(mode.get("values") or {}, env=env)
    version = collect_version(rshim, env=env, runner=runner)

    record: dict[str, Any] = {
        "host": env.get("NODE_NAME") or socket.gethostname(),
        "scanComplete": pci["scanComplete"],
        "scanError": pci["scanError"],
        "pciSource": pci.get("pciSource", "lspci"),
        "bluefield3Present": bool(devices) if pci["scanComplete"] else None,
        "bluefieldDevices": devices,
        "virtioPciDevices": pci["virtioPciDevices"],
        "mode": mode.get("mode", "unknown"),
        "modeSource": mode.get("modeSource"),
        "modeEscalation": mode.get("escalation"),
        "modeParameters": mode.get("values") or {},
        "modeValueScope": "current" if mode.get("values") else "unknown",
        "modeError": mode.get("error"),
        "rshimHostAccess": rshim,
        "version": version.get("version"),
        "versionSource": version.get("versionSource"),
        "cliVersion": version.get("cliVersion"),
        "line": version.get("line"),
        "lineEvidence": version.get("lineEvidence") or [],
    }
    record["state"], record["reason"] = decide(record)
    on_dpu = bool(version.get("versionSource")) and not str(version["versionSource"]).startswith("rshim-ssh/")
    if record["bluefield3Present"] and record["mode"] != "nic":
        snap_read = collect_snap4(rshim, on_dpu=on_dpu, env=env, runner=runner)
    else:
        # No DPU, or its Arm cores are off: there is nothing to reach.
        snap_read = {"attempted": False, "reason": "no DPU Arm side to read"}
    record["snap4"] = decide_snap4(record, snap_read)
    return record


def _version_key(value: str) -> tuple:
    return tuple(int(part) for part in re.findall(r"\d+", value)) or (0,)


def _version_scheme(value: str) -> str:
    """Which versioning scheme a controller version belongs to.

    The controller moved to a YY.MM.N calendar scheme. The bulletin still lists
    a retired 1.x scheme with its own affected range and no minimum of its own
    above that range. The two do not order against each other, so they are
    never compared.
    """
    return "calendar" if _version_key(value)[0] >= 20 else "legacy"


def observed_controllers(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Every distinct controller version an individual host actually read.

    Deliberately independent of the rollup state. The rollup answers "can this
    cluster be cleared", and an unreadable node correctly blocks that. It must
    not also erase a version another node reported: a host proven to run
    below-minimum firmware is a proven finding, and incomplete coverage somewhere
    else cannot soften it. Coverage gaps weaken a pass or a not-applicable,
    never a fail. That is the exact inverse of apply_coverage_gap(), which is
    right for the opposite direction.

    Sorted lowest version first. Deduplicated on the three fields the evaluator
    grades, so an eight-node cluster on one bundle produces one entry.
    """
    seen: dict[tuple, dict[str, Any]] = {}
    for record in records:
        version = record.get("version")
        if not version:
            continue
        version = str(version)
        entry = {
            "version": version,
            "line": record.get("line") or None,
            "mode": str(record.get("mode") or "unknown"),
            "host": record.get("host"),
            "versionSource": record.get("versionSource"),
            "scheme": _version_scheme(version),
        }
        key = (entry["version"], entry["line"], entry["mode"])
        seen.setdefault(key, entry)
    return sorted(seen.values(), key=lambda entry: _version_key(entry["version"]))


def _known_line(line: Any) -> bool:
    """Whether a reading names a release line the evaluator can grade against.

    The collector reports the line only when the output names one, so absent,
    empty and the literal "unknown" all mean the same thing here.
    """
    return str(line or "").strip().lower() not in ("", "unknown", "none")


def worst_observed(observed: list[dict[str, Any]]) -> dict[str, Any] | None:
    """The single worst reading, when every reading is comparable.

    Comparable means one versioning scheme and one release line. Across schemes
    or across lines a bare numeric minimum picks the WEAKER verdict, which
    would re-open the defect this field exists to close: 1.8.0 sits above the
    retired scheme's affected range and grades unknown, while 24.10.17 is below
    the LTS24 minimum and grades fail, so the lower number is the milder finding.
    When the readings are not comparable this is None and the caller must grade
    every entry in ``observedControllers`` and take the worst verdict.

    The mode has to match too, and for the same reason as the line. This field
    used to carry the worst mode across the readings rather than the mode of the
    host that reported the lowest version, on the argument that the combination
    can never under-report. Never under-reporting is only half the requirement:
    a verdict may assert only what the audit proved, in both directions. Pairing
    the lowest version with another host's mode invented a host that does not
    exist. A NIC-mode host below its minimum beside a patched DPU-mode host became
    (below-minimum, DPU mode) and graded a live critical failure, when the
    below-minimum firmware is idle and the running controller is patched.

    So when the modes differ this is None, exactly as for mixed schemes and
    mixed lines, and the caller grades every entry in ``observedControllers``
    and takes the worst verdict. That still reports the below-minimum host; it
    reports it as the latent exposure it is.

    An unknown line is not a shared line. Comparing the fields as sets read a
    fleet where every host reported ``line: None`` as one comparable release
    line, because ``{None}`` has one member, and that is the ordinary case: the
    line is usually not discoverable. The lines then interleave, so the bare
    numeric minimum picked the milder grade. A fleet of 23.10.30 (clears the
    LTS23 minimum) and 24.10.17 (below the LTS24 minimum) reported the lower NUMBER,
    23.10.30, and graded pass with exposure none while a below-minimum controller
    was running on the other host. Two readings with no line are comparable only
    by number, and by number the milder one can win, so they are not comparable.
    """
    if not observed:
        return None
    for field in ("scheme", "line", "mode"):
        if len({entry[field] for entry in observed}) > 1:
            return None
    if len(observed) > 1 and not _known_line(observed[0].get("line")):
        return None
    return dict(observed[0])


def summarize(records: list[dict[str, Any]]) -> dict[str, Any]:
    """Roll per-host records into the one answer the minimum version grades.

    Worst case wins. A cluster where one node reports a version and another
    cannot be cleared is not a cluster that passes, so the reported version is
    the oldest observed and any unresolved node keeps the state unresolved.
    """
    if not records:
        return {
            "state": STATE_INCOMPLETE,
            "version": None,
            "line": None,
            "versionSource": None,
            "mode": None,
            "bluefield3Present": None,
            "reason": "no host produced a virtio-net record",
            "hostsChecked": 0,
            "bluefield3Hosts": 0,
            "observedControllers": [],
            "worstObserved": None,
            "isolationEvidence": {
                "scanComplete": False,
                "scanError": "no host produced a virtio-net record",
                "bluefield3Present": None,
                "rshimHostAccess": {},
            },
            "snap4": summarize_snap4(records),
        }

    observed = observed_controllers(records)
    modes = {str(record.get("mode") or "unknown") for record in records}
    versions = [str(record["version"]) for record in records if record.get("version")]
    bluefield_hosts = sum(1 for record in records if record.get("bluefield3Present"))
    state = _controller_rung(
        most_severe(records, ladder=CONTROLLER_LADDER, rung_of=_controller_rung)
    )
    if state not in CONTROLLER_LADDER:
        state = STATE_INCOMPLETE

    oldest = min(versions, key=_version_key) if versions else None
    oldest_record = next(
        (record for record in records if record.get("version") == oldest and oldest is not None),
        None,
    )
    source = str(oldest_record["versionSource"]) if oldest_record and oldest_record.get("versionSource") else None
    # Only the line that belongs to the version being reported. A line read off
    # a different node would grade this version against the wrong minimum.
    line = str(oldest_record["line"]) if oldest_record and oldest_record.get("line") else None
    reasons = sorted({str(record.get("reason") or "") for record in records if record.get("state") == state})

    # Cluster mode, worst case first: one node still in DPU mode keeps the
    # bulletin in scope for the cluster. "absent" is claimed only when every
    # host completed its scan and none carried a BlueField, because that is the
    # one mode the evaluator grades as not_applicable.
    if "dpu" in modes:
        cluster_mode = "dpu"
    elif "nic" in modes:
        cluster_mode = "nic"
    elif all(record.get("scanComplete") and not record.get("bluefield3Present") for record in records):
        cluster_mode = "absent"
    else:
        cluster_mode = None

    return {
        "state": state,
        "version": oldest,
        "line": line,
        "versionSource": source,
        "mode": cluster_mode,
        "bluefield3Present": bluefield_hosts > 0,
        "reason": "; ".join(reason for reason in reasons if reason),
        "hostsChecked": len(records),
        "bluefield3Hosts": bluefield_hosts,
        # Independent of `state` on purpose. `version` above is gated on the
        # rollup clearing, because it answers "what does this cluster run".
        # These two answer "what did we actually see on a host", which an
        # unresolved peer cannot take away.
        "observedControllers": observed,
        "worstObserved": worst_observed(observed),
        "isolationEvidence": isolation_evidence(records),
        "snap4": summarize_snap4(records),
    }


def apply_coverage_gap(summary: dict[str, Any], errors: list[str]) -> dict[str, Any]:
    """Withdraw every cluster-wide clean claim when the fan-out missed a host.

    ``not_applicable``, a permissive cluster mode (``absent`` or ``nic``), and a
    version the evaluator can pass are all claims about every node. The fan-out
    degrades to the local
    host when there is no allocation, when ``srun`` fails or times out, and per
    node when a driver pod cannot be reached, and a DPU is per node, so none of
    those readings speaks for the cluster. The evidence stays in the summary and
    in the per-host records; only the graded state drops to ``incomplete``, so
    the answer is "not assessed" rather than "clean". A host that was reached
    and is already ``unknown`` stays there, because that is the stronger finding.

    ``observedControllers`` and ``worstObserved`` are deliberately untouched.
    This function weakens a pass and a not-applicable. It must never weaken a
    fail: a host proven to run below-minimum firmware stays proven no matter how
    many other hosts went unread.
    """
    if not errors:
        return summary
    gap = "; ".join(error for error in errors if error)
    summary["state"] = weaken_for_gap(
        str(summary.get("state") or ""),
        ladder=CONTROLLER_LADDER,
        gap_rung=CONTROLLER_GAP_RUNG,
    )
    if gap_can_weaken(summary.get("mode"), ladder=MODE_LADDER, gap_rung=MODE_GAP_RUNG):
        # None, not an explicit "unknown" string: it is the value summarize()
        # already produces when no cluster-wide mode can be claimed, and it
        # round-trips through the collector as "unknown", which the consumer
        # normalizes away and then grades with the plain running verdict. That
        # is the more severe path, because it drops the NIC-mode softening that
        # would otherwise report a latent exposure the fleet was never read for.
        summary["mode"] = None
    prior = str(summary.get("reason") or "").strip().rstrip(";")
    note = (
        f"the per-node scan did not reach every host ({gap}), so no absence and no "
        "clean controller version can be claimed for the cluster"
    )
    summary["reason"] = f"{prior}; {note}" if prior else note

    # The isolation verdict grades not_applicable off scanComplete plus an
    # absent BlueField, so the same coverage gap has to reach it. A host that
    # already proves the DPU is reachable keeps its finding: that one is true
    # whatever the unvisited hosts look like.
    evidence = dict(summary.get("isolationEvidence") or {})
    if gap_can_weaken(
        _isolation_proof_rung(evidence),
        ladder=ISOLATION_LADDER,
        gap_rung=ISOLATION_GAP_RUNG,
    ):
        # scanComplete False IS this ladder's gap rung: it is what the consumer
        # reads to return unknown.
        evidence["scanComplete"] = False
        evidence["scanError"] = f"the per-node scan did not reach every host ({gap})"
        summary["isolationEvidence"] = evidence

    # SNAP-4 is per DPU too, so the same gap withdraws its clean claims. The
    # readings in `observed` stay, so a below-minimum DPU is still a finding.
    snap4 = dict(summary.get("snap4") or {})
    if snap4 and gap_can_weaken(snap4.get("state"), ladder=SNAP4_LADDER, gap_rung=SNAP4_GAP_RUNG):
        snap4["state"] = SNAP4_GAP_RUNG
        prior_snap = str(snap4.get("reason") or "").strip().rstrip(";")
        snap_note = f"the per-node scan did not reach every host ({gap})"
        snap4["reason"] = f"{prior_snap}; {snap_note}" if prior_snap else snap_note
        summary["snap4"] = snap4
    return summary


# The DPU host-isolation criterion, most severe first.
#
# ISO_SCAN_GAP and ISO_POSTURE_GAP both grade unknown, so their relative order
# does not move a verdict; the scan gap is first because it is the more
# fundamental one. ISO_POSTURE_GAP is separate from ISO_HARDENED so a host
# whose posture could not be read is not represented by a hardened peer, which
# is the same asymmetry as a gap against a clean host one rung up.
ISO_REACHABLE = "reachable"
ISO_SCAN_GAP = "scan-gap"
ISO_POSTURE_GAP = "posture-gap"
ISO_HARDENED = "hardened"
ISO_ABSENT = "absent"

ISOLATION_LADDER = (
    ISO_REACHABLE,
    ISO_SCAN_GAP,
    ISO_POSTURE_GAP,
    ISO_HARDENED,
    ISO_ABSENT,
)
ISOLATION_GAP_RUNG = ISO_SCAN_GAP


def _isolation_reachable(record: dict[str, Any]) -> bool:
    """Host-side evidence that the DPU control plane is reachable.

    Read from the host filesystem and from mlxconfig, so it does not depend on
    the PCI scan completing and nothing another host does can contradict it.
    """
    rshim = record.get("rshimHostAccess") or {}
    return bool(
        rshim.get("rshimDeviceNode")
        or rshim.get("tmfifoNet0")
        or rshim.get("rshimRestricted") is False
    )


def _isolation_path_reachable(record: dict[str, Any]) -> bool:
    """Reachability the PCI scan cannot affect: the two host filesystem paths.

    ``collect_rshim`` stats /dev/rshim0 and /sys/class/net/tmfifo_net0 and never
    runs lspci, so these two stay true on a host with no lspci. INTERNAL_CPU_RSHIM
    is deliberately excluded: it comes from mlxconfig reading the device the scan
    finds, so it cannot be trusted ahead of the scan. This is exactly the split
    ``dpu_host_isolation_verdict`` makes.
    """
    rshim = record.get("rshimHostAccess") or {}
    return bool(rshim.get("rshimDeviceNode") or rshim.get("tmfifoNet0"))


def _isolation_rung(record: dict[str, Any]) -> str:
    """Which rung of the isolation ladder one host sits on, for selection.

    Selection has to agree with the consumer about what produces a fail,
    otherwise this fan-out re-introduces one layer up the erasure the consumer
    just fixed. ``dpu_host_isolation_verdict`` grades a record `fail` on the two
    filesystem paths alone, before its scan gate, so such a record is
    ISO_REACHABLE here even with no completed scan. Filing it on ISO_SCAN_GAP
    put it on the same rung as a host that proved nothing, and another host
    could then be selected in its place.

    A reachability that rests on INTERNAL_CPU_RSHIM still needs the scan, for
    the same reason the consumer keeps it behind the gate.
    """
    assessed = bool(record.get("scanComplete")) and record.get("bluefield3Present") is not None
    if _isolation_path_reachable(record):
        return ISO_REACHABLE
    if assessed and record.get("bluefield3Present") and _isolation_reachable(record):
        return ISO_REACHABLE
    if not assessed:
        return ISO_SCAN_GAP
    if not record.get("bluefield3Present"):
        return ISO_ABSENT
    restricted = (record.get("rshimHostAccess") or {}).get("rshimRestricted")
    return ISO_HARDENED if restricted is True else ISO_POSTURE_GAP


def _isolation_proof_rung(record: dict[str, Any]) -> str:
    """Which rung a record's own RShim evidence establishes, ignoring the scan.

    The coverage clamp asks a narrower question than selection does. Selection
    asks which host produces the strongest verdict, which needs a completed
    scan. The clamp asks whether this record already carries proof that a gap
    elsewhere cannot add to, and reachability is exactly that proof: it does
    not stop being proof because a different part of the same scan failed. A
    record whose RShim evidence shows no reachability is, for this question, an
    unread posture.
    """
    return ISO_REACHABLE if _isolation_reachable(record) else ISO_POSTURE_GAP


def _isolation_platform_mode(records: list[dict[str, Any]]) -> str:
    unrestricted = [
        record
        for record in records
        if (record.get("rshimHostAccess") or {}).get("rshimRestricted") is False
        or _isolation_path_reachable(record)
    ]
    if not unrestricted:
        return "unknown"
    modes = {str(record.get("mode") or "unknown").lower() for record in unrestricted}
    return "nic" if modes == {"nic"} else ("dpu" if "dpu" in modes else "unknown")


def isolation_evidence(records: list[dict[str, Any]]) -> dict[str, Any]:
    """The one host record the DPU host-isolation verdict is graded from.

    A host that still carries the RShim path proves the cluster is not in
    zero-trust mode, and that proof is not weakened by a host nobody could
    read. See ``_isolation_severity`` for the ladder. ``unassessedHosts`` names
    the hosts that could not be assessed, so a fail selected here still records
    that the fleet was only partly covered.
    """
    chosen = most_severe(
        records,
        ladder=ISOLATION_LADDER,
        rung_of=_isolation_rung,
        tiebreak=lambda record: str(record.get("host") or ""),
    )
    return {
        "host": chosen.get("host"),
        "scanComplete": chosen.get("scanComplete"),
        "scanError": chosen.get("scanError"),
        "bluefield3Present": chosen.get("bluefield3Present"),
        "modeError": chosen.get("modeError"),
        "rshimHostAccess": chosen.get("rshimHostAccess") or {},
        # NIC mode is host-trusted by design and NVIDIA does not support the
        # zero-trust (mlxprivhost restricted) profile there, so the verdict
        # grades an unrestricted RShim differently in NIC mode. It is "nic" only
        # when every host whose RShim is unrestricted read NIC mode; one host in
        # DPU mode, or one whose mode is unread, keeps the DPU-mode grade.
        "platformMode": _isolation_platform_mode(records),
        "unassessedHosts": sorted(
            str(record.get("host") or "")
            for record in records
            if _isolation_rung(record) in (ISO_SCAN_GAP, ISO_POSTURE_GAP)
        ),
    }


# ---------------------------------------------------------------------------
# Fan-out orchestration
# ---------------------------------------------------------------------------


def slurm_records(
    *,
    env: dict[str, str] = os.environ,
    runner: Runner = subprocess.run,
) -> tuple[list[dict[str, Any]], list[str]]:
    if not env.get("SLURM_JOB_ID"):
        return [], ["SLURM_JOB_ID is not set; no compute node was checked for virtio-net"]
    command = load_fanout().slurm_python_command(
        node_count=env.get("SLURM_NNODES") or "1",
        worker_args=["--collect-host"],
    )
    try:
        proc = runner(
            command,
            input=Path(__file__).read_text(),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=SLURM_TIMEOUT_S,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return [], [f"srun virtio-net check failed; no compute node was checked: {exc}"]
    records = load_fanout().parse_json_lines(proc.stdout, require_host=True)
    if not records:
        return [], [
            f"srun virtio-net check returned no host JSON (exit {proc.returncode}); no compute node was checked"
        ]
    # A partial fan-out is the dangerous middle case: srun returns the hosts
    # that answered and says nothing about the ones that did not, so the rollup
    # would read as a complete cluster answer built from a subset. Compare the
    # host records against the allocation to catch it.
    errors: list[str] = []
    hosts = {str(record.get("host") or "") for record in records}
    try:
        wanted = int(str(env.get("SLURM_NNODES") or len(hosts)))
    except (TypeError, ValueError):
        wanted = len(hosts)
    if len(hosts) < wanted:
        errors.append(
            f"srun virtio-net check returned {len(hosts)} of {wanted} host records"
        )
    if proc.returncode != 0:
        errors.append(
            f"srun virtio-net check exited {proc.returncode}: {proc.stderr.strip()}"
        )
    return records, errors


# The driver daemonset image has no python3, so the per-node worker is POSIX sh
# emitting tagged lines that this orchestrator parses. It reads only; it never
# runs mlxprivhost and never writes to the RShim console.
K8S_COLLECTOR_SH = r'''
scan_root="${CLUSTERMAX_AUDIT_ROOT:-}"
scan=""
scan_rc=1
if command -v lspci >/dev/null 2>&1; then
  scan=$(lspci -Dnn 2>/dev/null)
  scan_rc=$?
fi
if [ "$scan_rc" -ne 0 ] || [ -z "$scan" ]; then
  # The GPU Operator driver image need not contain pciutils. PCI sysfs is
  # supplied by the running host kernel and does not require installing tools
  # in a provider container or changing host packages.
  scan_rc=0
  scan=""
  count=0
  for dev in "$scan_root"/sys/bus/pci/devices/*; do
    [ -d "$dev" ] || continue
    vendor=$(cat "$dev/vendor" 2>/dev/null) || { scan_rc=1; continue; }
    device=$(cat "$dev/device" 2>/dev/null) || { scan_rc=1; continue; }
    class=$(cat "$dev/class" 2>/dev/null) || { scan_rc=1; continue; }
    vendor=${vendor#0x}; device=${device#0x}; class=${class#0x}
    class=$(printf '%s' "$class" | cut -c1-4)
    case "$vendor:$device:$class" in *[!0-9a-fA-F:]*|::*)
      scan_rc=1; continue ;;
    esac
    scan="${scan}
${dev##*/} $class: $vendor:$device"
    count=$((count + 1))
  done
  [ "$count" -gt 0 ] || scan_rc=1
fi
if [ -n "$scan" ]; then
  echo @@LSPCI_BEGIN@@
  printf '%s\n' "$scan"
  echo @@LSPCI_END@@
fi
[ "$scan_rc" -eq 0 ] || printf '@@SCAN_ERROR@@\t%s\n' "PCI inventory unavailable or incomplete (lspci and sysfs)"
slot=""
physical_slots=""
for dev in "$scan_root"/sys/bus/pci/devices/*; do
  [ -d "$dev" ] || continue
  vendor=$(cat "$dev/vendor" 2>/dev/null)
  device=$(cat "$dev/device" 2>/dev/null)
  case "$vendor:$device" in
    0x15b3:0xa2dc|0x15b3:0xa2d9)
      bdf=${dev##*/}
      [ -n "$slot" ] || slot=$bdf
      physical_slots="${physical_slots}
${bdf%.*}"
      ;;
  esac
done
slot_count=$(printf '%s\n' "$physical_slots" | sed '/^$/d' | sort -u | wc -l)
if [ "$slot_count" -gt 1 ]; then
  printf '@@MODE_ERROR@@\t%s\n' "Multiple BlueField-3 PCI devices require per-device mode evidence"
elif [ -n "$slot" ] && command -v mlxconfig >/dev/null 2>&1; then
  echo @@MLXCONFIG_BEGIN@@
  mode_out=$(mlxconfig -e -d "$slot" q INTERNAL_CPU_MODEL INTERNAL_CPU_OFFLOAD_ENGINE INTERNAL_CPU_RSHIM 2>&1)
  case "$mode_out" in
    *"Unknown Parameter"*|*"support INTERNAL_CPU"*) mode_out=$(mlxconfig -e -d "$slot" q 2>&1) ;;
  esac
  printf '%s\n' "$mode_out"
  echo @@MLXCONFIG_END@@
elif [ -n "$slot" ]; then
  printf '@@MODE_ERROR@@\t%s\n' "mlxconfig is not installed"
fi
[ -e "$scan_root/dev/rshim0" ] && printf '@@RSHIM@@\t%s\n' "device"
[ -e "$scan_root/sys/class/net/tmfifo_net0" ] && printf '@@RSHIM@@\t%s\n' "tmfifo"
if command -v virtnet >/dev/null 2>&1; then
  echo @@VIRTNET_BEGIN@@
  virtnet version 2>/dev/null
  echo @@VIRTNET_END@@
fi
'''


def parse_k8s_collector(text: str) -> dict[str, Any]:
    sections: dict[str, list[str]] = {"lspci": [], "mlxconfig": [], "virtnet": []}
    current: str | None = None
    scan_error: str | None = None
    mode_error: str | None = None
    rshim_flags: set[str] = set()
    begins = {
        "@@LSPCI_BEGIN@@": "lspci",
        "@@MLXCONFIG_BEGIN@@": "mlxconfig",
        "@@VIRTNET_BEGIN@@": "virtnet",
    }
    ends = {"@@LSPCI_END@@", "@@MLXCONFIG_END@@", "@@VIRTNET_END@@"}
    for line in text.splitlines():
        if line in begins:
            current = begins[line]
            continue
        if line in ends:
            current = None
            continue
        if current:
            sections[current].append(line)
            continue
        if line.startswith("@@SCAN_ERROR@@\t"):
            scan_error = line.split("\t", 1)[1]
        elif line.startswith("@@MODE_ERROR@@\t"):
            mode_error = line.split("\t", 1)[1]
        elif line.startswith("@@RSHIM@@\t"):
            rshim_flags.add(line.split("\t", 1)[1])
    return {
        "lspci": "\n".join(sections["lspci"]),
        "mlxconfig": "\n".join(sections["mlxconfig"]),
        "virtnet": "\n".join(sections["virtnet"]),
        "scanError": scan_error,
        "modeError": mode_error,
        "rshim": rshim_flags,
    }


def record_from_k8s(node: str, parsed: dict[str, Any]) -> dict[str, Any]:
    # Same asymmetry as the local path: a BlueField named in a partial listing
    # is present, an empty or failed listing is an unread bus and never an
    # absent DPU.
    scan = pci_scan_result(parsed["lspci"], parsed["scanError"])
    scan_complete = scan["scanComplete"]
    devices = scan["devices"]
    virtio_count = scan["virtioPciDevices"]
    mode_values = parse_mlxconfig(parsed["mlxconfig"])
    offload = mode_values.get("INTERNAL_CPU_OFFLOAD_ENGINE")
    mode = {"0": "dpu", "1": "nic"}.get(offload or "", "unknown")
    mode_error = parsed["modeError"]
    if devices and mode == "unknown" and not mode_error:
        mode_error = "mlxconfig returned no mode parameters (it usually needs root)"
    rshim = {
        "rshimDeviceNode": "device" in parsed["rshim"],
        "tmfifoNet0": "tmfifo" in parsed["rshim"],
        "internalCpuRshim": mode_values.get("INTERNAL_CPU_RSHIM", "unknown"),
        "rshimRestricted": {"0": False, "1": True}.get(mode_values.get("INTERNAL_CPU_RSHIM", ""), None),
        "dpuReachedFromHost": None,
    }
    version = parse_virtnet_version(parsed["virtnet"])
    if mode_error and "per-device mode evidence" in mode_error:
        # One host-level version cannot certify every physical DPU.
        mode = "unknown"
        version = None
        mode_values = {}
        rshim["internalCpuRshim"] = "unknown"
        rshim["rshimRestricted"] = None
    record: dict[str, Any] = {
        "host": node,
        "scanComplete": scan_complete,
        "scanError": scan["scanError"],
        "bluefield3Present": bool(devices) if scan_complete else None,
        "bluefieldDevices": devices,
        "virtioPciDevices": virtio_count,
        "mode": mode,
        "modeSource": "mlxconfig" if mode_values else None,
        # The driver daemonset pod runs privileged as root, so the k8s worker
        # already holds the rights the local arm has to escalate for.
        "modeEscalation": ESCALATION_ROOT,
        "modeParameters": mode_values,
        "modeValueScope": "current" if mode_values else "unknown",
        "modeError": mode_error,
        "rshimHostAccess": rshim,
        "version": version,
        "versionSource": "virtnet-version" if version else None,
        # The pod collector runs `virtnet version` only, never `virtnet -v`.
        "cliVersion": None,
        "line": detect_line([parsed["virtnet"]]) if version else None,
        "lineEvidence": [parsed["virtnet"]] if version else [],
    }
    record["state"], record["reason"] = decide(record)
    # The driver pod reads the host, not the DPU, so SNAP-4 stays unread here.
    record["snap4"] = decide_snap4(
        record,
        {"attempted": False, "reason": "the Kubernetes driver-pod read does not reach the DPU"},
    )
    return record


def kubectl(args: list[str], *, runner: Runner, timeout: int = KUBECTL_TIMEOUT_S) -> subprocess.CompletedProcess:
    return runner(["kubectl", *args], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=timeout)


def k8s_namespace(*, env: dict[str, str], runner: Runner) -> str | None:
    override = env.get("CLUSTERMAX_GPU_OPERATOR_NAMESPACE")
    if override:
        return override
    for namespace in GPU_OPERATOR_NAMESPACES:
        try:
            proc = kubectl(["get", "namespace", namespace], runner=runner, timeout=20)
        except (OSError, subprocess.TimeoutExpired):
            continue
        if proc.returncode == 0:
            return namespace
    try:
        proc = kubectl(["get", "namespaces", "-o", "json"], runner=runner, timeout=30)
        namespaces = json.loads(proc.stdout) if proc.returncode == 0 else {"items": []}
    except (OSError, subprocess.TimeoutExpired, json.JSONDecodeError):
        namespaces = {"items": []}
    matches = sorted(
        item.get("metadata", {}).get("name", "")
        for item in namespaces.get("items", [])
        if re.search(r"gpu-operator|nvidia-gpu", item.get("metadata", {}).get("name", ""), re.I)
    )
    if matches:
        return matches[0]
    return None


def k8s_driver_pod(namespace: str, node: str, *, runner: Runner) -> dict[str, Any] | None:
    try:
        proc = kubectl(
            ["get", "pods", "-n", namespace, "--field-selector", f"spec.nodeName={node}", "-o", "json"],
            runner=runner,
            timeout=45,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0:
        return None
    try:
        pods = json.loads(proc.stdout)
    except json.JSONDecodeError:
        return None
    candidates: list[tuple[int, str, str | None, bool]] = []
    for item in pods.get("items", []):
        name = item.get("metadata", {}).get("name", "")
        if item.get("status", {}).get("phase") != "Running":
            continue
        volumes = {
            volume.get("name")
            for volume in item.get("spec", {}).get("volumes", [])
            if volume.get("hostPath", {}).get("path") == "/"
        }
        if "nvidia-driver" in name:
            candidates.append((1, name, None, False))
        elif "nvidia-device-plugin" in name:
            for container in item.get("spec", {}).get("containers", []):
                host_root = any(
                    mount.get("name") in volumes and mount.get("mountPath") == "/host"
                    for mount in container.get("volumeMounts", [])
                )
                if host_root and container.get("securityContext", {}).get("privileged") is True:
                    # MFT and pciutils are host software. A verified privileged
                    # host-root mount is preferable to the thin driver image.
                    candidates.append((0, name, container.get("name"), True))
        elif "-device-plugin-" in name and not name.startswith("nvidia-"):
            # AMD GPU nodes can carry a BlueField-3 too. The AMD operator's
            # device plugin is the privileged system pod on those nodes.
            candidates.append((2, name, None, False))
        elif "-metrics-exporter-" in name and not name.startswith("nvidia-"):
            candidates.append((3, name, None, False))
    if not candidates:
        return None
    _, name, container, host_root = min(candidates)
    return {"name": name, "container": container, "hostRoot": host_root}


def run_k8s_node_check(namespace: str, node: str, *, runner: Runner) -> tuple[dict[str, Any] | None, str | None]:
    access = k8s_driver_pod(namespace, node, runner=runner)
    if not access:
        return None, f"{node}: no running privileged GPU system pod for the virtio-net check"
    exec_args = ["exec", "-i", "-n", namespace, access["name"]]
    if access["container"]:
        exec_args.extend(["-c", access["container"]])
    exec_args.extend(["--", "sh", "-c", K8S_COLLECTOR_SH])
    if access["hostRoot"]:
        exec_args[-4:] = ["--", "chroot", "/host", "sh", "-c", K8S_COLLECTOR_SH]
    try:
        proc = kubectl(
            exec_args,
            runner=runner,
            timeout=KUBECTL_TIMEOUT_S,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return None, f"{node}: virtio-net check exec failed: {exc}"
    if proc.returncode != 0:
        return None, f"{node}: virtio-net check exec failed: {proc.stderr.strip()}"
    record = record_from_k8s(node, parse_k8s_collector(proc.stdout))
    record["probeSource"] = "host-root" if access["hostRoot"] else "gpu-operator-container"
    return record, None


def k8s_records(
    *,
    env: dict[str, str] = os.environ,
    runner: Runner = subprocess.run,
) -> tuple[list[dict[str, Any]], list[str]]:
    fanout = load_fanout()
    nodes_json, error = fanout.k8s_nodes_json(lambda args: kubectl(args, runner=runner, timeout=45))
    if nodes_json is None:
        return [], [error]
    nodes = fanout.k8s_gpu_nodes(nodes_json)
    if not nodes:
        return [], ["no Kubernetes nodes advertise nvidia.com/gpu or amd.com/gpu capacity"]
    namespace = k8s_namespace(env=env, runner=runner)
    if not namespace:
        return [], ["no supported GPU Operator namespace found; cannot reach a system pod for the virtio-net check"]
    per_node = lambda node: run_k8s_node_check(namespace, node["name"], runner=runner)  # noqa: E731
    return fanout.fan_out_k8s(per_node, nodes=nodes, max_nodes=fanout.k8s_max_host_checks(env, len(nodes)))


def build_check_payload(
    *,
    harness: str,
    env: dict[str, str] = os.environ,
    runner: Runner = subprocess.run,
) -> dict[str, Any]:
    if harness == "slurm":
        records, errors = slurm_records(env=env, runner=runner)
    elif harness == "k8s":
        records, errors = k8s_records(env=env, runner=runner)
    else:
        records, errors = [gather(env=env, runner=runner)], []

    summary = apply_coverage_gap(summarize(records), errors)
    if summary["state"] in (STATE_UNKNOWN, STATE_INCOMPLETE):
        errors.append(f"virtio-net controller state is {summary['state']}: {summary['reason']}")
    for error in errors:
        print(f"  WARNING: virtio_net_bluefield: {error}", file=sys.stderr)
    return {
        "virtio_net_bluefield": {
            "hosts": {str(record.get("host") or f"host-{index}"): record for index, record in enumerate(records)},
            "summary": summary,
        }
    }


# ---------------------------------------------------------------------------
# Collector interface
# ---------------------------------------------------------------------------

# What the collectors pass to security_version_audit.py --virtio-net.
#
# "not-installed" belongs to exactly one state: a completed scan that found no
# BlueField at all, which the evaluator pairs with mode "absent" and grades
# not_applicable. NIC mode is NOT that state. The card and its firmware are
# present, so it reports "unknown" and lets mode "nic" carry the latent-exposure
# verdict. Everything unresolved also reports "unknown", so a check that could
# not run can never be graded as a pass or silently dismissed.
COLLECTOR_VALUES = {
    STATE_NOT_APPLICABLE: "not-installed",
    STATE_NOT_RUNNING: "unknown",
    STATE_UNKNOWN: "unknown",
    STATE_INCOMPLETE: "unknown",
}


def collector_summary(payload: dict[str, Any]) -> dict[str, Any]:
    """Flatten the rollup into the arguments security_version_audit.py takes.

    Two independent readings come out of here and they answer different
    questions.

    ``virtioNet`` / ``virtioNetLine`` / ``virtioNetMode`` are the CLUSTER
    answer. A version fills ``virtioNet`` only when the rollup cleared, so one
    unresolved node correctly stops the cluster being graded as a pass.

    ``virtioNetWorstObserved*`` / ``virtioNetObservedJson`` are the HOST
    answer: what a machine was actually seen running, whatever happened
    elsewhere. They are populated whenever any host read a version, including
    when the rollup state is ``unknown`` or ``incomplete``.

    The consumer must treat the worst-observed reading as escalate-only. A
    below-minimum reading has to produce a fail even under partial coverage, with
    the coverage gap named in the detail. A reading that passes must never
    clear an ``unknown`` or ``incomplete`` rollup, because the hosts that did
    not answer are exactly the ones it says nothing about.

    ``virtioNetWorstObserved`` is empty when the observed readings are not
    mutually comparable (mixed release lines, or the retired 1.x scheme mixed
    with the calendar scheme). ``virtioNetObservedJson`` always carries every
    distinct reading, so the consumer grades each and takes the worst verdict
    rather than having an ordering invented for it here.
    """
    summary = (payload.get("virtio_net_bluefield") or {}).get("summary") or {}
    state = str(summary.get("state") or STATE_INCOMPLETE)
    version = summary.get("version") if state == STATE_VERSION else None
    worst = summary.get("worstObserved") or {}
    observed = summary.get("observedControllers") or []
    return {
        "virtioNet": version or COLLECTOR_VALUES.get(state, "unknown"),
        "virtioNetLine": summary.get("line"),
        "virtioNetMode": summary.get("mode") or "unknown",
        "virtioNetSource": summary.get("versionSource"),
        "virtioNetReason": summary.get("reason") or "",
        "virtioNetWorstObserved": worst.get("version") or "",
        "virtioNetWorstObservedLine": worst.get("line"),
        "virtioNetWorstObservedMode": worst.get("mode") or "unknown",
        "virtioNetWorstObservedHost": worst.get("host") or "",
        "virtioNetObservedJson": json.dumps(observed, sort_keys=True),
        "dpuIsolationJson": json.dumps(summary.get("isolationEvidence") or {}, sort_keys=True),
        "snap4Json": json.dumps(summary.get("snap4") or {}, sort_keys=True),
        "state": state,
        "reason": summary.get("reason") or "",
    }


def load_or_build_payload(
    *, harness: str, env: dict[str, str] = os.environ
) -> dict[str, Any]:
    """Reuse this run's full fleet result across collector and final checks."""
    cache_value = str(env.get(CHECK_CACHE_ENV) or "").strip()
    cache_path = Path(cache_value) if cache_value else None
    if cache_path is not None:
        try:
            cached = json.loads(cache_path.read_text())
            if isinstance(cached, dict) and isinstance(
                cached.get("virtio_net_bluefield"), dict
            ):
                return cached
        except (OSError, json.JSONDecodeError):
            pass

    payload = build_check_payload(harness=harness, env=env)
    if cache_path is not None:
        try:
            cache_path.write_text(json.dumps(payload, sort_keys=True))
        except OSError:
            # The cache is only a runtime optimization. Collection remains
            # authoritative when the temporary directory cannot be written.
            pass
    return payload


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="BlueField VIRTIO-Net controller check")
    parser.add_argument("--collect-host", action="store_true", help="emit one host record instead of the aggregate")
    parser.add_argument(
        "--summary",
        action="store_true",
        help="emit only the collector-facing rollup (virtioNet / virtioNetLine)",
    )
    parser.add_argument(
        "--harness",
        default=os.environ.get("CLUSTERMAX_AUDIT_HARNESS") or os.environ.get("CLUSTERMAX_HARNESS") or "",
    )
    args = parser.parse_args(argv)

    if args.collect_host:
        print(json.dumps(gather(), sort_keys=True))
        return 0

    payload = load_or_build_payload(harness=args.harness)
    if args.summary:
        print(json.dumps(collector_summary(payload), sort_keys=True))
        return 0
    print(json.dumps(payload, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
