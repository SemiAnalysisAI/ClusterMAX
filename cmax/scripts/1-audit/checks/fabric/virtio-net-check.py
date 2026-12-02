#!/usr/bin/env python3
"""BlueField-3 VIRTIO-Net controller, SNAP-4, and RShim host-isolation check (CVE-2026-65094).

Emits {"virtio_net_bluefield": {"hosts": {...}, "summary": {...}}} to stdout and
self-dispatches across slurm, k8s, or standalone harnesses.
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
TOOL_TIMEOUT_S = 15
MLXCONFIG_FULL_TIMEOUT_S = 60  # Fallback full dump when firmware rejects a named parameter
SSH_TIMEOUT_S = 8  # ConnectTimeout; wall-clock cap is 2x

# Parallel srun budget: worst-case single host is 215s (lspci 15 + mlxconfig 90 + local virtnet 30
# or RShim SSH 64 + SNAP-4 16) + 60s dispatch headroom = 275s <= 300s.
SLURM_TIMEOUT_S = 300

NVIDIA_PCI_VENDOR = "15b3"
BLUEFIELD3_DEVICE_IDS = {
    "a2dc": "BlueField-3 integrated ConnectX-7",
    "a2d9": "BlueField-3 Lx integrated ConnectX-7",
}
VIRTIO_PCI_VENDOR = "1af4"

STATE_VERSION = "version"
STATE_UNKNOWN = "unknown"
STATE_NOT_RUNNING = "not_running"
STATE_NOT_APPLICABLE = "not_applicable"
STATE_INCOMPLETE = "incomplete"

# Severity ladders (most severe first): coverage gaps weaken rungs strictly below gap_rung,
# never rungs above it.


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
    """Select the record at the most severe (lowest index) rung on `ladder`."""

    def key(record: dict[str, Any]) -> tuple[int, str]:
        return (
            rung_position(rung_of(record), ladder),
            tiebreak(record) if tiebreak else "",
        )

    return min(records, key=key)


def gap_can_weaken(rung: str | None, *, ladder: tuple[str, ...], gap_rung: str) -> bool:
    """True when `rung` sits strictly below `gap_rung` on `ladder`."""
    return rung_position(rung, ladder) > rung_position(gap_rung, ladder)


def weaken_for_gap(rung: str | None, *, ladder: tuple[str, ...], gap_rung: str) -> str:
    """Clamp `rung` to `gap_rung` unless `rung` is already at least as severe."""
    if gap_can_weaken(rung, ladder=ladder, gap_rung=gap_rung):
        return gap_rung
    return str(rung)


# STATE_NOT_RUNNING outranks STATE_VERSION so one read host cannot clear an unread NIC-mode peer.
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
    return str(record.get("state") or STATE_INCOMPLETE)


# Most severe first; only "dpu" survives a coverage gap.
MODE_LADDER = ("dpu", "nic", "absent")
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
    """Return (BlueField-3 devices, virtio PCI count, total PCI lines) from `lspci -Dn`/`-Dnn`."""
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
    """True only when `/sys/bus/pci/devices` is readable and empty."""
    path = Path(env.get("CLUSTERMAX_AUDIT_ROOT", "") + "/sys/bus/pci/devices")
    try:
        return path.is_dir() and not any(path.iterdir())
    except OSError:
        return False


def pci_scan_result(
    text: str, error: str | None, *, empty_bus_confirmed: bool = False
) -> dict[str, Any]:
    """Build PCI scan evidence; positive BlueField hits always complete, while absence requires a clean non-empty or sysfs-confirmed empty bus."""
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
    """Synthesize an `lspci -Dn` listing from `/sys/bus/pci/devices` when pciutils is absent."""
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
    """Return (command_prefix, modeEscalation label) using non-interactive `sudo -n` if needed."""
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
    """Query the first BlueField-3 device with mlxconfig (unprivileged first, then `sudo -n`)."""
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


# Match explicit release-train labels only; "GA" stays case-sensitive to avoid false hits in build/host names.
_LINE_TOKEN_RES = (
    re.compile(r"(?<![A-Za-z0-9])(LTS\d{2})(?![A-Za-z0-9])", re.IGNORECASE),
    re.compile(r"(?<![A-Za-z0-9])(GA)(?![A-Za-z0-9])"),
)


def detect_line(texts: list[str]) -> str | None:
    """Return the unique release-train label across all `texts`, or None if absent or ambiguous."""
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
    """Run `virtnet version` (falling back to `virtnet -v` for cliVersion only, never firmware version)."""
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
    """Probe `virtnet list` and `/etc/mlnx-release`, always scanning accumulated evidence so contradictions hold."""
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


# SNAP-4 container version (NVIDIA bulletin a_id 5744), read-only via local DPU or RShim SSH.
SNAP4_STATE_NOT_INSTALLED = "not_installed"

# Check static kubelet manifests and running crictl containers (retrying crictl under sudo -n).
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
    """Return deduplicated per-host controller readings sorted lowest version first, independent of rollup coverage gaps."""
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
    """Return the lowest observed reading only when scheme, known line, and mode all match."""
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
    """Clamp clean cluster-wide claims when fan-out missed hosts, preserving per-host observedControllers/worstObserved."""
    if not errors:
        return summary
    gap = "; ".join(error for error in errors if error)
    summary["state"] = weaken_for_gap(
        str(summary.get("state") or ""),
        ladder=CONTROLLER_LADDER,
        gap_rung=CONTROLLER_GAP_RUNG,
    )
    if gap_can_weaken(summary.get("mode"), ladder=MODE_LADDER, gap_rung=MODE_GAP_RUNG):
        # None drops NIC-mode softening when the fleet was only partly read.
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


# DPU host-isolation ladder (most severe first); posture-gap stays above hardened so gaps outrank clean peers.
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
    """True when host filesystem or mlxconfig shows DPU RShim reachability."""
    rshim = record.get("rshimHostAccess") or {}
    return bool(
        rshim.get("rshimDeviceNode")
        or rshim.get("tmfifoNet0")
        or rshim.get("rshimRestricted") is False
    )


def _isolation_path_reachable(record: dict[str, Any]) -> bool:
    """True when host `/dev/rshim0` or `tmfifo_net0` is present (independent of PCI scan)."""
    rshim = record.get("rshimHostAccess") or {}
    return bool(rshim.get("rshimDeviceNode") or rshim.get("tmfifoNet0"))


def _isolation_rung(record: dict[str, Any]) -> str:
    """Map one host record to its isolation ladder rung (filesystem reachability bypasses scan gate)."""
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
    """Return ISO_REACHABLE if RShim reachability is already proven, else ISO_POSTURE_GAP."""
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
    """Select the deciding host record and unassessed hosts for DPU host-isolation grading."""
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
        # Only "nic" when every unrestricted host is in NIC mode (which does not support zero-trust).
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
    """Flatten the rollup into cluster-level and escalate-only per-host arguments for security_version_audit.py."""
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
