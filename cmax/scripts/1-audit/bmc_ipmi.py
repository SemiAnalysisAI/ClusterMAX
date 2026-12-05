#!/usr/bin/env python3
"""Build security.bmcIpmi records from the bmc_ipmi_probe facts of host-check.sh."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any

INTERFACE = "in-band-host-interface"
COMMANDS = ("ipmitool mc info", "ipmitool chassis status")
# Outcomes that returned no BMC data to an identity that sent the command.
DENIED = frozenset({"blocked", "error-response"})
# Worst first: one node that returned BMC data decides the fleet result.
RESULTS = ("read-allowed", "not-assessed", "blocked", "not-applicable")
NOT_TESTED = {
    "k8s": ["bmc-management-network", "ordinary-workload-pod", "other-ipmi-commands"],
    "slurm": ["bmc-management-network", "other-compute-nodes", "other-ipmi-commands"],
    "standalone": ["bmc-management-network", "other-ipmi-commands"],
}
REASONS = {
    "ipmitool-not-installed": "ipmitool is not installed, so no IPMI command was sent",
    "no-passwordless-sudo": "passwordless sudo is not available",
    "no-ipmi-device-node": "no IPMI device node exists, so no IPMI command reached the BMC",
    "no-ipmi-device-in-guest": "no IPMI device node is visible in this virtual machine or container",
    "command-timeout": "an ipmitool command got no reply in 5 seconds",
    "unrecognized-command-error": "ipmitool returned an error that the audit does not recognize",
}
_OUTCOME_NOTES = {
    "allowed": "BMC data returned",
    "error-response": "BMC returned 0xff and no data",
    "no-device": "ipmitool found no IPMI device node",
    "timeout": "no reply in 5 seconds",
    "unknown": "unrecognized ipmitool error",
}
_NOT_TESTED_LABELS = {
    "bmc-management-network": "BMC management network (IPMI over LAN, Redfish)",
    "ordinary-workload-pod": "ordinary workload pods",
    "other-compute-nodes": "other compute nodes",
    "other-ipmi-commands": "other IPMI commands",
}
FLEET_IDENTITY = "root in a privileged host-root pod"


def parse_facts(text: str) -> dict[str, str]:
    facts = {}
    for line in text.splitlines():
        key, separator, value = line.partition("=")
        if separator and key.startswith("WORKER_"):
            facts.setdefault(key, value.strip())
    return facts


def unchecked(node: str | None, error: str) -> dict[str, Any]:
    """Record a host that returned no probe evidence."""
    record: dict[str, Any] = {"node": node} if node else {}
    record.update(
        checked=False, result="not-assessed", interface=INTERFACE, devicePresent="unknown",
        ipmitoolInstalled="unknown", ipmitoolPath="unknown", mcInfoAccess="unknown",
        chassisStatusAccess="unknown", exposed="unknown", error=error,
    )
    return record


def _devices(raw: str) -> list[dict[str, Any]]:
    devices = []
    for entry in raw.split(";"):
        fields = entry.split(",")
        if len(fields) == 5:
            path, owner, group, mode, kind = fields
            devices.append({
                "path": path, "owner": owner, "group": group,
                "mode": mode.zfill(4) if mode.isdigit() else mode,
                "characterDevice": kind == "char",
            })
    return devices


def _identity(access_path: str, uid: Any, user: str) -> str:
    if access_path == "sudo":
        return "root through sudo -n"
    name = f"{user} (uid {uid})"
    if access_path == "privileged-host-root-pod":
        return f"{name} in a privileged host-root pod"
    return f"audit user {name}"


def _probe(
    access_path: str, uid: Any, user: str, prefix: str, outcomes: list[str], reason: str,
) -> dict[str, Any]:
    commands = []
    for command, outcome in zip(COMMANDS, outcomes):
        entry = {"command": prefix + command, "outcome": outcome}
        if outcome == "not-run":
            entry["reason"] = reason
        commands.append(entry)
    if "allowed" in outcomes:
        result = "read-allowed"
    elif all(outcome == "not-run" for outcome in outcomes):
        result = "not-run"
    elif all(outcome in DENIED for outcome in outcomes):
        result = "blocked"
    else:
        result = "inconclusive"
    probe = {
        "identity": _identity(access_path, uid, user), "accessPath": access_path,
        "uid": uid, "user": user, "result": result, "commands": commands,
    }
    if result == "not-run":
        probe["detail"] = REASONS.get(reason, reason)
    return probe


def record(facts: dict[str, str], harness: str, node: str | None = None) -> dict[str, Any]:
    """Build one host record. A Kubernetes record goes into fleet()."""
    if "WORKER_IPMI_MC_INFO" not in facts:
        return unchecked(node, "the BMC and IPMI probe returned no evidence")
    tool = facts.get("WORKER_IPMITOOL_PATH", "").strip()
    uid_text = facts.get("WORKER_IPMI_PROBE_UID", "")
    uid: Any = int(uid_text) if uid_text.isdigit() else "unknown"
    devices = _devices(facts.get("WORKER_IPMI_DEVICES", ""))
    device_present = any(device["characterDevice"] for device in devices)
    guest = facts.get("WORKER_VIRT_GUEST", "unknown")
    if facts.get("WORKER_IPMI_CONTAINER") == "true":
        target = "container"
    else:
        target = {"true": "virtual-machine", "false": "bare-metal"}.get(guest, "unknown")

    missing_tool = "" if tool else "ipmitool-not-installed"
    mc = facts["WORKER_IPMI_MC_INFO"]
    chassis = facts.get("WORKER_IPMI_CHASSIS_STATUS", "unknown")
    probes = [_probe(
        "privileged-host-root-pod" if harness == "k8s" else "audit-user",
        uid, facts.get("WORKER_IPMI_PROBE_USER", "unknown"), "", [mc, chassis], missing_tool,
    )]
    sudo = facts.get("WORKER_IPMI_SUDO", "not-needed")
    if sudo != "not-needed":
        probes.append(_probe(
            "sudo", 0, "root", "sudo -n ",
            [facts.get("WORKER_IPMI_SUDO_MC_INFO", "unknown"),
             facts.get("WORKER_IPMI_SUDO_CHASSIS_STATUS", "unknown")],
            missing_tool or "no-passwordless-sudo",
        ))

    outcomes = [command["outcome"] for probe in probes for command in probe["commands"]]
    ran = [probe["result"] for probe in probes if probe["result"] != "not-run"]
    reason = ""
    if "allowed" in outcomes:
        result = "read-allowed"
    elif target in {"virtual-machine", "container"} and not device_present:
        result, reason = "not-applicable", "no-ipmi-device-in-guest"
    elif ran and all(item == "blocked" for item in ran):
        result = "blocked"
    else:
        result = "not-assessed"
        if missing_tool:
            reason = missing_tool
        elif "no-device" in outcomes:
            reason = "no-ipmi-device-node"
        elif "timeout" in outcomes:
            reason = "command-timeout"
        else:
            reason = "unrecognized-command-error"

    host: dict[str, Any] = {"node": node} if node else {}
    host.update(
        checked=result != "not-assessed",
        result=result,
        interface=INTERFACE,
        target=target,
        devicePresent=device_present,
        devices=devices,
        ipmitoolInstalled=bool(tool),
        ipmitoolPath=tool or "none",
        probes=probes,
        mcInfoAccess=mc if tool else "not-installed",
        chassisStatusAccess=chassis if tool else "not-installed",
        userAccess=facts.get("WORKER_IPMI_USER_ACCESS", "unknown"),
        sudoAccess=facts.get("WORKER_IPMI_SUDO_ACCESS", "unknown"),
        assessmentScope="local-read-commands",
        errorResponseIsAccessDenial=False,
        exposed=True if result == "read-allowed" else "unknown" if result == "not-assessed" else False,
    )
    if reason:
        host.update(reason=reason, detail=REASONS[reason])
    if harness != "k8s":
        host["notTested"] = NOT_TESTED[harness]
    return host


def host_result(host: dict[str, Any]) -> str:
    """Return the result of a host record; older records carry only checked and exposed."""
    result = host.get("result")
    if result in RESULTS:
        return result
    if host.get("exposed") is True:
        return "read-allowed"
    return "blocked" if host.get("checked") is True else "not-assessed"


def fleet(hosts: list[Any]) -> dict[str, Any]:
    """Aggregate the Kubernetes worker records."""
    hosts = [host for host in hosts if isinstance(host, dict)]
    nodes = {result: [host.get("node") for host in hosts if host_result(host) == result]
             for result in RESULTS}
    checked = len(hosts) - len(nodes["not-assessed"])
    return {
        "exposed": bool(nodes["read-allowed"]),
        "result": next((result for result in RESULTS if nodes[result]), "not-assessed"),
        "accessMode": "administrative-privileged-host-root-pod",
        "accessPath": "privileged-host-root-pod",
        "interface": INTERFACE,
        "commands": list(COMMANDS),
        "scope": (
            "Root in a privileged pod that mounts the worker host root ran the two commands "
            "over the in-band host interface. An ordinary workload pod and the BMC "
            "management network were not tested."
        ),
        "ordinaryPodExposureTested": False,
        "notTested": NOT_TESTED["k8s"],
        "nodesTotal": len(hosts),
        "nodesChecked": checked,
        "nodeCoverageComplete": bool(hosts) and checked == len(hosts),
        "exposedNodes": nodes["read-allowed"],
        "blockedNodes": nodes["blocked"],
        "notApplicableNodes": nodes["not-applicable"],
        "unassessedNodes": nodes["not-assessed"],
        "hosts": hosts,
    }


def intro(who: str, not_tested: list[str]) -> str:
    """State the commands, the identity, the interface, and the limits of the check."""
    labels = ", ".join(_NOT_TESTED_LABELS[code] for code in not_tested)
    return (
        "In-band host interface (/dev/ipmi0): ipmitool mc info and ipmitool chassis status, "
        f"as {who}. Not tested: {labels}."
    )


def _device_text(host: dict[str, Any]) -> str:
    devices = host.get("devices") or []
    return ", ".join(
        f"{device['path']} ({device['owner']}:{device['group']} {device['mode']})" for device in devices
    ) or "none"


def _outcome_text(outcome: str) -> str:
    note = _OUTCOME_NOTES.get(outcome)
    return f"{outcome} ({note})" if note else outcome


def _level(outcome: str) -> str:
    if outcome == "allowed":
        return "error"
    return "info" if outcome in DENIED else "warn"


def host_lines(host: dict[str, Any]) -> list[tuple[str, str]]:
    """Console lines for one host: every identity, command, and outcome."""
    if "probes" not in host:
        return [("warn", f"Not assessed: {host.get('error', 'no evidence')}")]
    where = "the sampled compute node" if "other-compute-nodes" in host["notTested"] else "this host"
    who = " and ".join(probe["identity"] for probe in host["probes"])
    lines = [
        ("detail", intro(f"{who} on {where}", host["notTested"])),
        ("detail", f"IPMI device nodes: {_device_text(host)}"),
    ]
    for probe in host["probes"]:
        who = probe["identity"]
        if probe["result"] == "not-run":
            lines.append(("detail", f"{who}: not run ({probe['detail']})"))
            continue
        for command in probe["commands"]:
            outcome = command["outcome"]
            lines.append((_level(outcome), f"{who}: {command['command']}: {_outcome_text(outcome)}"))
    if host["result"] == "not-assessed":
        lines.append(("warn", f"Not assessed: {host['detail']}"))
    elif host["result"] == "not-applicable":
        lines.append(("detail", f"Not applicable: {host['detail']}"))
    return lines


def host_line(host: dict[str, Any]) -> tuple[str, str]:
    """One console line for one Kubernetes node."""
    node = host.get("node", "unknown")
    if "probes" not in host:
        return "warn", f"{node}: not assessed ({host.get('error', 'no evidence')})"
    probe = host["probes"][0]
    outcomes = ", ".join(
        f"{command['command'].removeprefix('ipmitool ')} {command['outcome']}"
        for command in probe["commands"]
    )
    text = f"{node}: {probe['identity']}: {outcomes}; device nodes: {_device_text(host)}"
    if host.get("detail"):
        text += f"; {host['result'].replace('-', ' ')}: {host['detail']}"
    level = {"read-allowed": "error", "blocked": "info", "not-applicable": "detail"}
    return level.get(host["result"], "warn"), text


def fleet_lines(summary: dict[str, Any]) -> list[tuple[str, str]]:
    total = summary.get("nodesTotal", 0)
    if not total:
        return [("warn", "BMC and IPMI: no worker node was assessed")]
    who = next(
        (host["probes"][0]["identity"] for host in summary.get("hosts", []) if host.get("probes")),
        FLEET_IDENTITY,
    )
    lines = []
    for key, level, text in (
        ("exposedNodes", "error", f"{who} read the BMC over the in-band host interface"),
        ("blockedNodes", "info", f"{who} was blocked from the BMC over the in-band host interface"),
        ("unassessedNodes", "warn", "in-band BMC access was not assessed"),
        ("notApplicableNodes", "detail", "no IPMI device node is visible in the virtual machine or container"),
    ):
        count = len(summary.get(key) or [])
        if count:
            lines.append((level, f"BMC and IPMI: {text} on {count}/{total} worker nodes"))
    return lines


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("record", "unchecked", "fleet", "fleet-intro", "lines", "line"))
    parser.add_argument("--harness", choices=sorted(NOT_TESTED), default="standalone")
    parser.add_argument("--node")
    parser.add_argument("--error", default="")
    args = parser.parse_args(argv)
    if args.action == "fleet-intro":
        print(intro(f"{FLEET_IDENTITY} on each worker node", NOT_TESTED["k8s"]))
        return 0
    if args.action == "unchecked":
        print(json.dumps(unchecked(args.node, args.error)))
        return 0
    text = sys.stdin.read()
    if args.action == "record":
        print(json.dumps(record(parse_facts(text), args.harness, args.node)))
    elif args.action == "fleet":
        print(json.dumps(fleet([json.loads(line) for line in text.splitlines() if line.strip()])))
    else:
        value = json.loads(text)
        if args.action == "line":
            lines = [host_line(value)]
        else:
            lines = fleet_lines(value) if "hosts" in value else host_lines(value)
        for level, line in lines:
            print(f"{level}\t{line}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
