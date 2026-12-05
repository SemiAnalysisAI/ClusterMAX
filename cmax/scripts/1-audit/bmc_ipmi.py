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
# What a fleet record states for each harness that probes more than one node.
FLEETS = {
    "k8s": {
        "nodes": "worker nodes",
        "identity": "root in a privileged host-root pod on each worker node",
        "accessMode": "administrative-privileged-host-root-pod",
        "accessPaths": ["privileged-host-root-pod"],
        "scope": (
            "Root in a privileged pod that mounts the worker host root ran the two commands "
            "over the in-band host interface. An ordinary workload pod and the BMC "
            "management network were not tested."
        ),
        "notTested": NOT_TESTED["k8s"],
    },
    "slurm": {
        "nodes": "GPU compute nodes",
        "identity": (
            "the audit account and, where passwordless sudo exists, root through sudo -n, "
            "in an srun step on each GPU compute node"
        ),
        "accessMode": "audit-account-and-sudo-through-srun",
        "accessPaths": ["audit-account", "sudo"],
        "scope": (
            "The account that runs the audit ran the two commands over the in-band host "
            "interface in an srun step on each GPU compute node. Root ran them through sudo -n "
            "where passwordless sudo exists. Compute nodes without a GPU and the BMC "
            "management network were not tested."
        ),
        "notTested": ["bmc-management-network", "non-gpu-compute-nodes", "other-ipmi-commands"],
    },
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
    "non-gpu-compute-nodes": "compute nodes without a GPU",
    "other-ipmi-commands": "other IPMI commands",
}
PREFIX = "BMC and IPMI: "
_IDENTITY_NODE_KEYS = {"read-allowed": "readNodes", "blocked": "blockedNodes", "not-run": "notRunNodes"}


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
    # The account that runs the audit can be root, so the label does not say "user" for uid 0.
    return f"{name} running the audit" if uid == 0 else f"audit user {name}"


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


def record(
    facts: dict[str, str], harness: str, node: str | None = None, error: str = "",
) -> dict[str, Any]:
    """Build one host record. `error` says why a host returned no output."""
    if "WORKER_IPMI_MC_INFO" not in facts:
        if not error or "WORKER_HOSTNAME" in facts:
            error = "the BMC and IPMI probe returned no evidence"
        return unchecked(node, error)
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
        "privileged-host-root-pod" if harness == "k8s" else "audit-account",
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


def _identities(hosts: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Count nodes for each probe identity, so that a read is credited to the identity that made it."""
    found: dict[str, dict[str, Any]] = {}
    for host in hosts:
        for probe in host.get("probes") or []:
            entry = found.setdefault(probe["identity"], {
                "identity": probe["identity"], "accessPath": probe["accessPath"],
                "readNodes": [], "blockedNodes": [], "inconclusiveNodes": [], "notRunNodes": [],
            })
            key = _IDENTITY_NODE_KEYS.get(probe["result"], "inconclusiveNodes")
            entry[key].append(host.get("node"))
    return list(found.values())


def fleet(hosts: list[Any], harness: str = "k8s") -> dict[str, Any]:
    """Aggregate the node records of a Kubernetes or Slurm fleet."""
    hosts = [
        {key: value for key, value in host.items() if key != "notTested"}
        for host in hosts if isinstance(host, dict)
    ]
    nodes = {result: [host.get("node") for host in hosts if host_result(host) == result]
             for result in RESULTS}
    checked = len(hosts) - len(nodes["not-assessed"])
    complete = bool(hosts) and checked == len(hosts)
    identities = _identities(hosts)
    spec = FLEETS[harness]
    not_tested = list(spec["notTested"])
    if harness == "slurm" and not complete:
        not_tested.insert(1, "other-compute-nodes")
    summary = {
        "exposed": bool(nodes["read-allowed"]),
        "result": next((result for result in RESULTS if nodes[result]), "not-assessed"),
        "harness": harness,
        "accessMode": spec["accessMode"],
        "accessPaths": list(dict.fromkeys(item["accessPath"] for item in identities))
        or spec["accessPaths"],
        "interface": INTERFACE,
        "commands": list(COMMANDS),
        "scope": spec["scope"],
        "notTested": not_tested,
        "nodesTotal": len(hosts),
        "nodesChecked": checked,
        "nodeCoverageComplete": complete,
        "exposedNodes": nodes["read-allowed"],
        "blockedNodes": nodes["blocked"],
        "notApplicableNodes": nodes["not-applicable"],
        "unassessedNodes": nodes["not-assessed"],
        "identities": identities,
        "hosts": hosts,
    }
    if harness == "k8s":
        summary["ordinaryPodExposureTested"] = False
    return summary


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
    """One console line for one node of a fleet: every identity with its outcomes."""
    node = host.get("node", "unknown")
    if "probes" not in host:
        return "warn", f"{PREFIX}{node}: not assessed ({host.get('error', 'no evidence')})"
    parts = []
    for probe in host["probes"]:
        if probe["result"] == "not-run":
            parts.append(f"{probe['identity']}: not run ({probe['detail']})")
            continue
        outcomes = ", ".join(
            f"{command['command'].split('ipmitool ')[-1]} {command['outcome']}"
            for command in probe["commands"]
        )
        parts.append(f"{probe['identity']}: {outcomes}")
    text = f"{PREFIX}{node}: {'; '.join(parts)}; device nodes: {_device_text(host)}"
    if host.get("detail"):
        text += f"; {host['result'].replace('-', ' ')}: {host['detail']}"
    level = {"read-allowed": "error", "blocked": "info", "not-applicable": "detail"}
    return level.get(host["result"], "warn"), text


def fleet_lines(summary: dict[str, Any]) -> list[tuple[str, str]]:
    """Console summary of a fleet: node counts for each identity, then the nodes with no result."""
    total = summary.get("nodesTotal", 0)
    nodes = FLEETS[summary.get("harness", "k8s")]["nodes"]
    if not total:
        return [("warn", f"{PREFIX}none of the {nodes} was assessed")]
    lines = []
    for item in summary.get("identities", []):
        for key, level, text in (
            ("readNodes", "error", "read the BMC over the in-band host interface"),
            ("blockedNodes", "info", "was blocked from the BMC over the in-band host interface"),
            ("notRunNodes", "detail", "did not run the commands"),
        ):
            if item[key]:
                lines.append((level, f"{PREFIX}{item['identity']} {text} on {len(item[key])}/{total} {nodes}"))
    for key, level, text in (
        ("unassessedNodes", "warn", "in-band BMC access was not assessed"),
        ("notApplicableNodes", "detail", "no IPMI device node is visible in the virtual machine or container"),
    ):
        count = len(summary.get(key) or [])
        if count:
            lines.append((level, f"{PREFIX}{text} on {count}/{total} {nodes}"))
    return lines


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("record", "fleet", "fleet-intro", "lines", "line"))
    parser.add_argument("--harness", choices=sorted(NOT_TESTED), default="standalone")
    parser.add_argument("--node")
    parser.add_argument("--error", default="")
    args = parser.parse_args(argv)
    if args.action == "fleet-intro":
        spec = FLEETS[args.harness]
        print(intro(spec["identity"], spec["notTested"]))
        return 0
    text = sys.stdin.read()
    if args.action == "record":
        print(json.dumps(record(parse_facts(text), args.harness, args.node, args.error)))
    elif args.action == "fleet":
        hosts = [json.loads(line) for line in text.splitlines() if line.strip()]
        print(json.dumps(fleet(hosts, args.harness)))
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
