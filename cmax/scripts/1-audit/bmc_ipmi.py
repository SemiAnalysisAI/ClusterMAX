#!/usr/bin/env python3
"""Build security.bmcIpmi records from the bmc_ipmi_probe facts of host-check.sh."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any

INTERFACE = "in-band-host-interface"
COMMANDS = ("ipmitool mc info", "ipmitool chassis status")
# Worst first: one node that returned BMC data decides the fleet result.
RESULTS = ("read-allowed", "not-assessed", "no-data-returned", "no-in-band-interface", "not-applicable")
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
    "sudo-refused-command": "sudo refused the ipmitool command",
    "device-node-mode": "the mode of the device node refused this identity",
    "kernel-registered-no-interface": (
        "the kernel IPMI drivers are present and registered no BMC interface, "
        "so the host has no in-band path to the BMC"
    ),
    "ipmi-drivers-not-present": (
        "no IPMI device node is visible, and the kernel does not have ipmi_devintf with "
        "ipmi_si or ipmi_ssif; the audit does not load kernel modules"
    ),
    "no-ipmi-device-in-container": (
        "the container has no IPMI device node, so the probe could not test the in-band "
        "path of the host"
    ),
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
_RESULT_LABELS = {
    "not-assessed": "not assessed", "not-applicable": "not applicable",
    "no-in-band-interface": "no in-band path",
}
_IDENTITY_NODE_KEYS = {
    "read-allowed": "readNodes", "blocked": "blockedNodes", "error-response": "errorResponseNodes",
    "inconclusive": "inconclusiveNodes", "not-run": "notRunNodes",
}
# Outcomes where an identity ran the command and got no BMC data, with the wording for each.
NO_DATA = {
    "blocked": "was blocked",
    "error-response": "ran the commands, and the BMC returned a 0xff error and no data",
}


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


def _identity(access_path: str, uid: Any, user: str, in_container: bool) -> str:
    name = f"{user} (uid {uid})"
    if access_path == "privileged-host-root-pod":
        return f"{name} in a privileged host-root pod"
    if access_path == "sudo":
        label = "root through sudo -n"
    else:
        # The account that runs the audit can be root, so the label does not say "user" for uid 0.
        label = f"{name} running the audit" if uid == 0 else f"audit user {name}"
    return f"{label} inside a container" if in_container else label


def _probe(
    access_path: str, uid: Any, user: str, prefix: str, tokens: list[str], reason: str,
    in_container: bool,
) -> dict[str, Any]:
    """Build one identity. A token is OUTCOME or OUTCOME:REASON; `reason` explains a bare not-run."""
    commands = []
    for command, token in zip(COMMANDS, tokens):
        outcome, _, why = token.partition(":")
        entry = {"command": prefix + command, "outcome": outcome}
        if why or outcome == "not-run":
            entry["reason"] = why or reason
        commands.append(entry)
    outcomes = [entry["outcome"] for entry in commands]
    if "allowed" in outcomes:
        result = "read-allowed"
    elif all(outcome == "not-run" for outcome in outcomes):
        result = "not-run"
    elif all(outcome == "blocked" for outcome in outcomes):
        result = "blocked"
    elif all(outcome in NO_DATA for outcome in outcomes):
        result = "error-response"
    else:
        result = "inconclusive"
    probe = {
        "identity": _identity(access_path, uid, user, in_container), "accessPath": access_path,
        "uid": uid, "user": user, "result": result, "commands": commands,
    }
    if result == "not-run":
        probe["detail"] = REASONS.get(commands[0]["reason"], commands[0]["reason"])
    return probe


def _assess(
    probes: list[dict[str, Any]], *, not_applicable: bool, in_container: bool,
    device_present: bool, drivers_present: bool, no_interface: bool, missing_tool: str,
) -> tuple[str, str, str]:
    """Return the host result with the reason code and the detail text for it."""
    outcomes = [command["outcome"] for probe in probes for command in probe["commands"]]
    ran = [probe for probe in probes if probe["result"] != "not-run"]
    no_data = bool(ran) and all(probe["result"] in NO_DATA for probe in ran)
    if "allowed" in outcomes:
        return "read-allowed", "", ""
    if not_applicable:
        return "not-applicable", "no-ipmi-device-in-guest", ""
    if no_interface:
        return "no-in-band-interface", "kernel-registered-no-interface", ""
    # A pass needs host root: the BMC must refuse root. An unprivileged block does not show that,
    # and root in a container is not host root.
    if no_data and not in_container and any(probe["uid"] == 0 for probe in ran):
        return "no-data-returned", "", ""
    if no_data:
        detail = "; ".join(f"{probe['identity']} {NO_DATA[probe['result']]}" for probe in ran)
        why = "root in a container is not host root" if in_container else probes[-1].get(
            "detail", "no root identity ran")
        return "not-assessed", "host-root-not-tested", (
            f"{detail}, and host root did not run the commands ({why})"
        )
    if not device_present and not drivers_present:
        return "not-assessed", "ipmi-drivers-not-present", ""
    if not device_present:
        return "not-assessed", "no-ipmi-device-in-container" if in_container else "no-ipmi-device-node", ""
    if missing_tool:
        return "not-assessed", missing_tool, ""
    return "not-assessed", "command-timeout" if "timeout" in outcomes else "unrecognized-command-error", ""


def _exposed(result: str) -> Any:
    """The older `exposed` key: true for a read, and false only when the result shows no read."""
    return True if result == "read-allowed" else "unknown" if result == "not-assessed" else False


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
    drivers = [name for name in facts.get("WORKER_IPMI_KERNEL_DRIVERS", "").split(",")
               if name.startswith("ipmi_")]
    drivers_present = "ipmi_devintf" in drivers and len(drivers) > 1
    interfaces_text = facts.get("WORKER_IPMI_KERNEL_INTERFACES", "")
    interfaces: Any = int(interfaces_text) if interfaces_text.isdigit() else "unknown"
    guest = facts.get("WORKER_VIRT_GUEST", "unknown")
    in_container = facts.get("WORKER_IPMI_CONTAINER") == "true"
    if in_container:
        target = "container"
    else:
        target = {"true": "virtual-machine", "false": "bare-metal"}.get(guest, "unknown")
    # A standalone container is the audited target. A cluster node that runs in a container
    # on bare metal still has a BMC, and the /dev of the container does not show the host.
    guest_target = guest == "true" or (in_container and harness == "standalone")

    missing_tool = "" if tool else "ipmitool-not-installed"
    probes = [_probe(
        "privileged-host-root-pod" if harness == "k8s" else "audit-account",
        uid, facts.get("WORKER_IPMI_PROBE_USER", "unknown"), "",
        [facts["WORKER_IPMI_MC_INFO"], facts.get("WORKER_IPMI_CHASSIS_STATUS", "unknown")],
        missing_tool, in_container,
    )]
    if facts.get("WORKER_IPMI_SUDO", "not-needed") != "not-needed":
        probes.append(_probe(
            "sudo", 0, "root", "sudo -n ",
            [facts.get("WORKER_IPMI_SUDO_MC_INFO", "unknown"),
             facts.get("WORKER_IPMI_SUDO_CHASSIS_STATUS", "unknown")],
            missing_tool or "no-passwordless-sudo", in_container,
        ))

    no_interface = not device_present and drivers_present and interfaces == 0
    result, reason, detail = _assess(
        probes, not_applicable=guest_target and not device_present, in_container=in_container,
        device_present=device_present, drivers_present=drivers_present,
        no_interface=no_interface, missing_tool=missing_tool,
    )

    host: dict[str, Any] = {"node": node} if node else {}
    host.update(
        checked=result != "not-assessed",
        result=result,
        interface=INTERFACE,
        target=target,
        devicePresent=device_present,
        devices=devices,
        kernelDrivers=drivers,
        kernelInterfaces=interfaces,
        ipmitoolInstalled=bool(tool),
        ipmitoolPath=tool or "none",
        probes=probes,
        mcInfoAccess=probes[0]["commands"][0]["outcome"] if tool else "not-installed",
        chassisStatusAccess=probes[0]["commands"][1]["outcome"] if tool else "not-installed",
        userAccess=facts.get("WORKER_IPMI_USER_ACCESS", "unknown"),
        sudoAccess=facts.get("WORKER_IPMI_SUDO_ACCESS", "unknown"),
        assessmentScope="local-read-commands",
        errorResponseIsAccessDenial=False,
        exposed=_exposed(result),
    )
    if reason:
        host.update(reason=reason, detail=detail or REASONS[reason])
    if harness != "k8s":
        host["notTested"] = NOT_TESTED[harness]
    return host


def host_result(host: dict[str, Any]) -> str:
    """Return the result of a host record. A record without one shows a read or nothing."""
    result = host.get("result")
    if result in RESULTS:
        return result
    return "read-allowed" if host.get("exposed") is True else "not-assessed"


def _identities(hosts: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Count nodes for each probe identity, so that a read is credited to the identity that made it."""
    found: dict[str, dict[str, Any]] = {}
    for host in hosts:
        for probe in host.get("probes") or []:
            entry = found.setdefault(probe["identity"], {
                "identity": probe["identity"], "accessPath": probe["accessPath"],
                **{key: [] for key in _IDENTITY_NODE_KEYS.values()},
            })
            entry[_IDENTITY_NODE_KEYS[probe["result"]]].append(host.get("node"))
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
    if harness == "slurm" and any("probes" not in host for host in hosts):
        not_tested.insert(1, "other-compute-nodes")
    worst = next((name for name in RESULTS if nodes[name]), "not-assessed")
    summary = {
        "exposed": _exposed(worst),
        "result": worst,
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
        "noDataNodes": nodes["no-data-returned"],
        "noInterfaceNodes": nodes["no-in-band-interface"],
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


def _kernel_text(host: dict[str, Any]) -> str:
    drivers = ", ".join(host.get("kernelDrivers") or []) or "none"
    return f"kernel IPMI drivers: {drivers}; registered interfaces: {host.get('kernelInterfaces', 'unknown')}"


def _outcome_text(command: dict[str, str]) -> str:
    outcome = command["outcome"]
    note = REASONS.get(command.get("reason", "")) or _OUTCOME_NOTES.get(outcome)
    return f"{outcome} ({note})" if note else outcome


def _level(outcome: str) -> str:
    if outcome == "allowed":
        return "error"
    return "info" if outcome in NO_DATA else "warn"


def host_lines(host: dict[str, Any]) -> list[tuple[str, str]]:
    """Console lines for one host: every identity, command, and outcome."""
    if "probes" not in host:
        return [("warn", f"Not assessed: {host.get('error', 'no evidence')}")]
    where = "the sampled compute node" if "other-compute-nodes" in host["notTested"] else "this host"
    who = " and ".join(probe["identity"] for probe in host["probes"])
    lines = [
        ("detail", intro(f"{who} on {where}", host["notTested"])),
        ("detail", f"IPMI device nodes: {_device_text(host)}; {_kernel_text(host)}"),
    ]
    for probe in host["probes"]:
        who = probe["identity"]
        if probe["result"] == "not-run":
            lines.append(("detail", f"{who}: not run ({probe['detail']})"))
            continue
        for command in probe["commands"]:
            lines.append((_level(command["outcome"]), f"{who}: {command['command']}: {_outcome_text(command)}"))
    if host.get("detail"):
        level = {"not-assessed": "warn", "not-applicable": "detail"}.get(host["result"], "info")
        lines.append((level, f"{_RESULT_LABELS[host['result']].capitalize()}: {host['detail']}"))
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
        text += f"; {_RESULT_LABELS[host['result']]}: {host['detail']}"
    level = {"read-allowed": "error", "not-assessed": "warn", "not-applicable": "detail"}
    return level.get(host["result"], "info"), text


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
            ("blockedNodes", "info", NO_DATA["blocked"]),
            ("errorResponseNodes", "info", NO_DATA["error-response"]),
            ("notRunNodes", "detail", "did not run the commands"),
        ):
            if item[key]:
                lines.append((level, f"{PREFIX}{item['identity']} {text} on {len(item[key])}/{total} {nodes}"))
    for key, level, text in (
        ("noInterfaceNodes", "info", "the kernel registered no BMC interface"),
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
