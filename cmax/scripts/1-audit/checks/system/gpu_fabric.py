#!/usr/bin/env python3
"""Check that GPUs on NVSwitch nodes finished NVLink fabric registration.

Each node reads the per-GPU `Fabric` block of `nvidia-smi -q`. Fabric Manager
sets it; a GPU whose registration did not complete loses NVLink peer-to-peer,
and CUDA launches can fail with cudaErrorSystemNotReady.
Workers run from standard input, so controller-only imports must stay lazy.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import socket
import subprocess
import sys
from pathlib import Path

GPU_HEADER = re.compile(r"^GPU [0-9A-Fa-f]+:[0-9A-Fa-f]+:[0-9A-Fa-f]+\.[0-9A-Fa-f]+\s*$")
FIELD = re.compile(r"^(\s*)([^:]+?)\s*:\s*(.*?)\s*$")
ATTACHED = re.compile(r"^Attached GPUs\s*:\s*(\d+)\s*$", re.M)
# GPUs without the fabric API, A100 included, print N/A instead of Not Supported.
NO_FABRIC = frozenset({"Not Supported", "N/A"})
RANK = ("fail", "unknown", "warning", "pass", "not_applicable")  # worst first


def host_name() -> str:
    for key in ("SLURMD_NODENAME", "NODE_NAME"):
        name = os.environ.get(key, "").strip()
        if name:
            return name
    return socket.gethostname()


def fabric_blocks(text: str) -> list[dict[str, str] | None]:
    """Return the Fabric State and Status of each GPU, or None when a GPU has no Fabric block."""
    gpus: list[dict[str, str] | None] = []
    depth: int | None = None
    child: int | None = None
    for line in text.splitlines():
        if GPU_HEADER.match(line):
            gpus.append(None)
            depth = None
            continue
        if not gpus or not line.strip():
            continue
        indent = len(line) - len(line.lstrip())
        if line.strip() == "Fabric":
            gpus[-1], depth, child = {}, indent, None
            continue
        if depth is None:
            continue
        if indent <= depth:
            depth = None
            continue
        match = FIELD.match(line)
        if not match:
            continue
        child = indent if child is None else child
        if indent == child and match.group(2) in {"State", "Status"}:
            gpus[-1][match.group(2)] = match.group(3)
    return gpus


def grade_host(text: str) -> tuple[str, str, list[dict]]:
    gpus = fabric_blocks(text)
    if not gpus:
        return "unknown", "nvidia-smi -q listed no GPUs", []
    rows, problems = [], {"unknown": [], "fail": [], "warning": []}
    attached = ATTACHED.search(text)
    if attached and int(attached.group(1)) != len(gpus):
        problems["unknown"].append(f"nvidia-smi -q attached {attached.group(1)} GPUs but listed {len(gpus)}")
    for index, block in enumerate(gpus):
        state = (block or {}).get("State", "")
        status = (block or {}).get("Status", "")
        rows.append({"index": index, "state": state, "status": status})
        if not state or (state == "Completed" and not status):
            problems["unknown"].append(f"GPU {index} has no readable fabric state")
        elif state == "Not Started":
            problems["fail"].append(f"GPU {index} fabric state Not Started")
        elif state == "Completed" and status != "Success":
            problems["fail"].append(f"GPU {index} fabric probe status {status}")
        elif state == "In Progress":
            problems["warning"].append(f"GPU {index} fabric registration In Progress")
        elif state != "Completed" and state not in NO_FABRIC:
            problems["unknown"].append(f"GPU {index} fabric state {state}")
    for status in ("fail", "unknown", "warning"):
        if problems[status]:
            return status, "; ".join(problems[status]), rows
    if all(row["state"] in NO_FABRIC for row in rows):
        return "not_applicable", "no GPU reports an NVLink fabric", rows
    capable = [row for row in rows if row["state"] not in NO_FABRIC]
    return "pass", f"{len(capable)}/{len(capable)} fabric GPUs registered", rows


def collect_host() -> dict:
    host = {"host": host_name()}
    try:
        proc = subprocess.run(["nvidia-smi", "-q"], capture_output=True, text=True, timeout=60)
    except FileNotFoundError:
        proc = None
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {**host, "status": "unknown", "message": f"nvidia-smi -q failed: {exc}", "gpus": []}
    if proc is None or proc.returncode != 0:
        # nvidia-smi can be installed without a loaded driver (exit 9).
        if not any(os.path.exists(p) for p in ("/dev/nvidiactl", "/proc/driver/nvidia")):
            return {**host, "status": "not_applicable", "message": "no NVIDIA driver on this node", "gpus": []}
        message = "nvidia-smi not found" if proc is None else f"nvidia-smi -q exited {proc.returncode}"
        return {**host, "status": "unknown", "message": f"{message}; fabric state unknown", "gpus": []}
    status, message, gpus = grade_host(proc.stdout)
    return {**host, "status": status, "message": message, "gpus": gpus}


def aggregate(reports: list[dict], errors: list[str]) -> dict:
    hosts: dict[str, dict] = {}
    for r in reports:
        if "host" not in r:
            continue
        old = hosts.get(r["host"])
        if old is not None:
            errors = [*errors, f"{r['host']} reported more than once"]
        # A repeated host keeps its worst grade.
        if old is None or RANK.index(r["status"]) < RANK.index(old["status"]):
            hosts[r["host"]] = {k: r[k] for k in ("status", "message", "gpus")}
    statuses = {h["status"] for h in hosts.values()}
    complete = not errors and bool(hosts) and len(hosts) == len(reports)
    status = min(statuses, key=RANK.index) if hosts else "unknown"
    # A partial read keeps the graded hosts but cannot pass for the rest.
    if not complete and status in {"pass", "not_applicable"}:
        status = "warning"
    messages = [f"{host}: {h['message']}" for host, h in hosts.items()]
    return {"gpu_fabric": {"status": status, "hosts": hosts, "errors": errors, "coverageComplete": complete,
                           "message": "; ".join(messages + errors) or "No worker reported."}}


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--collect-host", action="store_true")
    parser.add_argument("--harness", default=os.environ.get("CLUSTERMAX_AUDIT_HARNESS", "standalone"))
    args = parser.parse_args(argv)
    if args.collect_host:
        print(json.dumps(collect_host(), sort_keys=True))
        return 0
    errors: list[str] = []
    if args.harness == "slurm":
        import hbm_memory_exposure as transport
        reports, errors = transport.run_slurm_check(
            args.harness, worker_source=Path(__file__).read_text(), check="GPU fabric")
    else:
        reports = [collect_host()]
    print(json.dumps(aggregate(reports, errors), sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
