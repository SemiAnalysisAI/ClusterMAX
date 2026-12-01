"""Live Kubernetes GPU topology, discovered before a Kubernetes audit starts."""

from __future__ import annotations

import json
import re
import subprocess
from typing import Callable, MutableMapping

CONTROL_PLANE = ("node-role.kubernetes.io/control-plane", "node-role.kubernetes.io/master")
MODEL_LABELS = ("nvidia.com/gpu.product", "amd.com/gpu.product", "clustermax.ai/gpu-model")


class Unavailable(RuntimeError):
    pass


def _kubectl(args: list[str], environ: MutableMapping[str, str]) -> dict:
    try:
        proc = subprocess.run(
            ["kubectl", *args, "-o", "json", "--request-timeout=30s"],
            capture_output=True, text=True, timeout=35, check=False, env=dict(environ),
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise Unavailable(str(exc)) from exc
    if proc.returncode:
        raise Unavailable((proc.stderr or proc.stdout).strip() or f"exit {proc.returncode}")
    try:
        return json.loads(proc.stdout or "{}")
    except json.JSONDecodeError as exc:
        raise Unavailable(f"unparseable kubectl output: {exc}") from exc


def _workers(nodes: dict) -> dict[str, dict]:
    """Ready, schedulable, non-control-plane nodes by name."""
    eligible = {}
    for node in nodes.get("items") or []:
        meta, status = node.get("metadata") or {}, node.get("status") or {}
        labels = meta.get("labels") or {}
        ready = any(c.get("type") == "Ready" and c.get("status") == "True" for c in status.get("conditions") or [])
        if ready and not (node.get("spec") or {}).get("unschedulable") and not any(k in labels for k in CONTROL_PLANE):
            eligible[str(meta.get("name") or "")] = node
    return eligible


def _model(nodes: list[dict]) -> str:
    labels = [(n.get("metadata") or {}).get("labels") or {} for n in nodes]
    models = {str(next((l[k] for k in MODEL_LABELS if l.get(k)), "")) for l in labels} - {""}
    return models.pop() if len(models) == 1 else ""


def _count(value: object) -> int:
    try:
        return int(str(value or 0))
    except ValueError:
        return 0


def detect(environ: MutableMapping[str, str]) -> tuple[int, int, str, str, str]:
    """Return GPU nodes, minimum GPUs/node, GPU resource, model, and DRA device class."""
    try:
        workers = _workers(_kubectl(["get", "nodes"], environ))
    except Unavailable as exc:
        raise Unavailable(f"could not inspect Kubernetes GPU nodes: {exc}") from exc
    resource = environ.get("CLUSTERMAX_K8S_GPU_RESOURCE", "").strip()
    if environ.get("CLUSTERMAX_K8S_GPU_DRA", "").strip() != "0":
        driver = environ.get("CLUSTERMAX_K8S_GPU_DRA_DRIVER", "gpu.nvidia.com").strip()
        try:
            slices = _kubectl(["get", "resourceslices.resource.k8s.io"], environ).get("items") or []
        except Unavailable:
            slices = []
        devices: dict[str, int] = {}
        for item in slices:
            spec = item.get("spec") or {}
            node = str(spec.get("nodeName") or (spec.get("pool") or {}).get("name") or "")
            if spec.get("driver") == driver and node in workers:
                devices[node] = devices.get(node, 0) + len(spec.get("devices") or [])
        devices = {node: n for node, n in devices.items() if n}
        if devices:
            device_class = environ.get("CLUSTERMAX_K8S_GPU_DRA_DEVICE_CLASS", "").strip() or "gpu.nvidia.com"
            model = _model([workers[node] for node in devices])
            return len(devices), min(devices.values()), resource or "nvidia.com/gpu", model, device_class
    for candidate in [resource] if resource else ["nvidia.com/gpu", "amd.com/gpu"]:
        gpus = {name: _count(((n.get("status") or {}).get("allocatable") or {}).get(candidate)) for name, n in workers.items()}
        gpus = {name: n for name, n in gpus.items() if n > 0}
        if gpus:
            return len(gpus), min(gpus.values()), candidate, _model([workers[name] for name in gpus]), ""
    return 0, 0, resource or "nvidia.com/gpu", "", ""


def _same_model(expected: str, actual: str) -> bool:
    a, b = (re.sub(r"[^A-Z0-9]+", "", value.upper()) for value in (expected, actual))
    return bool(a and b and (a in b or b in a))


def apply(environ: MutableMapping[str, str], say: Callable[[str], None]) -> None:
    """Export the live GPU topology to the collector environment."""
    try:
        nodes, per_node, resource, model, device_class = detect(environ)
    except Unavailable as exc:
        say(f"==> cmax audit: warning: {exc}; continuing with audit-based topology")
        return
    if nodes < 1 or per_node < 1:
        say("==> cmax audit: warning: no Ready, schedulable Kubernetes GPU nodes were detected; "
            "continuing with audit-based topology")
        return
    environ["CLUSTERMAX_K8S_GPU_RESOURCE"] = resource
    if device_class:
        environ["CLUSTERMAX_K8S_GPU_DRA"] = "1"
        environ["CLUSTERMAX_K8S_GPU_DRA_DEVICE_CLASS"] = device_class
    for label, key, actual in (("nodes", "CLUSTERMAX_EXPECTED_NODES", nodes),
                               ("GPUs/node", "CLUSTERMAX_EXPECTED_GPUS_PER_NODE", per_node)):
        expected = environ.get(key, "").strip()
        if expected and expected != str(actual):
            say(f"==> cmax audit: warning: {key} expects {label}={expected}, but the cluster reports {actual}; using the live value")
    expected = environ.get("CLUSTERMAX_EXPECTED_GPU_MODEL", "").strip()
    if expected and model and not _same_model(expected, model):
        say(f"==> cmax audit: warning: CLUSTERMAX_EXPECTED_GPU_MODEL expects {expected!r}, "
            f"but the cluster reports {model!r}; using the live value")
    detail = ", ".join(filter(None, [resource, f"DRA {device_class}" if device_class else "", model]))
    say(f"==> cmax audit: Kubernetes GPU density: {per_node} GPUs/node ({detail})")
