#!/usr/bin/env python3
"""Read the key exchange and host key methods each node's sshd offers.

Fail on a method NIST deprecated on 2026-12-30 and warn on any other classical method."""

from __future__ import annotations

import glob
import json
import os
import re
import socket
import struct
import subprocess
import sys
import uuid
from pathlib import Path
from typing import Any, Callable

KEY = "ssh_pq_kex"
# Hybrid post-quantum methods (https://www.openssh.org/pq.html); the NIST-curve
# ML-KEM pair ships in RHEL 10.2 and Amazon Linux 2027 builds.
PQ_KEX = frozenset({
    "mlkem768x25519-sha256", "mlkem768nistp256-sha256", "mlkem1024nistp384-sha384",
    "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com",
})
# Extension markers in the KEXINIT list, not key exchange methods.
PSEUDO_KEX = frozenset({"ext-info-s", "ext-info-c", "kex-strict-s-v00@openssh.com", "kex-strict-c-v00@openssh.com"})
# OpenSSH 10.6 enables the hybrid ssh-mldsa44-ed25519 host key; the prefix also matches its certificates.
PQ_HOST_KEY_PREFIX = "ssh-mldsa"
# Deprecated or disallowed by NIST from 2026-12-30: curves under 384 bits (X25519, Ed25519, P-256, and the
# RFC 5656 OID names of P-192, P-224, secp256k1 and the K/B-163 to 283 curves), DSA, and SHA-1 signatures (https://csrc.nist.gov/News/2026/accelerating-cryptographic-algorithm-transition).
# RSA, P-384, P-521 and FFDH of 2048 bits or more stay acceptable through 2028, so they only warn.
NIST_DEPRECATED = re.compile(r"25519|nistp(192|224|256)|-(1\.2\.840\.10045\.3\.1\.1|1\.3\.132\.0\.(1|10|15|16|17|26|27|33))($|-|@)|dss|^(x509v3-)?(ssh|sign)-rsa($|-cert)|sha1")
DEFAULT_PORT = 22
SOCKET_TIMEOUT_S = 5
SLURM_TIMEOUT_S = 120
K8S_POD_READY_TIMEOUT = "90s"
DEFAULT_K8S_HOST_CHECK_IMAGE = (
    "python:3.12-alpine@"
    "sha256:c4634f578a412db396771b61b064c6e546c9d6414c7fb5b1b05d5871f1885f7b"
)

Runner = Callable[..., Any]


def parse_kexinit(payload: bytes) -> tuple[list[str], list[str]]:
    """Return the kex and host key name-lists of an SSH_MSG_KEXINIT payload."""
    if not payload or payload[0] != 20:
        raise ValueError("first packet is not KEXINIT")
    lists, offset = [], 17
    for _ in range(2):
        (length,) = struct.unpack(">I", payload[offset:offset + 4])
        lists.append(payload[offset + 4:offset + 4 + length].decode("ascii").split(","))
        offset += 4 + length
    return lists[0], lists[1]


def _read_exact(sock: socket.socket, count: int) -> bytes:
    data = b""
    while len(data) < count:
        chunk = sock.recv(count - len(data))
        if not chunk:
            raise ConnectionError("connection closed")
        data += chunk
    return data


def probe_server(host: str, port: int, timeout: float = SOCKET_TIMEOUT_S) -> dict[str, Any]:
    """Read the banner and KEXINIT that sshd sends before authentication."""
    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.sendall(b"SSH-2.0-cmax-audit\r\n")
        banner = b""
        while not banner.startswith(b"SSH-"):
            banner = b""
            while not banner.endswith(b"\n"):
                banner += _read_exact(sock, 1)
                if len(banner) > 255:
                    raise ValueError("no SSH banner")
        length, padding = struct.unpack(">IB", _read_exact(sock, 5))
        if length > 65536:
            raise ValueError("oversized first packet")
        payload = _read_exact(sock, length - 1)[: length - 1 - padding]
    kex, host_keys = parse_kexinit(payload)
    return {"banner": banner.decode("ascii", "replace").strip(), "kex": kex, "hostKeys": host_keys}


def _config_lines(root: str, path: str = "/etc/ssh/sshd_config", depth: int = 0) -> list[str]:
    """sshd_config lines with each Include expanded in place, in the order sshd reads them."""
    try:
        text = Path(root + path).read_text(errors="replace")
    except OSError:
        return []
    lines = []
    for line in text.splitlines():
        parts = line.split("#", 1)[0].split()
        if len(parts) > 1 and parts[0].lower() == "include" and depth < 16:
            for pattern in parts[1:]:
                pattern = pattern if pattern.startswith("/") else "/etc/ssh/" + pattern
                for match in sorted(glob.glob(root + pattern)):
                    lines.extend(_config_lines(root, match[len(root):], depth + 1))
        else:
            lines.append(line)
    return lines


def config_facts(lines: list[str]) -> tuple[list[int], list[str] | None]:
    """Ports and an explicit KexAlgorithms list. A +, - or ^ list needs the build default, so it reads as None."""
    ports: list[int] = []
    kex: list[str] | None = None
    for line in lines:
        parts = line.split("#", 1)[0].split()
        if len(parts) < 2:
            continue
        keyword = parts[0].lower()
        if keyword == "match":
            break
        if keyword == "port" and parts[1].isdigit():
            ports.append(int(parts[1]))
        # sshd keeps the first value it reads for KexAlgorithms.
        elif keyword == "kexalgorithms" and kex is None:
            kex = [] if parts[1][0] in "+-^" else parts[1].split(",")
    return ports, kex or None


def sshd_effective(runner: Runner, prefix: list[str]) -> tuple[list[int], list[str] | None, list[str] | None]:
    for command in (["sshd", "-T"], ["sudo", "-n", "sshd", "-T"]):
        try:
            proc = runner([*prefix, *command], capture_output=True, text=True, timeout=20)
        except (OSError, subprocess.SubprocessError):
            continue
        if proc.returncode != 0:
            continue
        ports, kex, host_keys = [], None, None
        for line in proc.stdout.splitlines():
            parts = line.split()
            if len(parts) == 2 and parts[0] == "port" and parts[1].isdigit():
                ports.append(int(parts[1]))
            elif len(parts) == 2 and parts[0] == "kexalgorithms":
                kex = parts[1].split(",")
            elif len(parts) == 2 and parts[0] == "hostkeyalgorithms":
                host_keys = parts[1].split(",")
        if kex:
            return ports, kex, host_keys
    return [], None, None


def sshd_running(proc_root: str = "/proc") -> bool:
    try:
        entries = os.listdir(proc_root)
    except OSError:
        return False
    for pid in entries:
        if pid.isdigit():
            try:
                if Path(proc_root, pid, "comm").read_text().strip() in {"sshd", "sshd-session"}:
                    return True
            except OSError:
                continue
    return False


def _grade(classical: list[str], pq_offered: bool) -> str:
    if any(NIST_DEPRECATED.search(name) for name in classical):
        return "fail"
    return "warning" if classical or not pq_offered else "pass"


def grade_host(facts: dict[str, Any]) -> dict[str, Any]:
    kex = facts.get("kex")
    if kex:
        classical = [name for name in kex if name not in PQ_KEX | PSEUDO_KEX]
        facts["classicalKex"] = classical
        facts["status"] = _grade(classical, bool(set(kex) & PQ_KEX))
    elif facts.get("listening") is False and not facts.get("sshdRunning"):
        facts["status"] = "not_applicable"
    else:
        facts["status"] = "unknown"
    host_keys = facts.get("hostKeys")
    if host_keys:
        classical = [name for name in host_keys if not name.startswith(PQ_HOST_KEY_PREFIX)]
        facts["classicalHostKeys"] = classical
        facts["hostKeyStatus"] = _grade(classical, True)
    else:
        facts["hostKeyStatus"] = "not_applicable" if facts["status"] == "not_applicable" else "unknown"
    return facts


def worker_report(
    *,
    host_root: bool = False,
    runner: Runner = subprocess.run,
    probe: Callable[[str, int], dict[str, Any]] = probe_server,
) -> dict[str, Any]:
    """Grade the local sshd. host_root reads a Kubernetes node through its PID 1 from a hostPID, hostNetwork pod."""
    root, prefix = ("/proc/1/root", ["nsenter", "-t", "1", "-m", "--"]) if host_root else ("", [])
    host = os.environ.get("CLUSTERMAX_SSH_NODE") or os.environ.get("SLURMD_NODENAME") or socket.gethostname()
    facts: dict[str, Any] = {"host": host}
    ports, effective, effective_host_keys = sshd_effective(runner, prefix)
    config_ports, explicit = config_facts(_config_lines(root))
    errors = []
    refused = 0
    candidates = list(dict.fromkeys(ports or config_ports or [DEFAULT_PORT]))
    for port in candidates:
        try:
            facts.update(probe("127.0.0.1", port), port=port, source="kexinit")
            break
        except ConnectionRefusedError:
            refused += 1
        except (OSError, ValueError, struct.error) as exc:
            errors.append(f"port {port}: {exc}")
    if "source" not in facts:
        facts["listening"] = False if refused == len(candidates) else None
        if effective or explicit:
            facts.update(kex=effective or explicit, source="sshd -T" if effective else "sshd_config")
        # HostKeyAlgorithms bounds what sshd can offer, so an all-PQ list proves PQ-only host keys.
        if effective_host_keys and all(name.startswith(PQ_HOST_KEY_PREFIX) for name in effective_host_keys):
            facts["hostKeys"] = effective_host_keys
    facts["sshdRunning"] = sshd_running("/proc")
    if errors:
        facts["error"] = "; ".join(errors)
    return grade_host(facts)


def _verdict(hosts: list[dict[str, Any]], errors: list[str], field: str, what: str) -> dict[str, Any]:
    by_status: dict[str, list[str]] = {}
    for host in hosts:
        by_status.setdefault(host.get(field, "unknown"), []).append(str(host.get("host", "")))
    if by_status.get("fail"):
        return {"status": "fail", "message": f"sshd offers {what} methods NIST deprecated on 2026-12-30 on " + ", ".join(by_status["fail"])}
    if by_status.get("warning"):
        return {"status": "warning", "message": f"sshd offers pre-quantum {what} methods on " + ", ".join(by_status["warning"])}
    if by_status.get("unknown") or errors or not hosts:
        unread = by_status.get("unknown", []) + errors
        return {"status": "provider_attestation_required",
                "message": f"Could not read the SSH {what} methods" + (": " + "; ".join(unread) if unread else "")}
    if by_status.get("pass"):
        return {"status": "pass", "message": f"sshd offers only post-quantum {what} methods on {len(by_status['pass'])} host(s)"}
    return {"status": "not_applicable", "message": "No SSH server runs on the audited hosts"}


def aggregate(hosts: list[dict[str, Any]], errors: list[str], mode: str) -> dict[str, Any]:
    payload = {**_verdict(hosts, errors, "status", "key exchange"),
               "hostKey": _verdict(hosts, errors, "hostKeyStatus", "host key"), "mode": mode, "hosts": hosts}
    if errors:
        payload["errors"] = errors
    return payload


def k8s_pod_manifest(namespace: str, node: str, image: str, pod_name: str) -> dict[str, Any]:
    return {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": pod_name, "namespace": namespace,
                     "labels": {"app.kubernetes.io/name": "clustermax-ssh-audit"}},
        "spec": {
            "restartPolicy": "Never",
            "nodeName": node,
            "hostPID": True,
            "hostNetwork": True,
            "tolerations": [{"operator": "Exists"}],
            "containers": [{
                "name": "check",
                "image": image,
                "imagePullPolicy": os.environ.get("CLUSTERMAX_AUDIT_K8S_HOST_CHECK_PULL_POLICY", "IfNotPresent"),
                "command": ["sh", "-c", "sleep 600"],
                "securityContext": {"privileged": True, "runAsUser": 0},
            }],
        },
    }


def k8s_node_report(namespace: str, node: str, image: str, *, runner: Runner) -> tuple[dict[str, Any] | None, str | None]:
    pod_name = f"clustermax-ssh-{uuid.uuid4().hex[:8]}"
    kubectl = lambda args, **kw: runner(["kubectl", *args], capture_output=True, text=True, **kw)  # noqa: E731
    try:
        apply = kubectl(["apply", "-f", "-"], input=json.dumps(k8s_pod_manifest(namespace, node, image, pod_name)), timeout=45)
        if apply.returncode != 0:
            return None, f"{node}: failed to create host check pod: {apply.stderr.strip()}"
        wait = kubectl(["wait", f"pod/{pod_name}", "-n", namespace, "--for=condition=Ready", f"--timeout={K8S_POD_READY_TIMEOUT}"], timeout=100)
        if wait.returncode != 0:
            return None, f"{node}: host check pod did not become Ready: {wait.stderr.strip()}"
        proc = kubectl(
            ["exec", "-i", "-n", namespace, pod_name, "--", "env", f"CLUSTERMAX_SSH_NODE={node}",
             "python3", "-", "--worker", "--host-root"],
            input=Path(__file__).read_text(), timeout=90,
        )
        records = [json.loads(line) for line in proc.stdout.splitlines() if line.startswith("{")]
        if proc.returncode != 0 or not records:
            return None, f"{node}: host check failed: {proc.stderr.strip()[-200:]}"
        return records[-1], None
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        return None, f"{node}: host check failed: {exc}"
    finally:
        try:
            kubectl(["delete", "pod", pod_name, "-n", namespace, "--ignore-not-found=true", "--wait=false"], timeout=20)
        except Exception:  # noqa: BLE001
            pass


def build_check_payload(*, harness: str, env: dict[str, str] | None = None, runner: Runner = subprocess.run) -> dict[str, Any]:
    env = dict(os.environ if env is None else env)
    harness = harness.lower()
    if harness not in {"slurm", "k8s", "kubernetes"}:
        return {KEY: aggregate([worker_report(runner=runner)], [], "standalone")}
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    import _fanout  # noqa: E402

    errors: list[str] = []
    if harness != "slurm":
        nodes_json, error = _fanout.k8s_nodes_json(
            lambda args: runner(["kubectl", *args], capture_output=True, text=True, timeout=45)
        )
        nodes = [n["name"] for n in _fanout.k8s_gpu_nodes(nodes_json)] if nodes_json else []
        if not nodes:
            return {KEY: aggregate([], [error or "no Kubernetes GPU node was found"], "k8s")}
        namespace = env.get("CLUSTERMAX_AUDIT_K8S_NAMESPACE", "default")
        image = env.get("CLUSTERMAX_AUDIT_K8S_HOST_CHECK_IMAGE", DEFAULT_K8S_HOST_CHECK_IMAGE)
        hosts, errors = _fanout.fan_out_k8s(
            lambda node: k8s_node_report(namespace, node, image, runner=runner),
            nodes=nodes, max_nodes=_fanout.k8s_max_host_checks(env, len(nodes)),
        )
        return {KEY: aggregate(hosts, errors, "k8s")}
    # Tenants reach the login node over SSH, so it is graded with the workers.
    hosts = [{**worker_report(runner=runner), "role": "login"}]
    if not env.get("SLURM_JOB_ID"):
        return {KEY: aggregate(hosts, ["no Slurm allocation; no compute node was read"], "slurm")}
    node_count = env.get("SLURM_NNODES") or "1"
    command = _fanout.slurm_python_command(node_count=node_count, worker_args=["--worker"])
    try:
        proc = runner(command, input=Path(__file__).read_text(), capture_output=True, text=True,
                      timeout=SLURM_TIMEOUT_S, env=env)
        workers = _fanout.parse_json_lines(proc.stdout, require_host=True)
        if proc.returncode != 0:
            errors.append(f"srun exited {proc.returncode}: {proc.stderr.strip()[-400:]}")
        if node_count.isdigit() and len(workers) < int(node_count):
            errors.append(f"only {len(workers)} of {node_count} allocated node(s) reported")
        hosts.extend(workers)
    except (OSError, subprocess.SubprocessError) as exc:
        errors.append(f"srun failed: {exc}")
    return {KEY: aggregate(hosts, errors, "slurm")}


def main(argv: list[str]) -> int:
    if "--worker" in argv:
        print(json.dumps(worker_report(host_root="--host-root" in argv), sort_keys=True), flush=True)
        return 0
    harness = os.environ.get("CLUSTERMAX_AUDIT_HARNESS", "standalone")
    print(json.dumps(build_check_payload(harness=harness), sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
