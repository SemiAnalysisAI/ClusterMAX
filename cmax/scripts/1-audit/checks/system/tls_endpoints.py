#!/usr/bin/env python3
"""Probe cluster TLS endpoints for post-quantum key exchange, legacy protocol versions, and broken cipher suites."""

from __future__ import annotations

import errno
import ipaddress
import json
import os
import socket
import struct
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlsplit

KEY = "tls_endpoints"
SOCKET_TIMEOUT_S = 3
# Probes wait on the network, so a large fleet needs many in flight.
MAX_PROBE_WORKERS = 64
UNREACHABLE_ERRNOS = {errno.ECONNREFUSED, errno.EHOSTUNREACH, errno.ENETUNREACH, errno.ETIMEDOUT}
# RFC 8446 section 4.1.3: the ServerHello random that marks a HelloRetryRequest.
HRR_RANDOM = bytes.fromhex("CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C")
# IANA TLS Supported Groups that contain ML-KEM.
PQ_GROUPS = {
    0x0200: "MLKEM512", 0x0201: "MLKEM768", 0x0202: "MLKEM1024",
    0x11E9: "SecP256r1MLKEM512", 0x11EA: "MLKEM512X25519", 0x11EB: "SecP256r1MLKEM768",
    0x11EC: "X25519MLKEM768", 0x11ED: "SecP384r1MLKEM1024", 0x11EE: "curveSM2MLKEM768",
    0x11EF: "MLKEM1024X448",
}
CLASSICAL_GROUPS = [0x001D, 0x001E, 0x0017, 0x0018, 0x0019, 0x0100, 0x0101, 0x0102, 0x0103, 0x0104]
TLS13_SUITES = [0x1301, 0x1302, 0x1303]
TLS12_SUITES = [0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8, 0x009E, 0x009F,
                0xC009, 0xC013, 0xC00A, 0xC014, 0x009C, 0x009D, 0x002F, 0x0035]
# TLS 1.0/1.1 servers may enable only DH/DHE, Camellia or SEED CBC suites, so the legacy hello offers them too.
LEGACY_SUITES = TLS12_SUITES + [0x0030, 0x0031, 0x0032, 0x0033, 0x0036, 0x0037, 0x0038, 0x0039,
                                0x0041, 0x0042, 0x0043, 0x0044, 0x0045, 0x0084, 0x0085, 0x0086, 0x0087, 0x0088,
                                0x0096, 0x0097, 0x0098, 0x0099, 0x009A]
# IANA TLS cipher suites with NULL, anonymous, EXPORT, RC2, RC4, IDEA, DES, or 3DES protection.
BROKEN_SUITES = [int(code, 16) for code in (
    "0001 0002 0003 0004 0005 0006 0007 0008 0009 000A 000B 000C 000D 000E 000F 0010 0011 0012 0013 0014 "
    "0015 0016 0017 0018 0019 001A 001B 001E 001F 0020 0021 0022 0023 0024 0025 0026 0027 0028 0029 002A "
    "002B 002C 002D 002E 0034 003A 003B 0046 006C 006D 0089 008A 008B 008E 008F 0092 0093 009B 00A6 00A7 "
    "00B0 00B1 00B4 00B5 00B8 00B9 00BF 00C5 C001 C002 C003 C006 C007 C008 C00B C00C C00D C010 C011 C012 "
    "C015 C016 C017 C018 C019 C01A C01B C01C C033 C034 C039 C03A C03B C046 C047 C05A C05B C084 C085"
).split()]
SIGNATURE_ALGORITHMS = [0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0807, 0x0808,
                        0x0401, 0x0501, 0x0601, 0x0201, 0x0203]
VERSION_NAMES = {0x0300: "SSL 3.0", 0x0301: "TLS 1.0", 0x0302: "TLS 1.1", 0x0303: "TLS 1.2", 0x0304: "TLS 1.3"}
# Ports that serve TLS on cluster hosts; a host listener on any other port is not probed.
HOST_TLS_PORTS = {443: "https", 2379: "etcd", 2380: "etcd-peer", 6443: "kube-apiserver",
                  8443: "https-alt", 10250: "kubelet"}

Runner = Callable[..., Any]


def _ext(kind: int, body: bytes) -> bytes:
    return struct.pack(">HH", kind, len(body)) + body


def _u16s(values: list[int]) -> bytes:
    return b"".join(struct.pack(">H", value) for value in values)


def client_hello(groups: list[int], suites: list[int], versions: list[int] | None = None, *,
                 legacy_version: int = 0x0303, server_name: str | None = None) -> bytes:
    """One ClientHello record. With TLS 1.3 versions the key_share is empty, so the server must name its group."""
    extensions = (_ext(10, struct.pack(">H", 2 * len(groups)) + _u16s(groups))
                  + _ext(11, b"\x01\x00")
                  + _ext(13, struct.pack(">H", 2 * len(SIGNATURE_ALGORITHMS)) + _u16s(SIGNATURE_ALGORITHMS)))
    if versions:
        extensions += _ext(43, bytes([2 * len(versions)]) + _u16s(versions)) + _ext(51, b"\x00\x00")
    if server_name:
        name = server_name.encode("idna")
        entry = b"\x00" + struct.pack(">H", len(name)) + name
        extensions += _ext(0, struct.pack(">H", len(entry)) + entry)
    body = (struct.pack(">H", legacy_version) + os.urandom(32) + b"\x20" + os.urandom(32)
            + struct.pack(">H", 2 * len(suites)) + _u16s(suites) + b"\x01\x00"
            + struct.pack(">H", len(extensions)) + extensions)
    handshake = b"\x01" + struct.pack(">I", len(body))[1:] + body
    return b"\x16\x03\x01" + struct.pack(">H", len(handshake)) + handshake


def parse_server_reply(record_type: int, payload: bytes) -> dict[str, Any]:
    """Read the first record the server sends: an alert, a ServerHello, or a HelloRetryRequest."""
    if record_type == 21 and len(payload) >= 2:
        return {"result": "alert", "alert": payload[1]}
    if record_type != 22 or len(payload) < 40 or payload[0] != 2:
        raise ValueError("reply is not TLS")
    body = payload[4:4 + int.from_bytes(payload[1:4], "big")]
    reply: dict[str, Any] = {"result": "retry" if body[2:34] == HRR_RANDOM else "hello",
                             "version": struct.unpack(">H", body[:2])[0]}
    if len(body) < 38 or len(body) < 38 + body[34]:
        raise ValueError("reply is not TLS")
    offset = 35 + body[34]
    reply["suite"] = struct.unpack(">H", body[offset:offset + 2])[0]
    offset += 3
    if offset + 2 <= len(body):
        end = offset + 2 + struct.unpack(">H", body[offset:offset + 2])[0]
        offset += 2
        while offset + 4 <= end:
            kind, length = struct.unpack(">HH", body[offset:offset + 4])
            data = body[offset + 4:offset + 4 + length]
            if kind == 43 and length >= 2:
                reply["version"] = struct.unpack(">H", data[:2])[0]
            elif kind == 51 and length >= 2:
                reply["group"] = struct.unpack(">H", data[:2])[0]
            offset += 4 + length
    return reply


def _read_exact(sock: socket.socket, count: int) -> bytes:
    data = b""
    while len(data) < count:
        chunk = sock.recv(count - len(data))
        if not chunk:
            raise ConnectionError("connection closed")
        data += chunk
    return data


def send_hello(host: str, port: int, hello: bytes) -> dict[str, Any]:
    with socket.create_connection((host, port), timeout=SOCKET_TIMEOUT_S) as sock:
        sock.sendall(hello)
        try:
            header = _read_exact(sock, 5)
        except TimeoutError:
            # The endpoint is reachable; only a connect timeout means it is not.
            raise ValueError(f"no reply within {SOCKET_TIMEOUT_S} s") from None
        record_type, _, length = struct.unpack(">BHH", header)
        if length > 1 << 14:
            raise ValueError("reply is not TLS")
        return parse_server_reply(record_type, _read_exact(sock, length))


def probe_endpoint(host: str, port: int, server_name: str | None = None,
                   send: Callable[[str, int, bytes], dict[str, Any]] = send_hello) -> dict[str, Any]:
    """Four handshakes that stop at the server's first reply; no credentials or key material are sent."""
    replies: list[dict[str, Any]] = []

    def hello(*args: Any, **kwargs: Any) -> dict[str, Any]:
        try:
            reply = send(host, port, client_hello(*args, server_name=server_name, **kwargs))
        except ConnectionRefusedError:
            if not replies:
                raise
            reply = {"result": "error", "error": "connection refused"}
        except ConnectionError as exc:
            # Some servers close the connection instead of sending an alert.
            reply = {"result": "closed", "error": str(exc) or type(exc).__name__}
        except (OSError, ValueError, struct.error) as exc:
            # After the first hello, keep what the server already showed.
            if not replies:
                raise
            reply = {"result": "error", "error": str(exc) or type(exc).__name__}
        replies.append(reply)
        return reply

    classical = hello(CLASSICAL_GROUPS, TLS13_SUITES + TLS12_SUITES, [0x0304, 0x0303])
    pq = hello(list(PQ_GROUPS), TLS13_SUITES, [0x0304])
    legacy = hello(CLASSICAL_GROUPS, LEGACY_SUITES + BROKEN_SUITES, legacy_version=0x0302)
    broken = hello(CLASSICAL_GROUPS, BROKEN_SUITES)
    if not any(reply["result"] in {"hello", "retry", "alert"} for reply in replies):
        raise ValueError("no TLS reply: " + replies[0]["error"])
    failed = [reply["error"] for reply in replies if reply["result"] == "error"]
    if not failed and not any(reply["result"] in {"hello", "retry"} for reply in replies):
        raise ValueError("the server rejected every handshake")
    facts: dict[str, Any] = {"incomplete": "; ".join(failed)} if failed else {}
    if pq["result"] in {"hello", "retry"} and pq.get("group") in PQ_GROUPS:
        facts["pqGroup"] = PQ_GROUPS[pq["group"]]
    if legacy["result"] == "hello" and legacy["version"] <= 0x0302:
        facts["legacyVersion"] = VERSION_NAMES.get(legacy["version"], hex(legacy["version"]))
    if broken["result"] == "hello":
        facts["brokenSuite"] = f"0x{broken['suite']:04X}"
    accepted = next((r for r in (classical, legacy, broken) if r["result"] in {"hello", "retry"}), None)
    # Any handshake without an ML-KEM group is a pre-quantum key exchange.
    facts["classical"] = accepted is not None
    if accepted:
        facts["version"] = VERSION_NAMES.get(accepted["version"], hex(accepted["version"]))
    return facts


def grade_endpoint(endpoint: dict[str, Any], probe: Callable[..., dict[str, Any]] = probe_endpoint) -> dict[str, Any]:
    try:
        endpoint.update(probe(endpoint["address"], endpoint["port"], endpoint.get("serverName")))
    except (OSError, ValueError, struct.error) as exc:
        unreachable = isinstance(exc, TimeoutError) or getattr(exc, "errno", None) in UNREACHABLE_ERRNOS
        # Name a kubelet outside the audit host's network as not reachable; both still need attestation.
        status = "unreachable" if unreachable and endpoint.get("optional") else "unknown"
        endpoint.update(status=status, legacyStatus=status, error=str(exc) or type(exc).__name__)
        return endpoint
    # A handshake that failed midway can still show a weakness, but cannot prove its absence.
    incomplete = endpoint.get("incomplete")
    if incomplete:
        endpoint["error"] = incomplete
    if endpoint.get("classical"):
        endpoint["status"] = "warning"
    else:
        endpoint["status"] = "unknown" if incomplete else "pass" if endpoint.get("pqGroup") else "warning"
    if endpoint.get("legacyVersion") or endpoint.get("brokenSuite"):
        endpoint["legacyStatus"] = "warning"
    else:
        endpoint["legacyStatus"] = "unknown" if incomplete else "pass"
    return endpoint


def _accepts(address: str, port: int) -> bool:
    try:
        socket.create_connection((address, port), timeout=SOCKET_TIMEOUT_S).close()
        return True
    except OSError:
        return False


def _proc_listeners(proc_net: str = "/proc/net") -> list[tuple[str, int]]:
    """Non-loopback TCP listeners as (probe address, port)."""
    listeners = []
    # A link-local listener can only be probed through its interface, which /proc/net/if_inet6 names.
    scopes: dict[Any, list[str]] = {}
    try:
        for line in Path(proc_net, "if_inet6").read_text().splitlines():
            fields = line.split()
            if len(fields) == 6:
                scopes.setdefault(ipaddress.ip_address(bytes.fromhex(fields[0])), []).append(fields[5])
    except (OSError, ValueError):
        pass
    for name, family in (("tcp", 4), ("tcp6", 6)):
        try:
            lines = Path(proc_net, name).read_text().splitlines()[1:]
        except OSError:
            continue
        for line in lines:
            fields = line.split()
            if len(fields) < 4 or fields[3] != "0A":
                continue
            raw, port_hex = fields[1].split(":")
            packed = bytes.fromhex(raw)
            # /proc/net stores each 32-bit word of the address in host byte order.
            packed = b"".join(packed[i:i + 4][::-1] for i in range(0, len(packed), 4)) if sys.byteorder == "little" else packed
            address = ipaddress.ip_address(packed)
            # Python before 3.13 does not count ::ffff:127.0.0.1 as loopback.
            if address.version == 6 and address.ipv4_mapped:
                address = address.ipv4_mapped
            if address.is_loopback:
                continue
            if address.is_unspecified:
                address = ipaddress.ip_address("127.0.0.1" if family == 4 else "::1")
            port, probe = int(port_hex, 16), str(address)
            if address.version == 6 and address.is_link_local and port in HOST_TLS_PORTS:
                candidates = [f"{address}%{scope}" for scope in scopes.get(address, [])]
                candidates = [c for c in candidates if (c, port) not in listeners] or candidates
                # The same link-local address can sit on several interfaces; use the one whose listener accepts.
                if len(candidates) > 1:
                    candidates = [c for c in candidates if _accepts(c, port)] or candidates
                probe = candidates[0] if candidates else probe
            listeners.append((probe, port))
    return listeners


def host_endpoints(host: str, proc_net: str = "/proc/net") -> list[dict[str, Any]]:
    seen, endpoints = set(), []
    for address, port in _proc_listeners(proc_net):
        if port in HOST_TLS_PORTS and (address, port) not in seen:
            seen.add((address, port))
            endpoints.append({"name": f"{host} {HOST_TLS_PORTS[port]} {address}", "address": address, "port": port})
    return endpoints


def k8s_endpoints(runner: Runner, env: dict[str, str]) -> tuple[list[dict[str, Any]], list[str]]:
    """The API server from the kubeconfig and the kubelet on each GPU node."""
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    import _fanout  # noqa: E402

    kubectl = lambda args: runner(["kubectl", *args], capture_output=True, text=True, timeout=45)  # noqa: E731
    endpoints, errors = [], []
    try:
        proc = kubectl(["config", "view", "--minify", "-o", "json"])
        cluster = json.loads(proc.stdout)["clusters"][0]["cluster"] if proc.returncode == 0 else {}
    except (OSError, subprocess.SubprocessError, ValueError, KeyError, IndexError, TypeError):
        cluster = {}
    url = urlsplit(str(cluster.get("server") or ""))
    if url.scheme == "https" and url.hostname:
        server_name = cluster.get("tls-server-name") or url.hostname
        endpoints.append({"name": "kube-apiserver", "address": url.hostname, "port": url.port or 443,
                          "serverName": None if _is_ip(server_name) else server_name})
    else:
        errors.append("no https API server in the kubeconfig")
    nodes_json, error = _fanout.k8s_nodes_json(kubectl)
    if not nodes_json:
        errors.append(error)
        return endpoints, errors
    by_name = {item.get("metadata", {}).get("name"): item for item in nodes_json.get("items", [])}
    gpu_nodes = [node["name"] for node in _fanout.k8s_gpu_nodes(nodes_json)]
    limit = _fanout.k8s_max_host_checks(env, len(gpu_nodes))
    for name in gpu_nodes[:limit]:
        status = by_name.get(name, {}).get("status", {})
        address = next((a.get("address") for a in status.get("addresses", []) if a.get("type") == "InternalIP"), None)
        port = status.get("daemonEndpoints", {}).get("kubeletEndpoint", {}).get("Port") or 10250
        if address:
            endpoints.append({"name": f"{name} kubelet", "address": address, "port": int(port), "optional": True})
        else:
            errors.append(f"{name}: no InternalIP for the kubelet")
    if limit < len(gpu_nodes):
        errors.append(f"{len(gpu_nodes) - limit} of {len(gpu_nodes)} GPU node kubelet(s) not read (CLUSTERMAX_AUDIT_K8S_MAX_HOST_CHECKS)")
    return endpoints, errors


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _verdict(endpoints: list[dict[str, Any]], errors: list[str], field: str, bad: str, good: str) -> dict[str, Any]:
    by_status: dict[str, list[str]] = {}
    for endpoint in endpoints:
        by_status.setdefault(endpoint.get(field, "unknown"), []).append(str(endpoint.get("name")))
    unreachable = by_status.get("unreachable")
    note = f"not reachable from the audit host: {', '.join(unreachable)}" if unreachable else ""
    if by_status.get("warning"):
        return {"status": "warning", "message": f"{bad} on {', '.join(by_status['warning'])}" + (f"; {note}" if note else "")}
    # An endpoint the audit host cannot reach is unread, so the provider must attest it.
    unread = [f"{e['name']}: {e.get('error')}" for e in endpoints if e.get(field) == "unknown"] + errors + ([note] if note else [])
    if unread:
        return {"status": "provider_attestation_required", "message": "Could not read every TLS endpoint: " + "; ".join(unread)}
    if by_status.get("pass"):
        return {"status": "pass", "message": f"{good} on {len(by_status['pass'])} endpoint(s)"}
    return {"status": "not_applicable", "message": "No TLS endpoint was found"}


def aggregate(endpoints: list[dict[str, Any]], errors: list[str], mode: str) -> dict[str, Any]:
    payload = {
        **_verdict(endpoints, errors, "status", "Pre-quantum key exchange accepted",
                   "Only post-quantum key exchange accepted"),
        "legacy": _verdict(endpoints, errors, "legacyStatus", "TLS 1.0/1.1 or a broken cipher suite accepted",
                           "Only TLS 1.2 or newer with strong cipher suites accepted"),
        "mode": mode, "endpoints": endpoints,
    }
    if errors:
        payload["errors"] = errors
    return payload


def build_check_payload(*, harness: str, env: dict[str, str] | None = None, runner: Runner = subprocess.run,
                        probe: Callable[..., dict[str, Any]] = probe_endpoint, proc_net: str = "/proc/net") -> dict[str, Any]:
    env = dict(os.environ if env is None else env)
    harness = harness.lower()
    if harness in {"k8s", "kubernetes"}:
        endpoints, errors = k8s_endpoints(runner, env)
        mode = "k8s"
    else:
        endpoints, errors = host_endpoints(socket.gethostname(), proc_net), []
        mode = "slurm" if harness == "slurm" else "standalone"
    with ThreadPoolExecutor(max_workers=MAX_PROBE_WORKERS) as executor:
        graded = list(executor.map(lambda endpoint: grade_endpoint(endpoint, probe), endpoints))
    return {KEY: aggregate(graded, errors, mode)}


def main() -> int:
    print(json.dumps(build_check_payload(harness=os.environ.get("CLUSTERMAX_AUDIT_HARNESS", "standalone")), sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
