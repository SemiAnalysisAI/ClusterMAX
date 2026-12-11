"""Behavior tests for the TLS endpoint check."""

from __future__ import annotations

import json
import os
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

import bashtest

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT))
from cmax import security  # noqa: E402

check = bashtest.load_python_script(
    REPO_ROOT / "cmax" / "scripts" / "1-audit" / "checks" / "system" / "tls_endpoints.py", "tls_endpoints"
)

X25519MLKEM768, X25519 = 0x11EC, 0x001D
STRONG = {0x1301, 0xC02F}


def _client_hello(data: bytes) -> tuple[int, list[int], list[int], list[int]]:
    """Legacy version, cipher suites, groups, and supported_versions of a ClientHello record."""
    body = data[9:]
    legacy_version = struct.unpack(">H", body[:2])[0]
    offset = 35 + body[34]
    (suite_len,) = struct.unpack(">H", body[offset:offset + 2])
    suites = list(struct.unpack(f">{suite_len // 2}H", body[offset + 2:offset + 2 + suite_len]))
    offset += 2 + suite_len
    offset += 1 + body[offset]
    end = offset + 2 + struct.unpack(">H", body[offset:offset + 2])[0]
    offset += 2
    groups: list[int] = []
    versions: list[int] = []
    while offset < end:
        kind, length = struct.unpack(">HH", body[offset:offset + 4])
        ext = body[offset + 4:offset + 4 + length]
        if kind == 10:
            groups = list(struct.unpack(f">{(length - 2) // 2}H", ext[2:]))
        elif kind == 43:
            versions = list(struct.unpack(f">{ext[0] // 2}H", ext[1:]))
        offset += 4 + length
    return legacy_version, suites, groups, versions


# A Certificate message whose first bytes read as a supported_versions=TLS 1.3 extension
# if the ServerHello parser runs past its own handshake length.
CERTIFICATE = b"\x0b\x00\x00\x2b" + b"\x00\x02\x03\x04" + b"\x00" * 39


def _server_hello(version: int, suite: int, group: int | None = None, bare: bool = False) -> bytes:
    random = check.HRR_RANDOM if group is not None else os.urandom(32)
    extensions = b""
    if group is not None:
        extensions = struct.pack(">HHH", 43, 2, 0x0304) + struct.pack(">HHH", 51, 2, group)
    body = struct.pack(">H", 0x0303 if group is not None else version) + random + b"\x00" + struct.pack(">HB", suite, 0)
    if not bare:
        body += struct.pack(">H", len(extensions)) + extensions
    handshake = b"\x02" + struct.pack(">I", len(body))[1:] + body + (CERTIFICATE if bare else b"")
    return b"\x16\x03\x03" + struct.pack(">H", len(handshake)) + handshake


def negotiate(hello: bytes, server: dict[str, Any]) -> bytes | None:
    """What a server with this policy answers; None closes the connection."""
    alert = (lambda code: None if server.get("close") else b"\x15\x03\x03\x00\x02\x02" + bytes([code]))
    legacy_version, suites, groups, versions = _client_hello(hello)
    common_suites = [s for s in suites if s in server["suites"]]
    if 0x0304 in versions and server["max"] >= 0x0304:
        group = next((g for g in groups if g in server["groups"]), None)
        if group is not None and 0x1301 in common_suites:
            return _server_hello(0x0304, 0x1301, group)
    if versions and 0x0303 not in versions:
        return alert(40)
    version = min(legacy_version if not versions else 0x0303, server["max"], 0x0303)
    if version < server.get("min", 0x0303):
        return alert(70)
    suite = next((s for s in common_suites if not 0x1300 <= s <= 0x13FF), None)
    if suite is None or not set(groups) & server["groups"]:
        return alert(40)
    return _server_hello(version, suite, bare=server.get("bare", False))


def serve(server: dict[str, Any]) -> int:
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(8)

    def run() -> None:
        for count in range(1 << 16):
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            with conn:
                if count >= server.get("hang_after", 1 << 16):
                    conn.recv(1 << 16)
                    conn.recv(1)  # Wait for the client to give up.
                    continue
                header = conn.recv(5)
                data = header + check._read_exact(conn, struct.unpack(">H", header[3:5])[0])
                reply = b"HTTP/1.1 400 Bad Request\r\n\r\n" if server.get("plain") else negotiate(data, server)
                if reply:
                    conn.sendall(reply)

    threading.Thread(target=run, daemon=True).start()
    return listener.getsockname()[1]


def done(stdout: str = "", returncode: int = 0) -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess([], returncode, stdout, "")


class TlsEndpointTests(unittest.TestCase):
    def test_probe_grades_real_handshakes(self) -> None:
        cases = [
            ("hybrid and classical", {"groups": {X25519MLKEM768, X25519}, "max": 0x0304, "suites": STRONG},
             {"status": "warning", "legacyStatus": "pass", "pqGroup": "X25519MLKEM768", "classical": True}),
            ("post-quantum only, closes on reject",
             {"groups": {X25519MLKEM768}, "max": 0x0304, "suites": STRONG, "close": True},
             {"status": "pass", "legacyStatus": "pass", "classical": False}),
            ("classical TLS 1.3", {"groups": {X25519}, "max": 0x0304, "suites": STRONG},
             {"status": "warning", "legacyStatus": "pass", "version": "TLS 1.3"}),
            ("TLS 1.0 with 3DES", {"groups": {X25519}, "max": 0x0301, "min": 0x0301, "suites": {0x000A, 0x002F}},
             {"status": "warning", "legacyStatus": "warning", "legacyVersion": "TLS 1.0", "brokenSuite": "0x000A",
              "version": "TLS 1.0"}),
            ("TLS 1.0 with DHE CBC only", {"groups": {X25519}, "max": 0x0301, "min": 0x0301, "suites": {0x0033}},
             {"legacyStatus": "warning", "legacyVersion": "TLS 1.0"}),
            ("TLS 1.2 hello and certificate in one record",
             {"groups": {X25519}, "max": 0x0303, "suites": STRONG, "bare": True},
             {"status": "warning", "legacyStatus": "pass", "version": "TLS 1.2"}),
            ("rejects every handshake", {"groups": {X25519}, "max": 0x0304, "suites": set()},
             {"status": "unknown", "legacyStatus": "unknown", "error": "the server rejected every handshake"}),
            ("plain HTTP", {"plain": True}, {"status": "unknown", "error": "reply is not TLS"}),
            # Probe order: classical, post-quantum, legacy, broken suites. A server that stops
            # answering keeps what it already showed and can never pass.
            ("classical accepted, then no reply",
             {"groups": {X25519}, "max": 0x0304, "suites": STRONG, "hang_after": 1},
             {"status": "warning", "legacyStatus": "unknown", "classical": True}),
            ("post-quantum only, then no reply",
             {"groups": {X25519MLKEM768}, "max": 0x0304, "suites": STRONG, "hang_after": 2},
             {"status": "unknown", "legacyStatus": "unknown", "pqGroup": "X25519MLKEM768"}),
        ]
        for name, server, expected in cases:
            with self.subTest(name), mock.patch.object(check, "SOCKET_TIMEOUT_S", 0.3):
                graded = check.grade_endpoint({"name": name, "address": "127.0.0.1", "port": serve(server), "optional": True})
                self.assertEqual({key: graded.get(key) for key in expected}, expected)

        closed = socket.socket()
        closed.bind(("127.0.0.1", 0))
        port = closed.getsockname()[1]
        closed.close()
        for optional, status in [(True, "unreachable"), (False, "unknown")]:
            graded = check.grade_endpoint({"name": "closed", "address": "127.0.0.1", "port": port, "optional": optional})
            self.assertEqual(graded["status"], status)
        # A ServerHello whose declared length ends before its session ID.
        with self.assertRaises(ValueError):
            check.parse_server_reply(22, b"\x02\x00\x00\x0a" + b"\x00" * 36)

    def test_host_endpoints_read_non_loopback_listeners_on_tls_ports(self) -> None:
        header = "  sl  local_address rem_address   st\n"
        tcp = header + "".join(f"   0: {local} 00000000:0000 {state}\n" for local, state in [
            ("00000000:20FB", "0A"),   # 0.0.0.0:8443
            ("0100007F:192B", "0A"),   # 127.0.0.1:6443, loopback only
            ("0500000A:01BB", "0A"),   # 10.0.0.5:443
            ("0600000A:01BB", "0A"),   # 10.0.0.6:443, a second listener on the same port
            ("0500000A:280A", "01"),   # 10.0.0.5:10250, established
            ("0500000A:0016", "0A"),   # 10.0.0.5:22, not a TLS port
        ])
        tcp6 = header + "".join(f"   0: {local} 00000000000000000000000000000000:0000 0A\n" for local in [
            "00000000000000000000000000000000:280A",  # [::]:10250
            "0000000000000000FFFF00000100007F:01BB",  # [::ffff:127.0.0.1]:443, loopback only
            "0000000000000000FFFF00000700000A:01BB",  # [::ffff:10.0.0.7]:443
            "000080FE000000000000000001000000:01BB",  # [fe80::1]:443 on eth0
            "000080FE000000000000000002000000:01BB",  # [fe80::2]:443, on eth0 and eth1; only eth1 accepts
        ])
        with tempfile.TemporaryDirectory() as proc_net:
            Path(proc_net, "tcp").write_text(tcp)
            Path(proc_net, "tcp6").write_text(tcp6)
            Path(proc_net, "if_inet6").write_text("".join(f"fe80000000000000000000000000000{n} 0{i} 40 20 80 eth{i}\n"
                                                          for n, i in [(1, 0), (2, 0), (2, 1)]))
            with mock.patch.object(check, "_accepts", lambda address, port: address == "fe80::2%eth1"):
                endpoints = check.host_endpoints("node", proc_net)
        self.assertEqual([(e["name"], e["address"], e["port"]) for e in endpoints], [
            ("node https-alt 127.0.0.1", "127.0.0.1", 8443), ("node https 10.0.0.5", "10.0.0.5", 443),
            ("node https 10.0.0.6", "10.0.0.6", 443), ("node kubelet ::1", "::1", 10250),
            ("node https 10.0.0.7", "10.0.0.7", 443), ("node https fe80::1%eth0", "fe80::1%eth0", 443),
            ("node https fe80::2%eth1", "fe80::2%eth1", 443),
        ])

    def test_k8s_probes_api_server_and_gpu_node_kubelets(self) -> None:
        config = {"clusters": [{"cluster": {"server": "https://10.0.0.1:6443", "tls-server-name": "api.example.test"}}]}
        gpu = {"capacity": {"nvidia.com/gpu": "8"}, "daemonEndpoints": {"kubeletEndpoint": {"Port": 10250}}}
        nodes = {"items": [
            {"metadata": {"name": "gpu-1"}, "status": {**gpu, "addresses": [{"type": "InternalIP", "address": "10.0.1.1"}]}},
            {"metadata": {"name": "gpu-2"}, "status": {**gpu, "addresses": [{"type": "InternalIP", "address": "10.0.1.2"}]}},
            {"metadata": {"name": "cpu-1"}, "status": {"addresses": [{"type": "InternalIP", "address": "10.0.2.1"}]}},
        ]}

        def runner(cmd: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
            return done(json.dumps(config if cmd[1] == "config" else nodes))

        probed = []

        def probe(address: str, port: int, server_name: str | None) -> dict[str, Any]:
            probed.append((address, port, server_name))
            return {"pqGroup": "X25519MLKEM768", "classical": False}

        payload = check.build_check_payload(harness="k8s", env={"CLUSTERMAX_AUDIT_K8S_MAX_HOST_CHECKS": "1"},
                                            runner=runner, probe=probe)["tls_endpoints"]
        self.assertEqual(sorted(probed), [("10.0.0.1", 6443, "api.example.test"), ("10.0.1.1", 10250, None)])
        self.assertEqual(payload["status"], "provider_attestation_required")
        self.assertIn("1 of 2 GPU node kubelet(s) not read", payload["message"])

    def test_aggregate(self) -> None:
        passed, warned, unread, unreachable = ({"name": n, "status": s, "legacyStatus": s} for n, s in
                                               [("a", "pass"), ("b", "warning"), ("c", "unknown"), ("d", "unreachable")])
        for endpoints, errors, status in [
            ([passed, unreachable], [], "provider_attestation_required"),
            ([passed, warned, unread], [], "warning"),
            ([passed, unread], [], "provider_attestation_required"),
            ([passed], ["no https API server in the kubeconfig"], "provider_attestation_required"),
            ([unreachable], [], "provider_attestation_required"),
            ([], [], "not_applicable"),
        ]:
            with self.subTest(status=status, endpoints=endpoints, errors=errors):
                payload = check.aggregate(endpoints, errors, "k8s")
                self.assertEqual((payload["status"], payload["legacy"]["status"]), (status, status))
        for endpoints in ([passed, unreachable], [warned, unreachable]):
            self.assertIn("not reachable from the audit host: d", check.aggregate(endpoints, [], "k8s")["message"])

    def test_security_grades_never_critical(self) -> None:
        ids = ("tls-pq-kex", "tls-legacy")
        for status, expected in [("pass", security.PASS), ("warning", security.WARNING),
                                 ("provider_attestation_required", security.WARNING),
                                 ("not_applicable", security.NOT_APPLICABLE)]:
            audit = {"tls_endpoints": {"status": status, "legacy": {"status": status}, "endpoints": [
                {"name": "kube-apiserver", "address": "10.0.0.1", "port": 6443, "status": status,
                 "classical": True, "version": "TLS 1.3"}]}}
            results = {c.id: c for c in security.evaluate_security(audit) if c.id in ids}
            for check_id in ids:
                with self.subTest(check=check_id, status=status):
                    self.assertEqual(results[check_id].status, expected)
                    self.assertEqual("attest" in results[check_id].assessment, status == "provider_attestation_required")
        missing = {c.id: c for c in security.evaluate_security({}) if c.id in ids}
        for check_id in ids:
            self.assertEqual(missing[check_id].status, security.WARNING)
            self.assertIn("attest", missing[check_id].assessment)

if __name__ == "__main__":
    unittest.main()
