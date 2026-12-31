"""Behavior tests for the SSH post-quantum key exchange check."""

from __future__ import annotations

import json
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

import bashtest

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT))
from cmax import security  # noqa: E402

check = bashtest.load_python_script(
    REPO_ROOT / "cmax" / "scripts" / "1-audit" / "checks" / "system" / "ssh_pq_kex.py", "ssh_pq_kex"
)

CLASSICAL = ["mlkem768x25519-sha256", "sntrup761x25519-sha512", "curve25519-sha256", "ext-info-s",
             "kex-strict-s-v00@openssh.com"]
PQ_ONLY = ["mlkem768x25519-sha256", "sntrup761x25519-sha512", "ext-info-s", "kex-strict-s-v00@openssh.com"]


def kexinit(kex: list[str], host_keys: list[str]) -> bytes:
    lists = [kex, host_keys] + [["none"]] * 8
    body = b"".join(struct.pack(">I", len(",".join(n))) + ",".join(n).encode() for n in lists)
    return bytes([20]) + b"\0" * 16 + body + b"\0" * 5


def serve_once(payload: bytes) -> int:
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(1)

    def run() -> None:
        conn, _ = server.accept()
        with conn:
            conn.sendall(b"note before banner\r\nSSH-2.0-OpenSSH_10.2\r\n")
            padding = 4
            conn.sendall(struct.pack(">IB", len(payload) + padding + 1, padding) + payload + b"\0" * padding)
            conn.recv(64)
        server.close()

    threading.Thread(target=run, daemon=True).start()
    return server.getsockname()[1]


def done(stdout: str = "", returncode: int = 0) -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess([], returncode, stdout, "")


class SshPqKexTests(unittest.TestCase):
    def test_probe_reads_banner_and_kexinit(self) -> None:
        port = serve_once(kexinit(PQ_ONLY, ["ssh-mldsa44-ed25519", "ssh-ed25519"]))
        facts = check.grade_host(check.probe_server("127.0.0.1", port))
        self.assertEqual(facts["banner"], "SSH-2.0-OpenSSH_10.2")
        self.assertEqual((facts["status"], facts["classicalKex"]), ("pass", []))
        self.assertEqual((facts["hostKeyStatus"], facts["classicalHostKeys"]), ("fail", ["ssh-ed25519"]))

    def test_grade_host(self) -> None:
        for facts, status, host_key in [
            ({"kex": PQ_ONLY, "hostKeys": ["ssh-mldsa44-ed25519"]}, "pass", "pass"),
            ({"kex": CLASSICAL, "hostKeys": ["ssh-mldsa44-ed25519", "ssh-ed25519"]}, "fail", "fail"),
            ({"kex": PQ_ONLY + ["ecdh-sha2-nistp384", "diffie-hellman-group16-sha512"],
              "hostKeys": ["rsa-sha2-512", "ecdsa-sha2-nistp384"]}, "warning", "warning"),
            ({"kex": PQ_ONLY + ["diffie-hellman-group14-sha1"], "hostKeys": ["ssh-rsa"]}, "fail", "fail"),
            ({"kex": PQ_ONLY, "hostKeys": ["ecdsa-sha2-nistp256-cert-v01@openssh.com"]}, "pass", "fail"),
            ({"kex": PQ_ONLY, "hostKeys": ["x509v3-sign-rsa"]}, "pass", "fail"),
            ({"kex": PQ_ONLY, "hostKeys": ["x509v3-ssh-dss"]}, "pass", "fail"),
            ({"kex": PQ_ONLY, "hostKeys": ["x509v3-rsa2048-sha256"]}, "pass", "warning"),
            ({"kex": PQ_ONLY + ["ecdh-sha2-1.3.132.0.33"], "hostKeys": ["ecdsa-sha2-1.3.132.0.34"]}, "fail", "warning"),
            ({"kex": ["ext-info-s"]}, "warning", "unknown"),
            ({"listening": False, "sshdRunning": False}, "not_applicable", "not_applicable"),
            ({"listening": False, "sshdRunning": True}, "unknown", "unknown"),
        ]:
            with self.subTest(facts=facts):
                graded = check.grade_host(dict(facts))
                self.assertEqual((graded["status"], graded["hostKeyStatus"]), (status, host_key))

    def test_config_reads_first_plain_kex_list_before_match(self) -> None:
        lines = ["Port 2222", "KexAlgorithms mlkem768x25519-sha256 # pq", "KexAlgorithms curve25519-sha256",
                 "Match User x", "Port 22"]
        self.assertEqual(check.config_facts(lines), ([2222], ["mlkem768x25519-sha256"]))
        self.assertEqual(check.config_facts(["KexAlgorithms -curve25519-sha256"]), ([], None))

    def test_config_lines_expand_include_in_place(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            (Path(root) / "etc/ssh/sshd_config.d").mkdir(parents=True)
            (Path(root) / "etc/ssh/sshd_config").write_text("Include sshd_config.d/*.conf\nKexAlgorithms curve25519-sha256\n")
            (Path(root) / "etc/ssh/sshd_config.d/50-pq.conf").write_text("KexAlgorithms mlkem768x25519-sha256\n")
            self.assertEqual(check.config_facts(check._config_lines(root))[1], ["mlkem768x25519-sha256"])

    def test_worker_falls_back_to_sshd_t_when_port_is_closed(self) -> None:
        def refused(host: str, port: int) -> dict:
            raise ConnectionRefusedError

        for host_keys, host_key_status in [("ssh-mldsa44-ed25519", "pass"), ("ssh-mldsa44-ed25519,ssh-ed25519", "unknown")]:
            out = f"port 22\nkexalgorithms {','.join(CLASSICAL)}\nhostkeyalgorithms {host_keys}\n"
            facts = check.worker_report(runner=lambda cmd, **kw: done(out), probe=refused)
            self.assertEqual((facts["source"], facts["status"], facts["classicalKex"], facts["hostKeyStatus"]),
                             ("sshd -T", "fail", ["curve25519-sha256"], host_key_status))

    def test_aggregate(self) -> None:
        passed, warned, unread, absent, failed = (
            {"host": h, "status": s, "hostKeyStatus": s} for h, s in
            [("a", "pass"), ("b", "warning"), ("c", "unknown"), ("d", "not_applicable"), ("e", "fail")])
        for hosts, errors, status in [
            ([passed, absent], [], "pass"),
            ([passed, warned, unread, failed], [], "fail"),
            ([passed, warned, unread], [], "warning"),
            ([passed, unread], [], "provider_attestation_required"),
            ([passed], ["srun failed"], "provider_attestation_required"),
            ([], [], "provider_attestation_required"),
            ([absent], [], "not_applicable"),
        ]:
            with self.subTest(status=status, hosts=hosts, errors=errors):
                payload = check.aggregate(hosts, errors, "slurm")
                self.assertEqual((payload["status"], payload["hostKey"]["status"]), (status, status))

    def test_slurm_grades_login_and_every_worker(self) -> None:
        worker = json.dumps({"host": "w1", "status": "pass", "kex": PQ_ONLY})
        runner = lambda cmd, **kw: done(f"0: {worker}\n") if cmd[0] == "srun" else done(returncode=1)  # noqa: E731
        payload = check.build_check_payload(harness="slurm", env={"SLURM_JOB_ID": "1", "SLURM_NNODES": "2"},
                                            runner=runner)["ssh_pq_kex"]
        self.assertEqual([h["host"] for h in payload["hosts"]][1:], ["w1"])
        self.assertEqual(payload["hosts"][0]["role"], "login")
        self.assertIn("only 1 of 2 allocated node(s) reported", payload["errors"])

    def test_security_grades(self) -> None:
        for check_id in ("ssh-pq-kex", "ssh-pq-host-key"):
            for status, expected in [("pass", security.PASS), ("fail", security.CRITICAL), ("warning", security.WARNING),
                                     ("provider_attestation_required", security.WARNING),
                                     ("not_applicable", security.NOT_APPLICABLE)]:
                with self.subTest(check=check_id, status=status):
                    audit = {"ssh_pq_kex": {"status": status, "hostKey": {"status": status},
                                            "hosts": [{"host": "a", "status": status, "hostKeyStatus": status}]}}
                    result = next(c for c in security.evaluate_security(audit) if c.id == check_id)
                    self.assertEqual(result.status, expected)
            missing = next(c for c in security.evaluate_security({}) if c.id == check_id)
            self.assertEqual(missing.status, security.WARNING)
            self.assertIn("attest", missing.assessment)

if __name__ == "__main__":
    unittest.main()
