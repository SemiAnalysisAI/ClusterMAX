#!/usr/bin/env python3
"""Tests for the Kubernetes Service load balancer check."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
AUDIT_SCRIPTS = REPO_ROOT / "cmax" / "scripts" / "1-audit"
K8S_SCRIPT = AUDIT_SCRIPTS / "cluster-audit-k8s.sh"
REPORT_ROOT = REPO_ROOT / "cmax"
KEY = "networking.loadBalancer.type"

sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import bashtest  # noqa: E402
from cmax import audit_report  # noqa: E402

audit_findings = bashtest.load_python_script(AUDIT_SCRIPTS / "audit_findings.py", "audit_findings_load_balancer")



def _collect(kubectl_body: str) -> dict[str, str]:
    """Run the harness load balancer block with a stub kubectl."""
    text = K8S_SCRIPT.read_text()
    block = text[text.index("# Load Balancer detection\n"):text.index("# Ingress Controller detection\n")]
    with tempfile.TemporaryDirectory() as tmp:
        stub = Path(tmp) / "kubectl"
        stub.write_text("#!/bin/bash\n" + kubectl_body)
        stub.chmod(0o755)
        script = (
            "set -e\nprint_section(){ :; }\nprint_info(){ :; }\nprint_warn(){ :; }\n"
            + block
            + 'echo "$LOADBALANCER_TYPE $METALLB_INSTALLED $LB_WITH_IP $LB_SERVICES"\n'
        )
        env = {**os.environ, "PATH": f"{tmp}:{os.environ['PATH']}"}
        out = subprocess.run(["bash", "-c", script], env=env, capture_output=True, text=True, check=True)
    lb_type, metallb, with_ip, total = out.stdout.split()
    return {"type": lb_type, "metallbInstalled": metallb, "servicesWithIP": with_ip, "total": total}


def _svc(*ingress: bool) -> str:
    items = [
        {"spec": {"type": "LoadBalancer"},
         "status": {"loadBalancer": {"ingress": [{"ip": "203.0.113.9"}]} if has else {}}}
        for has in ingress
    ]
    return json.dumps({"items": items})


def _stub(svc_json: str | None, pods: str = "", namespace_ok: bool = False) -> str:
    svc = f"echo '{svc_json}'" if svc_json is not None else "exit 1"
    return (
        'case "$*" in\n'
        f'  "get namespace metallb-system") {"exit 0" if namespace_ok else "exit 1"} ;;\n'
        f'  "get pods -A --no-headers") printf "%b" "{pods}" ;;\n'
        f'  "get pods -n metallb-system --no-headers") printf "%b" "{pods}" ;;\n'
        f'  "get svc --all-namespaces -o json") {svc} ;;\n'
        "  *) exit 1 ;;\n"
        "esac\n"
    )


def _audit(lb_type, metallb=False, with_ip=0, total=0):
    return {"networking": {"loadBalancer": {
        "type": lb_type, "metallbInstalled": metallb,
        "servicesWithIP": with_ip, "totalLBServices": total}}}


class LoadBalancerCollectorTests(unittest.TestCase):
    def test_cloud_lb_with_address(self) -> None:
        self.assertEqual(_collect(_stub(_svc(True, False)))["type"], "cloud")

    def test_pending_services(self) -> None:
        got = _collect(_stub(_svc(False)))
        self.assertEqual((got["type"], got["servicesWithIP"], got["total"]), ("pending", "0", "1"))

    def test_no_services_no_controller(self) -> None:
        self.assertEqual(_collect(_stub(_svc()))["type"], "none")

    def test_svc_list_failure_is_unknown(self) -> None:
        got = _collect(_stub(None))
        self.assertEqual((got["type"], got["servicesWithIP"], got["total"]), ("unknown", "0", "0"))

    def test_metallb_running(self) -> None:
        pods = r"speaker-abc 1/1 Running 0 1d\n"
        got = _collect(_stub(_svc(), pods=pods, namespace_ok=True))
        self.assertEqual((got["type"], got["metallbInstalled"]), ("metallb", "true"))

    def test_metallb_namespace_without_running_pods(self) -> None:
        pods = r"speaker-abc 0/1 CrashLoopBackOff 3 1d\n"
        self.assertEqual(_collect(_stub(_svc(), pods=pods, namespace_ok=True))["type"], "none")

    def test_other_lb_controller(self) -> None:
        pods = r"kube-system kube-vip-ds-x 1/1 Running 0 1d\n"
        self.assertEqual(_collect(_stub(_svc(), pods=pods))["type"], "kube-vip")


class LoadBalancerRuleTests(unittest.TestCase):
    def _status(self, audit, harness="k8s"):
        return {c.key: c.status for c in audit_report.evaluate(
            {"audit_data": audit}, REPORT_ROOT, harness=harness)}.get(KEY)

    def _keys(self, audit):
        return {f.key for f in audit_findings.detect_findings({"audit_data": audit})}

    def test_pass_cases(self) -> None:
        for audit in (_audit("cloud", with_ip=2, total=2), _audit("metallb", metallb=True),
                      _audit("kube-vip")):
            with self.subTest(audit=audit):
                self.assertNotIn(KEY, self._keys(audit))
                self.assertEqual(self._status(audit), audit_report.PASS)

    def test_warn_when_no_mechanism_or_pending(self) -> None:
        for audit in (_audit("none"), _audit("pending", total=3)):
            with self.subTest(audit=audit):
                finding = next(f for f in audit_findings.detect_findings({"audit_data": audit}) if f.key == KEY)
                self.assertEqual(finding.severity, audit_findings.CONFIG)
                self.assertEqual(self._status(audit), audit_report.WARNING)
        pending = next(f for f in audit_findings.detect_findings({"audit_data": _audit("pending", total=3)})
                       if f.key == KEY)
        self.assertIn("3 LoadBalancer Service(s)", pending.detected)

    def test_unverified_and_missing(self) -> None:
        self.assertNotIn(KEY, self._keys(_audit("unknown")))
        self.assertEqual(self._status(_audit("unknown")), audit_report.WARNING)
        self.assertIsNone(self._status({}))

    def test_k8s_only_and_mapped(self) -> None:
        self.assertEqual(self._status(_audit("none"), harness="slurm"), audit_report.SKIPPED)
        self.assertEqual(audit_findings.CHECK_CRITERIA[KEY], "load-balancer")


if __name__ == "__main__":
    unittest.main()
