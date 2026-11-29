"""Graded ingress-controller rule and its k8s collector section."""

from __future__ import annotations

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

import bashtest
from cmax import audit_report, runtime_paths

ROOT = runtime_paths.package_runtime_root()
SCRIPTS = Path(__file__).resolve().parents[2] / "cmax" / "scripts" / "1-audit"
audit_findings = bashtest.load_python_script(SCRIPTS / "audit_findings.py", "audit_findings_ingress")
KEY = "networking.ingress.controller"


def grade(controller):
    values = {"cluster": {"orchestrator": "k8s"},
              "audit_data": {"networking": {"ingress": {"controller": controller}}}}
    return next((c for c in audit_report.evaluate(values, ROOT) if c.key == KEY), None)


def collect(classes: str | None, gateway: str = "", namespace: str = "", empty: str = "") -> str:
    """Run the collector's ingress section against a stub kubectl."""
    text = (SCRIPTS / "cluster-audit-k8s.sh").read_text()
    section = text[text.index("# Ingress Controller detection"):text.index("# Count ingress resources")]
    with tempfile.TemporaryDirectory() as tmp:
        stub = Path(tmp, "kubectl")
        Path(tmp, "classes.json").write_text(classes or "")
        stub.write_text(
            "#!/bin/bash\n"
            'case "$2" in\n'
            f"  ingressclass) {'exit 1' if classes is None else f'cat {tmp}/classes.json'} ;;\n"
            f'  namespace) [[ "$3" == "{namespace or "-"}" || "$3" == "{empty or "-"}" ]] ;;\n'
            f'  pods) [[ "$4" == "{namespace or "-"}" ]] && echo pod/x; true ;;\n'
            f"  gatewayclass) printf %s '{gateway}' ;;\n"
            "esac\n"
        )
        stub.chmod(0o755)
        script = "print_section(){ :; }; print_info(){ :; }; print_warn(){ :; }; print_detail(){ :; }\n"
        script += section + 'echo "$INGRESS_CONTROLLER"\n'
        env = dict(os.environ, PATH=f"{tmp}:{os.environ['PATH']}")
        return subprocess.run(["bash", "-c", script], env=env, capture_output=True,
                              text=True, check=True).stdout.strip()


class IngressControllerRuleTests(unittest.TestCase):
    def test_mapped_to_criterion(self) -> None:
        self.assertEqual(audit_findings.CHECK_CRITERIA[KEY], "ingress-controller")

    def test_real_controller_passes(self) -> None:
        for controller in ("nginx", "traefik", "other", "gateway-api:example.com/gw"):
            self.assertEqual(grade(controller).status, audit_report.PASS, controller)

    def test_none_warns(self) -> None:
        check = grade("none")
        self.assertEqual(check.status, audit_report.WARNING)
        finding = {f.key: f for f in audit_findings.detect_findings(
            {"audit_data": {"networking": {"ingress": {"controller": "none"}}}})}[KEY]
        self.assertIn("ingress controller", finding.recommendation)

    def test_unknown_is_unverified_warning(self) -> None:
        self.assertEqual(grade("unknown").status, audit_report.WARNING)

    def test_absent_is_not_graded(self) -> None:
        self.assertIsNone(grade(None))

    def test_slurm_harness_skips(self) -> None:
        values = {"cluster": {"orchestrator": "slurm"},
                  "audit_data": {"networking": {"ingress": {"controller": "none"}}}}
        check = next(c for c in audit_report.evaluate(values, ROOT) if c.key == KEY)
        self.assertEqual(check.status, audit_report.SKIPPED)


class IngressCollectorTests(unittest.TestCase):
    def test_ingress_class_controller(self) -> None:
        classes = ('{"items":[{"metadata":{"name":"nginx","annotations":'
                   '{"ingressclass.kubernetes.io/is-default-class":"true"}},'
                   '"spec":{"controller":"k8s.io/ingress-nginx"}}]}')
        self.assertEqual(collect(classes), "nginx")

    def test_gateway_class_fallback(self) -> None:
        self.assertEqual(collect('{"items":[]}', gateway="example.com/gw"),
                         "gateway-api:example.com/gw")

    def test_empty_cluster_is_none(self) -> None:
        self.assertEqual(collect('{"items":[]}'), "none")
        self.assertEqual(collect('{"items":[]}', empty="ingress-nginx"), "none")

    def test_failed_list_is_unknown(self) -> None:
        self.assertEqual(collect(None), "unknown")
        self.assertEqual(collect(None, namespace="ingress-nginx"), "nginx")


if __name__ == "__main__":
    unittest.main()
