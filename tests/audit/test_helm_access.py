#!/usr/bin/env python3
"""helm-access: collector status and graded rule."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
import bashtest  # noqa: E402

from cmax import audit_report, runtime_paths  # noqa: E402

AUDIT_SCRIPTS = Path(__file__).resolve().parents[2] / "cmax" / "scripts" / "1-audit"
SCRIPT = AUDIT_SCRIPTS / "cluster-audit-k8s.sh"
audit_findings = bashtest.load_python_script(
    AUDIT_SCRIPTS / "audit_findings.py", "audit_findings_helm_access"
)
HELM_BLOCK = bashtest.extract_block(
    SCRIPT, 'HELM_INSTALLED="false"', 'print_warn "helm: not found"'
) + "fi\n"
KEY = "access.helm.status"


def _values(status: str) -> dict:
    return {
        "cluster": {"orchestrator": "k8s"},
        "audit_data": {"access": {"helm": {"status": status}}},
    }


class HelmRuleTests(unittest.TestCase):
    def finding(self, status: str):
        found = [f for f in audit_findings.detect_findings(_values(status)) if f.key == KEY]
        return found[0] if found else None

    def check(self, status: str):
        return next(
            c for c in audit_report.evaluate(_values(status), runtime_paths.package_runtime_root())
            if c.key == KEY
        )

    def test_cluster_wide_and_namespace_access_pass(self) -> None:
        for status in ("pass", "namespace"):
            self.assertIsNone(self.finding(status))
            self.assertEqual(self.check(status).status, audit_report.PASS)

    def test_failed_list_is_a_fail(self) -> None:
        finding = self.finding("fail")
        self.assertEqual(finding.severity, audit_findings.MISSING)
        self.assertIn("current namespace", finding.detected)
        self.assertEqual(self.check("fail").status, audit_report.FAIL)

    def test_unverified_states_warn(self) -> None:
        for status in ("timeout", "not-installed"):
            self.assertEqual(self.finding(status).severity, audit_findings.CONFIG)
            self.assertEqual(self.check(status).status, audit_report.WARNING)

    def test_rule_is_k8s_only_and_mapped(self) -> None:
        self.assertEqual(audit_findings.CHECK_CRITERIA[KEY], "helm-access")
        values = _values("fail")
        values["cluster"]["orchestrator"] = "slurm"
        self.assertFalse([f for f in audit_findings.detect_findings(values) if f.key == KEY])


class HelmCollectorTests(unittest.TestCase):
    def run_block(self, helm_stub: str | None) -> str:
        stubs = {"timeout": 'shift; exec "$@"', "head": "exec /usr/bin/head \"$@\"",
                 "tr": "exec /usr/bin/tr \"$@\""}
        if helm_stub is not None:
            stubs["helm"] = helm_stub
        run = bashtest.run_bash(
            "set -e\nJSON_ONLY=true\nprint_info() { :; }\nprint_warn() { :; }\n"
            + HELM_BLOCK
            + 'echo "$HELM_STATUS"',
            stubs=stubs,
            path_only=True,
        )
        self.assertEqual(run.returncode, 0, run.stderr)
        return run.stdout.strip().splitlines()[-1]

    def test_status_values(self) -> None:
        version = '[[ "$1" == version ]] && { echo v3.15.0; exit 0; }\n'
        self.assertEqual(self.run_block(version + "exit 0"), "pass")
        self.assertEqual(
            self.run_block(version + 'for a; do [[ "$a" == --all-namespaces ]] && exit 1; done; exit 0'),
            "namespace",
        )
        self.assertEqual(self.run_block(version + "exit 1"), "fail")
        self.assertEqual(self.run_block(version + "exit 124"), "timeout")
        self.assertEqual(self.run_block(None), "not-installed")

    def test_status_is_emitted_in_json(self) -> None:
        text = SCRIPT.read_text()
        self.assertIn('"status": "${HELM_STATUS}"', text)


if __name__ == "__main__":
    unittest.main()
