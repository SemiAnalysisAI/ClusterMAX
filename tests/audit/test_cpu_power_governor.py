#!/usr/bin/env python3
"""cpu-power-governor: the compute-node cpufreq governor rule."""

from __future__ import annotations

import unittest

from cmax import audit_report, runtime_paths

RUNTIME_ROOT = runtime_paths.package_runtime_root()
KEY = "computeNodeCpu.governors"


def audit(**cpu):
    return {"cluster": {"orchestrator": "slurm"}, "audit_data": {"computeNodeCpu": cpu}}


def row(values):
    return next(
        (c for c in audit_report.evaluate(values, RUNTIME_ROOT) if c.key == KEY), None
    )


class CpuPowerGovernorTests(unittest.TestCase):
    def setUp(self) -> None:
        self.findings = audit_report._load_findings(RUNTIME_ROOT)

    def test_rule_maps_to_the_criterion(self) -> None:
        self.assertEqual(self.findings.CHECK_CRITERIA[KEY], "cpu-power-governor")

    def test_performance_passes(self) -> None:
        check = row(audit(governors="performance", packagePowerLimitW="350"))
        self.assertEqual(check.status, audit_report.PASS)
        self.assertEqual(check.category, "hardware")
        self.assertEqual(self.findings.detect_findings(audit(governors="performance")), [])

    def test_any_powersave_cpu_is_flagged(self) -> None:
        for governors in ("powersave", "performance,powersave"):
            values = audit(governors=governors, packagePowerLimitW="300")
            self.assertEqual(row(values).status, audit_report.WARNING)
            (finding,) = [
                f for f in self.findings.detect_findings(values) if f.key == KEY
            ]
            self.assertIn(governors, finding.detected)
            self.assertIn("300 W", finding.detected)
            self.assertIn("performance", finding.recommendation)

    def test_unknown_is_unverified_and_absent_is_not_reported(self) -> None:
        check = row(audit(governors="unknown"))
        self.assertEqual(check.status, audit_report.WARNING)
        self.assertIn("unverified", check.assessment)
        self.assertEqual(self.findings.detect_findings(audit(governors="unknown")), [])
        self.assertIsNone(row({"audit_data": {}}))


if __name__ == "__main__":
    unittest.main()
