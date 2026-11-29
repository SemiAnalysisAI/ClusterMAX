#!/usr/bin/env python3
"""Idle GPU thermal grading: per-class verdict, finding, and report status."""

from __future__ import annotations

import bashtest
import unittest
from pathlib import Path

from cmax import audit_report, runtime_paths

AUDIT_SCRIPTS = Path(__file__).resolve().parents[2] / "cmax" / "scripts" / "1-audit"
merge_audit = bashtest.load_python_script(AUDIT_SCRIPTS / "merge_audit.py", "merge_audit_idle_thermals")
audit_findings = bashtest.load_python_script(AUDIT_SCRIPTS / "audit_findings.py", "audit_findings_idle_thermals")
KEY = "gpus.thermals.status"


def graded(model: str, temp, power, amd: bool = False) -> dict:
    audit = {"gpus": {"model": model, "amd": {"present": amd}, "thermals": {}}}
    if temp is not None:
        audit["gpus"]["thermals"]["idleTempMax"] = temp
    if power is not None:
        audit["gpus"]["thermals"]["idlePowerMax"] = power
    merge_audit.grade_idle_thermals(audit)
    return audit


def status(model: str, temp, power, amd: bool = False) -> str:
    return graded(model, temp, power, amd)["gpus"]["thermals"]["status"]


class IdleThermalGradeTests(unittest.TestCase):
    def test_hopper_envelope(self) -> None:
        self.assertEqual(status("NVIDIA-H100-80GB-HBM3", "32", "75"), "pass")
        self.assertEqual(status("NVIDIA-H100-80GB-HBM3", "38", "120"), "warn")
        self.assertEqual(status("NVIDIA-H100-80GB-HBM3", "38", "176.96"), "fail")
        self.assertEqual(status("NVIDIA-H200", "65", "80"), "fail")

    def test_blackwell_sxm_is_not_graded_on_the_hopper_envelope(self) -> None:
        self.assertEqual(status("NVIDIA-B200", "35", "140"), "pass")
        self.assertEqual(status("NVIDIA-B300-SXM6-AC", "40", "220"), "warn")
        self.assertEqual(status("NVIDIA-B200", "40", "400"), "fail")

    def test_grace_superchip_envelope(self) -> None:
        self.assertEqual(status("NVIDIA GB300", 38, 176.96), "pass")
        self.assertEqual(status("NVIDIA-GB200", "40", "300"), "warn")
        self.assertEqual(status("NVIDIA GB300", 45, 620), "fail")

    def test_amd_envelope(self) -> None:
        self.assertEqual(status("AMD-Instinct-MI355X", "57", "250", amd=True), "pass")
        self.assertEqual(status("AMD-Instinct-MI300X", "70", "250", amd=True), "warn")
        self.assertEqual(status("AMD-Instinct-MI300X", "85", "250", amd=True), "fail")

    def test_busy_gpus_are_unknown(self) -> None:
        audit = {"gpus": {"model": "NVIDIA-H100-80GB-HBM3", "thermals": {"idleTempMax": "63", "idlePowerMax": "693", "busyCount": "8"}}}
        merge_audit.grade_idle_thermals(audit)
        self.assertEqual(audit["gpus"]["thermals"]["status"], "unknown")
        self.assertEqual(status("NVIDIA-H100-80GB-HBM3", "32", "75"), "pass")

    def test_missing_readings_are_unknown(self) -> None:
        self.assertEqual(status("NVIDIA-H100", "unknown", "unknown"), "unknown")
        self.assertEqual(status("NVIDIA-H100", None, None), "unknown")
        self.assertEqual(graded("NVIDIA-H100", None, "60")["gpus"]["thermals"]["status"], "pass")
        self.assertNotIn("status", merge_audit.grade_idle_thermals({"gpus": {}}) or {})

    def test_message_names_class_and_reading(self) -> None:
        message = graded("NVIDIA-B200", "35", "140")["gpus"]["thermals"]["message"]
        self.assertIn("35C / 140W", message)
        self.assertIn("Blackwell SXM", message)


class IdleThermalFindingTests(unittest.TestCase):
    def keys(self, audit: dict) -> set[str]:
        return {f.key for f in audit_findings.detect_findings(audit)}

    def test_finding_fires_on_warn_and_fail_only(self) -> None:
        self.assertNotIn(KEY, self.keys(graded("NVIDIA-H100", "32", "75")))
        self.assertIn(KEY, self.keys(graded("NVIDIA-H100", "38", "120")))
        self.assertIn(KEY, self.keys(graded("NVIDIA-H100", "38", "400")))
        self.assertNotIn(KEY, self.keys(graded("NVIDIA-H100", "unknown", "unknown")))
        self.assertEqual(audit_findings.CHECK_CRITERIA[KEY], "idle-thermals")

    def test_report_status(self) -> None:
        root = runtime_paths.package_runtime_root()

        def report(audit: dict) -> str:
            checks = audit_report.evaluate({"audit_data": audit}, root)
            return next(c.status for c in checks if c.key == KEY)

        self.assertEqual(report(graded("NVIDIA-H100", "32", "75")), audit_report.PASS)
        self.assertEqual(report(graded("NVIDIA-H100", "38", "120")), audit_report.WARNING)
        self.assertEqual(report(graded("NVIDIA-H100", "38", "400")), audit_report.FAIL)
        self.assertEqual(report(graded("NVIDIA-H100", None, None)), audit_report.WARNING)


if __name__ == "__main__":
    unittest.main()
