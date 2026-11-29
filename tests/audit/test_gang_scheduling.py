#!/usr/bin/env python3
"""Gang scheduling: k8s collector probe and the graded audit check."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
import bashtest  # noqa: E402

from cmax import audit_report, runtime_paths  # noqa: E402

RUNTIME_ROOT = runtime_paths.package_runtime_root()
SCRIPT = (
    Path(__file__).resolve().parents[2] / "cmax" / "scripts" / "1-audit" / "cluster-audit-k8s.sh"
)
PROBE = bashtest.extract_block(SCRIPT, "# BEGIN gang API probe", "# END gang API probe")
KEY = "networking.gangScheduling"


def probe(api_resources: str, *, gang: str = "false", volcano_conf: str = "") -> str:
    stub = f"printf '%s' {api_resources!r}\n" if api_resources else "exit 1\n"
    run = bashtest.run_bash(
        "set -euo pipefail\nprint_info() { :; }\n"
        f"GANG_SCHEDULING={gang}; GANG_MECHANISMS=(); VOLCANO_CONF={volcano_conf!r}\n"
        + PROBE
        + 'echo "$GANG_SCHEDULING ${GANG_MECHANISMS[*]}"',
        stubs={"kubectl": stub},
    )
    assert run.returncode == 0, run.stderr
    return run.stdout.strip()


class GangProbeTests(unittest.TestCase):
    def test_coscheduling_podgroup_api_passes(self) -> None:
        out = probe("podgroups  pg,pgs  scheduling.x-k8s.io/v1alpha1  true  PodGroup\n")
        self.assertEqual(out, "true coscheduling")

    def test_kai_podgroup_api_passes(self) -> None:
        out = probe("podgroups  pg  scheduling.run.ai/v2alpha2  true  PodGroup\n")
        self.assertEqual(out, "true kai-scheduler")

    def test_unreadable_api_list_is_unknown(self) -> None:
        self.assertEqual(probe(""), "unknown")

    def test_volcano_without_readable_config_is_unknown(self) -> None:
        out = probe("podgroups  pg  scheduling.volcano.sh/v1beta1  true  PodGroup\n")
        self.assertEqual(out, "unknown")

    def test_volcano_config_without_gang_stays_false(self) -> None:
        out = probe(
            "podgroups  pg  scheduling.volcano.sh/v1beta1  true  PodGroup\n",
            volcano_conf="actions: enqueue",
        )
        self.assertEqual(out, "false")

    def test_no_gang_api_stays_false(self) -> None:
        self.assertEqual(probe("pods  po  v1  true  Pod\n"), "false")

    def test_earlier_detection_is_kept(self) -> None:
        self.assertEqual(probe("", gang="true"), "true")


class GangCheckTests(unittest.TestCase):
    def check(self, networking: dict, harness: str = "k8s"):
        values = {"audit_data": {"networking": networking}}
        return next(
            c
            for c in audit_report.evaluate(values, RUNTIME_ROOT, harness=harness)
            if c.key == KEY
        )

    def test_detected_passes(self) -> None:
        check = self.check({"gangScheduling": True, "gangMechanisms": ["kueue"]})
        self.assertEqual(check.status, audit_report.PASS)

    def test_absent_fails(self) -> None:
        check = self.check({"gangScheduling": False, "gangMechanisms": []})
        self.assertEqual(check.status, audit_report.FAIL)
        self.assertIn("No gang scheduler was found", check.assessment)

    def test_unknown_is_not_a_fail(self) -> None:
        check = self.check({"gangScheduling": "unknown"})
        self.assertEqual(check.status, audit_report.WARNING)

    def test_not_collected_is_skipped(self) -> None:
        check = self.check({"topologyAware": True})
        self.assertEqual(check.status, audit_report.SKIPPED)
        self.assertEqual(check.observed, "not collected")

    def test_slurm_is_not_applicable(self) -> None:
        check = self.check({"gangScheduling": False}, harness="slurm")
        self.assertEqual(check.status, audit_report.SKIPPED)


if __name__ == "__main__":
    unittest.main()
