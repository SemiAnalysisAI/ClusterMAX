#!/usr/bin/env python3
"""Tests for the Kubernetes bin packing finding and report row."""

from __future__ import annotations

import unittest
from pathlib import Path

import bashtest
from cmax import audit_report, runtime_paths

ROOT = runtime_paths.package_runtime_root()
AUDIT_SCRIPTS = Path(__file__).resolve().parents[2] / "cmax" / "scripts" / "1-audit"
audit_findings = bashtest.load_python_script(
    AUDIT_SCRIPTS / "audit_findings.py", "audit_findings_bin_packing"
)
KEY = "networking.binPacking"
BLOCK = bashtest.extract_block(
    AUDIT_SCRIPTS / "cluster-audit-k8s.sh",
    "# 9. Bin packing:",
    "unset BINPACK_CM_JSON",
)


def values(binpacking, harness="k8s"):
    net = {} if binpacking is None else {"binPacking": binpacking}
    return {"cluster": {"orchestrator": harness}, "audit_data": {"networking": net}}


def row(v, harness="k8s"):
    checks = audit_report.evaluate(v, ROOT, category="networking", harness=harness)
    return {c.key: c for c in checks}.get(KEY)


def collect(shards, configmaps, volcano=""):
    stub = (
        'case "$*" in *schedulingshards*) printf %s "$SHARDS";; '
        '*configmap*) [ -n "$CMS" ] && printf %s "$CMS" || exit 1;; esac'
    )
    run = bashtest.run_bash(
        "print_info() { :; }\nBIN_PACKING=false\nBINPACK_MECHANISMS=()\n"
        f"VOLCANO_CONF={volcano!r}\n" + BLOCK
        + 'echo "$BIN_PACKING_JSON ${BINPACK_MECHANISMS[*]}"',
        stubs={"kubectl": stub},
        env={"SHARDS": shards, "CMS": configmaps},
    )
    return run.stdout.strip()


class BinPackingCollectorTests(unittest.TestCase):
    def test_kai_default_placement_is_binpack(self) -> None:
        shards = '{"items": [{"spec": {}}]}'
        self.assertEqual(collect(shards, '{"items": []}'), "true kai-binpack")

    def test_kai_spread_and_no_scoring_is_false(self) -> None:
        shards = '{"items": [{"spec": {"placementStrategy": {"gpu": "spread"}}}]}'
        self.assertEqual(collect(shards, '{"items": []}'), "false")

    def test_most_allocated_scoring(self) -> None:
        cms = (
            '{"items": [{"data": {"c.yaml": "kind: KubeSchedulerConfiguration\\n'
            'scoringStrategy:\\n  type: MostAllocated"}}]}'
        )
        self.assertEqual(collect("", cms), "true kube-scheduler-mostallocated")

    def test_unreadable_configmaps_are_unknown(self) -> None:
        self.assertEqual(collect("", ""), '"unknown"')


class BinPackingTests(unittest.TestCase):
    def test_pass(self) -> None:
        self.assertNotIn(KEY, {f.key for f in audit_findings.detect_findings(values(True))})
        self.assertEqual(row(values(True)).status, audit_report.PASS)

    def test_absent_policy_warns_and_never_fails(self) -> None:
        finding = {f.key: f for f in audit_findings.detect_findings(values(False))}[KEY]
        self.assertEqual(finding.severity, audit_findings.CONFIG)
        self.assertEqual(row(values(False)).status, audit_report.WARNING)

    def test_unreadable_config_is_unverified(self) -> None:
        self.assertNotIn(KEY, {f.key for f in audit_findings.detect_findings(values("unknown"))})
        check = row(values("unknown"))
        self.assertEqual(check.status, audit_report.WARNING)
        self.assertIn("unverified", check.assessment)

    def test_missing_value_has_no_row(self) -> None:
        self.assertIsNone(row(values(None)))

    def test_other_harnesses_skip(self) -> None:
        for harness in ("slurm", "standalone"):
            self.assertEqual(row(values(False, harness), harness).status, audit_report.SKIPPED)
            self.assertNotIn(
                KEY, {f.key for f in audit_findings.detect_findings(values(False, harness))}
            )


if __name__ == "__main__":
    unittest.main()
