#!/usr/bin/env python3
"""Tests for the prolog-fast check: collector timing and finding rule."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
AUDIT_SCRIPTS = REPO_ROOT / "cmax" / "scripts" / "1-audit"
SLURM_SCRIPT = AUDIT_SCRIPTS / "cluster-audit-slurm.sh"

sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import bashtest  # noqa: E402
from cmax import audit_report, runtime_paths  # noqa: E402

ROOT = runtime_paths.package_runtime_root()
audit_findings = bashtest.load_python_script(
    AUDIT_SCRIPTS / "audit_findings.py", "audit_findings_prolog_fast"
)

KEY = "healthChecks.prologFast"
PRINT_STUBS = "\n".join(
    f"{name}() {{ :; }}" for name in ("print_section", "print_detail", "print_warn", "print_info")
)


def values(fast, sec="12", harness="slurm"):
    return {
        "cluster": {"orchestrator": harness},
        "audit_data": {"healthChecks": {"prologFast": fast, "prologRuntimeSec": sec}},
    }


def status(vals, harness="slurm"):
    checks = audit_report.evaluate(vals, ROOT, harness=harness)
    return {check.key: check.status for check in checks}.get(KEY)


class PrologFastRuleTests(unittest.TestCase):
    def test_slow_prolog_warns_with_runtime(self) -> None:
        found = {f.key: f for f in audit_findings.detect_findings(values("false", "41"))}
        self.assertEqual(found[KEY].severity, audit_findings.CONFIG)
        self.assertIn("41s", found[KEY].detected)
        self.assertEqual(status(values("false", "41")), audit_report.WARNING)

    def test_fast_prolog_passes(self) -> None:
        self.assertNotIn(KEY, {f.key for f in audit_findings.detect_findings(values("true"))})
        self.assertEqual(status(values("true")), audit_report.PASS)

    def test_unmeasured_prolog_is_unverified(self) -> None:
        vals = values("unknown", "unmeasured")
        self.assertNotIn(KEY, {f.key for f in audit_findings.detect_findings(vals)})
        self.assertEqual(status(vals), audit_report.WARNING)
        self.assertIsNone(status({"cluster": {"orchestrator": "slurm"}, "audit_data": {}}))

    def test_rule_is_slurm_only(self) -> None:
        vals = values("n/a", "n/a", "standalone")
        self.assertEqual(audit_findings.detect_findings(vals), [])
        self.assertEqual(status(vals, "standalone"), audit_report.SKIPPED)
        self.assertEqual(audit_findings.CHECK_CRITERIA[KEY], "prolog-fast")


class PrologTimingTests(unittest.TestCase):
    def run_block(self, start: str, flags: str = "()") -> str:
        block = bashtest.extract_block(
            SLURM_SCRIPT, 'PROLOG_RUNTIME_SEC="unmeasured"', "# NHC (Node Health Check)"
        )
        run = bashtest.run_bash(
            PRINT_STUBS
            + "\nGPU_PARTITION=gpu; WORKER_CHECK_OK=true; GPUS_PER_NODE=8\n"
            + f"DEFAULT_GPUS_PER_NODE=8; AUDIT_SRUN_FLAGS={flags}; GPU_SRUN_SCOPE_ARGS=(-p gpu)\n"
            + block
            + '\nprintf "%s %s\\n" "$PROLOG_RUNTIME_SEC" "$PROLOG_FAST"',
            stubs={
                "srun": f"echo {start}",
                # First call is the submit time, second the return time.
                "date": 'f="$(dirname "$0")/n"; if [[ -e $f ]]; then echo 140; else touch "$f"; echo 100; fi',
            },
        )
        self.assertEqual(run.returncode, 0, run.stderr)
        return run.stdout.strip()

    def test_queue_wait_is_excluded_when_start_time_is_known(self) -> None:
        self.assertEqual(self.run_block("125"), "15 true")

    def test_wall_clock_is_used_without_a_start_time(self) -> None:
        self.assertEqual(self.run_block(""), "40 false")

    def test_start_time_is_ignored_inside_an_existing_allocation(self) -> None:
        self.assertEqual(self.run_block("125", "(--jobid=7 --overlap)"), "40 false")


if __name__ == "__main__":
    unittest.main()
