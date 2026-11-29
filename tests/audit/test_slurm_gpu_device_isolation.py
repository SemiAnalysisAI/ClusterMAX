#!/usr/bin/env python3
"""Tests for the Slurm GPU device isolation check.

The collector functions run under real bash. The finding rules run on the JSON
that the collector writes.
"""

from __future__ import annotations

import json
import re
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
AUDIT_SCRIPTS = REPO_ROOT / "cmax" / "scripts" / "1-audit"
SLURM_SCRIPT = AUDIT_SCRIPTS / "cluster-audit-slurm.sh"
COMMON_PATH = AUDIT_SCRIPTS / "audit-common.sh"

sys.path.insert(0, str(REPO_ROOT))
import bashtest  # noqa: E402
from cmax import audit_report, runtime_paths  # noqa: E402

audit_findings = bashtest.load_python_script(
    AUDIT_SCRIPTS / "audit_findings.py", "audit_findings_slurm_gpu_device_isolation"
)

KEY = "security.slurmGpuDeviceIsolation.status"

# The format that `scontrol show config` prints.
SCONTROL_CONFIG = """\
TaskPlugin              = task/cgroup,task/affinity
TopologyPlugin          = topology/tree

Cgroup Support Configuration:
ConstrainCores          = yes
ConstrainDevices        = {value}
ConstrainRAMSpace       = yes
"""


def _constrain_devices(config: str, conf_file: Path) -> str:
    run = bashtest.run_bash(
        bashtest.extract_function(SLURM_SCRIPT, "slurm_constrain_devices")
        + f'SLURM_CONFIG_FULL="$CONFIG"; SLURM_CONF_FILE="{conf_file}"\n'
        + "slurm_constrain_devices\n",
        env={"CONFIG": config},
    )
    assert run.returncode == 0, run.stderr
    return run.stdout.strip()


def _collect(task_plugin: str, config: str, gpu_partition: str) -> tuple[dict, str]:
    """Run the collector block, then return the JSON object that it writes."""
    block = bashtest.extract_block(
        SLURM_SCRIPT, "# GPU device isolation between jobs", "\nfi\n"
    )
    run = bashtest.run_bash(
        f'source "{COMMON_PATH}"\n'
        + bashtest.extract_function(SLURM_SCRIPT, "slurm_constrain_devices")
        + bashtest.extract_function(SLURM_SCRIPT, "slurm_gpu_device_isolation_status")
        + 'SLURM_CONFIG_FULL="$CONFIG"; SLURM_CONF_FILE=/nonexistent/slurm.conf\n'
        + 'SLURM_CONSTRAIN_DEVICES=$(slurm_constrain_devices)\n'
        + block
        + "build_audit_json 2>/dev/null\n",
        env={
            "CONFIG": config,
            "TASK_PLUGIN": task_plugin,
            "GPU_PARTITION": gpu_partition,
        },
        timeout=120,
    )
    assert run.returncode == 0, run.stderr
    match = re.search(r'"slurmGpuDeviceIsolation": (\{[^}]*\})', run.stdout)
    assert match, "build_audit_json did not write security.slurmGpuDeviceIsolation"
    return json.loads(match.group(1)), run.stdout


def _findings(block: dict) -> list:
    values = {"audit": {"type": "slurm"}, "security": {"slurmGpuDeviceIsolation": block}}
    return [f for f in audit_findings.detect_findings(values) if f.key == KEY]


class ConstrainDevicesReadTests(unittest.TestCase):
    def test_scontrol_output_gives_the_value(self) -> None:
        missing = Path("/nonexistent/slurm.conf")
        for value in ("yes", "no"):
            with self.subTest(value=value):
                config = SCONTROL_CONFIG.format(value=value)
                self.assertEqual(_constrain_devices(config, missing), value)

    def test_cgroup_conf_is_read_when_scontrol_has_no_value(self) -> None:
        cases = {
            "ConstrainCores=yes\nConstrainDevices=yes\n": "yes",
            # Slurm option names and values are not case-sensitive.
            "  constraindevices = YES  # GPUs\n": "yes",
            "#ConstrainDevices=yes\nConstrainDevices=no\n": "no",
            # Slurm documents "no" as the default.
            "ConstrainCores=yes\n": "no",
        }
        for text, expected in cases.items():
            with self.subTest(text=text), tempfile.TemporaryDirectory() as tmp:
                (Path(tmp) / "cgroup.conf").write_text(text)
                observed = _constrain_devices(
                    "TaskPlugin  =  task/cgroup\n", Path(tmp) / "slurm.conf"
                )
                self.assertEqual(observed, expected)

    def test_unreadable_configuration_is_unknown(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            observed = _constrain_devices(
                "TaskPlugin  =  task/cgroup\n", Path(tmp) / "slurm.conf"
            )
        self.assertEqual(observed, "unknown")


class CollectorToFindingTests(unittest.TestCase):
    def test_enforced_isolation_passes_with_no_finding(self) -> None:
        block, _ = _collect(
            "task/cgroup,task/affinity", SCONTROL_CONFIG.format(value="yes"), "gpu"
        )
        self.assertEqual(
            block,
            {
                "status": "pass",
                "constrainDevices": "yes",
                "taskPlugin": "task/cgroup,task/affinity",
            },
        )
        self.assertEqual(_findings(block), [])

    def test_missing_device_constraint_fails(self) -> None:
        cases = {
            "ConstrainDevices is no": ("task/cgroup", "no"),
            "TaskPlugin has no task/cgroup": ("task/affinity", "yes"),
        }
        for name, (task_plugin, value) in cases.items():
            with self.subTest(case=name):
                block, output = _collect(
                    task_plugin, SCONTROL_CONFIG.format(value=value), "gpu"
                )
                self.assertEqual(block["status"], "fail")
                self.assertIn("GPU device isolation: Not enforced", output)
                findings = _findings(block)
                self.assertEqual(len(findings), 1)
                self.assertEqual(
                    findings[0].detected,
                    f"TaskPlugin={task_plugin}, ConstrainDevices={value}",
                )
                self.assertIn("ConstrainDevices=yes", findings[0].recommendation)

    def test_unread_configuration_is_reported_as_unverified(self) -> None:
        cases = {
            "ConstrainDevices was not read": "task/cgroup",
            "TaskPlugin was not read": "unknown",
        }
        for name, task_plugin in cases.items():
            with self.subTest(case=name):
                config = (
                    "ProctrackType = proctrack/cgroup\n"
                    if task_plugin == "task/cgroup"
                    else SCONTROL_CONFIG.format(value="yes")
                )
                block, _ = _collect(task_plugin, config, "gpu")
                self.assertEqual(block["status"], "unknown")
                findings = _findings(block)
                self.assertEqual(len(findings), 1)
                self.assertIn("could not be verified", findings[0].title)

    def test_cluster_with_no_gpu_partition_is_not_applicable(self) -> None:
        block, output = _collect("task/affinity", SCONTROL_CONFIG.format(value="no"), "")
        self.assertEqual(block["status"], "not_applicable")
        self.assertNotIn("GPU device isolation", output)
        self.assertEqual(_findings(block), [])

    def test_report_grades_the_check_on_slurm_only(self) -> None:
        values = {
            "audit_data": {
                "security": {
                    "slurmGpuDeviceIsolation": {
                        "status": "fail",
                        "constrainDevices": "no",
                        "taskPlugin": "task/cgroup",
                    }
                }
            }
        }
        statuses = {}
        for harness in ("slurm", "k8s", "standalone"):
            statuses[harness] = {
                check.key: check.status
                for check in audit_report.evaluate(
                    values, runtime_paths.package_runtime_root(), category="security", harness=harness
                )
            }.get(KEY)
        self.assertEqual(
            statuses,
            {
                "slurm": audit_report.WARNING,
                "k8s": audit_report.SKIPPED,
                "standalone": audit_report.SKIPPED,
            },
        )


if __name__ == "__main__":
    unittest.main()
