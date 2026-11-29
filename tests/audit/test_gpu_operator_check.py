#!/usr/bin/env python3
"""The gpu-operator criterion graded by the default k8s audit."""

from __future__ import annotations

import bashtest
import unittest
from pathlib import Path

from cmax import audit_report, runtime_paths

ROOT = Path(__file__).resolve().parents[2]
RUNTIME_ROOT = runtime_paths.package_runtime_root()
K8S_SCRIPT = ROOT / "cmax" / "scripts" / "1-audit" / "cluster-audit-k8s.sh"
KEY = "operators.gpuOperator.installed"


def check(installed, *, tenancy=None, harness: str = "k8s"):
    data = {"operators": {"gpuOperator": {"installed": installed, "namespace": "gpu-operator"}}}
    if tenancy is not None:
        data["provider"] = {"vclusterTenancy": tenancy}
    checks = audit_report.evaluate({"audit_data": data}, RUNTIME_ROOT, harness=harness)
    return next(c for c in checks if c.key == KEY)


HOST_NODES = {"detected": True, "mode": "host-nodes"}
PRIVATE = {"detected": True, "mode": "private"}


class GpuOperatorCheckTests(unittest.TestCase):
    def test_installed_passes(self) -> None:
        for tenancy in (None, HOST_NODES, PRIVATE):
            self.assertEqual(check(True, tenancy=tenancy).status, audit_report.PASS)

    def test_absent_fails(self) -> None:
        for tenancy in (None, {"detected": False, "mode": "none"}, PRIVATE):
            self.assertEqual(check(False, tenancy=tenancy).status, audit_report.FAIL)

    def test_absent_on_host_synced_vcluster_warns(self) -> None:
        for tenancy in (HOST_NODES, {"detected": True}):
            self.assertEqual(check(False, tenancy=tenancy).status, audit_report.WARNING)

    def test_unlistable_namespaces_are_not_a_fail(self) -> None:
        self.assertEqual(check("unknown").status, audit_report.WARNING)

    def test_not_graded_on_slurm(self) -> None:
        self.assertEqual(check(False, harness="slurm").status, audit_report.SKIPPED)

    def test_discovery_finds_custom_namespace_by_component_label(self) -> None:
        function = bashtest.extract_function(K8S_SCRIPT, "find_gpu_operator_namespace")
        run = bashtest.run_bash(
            function + "find_gpu_operator_namespace",
            stubs={"kubectl": '[[ "$*" == *"component=gpu-operator"* ]] && echo ops-gpu || exit 1'},
        )
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(run.stdout.strip(), "ops-gpu")

    def test_discovery_skips_empty_leftover_namespace(self) -> None:
        function = bashtest.extract_function(K8S_SCRIPT, "find_gpu_operator_namespace")
        for pods, found in (("true", ""), ("echo pod/x", "gpu-operator"), ("exit 1", "gpu-operator")):
            kubectl = ('case "$2" in namespace) [[ "$3" == gpu-operator ]] ;; '
                       f'pods) [[ "$4" == gpu-operator ]] && {{ {pods}; }} ;; *) exit 1 ;; esac')
            run = bashtest.run_bash(function + "find_gpu_operator_namespace", stubs={"kubectl": kubectl})
            self.assertEqual(run.stdout.strip(), found)


if __name__ == "__main__":
    unittest.main()
