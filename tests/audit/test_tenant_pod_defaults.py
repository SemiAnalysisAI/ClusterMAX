"""Tenant pod parsing, admission, manifests, and report integration."""

from __future__ import annotations

import os
import sys
import unittest
from pathlib import Path
from unittest import mock

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import bashtest  # noqa: E402
from cmax import audit_report, runtime_paths  # noqa: E402

SCRIPT_DIR = Path(__file__).resolve().parents[2] / "cmax" / "scripts" / "1-audit"
CHECK_PATH = SCRIPT_DIR / "checks" / "system" / "tenant_pod_defaults.py"
check = bashtest.load_python_script(CHECK_PATH, "tenant_pod_defaults_under_test")
REPORT_RUNTIME_ROOT = runtime_paths.package_runtime_root()

STOCK_DEFAULTS_STDOUT = """\
TENANT_MEMLOCK_SOFT_KB=8192
TENANT_MEMLOCK_HARD_KB=8192
TENANT_SHM_KB=65536
TENANT_CAP_EFF=00000000a80425fb
TENANT_IB_UVERBS=0
TENANT_RDMA_CM=false
TENANT_GDRDRV=false
TENANT_NVIDIA_DEVS=8
TENANT_UID=0
"""

EMPTY_TUNED = {
    "attempted": False, "admitted": False, "ready": False,
    "reason": "", "node": "", "rdmaResourceRequested": "", "facts": None,
}


def stock_facts():
    return check.pod_facts(check.parse_facts(STOCK_DEFAULTS_STDOUT))


def evaluate(default_facts, tuned=EMPTY_TUNED, *, gpu_requested=True, rdma_resources=(), **extra):
    return check.evaluate_checks(
        default_facts, dict(tuned),
        gpu_requested=gpu_requested, rdma_resources=list(rdma_resources),
        memlock_min_mb=65536, shm_min_mb=1024, **extra,
    )


def _aggregate(checks, default_pod):
    return check.aggregate(checks, default_pod=default_pod, tuned=dict(EMPTY_TUNED), errors=[], context={})


class ParseAndDecodeTests(unittest.TestCase):
    def test_parses_stock_defaults_unlimited_and_ignores_noise(self) -> None:
        facts = stock_facts()
        self.assertEqual(facts["memlockHardKb"], "8192")
        self.assertFalse(facts["memlockUnlimited"])
        self.assertEqual(facts["shmMb"], 64)
        self.assertIs(facts["capIpcLock"], False)
        self.assertIs(facts["capSysAdmin"], False)
        self.assertIs(facts["capSysResource"], False)
        self.assertEqual(facts["ibUverbsDevices"], 0)
        self.assertFalse(facts["gdrdrvDevice"])
        self.assertEqual(facts["nvidiaDevices"], 8)
        self.assertEqual(check.parse_facts("noise\nTENANT_SHM_KB=1024\nOTHER=x\n"), {"TENANT_SHM_KB": "1024"})
        self.assertTrue(check.pod_facts({"TENANT_MEMLOCK_HARD_KB": "unlimited"})["memlockUnlimited"])

    def test_capability_masks(self) -> None:
        for mask, expected in (
            ("00000000a80425fb", (False, False, False)),
            ("000001ffffffffff", (True, True, True)),
            ("0x4000", (True, False, False)),
            ("unknown", (None, None, None)),
        ):
            with self.subTest(mask=mask):
                self.assertEqual(
                    check.decode_caps(mask),
                    dict(zip(("ipc_lock", "sys_admin", "sys_resource"), expected)),
                )


class NodeScanTests(unittest.TestCase):
    def test_rdma_dra_and_gpu_resource_discovery(self) -> None:
        cases = (
            ("any-node", [
                {"nvidia.com/gpu": "8"},
                {"rdma/hca_shared_devices_a": "63", "nvidia.com/rdma_ib": "2"},
            ], ["nvidia.com/rdma_ib", "rdma/hca_shared_devices_a"]),
            ("non-rdma-names", [
                {"vpc.amazonaws.com/efa": "4", "nvidia.com/gpu": "8"},
                {"nvidia.com/mlnxics": "8"}, {"nvidia.com/hostdev": "8"}, {"nvidia.com/switchdev": "8"},
            ], ["nvidia.com/hostdev", "nvidia.com/mlnxics", "nvidia.com/switchdev", "vpc.amazonaws.com/efa"]),
            ("unrelated", [{"nvidia.com/gpu": "8", "cpu": "128",
                           "hugepages-2Mi": "4Gi", "nvidia.com/mig-1g.10gb": "7"}], []),
            ("zero", [{"rdma/rdma_nic": "0"}], []),
        )
        for name, resources, expected in cases:
            with self.subTest(case=name):
                nodes = {"items": [{"status": {"allocatable": v}} for v in resources]}
                self.assertEqual(check.cluster_rdma_resources(nodes), expected)

        self.assertEqual(
            check.filter_dra_rdma_class_names(
                ["mrdma.google.com", "dranet.net", "gpu.dra.net", "gpu.nvidia.com", ""]
            ),
            ["dranet.net", "gpu.dra.net", "mrdma.google.com"],
        )
        for resources, expected in (({"nvidia.com/gpu": "8"}, "nvidia.com/gpu"), ({"cpu": "128"}, "")):
            with self.subTest(gpu=resources):
                self.assertEqual(check.gpu_resource_key({"items": [{"status": {"allocatable": resources}}]}), expected)


class EvaluateChecksTests(unittest.TestCase):
    def test_memlock_and_shm_remedies_pass(self) -> None:
        for remedy in (
            {"memlockHardKb": "unlimited", "memlockUnlimited": True},
            {"capIpcLock": True},
            {"memlockHardKb": str(128 * 1024 * 1024)},
        ):
            with self.subTest(remedy=remedy):
                self.assertEqual(evaluate({**stock_facts(), **remedy})["memlock"]["status"], "pass")
        self.assertEqual(evaluate({**stock_facts(), "shmMb": 32768})["shm"]["status"], "pass")

    def test_rdma_device_states(self) -> None:
        tuned = {
            **EMPTY_TUNED, "attempted": True, "admitted": True, "ready": True, "node": "n1",
            "rdmaResourceRequested": "rdma/hca_shared_devices_a",
            "facts": {**stock_facts(), "ibUverbsDevices": 9},
        }
        self.assertEqual(
            evaluate(stock_facts(), tuned, rdma_resources=["rdma/hca_shared_devices_a"])["rdmaDevices"]["status"],
            "requestable",
        )
        self.assertEqual(
            evaluate(stock_facts(), rdma_resources=["rdma/rdma_nic"])["rdmaDevices"]["status"],
            "unknown",
        )
        dra = evaluate(stock_facts(), dra_rdma_classes=["mrdma.google.com"])["rdmaDevices"]
        self.assertEqual(dra["status"], "unknown")
        self.assertIn("mrdma.google.com", dra["detail"])

    def test_tuned_pod_admission_states(self) -> None:
        for name, state, fact_updates, extra, status, detail in (
            ("denied", {"attempted": True, "reason": "IPC_LOCK forbidden by policy"},
             None, {}, "warning", "IPC_LOCK forbidden by policy"),
            ("unschedulable", {"attempted": True, "admitted": True, "reason": "0/2 nodes available"},
             None, {}, "unknown", None),
            ("effective", {"attempted": True, "admitted": True, "ready": True, "node": "n1"},
             {"capIpcLock": True, "shmMb": 8192}, {}, "pass", None),
            ("privileged-ns", {"attempted": True, "admitted": True, "ready": True, "node": "n1"},
             {"capIpcLock": True, "shmMb": 8192}, {"privileged_namespace": True},
             "unknown", "privileged pod-security profile"),
            ("ineffective", {"attempted": True, "admitted": True, "ready": True, "node": "n1"},
             {}, {}, "warning", None),
        ):
            with self.subTest(case=name):
                facts = None if fact_updates is None else {**stock_facts(), **fact_updates}
                tuned = {**EMPTY_TUNED, **state, "facts": facts}
                result = evaluate(stock_facts(), tuned, **extra)["tunedPodAdmission"]
                self.assertEqual(result["status"], status)
                if detail is not None:
                    self.assertIn(detail, result["detail"])

    def test_missing_facts_grade_unknown(self) -> None:
        checks = evaluate(None)
        self.assertNotIn("fail", {entry["status"] for entry in checks.values()})
        for name in ("memlock", "shm", "rdmaDevices", "gdrcopyDevice"):
            self.assertEqual(checks[name]["status"], "unknown")


class AggregateTests(unittest.TestCase):
    def test_stock_defaults_aggregate_to_warning_with_no_failures(self) -> None:
        checks = evaluate(stock_facts())
        self.assertEqual(checks["memlock"]["status"], "warning")
        self.assertIn("8 MiB", checks["memlock"]["detail"])
        self.assertEqual(checks["shm"]["status"], "warning")
        self.assertIn("64 MiB", checks["shm"]["detail"])
        self.assertEqual(checks["rdmaDevices"]["status"], "absent")
        self.assertEqual(checks["gdrcopyDevice"]["status"], "absent")
        self.assertNotIn("fail", {entry["status"] for entry in checks.values()})
        result = _aggregate(checks, {"admitted": True, "ready": True, "reason": "", "node": "n1", "facts": stock_facts()})
        self.assertEqual(result["status"], "warning")
        self.assertEqual(result["failures"], [])
        self.assertTrue(result["warnings"])

    def test_unrun_is_unknown_and_clean_pod_passes(self) -> None:
        unrun = _aggregate({}, {"admitted": False, "ready": False, "reason": "kubectl get nodes failed", "node": "", "facts": None})
        self.assertEqual(unrun["status"], "unknown")
        self.assertIn("kubectl get nodes failed", unrun["message"])

        facts = {**stock_facts(), "memlockHardKb": "unlimited", "memlockUnlimited": True,
                 "shmMb": 32768, "ibUverbsDevices": 9, "gdrdrvDevice": True}
        passed = _aggregate(evaluate(facts), {"admitted": True, "ready": True, "reason": "", "node": "n1", "facts": facts})
        self.assertEqual(passed["status"], "pass")
        self.assertEqual(passed["failures"], [])


class PodManifestAndGateTests(unittest.TestCase):
    def test_default_and_tuned_pod_manifests(self) -> None:
        for gpu_key in ("nvidia.com/gpu", ""):
            with self.subTest(gpu_key=gpu_key):
                manifest = check.pod_manifest(
                    "default", "cmax-tenant-default-x", "img",
                    gpu_key=gpu_key, tuned=False, rdma_resource="", tuned_shm="8Gi",
                )
                container = manifest["spec"]["containers"][0]
                self.assertNotIn("securityContext", container)
                self.assertNotIn("volumes", manifest["spec"])
                self.assertFalse(manifest["spec"].get("hostNetwork", False))
                if gpu_key:
                    self.assertEqual(container["resources"]["limits"], {gpu_key: "1"})
                else:
                    self.assertNotIn("resources", container)

        tuned = check.pod_manifest(
            "default", "cmax-tenant-tuned-x", "img",
            gpu_key="nvidia.com/gpu", tuned=True, rdma_resource="rdma/rdma_nic", tuned_shm="8Gi",
        )
        container = tuned["spec"]["containers"][0]
        self.assertEqual(container["securityContext"], {"capabilities": {"add": ["IPC_LOCK"]}})
        self.assertEqual(
            tuned["spec"]["volumes"],
            [{"name": "shm", "emptyDir": {"medium": "Memory", "sizeLimit": "8Gi"}}],
        )
        self.assertEqual(container["resources"]["limits"], {"nvidia.com/gpu": "1", "rdma/rdma_nic": "1"})

    def test_harness_and_disable_gates(self) -> None:
        slurm = check.run_default_check("slurm")["tenant_pod_defaults"]
        self.assertEqual((slurm["status"], slurm["failures"]), ("not_applicable", []))
        with mock.patch.dict(os.environ, {"CLUSTERMAX_AUDIT_TENANT_POD_CHECK": "0"}):
            self.assertEqual(check.run_default_check("k8s")["tenant_pod_defaults"]["status"], "unknown")


def test_tenant_check_is_executable_and_excluded_from_security():
    runner = bashtest.load_python_script(SCRIPT_DIR / "run_checks.py", "tenant_run_checks")
    assert CHECK_PATH in runner.iter_checks(SCRIPT_DIR / "checks", "k8s", "orchestration")
    assert CHECK_PATH not in runner.iter_checks(SCRIPT_DIR / "checks", "k8s", "security")
    assert CHECK_PATH not in runner.iter_checks(SCRIPT_DIR / "checks", "slurm")


def test_tenant_warning_preserves_detail_and_recommendation():
    values = {"audit_data": {"tenant_pod_defaults": {
        "status": "warning",
        "checks": {"memlock": {"status": "warning", "detail": "The pod has an 8 MiB limit."}},
    }}}
    checks = audit_report.evaluate(values, REPORT_RUNTIME_ROOT, harness="k8s")
    result = next(c for c in checks if c.key == "tenant_pod_defaults.checks.memlock.status")
    assert result.status == audit_report.WARNING
    assert result.assessment == "The pod has an 8 MiB limit."
    assert result.recommendation


@pytest.mark.parametrize("ports", [None, "unknown", 0, "2", 2])
def test_absent_rdma_devices_do_not_crash_report(ports):
    values = {"audit_data": {
        "networking": {"hostRdma": {"activePorts": ports}},
        "tenant_pod_defaults": {"checks": {"rdmaDevices": {"status": "absent"}}},
    }}
    row = next(c for c in audit_report.evaluate(values, REPORT_RUNTIME_ROOT, harness="k8s")
               if c.key == "tenant_pod_defaults.checks.rdmaDevices.status")
    assert row.status == (audit_report.WARNING if ports in (2, "2") else audit_report.SKIPPED)
    if ports == 0:
        assert "no active RDMA" in row.assessment
    elif ports in (None, "unknown"):
        assert "unverified" in row.assessment.lower()


@pytest.mark.parametrize("loaded", [False, "false", None])
def test_gdrcopy_skip_uses_collected_host_path(loaded):
    values = {"audit_data": {
        "gpus": {"gdrcopy": {"gdrdrvLoaded": loaded}},
        "tenant_pod_defaults": {"checks": {"gdrcopyDevice": {"status": "absent"}}},
    }}
    row = next(c for c in audit_report.evaluate(values, REPORT_RUNTIME_ROOT, harness="k8s")
               if c.key == "tenant_pod_defaults.checks.gdrcopyDevice.status")
    assert row.status == audit_report.SKIPPED
    assert ("unverified" in row.assessment.lower()) if loaded is None else ("gdrdrv is not loaded" in row.assessment)


def test_aggregate_and_unreadable_policy_report_rendering():
    detail = "the namespace pod-security policy could not be read"
    unreadable = {"audit_data": {"tenant_pod_defaults": {
        "status": "unknown", "message": detail, "namespaceEnforcesPrivileged": None,
        "checks": {"tunedPodAdmission": {"status": "unknown", "detail": detail}},
    }}}
    rows = [r for r in audit_report.evaluate(unreadable, REPORT_RUNTIME_ROOT, harness="k8s")
            if r.key in {"tenant_pod_defaults.status", "tenant_pod_defaults.checks.tunedPodAdmission.status"}]
    assert len(rows) == 2
    assert all(r.status != audit_report.PASS for r in rows)
    assert any("policy could not be read" in r.assessment for r in rows)

    warning = {"audit_data": {"tenant_pod_defaults": {
        "status": "warning",
        "message": "shm: /dev/shm is 64 MiB; multi-GPU shared-memory transports need at least 1024 MiB",
        "checks": {"shm": {"status": "warning", "detail": "/dev/shm is 64 MiB"}},
    }}}
    warn_row = next(c for c in audit_report.evaluate(warning, REPORT_RUNTIME_ROOT, harness="k8s")
                    if c.key == "tenant_pod_defaults.status")
    assert warn_row.status == audit_report.WARNING
    assert "64 MiB" in warn_row.assessment and warn_row.recommendation

    passed = {"audit_data": {"tenant_pod_defaults": {
        "status": "pass", "checks": {"shm": {"status": "pass", "detail": "8192 MiB"}},
    }}}
    pass_row = next(c for c in audit_report.evaluate(passed, REPORT_RUNTIME_ROOT, harness="k8s")
                    if c.key == "tenant_pod_defaults.status")
    assert pass_row.status == audit_report.PASS
