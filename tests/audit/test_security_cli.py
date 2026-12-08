"""Tests for the checkout-free security audit CLI."""

from __future__ import annotations

import contextlib
import io
import json
import os
import sys
import tempfile
import types
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

import pytest

from cmax import audit_report, cli, runtime_paths, security, target_selection
from cmax.yaml_support import load_yaml_module

_MINIMUM_FIXTURE = tempfile.TemporaryDirectory()
_MINIMUM_ENV = "CLUSTERMAX_MINIMUM_VERSIONS"


TOOLKIT_MINIMUM = {
    "kind": "minimum",
    "minimum": "1.19.1",
    "advisory": "https://nvidia.custhelp.com/app/answers/detail/a_id/5850/",
    "cves": ["CVE-2026-24260"],
    "source": {"aId": 5850, "feed": "nvidia-csaf"},
}

FIXTURE_ADVISORIES = {
    "nvidiaDriver": "https://example.invalid/minimums/driver",
    "nvidiaContainerToolkit": TOOLKIT_MINIMUM["advisory"],
    "cudaToolkit": "https://example.invalid/minimums/cuda",
    "runc": "https://example.invalid/minimums/runc",
    "containerd": "https://example.invalid/minimums/containerd",
    "docker": "https://example.invalid/minimums/docker",
    "connectxFirmware": "https://example.invalid/minimums/connectx",
    "virtioNetBluefield": "https://example.invalid/minimums/virtio",
    "snap4Container": "https://example.invalid/minimums/snap4",
    "dcgmExporter": "https://example.invalid/minimums/dcgm-exporter",
    "aistore": "https://example.invalid/minimums/aistore",
    "amdDriver": "https://example.invalid/minimums/amd-driver",
}


def minimum_table(generated: datetime, **components: dict) -> dict:
    return {
        "schemaVersion": 2,
        "generated": generated.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "gracePeriodDays": 3,
        "maxAgeDays": 10,
        "components": components
        or {
            "docker": {
                "kind": "minimum",
                "minimum": "29.4.3",
                "advisory": FIXTURE_ADVISORIES["docker"],
                "source": {"feed": "manual"},
            },
            "nvidiaContainerToolkit": dict(TOOLKIT_MINIMUM),
            "nvidiaDriver": {
                "kind": "branchMap",
                "branches": {"580": "580.159.03"},
                "advisory": FIXTURE_ADVISORIES["nvidiaDriver"],
                "source": {"aId": 5821, "feed": "nvidia-csaf"},
            },
            "cudaToolkit": {
                "kind": "minimum",
                "minimum": "13.1",
                "advisory": FIXTURE_ADVISORIES["cudaToolkit"],
                "cves": ["CVE-2025-33228"],
                "source": {"aId": 5755, "feed": "nvidia-csaf"},
            },
            "runc": {
                "kind": "ladder",
                "ladder": {"1.3": "1.3.3"},
                "advisory": FIXTURE_ADVISORIES["runc"],
                "source": {"feed": "osv"},
            },
            "containerd": {
                "kind": "ladder",
                "ladder": {"1.7": "1.7.36"},
                "advisory": FIXTURE_ADVISORIES["containerd"],
                "source": {"feed": "osv"},
            },
            "connectxFirmware": {
                "kind": "trainMap",
                "trains": {"46": 3008},
                "advisory": FIXTURE_ADVISORIES["connectxFirmware"],
                "source": {"aId": 5699, "feed": "nvidia-csaf"},
            },
            "virtioNetBluefield": {
                "kind": "releaseLines",
                "lines": {"GA": {"fixed": "25.10.6"}},
                "advisory": FIXTURE_ADVISORIES["virtioNetBluefield"],
                "cves": ["CVE-2026-65094"],
                "source": {"aId": 5815, "feed": "nvidia-csaf"},
            },
            "snap4Container": {
                "kind": "releaseLines",
                "lines": {"4.5": {"fixed": "4.5.5"}, "4.9": {"fixed": "4.9.1"}},
                "advisory": FIXTURE_ADVISORIES["snap4Container"],
                "cves": ["CVE-2025-33215", "CVE-2025-33216"],
                "source": {"aId": 5744, "feed": "nvidia-csaf"},
            },
            "dcgmExporter": {
                "kind": "minimum",
                "minimum": "4.8.2",
                "advisory": FIXTURE_ADVISORIES["dcgmExporter"],
                "cves": ["CVE-2026-47483"],
                "source": {"aId": 5857, "feed": "nvidia-csaf"},
            },
            "amdDriver": {
                "kind": "programMap",
                "programs": {"MI300X": "31.40"},
                "advisory": FIXTURE_ADVISORIES["amdDriver"],
                "cves": ["CVE-2026-43603"],
                "source": {"feed": "amd-security-bulletin"},
            },
            "aistore": {
                "kind": "minimum",
                "minimum": "5.1",
                "advisory": FIXTURE_ADVISORIES["aistore"],
                "cves": ["CVE-2026-65162"],
                "source": {"aId": 5928, "feed": "nvidia-csaf"},
            },
        },
    }


def write_minimum_table(directory: Path, table: dict, name: str = "minimums.json") -> Path:
    path = directory / name
    path.write_text(json.dumps(table, indent=2, sort_keys=True) + "\n")
    return path


def setUpModule() -> None:
    fresh = write_minimum_table(
        Path(_MINIMUM_FIXTURE.name),
        minimum_table(datetime.now(timezone.utc) - timedelta(days=1)),
    )
    os.environ[_MINIMUM_ENV] = str(fresh)


def tearDownModule() -> None:
    os.environ.pop(_MINIMUM_ENV, None)
    _MINIMUM_FIXTURE.cleanup()


def security_values() -> dict:
    return {
        "audit_data": {
            "securityVersions": {
                "nvidiaDriver": {
                    "status": "fail",
                    "version": "580.126.09",
                    "minimum": "580.159.03",
                    "detail": "Below the minimum version",
                },
                "nvidiaContainerToolkit": {
                    "status": "unknown",
                    "version": "unknown",
                    "minimum": "1.19.1",
                },
                "cudaToolkit": {
                    "status": "not_applicable",
                    "version": "not-installed",
                    "minimum": "13.1",
                },
                "runc": {"status": "pass", "version": "1.3.3", "minimum": "1.3.3"},
                "containerd": {"status": "pass", "version": "1.7.36", "minimum": "1.7.36"},
                "docker": {"status": "pass", "version": "29.4.3", "minimum": "29.4.3"},
                "connectxFirmware": {
                    "status": "not_applicable",
                    "minimum": "NVIDIA ConnectX/BlueField only",
                    "devices": [],
                },
            },
            "security": {
                "guestKernel": {
                    "running": "6.8.0-58-generic",
                    "newestInstalled": "6.8.0-136-generic",
                    "newerInstalled": True,
                },
                "fragnesia": {
                    "cve": "CVE-2026-46300",
                    "relatedCves": ["CVE-2026-43284", "CVE-2026-43500"],
                    "status": "fail",
                    "ubuntuNoblePackageMinimum": "6.8.0-124.124",
                },
                "januscape": {
                    "cpuVirtualizationExposed": True,
                    "kvmDeviceExposed": True,
                    "nestedEnabled": "true",
                    "exposed": True,
                    "status": "host-patch-required",
                },
                "bmcIpmi": {"exposed": False, "result": "no-data-returned"},
                "ufmSecuredBareMetalCloud": {"applicable": True, "status": "manual"},
                "pciePassthrough": {"hostVerificationRequired": True},
                "virtualization": {"type": "none", "guest": False},
                "nvlinkBoundary": {
                    "nvlinkExposed": False,
                    "topologyChecked": True,
                    "topologyCoverageComplete": True,
                    "nvidiaGpuPresent": True,
                    "targetIsVm": False,
                },
                "nvidiaMay2026": {"nvlinkExposed": False},
            },
        }
    }


def _check(values: dict, check_id: str) -> security.SecurityCheck:
    return next(c for c in security.evaluate_security(values) if c.id == check_id)


class TargetDetectionTests(unittest.TestCase):
    def test_explicit_targets_map_to_harness_and_environment(self) -> None:
        expected = {
            "slurm": ("slurm", "slurm"),
            "k8s": ("k8s", "k8s"),
            "vm": ("standalone", "vm"),
            "container": ("standalone", "container"),
            "standalone": ("standalone", "bare-metal"),
        }
        for flag, pair in expected.items():
            with self.subTest(flag=flag):
                target = security.detect_target(flag)
                self.assertEqual((target.harness, target.environment), pair)
                self.assertTrue(target.explicit)

    def test_detection_prefers_slurm_then_kubernetes(self) -> None:
        with mock.patch.dict("os.environ", {"SLURM_JOB_ID": "123"}, clear=True):
            self.assertEqual(security.detect_target().harness, "slurm")
        with (
            mock.patch.dict("os.environ", {"KUBERNETES_SERVICE_HOST": "10.0.0.1"}, clear=True),
            mock.patch.object(security, "_slurm_login_pod", return_value=False),
        ):
            self.assertEqual(security.detect_target().harness, "k8s")

    def test_standalone_and_local_target_detection(self) -> None:
        cases = (
            (True, False, "Linux", None, None, ("standalone", "container"), False),
            (False, True, "Linux", None, None, ("standalone", "vm"), False),
            (False, False, "Linux", None, None, ("standalone", "bare-metal"), False),
            (False, False, "Darwin", None, None, ("standalone", "local"), False),
            (False, False, "Darwin", "/usr/bin/sbatch", "local", ("standalone", "local"), True),
        )
        for container, vm, system, which, flag, expected, explicit in cases:
            with self.subTest(expected=expected, explicit=explicit):
                with (
                    mock.patch.dict("os.environ", {}, clear=True),
                    mock.patch.object(security.shutil, "which", return_value=which),
                    mock.patch.object(security, "_inside_container", return_value=container),
                    mock.patch.object(security, "_inside_vm", return_value=vm),
                    mock.patch.object(security.platform, "system", return_value=system),
                ):
                    target = security.detect_target(flag)
                self.assertEqual((target.harness, target.environment), expected)
                self.assertEqual(target.explicit, explicit)

    def test_vm_detection_systemd_and_dmi_fallback(self) -> None:
        with (
            mock.patch.object(security.shutil, "which", return_value="/usr/bin/systemd-detect-virt"),
            mock.patch.object(security.subprocess, "run", return_value=mock.Mock(returncode=1)),
            mock.patch.object(security.Path, "read_text", side_effect=AssertionError("DMI fallback must not run")),
        ):
            self.assertFalse(security._inside_vm())
        with (
            mock.patch.object(security.shutil, "which", return_value="/usr/bin/systemd-detect-virt"),
            mock.patch.object(security.subprocess, "run", return_value=mock.Mock(returncode=0)),
        ):
            self.assertTrue(security._inside_vm())
        with (
            mock.patch.object(security.shutil, "which", return_value=None),
            mock.patch.object(security.Path, "read_text", return_value="KVM virtual machine"),
        ):
            self.assertTrue(security._inside_vm())

    def test_harness_environment_overrides(self) -> None:
        with (
            mock.patch.dict("os.environ", {"CLUSTERMAX_HARNESS": "standalone"}, clear=True),
            mock.patch.object(security.shutil, "which", return_value="/usr/bin/sbatch"),
            mock.patch.object(security, "_inside_container", return_value=False),
            mock.patch.object(security, "_inside_vm", return_value=True),
        ):
            target = security.detect_target()
        self.assertEqual((target.harness, target.environment), ("standalone", "vm"))
        self.assertTrue(target.explicit)

        with mock.patch.dict("os.environ", {"CLUSTERMAX_HARNESS": "k8s"}, clear=True):
            target = security.detect_target()
        self.assertEqual((target.harness, target.environment), ("k8s", "k8s"))
        self.assertTrue(target.explicit)


class SecurityReportTests(unittest.TestCase):
    def test_security_checks_classify_pass_warning_and_critical(self) -> None:
        checks = security.evaluate_security(security_values())
        statuses = {check.id: check.status for check in checks}
        self.assertEqual(statuses["nvidia-driver"], security.CRITICAL)
        self.assertEqual(statuses["nvidia-container-toolkit"], security.WARNING)
        self.assertEqual(statuses["runc"], security.PASS)
        self.assertEqual(statuses["containerd"], security.PASS)
        self.assertEqual(statuses["cuda-toolkit"], security.NOT_APPLICABLE)
        self.assertEqual(statuses["connectx-firmware"], security.NOT_APPLICABLE)
        self.assertEqual(statuses["guest-kernel"], security.CRITICAL)
        self.assertEqual(statuses["bmc-ipmi"], security.PASS)
        self.assertEqual(statuses["nvlink-boundary"], security.NOT_APPLICABLE)
        nvlink = next(check for check in checks if check.id == "nvlink-boundary")
        self.assertIn("no NVLink path", nvlink.assessment)
        self.assertEqual(sum(security.counts(checks).values()), len(security.CHECK_SPECS))

    def test_kubernetes_nodes_proxy_evaluation(self) -> None:
        status, observed, assessment = security._kubernetes_nodes_proxy({
            "kubernetes_nodes_proxy": {
                "status": "fail",
                "grants": [{
                    "role": "proxy-reader",
                    "binding": "read-proxy",
                    "subject": {"kind": "Group", "name": "admins"},
                    "resourceNames": [],
                }],
                "errors": [],
            }
        })
        self.assertEqual(status, security.CRITICAL)
        self.assertIn("Group admins", observed)
        self.assertIn("read-proxy", observed)
        self.assertIn("permission", assessment)
        self.assertNotIn("reachable", assessment)
        self.assertNotIn("RCE", assessment)

        clean = {"status": "pass", "grants": [], "errors": []}
        malformed = {"status": "pass", "grants": [], "errors": ["partial list"]}
        self.assertEqual(security._kubernetes_nodes_proxy({"kubernetes_nodes_proxy": clean})[0], security.PASS)
        self.assertEqual(security._kubernetes_nodes_proxy({"kubernetes_nodes_proxy": malformed})[0], security.WARNING)
        self.assertEqual(security._kubernetes_nodes_proxy({})[0], security.WARNING)

    def test_bmc_ipmi_fleet_scope_and_coverage(self) -> None:
        values = security_values()
        values["audit_data"]["security"]["bmcIpmi"] = {
            "exposed": True,
            "accessMode": "administrative-privileged-host-root-pod",
            "ordinaryPodExposureTested": False,
            "nodesTotal": 6,
            "nodesChecked": 6,
            "nodeCoverageComplete": True,
            "exposedNodes": ["gpu-1", "gpu-2", "cpu-1", "cpu-2"],
        }
        check = _check(values, "bmc-ipmi")
        self.assertEqual(check.status, security.CRITICAL)
        self.assertIn("4/6 worker nodes", check.observed)
        self.assertIn("gpu-1, gpu-2, cpu-1, cpu-2", check.observed)
        for fragment in ("privileged host-root pod", "ordinary workload pod", "BMC management network", "including requests from host root"):
            self.assertIn(fragment, check.assessment)

        values["audit_data"]["security"]["bmcIpmi"] = {
            "exposed": False,
            "accessMode": "administrative-privileged-host-root-pod",
            "nodesTotal": 6,
            "nodesChecked": 4,
            "nodeCoverageComplete": False,
            "exposedNodes": [],
        }
        incomplete = _check(values, "bmc-ipmi")
        self.assertEqual(incomplete.status, security.WARNING)
        self.assertIn("not assessed on 6/6", incomplete.observed)
        self.assertIn("not evidence", incomplete.assessment)

    def test_bmc_ipmi_grade_depends_on_the_probe_context(self) -> None:
        cases = (
            ({"exposed": True}, security.CRITICAL, "access path was not recorded"),
            ({"exposed": False}, security.WARNING, "no command outcome"),
            ({"exposed": True, "ipmitoolInstalled": True, "measuredFrom": "privileged-pod"}, security.CRITICAL, "root in a privileged pod"),
            ({"exposed": False, "ipmitoolInstalled": False, "measuredFrom": "privileged-pod"}, security.WARNING, "ipmitool is not installed"),
            ({"exposed": False, "ipmitoolInstalled": True, "measuredFrom": "privileged-pod"}, security.WARNING, "older collector recorded each failed command as blocked"),
            ({"exposed": True, "userAccess": "blocked", "sudoAccess": "allowed"}, security.CRITICAL, "root through sudo -n read the BMC"),
            ({"exposed": False, "userAccess": "not-installed", "sudoAccess": "not-installed"}, security.WARNING, "not assessed"),
        )
        for bmc, expected, observed in cases:
            with self.subTest(bmc=bmc):
                status, seen, assessment = security._bmc_ipmi({"security": {"bmcIpmi": bmc}})
                self.assertEqual(status, expected)
                self.assertIn(observed, seen)
                self.assertIn("BMC management network", assessment)

    def test_fragnesia_observation_and_not_applicable_skip(self) -> None:
        check = _check(security_values(), "fragnesia")
        self.assertIn("observed version 6.8.0-58-generic", check.observed)
        self.assertIn("minimum version 6.8.0-124.124", check.observed)
        self.assertIn("CVE-2026-46300", check.observed)

        values = security_values()
        values["audit_data"]["security"]["fragnesia"]["status"] = "not-applicable"
        skipped = _check(values, "fragnesia")
        self.assertEqual(skipped.status, security.NOT_APPLICABLE)
        self.assertIn("does not apply", skipped.assessment)

    def test_nvlink_boundary_states(self) -> None:
        cases = (
            ("visible", {"nvlinkExposed": True}, None, security.WARNING, ("provider must verify", "whole-host VM", "rack-scale"), ()),
            ("vm-hidden", {"nvlinkExposed": False, "targetIsVm": True}, {"type": "kvm", "guest": True}, security.WARNING, ("hidden cross-VM boundary",), ("target=VM",)),
            ("exclusive-domain", {"nvlinkExposed": True, "targetIsVm": True, "domainExclusive": True}, None, security.PASS, ("complete physical NVLink",), ()),
            ("missing-topology", {"nvlinkExposed": "unknown", "topologyChecked": False}, None, security.WARNING, ("could not be determined",), ()),
            ("partial-coverage", {"nvlinkExposed": False, "topologyChecked": True, "topologyCoverageComplete": False}, None, security.WARNING, ("did not cover every GPU host",), ()),
        )
        for name, boundary_updates, virt, expected_status, assessment_parts, observed_parts in cases:
            with self.subTest(case=name):
                values = security_values()
                values["audit_data"]["security"]["nvlinkBoundary"].update(boundary_updates)
                if virt is not None:
                    values["audit_data"]["security"]["virtualization"] = virt
                nvlink = _check(values, "nvlink-boundary")
                self.assertEqual(nvlink.status, expected_status)
                for fragment in assessment_parts:
                    self.assertIn(fragment, nvlink.assessment)
                for fragment in observed_parts:
                    self.assertIn(fragment, nvlink.observed)

    def test_connectx_report_names_devices_below_the_minimum(self) -> None:
        values = security_values()
        values["audit_data"]["securityVersions"]["connectxFirmware"] = {
            "status": "fail",
            "minimum": "GA 46.3008; LTS24 43.8002",
            "devices": [
                {"device": "mlx5_0", "version": "40.47.2526", "status": "pass"},
                {"device": "mlx5_4", "version": "22.43.2566", "status": "fail"},
                {"device": "mlx5_bond_0", "version": "26.43.2566", "status": "fail"},
            ],
        }
        check = _check(values, "connectx-firmware")
        self.assertEqual(check.status, security.CRITICAL)
        self.assertIn("2 of 3 devices below minimum", check.observed)
        self.assertIn("mlx5_4=22.43.2566", check.observed)
        self.assertIn("mlx5_bond_0=26.43.2566", check.observed)
        self.assertNotIn("not collected", check.observed)

    def test_connectx_report_warns_for_incomplete_inventory(self) -> None:
        cases = (
            ("unreadable", [{"device": "unknown", "version": "unknown", "status": "unknown"}], "unknown=unknown", None),
            ("passing-device", [{"device": "mlx5_0", "version": "40.47.2526", "status": "pass"}], "inventory incomplete after 1 collected device", "0 of 1 devices unverified"),
            ("not-collected", None, "not collected", "0 collected devices"),
        )
        for name, devices, included, excluded in cases:
            with self.subTest(inventory=name):
                values = security_values()
                record = {"status": "unknown", "minimum": "GA 46.3008"}
                if devices is not None:
                    record["devices"] = devices
                values["audit_data"]["securityVersions"]["connectxFirmware"] = record
                check = _check(values, "connectx-firmware")
                self.assertEqual(check.status, security.WARNING)
                self.assertIn(included, check.observed)
                if excluded is not None:
                    self.assertNotIn(excluded, check.observed)

    def test_connectx_report_separates_version_evidence_from_exploit_proof(self) -> None:
        values = security_values()
        values["audit_data"]["securityVersions"]["connectxFirmware"] = {
            "status": "fail",
            "minimum": "GA 46.3008",
            "advisory": FIXTURE_ADVISORIES["connectxFirmware"],
            "devices": [{"device": "mlx5_0", "version": "32.44.1000", "status": "fail"}],
        }
        checks = [c for c in security.evaluate_security(values) if c.id == "connectx-firmware"]
        target = security.SecurityTarget("standalone", "vm")
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            security.write_reports(checks, target, directory)
            full = (directory / "security-report.log").read_text()
            structured = json.loads((directory / "security-report.json").read_text())
        connectx = checks[0]
        self.assertEqual(connectx.status, security.CRITICAL)
        self.assertIn("does not establish VF command-interface access or exploitation", connectx.assessment)
        self.assertNotIn("CVSS:3.1/", connectx.observed)
        self.assertNotIn("CVSS:3.1/", connectx.assessment)
        for text in (
            "CVE-2025-23350",
            "CVE-2025-23351",
            "out-of-bounds write",
            "local user with virtual function (VF) access",
            "device code execution",
            "9.0",
            "CVSS:3.1/AV:A/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H",
            "This audit does not prove host takeover",
            "Check the active firmware",
        ):
            with self.subTest(text=text):
                self.assertIn(text, full)
        entry = next(item for item in structured["checks"] if item["id"] == "connectx-firmware")
        self.assertEqual(entry["status"], security.CRITICAL)
        self.assertIn("VF", entry["assessment"])
        self.assertIn(
            FIXTURE_ADVISORIES["connectxFirmware"],
            [reference["url"] for reference in entry["references"]],
        )

    def test_vf_interface_metadata_does_not_change_firmware_grading(self) -> None:
        for state in ("pass", "fail", "unknown", "not_applicable"):
            with self.subTest(state=state):
                values = security_values()
                values["audit_data"]["securityVersions"]["connectxFirmware"] = {
                    "status": state, "devices": [], "minimum": "synthetic minimum",
                }
                before = security.evaluate_security(values)
                values["audit_data"]["vf_interface_exposure"] = {
                    "status": "observed", "scope": {"coverage": "selected_container_only"},
                    "records": [{"host": "synthetic-worker", "devices": [
                        {"pci_address": "0000:03:00.1", "function_type": "vf"},
                    ], "visible_interfaces": [{"path": "/dev/infiniband/uverbs0"}]}],
                }
                after = security.evaluate_security(values)
                self.assertEqual(security.counts(before), security.counts(after))
                check = next(c for c in after if c.id == "connectx-firmware")
                for fragment in ("VF/interface exposure", "selected_container_only", "1 VF", "command access unverified"):
                    self.assertIn(fragment, check.observed)
        missing = _check(security_values(), "connectx-firmware")
        self.assertIn("VF/interface exposure: unknown (no collection evidence)", missing.observed)

    def test_guest_kernel_ubuntu_cve_and_inventory_states(self) -> None:
        # Ubuntu tracker vulnerability failure
        values = security_values()
        values["audit_data"]["security"]["guestKernel"].update(
            running="5.15.0-185-generic", newestInstalled="5.15.0-185-generic",
            newerInstalled=False, ubuntuCveStatus="fail",
            ubuntuVulnerableCves=["CVE-2026-64531", "CVE-2026-64378"],
        )
        check = _check(values, "guest-kernel")
        self.assertEqual(check.status, security.CRITICAL)
        self.assertIn("CVE-2026-64531, CVE-2026-64378", check.observed)
        self.assertIn("Ubuntu CVE status", check.title)
        self.assertIn("supported Ubuntu kernel fix", check.remediation)
        self.assertIn("CVE-2026-64531", {r.label for r in check.references})

        # Unfixed Ubuntu CVEs pass
        values = security_values()
        values["audit_data"]["security"]["guestKernel"].update(
            running="7.0.0-44-generic", newestInstalled="7.0.0-44-generic",
            newerInstalled=False, ubuntuCveStatus="pass",
            ubuntuVulnerableCves=[], ubuntuUnfixedCves=["CVE-2026-64378"],
        )
        unfixed = _check(values, "guest-kernel")
        self.assertEqual(unfixed.status, security.PASS)
        self.assertIn("no Ubuntu fix yet for CVE-2026-64378", unfixed.observed)

        # Unknown Ubuntu tracker status warns
        values = security_values()
        values["audit_data"]["security"]["guestKernel"].update(
            running="6.8.0-138-generic", newestInstalled="6.8.0-138-generic",
            newerInstalled=False, ubuntuCveStatus="unknown", ubuntuVulnerableCves=[],
        )
        unknown = _check(values, "guest-kernel")
        self.assertEqual(unknown.status, security.WARNING)
        self.assertIn("Ubuntu CVE status", unknown.assessment)

        # Non-Ubuntu kernel keeps generic check
        values = security_values()
        values["audit_data"]["security"]["guestKernel"].update(
            running="5.14.0-570.12.1.el9_6.x86_64", newestInstalled="5.14.0-570.18.1.el9_6.x86_64",
            newerInstalled=True, ubuntuCveStatus="not-applicable", ubuntuVulnerableCves=[],
        )
        non_ubuntu = _check(values, "guest-kernel")
        self.assertEqual(non_ubuntu.status, security.CRITICAL)
        self.assertEqual(non_ubuntu.title, "Active kernel version")
        self.assertNotIn("CVE-2026-64531", {r.label for r in non_ubuntu.references})

        # Unknown running or newestInstalled inventory warns
        for missing_field in ("running", "newestInstalled"):
            with self.subTest(missing_field=missing_field):
                values = security_values()
                gk = values["audit_data"]["security"]["guestKernel"]
                gk[missing_field] = "unknown"
                gk["newerInstalled"] = False
                inv = _check(values, "guest-kernel")
                self.assertEqual(inv.status, security.WARNING)
                self.assertIn("could not list the installed kernel packages", inv.assessment)
                self.assertIn("dpkg-query", inv.assessment)

    def test_guest_kernel_cve_links_and_grace_period(self) -> None:
        # Links every valid vulnerable CVE sorted, skipping non-CVE strings.
        values = security_values()
        values["audit_data"]["security"]["guestKernel"].update(
            running="6.8.0-148-generic", newestInstalled="6.8.0-148-generic",
            newerInstalled=False, ubuntuCveStatus="fail",
            ubuntuVulnerableCves=["CVE-2026-98805", "CVE-2026-46227", "not-a-cve"],
        )
        check = _check(values, "guest-kernel")
        self.assertEqual(check.status, security.CRITICAL)
        self.assertIn("vulnerable to CVE-2026-98805, CVE-2026-46227", check.observed)
        cve_links = [(r.label, r.url) for r in check.references if r.label.startswith("CVE-")]
        self.assertEqual(cve_links, [
            ("CVE-2026-46227", "https://ubuntu.com/security/CVE-2026-46227"),
            ("CVE-2026-98805", "https://ubuntu.com/security/CVE-2026-98805"),
        ])

        # Active grace period stays visible in default report.
        values = security_values()
        values["audit_data"]["security"]["guestKernel"].update(
            running="6.8.0-137-generic", newestInstalled="6.8.0-137-generic",
            newerInstalled=False, ubuntuCveStatus="pass", ubuntuVulnerableCves=[],
            ubuntuCveGracePeriods=[{
                "cve": "CVE-2026-64531",
                "policy": {"active": True, "message": "(passes as fix became available within past 3 days)"},
            }],
        )
        checks = security.evaluate_security(values)
        grace = next(c for c in checks if c.id == "guest-kernel")
        report = security.format_report(checks, security.SecurityTarget("standalone", "vm"), Path("/tmp/report"))
        self.assertEqual(grace.status, security.PASS)
        self.assertIs(grace.grace_period, True)
        self.assertIn("active Ubuntu bulletin grace period", grace.assessment)
        self.assertIn("fix became available within past 3 days", grace.grace_note)
        self.assertIn("[guest-kernel]", report)

    def test_default_report_shows_every_check_and_observed_versions(self) -> None:
        values = security_values()
        driver = values["audit_data"]["securityVersions"]["nvidiaDriver"]
        driver["status"] = "pass"
        driver["detail"] = "Below the minimum version"
        driver["gracePeriod"] = {
            "active": True,
            "message": "(passes as fix became available within past 3 days)",
        }
        checks = security.evaluate_security(values)
        report = security.format_report(
            checks, security.SecurityTarget("standalone", "vm"), Path("/tmp/report")
        )
        self.assertIn("# ClusterMAX security audit report", report)
        self.assertIn("3 failed, 26 warnings, 5 passed, 3 skipped", report)
        self.assertIn("Action required: 3 critical findings.", report)
        self.assertNotIn("critical findings are known exposure", report)
        self.assertIn("NVIDIA driver minimum version", report)
        self.assertIn("[nvidia-driver]", report)
        self.assertIn("FAIL     ", report)
        self.assertEqual(
            sum(report.count(f"\n{label}") for label in ("PASS", "WARNING", "FAIL", "SKIPPED")),
            len(security.CHECK_SPECS),
        )
        self.assertIn("PASS     ", report)
        self.assertIn("observed version 580.126.09; minimum version 580.159.03", report)
        self.assertNotIn("Recommendation:", report)
        self.assertNotIn("Why:", report)
        self.assertIn("security-report.log", report)
        self.assertIn("run with -vv", report)

    def test_verbosity_levels_add_requested_details(self) -> None:
        checks = security.evaluate_security(security_values())
        target = security.SecurityTarget("standalone", "vm")
        one = security.format_report(checks, target, Path("/tmp/report"), verbosity=1)
        two = security.format_report(checks, target, Path("/tmp/report"), verbosity=2)
        three = security.format_report(checks, target, Path("/tmp/report"), verbosity=3)
        self.assertIn("[nvidia-driver]", one)
        self.assertIn("NVIDIA driver minimum version", one)
        self.assertIn("PASS     ", one)
        self.assertEqual(
            sum(one.count(f"\n{label}") for label in ("PASS", "WARNING", "FAIL", "SKIPPED")),
            len(security.CHECK_SPECS),
        )
        self.assertIn("observed version 580.126.09; minimum version 580.159.03", one)
        self.assertNotIn("Why:", one)
        self.assertIn("References:", one)
        self.assertIn("https://www.clustermax.ai/minimum-versions#nvidiaDriver", one)
        self.assertNotIn(FIXTURE_ADVISORIES["nvidiaDriver"], one)
        self.assertIn("References:", two)
        self.assertNotIn("Why:", two)
        self.assertNotIn("Recommendation:", two)
        self.assertIn("Why:", three)
        self.assertIn("Recommendation:", three)
        self.assertNotIn("run with", three)
        self.assertIn("https://www.clustermax.ai/minimum-versions#nvidiaDriver", two)
        self.assertNotIn("NVIDIA GPU driver bulletin", two)
        self.assertNotIn(FIXTURE_ADVISORIES["nvidiaDriver"], two)
        self.assertNotIn(FIXTURE_ADVISORIES["nvidiaDriver"], three)
        self.assertIn("https://docs.kernel.org/driver-api/vfio.html", two)
        self.assertLess(three.index("PASS     "), three.index("WARNING "))
        self.assertLess(three.index("WARNING "), three.index("FAIL    "))

    def test_checks_include_multiple_labeled_security_references(self) -> None:
        checks = {c.id: c for c in security.evaluate_security(security_values())}
        toolkit = checks["nvidia-container-toolkit"]
        self.assertEqual(toolkit.documentation, toolkit.references[0].url)
        self.assertEqual(
            [r.label for r in toolkit.references],
            [
                "ClusterMAX minimum versions",
                "NVIDIA Container Toolkit bulletin",
                "CVE-2026-24260",
                "NVIDIA product security",
            ],
        )
        self.assertEqual(
            toolkit.documentation,
            "https://www.clustermax.ai/minimum-versions#nvidiaContainerToolkit",
        )
        detailed = security.format_report(
            [toolkit], security.SecurityTarget("standalone", "container"), Path("/tmp/report"), verbosity=3, color=False
        )
        self.assertIn(toolkit.documentation, detailed)
        self.assertNotIn("github.com", detailed)
        self.assertNotIn("nvd.nist.gov", detailed)

    def test_every_security_check_has_a_remediation_reference(self) -> None:
        scenarios = [("current table", security.evaluate_security(security_values()))]
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "absent.json"
            with mock.patch.dict(os.environ, {_MINIMUM_ENV: str(missing)}):
                scenarios.append(("missing table", security.evaluate_security(security_values())))
        for scenario, checks in scenarios:
            for check in checks:
                with self.subTest(scenario=scenario, check=check.id):
                    self.assertTrue(check.references)
                    pairs = [(r.label, r.url) for r in check.references]
                    self.assertEqual(len(pairs), len(set(pairs)))

    def test_every_minimum_bound_check_links_the_table_advisory(self) -> None:
        checks = {c.id: c for c in security.evaluate_security(security_values())}
        self.assertEqual(
            sorted(security.MINIMUM_BOUND_CHECKS),
            sorted(cid for cid in checks if cid in security.MINIMUM_BOUND_CHECKS),
        )
        for check_id, (component, _, label) in security.MINIMUM_BOUND_CHECKS.items():
            expected = FIXTURE_ADVISORIES[component]
            check = checks[check_id]
            if security.minimum_links.security_check_url(check_id) is None:
                self.assertEqual(check.references[0].url, expected, check_id)
                self.assertEqual(check.references[0].label, label, check_id)
                continue
            website, bulletin = check.references[:2]
            self.assertEqual(website.url, security.minimum_links.security_check_url(check_id), check_id)
            self.assertEqual(website.label, "ClusterMAX minimum versions", check_id)
            self.assertEqual(bulletin.url, expected, check_id)
            self.assertEqual(bulletin.label, label, check_id)
            self.assertEqual(check.documentation, website.url, check_id)

    def test_minimum_backed_remediation_and_missing_table_fallback(self) -> None:
        toolkit = _check(security_values(), "nvidia-container-toolkit")
        self.assertIn("1.19.1 or newer", toolkit.remediation)
        self.assertNotIn("1.17.8", toolkit.remediation)
        self.assertNotIn("1.17.8", " ".join(r.url for r in toolkit.references))

        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "absent.json"
            with mock.patch.dict(os.environ, {_MINIMUM_ENV: str(missing)}):
                fallback = _check(security_values(), "nvidia-container-toolkit")
        self.assertIn("published minimum version", fallback.remediation)
        self.assertTrue(fallback.documentation)

    def test_reports_are_saved_at_maximum_detail(self) -> None:
        checks = security.evaluate_security(security_values())
        target = security.SecurityTarget("standalone", "container")
        with tempfile.TemporaryDirectory() as tmp:
            log_dir = Path(tmp)
            security.write_reports(checks, target, log_dir)
            payload = json.loads((log_dir / "security-report.json").read_text())
            text = (log_dir / "security-report.log").read_text()
        self.assertEqual(payload["target"]["environment"], "container")
        self.assertEqual(len(payload["checks"]), len(security.CHECK_SPECS))
        self.assertGreater(len(payload["checks"][0]["references"]), 1)
        self.assertIn("Recommendation:", text)
        self.assertNotIn("\033[", text)


class SecurityCliTests(unittest.TestCase):
    def test_security_profile_dispatches_to_the_shared_audit_runner(self) -> None:
        target = security.SecurityTarget("standalone", "vm", True)
        with (
            mock.patch.object(security, "detect_target", return_value=target) as detect,
            mock.patch.object(target_selection, "prepare_target", return_value=target) as prepare,
            mock.patch("cmax.audit_runner.run", return_value=0) as run,
        ):
            result = cli.main(["--repo", "/runtime", "audit", "security", "--vm"])
        self.assertEqual(result, 0)
        detect.assert_called_once_with("vm")
        prepare.assert_called_once_with(
            target, command="cmax audit security", noun="audit", assume_yes=False, run_here=False
        )
        run.assert_called_once_with(
            repo="/runtime", verbosity=1, category="security", resolved_target=target, exit_on_fail=True
        )

    def test_security_cancel_stops_before_the_collector(self) -> None:
        with (
            mock.patch.object(
                target_selection, "prepare_target",
                side_effect=target_selection.TargetSelectionCancelled("audit canceled"),
            ),
            mock.patch("cmax.audit_runner.run") as run,
            contextlib.redirect_stderr(io.StringIO()) as error,
        ):
            result = cli.main(["audit", "security"])
        self.assertEqual(result, cli.AUDIT_CANCEL_EXIT)
        run.assert_not_called()
        self.assertIn("cmax: audit canceled", error.getvalue())

    def test_show_lists_security_checks_without_running(self) -> None:
        output = io.StringIO()
        with (
            mock.patch.object(security, "find_runtime_root", return_value=runtime_paths.package_runtime_root()),
            mock.patch("cmax.audit_runner.run") as run,
            contextlib.redirect_stdout(output),
        ):
            result = cli.main(["audit", "security", "--show"])
        self.assertEqual(result, 0)
        run.assert_not_called()
        self.assertIn("securityVersions.nvidiaDriver.status", output.getvalue())
        self.assertIn("[isolation] Security isolation", output.getvalue())
        self.assertNotIn("[hardware]", output.getvalue())

    def test_yaml_output_is_a_resolved_dry_run_of_cmax_config(self) -> None:
        output = io.StringIO()
        repo_root = Path(__file__).resolve().parents[2]
        runtime_root = runtime_paths.package_runtime_root()
        with (
            mock.patch.object(target_selection, "prepare_target") as prepare,
            mock.patch("cmax.audit_runner.run") as run,
            contextlib.redirect_stdout(output),
        ):
            result = cli.main(["--repo", str(repo_root), "audit", "security", "--vm", "--dry-run", "-o", "yaml"])

        yaml = load_yaml_module(runtime_root)
        plan = yaml.safe_load(output.getvalue())
        configured = yaml.safe_load((runtime_root / "cmax.yaml").read_text())
        configured_tests = sum(len(tests) for tests in configured["phase"].values())
        self.assertEqual(result, 0)
        prepare.assert_not_called()
        run.assert_not_called()
        self.assertEqual(plan["version"], configured["version"])
        self.assertEqual(plan["manifest_selection"]["enabled"], ["audit.audit"])
        self.assertEqual(plan["manifest_selection"]["disabled_count"], configured_tests - 1)
        self.assertEqual(set(plan["manifest_selection"]["disabled_by_phase"]), set(configured["phase"]))
        self.assertEqual(plan["audit_profile"]["target"]["environment"], "vm")
        self.assertEqual(plan["audit_profile"]["target"]["harness"], "standalone")
        self.assertTrue(plan["audit_profile"]["scope"]["checks"]["fabric"])
        self.assertFalse(plan["audit_profile"]["scope"]["checks"]["gpu"])
        self.assertFalse(plan["audit_profile"]["scope"]["checks"]["system"])
        self.assertEqual(
            set(plan["audit_profile"]["checks"]),
            {c.key for c in audit_report.list_check_specs(runtime_root, category="security", harness="standalone")},
        )
        self.assertEqual(plan["audit_profile"]["artifacts"], ["audit.out", "audit.values.json"])
        self.assertTrue(plan["audit_profile"]["scope"]["standard_report"])
        self.assertNotIn("security_report", plan["audit_profile"]["scope"])

    def test_kubernetes_dry_run_enables_the_system_nodes_proxy_check(self) -> None:
        plan = security.build_security_plan(
            runtime_paths.package_runtime_root(), security.SecurityTarget("k8s", "k8s", True)
        )
        self.assertTrue(plan["audit_profile"]["scope"]["checks"]["system"])
        self.assertIn("kubernetes-nodes-proxy", plan["audit_profile"]["checks"])
        self.assertIn("ingress-nginx-cve-2025-1974", plan["audit_profile"]["checks"])

    def test_rejected_audit_flags(self) -> None:
        for argv in (
            ["audit", "--output-dir", "security-output"],
            ["audit", "security", "--output-dir", "security-output"],
            ["audit", "--exit-zero"],
        ):
            with self.subTest(argv=argv), contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit):
                    cli.main(argv)

    def test_security_exit_code_and_exit_zero(self) -> None:
        target = security.SecurityTarget("standalone", "vm", True)
        with (
            mock.patch.object(security, "detect_target", return_value=target),
            mock.patch("cmax.audit_runner.run", return_value=2) as run,
        ):
            result = cli.main(["--repo", "/runtime", "audit", "security", "--vm"])
        self.assertEqual(result, cli.SECURITY_CRITICAL_EXIT)
        run.assert_called_once_with(
            repo="/runtime", verbosity=1, category="security", resolved_target=target, exit_on_fail=True
        )

        with (
            mock.patch.object(security, "detect_target", return_value=target),
            mock.patch("cmax.audit_runner.run", return_value=0) as run,
        ):
            result = cli.main(["--repo", "/runtime", "audit", "security", "--vm", "--exit-zero"])
        self.assertEqual(result, 0)
        run.assert_called_once_with(
            repo="/runtime", verbosity=1, category="security", resolved_target=target
        )


class AbsentDeviceTests(unittest.TestCase):
    def test_absent_devices_report_not_applicable_and_present_device_passes(self) -> None:
        absent = {
            "securityVersions": {
                "connectxFirmware": {"status": "not_applicable"},
                "virtioNetBluefield": {"status": "not_applicable"},
                "dpuHostIsolation": {"status": "not_applicable"},
            }
        }
        for check_id, evaluate in (
            ("connectx-firmware", security._connectx_firmware),
            ("virtio-net-bluefield", security._virtio_net_bluefield),
            ("dpu-host-isolation", security._dpu_host_isolation),
        ):
            with self.subTest(check=check_id):
                status, observed, _ = evaluate(absent)
                self.assertEqual(status, security.NOT_APPLICABLE)
                self.assertIn("no ", observed.lower())

        status, _, _ = security._dpu_host_isolation(
            {"securityVersions": {"dpuHostIsolation": {"status": "pass", "version": "1"}}}
        )
        self.assertEqual(status, security.PASS)

    def test_ufm_profile_grading(self) -> None:
        status, observed, assessment = security._ufm(
            {"security": {"ufmSecuredBareMetalCloud": {"applicable": False, "status": "not_applicable"}}}
        )
        self.assertEqual(status, security.NOT_APPLICABLE)
        self.assertEqual(observed, "no native InfiniBand fabric detected")
        self.assertIn("No native InfiniBand fabric", assessment)

        for status_value, expected in (("pass", security.PASS), ("fail", security.CRITICAL), ("manual", security.WARNING)):
            with self.subTest(status=status_value):
                res, _, _ = security._ufm(
                    {"security": {"ufmSecuredBareMetalCloud": {"applicable": True, "status": status_value}}}
                )
                self.assertEqual(res, expected)

    def test_dpu_remediation_and_not_applicable_rendering_and_counts(self) -> None:
        spec = next(s for s in security.CHECK_SPECS if s.id == "dpu-host-isolation")
        self.assertIn("In DPU mode, apply the zero-trust host profile", spec.remediation)
        self.assertIn("In NIC mode, do not apply mlxprivhost zero-trust", spec.remediation)
        self.assertIn("re-image from a trusted BFB", spec.remediation)

        na_check = security.SecurityCheck(
            id="dpu-host-isolation", title="BlueField host isolation (RShim)",
            status=security.NOT_APPLICABLE, observed="no BlueField DPU present",
            importance="", assessment="No BlueField DPU is present.",
            remediation="Apply the zero-trust host profile with mlxprivhost.",
            documentation="", references=(),
        )
        crit_check = security.SecurityCheck(
            id="guest-kernel", title="Active kernel version",
            status=security.CRITICAL, observed="6.8.0-58",
            importance="", assessment="Reboot required.",
            remediation="Reboot into the newer kernel.",
            documentation="", references=(),
        )
        report = security.format_report(
            [na_check, crit_check], security.detect_target("vm"), Path("/tmp/report"), verbosity=3
        )
        self.assertNotIn("Apply the zero-trust host profile", report)
        self.assertIn("Reboot into the newer kernel", report)

        tally = security.counts([na_check])
        self.assertEqual(tally[security.NOT_APPLICABLE], 1)
        self.assertEqual(tally[security.PASS], 0)
        self.assertEqual(tally[security.WARNING] + tally[security.CRITICAL], 0)


class MinimumFreshnessTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.directory = Path(self.tmp.name)
        self.generated = datetime(2026, 1, 1, tzinfo=timezone.utc)

    def _use(self, table: dict | str) -> Path:
        if isinstance(table, str):
            path = self.directory / "minimums.json"
            path.write_text(table)
        else:
            path = write_minimum_table(self.directory, table)
        patcher = mock.patch.dict(os.environ, {_MINIMUM_ENV: str(path)})
        patcher.start()
        self.addCleanup(patcher.stop)
        return path

    def _report(self, *, now: datetime | None = None, verbosity: int = 0) -> str:
        return security.format_report(
            security.evaluate_security(security_values()),
            security.SecurityTarget("standalone", "vm"),
            Path("/tmp/report"),
            verbosity=verbosity,
            now=now,
        )

    def test_stale_notice_boundaries_wording_and_verbosities(self) -> None:
        self._use(minimum_table(self.generated))
        at_limit = self._report(now=self.generated + timedelta(days=10))
        past_limit = self._report(now=self.generated + timedelta(days=11))
        self.assertNotIn("Minimum data:", at_limit)
        self.assertIn("Minimum data:", past_limit)
        self.assertIn("11 days old", past_limit)
        self.assertIn("generated 2026-01-01", past_limit)

        stale = self._report(now=self.generated + timedelta(days=40))
        self.assertIn("`cmax audit security` to fetch", stale)
        self.assertIn("run the audit again", stale)
        self.assertIn("vulnerable version as a pass", stale)

        for verbosity in (0, 1, 2, 3):
            with self.subTest(verbosity=verbosity):
                self.assertIn(
                    "Minimum data:",
                    self._report(now=self.generated + timedelta(days=11), verbosity=verbosity),
                )

    def test_staleness_changes_no_count_and_no_exit_code(self) -> None:
        self._use(minimum_table(self.generated))
        stale_checks = security.evaluate_security(security_values())
        target = security.SecurityTarget("standalone", "vm", True)
        with (
            mock.patch.object(security, "detect_target", return_value=target),
            mock.patch("cmax.audit_runner.run", return_value=0),
        ):
            clean_exit = cli.main(["audit", "security", "--vm"])
        self.assertEqual(
            security.counts(stale_checks),
            {security.PASS: 4, security.WARNING: 26, security.CRITICAL: 4, security.NOT_APPLICABLE: 3},
        )
        self.assertEqual(sum(security.counts(stale_checks).values()), 37)
        self.assertEqual(clean_exit, 0)
        report = self._report(now=self.generated + timedelta(days=40), verbosity=3)
        self.assertNotIn("minimum-version-freshness", report)
        self.assertEqual(
            sum(report.count(f"\n{label}") for label in ("PASS", "WARNING", "FAIL", "SKIPPED")),
            len(security.CHECK_SPECS),
        )

    def test_unreadable_table_shows_notice(self) -> None:
        patcher = mock.patch.dict(os.environ, {_MINIMUM_ENV: str(self.directory / "absent.json")})
        patcher.start()
        self.addCleanup(patcher.stop)
        state = security.minimum_freshness()
        self.assertIn("could not be read", state["notice"])
        self.assertIn("absent.json", state["notice"])
        self.assertIn("Minimum data:", self._report())

        self._use("{ this is not json")
        self.assertIn("could not be read", security.minimum_freshness()["notice"])
        self.assertIn("Minimum data:", self._report())

    def test_saved_report_records_the_minimum_state(self) -> None:
        self._use(minimum_table(self.generated))
        checks = security.evaluate_security(security_values())
        with tempfile.TemporaryDirectory() as tmp:
            log_dir = Path(tmp)
            security.write_reports(checks, security.SecurityTarget("standalone", "vm"), log_dir)
            payload = json.loads((log_dir / "security-report.json").read_text())
        minimum_data = payload["minimum_data"]
        self.assertEqual(minimum_data["generated"], "2026-01-01")
        self.assertEqual(minimum_data["max_age_days"], 10)
        self.assertTrue(minimum_data["stale"])
        self.assertIn("`cmax audit security` to fetch", minimum_data["notice"])
        self.assertEqual(sum(payload["counts"].values()), len(payload["checks"]))

    def test_minimum_freshness_is_not_a_graded_criterion(self) -> None:
        ids = [spec.id for spec in security.CHECK_SPECS]
        self.assertEqual(len(ids), 37)
        self.assertEqual(len(set(ids)), 37)
        self.assertEqual(
            ids,
            [
                "qemu-virtio-serial",
                "vmscape",
                "observability-isolation",
                "nvidia-driver",
                "amd-driver",
                "nvidia-container-toolkit",
                "cuda-toolkit",
                "dcgm-exporter",
                "runc",
                "containerd",
                "docker",
                "connectx-firmware",
                "guest-kernel",
                "pwnescape",
                "sctp-sendall",
                "fragnesia",
                "bad-epoll",
                "kvm-svm-cve-2026-99312",
                "januscape",
                "bmc-ipmi",
                "kubernetes-nodes-proxy",
                "ingress-nginx-cve-2025-1974",
                "ufm-profile",
                "pcie-passthrough",
                "nvlink-boundary",
                "virtio-net-bluefield",
                "dpu-host-isolation",
                "snap4-container",
                "mig-side-channel",
                "gpu-ecc-rowhammer",
                "nvidia-cdi-hook-monitoring",
                "ray-dashboard-exposure",
                "ssh-pq-kex",
                "ssh-pq-host-key",
                "tls-pq-kex",
                "tls-legacy",
                "aistore",
            ],
        )


def fake_generator(**attributes: object) -> types.ModuleType:
    module = types.ModuleType("cmax.minimum_refresh")
    for name, value in attributes.items():
        setattr(module, name, value)
    return module


@contextlib.contextmanager
def installed_generator(module: types.ModuleType | None):
    import cmax

    had_attribute = hasattr(cmax, "minimum_refresh")
    previous_attribute = getattr(cmax, "minimum_refresh", None)
    had_entry = "cmax.minimum_refresh" in sys.modules
    previous_entry = sys.modules.get("cmax.minimum_refresh")
    try:
        if module is None:
            if had_attribute:
                delattr(cmax, "minimum_refresh")
            sys.modules["cmax.minimum_refresh"] = None
        else:
            setattr(cmax, "minimum_refresh", module)
            sys.modules["cmax.minimum_refresh"] = module
        yield
    finally:
        if had_attribute:
            setattr(cmax, "minimum_refresh", previous_attribute)
        elif hasattr(cmax, "minimum_refresh"):
            delattr(cmax, "minimum_refresh")
        if had_entry:
            sys.modules["cmax.minimum_refresh"] = previous_entry
        else:
            sys.modules.pop("cmax.minimum_refresh", None)


class MinimumRefreshTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = write_minimum_table(
            Path(self.tmp.name),
            minimum_table(datetime.now(timezone.utc) - timedelta(days=1)),
        )
        self.committed = self.path.read_text()
        patcher = mock.patch.dict(os.environ, {_MINIMUM_ENV: str(self.path)})
        patcher.start()
        self.addCleanup(patcher.stop)

    def _refresh(self, generator: types.ModuleType | None) -> str:
        output = io.StringIO()
        with installed_generator(generator), contextlib.redirect_stdout(output):
            self.refreshed = security.refresh_minimum_table()
        return output.getvalue()

    def test_moved_minimums_are_written_and_summarized_old_to_new(self) -> None:
        updated = minimum_table(
            datetime.now(timezone.utc),
            docker={"kind": "minimum", "minimum": "29.5.0", "source": {"feed": "manual"}},
            cudaToolkit={"kind": "minimum", "minimum": "13.2", "source": {"feed": "nvidia-csaf"}},
            dcgm={"kind": "minimum", "minimum": "4.5.3", "source": {"feed": "nvidia-csaf"}},
        )
        printed = self._refresh(fake_generator(build_minimums=lambda **kwargs: updated))
        self.assertTrue(self.refreshed)
        self.assertIn("docker.minimum: 29.4.3 -> 29.5.0", printed)
        self.assertIn("cudaToolkit.minimum: 13.1 -> 13.2", printed)
        self.assertIn("dcgm.minimum: absent -> 4.5.3", printed)
        self.assertEqual(json.loads(self.path.read_text())["components"]["docker"]["minimum"], "29.5.0")

    def test_unchanged_minimums_report_no_change(self) -> None:
        current = json.loads(self.committed)

        def build(**kwargs):
            table = json.loads(json.dumps(current))
            table["generated"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            return table

        printed = self._refresh(fake_generator(build_minimums=build))
        self.assertIn("no change", printed)
        self.assertNotIn("->", printed)

    def test_generator_failure_empty_or_missing_keeps_the_committed_table(self) -> None:
        cases = (
            ("feed-error", fake_generator(build_minimums=mock.Mock(side_effect=RuntimeError("nvidia-csaf feed unreachable"))), ("minimum refresh failed", "nvidia-csaf feed unreachable")),
            ("exit-1", fake_generator(build_minimums=mock.Mock(side_effect=SystemExit(1))), ("minimum refresh failed",)),
            ("exit-2", fake_generator(build_minimums=mock.Mock(side_effect=SystemExit(2))), ("minimum refresh failed",)),
            ("empty-components", fake_generator(build_minimums=lambda **kwargs: {"components": {}}), ("no components",)),
            ("missing-generator", None, ("minimum generator is unavailable",)),
        )
        for name, generator, expected_fragments in cases:
            with self.subTest(failure=name):
                printed = self._refresh(generator)
                self.assertFalse(self.refreshed)
                for fragment in expected_fragments:
                    self.assertIn(fragment, printed)
                self.assertEqual(self.path.read_text(), self.committed)

    def test_read_only_install_and_default_no_refresh(self) -> None:
        self.path.chmod(0o444)
        self.addCleanup(self.path.chmod, 0o644)
        printed = self._refresh(
            fake_generator(build_minimums=lambda **kwargs: minimum_table(datetime.now(timezone.utc)))
        )
        self.assertFalse(self.refreshed)
        self.assertIn("read-only", printed)
        self.assertIn("pip-installed wheel", printed)
        self.assertEqual(self.path.read_text(), self.committed)

        target = security.SecurityTarget("standalone", "vm", True)
        with (
            mock.patch.object(security, "detect_target", return_value=target),
            mock.patch("cmax.audit_runner.run", return_value=0),
            mock.patch.object(security, "refresh_minimum_table") as refresh,
        ):
            self.assertEqual(cli.main(["audit", "security", "--vm"]), 0)
        refresh.assert_not_called()


class PackagedRuntimeTests(unittest.TestCase):
    def _make_runtime(self, runtime: Path) -> Path:
        runner = runtime_paths.audit_runner(runtime)
        runner.parent.mkdir(parents=True)
        runner.write_text("#!/bin/bash\n")
        return runtime

    def test_runtime_root_resolution_precedence(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            package_runtime = self._make_runtime(root / "site-packages" / "cmax")
            configured = root / "configured-repo"
            configured_runtime = self._make_runtime(configured / "cmax")
            explicit = root / "explicit-repo"
            explicit_runtime = self._make_runtime(explicit / "cmax")

            with (
                mock.patch.dict("os.environ", {}, clear=True),
                mock.patch.object(security.Path, "cwd", return_value=root / "empty"),
                mock.patch.object(runtime_paths, "package_runtime_root", return_value=package_runtime),
            ):
                self.assertEqual(security.find_runtime_root(), package_runtime.resolve())

            with mock.patch.dict("os.environ", {security.REPO_ENV: str(configured)}, clear=True):
                self.assertEqual(security.find_runtime_root(), configured_runtime.resolve())
                self.assertEqual(security.find_runtime_root(str(explicit)), explicit_runtime.resolve())


def test_manual_ufm_row_reports_sm_port_and_pkey_facts() -> None:
    port = {"host": "gpu-node-01", "device": "mlx5_0", "lid": "0x705", "state": "ACTIVE",
            "rate_gbps": 800, "width": "4X", "speed": "XDR"}
    fabric = {"smLids": ["0x1"], "hostCount": 18, "portCount": 72, "pkeys": ["0x7fff", "0x9002"],
              "defaultFullPkeyPresent": False, "limitedMembershipPkeys": [], "ports": [port]}
    ufm = {"applicable": True, "status": "manual", "fabricEvidence": fabric}
    status, observed, _ = security._ufm({"security": {"ufmSecuredBareMetalCloud": ufm}})
    assert status == security.WARNING
    for fact in ("SM LID 0x1", "18 host(s), 72 fabric port(s) ACTIVE 800 Gb/s 4X XDR",
                 "pkeys 0x7fff,0x9002 (full-membership default PKey 0xffff absent)",
                 "default limited-membership PKey none"):
        assert fact in observed


def test_driver_report_keeps_separate_cves_and_source_attribution() -> None:
    source = "https://stealthium.io/blog/forgeptr"
    scope = "The physical host was not assessed."
    cves = {
        "CVE-2026-47591": {"name": "NvRoot", "status": "pass", "detail": "Vendor-fixed release.", "scope": scope},
        "CVE-2026-47501": {"name": "ForgePtr", "status": "fail", "detail": "Below the R615 fix.", "scope": scope,
                           "sources": [{"name": "Stealthium ForgePtr", "url": source}]},
    }
    driver = {"version": "610.57.04", "minimum": "610.57.04", "status": "fail", "cveFindings": cves}
    check = _check({"securityVersions": {"nvidiaDriver": driver}}, "nvidia-driver")
    assert check.status == security.CRITICAL
    assert "NvRoot (CVE-2026-47591): pass" in check.assessment
    assert "ForgePtr (CVE-2026-47501): fail" in check.assessment
    assert source in [reference.url for reference in check.references]


@pytest.mark.parametrize("sudo_access", ["blocked", "no-passwordless-sudo"])
def test_older_blocked_bmc_record_is_not_assessed(sudo_access: str) -> None:
    bmc = {"exposed": False, "userAccess": "blocked", "sudoAccess": sudo_access, "ipmitoolInstalled": True,
           "ipmitoolPath": "/usr/bin/ipmitool", "measuredFrom": "privileged-pod"}
    status, observed, detail = security._bmc_ipmi({"security": {"bmcIpmi": bmc}})
    assert status == security.WARNING
    assert "older collector recorded each failed command as blocked" in observed
    assert "does not record the probe uid" in detail
