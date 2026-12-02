#!/usr/bin/env python3
"""Unit tests for the audit immediate findings detector."""

from __future__ import annotations

import bashtest
from contextlib import redirect_stdout
import io
import json
import pytest
import tempfile
import unittest
from pathlib import Path


FINDINGS_PATH = (
    Path(__file__).resolve().parents[2] / "cmax" / "scripts" / "1-audit" / "audit_findings.py"
)


audit_findings = bashtest.load_python_script(FINDINGS_PATH, "audit_findings_under_test")


def titles(findings) -> set[str]:
    return {f.title for f in findings}


def by_key(findings) -> dict[str, object]:
    return {f.key: f for f in findings}


def keyed(audit_data: dict) -> dict[str, object]:
    return by_key(audit_findings.detect_findings({"audit_data": audit_data}))


class DetectFindingsTests(unittest.TestCase):
    def test_clean_cluster_has_zero_findings(self) -> None:
        audit_data = {
            "securityVersions": {
                "nvidiaDriver": {"status": "pass"},
                "nvidiaContainerToolkit": {"status": "pass"},
                "docker": {"status": "pass"},
                "runc": {"status": "pass"},
                "containerd": {"status": "pass"},
                "connectxFirmware": {"status": "pass"},
            },
            "containers": {
                "nvidiaContainerToolkit": True,
                "nvidiaContainerToolkitVersionOk": True,
                "dockerVersionOk": True,
                "singularity": True,
                "pyxisRuntimeWorks": True,
            },
            "software": {
                "nvccInPath": True,
                "nvhpc": {"installed": True},
                "ncu": {"installed": True},
            },
            "gpus": {
                "gdrcopy": {"installed": True},
                "gpuDirectRdmaPath": {
                    "dmaBuf": True,
                    "nvidiaOpen": True,
                    "nvidiaPeermemLegacy": False,
                },
            },
            "gpu_controls": {"vboost": {"allowed": True}},
            "hbm_memory_exposure": {"status": "pass"},
            "kubelet_cpu_manager_policy": {"status": "pass"},
            "networking": {"topologyConfigured": True, "hcaNamingValid": True},
            "healthChecks": {
                "nhcInstalled": True,
                "monitoringStack": {
                    "prometheus": True,
                    "dcgmExporter": True,
                    "grafana": True,
                },
            },
        }
        findings = audit_findings.detect_findings({"audit_data": audit_data})
        self.assertEqual(findings, [])

    def test_standalone_values_exclude_scheduler_and_scale_out_findings(self) -> None:
        values = {
            "cluster": {"orchestrator": "standalone"},
            "audit_data": {
                "containers": {"pyxisRuntimeWorks": False},
                "kubelet_cpu_manager_policy": {"status": "unknown"},
                "nccl_topo_file": {"status": "fail"},
                "nccl_ib_qps": {"status": "warning"},
                "networking": {"topologyConfigured": False, "hcaNamingValid": False},
                "healthChecks": {"nhcInstalled": False},
                "gpus": {
                    "gpuDirectRdmaPath": {
                        "dmaBuf": False,
                        "nvidiaOpen": False,
                        "nvidiaPeermemLegacy": True,
                    }
                },
                "securityVersions": {
                    "connectxFirmware": {"status": "fail"},
                    "virtioNetBluefield": {"status": "fail", "exposure": "latent"},
                    "dpuHostIsolation": {"status": "fail"},
                },
            },
        }
        self.assertEqual(audit_findings.detect_findings(values), [])

    def test_tenant_pod_findings_obey_the_harness_boundary(self) -> None:
        audit = {
            "networking": {"hostRdma": {"activePorts": 1}},
            "gpus": {"gdrcopy": {"gdrdrvLoaded": True}},
            "tenant_pod_defaults": {
                "status": "unknown",
                "checks": {
                    "memlock": {"status": "warning"},
                    "shm": {"status": "warning"},
                    "rdmaDevices": {"status": "absent"},
                    "gdrcopyDevice": {"status": "absent"},
                    "tunedPodAdmission": {"status": "warning"},
                },
            },
        }
        expected = {
            "tenant_pod_defaults.status",
            "tenant_pod_defaults.checks.memlock.status",
            "tenant_pod_defaults.checks.shm.status",
            "tenant_pod_defaults.checks.rdmaDevices.status",
            "tenant_pod_defaults.checks.gdrcopyDevice.status",
            "tenant_pod_defaults.checks.tunedPodAdmission.status",
        }
        for harness in ("k8s", "slurm", "standalone"):
            with self.subTest(harness=harness):
                findings = audit_findings.detect_findings({
                    "cluster": {"orchestrator": harness},
                    "audit_data": audit,
                })
                self.assertEqual(
                    {finding.key for finding in findings},
                    expected if harness == "k8s" else set(),
                )

    def test_default_storage_class_status_grades(self) -> None:
        expected = {
            "pass": None,
            "fail": audit_findings.MISSING,
            "warning": audit_findings.CONFIG,
            "unknown": None,
            "not_applicable": None,
        }
        for status, severity in expected.items():
            with self.subTest(status=status):
                keyed = by_key(audit_findings.detect_findings({
                    "cluster": {"orchestrator": "k8s"},
                    "audit_data": {"storage": {"defaultClassStatus": status}},
                }))
                finding = keyed.get("storage.defaultClassStatus")
                self.assertEqual(finding and finding.severity, severity)
        slurm = audit_findings.detect_findings({
            "cluster": {"orchestrator": "slurm"},
            "audit_data": {"storage": {"defaultClassStatus": "fail"}},
        })
        self.assertNotIn("storage.defaultClassStatus", by_key(slurm))

    def test_container_toolkit_false_is_flagged_missing(self) -> None:
        findings = audit_findings.detect_findings(
            {"audit_data": {"containers": {"nvidiaContainerToolkit": False}}}
        )
        keyed = by_key(findings)
        self.assertIn("containers.nvidiaContainerToolkit", keyed)
        finding = keyed["containers.nvidiaContainerToolkit"]
        self.assertEqual(finding.severity, audit_findings.MISSING)
        self.assertEqual(finding.value, False)
        self.assertEqual(finding.title, "NVIDIA Container Toolkit not installed")

    def test_containerd_below_its_minimum_and_hidden_containerd_are_flagged(self) -> None:
        def detect(block: dict) -> list:
            return audit_findings.detect_findings(
                {"audit_data": {"securityVersions": {"containerd": block}}}
            )

        below = detect(
            {
                "status": "fail",
                "version": "1.7.20",
                "minimum": "1.7.36",
                "detail": "Affected by GHSA-pg57-6jwg-q645 (fixed in 1.7.36)",
            }
        )
        self.assertEqual(titles(below), {"containerd below security minimum"})
        finding = by_key(below)["securityVersions.containerd.status"]
        self.assertEqual(finding.severity, audit_findings.VERSION)
        report = audit_findings.format_report(below)
        self.assertIn("1.7.20", report)
        self.assertIn("1.7.36", report)
        self.assertIn("GHSA-pg57-6jwg-q645", report)

        hidden = detect({"status": "unknown", "version": "unknown"})
        self.assertEqual(
            titles(hidden), {"Host containerd version requires provider attestation"}
        )
        self.assertEqual(
            by_key(hidden)["securityVersions.containerd.status"].severity,
            audit_findings.CONFIG,
        )
        # Hosts without containerd (e.g. Enroot-only Slurm nodes) produce no finding.
        self.assertEqual(detect({"status": "not_applicable"}), [])
        self.assertEqual(detect({"status": "pass", "version": "2.2.10"}), [])

    def test_minimum_version_failures_and_hidden_host_versions_are_flagged(self) -> None:
        findings = audit_findings.detect_findings(
            {
                "audit_data": {
                    "securityVersions": {
                        "nvidiaDriver": {"status": "fail"},
                        "nvidiaContainerToolkit": {"status": "unknown"},
                        "cudaToolkit": {"status": "fail"},
                        "docker": {"status": "unknown"},
                        "runc": {"status": "unknown"},
                        "connectxFirmware": {
                            "status": "fail",
                            "minimum": "32.1908",
                            "devices": [
                                {"status": "fail", "version": "32.43.2402"},
                                {"status": "pass", "version": "40.47.2526"},
                            ],
                        },
                    }
                }
            }
        )
        keyed = by_key(findings)
        self.assertEqual(
            keyed["securityVersions.nvidiaDriver.status"].severity,
            audit_findings.VERSION,
        )
        self.assertEqual(
            keyed["securityVersions.runc.status"].severity,
            audit_findings.CONFIG,
        )
        self.assertIn(
            "Host NVIDIA Container Toolkit version requires provider attestation",
            titles(findings),
        )
        self.assertIn("Host Docker version requires provider attestation", titles(findings))
        self.assertIn("CUDA Toolkit below security minimum", titles(findings))
        connectx = keyed["securityVersions.connectxFirmware.status"]
        self.assertEqual(connectx.severity, audit_findings.VERSION)
        self.assertEqual(connectx.detected, "ConnectX firmware 32.43.2402")

        unknown = audit_findings.detect_findings(
            {
                "audit_data": {
                    "securityVersions": {
                        "connectxFirmware": {"status": "fail"}
                    }
                }
            }
        )
        connectx_unknown = by_key(unknown)["securityVersions.connectxFirmware.status"]
        self.assertEqual(connectx_unknown.severity, audit_findings.CONFIG)
        self.assertEqual(
            connectx_unknown.detected,
            "The collector could not verify this check. Treat this value as unverified.",
        )

    def test_unknown_docker_names_server_evidence_and_containerd(self) -> None:
        finding = by_key(
            audit_findings.detect_findings(
                {
                    "audit_data": {
                        "containers": {"dockerVersion": "29.7.2"},
                        "securityVersions": {
                            "docker": {
                                "status": "unknown",
                                "minimum": "29.7.0",
                            }
                        },
                    }
                }
            )
        )["securityVersions.docker.status"]

        self.assertIn("Docker client is 29.7.2", finding.detected)
        self.assertIn("Docker Engine", finding.recommendation)
        self.assertIn("containerd", finding.recommendation)
        self.assertNotIn("29.7.0 or later", finding.recommendation)

    def test_kubernetes_configuration_findings_have_specific_actions(self) -> None:
        findings = by_key(
            audit_findings.detect_findings(
                {
                    "cluster": {"orchestrator": "k8s"},
                    "audit_data": {
                        "kubelet_cpu_manager_policy": {
                            "status": "warning",
                            "message": "kubelet CPU Manager policy is none",
                        },
                        "networking": {"topologyConfigured": False},
                    },
                }
            )
        )

        cpu = findings["kubelet_cpu_manager_policy.status"]
        self.assertIn("policy is none", cpu.detected)
        self.assertIn("policy to static", cpu.recommendation)
        topology = findings["networking.topologyConfigured"]
        self.assertIn("block, rack, and host", topology.recommendation)
        self.assertIn("distributed GPU jobs", topology.recommendation)

    def test_worker_check_and_container_toolkit_matrix(self) -> None:
        cases = (
            (
                {"workerCheckOk": False, "docker": False, "nvidiaContainerToolkit": False, "dockerNvidiaRuntimeConfigured": False},
                {"containers.workerCheckOk": audit_findings.CONFIG},
                {"containers.nvidiaContainerToolkit"},
            ),
            (
                {
                    "workerCheckOk": True, "docker": True, "dockerVersionOk": True,
                    "dockerNvidiaRuntimeConfigured": True, "nvidiaContainerToolkit": True,
                    "nvidiaContainerToolkitVersionOk": True, "enroot": True, "enrootImportWorks": True,
                },
                {},
                {"containers.nvidiaContainerToolkit", "containers.workerCheckOk"},
            ),
            (
                {"workerCheckOk": True, "nvidiaContainerToolkit": False, "dockerNvidiaRuntimeConfigured": True},
                {},
                {"containers.nvidiaContainerToolkit", "containers.workerCheckOk"},
            ),
            (
                {"workerCheckOk": True, "nvidiaContainerToolkit": False, "dockerNvidiaRuntimeConfigured": False},
                {"containers.nvidiaContainerToolkit": audit_findings.MISSING},
                {"containers.workerCheckOk"},
            ),
        )
        for containers, expected, absent in cases:
            with self.subTest(containers=containers):
                found = keyed({"containers": containers})
                for key, severity in expected.items():
                    self.assertIn(key, found)
                    self.assertEqual(found[key].severity, severity)
                for key in absent:
                    self.assertNotIn(key, found)
        unavailable = keyed({"containers": {"workerCheckOk": False, "nvidiaContainerToolkit": False}})
        self.assertIn("attestation", unavailable["containers.workerCheckOk"].title.lower())

    def test_missing_pyxis_cli_is_flagged_as_config(self) -> None:
        finding = keyed({"containers": {"pyxisRuntimeWorks": False}})["containers.pyxisRuntimeWorks"]
        self.assertEqual(finding.severity, audit_findings.CONFIG)
        self.assertEqual(finding.title, "Slurm does not expose the Pyxis command-line options")
        self.assertIn("https://github.com/NVIDIA/pyxis#installation", finding.recommendation)

    def test_ncu_absence_and_profiling_rules(self) -> None:
        for access in ("pod-failed", "compile-failed", "untested", "unknown"):
            with self.subTest(access=access):
                found = keyed({"software": {"ncu": {"installed": False, "profilingEnabled": False, "hardwareCounterAccess": access}}})
                self.assertNotIn("software.ncu.installed", found)

        # no-ncu is confirmed absence except on Kubernetes (default check image lacks ncu).
        self.assertIn(
            "Nsight Compute (ncu) not installed",
            titles(audit_findings.detect_findings({"audit_data": {"software": {"ncu": {"installed": False, "profilingEnabled": False, "hardwareCounterAccess": "no-ncu"}}}})),
        )
        self.assertIn(
            "Nsight Compute (ncu) not installed",
            titles(audit_findings.detect_findings({"audit_data": {"software": {"ncu": {"installed": False}}}})),
        )
        k8s_no_ncu = keyed({
            "kubernetes": {"version": "v1.36.2"},
            "software": {"ncu": {"installed": False, "profilingEnabled": False, "hardwareCounterAccess": "no-ncu"}},
        })
        self.assertNotIn("software.ncu.installed", k8s_no_ncu)

        self.assertNotIn("software.ncu.profilingEnabled", keyed({"software": {"ncu": {"installed": True, "profilingEnabled": "unknown"}}}))
        self.assertIn(
            "Nsight Compute profiling is not enabled for the audited user",
            titles(audit_findings.detect_findings({"audit_data": {"software": {"ncu": {"installed": True, "profilingEnabled": False}}}})),
        )

    def test_amd_cluster_suppresses_nvidia_only_findings(self) -> None:
        audit_data = {
            "gpus": {
                "amd": {"present": True},
                "gdrcopy": {"installed": False},
                "gpuDirectRdmaPath": {
                    "dmaBuf": False,
                    "nvidiaOpen": False,
                    "nvidiaPeermemLegacy": False,
                },
            },
            "containers": {
                "workerCheckOk": True,
                "nvidiaContainerToolkit": False,
            },
            "software": {
                "nvccInPath": False,
                "nvhpc": {"installed": False},
                "ncu": {"installed": False},
            },
            "gpu_controls": {
                "vboost": {"allowed": False, "status": "denied"},
            },
            "securityVersions": {
                "nvidiaDriver": {"status": "fail"},
                "nvidiaContainerToolkit": {"status": "unknown"},
                "cudaToolkit": {"status": "fail"},
                "docker": {"status": "fail"},
            },
            "healthChecks": {
                "monitoringStack": {
                    "dcgmExporter": False,
                },
            },
        }

        findings = audit_findings.detect_findings({"audit_data": audit_data})

        self.assertEqual(
            set(by_key(findings)),
            {"securityVersions.docker.status"},
        )

    def test_gpudirect_rdma_path_matrix(self) -> None:
        cases = (
            ({"nvidiaPeermemLegacy": True}, {"gpus.gpuDirectRdmaPath.nvidiaPeermemLegacy"}),
            ({"dmaBuf": True, "nvidiaOpen": False, "nvidiaPeermemLegacy": True}, set()),
            ({"dmaBuf": False, "nvidiaOpen": True, "nvidiaPeermemLegacy": True}, set()),
            ({"dmaBuf": False, "nvidiaOpen": False, "nvidiaPeermemLegacy": True}, {"gpus.gpuDirectRdmaPath", "gpus.gpuDirectRdmaPath.nvidiaPeermemLegacy"}),
            ({"dmaBuf": False, "nvidiaOpen": True, "nvidiaPeermemLegacy": False}, set()),
            ({"dmaBuf": False, "nvidiaOpen": False, "nvidiaPeermemLegacy": False}, {"gpus.gpuDirectRdmaPath"}),
        )
        for path, expected in cases:
            with self.subTest(path=path):
                found = keyed({"gpus": {"gpuDirectRdmaPath": path}})
                self.assertEqual(set(found), expected)
                for key in expected:
                    self.assertEqual(found[key].severity, audit_findings.CONFIG)

    def test_hbm_exposure_verdicts(self) -> None:
        fail = keyed({"hbm_memory_exposure": {"status": "fail"}})["hbm_memory_exposure.status"]
        self.assertEqual((fail.severity, fail.value), (audit_findings.CONFIG, "fail"))
        self.assertEqual(fail.title, "GPU HBM exposed as ordinary OS-managed system memory")

        warn = keyed({"hbm_memory_exposure": {"status": "warning"}})["hbm_memory_exposure.status"]
        self.assertEqual(warn.severity, audit_findings.CONFIG)
        self.assertIn("advisory warning", warn.title)

        for status in ("pass", "not_applicable", "unknown"):
            with self.subTest(status=status):
                self.assertEqual(keyed({"hbm_memory_exposure": {"status": status}}), {})

    def test_cpu_manager_policy_verdicts(self) -> None:
        warn = keyed({
            "hbm_memory_exposure": {"status": "not_applicable"},
            "kubelet_cpu_manager_policy": {"status": "warning"},
        })
        self.assertNotIn("hbm_memory_exposure.status", warn)
        self.assertEqual(warn["kubelet_cpu_manager_policy.status"].severity, audit_findings.CONFIG)
        self.assertIn("advisory", warn["kubelet_cpu_manager_policy.status"].title.lower())

        unknown = keyed({"kubelet_cpu_manager_policy": {"status": "unknown"}})["kubelet_cpu_manager_policy.status"]
        self.assertEqual(unknown.severity, audit_findings.CONFIG)
        self.assertIn("could not be checked", unknown.title.lower())

        for status in ("pass", "not_applicable"):
            with self.subTest(status=status):
                self.assertEqual(keyed({"kubelet_cpu_manager_policy": {"status": status}}), {})

    def test_vboost_suppression_and_gpu_model_rules(self) -> None:
        for status, checked in (("unavailable", True), ("not_applicable", False)):
            with self.subTest(status=status):
                found = keyed({"gpu_controls": {"vboost": {"checked": checked, "allowed": False, "status": status}}})
                self.assertNotIn("gpu_controls.vboost.allowed", found)

        na_data: dict = {"gpu_controls": {"vboost": {"checked": False, "allowed": False, "status": "not_applicable"}}}
        kind, reason = audit_findings.classify_suppression("gpu_controls.vboost.allowed", na_data)
        self.assertEqual(kind, audit_findings.NOT_APPLICABLE_KIND)
        self.assertIn("all AMD", reason)
        na_data["gpus"] = {"model": "NVIDIA-GB300"}
        kind, reason = audit_findings.classify_suppression("gpu_controls.vboost.allowed", na_data)
        self.assertEqual(kind, audit_findings.NOT_APPLICABLE_KIND)
        self.assertIn("B300 and GB300", reason)

        for model, should_flag in (
            ("NVIDIA-B300-SXM6-AC", False),
            ("NVIDIA B300", False),
            ("NVIDIA-GB300", False),
            ("GB300 NVL72", False),
            ("nvidia-gb300", False),
            ("NVIDIA-B200", True),
            ("NVIDIA-H100-80GB-HBM3", True),
            (None, True),
        ):
            with self.subTest(model=model):
                audit_data: dict = {"gpu_controls": {"vboost": {"checked": True, "allowed": False, "status": "denied"}}}
                if model is not None:
                    audit_data["gpus"] = {"model": model}
                found = keyed(audit_data)
                if should_flag:
                    self.assertEqual(found["gpu_controls.vboost.allowed"].severity, audit_findings.CONFIG)
                else:
                    self.assertNotIn("gpu_controls.vboost.allowed", found)

    def test_absent_key_does_not_flag(self) -> None:
        self.assertEqual(audit_findings.detect_findings({"audit_data": {}}), [])

    def test_januscape_exposed_and_unknown_findings(self) -> None:
        exposed = keyed({"security": {"januscape": {"exposed": True, "status": "host-patch-required"}}})
        self.assertEqual(set(exposed), {"security.januscape.status"})
        self.assertEqual(
            exposed["security.januscape.status"].detected,
            "Nested virtualization prerequisites are exposed",
        )
        unknown = keyed({"security": {"januscape": {"exposed": "unknown", "status": "unknown"}}})
        self.assertEqual(unknown["security.januscape.status"].severity, audit_findings.CONFIG)
        self.assertNotIn("security.januscape.exposed", unknown)

    def test_newer_installed_kernel_requires_reboot(self) -> None:
        found = keyed({
            "security": {
                "guestKernel": {
                    "running": "6.8.0-58-generic",
                    "newestInstalled": "6.8.0-136-generic",
                    "newerInstalled": True,
                    "rebootRequired": True,
                }
            }
        })
        self.assertEqual(found["security.guestKernel.newerInstalled"].severity, audit_findings.VERSION)

    def test_ubuntu_tracker_vulnerable_kernel_lists_only_valid_cves(self) -> None:
        finding = keyed({
            "security": {
                "guestKernel": {
                    "running": "5.15.0-185-generic",
                    "newestInstalled": "5.15.0-185-generic",
                    "newerInstalled": False,
                    "ubuntuCveStatus": "fail",
                    "ubuntuVulnerableCves": ["CVE-2026-64531", "CVE-2026-64378", "not-a-cve"],
                }
            }
        })["security.guestKernel.ubuntuCveStatus"]
        self.assertEqual(finding.severity, audit_findings.VERSION)
        self.assertEqual(finding.cves, ("CVE-2026-64531", "CVE-2026-64378"))

    def test_fragnesia_exposed_kernel_is_a_version_finding(self) -> None:
        finding = keyed({"security": {"fragnesia": {"status": "fail"}}})["security.fragnesia.status"]
        self.assertEqual(finding.severity, audit_findings.VERSION)
        self.assertNotIn("CVE-", finding.title)
        self.assertEqual(finding.cves, ("CVE-2026-46300", "CVE-2026-43284", "CVE-2026-43500"))

    def test_aggregate_ubuntu_kernel_floor_is_enforced(self) -> None:
        fail = keyed({"security": {"ubuntuNobleKernelMinimum": {"status": "fail"}}})
        unknown = keyed({"security": {"ubuntuNobleKernelMinimum": {"status": "unknown"}}})
        self.assertEqual(fail["security.ubuntuNobleKernelMinimum.status"].severity, audit_findings.VERSION)
        self.assertEqual(unknown["security.ubuntuNobleKernelMinimum.status"].severity, audit_findings.CONFIG)

    def test_accepts_bare_audit_data_dict_and_stamps_source(self) -> None:
        bare = audit_findings.detect_findings({"containers": {"nvidiaContainerToolkit": False}})
        self.assertIn("NVIDIA Container Toolkit not installed", titles(bare))

        src = "runs/synthetic-cluster/20000101-000000/audit/audit.values.json"
        stamped = audit_findings.detect_findings(
            {"audit_data": {"containers": {"nvidiaContainerToolkit": False}}}, source=src
        )
        self.assertTrue(stamped and all(f.source == src for f in stamped))

    def test_synthetic_missing_components_and_case_insensitive_fail(self) -> None:
        cases = (
            ("containers.nvidiaContainerToolkit", {"containers": {"nvidiaContainerToolkit": False}}, audit_findings.MISSING),
            ("software.nvhpc.status", {"software": {"nvhpc": {"status": "fail"}}}, audit_findings.VERSION),
            ("software.nvhpc.status", {"software": {"nvhpc": {"status": "FAIL"}}}, audit_findings.VERSION),
            ("gpus.gdrcopy.installed", {"gpus": {"gdrcopy": {"installed": False}}}, audit_findings.MISSING),
            ("gpu_controls.vboost.allowed", {"gpu_controls": {"vboost": {"allowed": False}}}, audit_findings.CONFIG),
            ("containers.singularity", {"containers": {"singularity": False}}, audit_findings.CONFIG),
        )
        for key, audit_data, severity in cases:
            with self.subTest(key=key, audit_data=audit_data):
                found = keyed(audit_data)
                self.assertIn(key, found)
                self.assertEqual(found[key].severity, severity)


class DpuAndDcgmFindingTests(unittest.TestCase):
    @staticmethod
    def detect(security_versions: dict):
        return audit_findings.detect_findings(
            {"audit_data": {"securityVersions": security_versions}}
        )

    def test_running_below_minimum_controller_is_a_version_finding(self) -> None:
        keyed = by_key(
            self.detect(
                {
                    "virtioNetBluefield": {
                        "status": "fail",
                        "exposure": "live",
                        "platformMode": "dpu",
                        "gradedVersion": "25.10.1",
                        "floorStatus": "fail",
                    }
                }
            )
        )
        self.assertIn("securityVersions.virtioNetBluefield.status", keyed)
        finding = keyed["securityVersions.virtioNetBluefield.status"]
        self.assertEqual(finding.severity, audit_findings.VERSION)
        self.assertEqual(
            finding.title,
            "BlueField VIRTIO-Net controller below security minimum",
        )
        self.assertEqual(finding.cves, ("CVE-2026-65094",))

    def test_latent_exposure_reaches_the_block_marked_not_urgent(self) -> None:
        findings = self.detect(
            {
                "virtioNetBluefield": {
                    "status": "unknown",
                    "exposure": "latent",
                    "platformMode": "nic",
                    "gradedVersion": "25.10.1",
                    "floorStatus": "fail",
                }
            }
        )
        keyed = by_key(findings)
        self.assertIn("securityVersions.virtioNetBluefield.exposure", keyed)
        finding = keyed["securityVersions.virtioNetBluefield.exposure"]
        self.assertEqual(finding.severity, audit_findings.CONFIG)
        self.assertEqual(finding.value, "latent")
        self.assertIn("not immediately urgent", finding.title)
        self.assertIn("DPU mode would", finding.title)
        self.assertIn("below its security minimum", finding.title)
        self.assertNotIn("securityVersions.virtioNetBluefield.status", keyed)
        self.assertEqual(len(findings), 1)
        grace_findings = self.detect(
            {
                "virtioNetBluefield": {
                    "status": "pass",
                    "exposure": "latent",
                    "platformMode": "nic",
                    "gradedVersion": "25.10.1",
                    "floorStatus": "fail",
                    "gracePeriod": {"active": True},
                }
            }
        )
        self.assertEqual(grace_findings, [])

    def test_unread_latent_state_never_claims_the_firmware_is_below_minimum(self) -> None:
        for reason in ("not-observed", "dpu-hardened"):
            with self.subTest(reason=reason):
                findings = self.detect({
                    "virtioNetBluefield": {
                        "status": "unknown",
                        "exposure": "latent",
                        "platformMode": "nic",
                        "gradedVersion": "unknown",
                        "versionUnavailableReason": reason,
                    }
                })
                self.assertEqual(len(findings), 1)
                finding = findings[0]
                self.assertEqual(finding.key, "securityVersions.virtioNetBluefield.exposure")
                self.assertEqual(finding.severity, audit_findings.CONFIG)
                self.assertNotIn("below its security minimum", finding.title)
                self.assertIn("could not be read", finding.title)
                self.assertIn("NIC mode", finding.title)
                self.assertIn("nothing is running now", finding.title)
                self.assertIn("not immediately urgent", finding.title)
                self.assertIn("DPU mode would activate", finding.title)
                self.assertIn("attestation", finding.title.lower())

    def test_an_ungradable_version_keeps_the_mode_change_warning(self) -> None:
        findings = self.detect({
            "virtioNetBluefield": {
                "status": "unknown",
                "exposure": "latent",
                "platformMode": "nic",
                "gradedVersion": "25.10.4",
                "versionUnavailableReason": None,
                "floorStatus": "unknown",
            }
        })
        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertEqual(finding.key, "securityVersions.virtioNetBluefield.exposure")
        self.assertEqual(finding.severity, audit_findings.CONFIG)
        self.assertIn("could not be graded against a single release line", finding.title)
        self.assertIn("DPU mode would activate", finding.title)
        self.assertIn("attestation", finding.title.lower())
        self.assertNotIn("below its security minimum", finding.title)
        self.assertNotIn("could not be read", finding.title)

    def test_the_unusable_table_owns_every_shape_it_produces(self) -> None:
        for label, block in {
            "unread, idle": {"gradedVersion": None, "exposure": "latent",
                             "versionUnavailableReason": "not-observed"},
            "read, idle": {"gradedVersion": "24.10.17", "exposure": "latent",
                           "versionUnavailableReason": None},
            "read, running": {"gradedVersion": "24.10.17", "exposure": "unknown",
                              "versionUnavailableReason": None},
            "unread, running": {"gradedVersion": None, "exposure": "unknown",
                                "versionUnavailableReason": "not-observed"},
        }.items():
            with self.subTest(case=label):
                findings = self.detect({
                    "virtioNetBluefield": {
                        "status": "unknown",
                        "platformMode": "nic" if "idle" in label else "dpu",
                        "floorStatus": "unknown",
                        "minimum": "unavailable",
                        **block,
                    }
                })
                self.assertEqual(len(findings), 1, [f.title for f in findings])
                title = findings[0].title
                self.assertIn("minimum table", title)
                self.assertIn("ClusterMAX fault", title)
                self.assertNotIn("requires provider attestation", title)
                self.assertNotIn("release line", title)
                self.assertNotIn("below its security minimum", title)
                if "idle" in label:
                    self.assertIn("DPU mode would activate", title)

    def test_patched_idle_firmware_is_never_called_below_its_minimum(self) -> None:
        findings = self.detect(
            {
                "virtioNetBluefield": {
                    "status": "unknown",
                    "exposure": "latent",
                    "platformMode": "nic",
                    "gradedVersion": "25.10.6",
                    "versionUnavailableReason": None,
                    "floorStatus": "pass",
                    "coverageComplete": False,
                }
            }
        )
        titles_seen = titles(findings)
        for claim in ("below its security minimum", "could not be read"):
            self.assertFalse(
                any(claim in title for title in titles_seen),
                f"a patched controller must never be reported as {claim!r}",
            )
        self.assertEqual(len(findings), 1)
        self.assertIn("attestation", findings[0].title.lower())

    def test_unreadable_controller_version_on_a_bluefield_asks_for_attestation(self) -> None:
        keyed = by_key(
            self.detect(
                {
                    "virtioNetBluefield": {
                        "status": "unknown",
                        "exposure": "unknown",
                        "platformMode": "dpu",
                    }
                }
            )
        )
        finding = keyed["securityVersions.virtioNetBluefield.status"]
        self.assertEqual(finding.severity, audit_findings.CONFIG)
        self.assertIn("attestation", finding.title.lower())
        self.assertIn("found a BlueField device in DPU mode", finding.detected)
        self.assertIn("Attest the controller version", finding.recommendation)
        self.assertNotIn("Complete the BlueField inventory", finding.recommendation)

    def test_reachable_dpu_control_plane_names_the_remediation(self) -> None:
        keyed = by_key(
            self.detect(
                {
                    "dpuHostIsolation": {
                        "status": "fail",
                        "bluefieldPresent": True,
                        "detail": "INTERNAL_CPU_RSHIM=0 permits host access.",
                        "remediation": "mlxprivhost -d 03:00.0 r --disable_rshim",
                    }
                }
            )
        )
        finding = keyed["securityVersions.dpuHostIsolation.status"]
        self.assertEqual(finding.severity, audit_findings.CONFIG)
        self.assertIn("zero-trust", finding.title)
        self.assertIn("mlxprivhost", finding.title)
        self.assertIn("--disable_rshim", finding.title)
        self.assertIn("INTERNAL_CPU_RSHIM=0", finding.detected)
        self.assertIn("mlxprivhost -d 03:00.0", finding.recommendation)
        self.assertIn("INTERNAL_CPU_RSHIM=1", finding.recommendation)

    def test_nic_mode_rshim_fail_names_the_nic_mode_fix(self) -> None:
        for extra in ({"detail": "The BlueField is in NIC mode with INTERNAL_CPU_RSHIM=0."}, {}):
            with self.subTest(has_detail=bool(extra)):
                finding = by_key(self.detect({
                    "dpuHostIsolation": {
                        "status": "fail",
                        "bluefieldPresent": True,
                        "platformMode": "nic",
                        "remediation": "mlxconfig -d <device> s INTERNAL_CPU_RSHIM=1",
                        **extra,
                    }
                }))["securityVersions.dpuHostIsolation.status"]
                self.assertEqual(finding.severity, audit_findings.CONFIG)
                self.assertIn("NIC mode", finding.title)
                self.assertIn("re-image", finding.title)
                self.assertNotIn("--disable_rshim", finding.title)
                self.assertIn("re-image it from a known-good BFB", finding.recommendation)
                self.assertIn("off the BlueField", finding.recommendation)
                self.assertIn("does not support the zero-trust", finding.recommendation)
                self.assertIn("real only under the first path", finding.recommendation)

    def test_perf_controls_name_values_and_persistent_actions(self) -> None:
        keyed = by_key(
            audit_findings.detect_findings(
                {
                    "audit_data": {
                        "software": {
                            "perf": {
                                "installed": True,
                                "perfEventParanoid": "4",
                                "kptrRestrict": "1",
                            }
                        }
                    }
                }
            )
        )

        paranoid = keyed["software.perf.perfEventParanoid"]
        self.assertIn("kernel.perf_event_paranoid is 4", paranoid.detected)
        self.assertIn("kernel.perf_event_paranoid=1", paranoid.recommendation)
        self.assertIn("persist", paranoid.recommendation)
        kptr = keyed["software.perf.kptrRestrict"]
        self.assertIn("kernel.kptr_restrict is 1", kptr.detected)
        self.assertIn("kernel.kptr_restrict=0", kptr.recommendation)
        self.assertIn("persist", kptr.recommendation)

    def test_unverifiable_dpu_isolation_asks_for_attestation(self) -> None:
        keyed = by_key(
            self.detect(
                {"dpuHostIsolation": {"status": "unknown", "bluefieldPresent": True}}
            )
        )
        finding = keyed["securityVersions.dpuHostIsolation.status"]
        self.assertEqual(finding.severity, audit_findings.CONFIG)
        self.assertIn("root", finding.title)
        self.assertIn("found a BlueField device", finding.detected)
        self.assertIn("Attest the isolation posture", finding.recommendation)
        self.assertNotIn("Complete the BlueField inventory", finding.recommendation)

    def test_dcgm_pair_fail_and_unknown_follow_the_other_version_components(self) -> None:
        keyed = by_key(self.detect({"dcgm": {"status": "fail"}, "dcgmExporter": {"status": "fail"}}))
        self.assertEqual(
            keyed["securityVersions.dcgm.status"].severity, audit_findings.VERSION
        )
        self.assertEqual(
            keyed["securityVersions.dcgmExporter.status"].severity, audit_findings.VERSION
        )
        keyed = by_key(
            self.detect({"dcgm": {"status": "unknown"}, "dcgmExporter": {"status": "unknown"}})
        )
        for key in ("securityVersions.dcgm.status", "securityVersions.dcgmExporter.status"):
            self.assertEqual(keyed[key].severity, audit_findings.CONFIG)
            self.assertIn("attestation", keyed[key].title.lower())

    def test_not_applicable_and_passing_components_never_produce_a_finding(self) -> None:
        for payload in (
            {
                "virtioNetBluefield": {"status": "not_applicable", "exposure": "none", "platformMode": "absent"},
                "dpuHostIsolation": {"status": "not_applicable", "bluefieldPresent": False},
                "dcgm": {"status": "not_applicable"},
                "dcgmExporter": {"status": "not_applicable"},
            },
            {
                "virtioNetBluefield": {"status": "pass", "exposure": "none", "platformMode": "dpu", "gradedVersion": "25.10.6"},
                "dpuHostIsolation": {"status": "pass", "bluefieldPresent": True},
                "dcgm": {"status": "pass"},
                "dcgmExporter": {"status": "pass"},
            },
        ):
            with self.subTest(status=payload["dcgm"]["status"]):
                self.assertEqual(self.detect(payload), [])

    def test_incomplete_bluefield_scan_requests_complete_inventory(self) -> None:
        keyed = by_key(
            self.detect(
                {
                    "virtioNetBluefield": {
                        "status": "unknown",
                        "exposure": "unknown",
                        "platformMode": "unknown",
                    },
                    "dpuHostIsolation": {
                        "status": "unknown",
                        "bluefieldPresent": None,
                        "scanComplete": False,
                    },
                    "dcgm": {"status": "unknown"},
                }
            )
        )
        self.assertIn("securityVersions.virtioNetBluefield.status", keyed)
        self.assertIn("securityVersions.dpuHostIsolation.status", keyed)
        for key in (
            "securityVersions.virtioNetBluefield.status",
            "securityVersions.dpuHostIsolation.status",
        ):
            self.assertIn("Complete the BlueField inventory", keyed[key].recommendation)
            self.assertNotIn("or later", keyed[key].recommendation)
        self.assertIn("securityVersions.dcgm.status", keyed)


class FormatReportTests(unittest.TestCase):
    def test_zero_findings_report_says_no_findings(self) -> None:
        report = audit_findings.format_report([])
        self.assertIn("AUDIT FINDINGS (0)", report)
        self.assertIn("No findings", report)

    def test_report_header_carries_count_and_actions(self) -> None:
        findings = audit_findings.detect_findings(
            {
                "audit_data": {
                    "containers": {"nvidiaContainerToolkit": False},
                    "securityVersions": {
                        "runc": {
                            "status": "fail",
                            "version": "1.4.2",
                            "minimum": "1.4.3",
                        }
                    },
                }
            },
            source="runs/x/audit/audit.values.json",
        )
        report = audit_findings.format_report(findings, source="runs/x/audit/audit.values.json")
        self.assertIn("AUDIT FINDINGS (2)", report)
        self.assertIn("[MISSING]", report)
        self.assertIn("Detected: Not installed", report)
        self.assertIn("Recommendation:", report)
        self.assertIn("GHSA-9493-h29p-rfm2", report)
        self.assertNotIn("https://", report)

        linked = audit_findings.format_report(findings, hyperlinks=True)
        self.assertIn("\x1b]8;;https://github.com/opencontainers/runc/security/advisories/GHSA-9493-h29p-rfm2", linked)
        self.assertIn("\x1b[4mGHSA-9493-h29p-rfm2\x1b[24m", linked)


class MainExitCodeTests(unittest.TestCase):
    def test_exit_codes(self) -> None:
        cases = (
            (["prog"], False, 0),
            (["prog", "--exit-code"], False, 1),
            (["prog", "--exit-code"], True, 0),
        )
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "audit.values.json"
            for argv, toolkit_ok, expected in cases:
                with self.subTest(argv=argv, toolkit_ok=toolkit_ok):
                    path.write_text(json.dumps({"audit_data": {"containers": {"nvidiaContainerToolkit": toolkit_ok}}}))
                    with redirect_stdout(io.StringIO()):
                        self.assertEqual(audit_findings.main([*argv, str(path)]), expected)


class ExemplarPlatformFindingTests(unittest.TestCase):
    def _findings(self, audit_data: dict) -> list:
        return audit_findings.detect_findings({"audit_data": audit_data})

    def test_a_host_topology_file_that_misses_the_container_is_a_finding(self) -> None:
        findings = self._findings({"nccl_topo_file": {"status": "fail", "container": {"available": True, "reason_code": ""}}})
        self.assertIn("Host NCCL topology file does not reach the benchmark container", titles(findings))

    def test_an_srun_launch_failure_asks_for_attestation_rather_than_failing(self) -> None:
        for reason_code in ("launch_failed", "check_incomplete", "no_allocation", "no_srun", "check_disabled"):
            with self.subTest(reason_code=reason_code):
                findings = self._findings({
                    "nccl_topo_file": {"status": "unknown", "container": {"available": False, "reason_code": reason_code}}
                })
                note = by_key(findings)["nccl_topo_file.status"]
                self.assertEqual(note.severity, audit_findings.CONFIG)
                self.assertIn("attestation", note.title.lower())

    def test_silent_topology_check_cases(self) -> None:
        for status, reason_code in (
            ("unknown", "no_launcher_on_harness"),
            ("not_applicable", "no_host_topo_file"),
        ):
            with self.subTest(status=status, reason_code=reason_code):
                findings = self._findings({
                    "nccl_topo_file": {"status": status, "container": {"available": False, "reason_code": reason_code}}
                })
                self.assertEqual(findings, [])

    def test_the_queue_pair_advisory_fires_on_a_warning_only(self) -> None:
        self.assertIn(
            "NCCL_IB_QPS_PER_CONNECTION is at the default on a multi-tier Clos fabric; sweep it (advisory)",
            titles(self._findings({"nccl_ib_qps": {"status": "warning"}})),
        )
        for status in ("pass", "not_applicable", "unknown"):
            with self.subTest(status=status):
                self.assertEqual(self._findings({"nccl_ib_qps": {"status": status}}), [])


class AccessRuleTests(unittest.TestCase):
    def test_access_and_user_management_rules(self) -> None:
        missing = by_key(audit_findings.detect_findings({"access": {"sudoAvailable": False, "sshToComputeNodes": False}}))
        self.assertIn("access.sudoAvailable", missing)
        self.assertIn("access.sshToComputeNodes", missing)

        clean = by_key(audit_findings.detect_findings({
            "access": {
                "sudoAvailable": True, "sshToComputeNodes": True, "slurmCommandsOk": True,
                "externalIdp": {"detected": True}, "userManagement": {"useradd": True, "groupadd": True},
            }
        }))
        self.assertFalse({key for key in clean if key.startswith("access.")})

        self.assertIn("access.userManagement", by_key(audit_findings.detect_findings(
            {"access": {"userManagement": {"useradd": True, "groupadd": False}}}
        )))
        self.assertNotIn("access.userManagement", by_key(audit_findings.detect_findings(
            {"access": {"userManagement": {}}}
        )))

    def test_rbac_summary_grading(self) -> None:
        checks = [
            {"verb": "list", "resource": "nodes", "result": "yes"},
            {"verb": "create", "resource": "pods", "result": "no"},
        ]
        found = by_key(audit_findings.detect_findings(
            {"cluster": {"orchestrator": "k8s"}, "access": {"rbac": {"summary": "fail", "checks": checks}}}
        ))
        finding = found["access.rbac.summary"]
        self.assertEqual(finding.severity, audit_findings.MISSING)
        self.assertIn("create pods", finding.detected)
        self.assertNotIn("list nodes", finding.detected)
        for summary in ("pass", "unknown", None):
            access = {"rbac": {"summary": summary}} if summary else {}
            found = by_key(audit_findings.detect_findings({"cluster": {"orchestrator": "k8s"}, "access": access}))
            self.assertNotIn("access.rbac.summary", found, summary)
        slurm = {"cluster": {"orchestrator": "slurm"}, "access": {"rbac": {"summary": "fail"}}}
        self.assertNotIn("access.rbac.summary", by_key(audit_findings.detect_findings(slurm)))


class ContainerRuleTests(unittest.TestCase):
    def test_missing_runtimes_depend_on_worker_inspection_and_warn_for_optional_runtimes(self) -> None:
        found = by_key(audit_findings.detect_findings({
            "containers": {
                "workerCheckOk": True, "enroot": False, "dockerOnWorkers": False, "singularity": False,
                "dockerUsable": "not_applicable", "singularityUsable": "not_applicable",
            }
        }))
        self.assertIn("containers.enroot", found)
        self.assertEqual(found["containers.dockerOnWorkers"].severity, audit_findings.CONFIG)
        self.assertEqual(found["containers.singularity"].severity, audit_findings.CONFIG)
        self.assertNotIn("containers.dockerUsable", found)
        self.assertNotIn("containers.singularityUsable", found)

        suppressed = by_key(audit_findings.detect_findings({
            "containers": {"workerCheckOk": False, "enroot": False, "dockerOnWorkers": False, "singularity": False}
        }))
        for key in ("containers.enroot", "containers.dockerOnWorkers", "containers.singularity"):
            self.assertNotIn(key, suppressed)

    def test_installed_but_unusable_runtimes_severities(self) -> None:
        for key, field, value, severity in (
            ("containers.dockerUsable", "dockerUsable", "daemon-down", audit_findings.MISSING),
            ("containers.dockerUsable", "dockerUsable", "no-gpu-runtime", audit_findings.MISSING),
            ("containers.dockerUsable", "dockerUsable", "no-amd-runtime", audit_findings.CONFIG),
            ("containers.singularityUsable", "singularityUsable", "broken", audit_findings.MISSING),
        ):
            with self.subTest(value=value):
                found = by_key(audit_findings.detect_findings({"containers": {"workerCheckOk": True, field: value}}))
                self.assertEqual(found[key].severity, severity)

    def test_broken_enroot_import_is_flagged_only_when_enroot_is_installed(self) -> None:
        for enroot, expected in ((True, True), (False, False)):
            with self.subTest(enroot=enroot):
                found = by_key(audit_findings.detect_findings(
                    {"containers": {"workerCheckOk": True, "enroot": enroot, "enrootImportWorks": False}}
                ))
                self.assertEqual("containers.enrootImportWorks" in found, expected)

    def test_pyxis_error_depends_on_attempt_flag(self) -> None:
        error = "enroot-nsenter: failed to create user namespace"
        base = {"pyxisRuntimeWorks": False, "pyxisCliAvailable": True, "pyxisRuntimeError": error}
        found = by_key(audit_findings.detect_findings({"containers": base}))
        self.assertEqual(found["containers.pyxisRuntimeWorks"].title, "Pyxis container test failed on a GPU worker")
        self.assertEqual(found["containers.pyxisRuntimeWorks"].detected, error)

        unattempted = by_key(audit_findings.detect_findings({"containers": {**base, "pyxisRuntimeAttempted": False}}))
        self.assertNotEqual(
            getattr(unattempted.get("containers.pyxisRuntimeWorks"), "title", ""),
            "Pyxis container test failed on a GPU worker",
        )


class NumericThresholdRuleTests(unittest.TestCase):
    def test_perf_event_paranoid_flags_only_restrictive_values_when_installed(self) -> None:
        for installed, value, expected in (
            (True, "2", True),
            (True, "1", False),
            (True, "unknown", False),
            (False, "3", False),
        ):
            with self.subTest(installed=installed, value=value):
                found = by_key(audit_findings.detect_findings(
                    {"software": {"perf": {"installed": installed, "perfEventParanoid": value}}}
                ))
                self.assertEqual("software.perf.perfEventParanoid" in found, expected)
                if not installed:
                    self.assertIn("software.perf.installed", found)


class FabricRuleTests(unittest.TestCase):
    def test_nccl_auto_config_rule(self) -> None:
        self.assertIn("networking.ncclAutoConfig", by_key(audit_findings.detect_findings({"networking": {"ncclAutoConfig": False}})))
        self.assertNotIn("networking.ncclAutoConfig", by_key(audit_findings.detect_findings({"networking": {"ncclAutoConfig": True}})))

    def _fabric(self, harness: str, networking: dict) -> dict:
        return by_key(audit_findings.detect_findings(
            {"cluster": {"orchestrator": harness}, "audit_data": {"networking": networking}}
        ))

    def test_fabric_class_slurm_verdicts(self) -> None:
        key = "networking.nicFabric.computeFabricClass"
        passed = self._fabric("slurm", {"nicFabric": {"computeFabricClass": "NDR 400G IB"}})
        self.assertNotIn(key, passed)
        failed = self._fabric("slurm", {"nicFabric": {"computeFabricClass": "none"}})
        self.assertEqual(failed[key].severity, audit_findings.MISSING)
        unknown = self._fabric("slurm", {"nicFabric": {"computeFabricClass": "unknown"}})
        self.assertEqual(unknown[key].severity, audit_findings.CONFIG)
        na = self._fabric("slurm", {"nicFabric": {"computeFabricClass": "not_applicable"}})
        self.assertNotIn(key, na)
        self.assertEqual(audit_findings.CHECK_CRITERIA[key], "fabric-class")

    def test_fabric_class_k8s_verdicts(self) -> None:
        key = "networking.rdmaType"
        self.assertNotIn(key, self._fabric("k8s", {"rdmaType": "infiniband"}))
        failed = self._fabric("k8s", {"rdmaType": "none"})
        self.assertEqual(failed[key].severity, audit_findings.MISSING)
        self.assertIn("no InfiniBand, RoCE, EFA", failed[key].detected)
        hosted = audit_findings.detect_findings({
            "cluster": {"orchestrator": "k8s"},
            "audit_data": {"networking": {"rdmaType": "none", "hostRdma": {"activePorts": 8}}},
        })
        self.assertEqual(
            {f.severity for f in hosted if f.key == key},
            {audit_findings.MISSING, audit_findings.CONFIG},
        )
        self.assertNotIn(key, self._fabric("slurm", {"rdmaType": "none"}))
        self.assertEqual(audit_findings.CHECK_CRITERIA[key], "fabric-class")

    def test_intentionally_unreported_readings_have_no_rules(self) -> None:
        rule_keys = {rule.key for rule in audit_findings.RULES}
        self.assertTrue(
            rule_keys.isdisjoint(
                {
                    "networking.ibTenantIsolationStatus",
                    "networking.nicFabric.status",
                    "gpus.thermals.idleTempMax",
                    "gpus.thermals.idlePowerMax",
                }
            )
        )


class PcieAcsRuleTests(unittest.TestCase):
    def test_enabled_acs_is_flagged_only_for_a_scoped_path_reading(self) -> None:
        scoped = by_key(
            audit_findings.detect_findings(
                {"gpus": {"pcieAcs": {"enabled": "true", "scoped": True}}}
            )
        )
        self.assertIn("gpus.pcieAcs.enabled", scoped)

        unscoped = by_key(
            audit_findings.detect_findings(
                {"gpus": {"pcieAcs": {"enabled": "true", "scoped": False}}}
            )
        )
        self.assertNotIn("gpus.pcieAcs.enabled", unscoped)


class DcgmRuleTests(unittest.TestCase):
    def test_dcgm_slurm_wiring_is_checked_only_when_dcgm_is_installed(self) -> None:
        missing = by_key(
            audit_findings.detect_findings(
                {"healthChecks": {"dcgmInstalled": False, "dcgmSlurm": False}}
            )
        )
        self.assertIn("healthChecks.dcgmInstalled", missing)
        self.assertNotIn("healthChecks.dcgmSlurm", missing)

        unwired = by_key(
            audit_findings.detect_findings(
                {"healthChecks": {"dcgmInstalled": True, "dcgmSlurm": False}}
            )
        )
        self.assertIn("healthChecks.dcgmSlurm", unwired)

    def test_amd_clusters_skip_the_dcgm_checks(self) -> None:
        found = by_key(
            audit_findings.detect_findings(
                {
                    "gpus": {"amd": {"present": True}},
                    "healthChecks": {"dcgmInstalled": False, "dcgmSlurm": False},
                }
            )
        )
        self.assertNotIn("healthChecks.dcgmInstalled", found)
        self.assertNotIn("healthChecks.dcgmSlurm", found)


class WorkloadSchedulersRuleTests(unittest.TestCase):
    def detect(self, value, orchestrator="k8s"):
        values = {
            "cluster": {"orchestrator": orchestrator},
            "audit_data": {"operators": {} if value is None else {"workloadSchedulers": value}},
        }
        return [f for f in audit_findings.detect_findings(values) if f.key == "operators.workloadSchedulers"]

    def test_workload_scheduler_verdicts(self):
        for value, orchestrator in (("kueue, volcano", "k8s"), (None, "k8s"), ("none", "slurm")):
            with self.subTest(value=value, orchestrator=orchestrator):
                self.assertEqual(self.detect(value, orchestrator), [])

        (none_finding,) = self.detect("none")
        self.assertEqual(none_finding.severity, audit_findings.CONFIG)
        self.assertIn("No GPU-aware scheduler", none_finding.title)
        self.assertIn("Kueue or Volcano", none_finding.recommendation)

        (unknown_finding,) = self.detect("unknown")
        self.assertEqual(unknown_finding.severity, audit_findings.CONFIG)
        self.assertIn("could not be verified", unknown_finding.title)


class UnverifiedGuidanceTest(unittest.TestCase):
    def test_every_unknown_rule_names_its_subject_cleanly(self):
        for rule in audit_findings.RULES:
            if not rule.failing("unknown"):
                continue
            _, recommendation, _, _ = audit_findings._finding_guidance({}, rule, "unknown")
            with self.subTest(rule=rule.key, title=rule.title):
                self.assertNotIn("; state", recommendation)
                self.assertNotIn("unverified", recommendation.lower())
                self.assertNotIn("could not be verified", recommendation.lower())
                self.assertNotIn(" is present but ", recommendation)
                self.assertNotRegex(recommendation, r"the [a-z]+[A-Z]\w* ")

    def test_bad_epoll_unknown_recommendation(self):
        rule = next(
            r for r in audit_findings.RULES
            if r.key == "security.badEpoll.status" and r.failing("unknown")
        )
        _, recommendation, _, _ = audit_findings._finding_guidance({}, rule, "unknown")
        self.assertEqual(
            recommendation,
            "Ask the provider to attest the Bad Epoll patch status with host evidence.",
        )

    def test_hidden_host_status_is_not_called_a_configuration_error(self):
        rule = next(
            r for r in audit_findings.RULES
            if r.key == "security.pwnescape.status" and r.failing("host-version-required")
        )
        detected, recommendation, _, _ = audit_findings._finding_guidance(
            {}, rule, "host-version-required"
        )
        self.assertIn("physical host", detected)
        self.assertNotIn("Host-version-required", detected)
        self.assertIn("patch evidence", recommendation)
        self.assertNotIn("Correct the reported configuration", recommendation)


class ResourceLimitsRuleTests(unittest.TestCase):
    def _found(self, limits, orchestrator="slurm"):
        values = {"cluster": {"orchestrator": orchestrator}, "audit_data": {"resourceLimits": limits}}
        return [f for f in audit_findings.detect_findings(values) if f.key == "resourceLimits"]

    def test_resource_limit_verdicts(self) -> None:
        for limits, orchestrator in (
            ({"configRead": True, "maxMemPerNode": 0, "maxMemPerCpu": 0, "defMemPerCpu": 4096}, "slurm"),
            (None, "slurm"),
            ({"configRead": True, "maxMemPerNode": 8192}, "k8s"),
        ):
            with self.subTest(limits=limits, orchestrator=orchestrator):
                self.assertEqual(self._found(limits, orchestrator), [])

        for field in ("maxMemPerNode", "maxMemPerCpu"):
            found = self._found({"configRead": True, "maxMemPerNode": 0, "maxMemPerCpu": 0, field: 8192})
            self.assertEqual([f.title for f in found], ["Slurm MaxMemPerNode / MaxMemPerCPU caps job memory"])
            self.assertEqual(found[0].severity, audit_findings.CONFIG)

        unreadable = self._found({"configRead": False, "maxMemPerNode": 0, "maxMemPerCpu": 0})
        self.assertEqual([f.title for f in unreadable], ["Slurm memory limits could not be read from the scheduler config"])


HOST_FLEET = bashtest.load_python_script(FINDINGS_PATH.parent / "host_fleet.py", "host_fleet_for_findings")
CLEAN_HOST = {
    "WORKER_GUEST_KERNEL_RUNNING": "6.8.0-140-generic", "WORKER_VIRT_GUEST": "false", "WORKER_VIRT_TYPE": "none",
    "WORKER_OS_ID": "ubuntu", "WORKER_OS_VERSION_ID": "24.04", "WORKER_PWNESCAPE_LIVEPATCH": "none",
    "WORKER_SCTP_SENDALL_LIVEPATCH": "none", "WORKER_SCTP_SENDALL_SCTP_LOADED": "true",
    "WORKER_SCTP_SENDALL_USERNS_MAX": "1000", "WORKER_FRAGNESIA_ABI": "140", "WORKER_FRAGNESIA_ABI_FLOOR": "136",
    "WORKER_FRAGNESIA_STATUS": "pass", "WORKER_NESTED_CPU_EXPOSED": "false", "WORKER_KVM_DEVICE": "false",
    "WORKER_NESTED_MODULE": "none", "WORKER_NESTED_ENABLED": "false", "WORKER_JANUSCAPE_EXPOSED": "false",
    "WORKER_JANUSCAPE_STATUS": "pass",
}


def fleet_host(node: str, role: str = "worker", checked: bool = True, **extra: str) -> dict:
    facts = {**CLEAN_HOST, "WORKER_HOSTNAME": node, **extra}
    return {
        "node": node, "role": role, "checked": checked, "error": None if checked else "unreachable",
        "facts": "\n".join(f"{k}={v}" for k, v in facts.items()) if checked else "",
    }


def grade_fleet(*hosts: dict) -> dict:
    return HOST_FLEET.grade_fleet(list(hosts), {"discovered": True, "detail": "found"}, "136")


def test_an_unread_host_leaves_the_kernel_fleet_coverage_incomplete() -> None:
    fleet = grade_fleet(fleet_host("gpu-1"), fleet_host("gpu-2", checked=False), fleet_host("cp-1", "control-plane"))
    rows = keyed({"security": fleet})
    assert "security.januscape.exposed" not in rows
    for name in ("fragnesia", "januscape"):
        row = rows[f"security.{name}.status"]
        assert (row.severity, row.value) == (audit_findings.CONFIG, "coverage-incomplete")
        assert "gpu-2" in row.recommendation
    outside = grade_fleet(
        fleet_host("gpu-1", WORKER_FRAGNESIA_STATUS="not-applicable"),
        fleet_host("cp-1", "control-plane", WORKER_FRAGNESIA_STATUS="not-applicable"),
    )
    assert outside["fragnesia"]["status"] == "not-applicable"
    assert "security.fragnesia.status" not in keyed({"security": outside})


def test_incomplete_vboost_fanout_is_reported_and_is_not_a_denial() -> None:
    cap = "checked 1 of 3 GPU nodes due to CLUSTERMAX_AUDIT_K8S_MAX_HOST_CHECKS"
    vboost = {"checked": True, "allowed": None, "status": "incomplete", "errors": [{"message": cap}]}
    rows = keyed({"gpu_controls": {"vboost": vboost}})
    assert "gpu_controls.vboost.allowed" not in rows
    assert cap in rows["gpu_controls.vboost.status"].detected


@pytest.mark.parametrize(
    "name, block, detected",
    [
        ("pwnescape", {"status": "fail", "runningKernel": "6.17.0-1021-nvidia-64k", "minimum": "unknown",
                       "reason": "Ubuntu marks linux vulnerable; no fixed package has been released."},
         "Fail; running kernel 6.17.0-1021-nvidia-64k; no fixed kernel released yet"),
        ("sctpSendall", {"status": "fail", "runningKernel": "6.8.0-60-generic", "minimum": "6.8.0-90.91"},
         "Fail; running kernel 6.8.0-60-generic; fixed minimum 6.8.0-90.91"),
        ("badEpoll", {"status": "unknown", "running": "6.17.0-1021-nvidia-64k", "minimum": "6.8.0-88",
                      "detail": "The Ubuntu Noble generic floor does not grade a vendor kernel."},
         "Unknown; running kernel 6.17.0-1021-nvidia-64k; no fixed minimum applies to this kernel"),
    ],
)
def test_kernel_cve_findings_show_the_running_kernel_and_fixed_minimum(name, block, detected) -> None:
    row = keyed({"security": {name: block}})[f"security.{name}.status"]
    assert row.detected == detected
    if name == "sctpSendall":
        assert row.recommendation.startswith("Update the kernel to 6.8.0-90.91 or later, and reboot.")
