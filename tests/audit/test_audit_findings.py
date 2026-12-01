#!/usr/bin/env python3
"""Unit tests for the audit immediate findings detector."""

from __future__ import annotations

import bashtest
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

    def test_standalone_values_exclude_scheduler_findings(self) -> None:
        values = {
            "cluster": {"orchestrator": "standalone"},
            "audit_data": {
                "containers": {"pyxisRuntimeWorks": False},
                "kubelet_cpu_manager_policy": {"status": "unknown"},
                "nccl_topo_file": {"status": "fail"},
                "nccl_ib_qps": {"status": "warning"},
                "networking": {"topologyConfigured": False},
                "healthChecks": {"nhcInstalled": False},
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
        # A host without containerd, for example a Slurm node that runs only
        # Enroot, has no finding.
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

    def test_worker_check_unavailable_is_inconclusive_not_missing(self) -> None:
        audit_data = {
            "containers": {
                "workerCheckOk": False,
                "docker": False,
                "nvidiaContainerToolkit": False,
                "dockerNvidiaRuntimeConfigured": False,
            }
        }
        findings = audit_findings.detect_findings({"audit_data": audit_data})
        keyed = by_key(findings)
        self.assertNotIn("containers.nvidiaContainerToolkit", keyed)
        self.assertNotIn(
            "NVIDIA Container Toolkit not installed", titles(findings)
        )
        self.assertIn("containers.workerCheckOk", keyed)
        note = keyed["containers.workerCheckOk"]
        self.assertEqual(note.severity, audit_findings.CONFIG)
        self.assertIn("attestation", note.title.lower())

    def test_worker_check_present_with_working_runtime_has_no_false_missing(self) -> None:
        audit_data = {
            "containers": {
                "workerCheckOk": True,
                "docker": True,
                "dockerVersionOk": True,
                "dockerNvidiaRuntimeConfigured": True,
                "nvidiaContainerToolkit": True,
                "nvidiaContainerToolkitVersionOk": True,
                "enroot": True,
                "enrootImportWorks": True,
            }
        }
        findings = audit_findings.detect_findings({"audit_data": audit_data})
        container_keys = {k for k in by_key(findings) if k.startswith("containers.")}
        self.assertEqual(container_keys, set())

    def test_configured_nvidia_runtime_suppresses_missing_toolkit(self) -> None:
        audit_data = {
            "containers": {
                "workerCheckOk": True,
                "nvidiaContainerToolkit": False,
                "dockerNvidiaRuntimeConfigured": True,
            }
        }
        findings = audit_findings.detect_findings({"audit_data": audit_data})
        keyed = by_key(findings)
        self.assertNotIn("containers.nvidiaContainerToolkit", keyed)
        self.assertNotIn("containers.workerCheckOk", keyed)

    def test_worker_check_ran_and_toolkit_absent_still_flags_missing(self) -> None:
        audit_data = {
            "containers": {
                "workerCheckOk": True,
                "nvidiaContainerToolkit": False,
                "dockerNvidiaRuntimeConfigured": False,
            }
        }
        findings = audit_findings.detect_findings({"audit_data": audit_data})
        keyed = by_key(findings)
        self.assertIn("containers.nvidiaContainerToolkit", keyed)
        self.assertEqual(
            keyed["containers.nvidiaContainerToolkit"].severity,
            audit_findings.MISSING,
        )

    def test_missing_pyxis_cli_is_flagged_as_config(self) -> None:
        findings = audit_findings.detect_findings(
            {"audit_data": {"containers": {"pyxisRuntimeWorks": False}}}
        )
        keyed = by_key(findings)
        self.assertIn("containers.pyxisRuntimeWorks", keyed)
        finding = keyed["containers.pyxisRuntimeWorks"]
        self.assertEqual(finding.severity, audit_findings.CONFIG)
        self.assertEqual(
            finding.title, "Slurm does not expose the Pyxis command-line options"
        )
        self.assertIn(
            "https://github.com/NVIDIA/pyxis#installation",
            finding.recommendation,
        )

    def test_incomplete_nvhpc_sdk_is_flagged(self) -> None:
        findings = audit_findings.detect_findings(
            {"audit_data": {"software": {"nvhpc": {"status": "fail"}}}}
        )
        self.assertIn(
            "NVIDIA HPC SDK is incomplete or outside the supported release window",
            titles(findings),
        )

    def test_ncu_check_failure_does_not_turn_false_default_into_finding(self) -> None:
        for access in ("pod-failed", "compile-failed", "untested", "unknown"):
            with self.subTest(access=access):
                findings = audit_findings.detect_findings(
                    {
                        "audit_data": {
                            "software": {
                                "ncu": {
                                    "installed": False,
                                    "profilingEnabled": False,
                                    "hardwareCounterAccess": access,
                                }
                            }
                        }
                    }
                )
                self.assertNotIn("Nsight Compute (ncu) not installed", titles(findings))

    def test_ncu_profiling_requires_a_confirmed_permission_result(self) -> None:
        unknown = audit_findings.detect_findings(
            {
                "audit_data": {
                    "software": {
                        "ncu": {"installed": True, "profilingEnabled": "unknown"}
                    }
                }
            }
        )
        restricted = audit_findings.detect_findings(
            {
                "audit_data": {
                    "software": {
                        "ncu": {"installed": True, "profilingEnabled": False}
                    }
                }
            }
        )

        self.assertNotIn(
            "Nsight Compute profiling is not enabled for the audited user",
            titles(unknown),
        )
        self.assertIn(
            "Nsight Compute profiling is not enabled for the audited user",
            titles(restricted),
        )

    def test_ncu_no_ncu_result_is_confirmed_absence(self) -> None:
        findings = audit_findings.detect_findings(
            {
                "audit_data": {
                    "software": {
                        "ncu": {
                            "installed": False,
                            "profilingEnabled": False,
                            "hardwareCounterAccess": "no-ncu",
                        }
                    }
                }
            }
        )
        self.assertIn("Nsight Compute (ncu) not installed", titles(findings))

    def test_ncu_k8s_check_image_missing_ncu_is_inconclusive(self) -> None:
        findings = audit_findings.detect_findings(
            {
                "audit_data": {
                    "kubernetes": {"version": "v1.36.2"},
                    "software": {
                        "ncu": {
                            "installed": False,
                            "profilingEnabled": False,
                            "hardwareCounterAccess": "no-ncu",
                        }
                    },
                }
            }
        )
        self.assertNotIn("Nsight Compute (ncu) not installed", titles(findings))

    def test_ncu_confirmed_absent_still_has_finding(self) -> None:
        findings = audit_findings.detect_findings(
            {"audit_data": {"software": {"ncu": {"installed": False}}}}
        )
        self.assertIn("Nsight Compute (ncu) not installed", titles(findings))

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

    def test_legacy_peermem_true_is_flagged_config(self) -> None:
        findings = audit_findings.detect_findings(
            {"audit_data": {"gpus": {"gpuDirectRdmaPath": {"nvidiaPeermemLegacy": True}}}}
        )
        keyed = by_key(findings)
        self.assertIn("gpus.gpuDirectRdmaPath.nvidiaPeermemLegacy", keyed)
        self.assertEqual(
            keyed["gpus.gpuDirectRdmaPath.nvidiaPeermemLegacy"].severity,
            audit_findings.CONFIG,
        )

    def test_legacy_peermem_not_flagged_when_dmabuf_also_present(self) -> None:
        findings = audit_findings.detect_findings(
            {
                "audit_data": {
                    "gpus": {
                        "gpuDirectRdmaPath": {
                            "dmaBuf": True,
                            "nvidiaOpen": False,
                            "nvidiaPeermemLegacy": True,
                        }
                    }
                }
            }
        )
        self.assertNotIn(
            "gpus.gpuDirectRdmaPath.nvidiaPeermemLegacy", by_key(findings)
        )

    def test_legacy_peermem_not_flagged_when_nvidia_open_present(self) -> None:
        findings = audit_findings.detect_findings(
            {
                "audit_data": {
                    "gpus": {
                        "gpuDirectRdmaPath": {
                            "dmaBuf": False,
                            "nvidiaOpen": True,
                            "nvidiaPeermemLegacy": True,
                        }
                    }
                }
            }
        )
        self.assertNotIn(
            "gpus.gpuDirectRdmaPath.nvidiaPeermemLegacy", by_key(findings)
        )

    def test_legacy_peermem_still_flagged_when_only_path(self) -> None:
        findings = audit_findings.detect_findings(
            {
                "audit_data": {
                    "gpus": {
                        "gpuDirectRdmaPath": {
                            "dmaBuf": False,
                            "nvidiaOpen": False,
                            "nvidiaPeermemLegacy": True,
                        }
                    }
                }
            }
        )
        keyed = by_key(findings)
        self.assertIn("gpus.gpuDirectRdmaPath.nvidiaPeermemLegacy", keyed)
        self.assertEqual(
            keyed["gpus.gpuDirectRdmaPath.nvidiaPeermemLegacy"].severity,
            audit_findings.CONFIG,
        )

    def test_nvidia_open_is_accepted_when_narrow_dmabuf_check_is_false(self) -> None:
        findings = audit_findings.detect_findings(
            {
                "audit_data": {
                    "gpus": {
                        "gpuDirectRdmaPath": {
                            "dmaBuf": False,
                            "nvidiaOpen": True,
                            "nvidiaPeermemLegacy": False,
                        }
                    }
                }
            }
        )
        self.assertNotIn("gpus.gpuDirectRdmaPath", by_key(findings))

    def test_absent_modern_gpudirect_path_is_flagged_config(self) -> None:
        findings = audit_findings.detect_findings(
            {
                "audit_data": {
                    "gpus": {
                        "gpuDirectRdmaPath": {
                            "dmaBuf": False,
                            "nvidiaOpen": False,
                            "nvidiaPeermemLegacy": False,
                        }
                    }
                }
            }
        )
        keyed = by_key(findings)
        self.assertIn("gpus.gpuDirectRdmaPath", keyed)
        self.assertEqual(
            keyed["gpus.gpuDirectRdmaPath"].severity,
            audit_findings.CONFIG,
        )

    def test_standalone_does_not_create_scale_out_findings(self) -> None:
        findings = audit_findings.detect_findings(
            {
                "cluster": {"orchestrator": "standalone"},
                "audit_data": {
                    "gpus": {
                        "gpuDirectRdmaPath": {
                            "dmaBuf": False,
                            "nvidiaOpen": False,
                            "nvidiaPeermemLegacy": True,
                        }
                    },
                    "networking": {"hcaNamingValid": False},
                    "securityVersions": {
                        "connectxFirmware": {"status": "fail"},
                        "virtioNetBluefield": {
                            "status": "fail",
                            "exposure": "latent",
                        },
                        "dpuHostIsolation": {"status": "fail"},
                    },
                },
            }
        )

        scale_out_keys = {
            "gpus.gpuDirectRdmaPath",
            "gpus.gpuDirectRdmaPath.nvidiaPeermemLegacy",
            "networking.hcaNamingValid",
            "securityVersions.connectxFirmware.status",
            "securityVersions.virtioNetBluefield.status",
            "securityVersions.virtioNetBluefield.exposure",
            "securityVersions.dpuHostIsolation.status",
        }
        self.assertTrue(scale_out_keys.isdisjoint(by_key(findings)))

    def test_hbm_exposure_fail_is_flagged_config(self) -> None:
        findings = audit_findings.detect_findings(
            {"audit_data": {"hbm_memory_exposure": {"status": "fail"}}}
        )
        keyed = by_key(findings)
        self.assertIn("hbm_memory_exposure.status", keyed)
        finding = keyed["hbm_memory_exposure.status"]
        self.assertEqual(finding.severity, audit_findings.CONFIG)
        self.assertEqual(
            finding.title, "GPU HBM exposed as ordinary OS-managed system memory"
        )
        self.assertEqual(finding.value, "fail")

    def test_hbm_exposure_warning_is_flagged_advisory(self) -> None:
        findings = audit_findings.detect_findings(
            {"audit_data": {"hbm_memory_exposure": {"status": "warning"}}}
        )
        keyed = by_key(findings)
        self.assertIn("hbm_memory_exposure.status", keyed)
        finding = keyed["hbm_memory_exposure.status"]
        self.assertEqual(finding.severity, audit_findings.CONFIG)
        self.assertIn("advisory warning", finding.title)

    def test_hbm_exposure_pass_and_not_applicable_do_not_flag(self) -> None:
        for status in ("pass", "not_applicable", "unknown"):
            findings = audit_findings.detect_findings(
                {"audit_data": {"hbm_memory_exposure": {"status": status}}}
            )
            self.assertEqual(findings, [], f"status={status} must not flag")

    def test_cpu_manager_warning_is_a_separate_advisory(self) -> None:
        findings = audit_findings.detect_findings(
            {
                "audit_data": {
                    "hbm_memory_exposure": {"status": "not_applicable"},
                    "kubelet_cpu_manager_policy": {"status": "warning"},
                }
            }
        )
        keyed = by_key(findings)

        self.assertNotIn("hbm_memory_exposure.status", keyed)
        self.assertIn("kubelet_cpu_manager_policy.status", keyed)
        finding = keyed["kubelet_cpu_manager_policy.status"]
        self.assertEqual(finding.severity, audit_findings.CONFIG)
        self.assertIn("advisory", finding.title.lower())

    def test_cpu_manager_pass_and_not_applicable_do_not_flag(self) -> None:
        for status in ("pass", "not_applicable"):
            findings = audit_findings.detect_findings(
                {"audit_data": {"kubelet_cpu_manager_policy": {"status": status}}}
            )
            self.assertEqual(findings, [], f"status={status} must not flag")

    def test_cpu_manager_unknown_reports_unavailable_policy_evidence(self) -> None:
        findings = audit_findings.detect_findings(
            {"audit_data": {"kubelet_cpu_manager_policy": {"status": "unknown"}}}
        )
        keyed = by_key(findings)

        self.assertIn("kubelet_cpu_manager_policy.status", keyed)
        finding = keyed["kubelet_cpu_manager_policy.status"]
        self.assertEqual(finding.severity, audit_findings.CONFIG)
        self.assertIn("could not be checked", finding.title.lower())

    def test_vboost_unavailable_check_does_not_flag_denial(self) -> None:
        audit_data = {
            "gpu_controls": {
                "vboost": {
                    "checked": True,
                    "allowed": False,
                    "status": "unavailable",
                }
            }
        }
        findings = audit_findings.detect_findings({"audit_data": audit_data})
        self.assertNotIn("gpu_controls.vboost.allowed", by_key(findings))

    def test_vboost_not_applicable_check_does_not_flag_denial(self) -> None:
        audit_data = {
            "gpu_controls": {
                "vboost": {
                    "checked": False,
                    "allowed": False,
                    "status": "not_applicable",
                }
            }
        }
        findings = audit_findings.detect_findings({"audit_data": audit_data})
        self.assertNotIn("gpu_controls.vboost.allowed", by_key(findings))
        kind, reason = audit_findings.classify_suppression(
            "gpu_controls.vboost.allowed", audit_data
        )
        self.assertEqual(kind, audit_findings.NOT_APPLICABLE_KIND)
        self.assertIn("all AMD", reason)
        # A GB300 cluster reports the same status, but names the GPU limit.
        audit_data["gpus"] = {"model": "NVIDIA-GB300"}
        kind, reason = audit_findings.classify_suppression(
            "gpu_controls.vboost.allowed", audit_data
        )
        self.assertEqual(kind, audit_findings.NOT_APPLICABLE_KIND)
        self.assertIn("B300 and GB300", reason)

    def test_vboost_denied_on_b300_family_does_not_flag(self) -> None:
        for model in (
            "NVIDIA-B300-SXM6-AC",
            "NVIDIA B300",
            "NVIDIA-GB300",
            "GB300 NVL72",
            "nvidia-gb300",
        ):
            audit_data = {
                "gpus": {"model": model},
                "gpu_controls": {
                    "vboost": {
                        "checked": True,
                        "allowed": False,
                        "status": "denied",
                    }
                },
            }
            findings = audit_findings.detect_findings({"audit_data": audit_data})
            self.assertNotIn(
                "gpu_controls.vboost.allowed",
                by_key(findings),
                f"model={model} must not flag",
            )

    def test_vboost_denied_on_slider_capable_gpu_still_flags(self) -> None:
        for model in ("NVIDIA-B200", "NVIDIA-H100-80GB-HBM3"):
            audit_data = {
                "gpus": {"model": model},
                "gpu_controls": {
                    "vboost": {
                        "checked": True,
                        "allowed": False,
                        "status": "denied",
                    }
                },
            }
            keyed = by_key(audit_findings.detect_findings({"audit_data": audit_data}))
            self.assertIn("gpu_controls.vboost.allowed", keyed, f"model={model} must flag")

    def test_vboost_denied_still_flags(self) -> None:
        audit_data = {
            "gpu_controls": {
                "vboost": {
                    "checked": True,
                    "allowed": False,
                    "status": "denied",
                }
            }
        }
        keyed = by_key(audit_findings.detect_findings({"audit_data": audit_data}))
        self.assertIn("gpu_controls.vboost.allowed", keyed)
        self.assertEqual(
            keyed["gpu_controls.vboost.allowed"].severity,
            audit_findings.CONFIG,
        )

    def test_absent_key_does_not_flag(self) -> None:
        findings = audit_findings.detect_findings({"audit_data": {}})
        self.assertEqual(findings, [])

    def test_verifiable_hypervisor_security_bulletins_surface_findings(self) -> None:
        audit_data = {
            "security": {
                "januscape": {
                    "exposed": True,
                    "status": "host-patch-required",
                },
            }
        }
        keyed = by_key(audit_findings.detect_findings({"audit_data": audit_data}))
        self.assertEqual(
            set(keyed),
            {
                "security.januscape.status",
            },
        )
        self.assertEqual(
            keyed["security.januscape.status"].detected,
            "Nested virtualization prerequisites are exposed",
        )

    def test_unknown_januscape_exposure_requires_verification(self) -> None:
        audit_data = {
            "security": {
                "januscape": {"exposed": "unknown", "status": "unknown"},
            }
        }
        keyed = by_key(audit_findings.detect_findings({"audit_data": audit_data}))
        self.assertIn("security.januscape.status", keyed)
        self.assertEqual(
            keyed["security.januscape.status"].severity,
            audit_findings.CONFIG,
        )
        self.assertNotIn("security.januscape.exposed", keyed)

    def test_newer_installed_kernel_requires_reboot(self) -> None:
        audit_data = {
            "security": {
                "guestKernel": {
                    "running": "6.8.0-58-generic",
                    "newestInstalled": "6.8.0-136-generic",
                    "newerInstalled": True,
                    "rebootRequired": True,
                }
            }
        }
        keyed = by_key(audit_findings.detect_findings({"audit_data": audit_data}))
        self.assertIn("security.guestKernel.newerInstalled", keyed)
        self.assertEqual(
            keyed["security.guestKernel.newerInstalled"].severity,
            audit_findings.VERSION,
        )

    def test_ubuntu_tracker_vulnerable_kernel_is_a_version_finding(self) -> None:
        findings = audit_findings.detect_findings(
            {
                "audit_data": {
                    "security": {
                        "guestKernel": {
                            "running": "5.15.0-185-generic",
                            "newestInstalled": "5.15.0-185-generic",
                            "newerInstalled": False,
                            "ubuntuCveStatus": "fail",
                            "ubuntuVulnerableCves": [
                                "CVE-2026-64531",
                                "CVE-2026-64378",
                            ],
                        }
                    }
                }
            }
        )
        finding = by_key(findings)["security.guestKernel.ubuntuCveStatus"]
        self.assertEqual(finding.severity, audit_findings.VERSION)
        self.assertEqual(finding.cves, ("CVE-2026-64531", "CVE-2026-64378"))

    def test_ubuntu_tracker_finding_lists_only_vulnerable_cves(self) -> None:
        findings = audit_findings.detect_findings(
            {
                "audit_data": {
                    "security": {
                        "guestKernel": {
                            "newerInstalled": False,
                            "ubuntuCveStatus": "fail",
                            "ubuntuVulnerableCves": ["CVE-2026-64378", "not-a-cve"],
                        }
                    }
                }
            }
        )
        finding = by_key(findings)["security.guestKernel.ubuntuCveStatus"]
        self.assertEqual(finding.cves, ("CVE-2026-64378",))

    def test_fragnesia_exposed_kernel_is_a_version_finding(self) -> None:
        findings = audit_findings.detect_findings(
            {"audit_data": {"security": {"fragnesia": {"status": "fail"}}}}
        )
        keyed = by_key(findings)
        self.assertEqual(
            keyed["security.fragnesia.status"].severity,
            audit_findings.VERSION,
        )
        finding = keyed["security.fragnesia.status"]
        self.assertNotIn("CVE-", finding.title)
        self.assertEqual(
            finding.cves,
            ("CVE-2026-46300", "CVE-2026-43284", "CVE-2026-43500"),
        )

    def test_aggregate_ubuntu_kernel_floor_is_enforced(self) -> None:
        fail = audit_findings.detect_findings(
            {
                "audit_data": {
                    "security": {
                        "ubuntuNobleKernelMinimum": {"status": "fail"}
                    }
                }
            }
        )
        unknown = audit_findings.detect_findings(
            {
                "audit_data": {
                    "security": {
                        "ubuntuNobleKernelMinimum": {"status": "unknown"}
                    }
                }
            }
        )
        fail_by_key = by_key(fail)
        unknown_by_key = by_key(unknown)
        self.assertEqual(
            fail_by_key["security.ubuntuNobleKernelMinimum.status"].severity,
            audit_findings.VERSION,
        )
        self.assertEqual(
            unknown_by_key["security.ubuntuNobleKernelMinimum.status"].severity,
            audit_findings.CONFIG,
        )

    def test_accepts_bare_audit_data_dict(self) -> None:
        findings = audit_findings.detect_findings(
            {"containers": {"nvidiaContainerToolkit": False}}
        )
        self.assertIn("NVIDIA Container Toolkit not installed", titles(findings))

    def test_source_is_stamped_on_each_finding(self) -> None:
        src = "runs/synthetic-cluster/20000101-000000/audit/audit.values.json"
        findings = audit_findings.detect_findings(
            {"audit_data": {"containers": {"nvidiaContainerToolkit": False}}},
            source=src,
        )
        self.assertTrue(findings)
        self.assertTrue(all(f.source == src for f in findings))

    def test_uppercase_fail_status_is_treated_as_fail(self) -> None:
        findings = audit_findings.detect_findings(
            {"audit_data": {"software": {"nvhpc": {"status": "FAIL"}}}}
        )
        self.assertIn(
            "NVIDIA HPC SDK is incomplete or outside the supported release window",
            titles(findings),
        )

    def test_synthetic_missing_components_surface_expected_findings(self) -> None:
        cases = (
            ("containers.nvidiaContainerToolkit", {"containers": {"nvidiaContainerToolkit": False}}),
            ("software.nvhpc.status", {"software": {"nvhpc": {"status": "fail"}}}),
            ("gpus.gdrcopy.installed", {"gpus": {"gdrcopy": {"installed": False}}}),
            ("gpu_controls.vboost.allowed", {"gpu_controls": {"vboost": {"allowed": False}}}),
            ("containers.singularity", {"containers": {"singularity": False}}),
        )
        for key, audit_data in cases:
            with self.subTest(key=key):
                keyed = by_key(audit_findings.detect_findings({"audit_data": audit_data}))
                self.assertIn(key, keyed)
                if key == "containers.singularity":
                    self.assertEqual(keyed[key].severity, audit_findings.MISSING)

    def test_storage_config_fail_carries_the_per_host_message(self) -> None:
        message = "/scratch is missing on n2"
        findings = findings_for(
            {"storage_config": {"status": "fail", "message": message}}
        )
        keyed = by_key(findings)
        self.assertIn("storage_config.status", keyed)
        finding = keyed["storage_config.status"]
        self.assertEqual(finding.severity, audit_findings.CONFIG)
        self.assertEqual(finding.detected, message)
        for status in ("pass", "not_applicable"):
            quiet = findings_for(
                {"storage_config": {"status": status}}
            )
            self.assertNotIn("storage_config.status", by_key(quiet))

    def test_vboost_with_no_worker_read_warns_on_the_allowed_row(self) -> None:
        audit_data = {
            "gpu_controls": {
                "vboost": {
                    "checked": False,
                    "allowed": False,
                    "status": "not_checked",
                    "errors": [{
                        "message": "SLURM_JOB_ID is not set; no compute node was checked for vboost",
                        "status": "slurm_unavailable",
                    }],
                }
            }
        }
        keyed = by_key(findings_for(audit_data))
        self.assertIn("gpu_controls.vboost.allowed", keyed)
        self.assertNotIn("gpu_controls.vboost.status", keyed)

    def test_pyxis_container_failure_is_not_reported_as_missing_options(self) -> None:
        error = "error: pyxis: enroot-nsenter: failed to create user namespace: Permission denied"
        findings = findings_for({"containers": {
            "pyxisRuntimeWorks": False, "pyxisCliAvailable": True,
            "pyxisRuntimeAttempted": True,
            "pyxisRuntimeError": error,
        }})
        titles = [f.title for f in findings if f.key == "containers.pyxisRuntimeWorks"]
        self.assertEqual(titles, ["Pyxis container test failed on a GPU worker"])
        detected = [f.detected for f in findings if f.key == "containers.pyxisRuntimeWorks"]
        self.assertEqual(detected, [error])

    def test_unrun_pyxis_worker_test_is_not_a_container_failure(self) -> None:
        for attempted in (False, None):
            containers = {
                "pyxisRuntimeWorks": False,
                "pyxisCliAvailable": True,
            }
            if attempted is not None:
                containers["pyxisRuntimeAttempted"] = attempted
            titles = [
                f.title
                for f in findings_for({"containers": containers})
                if f.key == "containers.pyxisRuntimeWorks"
            ]
            self.assertEqual(titles, [])

    def test_missing_pyxis_options_keep_the_public_title(self) -> None:
        for cli in (False, None):
            containers = {"pyxisRuntimeWorks": False}
            if cli is not None:
                containers["pyxisCliAvailable"] = cli
            titles = [f.title for f in findings_for({"containers": containers})
                      if f.key == "containers.pyxisRuntimeWorks"]
            self.assertEqual(titles, ["Slurm does not expose the Pyxis command-line options"])

    def test_incomplete_vboost_fanout_is_reported_and_is_not_a_denial(self) -> None:
        findings = findings_for(
            {
                "gpu_controls": {
                    "vboost": {
                        "checked": True,
                        "allowed": None,
                        "status": "incomplete",
                        "errors": [
                            {
                                "message": (
                                    "checked 1 of 3 GPU nodes due to "
                                    "CLUSTERMAX_AUDIT_K8S_MAX_HOST_CHECKS"
                                )
                            }
                        ],
                    }
                }
            }
        )
        keyed = by_key(findings)

        self.assertNotIn("gpu_controls.vboost.allowed", keyed)
        self.assertIn("gpu_controls.vboost.status", keyed)
        self.assertIn("checked 1 of 3 GPU nodes", keyed["gpu_controls.vboost.status"].detected)

    def test_patched_security_values_do_not_flag(self) -> None:
        audit_data = {
            "security": {
                "januscape": {"exposed": False},
                "qemuCve20243446": {"status": "not-applicable"},
                "vmscape": {"status": "not-applicable"},
                "nvidiaMay2026": {"patched": True},
            },
        }
        self.assertEqual(
            findings_for(audit_data), []
        )
        audit_data["security"]["nvidiaMay2026"]["patched"] = False
        audit_data["securityVersions"] = {
            "nvidiaDriver": {
                "status": "pass",
                "gracePeriod": {"active": True},
            }
        }
        self.assertEqual(
            findings_for(audit_data), []
        )

    def test_kernel_cve_findings_show_the_running_kernel_and_fixed_minimum(self) -> None:
        audit_data = {
            "security": {
                "pwnescape": {
                    "status": "fail",
                    "runningKernel": "6.17.0-1021-nvidia-64k",
                    "minimum": "unknown",
                    "reason": "Ubuntu marks linux on this release as vulnerable to "
                    "CVE-2026-99999; no fixed package has been released.",
                },
                "sctpSendall": {
                    "status": "fail",
                    "runningKernel": "6.8.0-60-generic",
                    "minimum": "6.8.0-90.91",
                    "reason": "The running kernel is below the fix.",
                },
                "badEpoll": {
                    "status": "unknown",
                    "running": "6.17.0-1021-nvidia-64k",
                    "minimum": "6.8.0-88",
                    "detail": "The Ubuntu Noble generic floor does not grade a vendor kernel.",
                },
            }
        }
        keyed = by_key(findings_for(audit_data))
        pwn = keyed["security.pwnescape.status"]
        self.assertEqual(
            pwn.detected,
            "Fail; running kernel 6.17.0-1021-nvidia-64k; no fixed kernel released yet",
        )
        sctp = keyed["security.sctpSendall.status"]
        self.assertEqual(
            sctp.detected,
            "Fail; running kernel 6.8.0-60-generic; fixed minimum 6.8.0-90.91",
        )
        self.assertTrue(
            sctp.recommendation.startswith("Update the kernel to 6.8.0-90.91 or later, and reboot.")
        )
        epoll = keyed["security.badEpoll.status"]
        self.assertEqual(
            epoll.detected,
            "Unknown; running kernel 6.17.0-1021-nvidia-64k; no fixed minimum applies to this kernel",
        )

    def test_coverage_gap_does_not_deny_a_minimum_for_the_read_kernel(self) -> None:
        """A coverage gap names unread hosts. It does not ungrade the read kernel."""
        findings = findings_for(
            {
                "security": {
                    "sctpSendall": {
                        "status": "coverage-incomplete",
                        "runningKernel": "6.8.0-140-generic",
                        "localKernelStatus": "pass",
                        "minimum": "6.8.0-136",
                        "reason": "The audit could not read 1 host(s): gpu-2.",
                    }
                }
            }
        )
        finding = by_key(findings)["security.sctpSendall.status"]
        self.assertIn("6.8.0-140-generic", finding.detected)
        self.assertNotIn("no fixed minimum applies", finding.detected)
        self.assertIn("gpu-2", finding.recommendation)

    def test_hypervisor_unknown_wording_holds_for_a_proven_guest(self) -> None:
        """"unknown" also covers a machine proved to be a guest."""
        audit_data = {
            "security": {
                "qemuCve20243446": {"status": "unknown"},
                "vmscape": {"status": "unknown"},
            }
        }
        for finding in findings_for(audit_data):
            with self.subTest(key=finding.key):
                # Would be false on a machine the cpuinfo flag proved is a guest.
                self.assertNotIn("could not be classified as a guest", finding.title)
                self.assertNotIn("or as bare metal", finding.title)
                # True in both states.
                self.assertIn("could not be confirmed as a KVM/QEMU guest", finding.title)
                self.assertIn("nor ruled out as one", finding.title)

    def test_proven_bare_metal_still_produces_no_hypervisor_finding(self) -> None:
        audit_data = {
            "security": {
                "qemuCve20243446": {"status": "not-applicable"},
                "vmscape": {"status": "not-applicable"},
            }
        }
        self.assertEqual(
            findings_for(audit_data), []
        )

    def test_unread_host_kernel_fleet_reaches_the_findings_report(self) -> None:
        """An unread host leaves Fragnesia and Januscape at coverage-incomplete."""
        host_fleet = bashtest.load_python_script(
            FINDINGS_PATH.parent / "host_fleet.py",
            "host_fleet_for_findings",
        )

        def host(node: str, role: str = "worker", checked: bool = True, **extra: str) -> dict:
            facts = {
                "WORKER_GUEST_KERNEL_RUNNING": "6.8.0-140-generic",
                "WORKER_VIRT_GUEST": "false",
                "WORKER_VIRT_TYPE": "none",
                "WORKER_OS_ID": "ubuntu",
                "WORKER_OS_VERSION_ID": "24.04",
                "WORKER_PWNESCAPE_LIVEPATCH": "none",
                "WORKER_SCTP_SENDALL_LIVEPATCH": "none",
                "WORKER_SCTP_SENDALL_SCTP_LOADED": "true",
                "WORKER_SCTP_SENDALL_USERNS_MAX": "1000",
                "WORKER_FRAGNESIA_ABI": "140",
                "WORKER_FRAGNESIA_ABI_FLOOR": "136",
                "WORKER_FRAGNESIA_STATUS": "pass",
                "WORKER_NESTED_CPU_EXPOSED": "false",
                "WORKER_KVM_DEVICE": "false",
                "WORKER_NESTED_MODULE": "none",
                "WORKER_NESTED_ENABLED": "false",
                "WORKER_JANUSCAPE_EXPOSED": "false",
                "WORKER_JANUSCAPE_STATUS": "pass",
                "WORKER_HOSTNAME": node,
                **extra,
            }
            return {
                "node": node,
                "role": role,
                "checked": checked,
                "facts": "\n".join(f"{key}={value}" for key, value in facts.items()) if checked else "",
                "error": None if checked else "unreachable",
            }

        fleet = host_fleet.grade_fleet(
            [host("gpu-1"), host("gpu-2", checked=False), host("cp-1", "control-plane")],
            {"discovered": True, "detail": "found"},
            "136",
        )
        self.assertEqual(fleet["fragnesia"]["status"], "coverage-incomplete")
        self.assertEqual(fleet["januscape"]["status"], "coverage-incomplete")
        self.assertEqual(fleet["januscape"]["exposed"], "unknown")
        keyed = by_key(findings_for({"security": fleet}))
        fragnesia = keyed["security.fragnesia.status"]
        januscape = keyed["security.januscape.status"]
        self.assertEqual(fragnesia.severity, audit_findings.CONFIG)
        self.assertEqual(fragnesia.value, "coverage-incomplete")
        self.assertIn("gpu-2", fragnesia.recommendation)
        self.assertEqual(januscape.severity, audit_findings.CONFIG)
        self.assertEqual(januscape.value, "coverage-incomplete")
        self.assertIn("gpu-2", januscape.recommendation)
        self.assertNotIn("security.januscape.exposed", keyed)

        outside = host_fleet.grade_fleet(
            [
                host("gpu-1", WORKER_FRAGNESIA_STATUS="not-applicable"),
                host("cp-1", "control-plane", WORKER_FRAGNESIA_STATUS="not-applicable"),
            ],
            {"discovered": True, "detail": "found"},
            "136",
        )
        self.assertEqual(outside["fragnesia"]["status"], "not-applicable")
        self.assertNotIn(
            "security.fragnesia.status",
            by_key(findings_for({"security": outside})),
        )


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
        findings = self.detect(
            {
                "virtioNetBluefield": {
                    "status": "unknown",
                    "exposure": "latent",
                    "platformMode": "nic",
                    "gradedVersion": "unknown",
                    "versionUnavailableReason": "not-observed",
                }
            }
        )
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

    def test_a_hardened_dpu_also_reaches_the_unread_latent_wording(self) -> None:
        findings = self.detect(
            {
                "virtioNetBluefield": {
                    "status": "unknown",
                    "exposure": "latent",
                    "platformMode": "nic",
                    "gradedVersion": "unknown",
                    "versionUnavailableReason": "dpu-hardened",
                }
            }
        )
        self.assertEqual(len(findings), 1)
        self.assertNotIn("below its security minimum", findings[0].title)

    def test_an_ungradable_version_keeps_the_mode_change_warning(self) -> None:
        findings = self.detect(
            {
                "virtioNetBluefield": {
                    "status": "unknown",
                    "exposure": "latent",
                    "platformMode": "nic",
                    "gradedVersion": "25.10.4",
                    "versionUnavailableReason": None,
                    "floorStatus": "unknown",
                }
            }
        )
        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertEqual(finding.key, "securityVersions.virtioNetBluefield.exposure")
        self.assertEqual(finding.severity, audit_findings.CONFIG)
        self.assertIn("could not be graded against a single release line", finding.title)
        self.assertIn("DPU mode would activate", finding.title)
        self.assertIn("attestation", finding.title.lower())
        self.assertNotIn("below its security minimum", finding.title)
        self.assertNotIn("could not be read", finding.title)

    def test_an_unusable_minimum_table_is_not_a_release_line_question(self) -> None:
        findings = self.detect(
            {
                "virtioNetBluefield": {
                    "status": "unknown",
                    "exposure": "latent",
                    "platformMode": "nic",
                    "gradedVersion": "24.10.17",
                    "versionUnavailableReason": None,
                    "floorStatus": "unknown",
                    "minimum": "unavailable",
                }
            }
        )
        self.assertEqual(len(findings), 1)
        title = findings[0].title
        self.assertIn("minimum table", title)
        self.assertIn("ClusterMAX fault", title)
        self.assertIn("DPU mode would activate", title)
        self.assertNotIn("release line", title)
        self.assertNotIn("below its security minimum", title)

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
                findings = self.detect(
                    {
                        "virtioNetBluefield": {
                            "status": "unknown",
                            "platformMode": "nic" if "idle" in label else "dpu",
                            "floorStatus": "unknown",
                            "minimum": "unavailable",
                            **block,
                        }
                    }
                )
                self.assertEqual(len(findings), 1, [f.title for f in findings])
                title = findings[0].title
                self.assertIn("minimum table", title)
                self.assertIn("ClusterMAX fault", title)
                self.assertNotIn("requires provider attestation", title)
                self.assertNotIn("release line", title)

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
        keyed = by_key(
            self.detect(
                {
                    "dpuHostIsolation": {
                        "status": "fail",
                        "bluefieldPresent": True,
                        "platformMode": "nic",
                        "detail": "The BlueField is in NIC mode with INTERNAL_CPU_RSHIM=0.",
                        "remediation": "mlxconfig -d <device> s INTERNAL_CPU_RSHIM=1",
                    }
                }
            )
        )
        finding = keyed["securityVersions.dpuHostIsolation.status"]
        self.assertEqual(finding.severity, audit_findings.CONFIG)
        self.assertIn("NIC mode", finding.title)
        self.assertIn("re-image", finding.title)
        self.assertNotIn("--disable_rshim", finding.title)
        self.assertIn("re-image it from a known-good BFB", finding.recommendation)
        self.assertIn("off the BlueField", finding.recommendation)
        self.assertIn("does not support the zero-trust", finding.recommendation)
        self.assertIn("real only under the first path", finding.recommendation)

    def test_open_rshim_path_in_nic_mode_recommends_the_nic_mode_fix(self) -> None:
        keyed = by_key(
            self.detect(
                {
                    "dpuHostIsolation": {
                        "status": "fail",
                        "bluefieldPresent": True,
                        "platformMode": "nic",
                        "remediation": "mlxconfig -d <device> s INTERNAL_CPU_RSHIM=1",
                    }
                }
            )
        )
        finding = keyed["securityVersions.dpuHostIsolation.status"]
        self.assertIn("re-image it from a known-good BFB", finding.recommendation)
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

    def test_not_applicable_never_produces_a_finding(self) -> None:
        self.assertEqual(
            self.detect(
                {
                    "virtioNetBluefield": {
                        "status": "not_applicable",
                        "exposure": "none",
                        "platformMode": "absent",
                    },
                    "dpuHostIsolation": {
                        "status": "not_applicable",
                        "bluefieldPresent": False,
                    },
                    "dcgm": {"status": "not_applicable"},
                    "dcgmExporter": {"status": "not_applicable"},
                }
            ),
            [],
        )

    def test_passing_components_never_produce_a_finding(self) -> None:
        self.assertEqual(
            self.detect(
                {
                    "virtioNetBluefield": {
                        "status": "pass",
                        "exposure": "none",
                        "platformMode": "dpu",
                        "gradedVersion": "25.10.6",
                    },
                    "dpuHostIsolation": {"status": "pass", "bluefieldPresent": True},
                    "dcgm": {"status": "pass"},
                    "dcgmExporter": {"status": "pass"},
                }
            ),
            [],
        )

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
    def _write(self, tmp: Path, values: dict) -> Path:
        import json

        path = tmp / "audit.values.json"
        path.write_text(json.dumps(values))
        return path

    def test_default_is_report_only_even_with_findings(self) -> None:
        import io
        import tempfile
        from contextlib import redirect_stdout

        with tempfile.TemporaryDirectory() as tmp:
            path = self._write(
                Path(tmp),
                {"audit_data": {"containers": {"nvidiaContainerToolkit": False}}},
            )
            with redirect_stdout(io.StringIO()):
                self.assertEqual(audit_findings.main(["prog", str(path)]), 0)

    def test_exit_code_flag_returns_nonzero_when_findings_exist(self) -> None:
        import io
        import tempfile
        from contextlib import redirect_stdout

        with tempfile.TemporaryDirectory() as tmp:
            path = self._write(
                Path(tmp),
                {"audit_data": {"containers": {"nvidiaContainerToolkit": False}}},
            )
            with redirect_stdout(io.StringIO()):
                self.assertEqual(
                    audit_findings.main(["prog", "--exit-code", str(path)]), 1
                )

    def test_exit_code_flag_returns_zero_on_a_clean_audit(self) -> None:
        import io
        import tempfile
        from contextlib import redirect_stdout

        with tempfile.TemporaryDirectory() as tmp:
            path = self._write(
                Path(tmp),
                {"audit_data": {"containers": {"nvidiaContainerToolkit": True}}},
            )
            with redirect_stdout(io.StringIO()):
                self.assertEqual(
                    audit_findings.main(["prog", "--exit-code", str(path)]), 0
                )


class ExemplarPlatformFindingTests(unittest.TestCase):
    def _findings(self, audit_data: dict) -> list:
        return audit_findings.detect_findings({"audit_data": audit_data})

    def test_a_host_topology_file_that_misses_the_container_is_a_finding(self) -> None:
        findings = self._findings(
            {"nccl_topo_file": {"status": "fail", "container": {"available": True, "reason_code": ""}}}
        )
        self.assertIn("Host NCCL topology file does not reach the benchmark container", titles(findings))

    def test_an_srun_launch_failure_asks_for_attestation_rather_than_failing(self) -> None:
        for reason_code in ("launch_failed", "check_incomplete", "no_allocation", "no_srun", "check_disabled"):
            with self.subTest(reason_code=reason_code):
                findings = self._findings(
                    {
                        "nccl_topo_file": {
                            "status": "unknown",
                            "container": {"available": False, "reason_code": reason_code},
                        }
                    }
                )
                note = by_key(findings)["nccl_topo_file.status"]
                self.assertEqual(note.severity, audit_findings.CONFIG)
                self.assertIn("attestation", note.title.lower())

    def test_a_harness_with_no_launcher_leaves_nothing_pending(self) -> None:
        findings = self._findings(
            {
                "nccl_topo_file": {
                    "status": "unknown",
                    "container": {"available": False, "reason_code": "no_launcher_on_harness"},
                }
            }
        )
        self.assertNotIn("nccl_topo_file.status", by_key(findings))

    def test_a_not_applicable_topology_check_is_silent(self) -> None:
        findings = self._findings(
            {
                "nccl_topo_file": {
                    "status": "not_applicable",
                    "container": {"available": False, "reason_code": "no_host_topo_file"},
                }
            }
        )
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
    def test_missing_sudo_and_ssh_are_flagged(self) -> None:
        found = by_key(
            audit_findings.detect_findings(
                {"access": {"sudoAvailable": False, "sshToComputeNodes": False}}
            )
        )
        self.assertIn("access.sudoAvailable", found)
        self.assertIn("access.sshToComputeNodes", found)

    def test_working_access_is_clean(self) -> None:
        found = by_key(
            audit_findings.detect_findings(
                {
                    "access": {
                        "sudoAvailable": True,
                        "sshToComputeNodes": True,
                        "slurmCommandsOk": True,
                        "externalIdp": {"detected": True},
                        "userManagement": {"useradd": True, "groupadd": True},
                    }
                }
            )
        )
        self.assertFalse({key for key in found if key.startswith("access.")})

    def test_user_management_fails_when_either_command_is_unusable(self) -> None:
        found = by_key(
            audit_findings.detect_findings(
                {"access": {"userManagement": {"useradd": True, "groupadd": False}}}
            )
        )
        self.assertIn("access.userManagement", found)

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
        self.assertEqual(audit_findings.CHECK_CRITERIA["access.rbac.summary"], "rbac-access")

    def test_user_management_ignores_uncollected_shapes(self) -> None:
        found = by_key(
            audit_findings.detect_findings({"access": {"userManagement": {}}})
        )
        self.assertNotIn("access.userManagement", found)


class ContainerRuleTests(unittest.TestCase):
    def test_missing_runtimes_are_flagged_when_the_worker_was_inspected(self) -> None:
        found = by_key(
            audit_findings.detect_findings(
                {
                    "containers": {
                        "workerCheckOk": True,
                        "enroot": False,
                        "dockerOnWorkers": False,
                        "singularity": False,
                    }
                }
            )
        )
        self.assertIn("containers.enroot", found)
        self.assertIn("containers.dockerOnWorkers", found)
        self.assertIn("containers.singularity", found)

    def test_worker_vantage_failure_suppresses_runtime_findings(self) -> None:
        found = by_key(
            audit_findings.detect_findings(
                {
                    "containers": {
                        "workerCheckOk": False,
                        "enroot": False,
                        "dockerOnWorkers": False,
                        "singularity": False,
                    }
                }
            )
        )
        self.assertNotIn("containers.enroot", found)
        self.assertNotIn("containers.dockerOnWorkers", found)
        self.assertNotIn("containers.singularity", found)

    def test_broken_enroot_import_is_flagged_only_when_enroot_is_installed(self) -> None:
        installed = by_key(
            audit_findings.detect_findings(
                {
                    "containers": {
                        "workerCheckOk": True,
                        "enroot": True,
                        "enrootImportWorks": False,
                    }
                }
            )
        )
        self.assertIn("containers.enrootImportWorks", installed)

        absent = by_key(
            audit_findings.detect_findings(
                {
                    "containers": {
                        "workerCheckOk": True,
                        "enroot": False,
                        "enrootImportWorks": False,
                    }
                }
            )
        )
        self.assertNotIn("containers.enrootImportWorks", absent)


    def test_recorded_pyxis_error_without_the_attempt_flag_is_a_container_failure(self) -> None:
        error = "enroot-nsenter: failed to create user namespace"
        found = by_key(
            audit_findings.detect_findings(
                {
                    "containers": {
                        "pyxisRuntimeWorks": False,
                        "pyxisCliAvailable": True,
                        "pyxisRuntimeError": error,
                    }
                }
            )
        )
        self.assertEqual(
            found["containers.pyxisRuntimeWorks"].title,
            "Pyxis container test failed on a GPU worker",
        )
        self.assertEqual(found["containers.pyxisRuntimeWorks"].detected, error)

    def test_explicit_false_attempt_flag_keeps_a_stored_error_unverified(self) -> None:
        found = by_key(
            audit_findings.detect_findings(
                {
                    "containers": {
                        "pyxisRuntimeWorks": False,
                        "pyxisCliAvailable": True,
                        "pyxisRuntimeAttempted": False,
                        "pyxisRuntimeError": "enroot-nsenter: failed to create user namespace",
                    }
                }
            )
        )
        finding = found.get("containers.pyxisRuntimeWorks")
        self.assertNotEqual(
            getattr(finding, "title", ""),
            "Pyxis container test failed on a GPU worker",
        )

class NumericThresholdRuleTests(unittest.TestCase):
    def test_perf_event_paranoid_flags_only_restrictive_values(self) -> None:
        base = {"software": {"perf": {"installed": True, "perfEventParanoid": "2"}}}
        self.assertIn(
            "software.perf.perfEventParanoid",
            by_key(audit_findings.detect_findings(base)),
        )

        base["software"]["perf"]["perfEventParanoid"] = "1"
        self.assertNotIn(
            "software.perf.perfEventParanoid",
            by_key(audit_findings.detect_findings(base)),
        )

        base["software"]["perf"]["perfEventParanoid"] = "unknown"
        self.assertNotIn(
            "software.perf.perfEventParanoid",
            by_key(audit_findings.detect_findings(base)),
        )

    def test_perf_sysctls_are_ignored_when_perf_is_not_installed(self) -> None:
        found = by_key(
            audit_findings.detect_findings(
                {"software": {"perf": {"installed": False, "perfEventParanoid": "3"}}}
            )
        )
        self.assertIn("software.perf.installed", found)
        self.assertNotIn("software.perf.perfEventParanoid", found)


class FabricRuleTests(unittest.TestCase):
    def test_nccl_conf_override_is_flagged(self) -> None:
        found = by_key(
            audit_findings.detect_findings({"networking": {"ncclAutoConfig": False}})
        )
        self.assertIn("networking.ncclAutoConfig", found)

    def test_nccl_auto_configuration_is_clean(self) -> None:
        found = by_key(
            audit_findings.detect_findings({"networking": {"ncclAutoConfig": True}})
        )
        self.assertNotIn("networking.ncclAutoConfig", found)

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
            "audit_data": {"operators": {"workloadSchedulers": value}},
        }
        return [
            f for f in audit_findings.detect_findings(values)
            if f.key == "operators.workloadSchedulers"
        ]

    def test_detected_scheduler_passes(self):
        self.assertEqual(self.detect("kueue, volcano"), [])

    def test_no_scheduler_warns(self):
        (finding,) = self.detect("none")
        self.assertEqual(finding.severity, audit_findings.CONFIG)
        self.assertIn("No GPU-aware scheduler", finding.title)
        self.assertIn("Kueue or Volcano", finding.recommendation)

    def test_failed_discovery_is_unverified(self):
        (finding,) = self.detect("unknown")
        self.assertEqual(finding.severity, audit_findings.CONFIG)
        self.assertIn("could not be verified", finding.title)

    def test_missing_field_and_other_harnesses_are_silent(self):
        values = {"cluster": {"orchestrator": "k8s"}, "audit_data": {"operators": {}}}
        self.assertEqual(
            [f for f in audit_findings.detect_findings(values) if f.key == "operators.workloadSchedulers"],
            [],
        )
        self.assertEqual(self.detect("none", orchestrator="slurm"), [])

    def test_maps_to_criterion(self):
        self.assertEqual(
            audit_findings.CHECK_CRITERIA["operators.workloadSchedulers"], "workload-schedulers"
        )


class TenantPodDefaultsFindingTests(unittest.TestCase):

    @staticmethod
    @staticmethod
    def _tenant_block(**overrides) -> dict:
        checks = {
            "memlock": {"status": "pass", "detail": "RLIMIT_MEMLOCK hard limit unlimited"},
            "shm": {"status": "pass", "detail": "/dev/shm is 32768 MiB"},
            "rdmaDevices": {"status": "present", "detail": "9 uverbs device(s)"},
            "gdrcopyDevice": {"status": "present", "detail": "/dev/gdrdrv is visible"},
            "tunedPodAdmission": {"status": "pass", "detail": "admitted"},
        }
        checks.update(overrides)
        return {"status": "pass", "message": "", "checks": checks}

    def test_a_clean_tenant_pod_raises_no_findings(self) -> None:
        audit_data = {
            "tenant_pod_defaults": self._tenant_block(),
            "networking": {"rdmaType": "ib", "hostRdma": {"activePorts": 8}},
            "gpus": {"gdrcopy": {"gdrdrvLoaded": True}},
        }
        self.assertEqual(findings_for(audit_data), [])

    def test_every_tenant_pod_finding_is_a_config_warning(self) -> None:
        audit_data = {
            "tenant_pod_defaults": {
                "status": "warning",
                "message": "",
                "checks": {
                    "memlock": {"status": "warning", "detail": "RLIMIT_MEMLOCK hard limit is 8 MiB and CAP_IPC_LOCK is absent"},
                    "shm": {"status": "warning", "detail": "/dev/shm is 64 MiB"},
                    "rdmaDevices": {"status": "absent", "detail": "no /dev/infiniband device nodes"},
                    "gdrcopyDevice": {"status": "absent", "detail": "/dev/gdrdrv is not visible"},
                    "tunedPodAdmission": {"status": "warning", "detail": "admission rejected the tuned pod spec"},
                },
            },
            "networking": {"rdmaType": "none", "hostRdma": {"activePorts": 8}},
            "gpus": {"gdrcopy": {"gdrdrvLoaded": True}},
        }
        # fabric-class also fails rdmaType "none"; that row is not a tenant pod default.
        findings = [f for f in findings_for(audit_data) if f.severity != audit_findings.MISSING]
        # Five per-check rows, the aggregate warning row, and the unadvertised
        # RDMA fabric row.
        self.assertEqual(len(findings), 7)
        for finding in findings:
            self.assertEqual(finding.severity, audit_findings.CONFIG)

    def test_the_memlock_detail_reaches_the_finding(self) -> None:
        audit_data = {
            "tenant_pod_defaults": self._tenant_block(
                memlock={"status": "warning", "detail": "RLIMIT_MEMLOCK hard limit is 8 MiB and CAP_IPC_LOCK is absent"}
            )
        }
        finding = by_key(findings_for(audit_data))["tenant_pod_defaults.checks.memlock.status"]
        self.assertIn("8 MiB", finding.detected)
        self.assertIn("LimitMEMLOCK=infinity", finding.recommendation)

    def test_absent_rdma_devices_need_an_active_host_fabric(self) -> None:
        tenant = self._tenant_block(
            rdmaDevices={"status": "absent", "detail": "no /dev/infiniband device nodes"}
        )
        with_fabric = {
            "tenant_pod_defaults": tenant,
            "networking": {"rdmaType": "ib", "hostRdma": {"activePorts": 8}},
        }
        self.assertIn(
            "tenant_pod_defaults.checks.rdmaDevices.status",
            by_key(findings_for(with_fabric)),
        )
        without_fabric = {
            "tenant_pod_defaults": tenant,
            "networking": {"rdmaType": "none", "hostRdma": {"activePorts": 0}},
        }
        self.assertNotIn(
            "tenant_pod_defaults.checks.rdmaDevices.status",
            by_key(findings_for(without_fabric)),
        )

    def test_absent_gdrdrv_needs_the_host_module_loaded(self) -> None:
        tenant = self._tenant_block(
            gdrcopyDevice={"status": "absent", "detail": "/dev/gdrdrv is not visible"}
        )
        with_module = {
            "tenant_pod_defaults": tenant,
            "gpus": {"gdrcopy": {"gdrdrvLoaded": True}},
        }
        self.assertIn(
            "tenant_pod_defaults.checks.gdrcopyDevice.status",
            by_key(findings_for(with_module)),
        )
        without_module = {
            "tenant_pod_defaults": tenant,
            "gpus": {"gdrcopy": {"gdrdrvLoaded": False}},
        }
        self.assertNotIn(
            "tenant_pod_defaults.checks.gdrcopyDevice.status",
            by_key(findings_for(without_module)),
        )

    def test_an_unadvertised_fabric_is_a_finding_on_its_own(self) -> None:
        audit_data = {"networking": {"rdmaType": "none", "hostRdma": {"activePorts": 8}}}
        finding = by_key(findings_for(audit_data))["networking.rdmaType"]
        self.assertEqual(finding.severity, audit_findings.CONFIG)
        self.assertIn("8 active port(s)", finding.detected)

    def test_an_advertised_fabric_is_silent(self) -> None:
        audit_data = {"networking": {"rdmaType": "ib", "hostRdma": {"activePorts": 8}}}
        self.assertNotIn("networking.rdmaType", by_key(findings_for(audit_data)))

    def test_no_fabric_fails_fabric_class_only(self) -> None:
        audit_data = {"networking": {"rdmaType": "none", "hostRdma": {"activePorts": 0}}}
        rows = [f for f in findings_for(audit_data) if f.key == "networking.rdmaType"]
        self.assertEqual([f.severity for f in rows], [audit_findings.MISSING])

    def test_a_check_that_never_ran_asks_for_attestation(self) -> None:
        audit_data = {
            "tenant_pod_defaults": {"status": "unknown", "message": "the default tenant pod check did not run"}
        }
        note = by_key(findings_for(audit_data))["tenant_pod_defaults.status"]
        self.assertEqual(note.severity, audit_findings.CONFIG)
        self.assertIn("unverified", note.title)
        self.assertIn("did not run", note.detected)

    def test_not_applicable_and_pass_stay_silent(self) -> None:
        for status in ("pass", "not_applicable"):
            with self.subTest(status=status):
                findings = findings_for({"tenant_pod_defaults": {"status": status, "message": ""}})
                self.assertEqual(findings, [])


if __name__ == "__main__":
    unittest.main()


class UnverifiedGuidanceTest(unittest.TestCase):
    """Recommendations for unverified results read as plain sentences."""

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

    def test_unlimited_memory_limits_pass(self) -> None:
        self.assertEqual(self._found({"configRead": True, "maxMemPerNode": 0, "maxMemPerCpu": 0, "defMemPerCpu": 4096}), [])

    def test_global_memory_cap_is_flagged(self) -> None:
        for field in ("maxMemPerNode", "maxMemPerCpu"):
            found = self._found({"configRead": True, "maxMemPerNode": 0, "maxMemPerCpu": 0, field: 8192})
            self.assertEqual([f.title for f in found], ["Slurm MaxMemPerNode / MaxMemPerCPU caps job memory"])
            self.assertEqual(found[0].severity, audit_findings.CONFIG)

    def test_unreadable_config_is_not_a_pass(self) -> None:
        found = self._found({"configRead": False, "maxMemPerNode": 0, "maxMemPerCpu": 0})
        self.assertEqual([f.title for f in found], ["Slurm memory limits could not be read from the scheduler config"])

    def test_missing_block_and_other_harnesses_are_silent(self) -> None:
        self.assertEqual(self._found(None), [])
        self.assertEqual(self._found({"configRead": True, "maxMemPerNode": 8192}, "k8s"), [])


def findings_for(audit_data: dict) -> list:
    return audit_findings.detect_findings({"audit_data": audit_data})
