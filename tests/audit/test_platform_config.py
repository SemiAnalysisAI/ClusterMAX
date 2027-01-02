from __future__ import annotations

import errno
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import pytest

from tests.audit import bashtest

CHECK_ROOT = Path(__file__).resolve().parents[2] / "cmax" / "scripts" / "1-audit" / "checks"
CHECK_PATH = CHECK_ROOT / "platform_config.py"
platform_config = bashtest.load_python_script(CHECK_PATH, "platform_config")

def write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)

def write_pci_device(root: Path, bdf: str, *, vendor: str, pci_class: str, group: str | None) -> None:
    device = root / "sys/bus/pci/devices" / bdf
    write(device / "vendor", f"{vendor}\n")
    write(device / "class", f"{pci_class}\n")
    write(device / "device", "0x2330\n")
    if group is None:
        return
    group_dir = root / "sys/kernel/iommu_groups" / group
    group_dir.mkdir(parents=True, exist_ok=True)
    (device / "iommu_group").symlink_to(group_dir)

def write_host_trees(root: Path) -> None:
    # Missing trees mean a partial vantage, not an empty host.
    for tree in ("etc", "var/run"):
        (root / tree).mkdir(parents=True, exist_ok=True)

def write_vm_guest(root: Path) -> None:
    write_host_trees(root)
    write(root / "sys/class/dmi/id/sys_vendor", "QEMU\n")
    write(root / "sys/class/dmi/id/product_name", "Standard PC (Q35 + ICH9, 2009)\n")
    write(root / "proc/cpuinfo", "processor\t: 0\nflags\t\t: fpu vme de pse hypervisor lm\n")

def write_bare_metal_identity(root: Path) -> None:
    write(root / "sys/class/dmi/id/sys_vendor", "Supermicro\n")
    write(root / "sys/class/dmi/id/product_name", "AS-8125GS-TNHR\n")
    write(root / "proc/cpuinfo", "processor\t: 0\nflags\t\t: fpu vme de pse lm\n")

def write_bare_metal(root: Path) -> None:
    write_host_trees(root)
    write_bare_metal_identity(root)

def collect(root: Path, **kwargs):
    kwargs.setdefault("harness", "standalone")
    kwargs.setdefault("machine", "x86_64")
    kwargs.setdefault("env", {})
    kwargs.setdefault("hostname", "node-0")

    kwargs.setdefault("runner", _never_run)
    return platform_config.collect_host(root=root, **kwargs)

def _never_run(command, **kwargs):  # pragma: no cover - guards accidental exec
    raise AssertionError(f"the check must not run {command} against a fake root")

class VirtualizationDetectionTests(unittest.TestCase):
    def test_virtualization_signal_matrix(self) -> None:
        cases = (
            ("qemu_guest", {"setup": write_vm_guest}, True, "qemu"),
            ("bare_metal", {"setup": write_bare_metal}, False, "none"),
            ("xen_sysfs_only", {"files": {"sys/hypervisor/type": "xen\n"}}, True, "xen"),
            (
                "dmi_only",
                {"files": {
                    "sys/class/dmi/id/sys_vendor": "QEMU\n",
                    "sys/class/dmi/id/product_name": "KVM Virtual Machine\n",
                    "proc/cpuinfo": "processor\t: 0\nFeatures\t: fp asimd\n",
                }},
                True,
                "qemu",
            ),
            (
                "cloud_vendor_with_hypervisor_flag",
                {"files": {
                    "sys/class/dmi/id/sys_vendor": "Amazon EC2\n",
                    "sys/class/dmi/id/product_name": "c7g.8xlarge\n",
                    "proc/cpuinfo": "processor\t: 0\nflags\t\t: fpu hypervisor lm\n",
                }},
                True,
                "amazon",
            ),
            ("chroot_without_host_pid", {"files": {"sys/class/dmi/id/sys_vendor": "Supermicro\n"}}, None, "none"),
            ("unreadable_host", {}, None, "none"),
        )
        for label, spec, expected_detected, expected_type in cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                if "setup" in spec:
                    spec["setup"](root)
                for rel, body in spec.get("files", {}).items():
                    write(root / rel, body)
                result = platform_config.detect_virtualization(root, runner=_never_run)
                if expected_detected is None:
                    self.assertIsNone(result["detected"])
                else:
                    self.assertIs(result["detected"], expected_detected)
                    if expected_detected:
                        self.assertEqual(result["type"], expected_type)

    def test_cloud_dmi_and_hypervisor_sysfs_do_not_override_bare_metal(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write(root / "sys/class/dmi/id/sys_vendor", "Amazon EC2\n")
            write(root / "sys/class/dmi/id/product_name", "p5.48xlarge.metal\n")
            write(root / "proc/cpuinfo", "processor\t: 0\nflags\t\t: fpu vme de pse lm\n")
            result = platform_config.detect_virtualization(root, runner=_never_run)
            self.assertEqual((result["detected"], result["type"]), (False, "none"))

            write(root / "proc/cmdline", "ro\n")
            write_pci_device(root, "0000:07:00.0", vendor="0x10de", pci_class="0x030200", group="12")
            summaries = collect(root, machine="aarch64")["summaries"]
            self.assertEqual(summaries["vm_iommu"]["status"], "warning")
            self.assertIs(summaries["vm_iommu"]["evidence"]["virtualization"]["detected"], False)
            self.assertEqual(summaries["arm_smmu_virtualization"]["status"], "not_applicable")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_bare_metal(root)
            write(root / "sys/hypervisor/type", "xen\n")
            result = platform_config.detect_virtualization(root, runner=_never_run)
            self.assertEqual((result["detected"], result["type"]), (False, "none"))
            (root / "sys/class/iommu/smmu3.0.auto").mkdir(parents=True)
            self.assertEqual(collect(root, machine="aarch64")["summaries"]["arm_smmu_virtualization"]["status"], "not_applicable")

    def test_the_host_detector_outranks_every_weaker_signal_on_xen_dom0(self) -> None:
        def runner(command, **kwargs):
            return subprocess.CompletedProcess(command, 0, "none\n", "")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_host_trees(root)
            write(root / "proc/1/ns/mnt", "")
            write(root / "proc/cpuinfo", "processor\t: 0\nflags\t\t: fpu vme de pse lm hypervisor\n")
            write(root / "sys/hypervisor/type", "xen\n")
            write(root / "sys/class/dmi/id/sys_vendor", "Xen\n")
            result = platform_config.detect_virtualization(root, runner=runner)
            self.assertEqual((result["detected"], result["type"]), (False, "none"))

    def test_a_cloud_vendor_string_alone_never_asserts_a_guest(self) -> None:
        for vendor, product in (
            ("Amazon EC2", "c7g.metal"),
            ("Google Compute Engine", "Google Compute Engine"),
            ("Alibaba Cloud", "Alibaba Cloud ECS"),
        ):
            with self.subTest(vendor=vendor), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                write(root / "sys/class/dmi/id/sys_vendor", f"{vendor}\n")
                write(root / "sys/class/dmi/id/product_name", f"{product}\n")
                write(root / "proc/cpuinfo", "processor\t: 0\nFeatures\t: fp asimd\n")
                self.assertIsNone(platform_config.detect_virtualization(root, runner=_never_run)["detected"])
                (root / "sys/class/iommu/smmu3.0x0000000012000000").mkdir(parents=True)
                self.assertEqual(collect(root, machine="aarch64")["summaries"]["arm_smmu_virtualization"]["status"], "unknown")

    def test_a_chrooted_read_asks_the_host_through_its_init_mount_namespace(self) -> None:
        calls: list[list[str]] = []

        def runner(command, **kwargs):
            calls.append(list(command))
            return subprocess.CompletedProcess(command, 0, "kvm\n", "")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write(root / "proc/1/ns/mnt", "")
            write(root / "sys/class/dmi/id/sys_vendor", "Amazon EC2\n")
            write(root / "proc/cpuinfo", "processor\t: 0\nFeatures\t: fp asimd\n")
            result = platform_config.detect_virtualization(root, runner=runner)

        self.assertEqual(calls, [["nsenter", "--target", "1", "--mount", "--", "systemd-detect-virt"]])
        self.assertEqual((result["detected"], result["type"]), (True, "kvm"))

class KernelCmdlineTests(unittest.TestCase):
    def test_last_value_of_a_repeated_parameter_wins(self) -> None:
        params = platform_config.parse_kernel_cmdline("ro iommu=pt quiet iommu=off")
        self.assertEqual(params["iommu"], "off")
        self.assertEqual(params["quiet"], "")

    def test_passthrough_is_recognized_from_every_spelling(self) -> None:
        for cmdline in ("iommu=pt", "intel_iommu=pt", "amd_iommu=pt", "iommu.passthrough=1"):
            with self.subTest(cmdline=cmdline):
                params = platform_config.parse_kernel_cmdline(cmdline)
                self.assertTrue(platform_config.iommu_passthrough_requested(params))

class VmIommuTests(unittest.TestCase):
    def test_guest_with_full_dma_translation_warns(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_vm_guest(root)
            write(root / "proc/cmdline", "ro intel_iommu=on\n")
            (root / "sys/class/iommu/dmar0").mkdir(parents=True)
            write_pci_device(
                root,
                "0000:07:00.0",
                vendor="0x10de",
                pci_class="0x030200",
                group="12",
            )
            write_pci_device(
                root,
                "0000:08:00.0",
                vendor="0x15b3",
                pci_class="0x020700",
                group="13",
            )

            report = collect(root)
            self.assertEqual(report["iommu"]["mode"], "translated")
            self.assertEqual(report["summaries"]["vm_iommu"]["status"], "warning")
            self.assertIs(report["summaries"]["vm_iommu"]["evidence"]["virtualization"]["detected"], True)
            groups = {device["bdf"]: device["iommu_group"] for device in report["iommu"]["devices"]}
            self.assertEqual(groups, {"0000:07:00.0": "12", "0000:08:00.0": "13"})

    def test_guest_with_passthrough_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_vm_guest(root)
            write(root / "proc/cmdline", "ro intel_iommu=on iommu=pt\n")
            (root / "sys/class/iommu/dmar0").mkdir(parents=True)
            write_pci_device(root, "0000:07:00.0", vendor="0x10de", pci_class="0x030200", group="12")

            report = collect(root)
            self.assertEqual(report["iommu"]["mode"], "passthrough")
            self.assertEqual(report["summaries"]["vm_iommu"]["status"], "pass")

    def test_host_without_gpu_or_rdma_devices_is_not_applicable(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_vm_guest(root)
            write(root / "proc/cmdline", "ro intel_iommu=on\n")
            (root / "sys/class/iommu/dmar0").mkdir(parents=True)
            write_pci_device(root, "0000:00:1f.0", vendor="0x8086", pci_class="0x060100", group="1")

            report = collect(root)
            self.assertEqual(report["summaries"]["vm_iommu"]["status"], "not_applicable")

    def test_unreadable_pci_bus_is_unknown_not_absent_hardware(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_vm_guest(root)
            write(root / "proc/cmdline", "ro intel_iommu=on\n")
            (root / "sys/class/iommu/dmar0").mkdir(parents=True)

            report = collect(root)
            self.assertIs(report["iommu"]["devices_read"], False)
            verdict = report["summaries"]["vm_iommu"]
            self.assertEqual(verdict["status"], "unknown")

    def test_unreadable_cmdline_and_sysfs_report_unknown(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_vm_guest(root)
            write_pci_device(root, "0000:07:00.0", vendor="0x10de", pci_class="0x030200", group=None)

            report = collect(root)
            self.assertEqual(report["iommu"]["mode"], "unknown")
            self.assertEqual(report["summaries"]["vm_iommu"]["status"], "unknown")

class ArmSmmuTests(unittest.TestCase):
    def test_non_arm_and_bare_metal_arm_hosts_are_not_applicable(self) -> None:
        for label, setup, machine, add_smmu in (
            ("x86_guest", write_vm_guest, "x86_64", False),
            ("arm_bare_metal", write_bare_metal, "aarch64", True),
        ):
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                setup(root)
                if add_smmu:
                    (root / "sys/class/iommu/smmu3.0.auto").mkdir(parents=True)
                self.assertEqual(collect(root, machine=machine)["summaries"]["arm_smmu_virtualization"]["status"], "not_applicable")

    def test_arm_guest_grace_identification_and_smmuv3_verdicts(self) -> None:
        grace_cases = (
            ("dmi_grace_hopper", "sys/class/dmi/id/product_name", "NVIDIA Grace Hopper\n"),
            ("dmi_gh200", "sys/class/dmi/id/product_name", "NVIDIA GH200 480GB\n"),
            ("dmi_gb200", "sys/class/dmi/id/product_name", "NVIDIA GB200 NVL72\n"),
            ("dmi_gb300", "sys/class/dmi/id/product_name", "NVIDIA GB300 NVL72\n"),
            ("dt_tegra241", "sys/firmware/devicetree/base/compatible", "nvidia,tegra241\x00"),
        )
        for label, rel, content in grace_cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                write_vm_guest(root)
                write(root / rel, content)
                (root / "sys/class/iommu/smmu3.0.auto").mkdir(parents=True)
                smmu = collect(root, machine="aarch64")["summaries"]["arm_smmu_virtualization"]
                self.assertEqual(smmu["status"], "warning")
                self.assertEqual(smmu["evidence"]["arm_smmu"]["smmuv3_units"], ["smmu3.0.auto"])
                self.assertIs(smmu["evidence"]["arm_smmu"]["vcmdq_exposed"], False)
                self.assertIs(smmu["evidence"]["arm_smmu"]["grace_platform"], True)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_vm_guest(root)
            write(root / "sys/class/dmi/id/sys_vendor", "Ampere Computing LLC\n")
            (root / "sys/class/iommu/smmu3.0.auto").mkdir(parents=True)
            smmu = collect(root, machine="aarch64")["summaries"]["arm_smmu_virtualization"]
            self.assertEqual((smmu["status"], smmu["warnings"]), ("unknown", []))
            self.assertIs(smmu["evidence"]["arm_smmu"]["grace_platform"], False)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_vm_guest(root)
            self.assertEqual(collect(root, machine="aarch64")["summaries"]["arm_smmu_virtualization"]["status"], "unknown")

    def test_arm_guest_with_cmdqv_passes(self) -> None:
        for mode in ("driver", "devicetree"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                write_vm_guest(root)
                (root / "sys/class/iommu/smmu3.0.auto").mkdir(parents=True)
                if mode == "driver":
                    driver = root / "sys/bus/platform/drivers/tegra241_cmdqv"
                    device = root / "sys/devices/platform/tegra241_cmdqv.0"
                    driver.mkdir(parents=True)
                    device.mkdir(parents=True)
                    (driver / "tegra241_cmdqv.0").symlink_to(device)
                else:
                    write(
                        root / "sys/firmware/devicetree/base/bus@0/iommu@8000000/compatible",
                        "nvidia,tegra241-cmdqv\x00arm,smmu-v3\x00",
                    )
                self.assertEqual(collect(root, machine="aarch64")["summaries"]["arm_smmu_virtualization"]["status"], "pass")

class NcclTopoFileTests(unittest.TestCase):
    def _host_with_topo_file(self, root: Path, env: dict[str, str]) -> dict:
        write(root / "etc/nccl/topo.xml", '<system version="1"/>\n')
        write_bare_metal(root)
        return collect(root, env=env)

    @staticmethod
    def _summarize(reports: list[dict], container: dict | None = None, errors: list[str] | None = None) -> dict:
        base = {"available": True, "topo_file_env": "", "topo_files_readable": [], "completed": True}
        if container:
            base.update(container)
        return platform_config.summarize_nccl_topo_file(reports=reports, container=base, errors=errors or [])

    def test_no_host_topology_file_is_not_applicable(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_bare_metal(root)
            self.assertEqual(self._summarize([collect(root)])["status"], "not_applicable")

    def test_a_tree_the_vantage_cannot_see_is_not_an_absent_topology_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for tree in ("proc", "sys", "etc"):
                (root / tree).mkdir()
            write_bare_metal_identity(root)
            report = collect(root)
            self.assertEqual(report["nccl"]["topo_candidates_unreachable"], [platform_config.NCCL_DEFAULT_TOPO_FILE])
            result = self._summarize([report])
            self.assertEqual(result["status"], "unknown")
            self.assertEqual(result["unreachable_topo_candidates"], [platform_config.NCCL_DEFAULT_TOPO_FILE])

    def test_the_host_check_pod_reaches_every_tree_a_topology_file_can_live_in(self) -> None:
        manifest = platform_config.pod_manifest("audit", {"name": "node-0"}, "image:tag", "pod-0")
        container = manifest["spec"]["containers"][0]
        volumes = {volume["name"]: volume["hostPath"]["path"] for volume in manifest["spec"]["volumes"]}
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for mount in container["volumeMounts"]:
                path = mount["mountPath"]
                self.assertTrue(path.startswith("/host/"), path)
                self.assertEqual(volumes[mount["name"]], path[len("/host") :])
                (root / path[len("/host/") :]).mkdir(parents=True, exist_ok=True)
            write_bare_metal_identity(root)
            self.assertEqual(collect(root)["nccl"]["topo_candidates_unreachable"], [])

    def test_host_glob_and_digest_and_dangling_declaration(self) -> None:
        body = '<system version="1"/>\n'
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write(root / "etc/nccl/site-fabric.xml", body)
            write_bare_metal(root)
            report = collect(root)
            self.assertEqual(report["nccl"]["topo_files_readable"], ["/etc/nccl/site-fabric.xml"])
            evidence = report["nccl"]["topo_file_evidence"]["/etc/nccl/site-fabric.xml"]
            self.assertEqual(evidence["size"], len(body))
            self.assertEqual(evidence["sha256"], hashlib.sha256(body.encode()).hexdigest())
            self.assertIs(evidence["xml_ok"], True)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_bare_metal(root)
            (root / "var/run/nvidia-topologyd").mkdir(parents=True)
            report = collect(root, env={"NCCL_TOPO_FILE": "/etc/nccl/removed-last-week.xml"})
            self.assertEqual(report["nccl"]["topo_file_declared"], "/etc/nccl/removed-last-week.xml")
            self.assertEqual(report["nccl"]["topo_files_readable"], [])
            self.assertEqual(self._summarize([report])["status"], "not_applicable")

    def test_shadowed_and_per_node_digest_matching(self) -> None:
        env = {"NCCL_TOPO_FILE": "/etc/nccl/topo.xml"}
        with tempfile.TemporaryDirectory() as tmp_a, tempfile.TemporaryDirectory() as tmp_b:
            root_a, root_b = Path(tmp_a), Path(tmp_b)
            write(root_a / "etc/nccl/topo.xml", '<system version="1"><cpu numaid="0"/></system>\n')
            write_bare_metal(root_a)
            write_bare_metal(root_b)
            report_a = collect(root_a, env=env)
            report_b_empty = collect(root_b, env=env)

            shadowed_single = self._summarize([report_a], {
                "topo_file_env": "/etc/nccl/topo.xml",
                "topo_files_readable": ["/etc/nccl/topo.xml"],
                "topo_file_evidence": {"/etc/nccl/topo.xml": {"size": 64, "sha256": "0" * 64, "xml": "ok"}},
            })
            self.assertEqual(shadowed_single["status"], "fail")
            self.assertNotEqual(shadowed_single["host_topo_file_evidence"]["/etc/nccl/topo.xml"]["sha256"], "0" * 64)

            withdrawn = self._summarize([report_a, report_b_empty], {
                "topo_file_env": "/etc/nccl/topo.xml",
                "topo_files_readable": ["/etc/nccl/topo.xml"],
                "topo_file_evidence": {"/etc/nccl/topo.xml": {"size": 64, "sha256": "0" * 64, "xml": "ok"}},
            })
            self.assertEqual(withdrawn["status"], "pass")

            write(root_b / "etc/nccl/topo.xml", '<system version="1"><cpu numaid="1"/></system>\n')
            report_b = collect(root_b, env=env)
            digests = [r["nccl"]["topo_file_evidence"]["/etc/nccl/topo.xml"]["sha256"] for r in (report_a, report_b)]
            self.assertNotEqual(digests[0], digests[1])

            per_node = self._summarize([report_a, report_b], {
                "topo_file_env": "/etc/nccl/topo.xml",
                "topo_files_readable": ["/etc/nccl/topo.xml"],
                "topo_file_evidence": {"/etc/nccl/topo.xml": {"size": 46, "sha256": digests[0], "xml": "ok"}},
            })
            self.assertEqual((per_node["status"], per_node["failures"]), ("pass", []))
            self.assertEqual(sorted(per_node["host_topo_file_digests"]), sorted(digests))

            shadowed_multi = self._summarize([report_a, report_b], {
                "topo_file_env": "/etc/nccl/topo.xml",
                "topo_files_readable": ["/etc/nccl/topo.xml"],
                "topo_file_evidence": {"/etc/nccl/topo.xml": {"size": 64, "sha256": "0" * 64, "xml": "ok"}},
            })
            self.assertEqual(shadowed_multi["status"], "fail")

    def test_an_empty_or_unparseable_file_in_the_container_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            report = self._host_with_topo_file(Path(tmp), {"NCCL_TOPO_FILE": "/etc/nccl/topo.xml"})
            for evidence, label in (({"size": 0, "xml": "bad"}, "empty"), ({"size": 120, "xml": "bad"}, "not XML")):
                with self.subTest(case=label):
                    result = self._summarize([report], {
                        "topo_file_env": "/etc/nccl/topo.xml",
                        "topo_files_readable": ["/etc/nccl/topo.xml"],
                        "topo_file_evidence": {"/etc/nccl/topo.xml": evidence},
                    })
                    self.assertEqual(result["status"], "fail")

    def test_container_topology_resolution_matrix(self) -> None:
        topo = "/etc/nccl/topo.xml"
        default_topo = platform_config.NCCL_DEFAULT_TOPO_FILE
        cases = (
            ("dropped_job_env", {"NCCL_TOPO_FILE": topo}, None, {"topo_file_conf": topo, "topo_files_readable": [topo]}, "fail", None, None),
            ("resolved_from_env", {"NCCL_TOPO_FILE": topo}, None, {"topo_file_env": topo, "topo_files_readable": [topo]}, "pass", None, None),
            ("resolved_from_conf", {}, f"NCCL_TOPO_FILE={topo}\n", {"topo_file_conf": topo, "topo_files_readable": [topo]}, "pass", platform_config.TOPO_SOURCE_CONF, topo),
            ("conf_not_mounted", {"NCCL_TOPO_FILE": topo}, None, {"topo_file_conf": topo, "topo_files_readable": []}, "fail", platform_config.TOPO_SOURCE_CONF, topo),
            ("env_not_mounted", {"NCCL_TOPO_FILE": topo}, None, {"topo_file_env": topo, "topo_files_readable": []}, "fail", platform_config.TOPO_SOURCE_ENV, topo),
            ("env_not_propagated", {"NCCL_TOPO_FILE": topo}, None, {"topo_files_readable": []}, "fail", "", ""),
            ("default_path", {}, None, {"topo_file_conf": "", "topo_files_readable": [default_topo]}, "pass", platform_config.TOPO_SOURCE_DEFAULT, default_topo),
            ("unmatched_readable_only", {"NCCL_TOPO_FILE": topo}, None, {"topo_file_conf": "", "topo_files_readable": [f"{topo}.bak"]}, "fail", None, None),
        )
        for label, host_env, nccl_conf, container, status, source, resolved in cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                if nccl_conf is not None:
                    write(root / "etc/nccl.conf", nccl_conf)
                report = self._host_with_topo_file(root, host_env)
                if label == "resolved_from_env":
                    self.assertEqual(report["nccl"]["topo_files_readable"], [topo])
                if label == "resolved_from_conf":
                    self.assertEqual(report["nccl"]["topo_file_env"], "")
                result = self._summarize([report], container)
                self.assertEqual(result["status"], status)
                if label == "dropped_job_env":
                    self.assertEqual(result["host_topo_file_env"], topo)
                if source is not None:
                    self.assertEqual(result["container_topo_file_source"], source)
                    self.assertEqual(result["container_topo_file"], resolved)

    def test_missing_vantage_is_unknown_not_fail(self) -> None:
        no_hosts = platform_config.summarize_nccl_topo_file(
            reports=[],
            container={"available": False, "reason": "no host was checked"},
            errors=["all node check pods failed"],
        )
        self.assertEqual(no_hosts["status"], "unknown")

        with tempfile.TemporaryDirectory() as tmp:
            report = self._host_with_topo_file(Path(tmp), {"NCCL_TOPO_FILE": "/etc/nccl/topo.xml"})
            reason = "no container launcher vantage on the k8s harness"
            result = platform_config.summarize_nccl_topo_file(
                reports=[report], container={"available": False, "reason": reason}, errors=[]
            )
            self.assertEqual(result["status"], "unknown")
            self.assertIn(reason, result["message"])

    def test_topo_file_declared_in_nccl_conf_and_enroot_mount_hook_are_read(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write(root / "etc/nccl.conf", "# site defaults\nNCCL_TOPO_FILE=/etc/nccl/topo.xml\n")
            write(root / "etc/nccl/topo.xml", '<system version="1"/>\n')
            write(root / "etc/enroot/mounts.d/10-nccl.fstab", "/etc/nccl/topo.xml /etc/nccl/topo.xml none bind\n")
            write_bare_metal(root)
            report = collect(root)
            self.assertEqual(report["nccl"]["topo_file_declared"], "/etc/nccl/topo.xml")
            self.assertTrue(report["nccl"]["declared_topo_file_readable"])
            self.assertEqual(report["nccl"]["enroot"]["files_mentioning_topology"], ["/etc/enroot/mounts.d/10-nccl.fstab"])

    def test_unreadable_enroot_and_stat_errors_degrade_gracefully(self) -> None:
        for method, err in (("rglob", OSError(errno.EIO, "Input/output error")), ("is_file", OSError(errno.ESTALE, "Stale file handle"))):
            with self.subTest(enroot_error=method), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                write_bare_metal(root)
                write(root / "etc/enroot/mounts.d/10-nccl.fstab", "/etc/nccl/topo.xml /etc/nccl/topo.xml none bind\n")
                write(root / "etc/nccl/topo.xml", "<system></system>\n")
                with mock.patch.object(Path, method, side_effect=err):
                    report = collect(root, env={"NCCL_TOPO_FILE": "/etc/nccl/topo.xml"})
                self.assertEqual(report["nccl"]["enroot"]["present_paths"], ["/etc/enroot/mounts.d"])
                self.assertEqual(sorted(report["summaries"]), ["arm_smmu_virtualization", "vm_iommu"])
                if method == "rglob":
                    self.assertEqual(report["nccl"]["enroot"]["files_mentioning_topology"], [])
                    self.assertEqual(report["nccl"]["topo_file_declared"], "/etc/nccl/topo.xml")
                    self.assertTrue(report["nccl"]["declared_topo_file_readable"])

        for method, err, write_topo, expected_unreachable in (
            ("is_file", OSError(errno.ESTALE, "Stale file handle"), True, "/etc/nccl/topo.xml"),
            ("is_dir", OSError(errno.EACCES, "Permission denied"), False, platform_config.NCCL_DEFAULT_TOPO_FILE),
        ):
            with self.subTest(topo_stat_error=method), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                write_bare_metal(root)
                if write_topo:
                    write(root / "etc/nccl/topo.xml", '<system version="1"/>\n')
                with mock.patch.object(Path, method, side_effect=err):
                    if method == "is_file":
                        self.assertEqual(platform_config.glob_topo_files(root), ["/etc/nccl/topo.xml"])
                    report = collect(root)
                self.assertEqual(sorted(report["summaries"]), ["arm_smmu_virtualization", "vm_iommu"])
                self.assertIn(expected_unreachable, report["nccl"]["topo_candidates_unreachable"])
                self.assertEqual(self._summarize([report])["status"], "unknown")

class ContainerCheckTests(unittest.TestCase):
    @staticmethod
    def _run_script(candidates: list[str], *, env: dict[str, str] | None = None, conf_path: str | None = None) -> dict:
        kwargs = {"conf_path": conf_path} if conf_path is not None else {}
        script = platform_config.container_check_script(candidates, **kwargs)
        proc = subprocess.run(
            ["/bin/sh", "-c", script],
            stdout=subprocess.PIPE,
            text=True,
            env={"PATH": "/usr/bin:/bin", **(env or {})},
            check=True,
        )
        return platform_config.parse_container_check(proc.stdout)

    def test_check_script_reports_readable_and_missing_mounts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            topo = Path(tmp) / "topo.xml"
            topo.write_text('<system version="1"/>\n')
            parsed = self._run_script([str(topo)], env={"NCCL_TOPO_FILE": str(topo)})
            self.assertTrue(parsed["completed"])
            self.assertEqual(parsed["topo_file_env"], str(topo))
            self.assertEqual(parsed["topo_files_readable"], [str(topo)])

        missing = self._run_script(["/etc/nccl/topo.xml"], env={"NCCL_TOPO_FILE": "/etc/nccl/topo.xml"})
        self.assertTrue(missing["completed"])
        self.assertEqual(missing["topo_file_env"], "/etc/nccl/topo.xml")
        self.assertEqual(missing["topo_files_readable"], [])

        self.assertTrue(self._run_script([])["completed"])

    def test_check_script_reads_nccl_conf_and_agrees_with_python(self) -> None:
        for conf_body, label in (
            ("NCCL_TOPO_FILE={path}\n", "plain"),
            ('NCCL_TOPO_FILE="{path}"\n', "double quoted"),
            ("NCCL_TOPO_FILE = {path}   # site topology\n", "spaced and commented"),
            ('NCCL_TOPO_FILE = "{path}"  # site topology\n', "quoted spaced commented"),
            ("NCCL_DEBUG=INFO\nNCCL_TOPO_FILE={path}\n", "after another key"),
        ):
            with self.subTest(conf=label), tempfile.TemporaryDirectory() as tmp:
                topo = Path(tmp) / "topo.xml"
                topo.write_text('<system version="1"/>\n')
                body = conf_body.format(path=topo)
                conf = Path(tmp) / "nccl.conf"
                conf.write_text(body)
                parsed = self._run_script([], conf_path=str(conf))
                self.assertEqual(parsed["topo_file_env"], "")
                self.assertEqual(parsed["topo_file_conf"], str(topo))
                self.assertEqual(parsed["topo_files_readable"], [str(topo)])
                self.assertEqual(parsed["topo_file_conf"], platform_config.parse_nccl_conf(body)["NCCL_TOPO_FILE"])

    def test_shell_and_host_reader_agree_on_xml_size_and_digest(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            good = Path(tmp) / "topo.xml"
            good.write_text('<system version="1"><cpu numaid="0"/></system>\n')
            parsed = self._run_script([str(good)], env={"NCCL_DEBUG": "INFO"})
            seen = parsed["topo_file_evidence"][str(good)]
            host = platform_config.describe_topo_file(good)
            self.assertEqual((seen["size"], seen["xml"]), (host["size"], "ok"))
            if "sha256" in seen:
                self.assertEqual(seen["sha256"], host["sha256"])
            self.assertEqual(parsed["nccl_env"]["NCCL_DEBUG"], "INFO")

            bad = Path(tmp) / "bad.xml"
            bad.write_text("this is not xml\n")
            parsed_bad = self._run_script([str(bad)])
            self.assertEqual(parsed_bad["topo_file_evidence"][str(bad)]["xml"], "bad")
            self.assertIs(platform_config.describe_topo_file(bad)["xml_ok"], False)

    def test_a_launch_that_never_ran_is_no_vantage_not_a_missing_mount(self) -> None:
        def runner(command, **kwargs):
            raise OSError(errno.EAGAIN, "Resource temporarily unavailable")

        result = platform_config.run_container_check(
            harness="slurm", env={"SLURM_JOB_ID": "42"}, candidates=["/etc/nccl/topo.xml"], runner=runner
        )
        self.assertIs(result["available"], False)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write(root / "etc/nccl/topo.xml", '<system version="1"/>\n')
            write_bare_metal(root)
            summary = platform_config.summarize_nccl_topo_file(reports=[collect(root)], container=result, errors=[])
            self.assertEqual(summary["status"], "unknown")

    def test_candidate_with_shell_metacharacters_is_dropped(self) -> None:
        script = platform_config.container_check_script(["/etc/nccl/topo.xml", "/tmp/'; touch /tmp/pwned; '"])
        self.assertNotIn("pwned", script)
        subprocess.run(["/bin/sh", "-n", "-c", script], check=True)

    def test_container_check_skip_and_disable_paths(self) -> None:
        for harness, env, reason_code in (
            ("k8s", {}, "no_launcher_on_harness"),
            ("k8s", {"CLUSTERMAX_AUDIT_NCCL_CONTAINER_CHECK": "0"}, "no_launcher_on_harness"),
            ("standalone", {"CLUSTERMAX_AUDIT_NCCL_CONTAINER_CHECK": "0"}, "no_launcher_on_harness"),
            ("slurm", {"CLUSTERMAX_AUDIT_NCCL_CONTAINER_CHECK": "0", "SLURM_JOB_ID": "1"}, "check_disabled"),
        ):
            with self.subTest(harness=harness, env=env):
                result = platform_config.run_container_check(
                    harness=harness, env=env, candidates=["/etc/nccl/topo.xml"], runner=_never_run
                )
                self.assertFalse(result["available"])
                self.assertEqual(result["reason_code"], reason_code)
                if harness == "k8s" and not env:
                    self.assertEqual(result["harness"], "k8s")

    def test_container_check_uses_pyxis_and_handles_incomplete_worker_output(self) -> None:
        seen: dict[str, list[str]] = {}

        def ok_runner(command, **kwargs):
            seen["command"] = command
            return subprocess.CompletedProcess(
                command, 0, stdout="topo_file_env=/etc/nccl/topo.xml\nreadable=/etc/nccl/topo.xml\ncheck=done\n", stderr=""
            )

        ok = platform_config.run_container_check(
            harness="slurm",
            env={"SLURM_JOB_ID": "42", "CLUSTERMAX_PYXIS_CHECK_IMAGE": "nvcr.io#nvidia/pytorch:26.04-py3"},
            candidates=["/etc/nccl/topo.xml"],
            runner=ok_runner,
        )
        self.assertTrue(ok["available"])
        self.assertEqual(ok["topo_files_readable"], ["/etc/nccl/topo.xml"])
        self.assertIn("--container-image=nvcr.io#nvidia/pytorch:26.04-py3", seen["command"])

        fail = platform_config.run_container_check(
            harness="slurm",
            env={"SLURM_JOB_ID": "42"},
            candidates=["/etc/nccl/topo.xml"],
            runner=lambda command, **kwargs: subprocess.CompletedProcess(command, 1, stdout="", stderr="pyxis: image import failed\n"),
        )
        self.assertFalse(fail["available"])
        self.assertIn("image import failed", fail["stderr"])

class NcclIbQpsTests(unittest.TestCase):
    def _host(self, root: Path, env: dict[str, str], *, rdma: bool = True) -> dict:
        write_bare_metal(root)
        if rdma:
            for device in ("mlx5_0", "mlx5_1"):
                write(root / f"sys/class/infiniband/{device}/ports/1/link_layer", "InfiniBand\n")
        return collect(root, env=env)

    def _qps(
        self,
        reports: list[dict],
        *,
        node_count: int,
        node_count_scope: str = "cluster",
        fabric_tiers: int = 0,
        clos_node_threshold: int = platform_config.DEFAULT_CLOS_NODE_THRESHOLD,
    ) -> dict:
        return platform_config.summarize_nccl_ib_qps(
            reports=reports,
            node_count=node_count,
            node_count_scope=node_count_scope,
            fabric_tiers=fabric_tiers,
            clos_node_threshold=clos_node_threshold,
            errors=[],
        )

    def test_default_qps_fabric_shape_and_threshold_matrix(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            report = self._host(Path(tmp), {})
        self.assertEqual(report["nccl"]["qps_per_connection"], 1)
        self.assertEqual(report["nccl"]["rdma"]["fabric"], "InfiniBand")

        cases = (
            ("multi_tier_topology", dict(node_count=128, fabric_tiers=3), "warning", True, "topology (3 tiers)"),
            ("single_tier_topology", dict(node_count=128, fabric_tiers=1), "not_applicable", False, "topology (single tier)"),
            ("below_node_threshold", dict(node_count=8, fabric_tiers=0), "not_applicable", False, "node count (8 <= 64)"),
            ("above_node_threshold", dict(node_count=128, fabric_tiers=0), "warning", True, "node count (128 > 64)"),
            ("custom_threshold_above", dict(node_count=40, clos_node_threshold=32), "warning", True, None),
            ("custom_threshold_below", dict(node_count=40, clos_node_threshold=64), "not_applicable", False, None),
            ("unknown_size_and_tiers", dict(node_count=0, fabric_tiers=0), "unknown", None, None),
            ("small_allocation_unknown_tiers", dict(node_count=2, node_count_scope="allocation", fabric_tiers=0), "unknown", False, None),
            ("small_allocation_known_tiers", dict(node_count=2, node_count_scope="allocation", fabric_tiers=3), "warning", True, "topology (3 tiers)"),
        )
        for label, kwargs, status, multi_tier, basis in cases:
            with self.subTest(case=label):
                result = self._qps([report], **kwargs)
                self.assertEqual(result["status"], status)
                self.assertIs(result["multi_tier"], multi_tier)
                if basis is not None:
                    self.assertEqual(result["fabric_shape_basis"], basis)
                if label == "multi_tier_topology":
                    self.assertEqual(result["failures"], [])
                    self.assertEqual(result["warnings"], [result["message"]])
                if label == "above_node_threshold":
                    self.assertEqual(result["clos_node_threshold"], 64)
                if label == "small_allocation_unknown_tiers":
                    self.assertEqual(result["rdma_sysfs_unread_hosts"], 0)
                    self.assertEqual(result["rdma_devices"], ["mlx5_0", "mlx5_1"])
                    self.assertIn("allocation", result["message"])

    def test_tuned_qps_from_env_and_nccl_conf(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            env4 = self._host(root / "env4", {"NCCL_IB_QPS_PER_CONNECTION": "4"})
            self.assertEqual((env4["nccl"]["qps_per_connection"], env4["nccl"]["qps_source"]), (4, "environment"))
            self.assertEqual(self._qps([env4], node_count=128, fabric_tiers=3)["status"], "pass")

            env2 = self._host(root / "env2", {"NCCL_IB_QPS_PER_CONNECTION": "2"})
            env1 = self._host(root / "env1", {"NCCL_IB_QPS_PER_CONNECTION": "1"})
            self.assertEqual(self._qps([env2], node_count=128, fabric_tiers=2)["status"], "pass")
            self.assertEqual(self._qps([env1], node_count=128, fabric_tiers=2)["status"], "warning")

            write(root / "conf4/etc/nccl.conf", "NCCL_IB_QPS_PER_CONNECTION=4\n")
            conf4 = self._host(root / "conf4", {})
            self.assertEqual((conf4["nccl"]["qps_per_connection"], conf4["nccl"]["qps_source"]), (4, "nccl.conf"))

    def test_rdma_sysfs_absence_and_unread_host_verdicts(self) -> None:
        self.assertEqual(self._qps([], node_count=128, fabric_tiers=2)["status"], "unknown")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            no_rdma = self._host(root / "no-rdma", {}, rdma=False)
            self.assertIs(no_rdma["nccl"]["rdma"]["sysfs_read"], True)
            self.assertEqual(self._qps([no_rdma], node_count=128, fabric_tiers=2)["status"], "not_applicable")

            unread_root = collect(root / "unread", env={}, hostname="node-1")
            self.assertIs(unread_root["nccl"]["rdma"]["sysfs_read"], False)
            self.assertEqual(self._qps([unread_root], node_count=128, fabric_tiers=2)["status"], "unknown")

            mixed = self._qps([no_rdma, unread_root], node_count=128, fabric_tiers=2)
            self.assertEqual((mixed["status"], mixed["rdma_sysfs_unread_hosts"]), ("unknown", 1))

            bad_class_root = root / "bad-class"
            write_bare_metal(bad_class_root)
            write(bad_class_root / "sys/class/infiniband", "")
            self.assertTrue(platform_config.sysfs_class_readable(bad_class_root))
            bad_class_report = collect(bad_class_root, env={})
            self.assertIs(bad_class_report["nccl"]["rdma"]["sysfs_read"], False)
            bad_class_res = self._qps([bad_class_report], node_count=128, fabric_tiers=2)
            self.assertEqual((bad_class_res["status"], bad_class_res["rdma_sysfs_unread_hosts"]), ("unknown", 1))


class SlurmFabricScaleTests(unittest.TestCase):
    SINFO = (
        "node001      gpu:h100:8(S:0-1)\n"
        "node002      gpu:h100:8(S:0-1)\n"
        "node001      gpu:h100:8(S:0-1)\n"
        "login01      (null)\n"
        "storage01    (null)\n"
        "\n"
    )

    def _count(self, stdout: str, *, returncode: int = 0) -> tuple[int, list[str]]:
        proc = subprocess.CompletedProcess(args=["sinfo"], returncode=returncode, stdout=stdout, stderr="")
        with mock.patch.object(platform_config, "run_command", return_value=proc) as runner:
            result = platform_config.slurm_cluster_node_count()
        self.assertIn("%G", " ".join(runner.call_args.args[0]))
        return result

    def test_cpu_nodes_do_not_inflate_the_fabric(self) -> None:
        names, total = platform_config.parse_sinfo_gpu_nodes(self.SINFO)
        self.assertEqual((names, total), (["node001", "node002"], 4))
        self.assertEqual(self._count(self.SINFO), (2, []))

    def test_gres_entries_are_matched_by_resource_name(self) -> None:
        for gres, expected in (
            ("gpu:8", True),
            ("gpu:h100:8(S:0-1)", True),
            ("shard:h100:16,gpu:h100:8", True),
            ("(null)", False),
            ("", False),
            ("shard:h100:16", False),
            ("gpushard:8", False),
            ("shard:gpu-h100:16", False),
        ):
            with self.subTest(gres=gres):
                self.assertIs(platform_config.gres_names_gpu(gres), expected)

    def test_no_gres_and_failed_sinfo_report_zero_count(self) -> None:
        count, errors = self._count("login01      (null)\nnode001      (null)\n")
        self.assertEqual((count, len(errors)), (0, 1))
        for token in ("gres", "2 node", "not known"):
            self.assertIn(token, errors[0])

        count, errors = self._count("", returncode=1)
        self.assertEqual(count, 0)
        self.assertIn("not known", errors[0])


class LocalFallbackVantageTests(unittest.TestCase):
    def _local_report(self, root: Path) -> dict:
        write_bare_metal(root)
        report = collect(root)
        report["check_scope"] = "local"
        return report

    def test_local_stand_in_vs_fabric_read_for_topo_and_qps(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            local = self._local_report(root / "local")
            write_bare_metal(root / "remote")
            remote = collect(root / "remote")
            self.assertNotIn("check_scope", remote)
            self.assertFalse(platform_config.vantage_is_local_only([local, remote]))
            self.assertTrue(platform_config.vantage_is_local_only([local]))
            self.assertFalse(platform_config.vantage_is_local_only([]))

            for report, expected in ((local, "unknown"), (remote, "not_applicable")):
                topo = platform_config.summarize_nccl_topo_file(
                    reports=[report],
                    container={"available": True, "topo_file_env": "", "topo_files_readable": [], "completed": True},
                    errors=[],
                )
                qps = platform_config.summarize_nccl_ib_qps(
                    reports=[report],
                    node_count_scope="cluster",
                    node_count=512,
                    fabric_tiers=3,
                    clos_node_threshold=platform_config.DEFAULT_CLOS_NODE_THRESHOLD,
                    errors=[],
                )
                self.assertEqual((topo["status"], qps["status"]), (expected, expected))
                if expected == "unknown":
                    self.assertIn("no GPU host was checked", topo["message"])
                    self.assertIn("no GPU host was checked", qps["message"])

    def test_missing_slurm_workers_never_substitute_local_reads(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_bare_metal(root)
            base = collect(root)

            with mock.patch.object(platform_config, "collect_host", lambda **kwargs: dict(base)):
                with mock.patch.dict(os.environ, {}, clear=True):
                    self.assertEqual(platform_config.run_slurm_check("slurm")[0], [])

                with mock.patch.dict(os.environ, {"SLURM_JOB_ID": "1", "SLURM_NNODES": "2"}, clear=True):
                    with mock.patch.object(platform_config, "run_command", side_effect=OSError("no srun")):
                        self.assertEqual(platform_config.run_slurm_check("slurm")[0], [])
                    empty = subprocess.CompletedProcess(args=["srun"], returncode=0, stdout="", stderr="")
                    with mock.patch.object(platform_config, "run_command", return_value=empty):
                        self.assertEqual(platform_config.run_slurm_check("slurm")[0], [])

    def test_kubernetes_with_no_gpu_node_grades_unknown(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_bare_metal(root)
            base = collect(root)

            with mock.patch.object(platform_config, "collect_host", lambda **kwargs: dict(base)), \
                    mock.patch.object(platform_config, "k8s_gpu_node_list", return_value=([], ["no nodes"])), \
                    mock.patch.dict(os.environ, {}, clear=True):
                payload = platform_config.run_default_check("k8s")
            for key in ("vm_iommu", "arm_smmu_virtualization", "nccl_ib_qps"):
                with self.subTest(key=key):
                    self.assertEqual(payload[key]["status"], "unknown")
            self.assertNotIn("nccl_topo_file", payload)

    def test_stand_in_cannot_clear_platform_rows_but_keeps_warnings(self) -> None:
        container = {"available": False, "reason_code": "no_allocation"}
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_bare_metal(root)
            write(root / "proc/cmdline", "ro iommu=pt\n")
            write_pci_device(root, "0000:07:00.0", vendor="0x10de", pci_class="0x030200", group="12")
            clean = collect(root)
            clean["check_scope"] = "local"
            self.assertEqual(
                [clean["summaries"][k]["status"] for k in ("vm_iommu", "arm_smmu_virtualization")],
                ["pass", "not_applicable"],
            )
            payload = platform_config.build_payload(reports=[clean], errors=[], container=container, node_count=0)
            for key in ("vm_iommu", "arm_smmu_virtualization"):
                self.assertEqual(payload[key]["status"], "unknown")
                self.assertIn("stand-in", payload[key]["message"])

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_vm_guest(root)
            write(root / "proc/cmdline", "ro intel_iommu=on\n")
            (root / "sys/class/iommu/dmar0").mkdir(parents=True)
            write_pci_device(root, "0000:07:00.0", vendor="0x10de", pci_class="0x030200", group="12")
            bad = collect(root)
            bad["check_scope"] = "local"
            payload = platform_config.build_payload(reports=[bad], errors=[], container=container, node_count=0)
            self.assertEqual(payload["vm_iommu"]["status"], "warning")


class FabricTierCountTests(unittest.TestCase):
    def test_count_fabric_tiers_formats(self) -> None:
        cases = (
            ("two_levels", "SwitchName=leaf1 Level=0 Nodes=node[001-016]\nSwitchName=leaf2 Level=0 Nodes=node[017-032]\nSwitchName=spine1 Level=1 Switches=leaf[1-2]\n", 2),
            ("three_levels", "SwitchName=leaf1 Level=0 Nodes=node[001-016]\nSwitchName=spine1 Level=1 Switches=leaf[1-8]\nSwitchName=core1 Level=2 Switches=spine[1-4]\n", 3),
            ("child_switches", "SwitchName=leaf1 Nodes=node[001-016]\nSwitchName=spine1 Switches=leaf[1-8]\n", 2),
            ("comments_ignored", "# Example: SwitchName=spine Switches=leaf[0-15]\nSwitchName=leaf0 Nodes=node[001-016] # Level=7\n", 1),
            ("lone_switch", "SwitchName=leaf1 Nodes=node[001-016]\n", 1),
            ("repeated_blocks", "BlockName=b1 Nodes=node[001-018]\nBlockName=b2 Nodes=node[019-036]\n", 2),
            ("single_block", "BlockName=b1 Nodes=node[001-018]\n", 1),
            ("yaml_children", "switches:\n  - switch: spine1\n    children: leaf[1-8]\n  - switch: leaf1\n    nodes: node[001-016]\n", 2),
            ("empty", "", 0),
            ("whitespace", "   \n", 0),
            ("no_plugin", "there is no topology plugin configured\n", 0),
        )
        for label, text, expected in cases:
            with self.subTest(case=label):
                self.assertEqual(platform_config.count_fabric_tiers(text), expected)


class SlurmFabricTiersTests(unittest.TestCase):
    def test_slurm_fabric_tiers_fallback_and_errors(self) -> None:
        def run(proc_or_exc, files: dict[str, str]):
            patch_kw = {"side_effect": proc_or_exc} if isinstance(proc_or_exc, Exception) else {"return_value": proc_or_exc}
            with mock.patch.object(platform_config, "run_command", **patch_kw), \
                    mock.patch.object(platform_config, "read_text", side_effect=lambda p: files.get(str(p), "")):
                return platform_config.slurm_fabric_tiers()

        ok = subprocess.CompletedProcess(
            args=["scontrol"], returncode=0,
            stdout="SwitchName=leaf1 Level=0 Nodes=n[1-16]\nSwitchName=spine1 Level=1 Switches=leaf1\n", stderr=""
        )
        self.assertEqual(run(ok, {}), (2, []))

        failed = subprocess.CompletedProcess(args=["scontrol"], returncode=1, stdout="", stderr="no topology")
        files = {"/etc/slurm/topology.conf": "SwitchName=leaf1 Nodes=n[1-16]\nSwitchName=spine1 Switches=leaf1\n"}
        self.assertEqual(run(failed, files), (2, []))

        tiers, errors = run(failed, {})
        self.assertEqual(tiers, 0)
        self.assertIn("not known", errors[0])

        tiers, errors = run(FileNotFoundError("srun"), {})
        self.assertEqual((tiers, len(errors)), (0, 1))


class FabricShapeTests(unittest.TestCase):
    def test_the_threshold_is_exclusive_at_its_own_value(self) -> None:
        self.assertIs(platform_config.classify_fabric_shape(fabric_tiers=0, node_count=64, clos_node_threshold=64)[0], False)
        self.assertIs(platform_config.classify_fabric_shape(fabric_tiers=0, node_count=65, clos_node_threshold=64)[0], True)


class NoPyxisClassificationTests(unittest.TestCase):
    def test_no_pyxis_stderr_classification(self) -> None:
        cases = (
            ("srun: unrecognized option '--container-image'\n", "no_pyxis"),
            ("srun: unrecognized option '--container-image=nvcr.io#nvidia/pytorch:26.04-py3'\n", "no_pyxis"),
            ("srun: invalid option -- 'container-image'\n", "no_pyxis"),
            ("slurmstepd: error: pyxis: container start failed with --container-image=docker://alpine:3\n", "check_incomplete"),
            ("slurmstepd: error: pyxis: couldn't start container\nsrun: error: task 0 exited with code 1\n", "check_incomplete"),
            ("enroot: failed to import image\n", "check_incomplete"),
            ("srun: error: spank: pyxis.so: Plugin failed to load\nsrun: unrecognized option '--container-image=docker://alpine:3'\n", "check_incomplete"),
            ("srun: unrecognized option '--overlap'\n", "check_incomplete"),
            ("srun: error: Unable to create step for job 42: Requested node configuration is not available\nsrun: launching with --container-image=docker://alpine:3\n", "check_incomplete"),
            ("", "check_incomplete"),
        )
        for stderr, expected in cases:
            with self.subTest(stderr=stderr):
                result = platform_config.run_container_check(
                    harness="slurm",
                    env={"SLURM_JOB_ID": "42"},
                    candidates=["/etc/nccl/topo.xml"],
                    runner=lambda command, _s=stderr, **kw: subprocess.CompletedProcess(command, 1, stdout="", stderr=_s),
                )
                self.assertIs(result["available"], False)
                self.assertEqual(result["reason_code"], expected)

        multiline = "srun: unrecognized option '--overlap'\nsrun: using --container-image=docker://alpine:3\n"
        self.assertIs(platform_config.stderr_says_no_pyxis(multiline), False)


class CheckImageTests(unittest.TestCase):
    def test_check_container_image_precedence(self) -> None:
        cases = (
            ({"CLUSTERMAX_CONTAINER_IMAGE": "nvcr.io#nvidia/pytorch:25.01-py3"}, "nvcr.io#nvidia/pytorch:25.01-py3"),
            ({"CLUSTERMAX_CONTAINER_IMAGE": "nvcr.io#nvidia/pytorch:25.01-py3", "CLUSTERMAX_PYXIS_CHECK_IMAGE": "docker://alpine:3"}, "docker://alpine:3"),
            ({"CLUSTERMAX_PYXIS_CHECK_IMAGE": "  ", "CLUSTERMAX_CONTAINER_IMAGE": "docker://alpine:3"}, "docker://alpine:3"),
            ({}, platform_config.PINNED_CHECK_IMAGE),
        )
        for env, expected in cases:
            with self.subTest(env=env):
                self.assertEqual(platform_config.check_container_image(env), expected)

    def test_the_launcher_runs_the_resolved_image_and_adds_no_mount(self) -> None:
        calls: list[list[str]] = []

        def record(command, timeout=None):
            calls.append(command)
            return subprocess.CompletedProcess(args=command, returncode=0, stdout="{}", stderr="")

        platform_config.run_container_check(
            harness="slurm",
            env={"SLURM_JOB_ID": "1", "CLUSTERMAX_CONTAINER_IMAGE": "docker://alpine:3"},
            candidates=["/etc/nccl/topo.xml"],
            runner=record,
        )
        argv = calls[0]
        self.assertIn("--container-image=docker://alpine:3", argv)
        self.assertFalse([arg for arg in argv if arg.startswith(("--container-mounts", "--mount"))])


class HarnessSkipPathTests(unittest.TestCase):
    def test_standalone_omits_scheduler_checks_and_container_launch(self) -> None:
        calls: list[dict] = []
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_bare_metal(root)
            write(root / "sys/class/infiniband/mlx5_0/node_type", "1: CA\n")
            write(root / "etc/nccl/topo.xml", '<system version="1"/>\n')
            with mock.patch.object(platform_config, "collect_host", return_value=collect(root)), \
                    mock.patch.object(platform_config, "run_container_check", side_effect=lambda **kw: calls.append(kw)), \
                    mock.patch.dict(os.environ, {}, clear=True):
                payload = platform_config.run_default_check("standalone")
            self.assertEqual(calls, [])
            self.assertNotIn("nccl_ib_qps", payload)
            self.assertNotIn("nccl_topo_file", payload)

    def test_standalone_collection_does_not_read_scale_out_configuration(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_vm_guest(root)
            write(root / "proc/cmdline", "ro intel_iommu=on\n")
            (root / "sys/class/iommu/dmar0").mkdir(parents=True)
            write_pci_device(root, "0000:07:00.0", vendor="0x10de", pci_class="0x030200", group="12")
            write_pci_device(root, "0000:08:00.0", vendor="0x15b3", pci_class="0x020700", group="13")

            with mock.patch.object(
                platform_config, "collect_nccl",
                side_effect=AssertionError("standalone must not collect NCCL or RDMA configuration"),
            ):
                report = platform_config.collect_host(
                    root=root, harness="standalone", machine="x86_64", env={},
                    hostname="node-0", runner=_never_run, include_scale_out=False,
                )

            self.assertEqual(report["nccl"], {})
            self.assertEqual([device["kind"] for device in report["iommu"]["devices"]], ["gpu"])


class ClosThresholdEnvTests(unittest.TestCase):
    def test_clos_node_threshold_env_parsing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_bare_metal(root)
            base_report = collect(root)
            for value, expected in ((None, 64), ("16", 16), ("0", 64), ("-8", 64), ("not-a-number", 64), ("", 64)):
                with self.subTest(value=value):
                    env = {} if value is None else {"CLUSTERMAX_AUDIT_CLOS_NODE_THRESHOLD": value}
                    with mock.patch.object(platform_config, "k8s_gpu_node_list", return_value=([], [])), \
                            mock.patch.object(platform_config, "collect_host", return_value=base_report), \
                            mock.patch.dict(os.environ, env, clear=True):
                        payload = platform_config.run_default_check("k8s")
                    self.assertEqual(payload["nccl_ib_qps"]["clos_node_threshold"], expected)
            self.assertEqual(platform_config.DEFAULT_CLOS_NODE_THRESHOLD, 64)


class AggregationTests(unittest.TestCase):
    def _summary_report(self, host: str, status: str) -> dict:
        return {"host": host, "summaries": {"vm_iommu": platform_config.summary(status, f"{status} on {host}")}}

    def test_aggregate_check_status_precedence(self) -> None:
        cases = (
            (["pass", "warning"], [], "warning", "node-1", 2),
            (["not_applicable", "pass"], [], "pass", None, 2),
            (["not_applicable", "unknown"], [], "unknown", "node-1", 2),
            ([], ["srun host check failed"], "unknown", None, 0),
        )
        for statuses, errors, expected_status, expected_in_msg, expected_count in cases:
            with self.subTest(statuses=statuses, errors=errors):
                reports = [self._summary_report(f"node-{i}", s) for i, s in enumerate(statuses)]
                result = platform_config.aggregate_check("vm_iommu", reports, errors)
                self.assertEqual(result["status"], expected_status)
                if expected_in_msg:
                    self.assertIn(expected_in_msg, result["message"])
                if expected_count:
                    self.assertEqual(result["hosts_checked"], expected_count)
                if errors:
                    self.assertEqual(result["warnings"], errors)

    def test_the_aggregate_keeps_the_reading_each_host_verdict_came_from(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_vm_guest(root)
            write(root / "proc/cmdline", "root=/dev/vda1 ro intel_iommu=on\n")
            write(root / "sys/class/iommu/dmar0/type", "DMAR\n")
            write_pci_device(root, "0000:07:00.0", vendor="0x10de", pci_class="0x030200", group="12")

            payload = platform_config.build_payload(
                reports=[collect(root, hostname="node-7")],
                errors=[],
                container={"available": False, "reason": "standalone harness"},
                node_count=1,
            )
            iommu = payload["vm_iommu"]
            self.assertEqual(iommu["status"], "warning")
            evidence = iommu["hosts"]["node-7"]["evidence"]
            self.assertEqual(evidence["iommu"]["mode"], "translated")
            self.assertEqual(evidence["iommu"]["cmdline_params"], {"intel_iommu": "on"})
            self.assertEqual(
                [(device["bdf"], device["kind"], device["iommu_group"]) for device in evidence["iommu"]["devices"]],
                [("0000:07:00.0", "gpu", "12")],
            )
            self.assertTrue(evidence["virtualization"]["detected"])


ENTRYPOINTS = {
    "system/vm-iommu-check.py": "vm_iommu",
    "system/arm-smmu-virtualization-check.py": "arm_smmu_virtualization",
    "fabric/nccl-topology-file-check.py": "nccl_topo_file",
    "fabric/nccl-ib-qps-check.py": "nccl_ib_qps",
}

class PlatformCheckEntrypointTests(unittest.TestCase):
    def test_shared_module_loads_fanout_without_an_entrypoint_import(self) -> None:
        script = (
            "import importlib.util\n"
            f"path = {str(CHECK_ROOT / 'platform_config.py')!r}\n"
            "spec = importlib.util.spec_from_file_location('platform_config_isolated', path)\n"
            "module = importlib.util.module_from_spec(spec)\n"
            "spec.loader.exec_module(module)\n"
            "print(module.load_fanout().__file__)\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            run = subprocess.run(
                [sys.executable, "-c", script],
                check=True,
                capture_output=True,
                text=True,
                cwd=tmp,
            )

        self.assertEqual(
            Path(run.stdout.strip()).resolve(),
            (CHECK_ROOT / "_fanout.py").resolve(),
        )

    def test_each_entrypoint_emits_only_its_check(self) -> None:
        payload = {
            key: {"status": "pass", "message": f"{key} passed"}
            for key in ENTRYPOINTS.values()
        }
        with tempfile.TemporaryDirectory() as tmp:
            cache = Path(tmp) / "platform-config.json"
            cache.write_text(
                json.dumps({"harness": "slurm", "payload": payload})
            )
            env = {
                **os.environ,
                "CLUSTERMAX_AUDIT_HARNESS": "slurm",
                platform_config.CACHE_PATH_ENV: str(cache),
            }
            for relative, key in ENTRYPOINTS.items():
                with self.subTest(check=relative):
                    run = subprocess.run(
                        [sys.executable, str(CHECK_ROOT / relative)],
                        check=True,
                        capture_output=True,
                        text=True,
                        env=env,
                    )
                    self.assertEqual(json.loads(run.stdout), {key: payload[key]})

    def test_named_checks_reuse_collection_from_the_audit_cache(self) -> None:
        payload = {
            key: {"status": "pass", "message": f"{key} passed"}
            for key in platform_config.ALL_CHECK_KEYS
        }
        with tempfile.TemporaryDirectory() as tmp:
            cache = Path(tmp) / "platform-config.json"
            with mock.patch.dict(
                os.environ,
                {
                    platform_config.CACHE_PATH_ENV: str(cache),
                    platform_config.REQUESTED_CHECKS_ENV: ",".join(payload),
                },
                clear=False,
            ), mock.patch.object(
                platform_config,
                "run_default_check",
                return_value=payload,
            ) as collect:
                first = platform_config.run_named_check("vm_iommu", "slurm")
                second = platform_config.run_named_check("nccl_ib_qps", "slurm")

        self.assertEqual(first, {"vm_iommu": payload["vm_iommu"]})
        self.assertEqual(second, {"nccl_ib_qps": payload["nccl_ib_qps"]})
        collect.assert_called_once_with("slurm", set(payload))

    def test_hardware_check_omits_scale_out_collection(self) -> None:
        report = {
            "host": "node-0",
            "summaries": {
                "vm_iommu": {
                    "status": "pass",
                    "message": "IOMMU uses passthrough",
                },
                "arm_smmu_virtualization": {
                    "status": "not_applicable",
                    "message": "the host is not an Arm guest",
                },
            },
            "nccl": {},
        }
        payload = {
            "vm_iommu": report["summaries"]["vm_iommu"],
            "arm_smmu_virtualization": report["summaries"][
                "arm_smmu_virtualization"
            ],
            "nccl_topo_file": {"status": "not_applicable", "message": "none"},
            "nccl_ib_qps": {"status": "not_applicable", "message": "none"},
        }
        with mock.patch.object(
            platform_config,
            "run_slurm_check",
            return_value=([report], []),
        ) as collect, mock.patch.object(
            platform_config,
            "slurm_cluster_node_count",
            side_effect=AssertionError("hardware check must not count fabric nodes"),
        ), mock.patch.object(
            platform_config,
            "slurm_fabric_tiers",
            side_effect=AssertionError("hardware check must not inspect fabric tiers"),
        ), mock.patch.object(
            platform_config,
            "run_container_check",
            side_effect=AssertionError("hardware check must not start a container"),
        ), mock.patch.object(
            platform_config,
            "build_payload",
            return_value=payload,
        ):
            result = platform_config.run_default_check("slurm", {"vm_iommu"})

        self.assertEqual(result, {"vm_iommu": payload["vm_iommu"]})
        collect.assert_called_once_with(
            "slurm",
            include_scale_out=False,
            include_rdma_iommu=True,
        )


SLURM_ONE_NODE = {"SLURM_JOB_ID": "1", "SLURM_NNODES": "1"}


def test_a_slurm_host_topology_file_still_starts_the_container_check(tmp_path: Path) -> None:
    write_bare_metal(tmp_path)
    write(tmp_path / "etc/nccl/topo.xml", '<system version="1"/>\n')
    report = collect(tmp_path)
    container = {"available": True, "topo_file_env": "", "topo_files_readable": [], "completed": True}
    with mock.patch.object(platform_config, "run_container_check", return_value=container) as run, \
            mock.patch.object(platform_config, "collect_host", return_value=report), \
            mock.patch.dict(os.environ, SLURM_ONE_NODE, clear=True), \
            mock.patch.object(platform_config, "run_slurm_check", return_value=([report], [])):
        payload = platform_config.run_default_check("slurm")
    run.assert_called_once()
    assert run.call_args.kwargs["candidates"] == ["/etc/nccl/topo.xml", platform_config.NCCL_DEFAULT_TOPO_FILE]
    assert payload["nccl_topo_file"]["container"]["available"] is True


@pytest.mark.parametrize("pci_class", ["0x038000", "0x120000"])
@pytest.mark.parametrize("cmdline,group_type,status", [
    ("amd_iommu=on", "DMA-FQ", "warning"), ("amd_iommu=on", "identity", "pass"), ("iommu=pt", "", "pass"),
])
def test_amd_gpus_get_an_iommu_verdict(
    tmp_path: Path, pci_class: str, cmdline: str, group_type: str, status: str
) -> None:
    write_bare_metal(tmp_path)
    write(tmp_path / "proc/cmdline", f"ro {cmdline}\n")
    (tmp_path / "sys/class/iommu/ivhd0").mkdir(parents=True)
    write_pci_device(tmp_path, "0000:01:00.0", vendor="0x1002", pci_class="0x060400", group=None)
    write_pci_device(tmp_path, "0000:03:00.0", vendor="0x1002", pci_class=pci_class, group="7")
    write(tmp_path / "sys/kernel/iommu_groups/7/type", f"{group_type}\n")
    report = collect(tmp_path, include_rdma_iommu=False)
    assert [device["bdf"] for device in report["iommu"]["devices"]] == ["0000:03:00.0"]
    assert report["summaries"]["vm_iommu"]["status"] == status


# Cloned images can share one kernel hostname.
def test_scheduler_node_name_keeps_each_iommu_verdict(tmp_path: Path) -> None:
    reports = []
    for node, setup, cmdline in (("node-a", write_vm_guest, "intel_iommu=on"), ("node-b", write_bare_metal, "iommu=pt")):
        root = tmp_path / node
        setup(root)
        write(root / "proc/cmdline", f"ro {cmdline}\n")
        write(root / "proc/sys/kernel/hostname", "localhost\n")
        if node == "node-a":
            (root / "sys/class/iommu/dmar0").mkdir(parents=True)
        write_pci_device(root, "0000:07:00.0", vendor="0x10de", pci_class="0x030200", group="12")
        reports.append(collect(root, hostname="", env={"SLURMD_NODENAME": node}))
    folded = platform_config.aggregate_check("vm_iommu", reports, [])
    assert folded["status"] == "warning"
    assert {h: v["status"] for h, v in folded["hosts"].items()} == {"node-a": "warning", "node-b": "pass"}
    assert collect(tmp_path / "node-b", hostname="", env={"NODE_NAME": "node-k"})["host"] == "node-k"


def test_an_unread_host_does_not_clear_the_platform_checks(tmp_path: Path) -> None:
    write_bare_metal(tmp_path)
    write(tmp_path / "proc/cmdline", "ro iommu=pt\n")
    write_pci_device(tmp_path, "0000:07:00.0", vendor="0x10de", pci_class="0x030200", group="12")
    report = collect(tmp_path, hostname="node-0")
    cap = "checked 1 of 3 GPU nodes due to CLUSTERMAX_AUDIT_K8S_MAX_HOST_CHECKS"

    def build(reports, error):
        container = {"available": False, "reason_code": "no_host_topo_file"}
        return platform_config.build_payload(reports=reports, errors=[error], container=container, node_count=3)

    payload = build([report], cap)
    for key in ("vm_iommu", "arm_smmu_virtualization", "nccl_topo_file", "nccl_ib_qps"):
        assert (payload[key]["status"], payload[key]["message"]) == ("unknown", cap)
    warning = platform_config.summary("warning", "full DMA translation", warnings=["IOMMU mode is translated"])
    warned = build([{**report, "summaries": {**report["summaries"], "vm_iommu": warning}}], cap)["vm_iommu"]
    assert warned["status"] == "warning" and "full DMA translation" in warned["message"]
    assert build([report], "no Slurm topology data; the fabric tier count is not known")["vm_iommu"]["status"] == "pass"


def test_slurm_command_streams_the_platform_check_source() -> None:
    reply = subprocess.CompletedProcess([], 0, json.dumps({"host": "gpu-0"}) + "\n", "")
    with mock.patch.dict(os.environ, SLURM_ONE_NODE, clear=True), \
            mock.patch.object(platform_config, "run_command", return_value=reply) as run:
        reports, _ = platform_config.run_slurm_check("slurm")
    assert [report["host"] for report in reports] == ["gpu-0"]
    command = run.call_args.args[0]
    assert "--input=all" in command
    assert str(Path(platform_config.__file__).resolve()) not in command
