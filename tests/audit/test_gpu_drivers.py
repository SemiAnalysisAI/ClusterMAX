#!/usr/bin/env python3
"""gpu-drivers: the worker reports a loaded GPU driver version."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import bashtest  # noqa: E402

from test_audit_report import RUNTIME_ROOT, audit_report  # noqa: E402

AUDIT_SCRIPTS = Path(__file__).resolve().parents[2] / "cmax" / "scripts" / "1-audit"
audit_findings = bashtest.load_python_script(
    AUDIT_SCRIPTS / "audit_findings.py", "audit_findings_gpu_drivers"
)
KEY = "gpus.driverVersion"
TITLE = "No GPU driver loaded on a worker with GPUs"


def values(driver: str, pci: str | None = "8", worker: bool = True) -> dict:
    gpus: dict = {"driverVersion": driver}
    if pci is not None:
        gpus["pciDeviceCount"] = pci
    return {"audit_data": {"gpus": gpus, "software": {"workerCheckOk": worker}}}


def check(vals: dict):
    return next(c for c in audit_report.evaluate(vals, RUNTIME_ROOT) if c.key == KEY)


class GpuDriverRuleTests(unittest.TestCase):
    def test_reported_version_passes(self) -> None:
        for driver in ("570.133.20", "6.10.5"):
            self.assertNotIn(KEY, {f.key for f in audit_findings.detect_findings(values(driver))})
            result = check(values(driver))
            self.assertEqual(result.status, audit_report.PASS)
            self.assertEqual(result.observed, driver)

    def test_gpu_worker_without_driver_fails(self) -> None:
        findings = {f.key: f for f in audit_findings.detect_findings(values("unknown"))}
        self.assertEqual(findings[KEY].title, TITLE)
        self.assertEqual(check(values("unknown")).status, audit_report.FAIL)
        # nvidia-smi error text on stdout is not a driver version.
        self.assertEqual(
            check(values("NVIDIA-SMI has failed because it couldn't communicate")).status,
            audit_report.FAIL,
        )

    def test_worker_without_gpu_devices_is_not_applicable(self) -> None:
        result = check(values("unknown", pci="0"))
        self.assertEqual(result.status, audit_report.SKIPPED)
        self.assertIn("Not applicable", result.assessment)

    def test_missing_worker_evidence_is_unverified(self) -> None:
        for vals in (
            values("unknown", pci=None),
            values("unknown", pci="unknown"),
            values("unknown", pci="8", worker=False),
        ):
            self.assertNotIn(KEY, {f.key for f in audit_findings.detect_findings(vals)})
            result = check(vals)
            self.assertEqual(result.status, audit_report.SKIPPED)
            self.assertIn("unverified", result.assessment)

    def test_criterion_mapping(self) -> None:
        self.assertEqual(audit_findings.CHECK_CRITERIA[KEY], "gpu-drivers")


class HostCheckDriverCollectionTests(unittest.TestCase):
    BLOCK = bashtest.extract_block(
        AUDIT_SCRIPTS / "host-check.sh", "# --- GPU ---", 'echo "WORKER_GPU_COUNT=0"'
    ) + "\nfi\n"

    def run_block(self, devices: dict[str, tuple[str, str]], *, module: str = "",
                  smi: str | None = None) -> dict[str, str]:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name, (vendor, cls) in devices.items():
                dev = root / "sys" / "bus" / "pci" / "devices" / name
                dev.mkdir(parents=True)
                (dev / "vendor").write_text(vendor + "\n")
                (dev / "class").write_text(cls + "\n")
            (root / "sys" / "bus" / "pci" / "devices").mkdir(parents=True, exist_ok=True)
            if module:
                (root / "proc" / "driver" / "nvidia").mkdir(parents=True)
                (root / "proc" / "driver" / "nvidia" / "version").write_text(
                    f"NVRM version: NVIDIA UNIX Open Kernel Module for x86_64  {module}  "
                    "Release Build  (dvs-builder@U16)\n"
                )
            stubs = {"nvidia-smi": smi} if smi is not None else {}
            run = bashtest.run_bash(
                self.BLOCK, stubs=stubs, env={"CLUSTERMAX_AUDIT_ROOT": str(root)}
            )
            self.assertEqual(run.returncode, 0, run.stderr)
            return dict(l.split("=", 1) for l in run.stdout.splitlines() if "=" in l)

    def test_counts_gpu_pci_functions_only(self) -> None:
        facts = self.run_block({
            "0000:18:00.0": ("0x10de", "0x030200"),  # H100
            "0000:2a:00.0": ("0x1002", "0x120000"),  # AMD accelerator
            "0000:07:00.0": ("0x10de", "0x068000"),  # NVSwitch bridge
            "0000:03:00.0": ("0x1a03", "0x030000"),  # BMC VGA
        })
        self.assertEqual(facts["WORKER_GPU_PCI_COUNT"], "2")
        self.assertEqual(facts["WORKER_DRIVER_VERSION"], "unknown")

    def test_nvidia_smi_error_falls_back_to_loaded_module(self) -> None:
        facts = self.run_block(
            {}, module="570.133.20",
            smi="echo \"NVIDIA-SMI has failed because it couldn't communicate\"; exit 9",
        )
        self.assertEqual(facts["WORKER_DRIVER_VERSION"], "570.133.20")
        self.assertEqual(facts["WORKER_GPU_PCI_COUNT"], "0")

    def test_nvidia_smi_version_is_used(self) -> None:
        facts = self.run_block({}, smi="echo 580.95.05")
        self.assertEqual(facts["WORKER_DRIVER_VERSION"], "580.95.05")


if __name__ == "__main__":
    unittest.main()
