"""Execute the host virtualization and Slurm ACS grading blocks."""

from __future__ import annotations

import shlex
import sys
from pathlib import Path

import pytest

AUDIT_DIR = Path(__file__).resolve().parent
WORKLOAD = AUDIT_DIR.parents[1] / "cmax" / "scripts" / "1-audit"
sys.path.insert(0, str(AUDIT_DIR))
import bashtest

VIRT_BLOCK = bashtest.extract_block(
    WORKLOAD / "host-check.sh",
    "WORKER_ACS_VIRTUALIZED=false",
    "# Helper: given a PCI endpoint sysfs dir",
)
DISPLAY_BLOCK = (
    bashtest.extract_block(
        WORKLOAD / "cluster-audit-slurm.sh",
        'if [[ "${WORKER_ACS_VIRTUALIZED:-false}" == "true"',
        "Check manually which switch the GPU and its backend NIC share",
    )
    + "\nfi\n"
)
PRINT_STUBS = {"print_info": "", "print_warn": "", "print_detail": ""}
BARE_METAL_LSPCI = "00:00.0 Host bridge: Intel Corporation Device 09a2\n"
QEMU_LSPCI = "00:00.0 Host bridge: Red Hat, Inc. QEMU PCIe Host bridge\n"


@pytest.mark.parametrize("virt,lspci_out,expected", [
    ("qemu", BARE_METAL_LSPCI, "true"),
    ("docker", QEMU_LSPCI, "true"),
    ("none", BARE_METAL_LSPCI, "false"),
])
def test_virtualization_detection(virt: str, lspci_out: str, expected: str) -> None:
    stubs = {"systemd-detect-virt": f'echo "{virt}"', "lspci": f"printf %s {shlex.quote(lspci_out)}"}
    run = bashtest.run_bash(VIRT_BLOCK + '\nprintf %s "$WORKER_ACS_VIRTUALIZED"', stubs=stubs)
    assert run.returncode == 0, run.stderr
    assert run.stdout.strip() == expected


@pytest.mark.parametrize("virtualized,scoped,expect_info,expect_warn", [
    ("true", "false", True, False),
    ("false", "false", False, True),
    ("true", "true", False, False),
])
def test_acs_display_branch(virtualized: str, scoped: str, expect_info: bool, expect_warn: bool) -> None:
    prelude = (
        f'WORKER_ACS_VIRTUALIZED="{virtualized}"\n'
        f'WORKER_ACS_SCOPED="{scoped}"\n'
        'WORKER_ACS_TOTAL_BRIDGES="29"\n'
    )
    run = bashtest.run_bash(prelude + DISPLAY_BLOCK, stubs=PRINT_STUBS)
    assert bool(run.calls("print_info")) is expect_info
    assert bool(run.calls("print_warn")) is expect_warn
    if expect_info:
        assert "not applicable" in " ".join(" ".join(c) for c in run.calls("print_info"))
