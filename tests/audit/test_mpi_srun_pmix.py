"""mpi-srun-pmix: grading of software.mpi.srunPmixAvailable and its collector."""

import os
import subprocess
from pathlib import Path

import pytest

from cmax import audit_report, runtime_paths

ROOT = Path(__file__).resolve().parents[2]
SLURM = ROOT / "cmax/scripts/1-audit/cluster-audit-slurm.sh"
EVAL_ROOT = runtime_paths.package_runtime_root()
KEY = "software.mpi.srunPmixAvailable"


def check(value, harness="slurm"):
    mpi = {} if value is ... else {"srunPmixAvailable": value}
    values = {"cluster": {"orchestrator": harness}, "audit_data": {"software": {"mpi": mpi}}}
    return next(c for c in audit_report.evaluate(values, EVAL_ROOT) if c.key == KEY)


def test_pmix_listed_passes():
    assert check(True).status == audit_report.PASS


def test_pmix_absent_fails_with_recommendation():
    result = check(False)
    assert result.status == audit_report.FAIL
    assert "PMIx" in result.recommendation
    assert result.references[0][1].endswith(
        "#networking-mpi-distribution-using-higher-performance-hpc-x-mpirun"
    )


@pytest.mark.parametrize("value", [None, ...])
def test_unknown_is_not_collected_not_fail(value):
    result = check(value)
    assert result.status == audit_report.SKIPPED
    assert result.observed == "not collected"


def test_other_harnesses_are_not_graded():
    assert check(False, "k8s").status == audit_report.SKIPPED
    assert check(False, "standalone").status == audit_report.SKIPPED


def collect(tmp_path, srun_body):
    """Run the srun --mpi=list block with a fake srun (or none) on PATH."""
    text = SLURM.read_text()
    block = text[text.index('print_section "srun MPI plugins'):text.index("# SECTION 5")]
    bindir = tmp_path / "bin"
    bindir.mkdir()
    if srun_body is not None:
        (bindir / "srun").write_text(f"#!/bin/bash\n{srun_body}\n")
        (bindir / "srun").chmod(0o755)
    stubs = "print_section(){ :; }; print_detail(){ :; }; print_info(){ :; }; print_warn(){ :; }; print_error(){ :; }\n"
    script = stubs + block + 'echo "RESULT=$SRUN_MPI_PMIX"\n'
    env = {**os.environ, "PATH": f"{bindir}:/usr/bin:/bin"}
    out = subprocess.run(["bash", "-c", script], env=env, capture_output=True, text=True, check=True)
    return out.stdout.strip().splitlines()[-1]


@pytest.mark.parametrize("body,expected", [
    ("printf 'MPI plugin types are...\\n\\tnone\\n\\tpmix\\n\\tpmix_v4\\n'", "true"),
    ("printf 'MPI plugin types are...\\n\\tnone\\n\\tcray_shasta\\n'", "false"),
    ("echo 'srun: error: Unable to contact slurm controller' >&2; exit 1", "null"),
    (None, "null"),
])
def test_collector_only_reports_false_when_srun_lists_plugins(tmp_path, body, expected):
    assert collect(tmp_path, body) == f"RESULT={expected}"
