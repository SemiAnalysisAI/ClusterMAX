"""mpi-operator: collector tri-state and the graded k8s rule."""

from __future__ import annotations

import sys
from pathlib import Path

import bashtest
import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = ROOT / "cmax" / "scripts" / "1-audit"
REPORT_ROOT = ROOT / "cmax"
sys.path.insert(0, str(ROOT))

from cmax import audit_report  # noqa: E402

audit_findings = bashtest.load_python_script(SCRIPTS / "audit_findings.py", "audit_findings_mpi_operator")
BLOCK = bashtest.extract_block(
    SCRIPTS / "cluster-audit-k8s.sh", "# NotFound proves absence", 'MPI_OPERATOR="unknown"'
) + "fi\n"


def collect(crd: str, discovery: str) -> str:
    stub = f'case "$1" in get) {crd} ;; api-resources) {discovery} ;; esac'
    run = bashtest.run_bash(BLOCK + 'printf "%s" "$MPI_OPERATOR"', stubs={"kubectl": stub})
    return run.stdout


@pytest.mark.parametrize(
    "crd, discovery, expected",
    [
        ("echo customresourcedefinition.apiextensions.k8s.io/mpijobs.kubeflow.org", "exit 1", "true"),
        ('echo "Error from server (NotFound): not found" >&2; exit 1', "exit 1", "false"),
        ('echo "Error from server (Forbidden)" >&2; exit 1', "echo mpijobs.kubeflow.org", "true"),
        ('echo "Error from server (Forbidden)" >&2; exit 1', "echo pytorchjobs.kubeflow.org", "false"),
        ('echo "Error from server (Forbidden)" >&2; exit 1', "exit 1", "unknown"),
    ],
)
def test_collector_states(crd: str, discovery: str, expected: str) -> None:
    assert collect(crd, discovery) == expected


def mpi(value):
    values = {"cluster": {"orchestrator": "k8s"}, "audit_data": {"operators": {"mpiOperator": value}}}
    found = [f for f in audit_findings.detect_findings(values) if f.key == "operators.mpiOperator"]
    checks = [c for c in audit_report.evaluate(values, REPORT_ROOT) if c.key == "operators.mpiOperator"]
    return found, checks[0].status if checks else None


def test_installed_passes() -> None:
    assert mpi(True) == ([], "pass")


def test_absent_fails_as_missing() -> None:
    found, status = mpi(False)
    assert status == "fail"
    assert [f.severity for f in found] == [audit_findings.MISSING]
    assert "kubeflow/mpi-operator" in found[0].recommendation


def test_unknown_warns_without_failing() -> None:
    found, status = mpi("unknown")
    assert status == "warning"
    assert [f.severity for f in found] == [audit_findings.CONFIG]


def test_not_collected_and_other_harnesses_are_quiet() -> None:
    assert mpi(None) == ([], None)
    values = {"cluster": {"orchestrator": "slurm"}, "audit_data": {"operators": {"mpiOperator": False}}}
    assert not [f for f in audit_findings.detect_findings(values) if f.key == "operators.mpiOperator"]
    assert audit_findings.CHECK_CRITERIA["operators.mpiOperator"] == "mpi-operator"


def test_row_title() -> None:
    assert audit_report._title("operators.mpiOperator") == "Operators / MPI Operator"
