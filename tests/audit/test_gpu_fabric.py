"""Grade NVLink fabric registration from invented and captured `nvidia-smi -q` output."""

import importlib.util
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

from cmax import audit_report, runtime_paths

sys.path.insert(0, str(Path(__file__).resolve().parent))
import bashtest  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
CHECK = ROOT / "cmax/scripts/1-audit/checks/system/gpu_fabric.py"
spec = importlib.util.spec_from_file_location("gpu_fabric", CHECK)
fabric = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fabric)


def smi(*gpus):
    """Build `nvidia-smi -q` text; each GPU is (State, Status), or None for no Fabric block."""
    lines = ["==============NVSMI LOG==============", "", f"Attached GPUs                         : {len(gpus)}"]
    for index, gpu in enumerate(gpus):
        lines += [f"GPU 00000000:{index + 16:02X}:00.0", "    Product Name                      : Example GPU",
                  "    Performance State                 : P0"]
        if gpu is not None:
            lines += ["    Fabric", f"        State                         : {gpu[0]}",
                      f"        Status                        : {gpu[1]}",
                      "        Health", "            Bandwidth                 : Full"]
        lines += ["    Processes                         : None"]
    return "\n".join(lines) + "\n"


OK = ("Completed", "Success")


@pytest.mark.parametrize("result, driver, status, message", [
    ((0, smi(OK, OK)), True, "pass", "2/2 fabric GPUs registered"),
    ((0, smi(OK, ("Not Started", "N/A"))), True, "fail", "GPU 1 fabric state Not Started"),
    ((0, smi(("Completed", "Failure"), OK)), True, "fail", "GPU 0 fabric probe status Failure"),
    ((0, smi(OK, ("In Progress", "N/A"))), True, "warning", "GPU 1 fabric registration In Progress"),
    ((0, smi(("Not Supported", "N/A"), ("Not Supported", "N/A"))), True, "not_applicable", "no GPU reports"),
    ((0, smi(("N/A", "N/A"), ("N/A", "N/A"))), True, "not_applicable", "no GPU reports"),
    ((0, smi(OK, ("N/A", "N/A"))), True, "pass", "1/1 fabric GPUs registered"),
    ((0, smi(OK, None)), True, "unknown", "GPU 1 has no readable fabric state"),
    ((0, smi(None, ("Not Started", "N/A"))), True, "fail", "GPU 1 fabric state Not Started"),
    ((0, smi()), True, "unknown", "listed no GPUs"),
    ((9, ""), True, "unknown", "exited 9"),
    ((9, ""), False, "not_applicable", "no NVIDIA driver"),
    ((0, smi(OK, OK).replace(": 2", ": 3", 1)), True, "unknown", "attached 3 GPUs but listed 2"),
    ((0, smi(OK, ("Not Started", "N/A")).replace(": 2", ": 3", 1)), True, "fail", "GPU 1 fabric state Not Started"),
    ((0, smi(OK, ("Completed", ""))), True, "unknown", "GPU 1 has no readable fabric state"),
    (FileNotFoundError(), True, "unknown", "nvidia-smi not found"),
    (FileNotFoundError(), False, "not_applicable", "no NVIDIA driver"),
    (subprocess.TimeoutExpired("nvidia-smi", 60), True, "unknown", "failed"),
])
def test_host_grade(monkeypatch, result, driver, status, message):
    def run(argv, **_kwargs):
        assert argv == ["nvidia-smi", "-q"]
        if isinstance(result, Exception):
            raise result
        return subprocess.CompletedProcess(argv, result[0], result[1], "")

    monkeypatch.setattr(fabric.subprocess, "run", run)
    monkeypatch.setattr(fabric.os.path, "exists", lambda path: driver and path == "/proc/driver/nvidia")
    monkeypatch.setenv("SLURMD_NODENAME", "node-a")
    report = fabric.collect_host()
    assert (report["host"], report["status"]) == ("node-a", status)
    assert message in report["message"]


def host(name, status):
    return {"host": name, "status": status, "message": status, "gpus": []}


@pytest.mark.parametrize("reports, errors, status", [
    ([host("a", "pass"), host("b", "fail")], [], "fail"),
    ([host("a", "pass"), host("b", "unknown")], [], "unknown"),
    ([host("a", "pass"), host("b", "warning")], [], "warning"),
    ([host("a", "not_applicable"), host("b", "not_applicable")], [], "not_applicable"),
    ([host("a", "pass"), host("b", "not_applicable")], [], "pass"),
    ([host("a", "pass")], ["srun GPU fabric check returned 1 of 2 host records"], "warning"),
    ([], ["srun GPU fabric check failed"], "unknown"),
    ([host("a", "fail"), host("a", "pass")], [], "fail"),
    ([host("a", "pass"), host("a", "pass")], [], "warning"),
])
def test_fleet_grade(reports, errors, status):
    result = fabric.aggregate(reports, errors)["gpu_fabric"]
    assert result["status"] == status
    unique = len({r["host"] for r in reports}) == len(reports)
    assert result["coverageComplete"] is (not errors and bool(reports) and unique)
    for report in reports:
        assert f"{report['host']}: " in result["message"]
    assert unique or "a reported more than once" in result["message"]


@pytest.mark.parametrize("status, graded", [
    ("pass", audit_report.PASS),
    ("fail", audit_report.FAIL),
    ("warning", audit_report.WARNING),
    ("unknown", audit_report.WARNING),
    ("not_applicable", audit_report.SKIPPED),
])
def test_report_status(status, graded):
    values = {"audit_data": {"gpu_fabric": {"status": status, "message": status, "errors": [], "hosts": {}}}}
    checks = audit_report.evaluate(values, runtime_paths.package_runtime_root())
    assert {c.key: c.status for c in checks}["gpu_fabric.status"] == graded


def test_finding_shows_host_evidence():
    findings = bashtest.load_python_script(ROOT / "cmax/scripts/1-audit/audit_findings.py", "audit_findings_fabric")
    audit = {"gpu_fabric": {"status": "fail", "message": "node-a: GPU 1 fabric state Not Started"}}
    [finding] = [f for f in findings.detect_findings(audit) if f.key == "gpu_fabric.status"]
    assert finding.detected == "node-a: GPU 1 fabric state Not Started"


def test_slurm_path_labels_transport_errors(monkeypatch, capsys):
    def run_slurm_check(harness, *, worker_source, check):
        assert (harness, check) == ("slurm", "GPU fabric") and "def collect_host" in worker_source
        return [host("a", "pass")], ["srun GPU fabric check returned 1 of 2 host records"]

    monkeypatch.setitem(sys.modules, "hbm_memory_exposure", type(sys)("hbm_memory_exposure"))
    monkeypatch.setattr(sys.modules["hbm_memory_exposure"], "run_slurm_check", run_slurm_check, raising=False)
    assert fabric.main(["--harness", "slurm"]) == 0
    result = json.loads(capsys.readouterr().out)["gpu_fabric"]
    assert (result["status"], result["errors"]) == ("warning", ["srun GPU fabric check returned 1 of 2 host records"])


@pytest.mark.parametrize("name", ["b300-driver-620.txt", "h200-driver-615.txt"])
def test_captured_output(name):
    """Real `nvidia-smi -q` from HGX nodes, trimmed to two GPUs with identifiers zeroed."""
    text = (ROOT / "tests/audit/fixtures/gpu_fabric" / name).read_text()
    assert fabric.grade_host(text)[:2] == ("pass", "2/2 fabric GPUs registered")
    broken = re.sub(r"(    Fabric\n        State\s+: )Completed", r"\1Not Started", text, count=1)
    assert fabric.grade_host(broken)[:2] == ("fail", "GPU 0 fabric state Not Started")
