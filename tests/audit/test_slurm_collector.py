"""Slurm collector sections and the rows graded from them."""

from __future__ import annotations

import json
import os
import subprocess
import unittest
from pathlib import Path

import bashtest
import pytest

from cmax import audit_report, runtime_paths

AUDIT_SCRIPTS = Path(__file__).resolve().parents[2] / "cmax" / "scripts" / "1-audit"
SLURM_SCRIPT = AUDIT_SCRIPTS / "cluster-audit-slurm.sh"
COMMON_PATH = AUDIT_SCRIPTS / "audit-common.sh"
ROOT = runtime_paths.package_runtime_root()
audit_findings = bashtest.load_python_script(AUDIT_SCRIPTS / "audit_findings.py", "audit_findings_slurm_collector")
QUIET = "\n".join(f"{n}() {{ :; }}" for n in ("print_section", "print_detail", "print_warn", "print_info", "print_error"))
PASS, WARNING, FAIL, SKIPPED = audit_report.PASS, audit_report.WARNING, audit_report.FAIL, audit_report.SKIPPED


def bash(snippet: str, **kwargs) -> str:
    run = bashtest.run_bash(snippet, **kwargs)
    assert run.returncode == 0, run.stderr
    return run.stdout.strip()


def graded(key: str, audit_data: dict, harness: str = "slurm"):
    values = {"cluster": {"orchestrator": harness}, "audit_data": audit_data}
    found = [f for f in audit_findings.detect_findings(values) if f.key == key]
    row = next((c for c in audit_report.evaluate(values, ROOT, harness=harness) if c.key == key), None)
    return found, row


def run_helper(function: str, value: str) -> dict:
    result = subprocess.run(
        ["bash", "-c", f'source "$1"; {function} "$2"', "bash", str(COMMON_PATH), value],
        check=True, capture_output=True, text=True,
    )
    return json.loads(result.stdout.strip())


def nodes(*states: str) -> str:
    return json.dumps([{"name": f"n{i}", "state": s, "cpus": 8, "memory": 1024, "gpus": 0}
                       for i, s in enumerate(states)])


def sinfo(*rows: str) -> str:
    return "\n".join(["PARTITION AVAIL  TIMELIMIT  NODES  STATE NODELIST", *rows])


class NodeStateCountTests(unittest.TestCase):
    def test_counts(self) -> None:
        cases = [
            # Powered-down and power-transition cloud nodes are idle, not down.
            ("count_slurm_node_states", nodes("IDLE+CLOUD+POWERED_DOWN", "ALLOCATED+CLOUD", "IDLE+CLOUD"),
             {"total": 3, "idle": 2, "allocated": 1, "downDrained": 0, "poweredDown": 1}),
            ("count_slurm_node_states", nodes("IDLE+CLOUD+POWERING_DOWN", "IDLE+CLOUD+POWER_DOWN", "IDLE+CLOUD+POWERING_UP"),
             {"idle": 3, "downDrained": 0}),
            ("count_slurm_node_states", nodes("DOWN", "DOWN+NOT_RESPONDING", "IDLE+DRAIN", "ALLOCATED+DRAIN",
                                              "DOWN+DRAIN", "IDLE+CLOUD+POWERED_DOWN", "IDLE"),
             {"downDrained": 5, "poweredDown": 1}),
            # Drained nodes leave idle and allocated, so the three buckets sum to total.
            ("count_slurm_node_states", nodes("IDLE+DRAIN", "ALLOCATED+DRAIN", "IDLE", "ALLOCATED"),
             {"total": 4, "idle": 1, "allocated": 1, "downDrained": 2}),
            ("count_slurm_node_states", nodes("MIXED+CLOUD"), {"idle": 0, "allocated": 0, "downDrained": 0}),
            ("count_slurm_node_states", "[]", {"total": 0, "downDrained": 0}),
            ("count_snodes_states", sinfo(
                "synthetic    up   infinite      0    n/a",
                "synthetic    up   infinite      2   idle~ synthetic-[1-2]",
                "synthetic    up   infinite      1   alloc synthetic-3",
                "synthetic    up   infinite      3    idle synthetic-[4-6]",
            ), {"total": 6, "idle": 5, "allocated": 1, "downDrained": 0}),
            ("count_snodes_states", sinfo(
                "gpu          up   infinite      2    down gpu-[1-2]",
                "gpu          up   infinite      3   drain gpu-[3-5]",
                "gpu          up   infinite      1    drng gpu-6",
                "gpu          up   infinite      4   idle~ gpu-[7-10]",
                "gpu          up   infinite      1   down* gpu-11",
            ), {"total": 11, "idle": 4, "downDrained": 7}),
            ("count_snodes_states", sinfo("dynamic      up   infinite      0    n/a"),
             {"total": 0, "idle": 0, "downDrained": 0}),
        ]
        for function, value, expected in cases:
            with self.subTest(function=function, value=value):
                counts = run_helper(function, value)
                self.assertEqual({k: counts[k] for k in expected}, expected)


IDLE_CEILING = bashtest.extract_function(SLURM_SCRIPT, "gpu_idle_power_ceiling")


@pytest.mark.parametrize("model, expected", [
    ("NVIDIA-GB300", 300), ("NVIDIA-GB200-NVL72", 300), ("NVIDIA-B300-SXM6", 250),
    ("NVIDIA-B200", 250), ("NVIDIA-H100-80GB-HBM3", 150), ("NVIDIA-H200", 150),
    # Unknown models keep the conservative default.
    ("some-future-gpu", 150), ("", 150),
])
def test_idle_power_ceiling(model: str, expected: int) -> None:
    assert bash(f'{IDLE_CEILING}\ngpu_idle_power_ceiling "{model}"') == str(expected)


TOPO_BLOCK = bashtest.extract_block(SLURM_SCRIPT, "_topo_count() {", 'print_info "Configured topology units')


@pytest.mark.parametrize("topo, units", [
    ("BlockName=b0 BlockIndex=0 Nodes=worker-rack0-[0-17] BlockSize=16\n"
     "BlockName=b1 BlockIndex=1 Nodes=worker-rack1-[0-17] BlockSize=16\n", 2),
    ("SwitchName=spine Switches=leaf[0-1]\nSwitchName=leaf0 Nodes=node[0-1]\n"
     "SwitchName=leaf1 Nodes=node[2-3]\n", 3),
    ("", 0),
])
def test_topology_unit_count(topo: str, units: int) -> None:
    out = bash(f'{TOPO_BLOCK}\nprintf %s "$TOPO_UNITS"', env={"TOPO_OUTPUT": topo})
    assert out == str(units)


HINT_BLOCK = bashtest.extract_block(SLURM_SCRIPT, 'if [[ -z "${SLURM_JOB_ID:-}" ]]; then', 'print_info "SLURM User')


def test_allocation_hint_only_outside_an_allocation() -> None:
    stubs = 'print_info() { :; }\nprint_warn() { printf "WARN %s\\n" "$1"; }\nprint_detail() { :; }\n'
    env = {k: v for k, v in os.environ.items() if k != "SLURM_JOB_ID"}
    out = subprocess.run(["bash", "-c", stubs + HINT_BLOCK], env=env, capture_output=True, text=True, check=True).stdout
    assert out.startswith("WARN SLURM_JOB_ID is not set")
    assert bash(stubs + HINT_BLOCK, env={"SLURM_JOB_ID": "42"}) == ""


PMIX = "software.mpi.srunPmixAvailable"
PROLOG = "healthChecks.prologFast"


def prolog(fast, sec="12"):
    return {"healthChecks": {"prologFast": fast, "prologRuntimeSec": sec}}


@pytest.mark.parametrize("key, audit_data, harness, severities, status", [
    (PMIX, {"software": {"mpi": {"srunPmixAvailable": True}}}, "slurm", [], PASS),
    (PMIX, {"software": {"mpi": {"srunPmixAvailable": False}}}, "slurm", [audit_findings.MISSING], FAIL),
    (PMIX, {"software": {"mpi": {"srunPmixAvailable": None}}}, "slurm", [], None),
    (PMIX, {"software": {"mpi": {}}}, "slurm", [], None),
    (PMIX, {"software": {"mpi": {"srunPmixAvailable": False}}}, "k8s", [], SKIPPED),
    (PMIX, {"software": {"mpi": {"srunPmixAvailable": False}}}, "standalone", [], SKIPPED),
    (PROLOG, prolog("false", "41"), "slurm", [audit_findings.CONFIG], WARNING),
    (PROLOG, prolog("true"), "slurm", [], PASS),
    (PROLOG, prolog("unknown", "unmeasured"), "slurm", [], WARNING),
    (PROLOG, {}, "slurm", [], None),
    (PROLOG, prolog("n/a", "n/a"), "standalone", [], SKIPPED),
])
def test_grading(key, audit_data, harness, severities, status) -> None:
    found, row = graded(key, audit_data, harness)
    assert [f.severity for f in found] == severities
    assert (row and row.status) == status


def test_slow_prolog_finding_shows_the_runtime() -> None:
    assert "41s" in graded(PROLOG, prolog("false", "41"))[0][0].detected


PMIX_BLOCK = bashtest.extract_block(SLURM_SCRIPT, 'print_section "srun MPI Plugins', "# SECTION 5")


@pytest.mark.parametrize("body, expected", [
    ("printf 'MPI plugin types are...\\n\\tnone\\n\\tpmix\\n\\tpmix_v4\\n'", "true"),
    ("printf 'MPI plugin types are...\\n\\tnone\\n\\tcray_shasta\\n'", "false"),
    ("echo 'srun: error: Unable to contact slurm controller' >&2; exit 1", "null"),
    (None, "null"),
])
def test_pmix_collector_only_reports_false_when_srun_lists_plugins(tmp_path, body, expected) -> None:
    bindir = tmp_path / "bin"
    bindir.mkdir()
    if body is not None:
        (bindir / "srun").write_text(f"#!/bin/bash\n{body}\n")
        (bindir / "srun").chmod(0o755)
    env = {**os.environ, "PATH": f"{bindir}:/usr/bin:/bin"}
    script = QUIET + "\n" + PMIX_BLOCK + 'echo "RESULT=$SRUN_MPI_PMIX"\n'
    out = subprocess.run(["bash", "-c", script], env=env, capture_output=True, text=True, check=True)
    assert out.stdout.strip().splitlines()[-1] == f"RESULT={expected}"


PROLOG_BLOCK = bashtest.extract_block(SLURM_SCRIPT, 'PROLOG_RUNTIME_SEC="unmeasured"', "# NHC (Node Health Check)")


@pytest.mark.parametrize("start, flags, expected", [
    ("125", "()", "15 true"),  # queue wait is excluded when the start time is known
    ("", "()", "40 false"),  # wall clock without a start time
    ("125", "(--jobid=7 --overlap)", "40 false"),  # start time ignored inside an allocation
])
def test_prolog_timing(start: str, flags: str, expected: str) -> None:
    out = bash(
        QUIET + "\nGPU_PARTITION=gpu; WORKER_CHECK_OK=true; GPUS_PER_NODE=8\n"
        f"DEFAULT_GPUS_PER_NODE=8; AUDIT_SRUN_FLAGS={flags}; GPU_SRUN_SCOPE_ARGS=(-p gpu)\n"
        + PROLOG_BLOCK + '\nprintf "%s %s\\n" "$PROLOG_RUNTIME_SEC" "$PROLOG_FAST"',
        stubs={
            "srun": f"echo {start}",
            # First call is the submit time, second the return time.
            "date": 'f="$(dirname "$0")/n"; if [[ -e $f ]]; then echo 140; else touch "$f"; echo 100; fi',
        },
    )
    assert out == expected


WORKER_CHECK_BLOCK = bashtest.extract_block(
    SLURM_SCRIPT,
    'if [[ -n "$GPU_PARTITION" ]]; then',
    '        print_info "DCGM active: ${WORKER_DCGM_ACTIVE}"',
)


@pytest.mark.parametrize("r2, step", [("", "5:00"), ("false", "5:00"), ("true", "20:00"), ("1", "20:00")])
def test_dcgm_worker_time_limits(tmp_path, r2, step) -> None:
    diagnostics = bashtest.extract_block(
        AUDIT_SCRIPTS / "host-check.sh", "if command -v dcgmi &>/dev/null; then", "# Local PCI security inventory"
    )
    (tmp_path / "host-check.sh").write_text(
        "echo WORKER_HOSTNAME=node-1\nsecurity_checks_only() { return 1; }\ndcgm_watch_state() { :; }\n"
        + diagnostics
    )
    run = bashtest.run_bash(
        QUIET + "\nGPU_PARTITION=gpu\nslurm_job_gpus_per_node() { echo 8; }\nnvidia_driver_floors() { :; }\n"
        + WORKER_CHECK_BLOCK + "\n    fi\nfi\n",
        stubs={"srun": bashtest.exec_from("bash"), "dcgmi": "echo 4.7.0", "timeout": "exit 0"},
        env={"WORKLOAD_DIR": str(tmp_path), "AUDIT_DCGM_DIAG_R2": r2},
    )
    assert run.returncode == 0, run.stderr
    assert f"--time={step}" in run.calls("srun")[0]
    expected = [["60", "dcgmi", "diag", "-r", "1"]]
    if r2 in ("true", "1"):
        expected.append(["900", "dcgmi", "diag", "-r", "2"])
    assert run.calls("timeout") == expected


def test_worker_check_reports_srun_stderr_on_failure(tmp_path) -> None:
    (tmp_path / "host-check.sh").write_text("echo WORKER_HOSTNAME=node-1\n")
    out = bash(
        'print_section() { :; }\nprint_info() { :; }\n'
        'print_warn() { printf "WARN: %s\\n" "$*"; }\n'
        'print_detail() { printf "DETAIL: %s\\n" "$*"; }\n'
        'slurm_job_gpus_per_node() { echo 1; }\n'
        'nvidia_driver_floors() { echo ""; }\n'
        'GPU_PARTITION=gpu; WORKER_CHECK_OK=false; AUDIT_SRUN_FLAGS=(); GPU_SRUN_SCOPE_ARGS=(-p gpu)\n'
        + WORKER_CHECK_BLOCK + "\n    fi\nfi\n",
        stubs={
            "srun": 'echo "error: execve(): /home/u/.local/bin/env: Permission denied" >&2; exit 13',
        },
        env={"WORKLOAD_DIR": str(tmp_path)},
    )
    assert "WARN: srun check failed" in out
    assert "DETAIL: srun stderr: error: execve(): /home/u/.local/bin/env: Permission denied" in out


DCGM_BLOCK = bashtest.extract_block(
    SLURM_SCRIPT, 'DCGM_INSTALLED="false"\nDCGM_SLURM="false"', "# Prolog/Epilog"
)


def dcgm_section(pod: str, exec_ok: str, nvsentinel: str, watches: str = "", scope: str = "full") -> list[str]:
    stubs = (
        f'slurm_k8s_worker_dcgm() {{ K8S_DCGM_POD="{pod}" K8S_DCGM_EXEC={exec_ok} '
        f'K8S_NVSENTINEL={nvsentinel} K8S_DCGM_REASON=""; }}\n'
        f'k8s_dcgmi() {{ [[ "$1" == group ]] && printf "%s\\n" "|    -> Group ID    | 3 |" "|    -> Entities    | GPU 0 |"\n'
        f'[[ "$1 $3" == "health 3" ]] && printf "%s\\n" "{watches}"; return 0; }}\n'
    )
    out = bash(
        QUIET + "\n" + stubs + 'WORKER_CHECK_OK=true WORKER_HOSTNAME=w1 WORKER_DCGM_VERSION=not-found\n'
        'WORKER_DCGM_ACTIVE=false WORKER_DCGM_HEALTH_OK=false WORKER_DCGM_HEALTH_QUERY=no-dcgmi\n'
        'WORKER_DCGM_DIAG_R1=no-dcgmi WORKER_DCGM_DIAG_R2=no-dcgmi HEALTH_CHECK_CONFIGURED=false\n'
        + DCGM_BLOCK
        + 'printf "%s\\n" "$DCGM_INSTALLED" "$DCGM_EVIDENCE" "$DCGM_HEALTH_WATCHES_ENABLED" '
        '"$DCGM_DIAG_R1" "$DCGM_SLURM" "$DCGM_SLURM_EVIDENCE"\n',
        env={"CLUSTERMAX_AUDIT_SCOPE": scope, "WORKLOAD_DIR": str(AUDIT_SCRIPTS)},
    )
    return out.splitlines()


@pytest.mark.parametrize(
    "args, expected",
    [
        (("ns/dcgm-exporter-a", "false", "false"),
         ["true", "Kubernetes pod ns/dcgm-exporter-a", "null", "unknown", "false", "none"]),
        (("ns/nvidia-dcgm-a", "true", "true", "| Watches | On |"),
         ["true", "Kubernetes pod ns/nvidia-dcgm-a", "true", "pass", "true", "NVSentinel"]),
        (("ns/nvidia-dcgm-a", "true", "false", "", "security"),
         ["true", "Kubernetes pod ns/nvidia-dcgm-a", "null", "skipped", "false", "none"]),
        (("", "false", "unknown"), ["false", "none", "false", "no-dcgmi", "false", "none"]),
    ],
)
def test_slurm_on_kubernetes_dcgm_comes_from_the_worker_node_pod(args, expected):
    assert dcgm_section(*args) == expected
