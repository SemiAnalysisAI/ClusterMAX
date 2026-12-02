"""Unit tests for HBM exposure and kubelet CPU Manager audit results."""

from __future__ import annotations

import io
import json
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import bashtest

SCRIPT_DIR = Path(__file__).resolve().parents[2] / "cmax" / "scripts" / "1-audit"
hbm_memory_exposure = bashtest.load_python_script(
    SCRIPT_DIR / "checks" / "system" / "hbm_memory_exposure.py", "hbm_memory_exposure"
)
run_checks = bashtest.load_python_script(SCRIPT_DIR / "run_checks.py", "run_checks")


def write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


def write_node(root: Path, node_id: int, mem_kb: int, cpulist: str) -> None:
    node = root / "sys/devices/system/node" / f"node{node_id}"
    write(node / "cpulist", cpulist)
    write(node / "meminfo", f"Node {node_id} MemTotal:       {mem_kb} kB\n")


def collect_fixture(
    *,
    hostname: str,
    nodes: list[tuple[int, str]],
    harness: str = "k8s",
    coherent_param: str = '""',
    cpu_manager: dict | None = None,
    gpu_model_hint: str = "",
    gpu_memory_mb_hint: int = 0,
    gpu_count_hint: int = 0,
) -> dict:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        total_kb = sum(mem_kb for mem_kb, _ in nodes)
        write(root / "proc/meminfo", f"MemTotal:       {total_kb} kB\n")
        write(root / "proc/sys/kernel/hostname", f"{hostname}\n")
        write(root / "proc/driver/nvidia/params", f"CoherentGPUMemoryMode: {coherent_param}\n")
        if cpu_manager is not None:
            write(root / "var/lib/kubelet/cpu_manager_state", json.dumps(cpu_manager))
        write(root / "sys/devices/system/node/online", f"0-{len(nodes) - 1}\n")
        for node_id, (mem_kb, cpulist) in enumerate(nodes):
            write_node(root, node_id, mem_kb, cpulist)
        return hbm_memory_exposure.collect_host(
            root=root,
            harness=harness,
            gpu_model_hint=gpu_model_hint,
            gpu_memory_mb_hint=gpu_memory_mb_hint,
            gpu_count_hint=gpu_count_hint,
        )


class HbmMemoryExposureTests(unittest.TestCase):
    NONE_CPU_MANAGER = {"policyName": "none", "defaultCpuSet": ""}

    def test_detects_gb200_hbm_memory_only_numa_nodes(self) -> None:
        cpu_kb = 512 * hbm_memory_exposure.GIB_KB
        hbm_kb = 294912 * 1024
        report = collect_fixture(
            hostname="gb200-node-0",
            nodes=[(cpu_kb, "0-63"), (cpu_kb, "64-127"), *[(hbm_kb, "")] * 4],
            cpu_manager=self.NONE_CPU_MANAGER,
            gpu_model_hint="NVIDIA GB200",
            gpu_memory_mb_hint=294912,
            gpu_count_hint=4,
        )
        self.assertEqual(report["summary"]["status"], "fail")
        self.assertEqual(len(report["hbm_like_memory_only_nodes"]), 4)
        self.assertTrue(report["numa"]["meminfo_includes_hbm_like_memory"])
        self.assertNotIn("cpu manager", " ".join(report["summary"]["failures"]).lower())
        self.assertEqual(report["kubelet_cpu_manager_policy"]["status"], "warning")

    def test_non_coherent_and_unlabelled_cpu_only_numa_are_not_applicable(self) -> None:
        cpu_kb = 768 * hbm_memory_exposure.GIB_KB
        for label, model, mem_mb in (
            ("b300", "NVIDIA B300 SXM6 AC", 275040),
            ("unlabelled", "", 0),
        ):
            with self.subTest(case=label):
                report = collect_fixture(
                    hostname=f"{label}-node-0",
                    nodes=[(cpu_kb, "0-95"), (cpu_kb, "96-191")],
                    coherent_param='""' if model else "",
                    cpu_manager=self.NONE_CPU_MANAGER,
                    gpu_model_hint=model,
                    gpu_memory_mb_hint=mem_mb,
                    gpu_count_hint=8,
                )
                self.assertEqual(report["summary"]["status"], "not_applicable")
                self.assertFalse(report["coherent_gpu_candidate"])
                self.assertEqual(report["hbm_like_memory_only_nodes"], [])
                self.assertEqual(report["summary"]["failures"], [])
                self.assertEqual(report["kubelet_cpu_manager_policy"]["status"], "warning")
                self.assertEqual(report["kubelet_cpu_manager_policy"]["failures"], [])
                self.assertIn("static", report["kubelet_cpu_manager_policy"]["message"])

    def test_missing_model_metadata_warns_on_hbm_scale_nodes(self) -> None:
        cases = [
            ("k8s_known_count", "k8s", 8,
             [(700 * hbm_memory_exposure.GIB_KB, "0-111"), (700 * hbm_memory_exposure.GIB_KB, "112-223"),
              *[(275040 * 1024, "")] * 8]),
            ("slurm_empty_inventory", "slurm", 0,
             [(480 * hbm_memory_exposure.GIB_KB, "0-71"), (96 * hbm_memory_exposure.GIB_KB, "")]),
        ]
        for label, harness, gpu_count, nodes in cases:
            with self.subTest(case=label):
                report = collect_fixture(
                    hostname=f"{label}-0", nodes=nodes, harness=harness,
                    coherent_param="", gpu_count_hint=gpu_count,
                )
                self.assertEqual(report["summary"]["status"], "warning")
                self.assertFalse(report["coherent_gpu_candidate"])
                self.assertEqual(report["hbm_like_memory_only_nodes"], [])
                self.assertIn("model evidence", report["summary"]["message"])
                if gpu_count == 0:
                    self.assertEqual(report["gpu_count"], 0)
                    self.assertEqual(report["gpu_models"], [])

    def test_cdmm_driver_mode_passes_hbm_with_cpu_manager_warning(self) -> None:
        cpu_kb = 480 * hbm_memory_exposure.GIB_KB
        report = collect_fixture(
            hostname="gh200-node-0",
            nodes=[(cpu_kb, "0-71"), (0, "")],
            coherent_param='"driver"',
            cpu_manager=self.NONE_CPU_MANAGER,
            gpu_model_hint="NVIDIA GH200",
            gpu_memory_mb_hint=98304,
            gpu_count_hint=1,
        )
        self.assertEqual(report["summary"]["status"], "pass")
        self.assertTrue(report["coherent_gpu_candidate"])
        self.assertEqual(report["nvidia"]["coherent_gpu_memory_mode"], "driver")
        self.assertEqual(report["kubelet_cpu_manager_policy"]["status"], "warning")

    def test_scheduler_node_name_keeps_each_hbm_host(self) -> None:
        reports = []
        for env in ({"SLURMD_NODENAME": "node-a"}, {"NODE_NAME": "node-b"}):
            with tempfile.TemporaryDirectory() as tmp:
                write(Path(tmp) / "proc/sys/kernel/hostname", "localhost\n")
                with mock.patch.dict(hbm_memory_exposure.os.environ, env, clear=False):
                    for key in ("SLURMD_NODENAME", "NODE_NAME"):
                        if key not in env:
                            hbm_memory_exposure.os.environ.pop(key, None)
                    reports.append(hbm_memory_exposure.collect_host(root=Path(tmp), harness="slurm"))
        aggregate = hbm_memory_exposure.aggregate_reports(reports, [])
        self.assertEqual(set(aggregate["hosts"]), {"node-a", "node-b"})

    def test_default_check_emits_two_independent_status_lines(self) -> None:
        report = {
            "host": "b300-node-0",
            "summary": {"status": "not_applicable", "failures": [], "warnings": [], "message": "GPU platform is not coherent"},
            "kubelet_cpu_manager_policy": {
                "status": "warning", "failures": [],
                "warnings": ["kubelet CPU Manager policy is none"],
                "message": "kubelet CPU Manager policy is none",
            },
        }
        with mock.patch.object(hbm_memory_exposure, "run_k8s_check", return_value=([report], [])):
            result = hbm_memory_exposure.run_default_check("k8s")
        self.assertEqual(result["hbm_memory_exposure"]["status"], "not_applicable")
        self.assertEqual(result["kubelet_cpu_manager_policy"]["status"], "warning")

        stdout, stderr = io.StringIO(), io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            run_checks.print_check_summary(result)
        self.assertIn("hbm_memory_exposure: NOT_APPLICABLE", stdout.getvalue())
        self.assertIn("kubelet_cpu_manager_policy: WARNING", stdout.getvalue())
        self.assertIn("WARNING: kubelet_cpu_manager_policy warning", stderr.getvalue())

    def test_check_errors_do_not_create_cpu_manager_warning(self) -> None:
        for harness, cpu_status, error in (
            ("slurm", "not_applicable", "SLURM_JOB_ID is not set; HBM check only checked the local host"),
            ("k8s", "pass", "gpu-node-1: host check pod did not become Ready"),
        ):
            report = {
                "host": "node-0",
                "summary": {"status": "pass", "failures": [], "warnings": [], "message": "ok"},
                "kubelet_cpu_manager_policy": {"status": cpu_status, "failures": [], "warnings": [], "message": "ok"},
            }
            with self.subTest(harness=harness), mock.patch.object(
                hbm_memory_exposure, f"run_{harness}_check", return_value=([report], [error])
            ):
                result = hbm_memory_exposure.run_default_check(harness)
                self.assertEqual(result["hbm_memory_exposure"]["status"], "warning")
                self.assertEqual(result["kubelet_cpu_manager_policy"]["status"], cpu_status)
                self.assertEqual(result["kubelet_cpu_manager_policy"]["warnings"], [])

    def test_k8s_empty_reports_cpu_manager_status(self) -> None:
        cases = [
            ("transport_failure", ["gpu-node-0: host check pod did not become Ready"], "unknown", "could not be checked"),
            ("no_gpu_nodes", [hbm_memory_exposure.NO_K8S_GPU_NODES], "not_applicable", "no Kubernetes GPU hosts"),
        ]
        for label, errors, expected_status, expected_msg in cases:
            with self.subTest(case=label), mock.patch.object(
                hbm_memory_exposure, "run_k8s_check", return_value=([], errors)
            ):
                result = hbm_memory_exposure.run_default_check("k8s")
                cpu = result["kubelet_cpu_manager_policy"]
                self.assertEqual(cpu["status"], expected_status)
                self.assertEqual(cpu["warnings"], [])
                self.assertIn(expected_msg, cpu["message"])
                if label == "transport_failure":
                    self.assertEqual(result["hbm_memory_exposure"]["status"], "warning")
                    self.assertEqual(cpu["hosts_checked"], 0)


class RunSlurmCheckTests(unittest.TestCase):
    """Stderr policy for srun fan-out: record stderr only as failure evidence."""

    HOST_JSON = json.dumps({"host": "node-0", "summary": {"status": "pass", "failures": [], "warnings": []}})

    def run_check(self, proc: subprocess.CompletedProcess):
        env = {"SLURM_JOB_ID": "42", "SLURM_NNODES": "2"}
        with mock.patch.dict(hbm_memory_exposure.os.environ, env), mock.patch.object(
            hbm_memory_exposure, "run_command", return_value=proc
        ):
            return hbm_memory_exposure.run_slurm_check("slurm")

    def test_benign_stderr_with_clean_exit_keeps_pass(self) -> None:
        second = json.dumps({"host": "node-1", "summary": {"status": "pass", "failures": [], "warnings": []}})
        proc = subprocess.CompletedProcess(
            ["srun"], 0, self.HOST_JSON + "\n" + second + "\n",
            "srun: job 42 has been allocated resources\nWelcome to cluster MOTD\n",
        )
        reports, errors = self.run_check(proc)
        self.assertEqual(errors, [])
        self.assertEqual(len(reports), 2)
        aggregate = hbm_memory_exposure.aggregate_reports(reports, errors)
        self.assertEqual(aggregate["status"], "pass")
        self.assertEqual(aggregate["message"], "HBM exposure check passed")

    def test_short_host_list_does_not_pass(self) -> None:
        proc = subprocess.CompletedProcess(["srun"], 0, self.HOST_JSON + "\n", "")
        reports, errors = self.run_check(proc)
        self.assertEqual([r["host"] for r in reports], ["node-0"])
        self.assertEqual(errors, ["srun HBM check returned 1 of 2 host records"])
        aggregate = hbm_memory_exposure.aggregate_reports(reports, errors)
        self.assertEqual(aggregate["status"], "warning")
        self.assertEqual(aggregate["message"], "srun HBM check returned 1 of 2 host records")

    def test_command_streams_source_to_each_compute_node(self) -> None:
        with mock.patch.dict(
            hbm_memory_exposure.os.environ, {"SLURM_JOB_ID": "42", "SLURM_NNODES": "2"}
        ), mock.patch.object(
            hbm_memory_exposure, "run_command",
            return_value=subprocess.CompletedProcess(["srun"], 0, self.HOST_JSON + "\n", ""),
        ) as runner:
            hbm_memory_exposure.run_slurm_check("slurm")
        command = runner.call_args.args[0]
        self.assertIn("--input=all", command)
        self.assertTrue(runner.call_args.kwargs["input_text"])
        self.assertNotIn(str(Path(hbm_memory_exposure.__file__).resolve()), command)

    def test_nonzero_exit_and_empty_stdout_record_stderr(self) -> None:
        nonzero = subprocess.CompletedProcess(
            ["srun"], 1, self.HOST_JSON + "\n",
            "srun: error: node-1: task 1: Exited with exit code 1\n",
        )
        reports, errors = self.run_check(nonzero)
        self.assertEqual(len(reports), 1)
        self.assertIn("srun host check exited 1; parsing any completed host output", errors)
        self.assertIn("srun: error: node-1: task 1: Exited with exit code 1", errors)

        empty = subprocess.CompletedProcess(["srun"], 0, "", "srun: error: fan-out produced nothing\n")
        reports, errors = self.run_check(empty)
        self.assertEqual(reports, [])
        self.assertIn("srun: error: fan-out produced nothing", errors)
        self.assertIn("srun HBM check returned no host JSON; no compute node was checked", errors)


class AggregateReportsTests(unittest.TestCase):
    def test_check_errors_prevent_pass_with_or_without_reports(self) -> None:
        report = {"host": "node-0", "summary": {"status": "pass", "failures": [], "warnings": []}}
        with_report = hbm_memory_exposure.aggregate_reports(
            [report], ["node-1: host check pod did not become Ready"]
        )
        self.assertEqual(with_report["status"], "warning")
        self.assertIn("node-1: host check pod did not become Ready", with_report["warnings"])
        self.assertEqual(with_report["message"], "node-1: host check pod did not become Ready")

        no_report = hbm_memory_exposure.aggregate_reports(
            [], ["srun HBM check returned no host JSON; no compute node was checked"]
        )
        self.assertEqual(no_report["status"], "warning")
        self.assertEqual(no_report["hosts_checked"], 0)
        self.assertEqual(no_report["message"], "srun HBM check returned no host JSON; no compute node was checked")
