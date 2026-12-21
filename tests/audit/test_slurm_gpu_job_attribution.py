"""Tests for the Slurm per-job GPU attribution check."""

from __future__ import annotations

import json
import re
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
AUDIT_SCRIPTS = REPO_ROOT / "cmax" / "scripts" / "1-audit"
SLURM_SCRIPT = AUDIT_SCRIPTS / "cluster-audit-slurm.sh"
COMMON_PATH = AUDIT_SCRIPTS / "audit-common.sh"

sys.path.insert(0, str(REPO_ROOT))
import bashtest  # noqa: E402
from cmax import audit_report, runtime_paths  # noqa: E402

audit_findings = bashtest.load_python_script(
    AUDIT_SCRIPTS / "audit_findings.py", "audit_findings_slurm_gpu_job_attribution"
)
KEY = "healthChecks.monitoringStack.gpuMetricsJobAttributionStatus"
JOB_ID = "4242"

# dcgm-exporter adds hpc_job only to GPUs whose mapping file names a job.
METRICS = """\
# HELP DCGM_FI_DEV_GPU_UTIL GPU utilization (in %).
# TYPE DCGM_FI_DEV_GPU_UTIL gauge
DCGM_FI_DEV_GPU_UTIL{{gpu="0",UUID="GPU-0",device="nvidia0",Hostname="gpu-1"{label}}} 97
DCGM_FI_DEV_GPU_UTIL{{gpu="1",UUID="GPU-1",device="nvidia1",Hostname="gpu-1"}} 0
"""

TRES_CONFIG = """\
AccountingStorageTRES   = cpu,mem,energy,node,billing,gres/gpu,gres/gpumem,gres/gpuutil
AccountingStorageType   = accounting_storage/slurmdbd
JobAcctGatherType       = jobacct_gather/cgroup
"""
NO_TRES_CONFIG = """\
AccountingStorageTRES   = cpu,mem,energy,node,billing,gres/gpu:h100
AccountingStorageType   = accounting_storage/slurmdbd
JobAcctGatherType       = jobacct_gather/cgroup
"""


def _worker(curl: str, job_id: str | None, gres_conf: str | None) -> tuple[dict, list]:
    block = bashtest.extract_block(
        AUDIT_SCRIPTS / "host-check.sh",
        "# --- Per-job GPU attribution ---",
        'echo "WORKER_GRES_AUTODETECT=${WORKER_GRES_AUTODETECT}"',
    )
    with tempfile.TemporaryDirectory() as tmp:
        metrics = Path(tmp) / "metrics"
        metrics.write_text(curl)
        if gres_conf is not None:
            (Path(tmp) / "gres.conf").write_text(gres_conf)
        run = bashtest.run_bash(
            block,
            stubs={"curl": f'cat "{metrics}"' if curl != "exit 7" else "exit 7"},
            env={"SLURM_CONF": f"{tmp}/slurm.conf", **({"SLURM_JOB_ID": job_id} if job_id else {})},
        )
        assert run.returncode == 0, run.stderr
        return dict(line.split("=", 1) for line in run.stdout.splitlines()), run.calls("curl")


def _collect(env: dict[str, str], config: str) -> dict:
    block = bashtest.extract_block(SLURM_SCRIPT, "# Per-job GPU attribution", "\nfi\n")
    run = bashtest.run_bash(
        f'source "{COMMON_PATH}"\n'
        + bashtest.extract_function(SLURM_SCRIPT, "slurm_gpu_usage_accounting")
        + bashtest.extract_function(SLURM_SCRIPT, "slurm_gpu_job_attribution_status")
        + 'SLURM_CONFIG_FULL="$CONFIG"\n'
        + block
        + "build_audit_json 2>/dev/null\n",
        env={"CONFIG": config, "GPU_PARTITION": "gpu", **env},
        timeout=120,
    )
    assert run.returncode == 0, run.stderr
    match = re.search(r'"monitoringStack": (\{[^}]*\})', run.stdout)
    assert match, "build_audit_json did not write healthChecks.monitoringStack"
    return json.loads(match.group(1))


def _graded(stack: dict) -> tuple[list, dict]:
    values = {"audit": {"type": "slurm"}, "healthChecks": {"monitoringStack": stack}}
    findings = [f for f in audit_findings.detect_findings(values) if f.key == KEY]
    statuses = {
        harness: {
            c.key: c.status for c in audit_report.evaluate(
                {"audit_data": values}, runtime_paths.package_runtime_root(), harness=harness
            )
        }.get(KEY)
        for harness in ("slurm", "k8s", "standalone")
    }
    return findings, statuses


class WorkerEvidenceTests(unittest.TestCase):
    def test_job_label_and_gres_autodetect(self) -> None:
        cases = [
            ("label for this job", METRICS.format(label=f',hpc_job="{JOB_ID}"'), JOB_ID,
             "AutoDetect=nvml\nName=gpu Type=h100 File=/dev/nvidia[0-7]\n", "true", "nvml"),
            ("label for another job", METRICS.format(label=',pod_label_hpc_job="4242",hpc_job="17"'), JOB_ID,
             "NodeName=gpu[01-04] AutoDetect=nvml\n", "false", "node-specific"),
            ("no job label", METRICS.format(label=""), JOB_ID,
             "# AutoDetect=nvml\nName=gpu File=/dev/nvidia0\n", "false", "none"),
            ("exporter unreachable", "exit 7", JOB_ID, None, "unknown", "unknown"),
            ("not inside a Slurm job", METRICS.format(label=f',hpc_job="{JOB_ID}"'), None,
             "AutoDetect=off\n", "unknown", "off"),
        ]
        for name, curl, job_id, gres_conf, label, autodetect in cases:
            with self.subTest(case=name):
                values, curl_calls = _worker(curl, job_id, gres_conf)
                self.assertEqual(values["WORKER_DCGM_HPC_JOB_LABEL"], label)
                self.assertEqual(values["WORKER_GRES_AUTODETECT"], autodetect)
                self.assertEqual(len(curl_calls), 1 if job_id else 0)


class CollectorToReportTests(unittest.TestCase):
    def test_status_method_finding_and_report(self) -> None:
        nvml = {"WORKER_GRES_AUTODETECT": "nvml"}
        cases = [
            ("dcgm job label", {"WORKER_DCGM_HPC_JOB_LABEL": "true"}, "", "pass", "dcgm-hpc-job"),
            ("gpu usage accounting", {"WORKER_DCGM_HPC_JOB_LABEL": "false", **nvml},
             TRES_CONFIG, "pass", "slurm-gpu-tres"),
            ("no label and no gres/gpu TRES", {"WORKER_DCGM_HPC_JOB_LABEL": "false", **nvml},
             NO_TRES_CONFIG, "fail", "none"),
            ("no exporter on the worker host", {"DCGM_EXPORTER_DETECTED": "false", **nvml},
             TRES_CONFIG.replace("jobacct_gather/cgroup", "jobacct_gather/none"), "fail", "none"),
            ("no exporter on an AMD worker", {"DCGM_EXPORTER_DETECTED": "false", "AMD_GPUS_PRESENT": "true"},
             NO_TRES_CONFIG, "unknown", "none"),
            ("node-specific AutoDetect", {"WORKER_DCGM_HPC_JOB_LABEL": "false",
                                          "WORKER_GRES_AUTODETECT": "node-specific"},
             TRES_CONFIG, "unknown", "none"),
            ("Slurm config not read", {"WORKER_DCGM_HPC_JOB_LABEL": "false", **nvml}, "", "unknown", "none"),
        ]
        for name, env, config, status, method in cases:
            with self.subTest(case=name):
                stack = _collect(env, config)
                self.assertEqual(stack["gpuMetricsJobAttributionStatus"], status)
                self.assertEqual(stack["gpuMetricsJobAttributionMethod"], method)
                findings, statuses = _graded(stack)
                self.assertEqual(
                    [f.title for f in findings],
                    {
                        "pass": [],
                        "fail": ["GPU use is not attributed to Slurm jobs"],
                        "unknown": ["Per-job GPU attribution could not be verified"],
                    }[status],
                )
                self.assertEqual(statuses, {
                    "slurm": audit_report.PASS if status == "pass" else audit_report.WARNING,
                    "k8s": audit_report.SKIPPED,
                    "standalone": audit_report.SKIPPED,
                })

    def test_no_gpu_partition_is_not_applicable(self) -> None:
        stack = _collect({"GPU_PARTITION": "", "WORKER_DCGM_HPC_JOB_LABEL": "false"}, NO_TRES_CONFIG)
        self.assertEqual(stack["gpuMetricsJobAttributionStatus"], "not_applicable")
        self.assertEqual(_graded(stack)[0], [])


if __name__ == "__main__":
    unittest.main()
