"""Shell helpers in the audit collectors."""

from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path

import pytest

import bashtest

AUDIT = Path(__file__).resolve().parents[2] / "cmax" / "scripts" / "1-audit"
COMMON = AUDIT / "audit-common.sh"


def source_common(script: str, **kwargs) -> bashtest.BashRun:
    run = bashtest.run_bash(f'source "{COMMON}"\n{script}', **kwargs)
    assert run.returncode == 0, run.stderr
    return run


@pytest.mark.parametrize(
    "value, lowered", [("NEEDED", "needed"), ("Pending", "pending"), ("n/a", "n/a"), ("", "")]
)
def test_audit_to_lower_avoids_bash4_expansion(value, lowered):
    run = bashtest.run_bash(bashtest.extract_function(COMMON, "audit_to_lower") + f"\naudit_to_lower {value!r}")
    assert run.returncode == 0, run.stderr
    assert run.stdout == lowered


@pytest.mark.parametrize(
    "output, failed",
    [
        ("pyxis: imported docker image\nworker: /bin/true completed", "false"),
        ("error: pyxis: container start failed with error code: 1", "true"),
        ("error: pyxis: couldn't start container", "true"),
        ("error: pyxis: failed to import docker image", "true"),
        ("enroot-nsenter: failed to create user namespace: Permission denied", "true"),
        ("enroot-aufs2ovlfs: failed to create ovlfs whiteout: Operation not permitted", "true"),
    ],
)
def test_pyxis_output_with_a_zero_exit_can_still_fail(output, failed):
    run = source_common('pyxis_check_output_has_failure "$OUT"', env={"OUT": output})
    assert run.stdout.strip() == failed


def test_pyxis_failure_lines_keep_only_definitive_errors():
    errors = ["error: pyxis: container start failed with error code: 1", "error: pyxis: couldn't start container"]
    output = "\n".join(["pyxis: imported docker image", *errors])
    run = source_common('pyxis_check_failure_lines "$OUT"', env={"OUT": output})
    assert run.stdout.splitlines() == errors


@pytest.mark.parametrize(
    "env, image",
    [
        ({"AMD_GPUS_PRESENT": "true"}, "rocm#image"),
        ({"AMD_GPUS_PRESENT": "false"}, "ngc#image"),
        ({"AMD_GPUS_PRESENT": "true", "CLUSTERMAX_PYXIS_CHECK_IMAGE": "custom#check"}, "custom#check"),
    ],
)
def test_pyxis_check_image_follows_the_gpu_vendor(env, image):
    env = {"CLUSTERMAX_CONTAINER_ROCM_PYTORCH": "rocm#image", "CLUSTERMAX_CONTAINER_NGC_PYTORCH": "ngc#image", **env}
    run = bashtest.run_bash(
        bashtest.extract_function(COMMON, "select_pyxis_check_image") + "\nselect_pyxis_check_image", env=env
    )
    assert run.returncode == 0, run.stderr
    assert run.stdout.strip() == image


@pytest.mark.parametrize("cli, partition, code", [("true", "gpu", 0), ("true", "", 1), ("false", "gpu", 1)])
def test_pyxis_worker_test_needs_the_cli_and_a_gpu_partition(cli, partition, code):
    run = bashtest.run_bash(f'source "{COMMON}"\npyxis_worker_test_should_run {cli} "{partition}"')
    assert run.returncode == code, run.stderr


def test_worker_mount_namespace_is_recorded_as_findmnt_json():
    inventory = {"filesystems": [{"source": "/dev/sda[/var/lib/slurm]", "target": "/etc/slurm", "fstype": "ext4", "options": "rw"}]}
    payload = json.dumps(inventory, separators=(",", ":"))
    run = bashtest.run_bash(
        bashtest.extract_function(AUDIT / "host-check.sh", "collect_slurm_mount_namespace")
        + "\ncollect_slurm_mount_namespace",
        stubs={"findmnt": f"printf '%s\\n' '{payload}'"},
    )
    assert run.returncode == 0, run.stderr
    assert json.loads(run.stdout.removeprefix("WORKER_MOUNTS_JSON=")) == inventory


@pytest.mark.parametrize("points", [(5,), (4, 5)])
def test_kubernetes_node_info_supplies_the_kernel_when_host_check_fails(points):
    nodes = {"items": [
        {"status": {"nodeInfo": {"kernelVersion": "5.15.0-185-generic", "osImage": f"Ubuntu 22.04.{p} LTS"}}}
        for p in points
    ]}
    run = source_common(
        "HP_GUEST_KERNEL_RUNNING=unknown HP_OS_ID=unknown HP_OS_VERSION_ID=unknown\n"
        'apply_k8s_nodeinfo_kernel_fallback "$NODES_JSON"\n'
        'printf "%s\\n" "$HP_GUEST_KERNEL_RUNNING" "$HP_OS_ID" "$HP_OS_VERSION_ID"\n',
        env={"NODES_JSON": json.dumps(nodes)},
    )
    assert run.stdout.splitlines() == ["5.15.0-185-generic", "ubuntu", "22.04"]


EXPORTER_PODS = json.dumps({"items": [
    {"metadata": {"name": "slurm-worker-gpu-0"}, "spec": {"nodeName": "gpu-node-1", "containers": [
        {"name": "slurmd", "image": "ghcr.io/slinkyproject/slurmd:25.05"}]}},
    {"metadata": {"name": "nvidia-dcgm-exporter-abcde"}, "spec": {"nodeName": "gpu-node-1", "containers": [
        {"name": "nvidia-dcgm-exporter", "image": "nvcr.io/nvidia/k8s/dcgm-exporter:4.5.1-4.8.0-ubuntu22.04"}]}},
]})


@pytest.mark.parametrize(
    "slurm_node, kubectl, version",
    [
        ("slurm-worker-gpu-0", f"echo '{EXPORTER_PODS}'", "4.8.0"),
        ("gpu-001", f"echo '{EXPORTER_PODS}'", "unknown"),
        ("slurm-worker-gpu-0", "exit 1", "unknown"),
    ],
)
def test_slurm_on_kubernetes_reads_the_exporter_tag_through_kubectl(slurm_node, kubectl, version):
    run = source_common(
        f'WORKLOAD_DIR="{AUDIT}"\ndcgm_exporter_from_kubectl slurm\n'
        'build_security_version_audit "" 580.159.03 1.19.1 1.3.6 29.4.3 nvidia 13.1\n',
        stubs={"kubectl": kubectl, "sinfo": f"echo {slurm_node}"},
    )
    exporter = json.loads(run.stdout)["dcgmExporter"]
    assert exporter["version"] == version
    if version == "unknown":
        assert exporter["status"] == "unknown" and exporter["versionUnavailableDetail"]
    else:
        assert exporter["versionSource"] == "kubectl_image_tag" and exporter["status"] != "unknown"


K8S_DRIVER_GATE = bashtest.extract_block(
    AUDIT / "cluster-audit-k8s.sh",
    'NVIDIA_MAY_2026_DRIVER_VERSION="unknown"',
    '[[ -n "$NVIDIA_MAY_2026_DRIVER_VERSION" ]] || NVIDIA_MAY_2026_DRIVER_VERSION="unknown"',
)


@pytest.mark.parametrize(
    "variables, expected",
    [
        ({"GPU_VENDOR": "nvidia", "DRIVER_VERSION": "580.159.03"}, "580.159.03"),
        ({"DRIVER_VERSION": "580.159.03"}, "580.159.03"),
        ({"GPU_VENDOR": "amd", "DRIVER_VERSION": "6.16.13"}, "unknown"),
        ({"GPU_VENDOR": "nvidia"}, "unknown"),
        ({"GPU_VENDOR": "nvidia", "DRIVER_VERSION": ""}, "unknown"),
    ],
)
def test_nvidia_bulletin_driver_field_carries_only_an_nvidia_driver(variables, expected):
    assignments = "".join(f'{key}="{value}"\n' for key, value in variables.items())
    run = bashtest.run_bash(assignments + K8S_DRIVER_GATE + 'printf "%s\\n" "$NVIDIA_MAY_2026_DRIVER_VERSION"\n')
    assert run.returncode == 0, run.stderr
    assert run.stdout.strip() == expected


@pytest.mark.parametrize(
    "message",
    [
        "",
        'failed to provision volume with StorageClass "example-rwx"',
        "mount failed: exit status 32\nMounting arguments: -t nfs server:/data",
        'path C:\\scratch\\results\tcontains "quotes" and Unicode →',
    ],
)
def test_pvc_event_message_stays_valid_collector_json(message):
    block = re.search(r'    "pvcTest": \{.*?\n    \},', (AUDIT / "cluster-audit-k8s.sh").read_text(), re.DOTALL)
    assert block is not None
    script = "cat <<EOF\n{\n" + block.group(0).rstrip(",") + "\n}\nEOF\n"
    run = subprocess.run(
        ["bash", "-c", script], env={"PVC_TEST_RESULT": "warning", "PVC_TEST_MESSAGE": message},
        capture_output=True, text=True, check=True,
    )
    assert json.loads(run.stdout)["pvcTest"] == {"result": "warning", "message": message}
