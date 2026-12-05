#!/usr/bin/env python3
"""Executable tests for the fleet security stage."""

from __future__ import annotations

import json
import shlex
import tempfile
import unittest
from pathlib import Path

import pytest

import bashtest
from cmax import security


AUDIT_ROOT = Path(__file__).resolve().parents[2] / "cmax" / "scripts" / "1-audit"
FLEET = AUDIT_ROOT / "security-fleet.sh"
SAMPLED_JSON = {
    "securityVersions": {},
    "security": {
        "pciePassthrough": {"guestIommuGroupCount": 3, "hostVerificationRequired": True}
    },
}


def merge_script(
    harness: str, sampled: str, container: str, output: Path, sampled_json: dict | None = None
) -> str:
    host_file = output.with_suffix(".host")
    container_file = output.with_suffix(".container")
    json_file = output.with_suffix(".sampled.json")
    host_file.write_text(sampled)
    container_file.write_text(container)
    json_file.write_text(json.dumps(SAMPLED_JSON if sampled_json is None else sampled_json))
    return f"""
set -o pipefail
WORKLOAD_DIR={shlex.quote(str(AUDIT_ROOT))}
. "$WORKLOAD_DIR/audit-common.sh"
. "$WORKLOAD_DIR/security-fleet.sh"
trap cleanup_k8s_security_pod EXIT
JSON_OUTPUT=$(cat {shlex.quote(str(json_file))})
SAMPLED=$(cat {shlex.quote(str(host_file))})
CONTAINER_CHECK_OUTPUT=$(cat {shlex.quote(str(container_file))})
WORKER_HOSTNAME=$(sed -n 's/^WORKER_HOSTNAME=//p' <<< "$SAMPLED" | head -1)
merge_security_fleet {harness} "$SAMPLED"
printf '%s\\n' "$JSON_OUTPUT" > {shlex.quote(str(output))}
"""


ROCM_COUNTER_ACCESS_STATE = bashtest.extract_function(
    AUDIT_ROOT / "audit-common.sh", "rocm_counter_access_state"
)


@pytest.mark.parametrize(
    ("kfd_access", "render_access", "expected"),
    (
        ("allowed", "allowed", "allowed"),
        ("denied", "allowed", "denied"),
        ("allowed", "denied", "denied"),
        ("absent", "allowed", "denied"),
        ("allowed", "absent", "denied"),
        ("unknown", "allowed", "untested"),
    ),
)
def test_rocm_counter_access_state(
    kfd_access: str, render_access: str, expected: str
) -> None:
    run = bashtest.run_bash(
        ROCM_COUNTER_ACCESS_STATE + f"\nrocm_counter_access_state {kfd_access} {render_access}"
    )
    assert run.returncode == 0, run.stderr
    assert run.stdout.strip() == expected


SLURM_HOST = """\
WORKER_HOSTNAME={node}
WORKER_GPU_MODEL=NVIDIA-H100-80GB-HBM3
WORKER_GPU_COUNT=8
WORKER_DRIVER_VERSION=580.159.03
WORKER_SECURITY_GPU_INVENTORY_COMPLETE=true
WORKER_SECURITY_NVIDIA_GPU_PRESENT=true
WORKER_OS_ID=ubuntu
WORKER_OS_VERSION_ID=24.04
WORKER_GUEST_KERNEL_RUNNING=6.8.0-138-generic
WORKER_PCIE_SCAN_COMPLETE=true
WORKER_PCIE_VFIO_DEVICES=0
WORKER_PCIE_UNSAFE_GROUPS=0
"""
SLURM_BMC = """\
WORKER_IPMITOOL_PATH=/usr/bin/ipmitool
WORKER_IPMI_PROBE_UID=1000
WORKER_IPMI_PROBE_USER=auditor
WORKER_IPMI_DEVICES=/dev/ipmi0,root,root,600,char;
WORKER_IPMI_MC_INFO=blocked
WORKER_IPMI_CHASSIS_STATUS=blocked
WORKER_IPMI_SUDO={sudo}
WORKER_IPMI_SUDO_MC_INFO={outcome}
WORKER_IPMI_SUDO_CHASSIS_STATUS={outcome}
"""
SLURM_CONTAINER = """\
WORKER_CONTAINER_HOSTNAME={node}
WORKER_CONTAINER_SECURITY_DOCKER_VERSION={docker}
WORKER_CONTAINER_SECURITY_NCT_VERSION=1.19.1
WORKER_CONTAINER_SECURITY_RUNC_VERSION=1.3.6
"""


class SlurmSecurityFleetTests(unittest.TestCase):
    def test_full_collector_stage_reads_every_host_and_handles_large_json(self) -> None:
        # Exceed Linux's 128 KiB single-argument limit to guard against jq argv overflow.
        padding = "x" * 300_000
        sampled_json = {
            "securityVersions": {"docker": {"status": "pass", "note": padding}},
            "security": {
                "pciePassthrough": {"guestIommuGroupCount": 3, "hostVerificationRequired": True},
                "note": padding,
            },
        }
        payload, run = self.run_slurm_merge(sampled_json)
        self.assertEqual(payload["security"]["note"], padding)
        pwnescape = payload["security"]["pwnescape"]
        self.assertEqual(pwnescape["scope"], "fleet")
        roles = {(host["node"], host["role"]) for host in pwnescape["hosts"]}
        self.assertIn(("gpu-a", "worker"), roles)
        self.assertIn(("gpu-b", "worker"), roles)
        self.assertIn(("ctl-0", "control-plane"), roles)
        self.assertEqual(payload["security"]["kvmSvm"]["scope"], "fleet")
        self.assertEqual(payload["security"]["januscape"]["scope"], "fleet")
        docker = payload["securityVersions"]["docker"]
        self.assertEqual(docker["fleet"]["hostsChecked"], 2)
        self.assertEqual({host["node"] for host in docker["fleet"]["hosts"]}, {"gpu-a", "gpu-b"})
        self.assertEqual(
            payload["security"]["pciePassthrough"],
            {
                "guestIommuGroupCount": 3,
                "hostVerificationRequired": True,
                "inventoryComplete": True,
                "vfioDevices": 0,
                "unsafeGroups": 0,
                "scope": "sampled-worker-host",
            },
        )
        self.assertEqual(len(run.calls("srun")), 4)

    def test_bmc_fleet_counts_each_identity_on_each_gpu_node(self) -> None:
        payload, _ = self.run_slurm_merge()
        bmc = payload["security"]["bmcIpmi"]
        self.assertEqual((bmc["harness"], bmc["nodesTotal"], bmc["exposedNodes"]), ("slurm", 2, ["gpu-b"]))
        self.assertEqual(bmc["accessPaths"], ["audit-account", "sudo"])
        self.assertNotIn("other-compute-nodes", bmc["notTested"])
        user, root = bmc["identities"]
        self.assertEqual((user["readNodes"], user["blockedNodes"]), ([], ["gpu-a", "gpu-b"]))
        self.assertEqual((root["readNodes"], root["notRunNodes"]), (["gpu-b"], ["gpu-a"]))
        status, observed, _ = security._bmc_ipmi(payload)
        self.assertEqual(status, security.CRITICAL)
        self.assertIn("root through sudo -n read the BMC over the in-band host interface on 1/2 GPU compute nodes (gpu-b)", observed)
        self.assertIn("audit user auditor (uid 1000) was blocked on 2/2 GPU compute nodes", observed)

        limited, run = self.run_slurm_merge(env={"CLUSTERMAX_AUDIT_SECURITY_HOST_LIMIT": "1"})
        bmc = limited["security"]["bmcIpmi"]
        self.assertEqual((bmc["unassessedNodes"], bmc["nodeCoverageComplete"]), (["gpu-b"], False))
        self.assertIn("other-compute-nodes", bmc["notTested"])
        self.assertEqual(security._bmc_ipmi(limited)[0], security.WARNING)
        self.assertIn("BMC and IPMI: gpu-b: not assessed", run.stdout)

    def run_slurm_merge(self, sampled_json: dict | None = None, env: dict | None = None):
        srun_stub = (
            'node=unknown; prev=""\n'
            'for arg in "$@"; do [[ "$prev" == "-w" ]] && node="$arg"; prev="$arg"; done\n'
            'payload=$(cat)\n'
            'if grep -q WORKER_CONTAINER_SECURITY_DOCKER_VERSION <<< "$payload"; then\n'
            "  printf 'WORKER_CONTAINER_HOSTNAME=%s\\nWORKER_CONTAINER_SECURITY_DOCKER_VERSION=29.0.0\\n"
            "WORKER_CONTAINER_SECURITY_NCT_VERSION=1.19.1\\nWORKER_CONTAINER_SECURITY_RUNC_VERSION=1.3.6\\n' \"$node\"\n"
            'else\n'
            "  printf 'WORKER_HOSTNAME=%s\\nWORKER_OS_ID=ubuntu\\nWORKER_OS_VERSION_ID=24.04\\n"
            "WORKER_GUEST_KERNEL_RUNNING=6.8.0-138-generic\\nWORKER_DRIVER_VERSION=580.159.03\\n' \"$node\"\n"
            f"  printf '%b' {SLURM_BMC.format(sudo='available', outcome='allowed')!r}\n"
            'fi\n'
        )
        sinfo_stub = (
            'case "$*" in\n'
            "  *'%N|%P|%G'*) printf 'gpu-a|gpu|gpu:8\\ngpu-b|gpu|gpu:8\\n' ;;\n"
            "  *) printf 'gpu-a|gpu\\ngpu-b|gpu\\n' ;;\n"
            'esac\n'
        )
        scontrol_stub = (
            'case "$*" in\n'
            "  'show config') echo 'SlurmctldHost[0] = ctl-0(10.0.0.1)' ;;\n"
            'esac\n'
        )
        ssh_stub = (
            "printf 'WORKER_HOSTNAME=ctl-0\\nWORKER_GUEST_KERNEL_RUNNING=6.8.0-138-generic\\n'\n"
        )
        sampled = SLURM_HOST.format(node="gpu-a") + SLURM_BMC.format(
            sudo="no-passwordless-sudo", outcome="not-run"
        )
        container = SLURM_CONTAINER.format(node="gpu-a", docker="29.5.3")
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "audit.json"
            run = bashtest.run_bash(
                merge_script("slurm", sampled, container, output, sampled_json),
                stubs={
                    "srun": srun_stub,
                    "sinfo": sinfo_stub,
                    "scontrol": scontrol_stub,
                    "ssh": ssh_stub,
                },
                env={"SLURM_JOB_ID": "", "SLURM_JOB_NODELIST": "", **(env or {})},
                timeout=60,
            )
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            self.assertNotIn("Argument list too long", run.stdout + run.stderr)
            payload = json.loads(output.read_text())
        return payload, run


class StandaloneSecurityFleetTests(unittest.TestCase):
    def test_standalone_adds_pcie_inventory_and_reads_no_other_host(self) -> None:
        sampled = SLURM_HOST.format(node="box")
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "audit.json"
            run = bashtest.run_bash(
                merge_script("standalone", sampled, "", output),
                stubs={"srun": "exit 99\n", "kubectl": "exit 99\n", "sinfo": "exit 99\n"},
                timeout=30,
            )
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            payload = json.loads(output.read_text())
        self.assertEqual(payload["securityVersions"], {})
        self.assertNotIn("pwnescape", payload["security"])
        self.assertTrue(payload["security"]["pciePassthrough"]["inventoryComplete"])
        self.assertEqual(run.calls("srun"), [])
        self.assertEqual(run.calls("kubectl"), [])


class KubernetesSecurityFleetTests(unittest.TestCase):
    def test_full_collector_stage_visits_every_node_once(self) -> None:
        nodes = {
            "items": [
                {
                    "metadata": {
                        "name": "gpu-node-01",
                        "labels": {
                            "nvidia.com/gpu.product": "NVIDIA-H100-80GB-HBM3",
                            "nvidia.com/cuda.driver.major": "580",
                            "nvidia.com/cuda.driver.minor": "159",
                            "nvidia.com/cuda.driver.rev": "03",
                            "nvidia.com/cuda.runtime.major": "13",
                            "nvidia.com/cuda.runtime.minor": "1",
                        },
                    },
                    "status": {
                        "capacity": {"nvidia.com/gpu": "8"},
                        "allocatable": {"nvidia.com/gpu": "8"},
                        "nodeInfo": {"containerRuntimeVersion": "containerd://1.7.27-k3s1"},
                    },
                },
                {"metadata": {"name": "worker-node-02", "labels": {}}, "status": {"capacity": {}}},
                {"metadata": {"name": "worker-node-03", "labels": {}}, "status": {"capacity": {}}},
                {
                    "metadata": {
                        "name": "control-plane-01",
                        "labels": {"node-role.kubernetes.io/control-plane": ""},
                    },
                    "status": {"capacity": {}},
                },
            ]
        }
        pods = {
            "items": [
                {
                    "spec": {
                        "containers": [
                            {
                                "name": "dcgm-exporter",
                                "image": "nvcr.io/nvidia/k8s/dcgm-exporter:4.5.3-4.8.2-ubuntu22.04",
                            }
                        ]
                    }
                }
            ]
        }
        host_evidence = """\
WORKER_HOSTNAME=gpu-node-01
WORKER_GPU_MODEL=NVIDIA-H100-80GB-HBM3
WORKER_GPU_COUNT=8
WORKER_GPU_MEMORY=81559
WORKER_DRIVER_VERSION=580.159.03
WORKER_CUDA_VERSION=13.1
WORKER_NVCC_VERSION=13.1
WORKER_AMD_GPU_MODEL=unknown
WORKER_AMD_GPU_COUNT=0
WORKER_AMD_DRIVER_VERSION=unknown
WORKER_SECURITY_GPU_INVENTORY_COMPLETE=true
WORKER_SECURITY_NVIDIA_GPU_PRESENT=true
WORKER_SECURITY_NIC_INVENTORY_COMPLETE=true
WORKER_RDMA_LINK_LAYERS=Ethernet
WORKER_IB_DEVICES=mlx5_0
WORKER_DCGM_VERSION=4.5.3
WORKER_GUEST_KERNEL_RUNNING=6.8.0-138-generic
WORKER_GUEST_KERNEL_NEWEST_INSTALLED=6.8.0-138-generic
WORKER_GUEST_KERNEL_NEWER_INSTALLED=false
WORKER_GUEST_REBOOT_REQUIRED=false
WORKER_FRAGNESIA_STATUS=pass
WORKER_FRAGNESIA_ABI_FLOOR=6.8.0-124.124
WORKER_NESTED_CPU_EXPOSED=false
WORKER_KVM_DEVICE=false
WORKER_NESTED_MODULE=none
WORKER_NESTED_ENABLED=false
WORKER_JANUSCAPE_EXPOSED=false
WORKER_JANUSCAPE_STATUS=not-applicable
WORKER_QEMU_CVE_2024_3446_STATUS=not-applicable
WORKER_VMSCAPE_STATUS=not-applicable
WORKER_VIRT_TYPE=kvm
WORKER_VIRT_GUEST=true
WORKER_VIRTIO_SERIAL=false
WORKER_IOMMU_GROUPS=0
WORKER_NVLINK_EXPOSED=true
WORKER_NVLINK_TOPOLOGY_CHECKED=true
WORKER_NVIDIA_MAY_2026_PATCHED=true
WORKER_IPMITOOL_PATH=
WORKER_IPMI_USER_ACCESS=not-installed
WORKER_IPMI_SUDO_ACCESS=not-installed
"""
        container_evidence = """\
WORKER_CONTAINER_HOSTNAME=gpu-node-01
WORKER_CONTAINER_SECURITY_DOCKER_VERSION=29.8.0
WORKER_CONTAINER_SECURITY_NCT_VERSION=1.19.1
WORKER_CONTAINER_SECURITY_RUNC_VERSION=1.3.6
"""
        kubectl_stub = (
            'case "$*" in\n'
            f'  "get nodes"*) printf \'%s\\n\' {json.dumps(nodes)!r} ;;\n'
            f'  "get pods --all-namespaces"*) printf \'%s\\n\' {json.dumps(pods)!r} ;;\n'
            '  "get pods -A"*) printf \'{"items": []}\\n\' ;;\n'
            '  "apply "*) cat >/dev/null ;;\n'
            '  "wait "*) exit 0 ;;\n'
            '  "exec "*)\n'
            '    payload=$(cat)\n'
            '    if grep -q WORKER_CONTAINER_HOSTNAME <<< "$payload"; then\n'
            f"      printf '%b' {container_evidence!r}\n"
            '    elif [[ "${payload##*$\'\\n\'}" == bmc_ipmi_probe ]]; then\n'
            '      grep -q \'ipmi_outcome "$tool" mc info\' <<< "$payload" || exit 96\n'
            '      grep -q \'ipmi_outcome "$tool" chassis status\' <<< "$payload" || exit 96\n'
            "      printf '%s\\n' 'WORKER_VIRT_GUEST=false' 'WORKER_IPMITOOL_PATH=/usr/bin/ipmitool' "
            "'WORKER_IPMI_PROBE_UID=0' 'WORKER_IPMI_PROBE_USER=root' "
            "'WORKER_IPMI_DEVICES=/dev/ipmi0,root,root,600,char;' "
            "'WORKER_IPMI_MC_INFO=allowed' 'WORKER_IPMI_CHASSIS_STATUS=allowed'\n"
            '    else\n'
            f"      printf '%b' {host_evidence!r}\n"
            '    fi\n'
            '    ;;\n'
            '  "delete "*) exit 0 ;;\n'
            '  *) echo "unexpected kubectl call: $*" >&2; exit 97 ;;\n'
            'esac\n'
        )

        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "audit.json"
            run = bashtest.run_bash(
                merge_script("k8s", host_evidence, "", output),
                stubs={"kubectl": kubectl_stub},
                env={"CLUSTERMAX_AUDIT_K8S_BMC_NODE_LIMIT": "2"},
                timeout=30,
            )
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            payload = json.loads(output.read_text())

        self.assertEqual(payload["securityVersions"]["nvidiaDriver"]["fleet"]["hostsChecked"], 1)
        self.assertEqual(payload["runtimeSoftware"]["cudaToolkit"]["node"], "gpu-node-01")
        containerd = payload["securityVersions"]["containerd"]
        self.assertEqual(containerd["version"], "1.7.27-k3s1")
        self.assertEqual(containerd["status"], "fail")
        self.assertEqual(containerd["fleet"]["worstHost"], "gpu-node-01")
        exec_calls = [call for call in run.calls("kubectl") if call[0] == "exec"]
        self.assertEqual(len(exec_calls), 8)
        pwnescape = payload["security"]["pwnescape"]
        self.assertEqual(pwnescape["scope"], "fleet")
        self.assertEqual(
            {(host["node"], host["role"], host["checked"]) for host in pwnescape["hosts"]},
            {
                ("gpu-node-01", "worker", True),
                ("worker-node-02", "worker", True),
                ("worker-node-03", "worker", True),
                ("control-plane-01", "control-plane", True),
            },
        )
        self.assertTrue(pwnescape["controlPlane"]["coverageComplete"])
        self.assertTrue(pwnescape["coverageComplete"])
        self.assertEqual(pwnescape["status"], "host-version-required")
        for call in exec_calls:
            self.assertIn("CLUSTERMAX_CONTAINER_RUNTIME_SCOPE=host", call)
            self.assertTrue(
                any(
                    argument.startswith("CLUSTERMAX_FRAGNESIA_ABI_MINIMUM=")
                    and not argument.endswith("=unknown")
                    for argument in call
                )
            )
        bmc = payload["security"]["bmcIpmi"]
        self.assertTrue(bmc["exposed"])
        self.assertEqual(bmc["nodesChecked"], 2)
        self.assertEqual(bmc["exposedNodes"], ["gpu-node-01", "worker-node-02"])
        self.assertEqual(bmc["nodesTotal"], 3)
        self.assertFalse(bmc["nodeCoverageComplete"])
        self.assertEqual(bmc["unassessedNodes"], ["worker-node-03"])
        self.assertNotIn("control-plane-01", [host["node"] for host in bmc["hosts"]])
        self.assertTrue(bmc["hosts"][0]["devicePresent"])
        self.assertEqual(bmc["hosts"][0]["chassisStatusAccess"], "allowed")
        probe = bmc["hosts"][0]["probes"][0]
        self.assertEqual((probe["uid"], probe["accessPath"]), (0, "privileged-host-root-pod"))
        self.assertEqual(bmc["hosts"][0]["devices"][0]["mode"], "0600")
        self.assertIn("bmc-management-network", bmc["notTested"])
        self.assertEqual(bmc["accessMode"], "administrative-privileged-host-root-pod")
        self.assertFalse(bmc["ordinaryPodExposureTested"])
        self.assertEqual(run.calls("srun"), [])


def test_k8s_collector_section_runs_the_shared_bmc_probe_up_to_the_node_limit(tmp_path) -> None:
    collector = AUDIT_ROOT / "cluster-audit-k8s.sh"
    nodes = {"items": [
        {"metadata": {"name": name, "labels": labels}}
        for name, labels in (
            ("gpu-2", {}), ("gpu-0", {}), ("gpu-1", {}),
            ("control-plane-1", {"node-role.kubernetes.io/control-plane": ""}),
        )
    ]}
    run = bashtest.run_bash(
        f"WORKLOAD_DIR={shlex.quote(str(AUDIT_ROOT))}\n"
        '. "$WORKLOAD_DIR/audit-common.sh"\n. "$WORKLOAD_DIR/security-fleet.sh"\n'
        'apply_privileged_host_check_pod() { [[ "$1" != gpu-0 ]] && echo "pod-$1"; }\n'
        'cleanup_audit_check_pod() { :; }\ncheck_deadline() { shift; "$@"; }\n'
        + bashtest.extract_function(collector, "run_bmc_ipmi_check_on_node")
        + bashtest.extract_block(
            collector, 'print_section "BMC and IPMI in-band access"', 'print_bmc_ipmi lines "$BMC_IPMI_JSON"'
        )
        + 'printf "%s\n" "$BMC_IPMI_JSON" > "$RECORD"\n',
        # The kubectl stub runs the payload, so the probe that a node receives runs here.
        stubs={"kubectl": "bash -s", "ipmitool": "echo 'Device ID : 32'", "id": "echo 0"},
        env={
            "NODES_JSON": json.dumps(nodes), "K8S_AUDIT_CHECK_NS": "audit",
            "CLUSTERMAX_AUDIT_K8S_BMC_NODE_LIMIT": "2", "CLUSTERMAX_AUDIT_ROOT": str(tmp_path),
            "RECORD": str(tmp_path / "bmc.json"),
        },
    )
    assert run.returncode == 0, run.stderr
    bmc = json.loads((tmp_path / "bmc.json").read_text())
    assert [host["node"] for host in bmc["hosts"]] == ["gpu-0", "gpu-1", "gpu-2"]
    assert (bmc["exposedNodes"], bmc["unassessedNodes"]) == (["gpu-1"], ["gpu-0", "gpu-2"])
    probe = bmc["hosts"][1]["probes"][0]
    assert (probe["uid"], probe["accessPath"], probe["result"]) == (0, "privileged-host-root-pod", "read-allowed")
    assert [call[0] for call in run.calls("kubectl")] == ["exec"]
    for node in ("gpu-0", "gpu-1", "gpu-2"):
        assert f"{node}: " in run.stdout


class SampledFailureSurvivesFleetMissTests(unittest.TestCase):
    def test_kubectl_failure_keeps_a_sampled_host_failure(self) -> None:
        sampled_json = {
            "securityVersions": {},
            "security": {
                "pwnescape": {
                    "status": "fail",
                    "reason": "below minimum",
                    "runningKernel": "6.8.0-100-generic",
                },
                "sctpSendall": {"status": "pass", "reason": "meets minimum"},
                "januscape": {
                    "status": "fail",
                    "exposed": True,
                    "reason": "nested virtualization is exposed",
                },
                "pciePassthrough": {},
            },
        }
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "audit.json"
            run = bashtest.run_bash(
                merge_script("k8s", "WORKER_HOSTNAME=gpu-a\n", "", output, sampled_json),
                stubs={"kubectl": "echo 'kubectl failed' >&2; exit 1\n"},
                timeout=30,
            )
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            payload = json.loads(output.read_text())
        sec = payload["security"]
        self.assertEqual(sec["pwnescape"]["status"], "fail")
        self.assertEqual(sec["pwnescape"]["reason"], "below minimum")
        self.assertEqual(sec["sctpSendall"]["status"], "coverage-incomplete")
        self.assertIs(sec["januscape"]["exposed"], True)
        self.assertEqual(sec["januscape"]["status"], "fail")
        self.assertEqual(sec["januscape"]["reason"], "nested virtualization is exposed")

    def test_passing_fleet_read_keeps_a_sampled_host_failure(self) -> None:
        sampled = {
            "pwnescape": {"status": "fail", "reason": "below minimum"},
            "sctpSendall": {"status": "pass", "reason": "meets minimum"},
            "kvmSvm": {"status": "not_applicable"},
            "fragnesia": {"status": "pass"},
            "januscape": {"status": "fail", "exposed": True, "reason": "nested virtualization is exposed"},
        }
        fleet_out = {
            "pwnescape": {"status": "pass", "reason": "every host meets minimum", "scope": "fleet"},
            "sctpSendall": {"status": "pass", "reason": "every host meets minimum", "scope": "fleet"},
            "kvmSvm": {"status": "not_applicable", "scope": "fleet"},
            "fragnesia": {"status": "pass", "reason": "ok"},
            "januscape": {"status": "pass", "exposed": False, "reason": "not exposed"},
        }
        with tempfile.TemporaryDirectory() as tmp:
            workload = Path(tmp)
            (workload / "host_fleet.py").write_text(
                "import sys\nsys.stdin.read()\nprint(" + repr(json.dumps(fleet_out)) + ")\n"
            )
            script = f"""
set -o pipefail
. {shlex.quote(str(FLEET))}
WORKLOAD_DIR={shlex.quote(str(workload))}
minimum_version() {{ echo 0; }}
minimum_version_grace() {{ echo false; }}
PWNESCAPE_HOST_RECORDS='{{}}'
PWNESCAPE_CONTROL_PLANE_JSON='[]'
SECURITY_ADVISORY_JSON={shlex.quote(json.dumps(sampled))}
apply_host_fleet
printf '%s\\n' "$SECURITY_ADVISORY_JSON"
"""
            run = bashtest.run_bash(script, timeout=30)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        merged = json.loads(run.stdout)
        self.assertEqual(merged["pwnescape"]["status"], "fail")
        self.assertEqual(merged["pwnescape"]["reason"], "below minimum")
        self.assertEqual(merged["pwnescape"]["scope"], "fleet")
        self.assertEqual(merged["sctpSendall"]["status"], "pass")
        self.assertEqual(merged["januscape"]["status"], "fail")
        self.assertIs(merged["januscape"]["exposed"], True)
