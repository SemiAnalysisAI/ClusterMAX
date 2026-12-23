"""Fleet coverage for the host-kernel CVEs that share passive facts."""

from pathlib import Path
import sys

import pytest

import bashtest

ROOT = Path(__file__).resolve().parents[2]
WORKLOAD = ROOT / "cmax/scripts/1-audit"
sys.path.insert(0, str(WORKLOAD))
host_fleet = bashtest.load_python_script(WORKLOAD / "host_fleet.py", "host_fleet")


def facts(version="6.8.0-140-generic", **extra):
    upload, abi, flavor = version.split("-", 2)
    return {
        "WORKER_GUEST_KERNEL_RUNNING": version,
        "WORKER_KERNEL_VERSION_SIGNATURE": f"Ubuntu {upload}-{abi}.{abi}-{flavor} {upload}",
        "WORKER_VIRT_GUEST": "false",
        "WORKER_VIRT_TYPE": "none",
        "WORKER_OS_ID": "ubuntu",
        "WORKER_OS_VERSION_ID": "24.04",
        "WORKER_PWNESCAPE_LIVEPATCH": "none",
        "WORKER_SCTP_SENDALL_LIVEPATCH": "none",
        "WORKER_SCTP_SENDALL_SCTP_LOADED": "true",
        "WORKER_SCTP_SENDALL_USERNS_MAX": "1000",
        "WORKER_FRAGNESIA_ABI": "140",
        "WORKER_FRAGNESIA_ABI_FLOOR": "136",
        "WORKER_FRAGNESIA_STATUS": "pass",
        "WORKER_NESTED_CPU_EXPOSED": "false",
        "WORKER_KVM_DEVICE": "false",
        "WORKER_NESTED_MODULE": "none",
        "WORKER_NESTED_ENABLED": "unknown",
        "WORKER_JANUSCAPE_EXPOSED": "false",
        "WORKER_JANUSCAPE_STATUS": "pass",
        **extra,
    }


def fact_text(host, **extra):
    return "\n".join(f"{key}={value}" for key, value in {"WORKER_HOSTNAME": host, **facts(**extra)}.items())


def host(node, role="worker", checked=True, **extra):
    return {
        "node": node,
        "role": role,
        "checked": checked,
        "facts": fact_text(node, **extra) if checked else "",
        "error": None if checked else "unreachable",
    }


CONTROL = {"discovered": True, "detail": "found"}


def test_clean_worker_and_control_plane_pass_the_shared_checks():
    value = host_fleet.grade_fleet(
        [host("gpu-1"), host("cp-1", "control-plane")], CONTROL, "136"
    )
    assert value["sctpSendall"]["status"] == "pass"
    assert value["fragnesia"]["status"] == "pass"
    assert value["januscape"]["status"] == "pass"
    assert value["januscape"]["exposed"] is False
    assert value["sctpSendall"]["coverageComplete"] is True
    assert value["sctpSendall"]["scope"] == "fleet"


@pytest.mark.parametrize(
    ("key", "overrides", "extra_checks"),
    [
        ("sctpSendall", {"version": "6.8.0-135-generic"}, lambda r: "gpu-2" in r["reason"]),
        ("fragnesia", {"WORKER_FRAGNESIA_ABI": "135", "WORKER_FRAGNESIA_STATUS": "fail"}, lambda r: True),
        (
            "januscape",
            {
                "WORKER_NESTED_CPU_EXPOSED": "true",
                "WORKER_KVM_DEVICE": "true",
                "WORKER_NESTED_MODULE": "kvm_amd",
                "WORKER_NESTED_ENABLED": "true",
                "WORKER_JANUSCAPE_EXPOSED": "true",
                "WORKER_JANUSCAPE_STATUS": "fail",
            },
            lambda r: r["exposed"] is True,
        ),
    ],
)
def test_one_failing_host_fails_the_fleet(key, overrides, extra_checks):
    value = host_fleet.grade_fleet([host("gpu-1"), host("gpu-2", **overrides)], CONTROL, "136")
    assert value[key]["status"] == "fail"
    assert value[key]["failingNodes"] == ["gpu-2"]
    assert extra_checks(value[key])


@pytest.mark.parametrize(
    ("key", "overrides"),
    [
        ("sctpSendall", {"version": "6.17.0-1021-nvidia"}),
        ("fragnesia", {"WORKER_FRAGNESIA_STATUS": "unknown"}),
        ("januscape", {"WORKER_JANUSCAPE_EXPOSED": "unknown"}),
    ],
)
def test_unknown_host_is_named_in_the_fleet_reason(key, overrides):
    clean = host_fleet.grade_fleet([host("gpu-1"), host("cp-1", "control-plane")], CONTROL, "136")[key]["reason"]
    value = host_fleet.grade_fleet(
        [host("gpu-1"), host("gpu-2", **overrides), host("cp-1", "control-plane")], CONTROL, "136"
    )[key]
    assert value["status"] == "unknown"
    assert "gpu-2" in value["reason"]
    assert clean not in value["reason"]


def test_fragnesia_grace_period_keeps_a_below_floor_host_from_failing():
    value = host_fleet.grade_fleet(
        [host("gpu-1"), host("cp-1", "control-plane"),
         host("gpu-2", WORKER_FRAGNESIA_ABI="135", WORKER_FRAGNESIA_STATUS="fail")],
        CONTROL,
        "136",
        True,
    )
    assert value["fragnesia"]["status"] == "pass"
    assert any("grace period" in entry["reason"] for entry in value["fragnesia"]["hosts"])


@pytest.mark.parametrize(
    ("hosts", "control", "check"),
    [
        (
            [host("gpu-1"), host("gpu-2", checked=False)],
            CONTROL,
            lambda v: v["januscape"]["exposed"] == "unknown" and v["sctpSendall"]["unassessedNodes"] == ["gpu-2"],
        ),
        (
            [host("gpu-1")],
            {"discovered": False},
            lambda v: "control-plane" in v["sctpSendall"]["reason"],
        ),
    ],
)
def test_coverage_gaps_block_passes(hosts, control, check):
    value = host_fleet.grade_fleet(hosts, control, "136")
    assert value["sctpSendall"]["status"] == "coverage-incomplete"
    assert value["fragnesia"]["status"] == "coverage-incomplete"
    assert value["januscape"]["status"] == "coverage-incomplete"
    assert check(value)


def test_host_fact_script_reports_the_shared_facts(tmp_path):
    (tmp_path / "etc").mkdir()
    (tmp_path / "etc/os-release").write_text('ID=ubuntu\nVERSION_ID="24.04"\n')
    (tmp_path / "proc").mkdir()
    (tmp_path / "proc/cpuinfo").write_text("flags : fpu svm\n")
    (tmp_path / "proc/version_signature").write_text("Ubuntu 6.8.0-140.140-generic 6.8.12\n")
    (tmp_path / "proc/sys/user").mkdir(parents=True)
    (tmp_path / "proc/sys/user/max_user_namespaces").write_text("1000\n")
    (tmp_path / "dev").mkdir()
    (tmp_path / "dev/kvm").touch()
    (tmp_path / "sys/kernel").mkdir(parents=True)
    (tmp_path / "sys/module/sctp").mkdir(parents=True)
    (tmp_path / "sys/module/kvm_amd/parameters").mkdir(parents=True)
    (tmp_path / "sys/module/kvm_amd/parameters/nested").write_text("1\n")
    run = bashtest.run_bash(
        f'bash "{WORKLOAD}/pwnescape-host-facts.sh"',
        stubs={"uname": "echo 6.8.0-140-generic", "hostname": "echo gpu-1", "systemd-detect-virt": "echo none"},
        env={
            "CLUSTERMAX_AUDIT_ROOT": str(tmp_path),
            "CLUSTERMAX_FRAGNESIA_ABI_MINIMUM": "136",
        },
    )
    assert run.returncode == 0, run.stderr
    collected = dict(line.split("=", 1) for line in run.stdout.splitlines())
    assert collected["WORKER_SCTP_SENDALL_SCTP_LOADED"] == "true"
    assert collected["WORKER_FRAGNESIA_STATUS"] == "pass"
    assert collected["WORKER_NESTED_ENABLED"] == "true"
    assert collected["WORKER_JANUSCAPE_EXPOSED"] == "true"
    graded = host_fleet.grade_fleet(
        [{"node": "gpu-1", "role": "worker", "checked": True, "facts": run.stdout},
         {"node": "cp-1", "role": "control-plane", "checked": True, "facts": run.stdout}],
        CONTROL,
        "136",
    )
    assert graded["sctpSendall"]["status"] == "pass"
    assert graded["fragnesia"]["status"] == "pass"
    assert graded["januscape"]["status"] == "fail"
