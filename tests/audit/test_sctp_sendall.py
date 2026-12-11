"""Offline fixtures for the passive SCTP SCTP_SENDALL collector and report path."""

import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

from cmax import security

ROOT = Path(__file__).resolve().parents[2]
WORKLOAD = ROOT / "cmax/scripts/1-audit"
sys.path.insert(0, str(ROOT / "tests/audit"))
import bashtest

sctp_sendall = bashtest.load_python_script(WORKLOAD / "sctp_sendall.py", "sctp_sendall")
audit_findings = bashtest.load_python_script(WORKLOAD / "audit_findings.py", "sctp_sendall_findings")


def facts(version="6.12.90", guest="false", technology="none", **extra):
    return {
        "WORKER_GUEST_KERNEL_RUNNING": version,
        "WORKER_VIRT_GUEST": guest,
        "WORKER_VIRT_TYPE": technology,
        "WORKER_SCTP_SENDALL_LIVEPATCH": "none",
        **extra,
    }


def _run_collector(root: Path, script: str = "host-check.sh") -> str:
    function = bashtest.extract_function(WORKLOAD / script, "collect_sctp_sendall_facts")
    run = bashtest.run_bash(
        function + "\ncollect_sctp_sendall_facts",
        env={"CLUSTERMAX_AUDIT_ROOT": str(root)},
    )
    assert run.returncode == 0, run.stderr
    return run.stdout


@pytest.mark.parametrize("minimum", sctp_sendall.FIXED_RELEASES.values())
def test_each_upstream_branch_boundary(minimum):
    major, minor, patch = map(int, minimum.split("."))
    assert sctp_sendall.grade(facts(minimum))["status"] == "pass"
    assert sctp_sendall.grade(facts(f"{major}.{minor}.{patch - 1}"))["status"] == "fail"
    assert sctp_sendall.grade(facts(f"{major}.{minor}.{patch + 1}"))["status"] == "pass"


def ubuntu_facts(upload, abi, flavor, hwe=""):
    return facts(
        f"{upload}-{abi}-{flavor}",
        WORKER_KERNEL_VERSION_SIGNATURE=f"Ubuntu {upload}-{abi}.{abi}{hwe}-{flavor} {upload}",
    )


@pytest.mark.parametrize("hwe", ["", "~22.04.1"])
@pytest.mark.parametrize("flavor", ["generic", "generic-64k"])
@pytest.mark.parametrize("upload,abi", sctp_sendall.UBUNTU_FIXED.items())
def test_each_ubuntu_train_boundary(upload, abi, flavor, hwe):
    assert sctp_sendall.grade(ubuntu_facts(upload, abi, flavor, hwe))["status"] == "pass"
    below = sctp_sendall.grade(ubuntu_facts(upload, abi - 1, flavor, hwe))
    assert (below["status"], below["minimum"]) == ("fail", f"{upload}-{abi}")
    assert sctp_sendall.grade(ubuntu_facts(upload, abi + 1, flavor, hwe))["status"] == "pass"


@pytest.mark.parametrize("running,signature", [
    # kernel.ubuntu.com mainline builds of v6.8 and v7.0 have no signature file.
    ("6.8.0-060800-generic", "unknown"),
    ("7.0.0-070000-generic", "unknown"),
    ("6.8.0-136-generic", ""),
    ("6.8.0-200-generic", "Ubuntu 6.8.0-136.136-generic 6.8.12"),
    ("6.8.0-136-generic-64k", "Ubuntu 6.8.0-136.136-generic 6.8.12"),
])
def test_generic_name_without_matching_ubuntu_build_needs_evidence(running, signature):
    value = sctp_sendall.grade(facts(running, WORKER_KERNEL_VERSION_SIGNATURE=signature))
    assert (value["status"], value["minimum"]) == ("unknown", "unknown")
    assert "/proc/version_signature" in value["reason"]


def test_vendor_kernel_needs_evidence_and_reaches_report():
    value = sctp_sendall.grade(facts(
        version="6.17.0-1021-nvidia-64k",
        WORKER_KERNEL_DISTRIBUTION="ubuntu 24.04",
        WORKER_KERNEL_SOURCE_PACKAGE="linux-signed-nvidia-6.17 6.17.0-1021.21",
    ))
    assert value["status"] == "unknown"
    assert value["kernelFlavor"] == "nvidia-64k"
    assert value["kernelAbi"] == "1021"
    assert value["minimum"] == "unknown"
    assert value["exploitTested"] is False
    for expected in (
        "6.17.0-1021-nvidia-64k", "nvidia-64k", "1021",
        "linux-signed-nvidia-6.17 6.17.0-1021.21", sctp_sendall.FIX_SUBJECT,
        "livepatch", "neither a pass nor a fail", "unverified", "not unpatched",
    ):
        assert expected in value["reason"]
    for item in ("distribution", "kernel flavor", "kernel ABI", "source package version", "upstream fix", "livepatch"):
        assert any(item in entry for entry in value["providerEvidence"])

    audit = {"security": {"sctpSendall": value}}
    check = next(c for c in security.evaluate_security(audit) if c.id == "sctp-sendall")
    assert check.status == security.WARNING
    assert "flavor=nvidia-64k" in check.observed and "abi=1021" in check.observed
    status, observed, assessment = security._sctp_sendall(audit)
    assert status == security.WARNING
    assert "flavor=nvidia-64k" in observed
    assert sctp_sendall.FIX_SUBJECT in assessment


@pytest.mark.parametrize("version", [
    "6.12.90-custom", "6.12.91+", "6.2.0-39-generic", "6.8.0-136-lowlatency",
    "6.12.90-aws", "5.14.0-503.el9.x86_64", "7.3-rc7", "7.4.0",
    "6.12", "unknown", "", "6.12.90; touch /tmp/do-not-create",
])
def test_distribution_custom_rc_unlisted_and_malformed_need_evidence(version):
    assert sctp_sendall.grade(facts(version))["status"] == "unknown"


@pytest.mark.parametrize("technology", ["kvm", "qemu", "docker", "xen", "unknown"])
@pytest.mark.parametrize("version", ["6.12.89", "6.12.90"])
def test_guest_kernel_never_certifies_hidden_host(technology, version):
    value = sctp_sendall.grade(facts(version, "true", technology))
    assert value["status"] == "host-version-required"
    assert value["localKernelStatus"] == ("fail" if version.endswith("89") else "pass")
    assert value["exploitTested"] is False


def test_missing_conflicting_virtualization_and_mitigations():
    assert sctp_sendall.grade({})["status"] == "host-version-required"
    for guest, technology in [("unknown", "none"), ("false", "kvm"), ("true", "none")]:
        assert sctp_sendall.grade(facts(guest=guest, technology=technology))["status"] == "host-version-required"
    assert sctp_sendall.grade(facts(
        "6.12.89",
        WORKER_SCTP_SENDALL_SCTP_LOADED="false",
        WORKER_SCTP_SENDALL_USERNS_MAX="0",
    ))["status"] == "fail"


@pytest.mark.parametrize("livepatch", ["unknown", "active-or-unreadable", "active"])
@pytest.mark.parametrize("version", ["6.12.89", "6.12.90"])
def test_livepatch_needs_cve_specific_evidence(version, livepatch):
    assert sctp_sendall.grade(facts(version, WORKER_SCTP_SENDALL_LIVEPATCH=livepatch))["status"] == "unknown"


def test_fact_parser_preserves_conflicts():
    raw = "\n".join(f"{k}={v}" for k, v in facts().items()) + "\nWORKER_GUEST_KERNEL_RUNNING=6.12.89\n"
    output = subprocess.check_output(
        [sys.executable, str(WORKLOAD / "sctp_sendall.py")], input=raw, text=True
    )
    assert json.loads(output)["status"] == "unknown"


@pytest.mark.parametrize("version,expected", [
    ("6.12.89", security.CRITICAL),
    ("6.12.90", security.PASS),
    ("7.0.0-070000-generic", security.WARNING),
])
def test_common_json_to_cli_report(version, expected):
    raw = "\n".join(f"{k}={v}" for k, v in facts(version).items())
    fragment = subprocess.check_output(
        ["bash", "-c",
         'source "$1/audit-common.sh"; build_security_advisory_json --host-facts "$2"',
         "bash", str(WORKLOAD), raw],
        text=True,
    )
    audit = {"security": json.loads("{" + fragment + '"sentinel": null}')}
    check = next(c for c in security.evaluate_security(audit) if c.id == "sctp-sendall")
    assert check.status == expected
    assert version in check.observed
    assert "CVE-2026-46227" in check.remediation


def test_old_audit_missing_facts_warns():
    check = next(c for c in security.evaluate_security({}) if c.id == "sctp-sendall")
    assert check.status == security.WARNING


@pytest.mark.parametrize("script", ["host-check.sh", "pwnescape-host-facts.sh"])
def test_read_only_collector_re_roots_facts(tmp_path, script):
    (tmp_path / "sys/kernel/livepatch").mkdir(parents=True)
    (tmp_path / "sys/module/sctp").mkdir(parents=True)
    (tmp_path / "proc/sys/user").mkdir(parents=True)
    (tmp_path / "proc/sys/user/max_user_namespaces").write_text("0\n")
    output = _run_collector(tmp_path, script)
    assert "WORKER_SCTP_SENDALL_LIVEPATCH=none" in output
    assert "WORKER_SCTP_SENDALL_SCTP_LOADED=true" in output
    assert "WORKER_SCTP_SENDALL_USERNS_MAX=0" in output
    (tmp_path / "sys/kernel/livepatch/fix").mkdir()
    (tmp_path / "sys/kernel/livepatch/fix/enabled").write_text("1\n")
    assert "WORKER_SCTP_SENDALL_LIVEPATCH=active-or-unreadable" in _run_collector(tmp_path, script)


@pytest.mark.parametrize("collector", ["k8s", "common"])
@pytest.mark.parametrize("version,expected", [("6.12.89", "fail"), ("6.12.90", "pass")])
def test_k8s_and_worker_collectors_feed_their_actual_host_facts(collector, version, expected):
    if collector == "k8s":
        script, target, raw_var = WORKLOAD / "cluster-audit-k8s.sh", "SECURITY_ADVISORY_JSON", "HOST_CHECK_OUT"
        end = '--vmscape-status "${HP_VMSCAPE_STATUS:-unknown}")'
    else:
        script, target, raw_var = WORKLOAD / "audit-common.sh", "security_advisory_json", "WORKER_CHECK_OUTPUT"
        end = '--vmscape-status "${WORKER_VMSCAPE_STATUS:-unknown}")'
    call = bashtest.extract_block(script, target + "=$(build_security_advisory_json \\", end)
    raw = "\n".join(f"{k}={v}" for k, v in facts(version).items())
    run = bashtest.run_bash(
        f'source "{WORKLOAD}/audit-common.sh"\n' + call + f'\nprintf "%s\\n" "${target}"',
        env={raw_var: raw, "HP_JANUSCAPE_EXPOSED_JSON": '"unknown"', "januscape_exposed_json": '"unknown"'},
    )
    assert run.returncode == 0, run.stderr
    value = json.loads("{" + run.stdout + '"sentinel": null}')["sctpSendall"]
    assert (value["runningKernel"], value["status"]) == (version, expected)


def test_absent_missing_and_dangling_livepatch_interfaces(tmp_path):
    assert "WORKER_SCTP_SENDALL_LIVEPATCH=unknown" in _run_collector(tmp_path)

    (tmp_path / "sys/kernel").mkdir(parents=True)
    collected = dict(line.split("=", 1) for line in _run_collector(tmp_path).splitlines())
    assert collected["WORKER_SCTP_SENDALL_LIVEPATCH"] == "not-supported"
    assert sctp_sendall.grade({**facts("6.12.89"), **collected})["status"] == "fail"
    assert sctp_sendall.grade({**facts("6.12.90"), **collected})["status"] == "pass"

    (tmp_path / "sys/kernel/livepatch").symlink_to("/nonexistent-livepatch")
    assert "WORKER_SCTP_SENDALL_LIVEPATCH=unknown" in _run_collector(tmp_path)


def test_immediate_findings_keep_unknown_distinct_from_version_failure():
    for status, severity in [("pass", None), ("fail", "VERSION"), ("unknown", "CONFIG"), ("host-version-required", "CONFIG")]:
        findings = audit_findings.detect_findings({"audit_data": {"security": {"sctpSendall": {"status": status}}}})
        found = [f for f in findings if f.key == "security.sctpSendall.status"]
        assert [f.severity for f in found] == ([severity] if severity else [])


def test_ubuntu_2604_resolute_generic_matches_minimum_table():
    table = json.loads((WORKLOAD / "minimum-versions.json").read_text())
    expected_abi = table["components"]["ubuntuResolute"]["kernelCves"]["linuxSctpSendall"]["kernels"]["linux"]["abi"]
    assert sctp_sendall.UBUNTU_FIXED["7.0.0"] == expected_abi
    assert sctp_sendall.grade(ubuntu_facts("7.0.0", 44, "generic"))["status"] == "pass"
    assert sctp_sendall.grade(ubuntu_facts("7.0.0", expected_abi - 1, "generic"))["status"] == "fail"
