"""Tenant assessment scope, fixed ranges and current controller exposure."""
import json

import pytest

from cmax import audit_report, minimum_refresh, runtime_paths, security
from test_minimum_refresh import StubFetcher, baseline
from test_security_release_evidence import WORK, bashtest, runtime

policy = runtime.policy
BMC_PROBE = bashtest.extract_function(WORK / "host-check.sh", "bmc_ipmi_probe")
bmc_ipmi = bashtest.load_python_script(WORK / "bmc_ipmi.py", "tenant_bmc_ipmi")
PERMISSION_DENIED = "Could not open device at /dev/ipmi0 or /dev/ipmi/0 or /dev/ipmidev/0: Permission denied"
NO_DEVICE = "Could not open device at /dev/ipmi0 or /dev/ipmi/0 or /dev/ipmidev/0: No such file or directory"


def bmc_probe(ipmitool, harness, root, *, uid="0", sudo="exit 1", guest="false", **stubs):
    """Run the real probe against stubbed tools and build the host record."""
    stubs.update(id=f'[ "$1" = -u ] && echo {uid} || echo fixture-user', sudo=sudo)
    if ipmitool is not None:
        stubs["ipmitool"] = ipmitool
    run = bashtest.run_bash(
        BMC_PROBE + "\nbmc_ipmi_probe", stubs=stubs, env={"CLUSTERMAX_AUDIT_ROOT": str(root)},
    )
    assert run.returncode == 0, run.stderr
    facts = {**bmc_ipmi.parse_facts(run.stdout), "WORKER_VIRT_GUEST": guest}
    return bmc_ipmi.record(facts, harness, "fixture-node")


def bmc_grade(record):
    return security._bmc_ipmi({"security": {"bmcIpmi": record}})[0]


@pytest.fixture(scope="module")
def connectx_block():
    return minimum_refresh.connectx_minimums(fetch=StubFetcher())


@pytest.mark.parametrize("ipmitool,stubs,outcome,result,exposed", [
    ("echo 'Device ID : 32'", {}, "allowed", "read-allowed", True),
    (f"echo '{PERMISSION_DENIED}'; exit 1", {}, "blocked", "blocked", False),
    ("echo 'Get Device ID command failed: 0xff Unspecified error'; exit 1", {}, "error-response", "blocked", False),
    ("echo 'Unable to get Chassis Status: 0xff Unspecified error'; exit 1", {}, "error-response", "blocked", False),
    (f"echo '{NO_DEVICE}'; exit 1", {}, "no-device", "not-assessed", "unknown"),
    ("echo 'unexpected failure'; exit 1", {}, "unknown", "not-assessed", "unknown"),
    ("exit 0", {"timeout": "exit 124"}, "timeout", "not-assessed", "unknown"),
    (None, {}, "not-run", "not-assessed", "unknown"),
])
def test_bmc_probe_records_identity_command_and_outcome(ipmitool, stubs, outcome, result, exposed, tmp_path):
    record = bmc_probe(ipmitool, "k8s", tmp_path, **stubs)
    probe = record["probes"][0]
    assert (probe["uid"], probe["accessPath"]) == (0, "privileged-host-root-pod")
    assert [command["outcome"] for command in probe["commands"]] == [outcome, outcome]
    assert (record["result"], record["exposed"], record["checked"]) == (result, exposed, result != "not-assessed")
    assert record["errorResponseIsAccessDenial"] is False
    assert len(record["probes"]) == 1


@pytest.mark.parametrize("sudo,sudo_result,result,expected", [
    ('shift; BMC_AS_ROOT=1 "$@"', "read-allowed", "read-allowed", security.CRITICAL),
    ("exit 1", "not-run", "blocked", security.PASS),
])
def test_bmc_probe_separates_the_audit_user_from_sudo(sudo, sudo_result, result, expected, tmp_path):
    record = bmc_probe(
        f'[ -n "$BMC_AS_ROOT" ] && exit 0; echo "{PERMISSION_DENIED}"; exit 1',
        "slurm", tmp_path, uid="1000", sudo=sudo,
    )
    user, root = record["probes"]
    assert (user["uid"], user["accessPath"], user["result"]) == (1000, "audit-account", "blocked")
    assert (root["accessPath"], root["result"]) == ("sudo", sudo_result)
    assert root["commands"][0]["command"] == "sudo -n ipmitool mc info"
    assert record["result"] == result and bmc_grade(record) == expected


@pytest.mark.parametrize("target,guest,result,expected", [
    ("bare-metal", "false", "not-assessed", security.WARNING),
    ("virtual-machine", "true", "not-applicable", security.NOT_APPLICABLE),
    ("container", "false", "not-applicable", security.NOT_APPLICABLE),
    ("virtual-machine-with-device", "true", "not-assessed", security.WARNING),
])
def test_bmc_absent_ipmitool_is_not_assessed_unless_the_guest_has_no_device(
    target, guest, result, expected, tmp_path,
):
    devices = []
    if target == "container":
        (tmp_path / ".dockerenv").touch()
    elif target == "virtual-machine-with-device":
        (tmp_path / "dev").mkdir()
        (tmp_path / "dev/ipmi0").symlink_to("/dev/null")
        devices = [{"path": "/dev/ipmi0", "owner": "root", "group": "root", "mode": "0666",
                    "characterDevice": True}]
    record = bmc_probe(None, "standalone", tmp_path, guest=guest)
    assert (record["result"], record["devices"]) == (result, devices)
    assert bmc_grade(record) == expected


def bmc_node(node, result, harness="k8s", sudo=""):
    """Build the record of one fleet node from probe facts that give `result`."""
    if result == "not-assessed":
        return bmc_ipmi.unchecked(node, "srun could not start on this node")
    outcome = {"read-allowed": "allowed", "blocked": "blocked"}.get(result, "not-run")
    facts = {
        "WORKER_IPMITOOL_PATH": "/usr/bin/ipmitool" if outcome != "not-run" else "",
        "WORKER_IPMI_PROBE_UID": "0" if harness == "k8s" else "1000",
        "WORKER_IPMI_PROBE_USER": "root" if harness == "k8s" else "auditor",
        "WORKER_VIRT_GUEST": "true" if result == "not-applicable" else "false",
        "WORKER_IPMI_MC_INFO": outcome, "WORKER_IPMI_CHASSIS_STATUS": outcome,
    }
    if sudo:
        facts.update(WORKER_IPMI_SUDO="available", WORKER_IPMI_SUDO_MC_INFO=sudo,
                     WORKER_IPMI_SUDO_CHASSIS_STATUS=sudo)
    return bmc_ipmi.record(facts, harness, node)


@pytest.mark.parametrize("results,expected", [
    (("read-allowed", "blocked", "not-assessed"), security.CRITICAL),
    (("blocked", "not-applicable"), security.PASS),
    (("blocked", "not-assessed"), security.WARNING),
    (("not-applicable",), security.NOT_APPLICABLE),
    ((), security.WARNING),
])
def test_bmc_fleet_fails_on_any_read_and_warns_on_a_node_that_was_not_assessed(results, expected):
    fleet = bmc_ipmi.fleet([bmc_node(f"node-{index}", result) for index, result in enumerate(results)])
    assert fleet["nodeCoverageComplete"] is (bool(results) and "not-assessed" not in results)
    status, observed, detail = security._bmc_ipmi({"security": {"bmcIpmi": fleet}})
    assert status == expected
    if expected == security.CRITICAL:
        assert ("root (uid 0) in a privileged host-root pod read the BMC over the in-band host "
                "interface on 1/3 worker nodes (node-0)") in observed
    assert "ordinary workload pod" in detail and "BMC management network" in detail


def test_bmc_slurm_fleet_credits_each_read_to_the_identity_that_made_it():
    fleet = bmc_ipmi.fleet([
        bmc_node("n1", "blocked", "slurm", sudo="allowed"),
        bmc_node("n2", "read-allowed", "slurm"),
        bmc_node("n3", "blocked", "slurm", sudo="blocked"),
        bmc_node("n4", "not-assessed"),
    ], "slurm")
    assert (fleet["exposedNodes"], fleet["blockedNodes"], fleet["unassessedNodes"]) == (["n1", "n2"], ["n3"], ["n4"])
    status, observed, detail = security._bmc_ipmi({"security": {"bmcIpmi": fleet}})
    console = "\n".join(text for _, text in bmc_ipmi.fleet_lines(fleet))
    for text in (observed, console):
        assert "root through sudo -n read the BMC over the in-band host interface on 1/4 GPU compute nodes" in text
        assert "audit user auditor (uid 1000) read the BMC over the in-band host interface on 1/4 GPU compute nodes" in text
        assert "pod" not in text
    assert status == security.CRITICAL and "(n1)" in observed and "(n2)" in observed
    assert "srun could not start on this node (1)" in detail and "ordinary workload pod" not in detail


def test_csaf_ga_ranges_retain_products_and_or_newer(connectx_block):
    assert connectx_block["gaRanges"] == [
        {"product": "BlueField GA", "architectures": "BlueField-2(46), BlueField-3(46)",
         "minimum": "46.3008", "relation": "or-newer"},
        {"product": "ConnectX GA",
         "architectures": "ConnectX-6 DE, ConnectX-6 DX, ConnectX-6 LX, ConnectX-7, ConnectX-8",
         "minimum": "46.3008", "relation": "or-newer"},
    ]


def test_product_scoped_ga_range(tmp_path, monkeypatch, connectx_block):
    table = tmp_path / "minimum.json"
    table.write_text(json.dumps({"schemaVersion": 2, "components": {"connectxFirmware": connectx_block}}))
    monkeypatch.setenv("CLUSTERMAX_MINIMUM_VERSIONS", str(table))
    monkeypatch.setattr(policy.minimum_versions, "_CACHE", None)
    for version, expected in (
        ("40.47.2526", "pass"), ("32.47.2526", "pass"),
        ("99.47.2526", "unknown"), ("12.47.2526", "unknown"),
        ("40.45.9999", "unknown"), ("32.43.8001", "fail"),
        ("40.46.3007", "fail"), ("40.46.3008", "pass"),
    ):
        assert policy.connectx_firmware_verdict(version).status == expected


@pytest.mark.parametrize("change", ["removed", "lowered"])
def test_refresh_cannot_lose_a_previously_verified_ga_range(change):
    previous, updated = baseline(), baseline()
    if change == "removed":
        updated["components"]["connectxFirmware"].pop("gaRanges")
    else:
        updated["components"]["connectxFirmware"]["gaRanges"][0]["minimum"] = "45.1"
    with pytest.raises(RuntimeError, match="GA"):
        minimum_refresh.verify(updated, existing=previous)


@pytest.mark.parametrize("version", ["unknown", "1.0.0", "99.0.0"])
def test_complete_current_nic_mode_passes_without_certifying_stored_firmware(version):
    record = policy.virtio_net_result(
        version, mode="nic", coverage_complete=True, every_bluefield_host_read=False,
    )
    assert record["status"] == "pass"
    assert record["exposure"] == "none"
    assert record["assessmentBasis"] == "current-nic-mode"
    assert record["everyBluefieldHostRead"] is False
    verdict = security._virtio_net_bluefield({"securityVersions": {"virtioNetBluefield": record}})
    assert verdict[0] == security.PASS and "not certified" in verdict[2]
    checks = audit_report.evaluate(
        {"cluster": {"orchestrator": "k8s"}, "audit_data": {"securityVersions": {"virtioNetBluefield": record}}},
        WORK.parent.parent,
    )
    check = next(row for row in checks if row.key == "securityVersions.virtioNetBluefield.status")
    assert check.status == audit_report.PASS and "stored firmware not certified" in check.observed


def test_nic_sample_and_ufm_provider_scope():
    nic = policy.virtio_net_result("unknown", mode="nic", coverage_complete=False)
    assert nic["status"] == "unknown" and nic["assessmentBasis"] != "current-nic-mode"
    grade, _, detail = security._ufm(
        {"security": {"ufmSecuredBareMetalCloud": {"status": "provider_attestation_required", "applicable": True}}}
    )
    assert grade == security.NOT_APPLICABLE and "not a fabric-security pass" in detail


@pytest.mark.parametrize("complete,exclusive,expected", [
    (True, True, security.PASS), (False, True, security.WARNING),
    (True, False, security.CRITICAL), (True, None, security.WARNING),
])
def test_nvlink_requires_topology_and_ownership(complete, exclusive, expected):
    record = {"topologyChecked": True, "topologyCoverageComplete": complete,
              "domainExclusive": exclusive, "nvlinkExposed": True}
    result = security._nvlink_boundary({"security": {"nvlinkBoundary": record}})
    assert result[0] == expected
    if expected == security.PASS:
        assert "operator attests" in result[2]


@pytest.mark.parametrize("name,key,unverified", [
    ("qemu-virtio-serial", "qemuCve20243446", "host-version-required"),
    ("vmscape", "vmscape", "host-mitigation-required"),
])
@pytest.mark.parametrize("status,expected", [
    ("fail", security.CRITICAL), ("pass", security.PASS),
    ("unknown", security.WARNING), (None, security.WARNING),
    ("not-applicable", security.NOT_APPLICABLE), ("unverified", security.WARNING),
])
def test_hypervisor_status_reaches_security_and_full_reports(name, key, unverified, status, expected):
    values = {"audit_data": {"security": {key: {"status": unverified if status == "unverified" else status}}}}
    check = next(c for c in security.evaluate_security(values) if c.id == name)
    assert check.status == expected
    row = next(c for c in audit_report.evaluate(values, runtime_paths.package_runtime_root()) if c.key == name)
    assert row.status == {
        security.CRITICAL: audit_report.FAIL, security.PASS: audit_report.PASS,
        security.WARNING: audit_report.WARNING, security.NOT_APPLICABLE: audit_report.SKIPPED,
    }[expected]


@pytest.mark.parametrize("boundary,expected,observed_text,detail_text", [
    ({"allHostGpusVisible": False, "hostGpuCount": "4", "visibleGpuCount": "1"},
     security.WARNING, "host GPUs visible=1 of 4", "other tenants"),
    ({"allHostGpusVisible": True, "hostGpuCount": "4", "visibleGpuCount": "4"},
     security.NOT_APPLICABLE, "", ""),
    ({}, security.NOT_APPLICABLE, "", ""),
    ({"nvlinkExposed": True, "allHostGpusVisible": False}, security.WARNING, "", ""),
])
def test_nvlink_partial_gpu_visibility(boundary, expected, observed_text, detail_text):
    audit = {"security": {
        "nvlinkBoundary": {
            "nvlinkExposed": False, "topologyChecked": True,
            "topologyCoverageComplete": True, "nvidiaGpuPresent": True,
            "targetIsVm": False, **boundary,
        },
        "virtualization": {"guest": False, "type": "none"},
    }}
    status, observed, detail = security._nvlink_boundary(audit)
    assert status == expected
    if observed_text:
        assert observed_text in observed
    if detail_text:
        assert detail_text in detail
