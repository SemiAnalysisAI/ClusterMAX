"""Unit tests for the cmax.security graders."""

from __future__ import annotations

import pytest

from cmax import security


def test_manual_ufm_row_reports_sm_port_and_pkey_facts() -> None:
    port = {"host": "gpu-node-01", "device": "mlx5_0", "lid": "0x705", "state": "ACTIVE",
            "rate_gbps": 800, "width": "4X", "speed": "XDR"}
    fabric = {"smLids": ["0x1"], "hostCount": 18, "portCount": 72, "pkeys": ["0x7fff", "0x9002"],
              "defaultFullPkeyPresent": False, "limitedMembershipPkeys": [], "ports": [port]}
    ufm = {"applicable": True, "status": "manual", "fabricEvidence": fabric}
    status, observed, _ = security._ufm({"security": {"ufmSecuredBareMetalCloud": ufm}})
    assert status == security.WARNING
    for fact in ("SM LID 0x1", "18 host(s), 72 fabric port(s) ACTIVE 800 Gb/s 4X XDR",
                 "pkeys 0x7fff,0x9002 (full-membership default PKey 0xffff absent)",
                 "default limited-membership PKey none"):
        assert fact in observed


def test_driver_report_keeps_separate_cves_and_source_attribution() -> None:
    source = "https://stealthium.io/blog/forgeptr"
    scope = "The physical host was not assessed."
    cves = {
        "CVE-2026-47591": {"name": "NvRoot", "status": "pass", "detail": "Vendor-fixed release.", "scope": scope},
        "CVE-2026-47501": {"name": "ForgePtr", "status": "fail", "detail": "Below the R615 fix.", "scope": scope,
                           "sources": [{"name": "Stealthium ForgePtr", "url": source}]},
    }
    driver = {"version": "610.57.04", "minimum": "610.57.04", "status": "fail", "cveFindings": cves}
    check = next(c for c in security.evaluate_security({"securityVersions": {"nvidiaDriver": driver}})
                 if c.id == "nvidia-driver")
    assert check.status == security.CRITICAL
    assert "NvRoot (CVE-2026-47591): pass" in check.assessment
    assert "ForgePtr (CVE-2026-47501): fail" in check.assessment
    assert source in [reference.url for reference in check.references]


# A privileged pod that cannot reach the BMC is a verified negative.
@pytest.mark.parametrize("sudo_access", ["blocked", "no-passwordless-sudo"])
def test_privileged_pod_blocked_bmc_probe_passes(sudo_access: str) -> None:
    bmc = {"exposed": False, "userAccess": "blocked", "sudoAccess": sudo_access, "ipmitoolInstalled": True,
           "ipmitoolPath": "/usr/bin/ipmitool", "measuredFrom": "privileged-pod"}
    status, observed, detail = security._bmc_ipmi({"security": {"bmcIpmi": bmc}})
    assert status == security.PASS
    assert "blocked" in observed and "privileged" in detail
