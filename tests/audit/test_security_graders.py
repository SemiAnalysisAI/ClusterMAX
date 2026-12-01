"""Unit tests for the cmax.security graders."""

from __future__ import annotations

import unittest

from cmax import security


class NvidiaDriverCveReportTests(unittest.TestCase):
    def test_report_keeps_separate_cves_and_source_attribution(self) -> None:
        source = "https://stealthium.io/blog/forgeptr"
        values = {"securityVersions": {"nvidiaDriver": {
            "version": "610.57.04", "minimum": "610.57.04", "status": "fail",
            "cveFindings": {
                "CVE-2026-47591": {
                    "name": "NvRoot", "status": "pass", "detail": "Vendor-fixed release.",
                    "scope": "The physical host was not assessed.",
                },
                "CVE-2026-47501": {
                    "name": "ForgePtr", "status": "fail", "detail": "Below the R615 fix.",
                    "scope": "The physical host was not assessed.",
                    "sources": [{"name": "Stealthium ForgePtr", "url": source}],
                },
            },
        }}}
        check = next(c for c in security.evaluate_security(values) if c.id == "nvidia-driver")
        self.assertEqual(check.status, security.CRITICAL)
        self.assertIn("NvRoot (CVE-2026-47591): pass", check.assessment)
        self.assertIn("ForgePtr (CVE-2026-47501): fail", check.assessment)
        self.assertIn(source, [reference.url for reference in check.references])


class AmdDriverCheckTests(unittest.TestCase):
    """The focused `amd-driver` check row reads the collected AMD verdict."""

    @staticmethod
    def _check(values: dict) -> security.SecurityCheck:
        return next(c for c in security.evaluate_security(values) if c.id == "amd-driver")

    def test_below_minimum_is_critical(self) -> None:
        check = self._check({"securityVersions": {"amdDriver": {
            "version": "6.12.9", "minimum": "MI300X 31.40", "status": "fail",
            "detail": "Below the published minimum for the deployed Instinct model.",
        }}})
        self.assertEqual(check.status, security.CRITICAL)
        self.assertIn("observed version 6.12.9", check.observed)
        # The bulletin link and remediation come from the generated minimum
        # table (MINIMUM_BOUND_CHECKS), not from this file.
        urls = [reference.url for reference in check.references]
        self.assertIn(
            "https://www.amd.com/en/resources/product-security/bulletin/amd-sb-6034.html",
            urls,
        )
        self.assertIn("Instinct", check.remediation)

    def test_not_applicable_is_not_applicable(self) -> None:
        check = self._check({"securityVersions": {"amdDriver": {
            "minimum": "MI300X 31.40", "status": "not_applicable",
            "detail": "AMD host-driver policy does not apply to NVIDIA GPUs",
        }}})
        self.assertEqual(check.status, security.NOT_APPLICABLE)
        self.assertIn("does not apply to NVIDIA GPUs", check.assessment)

    def test_missing_verdict_warns(self) -> None:
        check = self._check({})
        self.assertEqual(check.status, security.WARNING)
        self.assertIn("not collected", check.observed)


class BmcIpmiExposureTests(unittest.TestCase):
    """The BMC/IPMI grade must reflect the privilege that probed it.

    On slurm/standalone host-check.sh runs as the submitting tenant user, so
    in-band BMC access is a real cross-boundary exposure. On k8s the same probe
    only runs from the privileged audit pod (root on the host), so access there
    is expected and says nothing about tenants.
    """

    def setUp(self) -> None:
        self.evaluate = security._bmc_ipmi

    @staticmethod
    def _audit(bmc: dict) -> dict:
        return {"security": {"bmcIpmi": bmc}}

    def test_tenant_measured_access_is_critical(self) -> None:
        status, _, detail = self.evaluate(
            self._audit(
                {
                    "exposed": True,
                    "userAccess": "allowed",
                    "ipmitoolInstalled": True,
                }
            )
        )
        self.assertEqual(status, security.CRITICAL)
        self.assertIn("exposed BMC or IPMI access", detail)

    def test_tenant_blocked_access_passes(self) -> None:
        status, _, _ = self.evaluate(self._audit({"exposed": False}))
        self.assertEqual(status, security.PASS)

    def test_privileged_host_root_access_mode_is_warning(self) -> None:
        # The Kubernetes security collector sets accessMode and omits
        # measuredFrom after ipmitool succeeds inside the host-root pod.
        status, _, detail = self.evaluate(
            self._audit(
                {
                    "exposed": True,
                    "accessMode": "administrative-privileged-host-root-pod",
                    "ordinaryPodExposureTested": False,
                }
            )
        )
        self.assertEqual(status, security.WARNING)
        self.assertIn("root on the host", detail)
        self.assertNotIn("exposed to the tenant", detail)

    def test_privileged_pod_reachable_is_warning_not_critical(self) -> None:
        # ipmitool present and access allowed, measured as root in the
        # privileged pod.
        status, _, detail = self.evaluate(
            self._audit(
                {
                    "exposed": True,
                    "userAccess": "allowed",
                    "sudoAccess": "allowed",
                    "ipmitoolInstalled": True,
                    "measuredFrom": "privileged-pod",
                }
            )
        )
        self.assertEqual(status, security.WARNING)
        self.assertIn("root on the host", detail)
        self.assertIn("privileged pod", detail)

    def test_privileged_pod_blocked_probe_passes(self) -> None:
        # host-check.sh records blocked when `ipmitool mc info` fails. A
        # privileged pod that cannot reach the BMC has a verified negative.
        # Passwordless sudo can be blocked or absent; both are negative.
        for sudo_access in ("blocked", "no-passwordless-sudo"):
            status, observed, detail = self.evaluate(
                self._audit(
                    {
                        "exposed": False,
                        "userAccess": "blocked",
                        "sudoAccess": sudo_access,
                        "ipmitoolInstalled": True,
                        "ipmitoolPath": "/usr/bin/ipmitool",
                        "measuredFrom": "privileged-pod",
                    }
                )
            )
            self.assertEqual(status, security.PASS, sudo_access)
            self.assertIn("blocked", observed)
            self.assertIn("privileged", detail)

    def test_privileged_pod_without_ipmitool_passes(self) -> None:
        # No ipmitool on the host, so even root cannot reach the BMC in-band.
        status, observed, _ = self.evaluate(
            self._audit(
                {
                    "exposed": False,
                    "ipmitoolInstalled": False,
                    "ipmitoolPath": "none",
                    "measuredFrom": "privileged-pod",
                }
            )
        )
        self.assertEqual(status, security.PASS)
        self.assertIn("ipmitool absent", observed)

    def test_missing_bmc_block_is_warning(self) -> None:
        status, _, _ = self.evaluate({"security": {}})
        self.assertEqual(status, security.WARNING)


class ObservabilityVantageTests(unittest.TestCase):
    """An in-cluster name this host cannot resolve is unassessed, not unreachable.

    `cmax audit security --k8s` runs on the operator host, so a Kubernetes
    Service name such as `prometheus-operated.monitoring.svc.cluster.local`
    raises gaierror there. The check must say it did not measure the backend,
    because claiming the backend was unreachable blames the cluster for a limit
    of the vantage.
    """

    def test_unresolved_in_cluster_target_is_not_reported_unreachable(self) -> None:
        audit = {
            "security": {
                "observability": {
                    "configured": True,
                    "targets_checked": 0,
                    "targets_found": 8,
                    "backends_reachable": 0,
                    "queries_answered": 0,
                    "platforms_detected": ["prometheus", "grafana"],
                    "discovery": "k8s-services",
                    "unassessed_targets": [
                        {
                            "url": "http://prometheus-operated.monitoring.svc.cluster.local:9090",
                            "platform": "prometheus",
                            "reason": "Kubernetes Service name did not resolve from the operator host",
                        }
                    ],
                }
            }
        }
        status, observed, detail = security._observability(audit)
        self.assertEqual(status, security.WARNING)
        self.assertIn("not assessed from this vantage", observed)
        self.assertNotIn("unreachable", observed)
        self.assertIn("vantage", detail)

    def test_a_measured_backend_stays_visible_beside_an_unassessed_one(self) -> None:
        audit = {
            "security": {
                "observability": {
                    "configured": True,
                    "targets_checked": 1,
                    "targets_found": 2,
                    "backends_reachable": 1,
                    "queries_answered": 1,
                    "platforms_detected": ["victoriametrics"],
                    "discovery": "audit+k8s-services",
                    "unassessed_targets": [
                        {
                            "url": "http://grafana.monitoring.svc.cluster.local:3000",
                            "platform": "grafana",
                            "reason": "Kubernetes Service name did not resolve from the operator host",
                        }
                    ],
                }
            }
        }
        status, observed, _ = security._observability(audit)
        self.assertEqual(status, security.WARNING)
        self.assertIn("1 of 1 assessed backend(s) answered a query", observed)
        self.assertIn("not assessed from this vantage", observed)


class UfmFabricObservationTests(unittest.TestCase):
    """The manual UFM row must show what the tenant actually observed."""

    def test_manual_row_reports_sm_port_and_pkey_facts(self) -> None:
        status, observed, _ = security._ufm(
            {
                "security": {
                    "ufmSecuredBareMetalCloud": {
                        "applicable": True,
                        "status": "manual",
                        "fabricEvidence": {
                            "smLids": ["0x1"],
                            "hostCount": 18,
                            "portCount": 72,
                            "pkeys": ["0x7fff", "0x9002"],
                            "defaultFullPkeyPresent": False,
                            "limitedMembershipPkeys": [],
                            "ports": [
                                {
                                    "host": "gpu-node-01",
                                    "device": "mlx5_0",
                                    "lid": "0x705",
                                    "state": "ACTIVE",
                                    "rate_gbps": 800,
                                    "width": "4X",
                                    "speed": "XDR",
                                }
                            ],
                        },
                    }
                }
            }
        )
        self.assertEqual(status, security.WARNING)
        self.assertIn("SM LID 0x1", observed)
        self.assertIn("18 host(s), 72 fabric port(s) ACTIVE 800 Gb/s 4X XDR", observed)
        self.assertIn("pkeys 0x7fff,0x9002 (full-membership default PKey 0xffff absent)", observed)
        self.assertIn("default limited-membership PKey none", observed)

    def test_manual_row_without_facts_keeps_plain_status(self) -> None:
        status, observed, _ = security._ufm(
            {"security": {"ufmSecuredBareMetalCloud": {"applicable": True, "status": "manual"}}}
        )
        self.assertEqual(status, security.WARNING)
        self.assertEqual(observed, "status manual")


if __name__ == "__main__":
    unittest.main()
