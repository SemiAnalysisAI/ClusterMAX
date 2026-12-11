#!/usr/bin/env python3
"""Policy semantics after bulletin grace windows."""

from __future__ import annotations

import io
import json
import os
import sys
import unittest
from contextlib import contextmanager, redirect_stdout
from datetime import date
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import mock

import bashtest


AUDIT_SCRIPTS = Path(__file__).resolve().parents[2] / "cmax" / "scripts" / "1-audit"
security = bashtest.load_python_script(AUDIT_SCRIPTS / "security_version_audit.py", "security_version_audit")
minimums = security.minimum_versions
_ACTIVE_GRACE_PERIOD = minimums.active_grace_period


def setUpModule() -> None:
    def expired_grace(name, selector=None, path=None, *, today=None):
        return _ACTIVE_GRACE_PERIOD(name, selector, path, today=date(2100, 1, 1))

    patcher = mock.patch.object(minimums, "active_grace_period", side_effect=expired_grace)
    patcher.start()
    unittest.addModuleCleanup(patcher.stop)


def tearDownModule() -> None:
    # unittest.doModuleCleanups is public only from Python 3.11.
    unittest.case.doModuleCleanups()


def read_minimum(dotted: str):
    value = minimums.get(dotted)
    assert value is not None, f"minimum version table has no {dotted}"
    return value


def _just_below(version: str) -> str:
    parts = list(security.numeric_version(version, parts=3))
    for index in reversed(range(len(parts))):
        if parts[index] > 0:
            parts[index] -= 1
            break
    return ".".join(str(part) for part in parts)


def _shift_patch(version: str, delta: int) -> str:
    major, minor, patch = security.numeric_version(version, parts=3)
    return f"{major}.{minor}.{patch + delta}"


def newest_driver_minimum() -> str:
    branches = read_minimum("components.nvidiaDriver.branches")
    return branches[str(max(int(key) for key in branches))]


@contextmanager
def unreadable_minimum_table():
    previous = os.environ.get(minimums.MINIMUMS_ENV)
    os.environ[minimums.MINIMUMS_ENV] = "/nonexistent/clustermax/minimum-versions.json"
    minimums._CACHE = None
    try:
        yield
    finally:
        if previous is None:
            os.environ.pop(minimums.MINIMUMS_ENV, None)
        else:
            os.environ[minimums.MINIMUMS_ENV] = previous
        minimums._CACHE = None


@contextmanager
def pinned_minimum_table(**components):
    table = {"schemaVersion": 2, "generated": "2026-01-01T00:00:00Z", "components": components}
    previous = os.environ.get(minimums.MINIMUMS_ENV)
    with TemporaryDirectory() as directory:
        path = Path(directory) / "minimum-versions.json"
        path.write_text(json.dumps(table))
        os.environ[minimums.MINIMUMS_ENV] = str(path)
        minimums._CACHE = None
        try:
            yield
        finally:
            if previous is None:
                os.environ.pop(minimums.MINIMUMS_ENV, None)
            else:
                os.environ[minimums.MINIMUMS_ENV] = previous
            minimums._CACHE = None


def _run_cli(*args: str) -> dict:
    stdout = io.StringIO()
    with mock.patch.object(sys, "argv", ["security_version_audit.py", *args]), redirect_stdout(stdout):
        security.main()
    return json.loads(stdout.getvalue())


class NvidiaDriverPolicyTests(unittest.TestCase):
    def test_forgeptr_clears_only_at_the_r615_fix(self) -> None:
        cases = (
            ("610.43.02", "fail", "fail"),
            ("610.57.04", "pass", "fail"),
            ("580.178.04", "pass", "fail"),
            ("595.91.07", "pass", "fail"),
            ("615.71.09", "pass", "pass"),
            ("595.44.14", "unknown", "fail"),
            ("535.309.01", "fail", "fail"),
            ("570.211.01", "fail", "fail"),
            ("590.48.01", "fail", "fail"),
            ("650.10.02", "unknown", "pass"),
            ("unknown", "unknown", "unknown"),
            ("615.71.09-custom", "unknown", "unknown"),
        )
        for version, nvroot, forgeptr in cases:
            with self.subTest(version=version):
                result = security.evaluate(
                    driver=version, nct="unknown", runc="unknown", connectx_firmware=[]
                )["nvidiaDriver"]
                findings = result["cveFindings"]
                self.assertEqual(findings["CVE-2026-47591"]["status"], nvroot)
                self.assertEqual(findings["CVE-2026-47501"]["status"], forgeptr)
                if "fail" in (nvroot, forgeptr):
                    self.assertEqual(result["status"], "fail")
                elif "unknown" in (nvroot, forgeptr):
                    self.assertNotEqual(result["status"], "pass")
                self.assertTrue(findings["CVE-2026-47501"]["sources"])
                self.assertEqual(findings["CVE-2026-47591"]["physicalHostPatchStatus"], "not_assessed")

        finding = security.nvidia_driver_cve_findings("570.211.01")["CVE-2026-47591"]
        self.assertEqual(finding["evidenceStatus"], "branch-without-fix")
        self.assertIn("latest branch release", finding["detail"])

    def test_cve_grace_keeps_raw_exposure(self) -> None:
        grace = {"active": True, "message": "test grace"}
        evidence = {"580": "580.178.04", "595": "595.91.07", "610": "610.57.04", "615": "615.71.09"}
        block = {"branches": evidence, "bulletinBranches": {"5861": evidence}}
        with mock.patch.object(minimums, "active_grace_period", return_value=grace), \
                mock.patch.object(minimums, "component", return_value=block):
            affected = security.evaluate(
                driver="610.43.02", nct="unknown", runc="unknown", connectx_firmware=[]
            )["nvidiaDriver"]
            backport = security.evaluate(
                driver="610.57.04", nct="unknown", runc="unknown", connectx_firmware=[]
            )["nvidiaDriver"]
        self.assertEqual(affected["status"], "pass")
        self.assertEqual(affected["cveFindings"]["CVE-2026-47501"]["status"], "fail")
        self.assertEqual(affected["cveFindings"]["CVE-2026-47501"]["auditStatus"], "pass")
        self.assertEqual(backport["cveFindings"]["CVE-2026-47501"]["status"], "fail")
        self.assertEqual(backport["cveFindings"]["CVE-2026-47501"]["auditStatus"], "pass")

    def test_cve_evidence_comes_only_from_bulletin_5861(self) -> None:
        evidence = {"580": "580.178.04", "595": "595.91.07", "610": "610.57.04", "615": "615.71.09"}
        # A later bulletin raises R580, retires R615, and adds R620. The 5861
        # thresholds stay, and R620 clears NvRoot at its own floor.
        block = {
            "branches": {"580": "580.196.11", "620": "620.70.10"},
            "bulletinBranches": {"5861": evidence, "5950": {"580": "580.196.11", "620": "620.70.10"}},
        }
        grace = {"active": True, "message": "later bulletin grace"}
        with mock.patch.object(minimums, "component", return_value=block), \
                mock.patch.object(minimums, "active_grace_period", return_value=grace):
            # The R580 floor now comes from the later bulletin, so its grace
            # does not cover a release below the 5861 fix.
            old = security.nvidia_driver_cve_findings("580.170.00")["CVE-2026-47591"]
            r580 = security.nvidia_driver_cve_findings("580.178.04")
            r615 = security.nvidia_driver_cve_findings("615.71.09")
            r620 = security.nvidia_driver_cve_findings("620.70.10")
            below = security.nvidia_driver_cve_findings("620.70.09")
        self.assertEqual((r580["CVE-2026-47591"]["status"], r580["CVE-2026-47501"]["status"]), ("pass", "fail"))
        self.assertEqual((r615["CVE-2026-47591"]["status"], r615["CVE-2026-47501"]["status"]), ("pass", "pass"))
        self.assertEqual(r620["CVE-2026-47591"]["evidenceStatus"], "later-branch-floor")
        self.assertEqual((r620["CVE-2026-47591"]["status"], r620["CVE-2026-47501"]["status"]), ("pass", "pass"))
        self.assertEqual(below["CVE-2026-47591"]["status"], "unknown")
        self.assertEqual((old["status"], old["auditStatus"]), ("fail", "fail"))
        with mock.patch.object(minimums, "component", return_value={"branches": evidence}):
            findings = security.nvidia_driver_cve_findings("615.71.09")
        self.assertEqual({item["status"] for item in findings.values()}, {"unknown"})
        with unreadable_minimum_table():
            findings = security.nvidia_driver_cve_findings("615.71.09")
        self.assertEqual({item["status"] for item in findings.values()}, {"unknown"})

    def test_published_unfixed_and_retired_branches(self) -> None:
        branches = read_minimum("components.nvidiaDriver.branches")
        unfixed = read_minimum("components.nvidiaDriver.unfixedBranches")
        retired = read_minimum("components.nvidiaDriver.retiredBranches")

        # ForgePtr clears only at R615 615.71.09, so every listed branch below
        # R615 upgrades to the lowest listed branch at or above it.
        upgrade = min((b for b in branches if int(b) >= 615), key=int)
        minimum = branches[upgrade]
        parts = [int(p) for p in minimum.split(".")]
        parts[-1] -= 1
        below = security.nvidia_driver_verdict(".".join(map(str, parts)))
        self.assertEqual(below.status, "fail")
        self.assertEqual(below.minimum, minimum)
        self.assertEqual(below.advisory, read_minimum("components.nvidiaDriver.advisory"))

        for branch, floor in branches.items():
            with self.subTest(branch=branch):
                verdict = security.nvidia_driver_verdict(floor)
                target = unfixed.get(branch, {}).get("upgradeTo")
                self.assertEqual(verdict.status, "fail" if target else "pass")
                self.assertEqual(verdict.minimum, branches[target] if target else floor)

        self.assertEqual(set(unfixed), {b for b in branches if int(b) < 615})
        self.assertEqual({item["upgradeTo"] for item in unfixed.values()}, {upgrade})
        for version in [branches[b] for b in unfixed] + [f"{max(unfixed, key=int)}.99.01"]:
            with self.subTest(unfixed=version):
                verdict = security.nvidia_driver_verdict(version)
                self.assertEqual(verdict.status, "fail")
                self.assertEqual(verdict.minimum, minimum)
                if version.split(".")[0] in unfixed:
                    self.assertIn("CVE-2026-47501", verdict.detail)
        self.assertEqual(security.nvidia_driver_verdict(minimum).status, "pass")

        for version in [f"{branch}.99.01" for branch in retired]:
            with self.subTest(retired=version):
                branch = version.split(".")[0]
                self.assertIn(branch, retired)
                newer = min(int(key) for key in branches if int(key) > int(branch))
                verdict = security.nvidia_driver_verdict(version)
                self.assertEqual(verdict.status, "fail")
                self.assertEqual(verdict.minimum, branches[str(newer)])
                self.assertIn(f"bulletin {retired[branch]}", verdict.detail)

    def test_unlisted_and_invalid_driver_branches_stay_unknown(self) -> None:
        branches = {int(key) for key in read_minimum("components.nvidiaDriver.branches")}
        newest = max(branches)
        unlisted_older = next(b for b in range(newest - 1, min(branches), -1) if b not in branches)
        self.assertEqual(security.nvidia_driver_verdict(f"{unlisted_older}.48.01").status, "unknown")

        newer_verdict = security.nvidia_driver_verdict(f"{newest + 5}.10.02")
        self.assertEqual(newer_verdict.status, "unknown")
        self.assertIn(str(newest + 5), newer_verdict.detail)

        non_nvidia = security.nvidia_driver_verdict("6.1.2")
        self.assertEqual(non_nvidia.status, "unknown")
        self.assertIn("does not look like an NVIDIA Linux driver version", non_nvidia.detail)

        self.assertGreater(9999, newest)
        self.assertEqual(security.nvidia_driver_verdict("9999.1.1").status, "unknown")


class SingleMinimumPolicyTests(unittest.TestCase):
    def test_published_minimums_pass_and_carry_advisory_and_cves(self) -> None:
        cases = (
            ("nvidiaContainerToolkit", security.nvidia_container_toolkit_verdict, True),
            ("cudaToolkit", security.cuda_toolkit_verdict, False),
            ("docker", security.docker_verdict, False),
            ("dcgm", security.dcgm_verdict, True),
            ("dcgmExporter", security.dcgm_exporter_verdict, False),
        )
        for component, evaluator, check_cves in cases:
            with self.subTest(component=component):
                minimum = read_minimum(f"components.{component}.minimum")
                verdict = evaluator(minimum)
                self.assertEqual(verdict.status, "pass")
                self.assertEqual(verdict.minimum, minimum)
                self.assertEqual(verdict.advisory, read_minimum(f"components.{component}.advisory"))
                if check_cves:
                    for cve in read_minimum(f"components.{component}.cves"):
                        self.assertIn(cve, verdict.detail)

    def test_below_minimum_prerelease_and_packaging_suffixes(self) -> None:
        nct_min = read_minimum("components.nvidiaContainerToolkit.minimum")
        self.assertEqual(security.nvidia_container_toolkit_verdict("1.17.8").status, "fail")
        self.assertEqual(security.nvidia_container_toolkit_verdict(f"{nct_min}-1").status, "pass")
        self.assertEqual(security.nvidia_container_toolkit_verdict(f"1:{nct_min}-1").status, "pass")

        docker_min = read_minimum("components.docker.minimum")
        self.assertEqual(security.docker_verdict(_just_below(docker_min)).status, "fail")
        self.assertEqual(security.docker_verdict(f"{docker_min}-rc.1").status, "fail")
        self.assertEqual(security.docker_verdict(_shift_patch(docker_min, 1)).status, "pass")

        dcgm_min = read_minimum("components.dcgm.minimum")
        self.assertEqual(security.dcgm_verdict("1.0.0").status, "fail")
        self.assertEqual(security.dcgm_exporter_verdict("1.0.0").status, "fail")
        self.assertEqual(security.dcgm_verdict(f"{dcgm_min}-1").status, "pass")

    def test_dcgm_and_exporter_minimums_are_independent(self) -> None:
        dcgm_minimum = security.numeric_version(read_minimum("components.dcgm.minimum"))
        exporter_minimum = security.numeric_version(read_minimum("components.dcgmExporter.minimum"))
        self.assertLess(
            dcgm_minimum,
            exporter_minimum,
            "the DCGM minimums no longer disagree, so this test cannot detect a transposition",
        )
        discriminator = "4.7.1"
        parsed = security.numeric_version(discriminator)
        self.assertGreaterEqual(parsed, dcgm_minimum)
        self.assertLess(parsed, exporter_minimum)
        self.assertEqual(security.dcgm_verdict(discriminator).status, "pass")
        self.assertEqual(security.dcgm_exporter_verdict(discriminator).status, "fail")


class ComponentPresenceTests(unittest.TestCase):
    def test_absent_and_hidden_component_conventions(self) -> None:
        for evaluator, missing_status in (
            (security.cuda_toolkit_verdict, "not_applicable"),
            (security.docker_verdict, "unknown"),
            (security.dcgm_verdict, "unknown"),
            (security.dcgm_exporter_verdict, "unknown"),
        ):
            for reported, expected in (
                ("not-installed", "not_applicable"),
                ("unknown", "unknown"),
                ("not-found", missing_status),
            ):
                with self.subTest(component=evaluator.__name__, reported=reported):
                    self.assertEqual(evaluator(reported).status, expected)


class RuncLadderPolicyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.ladder = read_minimum("components.runc.ladder")
        self.branches = sorted(tuple(int(part) for part in key.split(".")) for key in self.ladder)

    def test_the_published_table_has_a_release_that_passes(self) -> None:
        verdicts = {branch: security.runc_verdict(minimum) for branch, minimum in self.ladder.items()}
        major, minor = self.branches[-1]
        self.assertEqual(verdicts[f"{major}.{minor}"].status, "pass")
        for branch, verdict in verdicts.items():
            with self.subTest(branch=branch):
                if verdict.status == "pass":
                    self.assertEqual(verdict.minimum, self.ladder[branch])
                    continue
                self.assertEqual(verdict.status, "fail")
                self.assertIn("GHSA-", verdict.detail)
                self.assertNotEqual(verdict.minimum, self.ladder[branch])
                self.assertEqual(security.runc_verdict(verdict.minimum).status, "pass")

    def test_the_last_release_of_a_retired_branch_fails(self) -> None:
        for version in (self.ladder["1.2"], "1.2.9", "1.2.9-0ubuntu1~24.04.1"):
            with self.subTest(version=version):
                verdict = security.runc_verdict(version)
                self.assertEqual(verdict.status, "fail")
                self.assertEqual(verdict.minimum, self.ladder["1.3"])
                self.assertIn(f"GHSA-xjvp-4fhw-gc47 (fixed in {self.ladder['1.3']})", verdict.detail)
                self.assertIn(f"nearest maintained runc branch minimum {self.ladder['1.3']}", verdict.detail)
                self.assertNotIn("GHSA-9493-h29p-rfm2", verdict.detail)

    def test_a_table_without_ranges_grades_the_branch_minimum_only(self) -> None:
        block = json.loads(json.dumps(minimums.component("runc")))
        block["advisoryRanges"] = {}
        with pinned_minimum_table(runc=block):
            at_minimum = security.runc_verdict(block["ladder"]["1.2"])
            below = security.runc_verdict("1.2.7")
        self.assertEqual(at_minimum.status, "pass")
        self.assertEqual(below.status, "fail")
        self.assertEqual(below.minimum, block["ladder"]["1.2"])

    def test_ladder_boundary_and_epoch_handling(self) -> None:
        top_major, top_minor = self.branches[-1]
        self.assertEqual(security.runc_verdict(f"{top_major}.{top_minor + 1}.0").status, "unknown")

        bot_major, bot_minor = self.branches[0]
        below = security.runc_verdict(f"{bot_major}.{bot_minor - 1}.15")
        self.assertEqual(below.status, "fail")
        self.assertIn(below.minimum, self.ladder.values())
        self.assertEqual(security.runc_verdict(below.minimum).status, "pass")

        passing = security.runc_verdict(self.ladder["1.3"])
        self.assertEqual(passing.status, "pass")
        self.assertNotIn("GHSA-", passing.detail)
        self.assertIn("Meets", passing.detail)
        self.assertEqual(security.runc_verdict(f"2:{self.ladder['1.3']}-0ubuntu1").status, "pass")

    def test_failing_runc_releases_name_matching_advisories_and_fixes(self) -> None:
        for version in ("1.3.3", "1.3.3-0ubuntu1~22.04.3"):
            with self.subTest(version=version):
                verdict = security.runc_verdict(version)
                self.assertEqual(verdict.status, "fail")
                self.assertEqual(verdict.minimum, self.ladder["1.3"])
                self.assertIn("GHSA-xjvp-4fhw-gc47", verdict.detail)
                self.assertIn(self.ladder["1.3"], verdict.detail)
                self.assertNotIn("GHSA-9493-h29p-rfm2", verdict.detail)
                self.assertNotIn("GHSA-v95c-p5hm-xq8f", verdict.detail)

        ranges = read_minimum("components.runc.advisoryRanges")
        key = security._semver_key
        # The detail names each advisory's lowest fixed release above the observed one.
        fix = lambda ghsa: min(
            (r["fixed"] for r in ranges[ghsa] if r.get("fixed") and key(r["fixed"]) > key("1.2.7")), key=key)
        older = security.runc_verdict("1.2.7")
        self.assertEqual(older.status, "fail")
        self.assertEqual(older.minimum, self.ladder["1.3"])
        self.assertIn(f"GHSA-xjvp-4fhw-gc47 (fixed in {fix('GHSA-xjvp-4fhw-gc47')})", older.detail)
        self.assertIn(f"GHSA-9493-h29p-rfm2 (fixed in {fix('GHSA-9493-h29p-rfm2')})", older.detail)
        self.assertNotIn(f"GHSA-xjvp-4fhw-gc47 (fixed in {fix('GHSA-9493-h29p-rfm2')})", older.detail)

    def test_release_candidate_rule_is_generic_over_the_ladder(self) -> None:
        cases = {
            ("1.9.0-rc.3", "1.9.0-rc.3"): True,
            ("1.9.0-rc.4", "1.9.0-rc.3"): True,
            ("1.9.0", "1.9.0-rc.3"): True,
            ("1.9.1-rc.1", "1.9.0-rc.3"): True,
            ("1.9.0-rc.2", "1.9.0-rc.3"): False,
            ("1.9.0~rc.2", "1.9.0-rc.3"): False,
            ("1.9.3", "1.9.3"): True,
            ("1.9.3-rc.9", "1.9.3"): False,
            ("1.9.2", "1.9.3"): False,
        }
        for (version, rung), expected in cases.items():
            with self.subTest(version=version, minimum=rung):
                self.assertEqual(
                    security._meets_ladder_minimum(version, security.numeric_version(version), rung),
                    expected,
                )
        self.assertEqual(security._prerelease("1:1.4.0~rc.2-0ubuntu1"), 2)
        self.assertEqual(security._prerelease("1.4.0-rc3"), 3)
        self.assertIsNone(security._prerelease("runc version 1.4.3"))


CONTAINERD_ADVISORY = "https://example.invalid/minimums/containerd"
SHARED = "GHSA-aaaa-aaaa-aaaa"
V2_ONLY = "GHSA-bbbb-bbbb-bbbb"
OLD_BRANCH = "GHSA-cccc-cccc-cccc"
CONTAINERD_BLOCK = {
    "kind": "ladder",
    "advisory": CONTAINERD_ADVISORY,
    "advisories": [SHARED, V2_ONLY, OLD_BRANCH],
    "ladder": {"1.6": "1.6.38", "1.7": "1.7.36", "2.0": "2.0.13", "2.1": "2.1.9", "2.2": "2.2.10"},
    "floorSources": {"1.6": OLD_BRANCH, "1.7": SHARED, "2.0": SHARED, "2.1": SHARED, "2.2": V2_ONLY},
    "advisoryRanges": {
        SHARED: [
            {"introduced": "0", "fixed": "1.7.36"},
            {"introduced": "2.0.0-0", "fixed": "2.0.13"},
            {"introduced": "2.1.0-beta.0", "fixed": "2.1.9"},
            {"introduced": "2.2.0-beta.0", "fixed": "2.2.4"},
        ],
        V2_ONLY: [{"introduced": "2.1.0-beta.0", "fixed": "2.2.10"}],
        OLD_BRANCH: [{"introduced": "0", "fixed": "1.6.38"}],
    },
    "source": {"feed": "osv"},
}


@contextmanager
def pinned_containerd_table(**changes):
    block = json.loads(json.dumps(CONTAINERD_BLOCK))
    block.update(changes)
    with pinned_minimum_table(containerd=block):
        yield


class ContainerdLadderPolicyTests(unittest.TestCase):
    def test_a_maintained_branch_passes_at_its_minimum(self) -> None:
        with pinned_containerd_table():
            for version in ("1.7.36", "2.0.13", "2.2.10", "2.2.11"):
                with self.subTest(version=version):
                    verdict = security.containerd_verdict(version)
                    self.assertEqual(verdict.status, "pass")
                    self.assertNotIn("GHSA-", verdict.detail)
                    self.assertEqual(verdict.advisory, CONTAINERD_ADVISORY)

    def test_the_last_release_of_a_retired_branch_fails(self) -> None:
        with pinned_containerd_table():
            retired = security.containerd_verdict("2.1.9")
            newer_patch = security.containerd_verdict("2.1.12")
            older_line = security.containerd_verdict("1.6.38")
        for verdict in (retired, newer_patch):
            self.assertEqual(verdict.status, "fail")
            self.assertEqual(verdict.minimum, "2.2.10")
            self.assertIn(f"{V2_ONLY} (fixed in 2.2.10)", verdict.detail)
            self.assertNotIn(SHARED, verdict.detail)
            self.assertIn("nearest maintained containerd branch minimum 2.2.10", verdict.detail)
        self.assertEqual(older_line.status, "fail")
        self.assertEqual(older_line.minimum, "1.7.36")
        self.assertIn(f"{SHARED} (fixed in 1.7.36)", older_line.detail)

    def test_below_branch_and_cross_major_advisory_ranges(self) -> None:
        with pinned_containerd_table():
            below_branch = security.containerd_verdict("1.7.35")
            below_ladder = security.containerd_verdict("1.5.18")
            same_major = security.containerd_verdict("1.7.30")
        self.assertEqual(below_branch.status, "fail")
        self.assertEqual(below_branch.minimum, "1.7.36")
        self.assertIn(f"{SHARED} (fixed in 1.7.36)", below_branch.detail)
        self.assertIn("containerd 1.7 branch minimum version 1.7.36", below_branch.detail)

        self.assertEqual(below_ladder.status, "fail")
        self.assertEqual(below_ladder.minimum, "1.7.36")

        self.assertEqual(same_major.status, "fail")
        self.assertIn(SHARED, same_major.detail)
        self.assertNotIn(V2_ONLY, same_major.detail)
        self.assertNotIn("2.0.13", same_major.detail)

    def test_prerelease_range_bounds_and_ordering(self) -> None:
        with pinned_containerd_table():
            first_minor = security.containerd_verdict("2.1.0")
            first_major = security.containerd_verdict("2.0.0")
        self.assertIn(V2_ONLY, first_minor.detail)
        self.assertEqual(first_major.status, "fail")
        self.assertEqual(first_major.minimum, "2.0.13")
        self.assertIn(f"{SHARED} (fixed in 2.0.13)", first_major.detail)

        ordered = ["0", "2.0.0-0", "2.0.0-beta.0", "2.0.0-rc.0", "2.0.0-rc.1", "2.0.0", "2.0.1"]
        keys = [security._semver_key(value) for value in ordered]
        self.assertEqual(keys, sorted(keys))
        self.assertEqual(security._semver_key("2.0.0-0"), security._semver_key("2.0.0-beta.0"))

    def test_the_release_is_read_from_each_version_report(self) -> None:
        cases = {
            "containerd github.com/containerd/containerd v1.7.36 0123abc": "1.7.36",
            "containerd github.com/containerd/containerd/v2 v2.2.10 0123abc": "2.2.10",
            "containerd containerd.io 1.7.36 0123abc": "1.7.36",
            "containerd github.com/containerd/containerd 1.7.36-0ubuntu1~24.04.1 ": "1.7.36-0ubuntu1~24.04.1",
            "containerd://1.7.36": "1.7.36",
            "containerd://1.7.36-k3s1": "1.7.36-k3s1",
            "v1.7.36-k3s1": "1.7.36-k3s1",
            "1.7.36": "1.7.36",
            "not-installed": "not-installed",
            "unknown": "unknown",
        }
        with pinned_containerd_table():
            for reported, release in cases.items():
                with self.subTest(reported=reported):
                    self.assertEqual(security._containerd_release(reported), release)
                    if release[0].isdigit():
                        verdict = security.containerd_verdict(reported)
                        self.assertEqual(verdict.status, "pass")
                        self.assertEqual(verdict.version, release)

            # Go module path /v2 must not be parsed as the release number.
            line = "containerd github.com/containerd/containerd/v2 v2.1.9 0123abc"
            verdict = security.containerd_verdict(line)
            record = security.evaluate(
                driver="unknown", nct="unknown", runc="unknown", connectx_firmware=[], containerd=line
            )["containerd"]
        self.assertEqual(verdict.status, "fail")
        self.assertEqual(verdict.minimum, "2.2.10")
        self.assertEqual(record["version"], "2.1.9")
        self.assertEqual(record["status"], "fail")

    def test_absent_and_hidden_containerd(self) -> None:
        with pinned_containerd_table():
            absent = security.containerd_verdict("not-installed")
            hidden = security.containerd_verdict("unknown")
            unparsed = security.containerd_verdict("cri-o://1.30.1")
        self.assertEqual(absent.status, "not_applicable")
        self.assertIn("containerd is not installed", absent.detail)
        self.assertEqual(hidden.status, "unknown")
        self.assertEqual(hidden.detail, "Host containerd version is unavailable")
        self.assertEqual(unparsed.status, "unknown")
        for verdict in (absent, hidden, unparsed):
            self.assertEqual(verdict.minimum, "2.2.10 or 2.0.13 or 1.7.36")

    def test_a_branch_above_the_ladder(self) -> None:
        with pinned_containerd_table():
            clear = security.containerd_verdict("2.3.0")
        self.assertEqual(clear.status, "unknown")
        ranges = dict(CONTAINERD_BLOCK["advisoryRanges"])
        ranges["GHSA-dddd-dddd-dddd"] = [{"introduced": "2.3.0-beta.0", "lastAffected": "2.3.1"}]
        with pinned_containerd_table(advisoryRanges=ranges):
            held = security.containerd_verdict("2.3.1")
            later = security.containerd_verdict("2.3.2")
        self.assertEqual(held.status, "fail")
        self.assertEqual(held.minimum, "no fixed release")
        self.assertIn("GHSA-dddd-dddd-dddd (no fixed release)", held.detail)
        self.assertEqual(later.status, "unknown")

    def test_grace_applies_only_to_minimum_failures(self) -> None:
        ranges = {SHARED: [{"introduced": "0", "limit": "2.2.9"}, {"introduced": "2.2.10"}]}
        with pinned_minimum_table(
            runc=minimums.component("runc"), containerd={**CONTAINERD_BLOCK, "advisoryRanges": ranges}
        ), mock.patch.object(
            minimums, "active_grace_period", return_value={"active": True}
        ):
            for version, expected in (("2.2.8", "fail"), ("2.2.9", "pass"), ("2.2.10", "fail")):
                result = security.evaluate(driver="unknown", nct="unknown", runc="1.2.8",
                                           connectx_firmware=[], containerd=version)
                self.assertEqual(result["runc"]["status"], "fail")
                self.assertEqual(result["containerd"]["status"], expected)
                self.assertEqual("gracePeriod" in result["containerd"], expected == "pass")

    def test_a_table_without_ranges_grades_the_branch_minimum_only(self) -> None:
        with pinned_containerd_table(advisoryRanges={}):
            at_minimum = security.containerd_verdict("2.1.9")
            below = security.containerd_verdict("2.1.8")
            hidden = security.containerd_verdict("unknown")
        self.assertEqual(at_minimum.status, "pass")
        self.assertEqual(below.status, "fail")
        self.assertEqual(below.minimum, "2.1.9")
        self.assertIn(SHARED, below.detail)
        self.assertEqual(hidden.minimum, "2.2.10 or 2.1.9 or 2.0.13 or 1.7.36 or 1.6.38")

    def test_the_published_table_has_a_release_that_passes(self) -> None:
        ladder = read_minimum("components.containerd.ladder")
        verdicts = {branch: security.containerd_verdict(minimum) for branch, minimum in ladder.items()}
        newest = max(ladder, key=lambda key: tuple(int(part) for part in key.split(".")))
        self.assertEqual(verdicts[newest].status, "pass")
        for branch, verdict in verdicts.items():
            with self.subTest(branch=branch):
                if verdict.status == "pass":
                    self.assertEqual(verdict.minimum, ladder[branch])
                    continue
                self.assertEqual(verdict.status, "fail")
                self.assertIn("GHSA-", verdict.detail)
                self.assertNotEqual(verdict.minimum, ladder[branch])
                self.assertEqual(security.containerd_verdict(verdict.minimum).status, "pass")


class ConnectxFirmwarePolicyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.trains = {
            int(key): int(value)
            for key, value in read_minimum("components.connectxFirmware.trains").items()
        }

    def test_published_trains_pass_fail_and_report_own_minimum(self) -> None:
        for train, patch in self.trains.items():
            with self.subTest(train=train):
                self.assertEqual(security.connectx_firmware_verdict(f"40.{train}.{patch}").status, "pass")
        self.assertEqual(security.connectx_firmware_verdict(f"12.28.{self.trains[28]}").status, "pass")

        train, patch = sorted(self.trains.items())[0]
        failing = security.connectx_firmware_verdict(f"40.{train}.{patch - 1}")
        self.assertEqual(failing.status, "fail")
        self.assertEqual(failing.minimum, f"40.{train}.{patch}")
        self.assertIn("Below", failing.detail)
        passing = security.connectx_firmware_verdict(f"40.{train}.{patch}")
        self.assertEqual(passing.minimum, f"40.{train}.{patch}")
        self.assertIn("Meets", passing.detail)

    def test_ga_range_covers_every_listed_nic_and_dpu_family(self) -> None:
        train = max(self.trains) + 1
        cases = {22: "pass", 24: "pass", 26: "pass", 28: "pass", 32: "pass", 40: "pass", 20: "unknown"}
        for family, status in cases.items():
            with self.subTest(family=family):
                verdict = security.connectx_firmware_verdict(f"{family}.{train}.2526")
                self.assertEqual(verdict.status, status)
                if family == 40:
                    self.assertIn("explicit ConnectX-8 GA fixed range", verdict.detail)
                    self.assertIn(str(max(self.trains)), verdict.detail)

    def test_unassessed_and_malformed_connectx_trains_stay_unknown(self) -> None:
        component = minimums.component
        next_train = max(self.trains) + 1

        # Shared family missing one product from gaRanges
        partial_block = dict(component("connectxFirmware"))
        partial_block["gaRanges"] = [{
            "product": "ConnectX GA", "architectures": "ConnectX-6 DX",
            "minimum": "46.3008", "relation": "or-newer",
        }]
        with mock.patch.object(
            minimums, "component",
            side_effect=lambda name: partial_block if name == "connectxFirmware" else component(name),
        ):
            self.assertEqual(security.connectx_firmware_verdict(f"22.{next_train}.2526").status, "unknown")

        # Unlisted train without gaRanges
        no_ga_block = dict(component("connectxFirmware"))
        no_ga_block.pop("gaRanges", None)
        with mock.patch.object(
            minimums, "component",
            side_effect=lambda name: no_ga_block if name == "connectxFirmware" else component(name),
        ):
            self.assertEqual(security.connectx_firmware_verdict(f"40.{next_train}.2526").status, "unknown")

        # Older unassessed train in a GA family fails; without gaRanges it stays unknown
        unassessed = next(c for c in range(max(self.trains) - 1, min(self.trains), -1) if c not in self.trains)
        verdict = security.connectx_firmware_verdict(f"32.{unassessed}.9999")
        self.assertEqual(verdict.status, "fail")
        self.assertIn(str(unassessed), verdict.detail)
        self.assertEqual(verdict.minimum, f"32.{max(self.trains)}.{self.trains[max(self.trains)]}")
        with mock.patch.object(
            minimums, "component",
            side_effect=lambda name: no_ga_block if name == "connectxFirmware" else component(name),
        ):
            verdict = security.connectx_firmware_verdict(f"40.{unassessed}.9999")
        self.assertEqual(verdict.status, "unknown")
        self.assertTrue(all(m.startswith("40.") for m in verdict.minimum.split(", ")))

        # Short firmware strings
        for short in ("46.3007", "35.8001"):
            self.assertEqual(security.connectx_firmware_verdict(short).status, "unknown")

    def test_aggregate_connectx_inventory_and_failure_reporting(self) -> None:
        healthy_train, healthy_patch = sorted(self.trains.items())[-1]
        failing_train, failing_patch = sorted(self.trains.items())[0]
        failed = security.aggregate_connectx(
            [f"mlx5_0=40.{healthy_train}.{healthy_patch}", f"mlx5_bond_0=32.{failing_train}.{failing_patch - 1}"],
            inventory_complete=True,
        )
        self.assertEqual(failed["status"], "fail")
        self.assertEqual(failed["devices"][1]["device"], "mlx5_bond_0")
        self.assertEqual(failed["devices"][1]["status"], "fail")
        self.assertEqual(failed["advisory"], read_minimum("components.connectxFirmware.advisory"))
        mixed = security.aggregate_connectx(
            [f"ibp0=28.{failing_train}.{failing_patch - 1}", f"mlx5_0=32.{failing_train}.{failing_patch - 1}"],
            inventory_complete=True,
        )
        floor = f"{failing_train}.{failing_patch}"
        self.assertEqual(mixed["minimum"], f"28.{floor}; 32.{floor}")
        unassessed = next(c for c in range(max(self.trains) - 1, min(self.trains), -1) if c not in self.trains)
        unlisted = security.aggregate_connectx([f"mlx5_0=32.{unassessed}.1000"], inventory_complete=True)
        self.assertEqual(unlisted["status"], "fail")
        self.assertNotIn("gracePeriod", unlisted["devices"][0])

        entries = [f"mlx5_0=40.{healthy_train}.{healthy_patch}"]
        self.assertEqual(security.aggregate_connectx(entries)["status"], "unknown")
        self.assertEqual(security.aggregate_connectx(entries, inventory_complete=True)["status"], "pass")

        empty_complete = security.aggregate_connectx([], inventory_complete=True)
        self.assertEqual(empty_complete["status"], "not_applicable")
        self.assertEqual(empty_complete["devices"], [])
        self.assertEqual(security.aggregate_connectx([], inventory_complete=False)["status"], "unknown")


class VirtioNetReleaseLineTests(unittest.TestCase):
    def setUp(self) -> None:
        self.lines = read_minimum("components.virtioNetBluefield.lines")
        self.fixed = {name: spec["fixed"] for name, spec in self.lines.items() if spec.get("fixed")}
        self.legacy = {
            name: spec["legacyAffectedThrough"]
            for name, spec in self.lines.items()
            if spec.get("legacyAffectedThrough")
        }

    def shared_prefix_lines(self) -> dict[str, str]:
        by_prefix: dict[tuple[int, int], dict[str, str]] = {}
        for name, fixed in self.fixed.items():
            prefix = security.numeric_version(fixed, parts=3)[:2]
            by_prefix.setdefault(prefix, {})[name] = fixed
        collisions = [group for group in by_prefix.values() if len(group) > 1]
        self.assertTrue(collisions, "the interleaving this policy exists for is gone from the minimum table")
        return max(collisions, key=len)

    def test_interleaved_release_lines_with_and_without_line_name(self) -> None:
        group = self.shared_prefix_lines()
        ordered = sorted(group.items(), key=lambda item: security.numeric_version(item[1], parts=3))
        lower_line, lower_fixed = ordered[0]
        higher_line, higher_fixed = ordered[-1]
        between = _shift_patch(lower_fixed, 1)
        self.assertLess(
            security.numeric_version(between, parts=3),
            security.numeric_version(higher_fixed, parts=3),
        )

        ambiguous = security.virtio_net_verdict(between)
        self.assertEqual(ambiguous.status, "unknown")
        for fixed in group.values():
            self.assertIn(fixed, ambiguous.detail)

        self.assertEqual(security.virtio_net_verdict(_shift_patch(higher_fixed, 1)).status, "pass")
        self.assertEqual(security.virtio_net_verdict(_shift_patch(lower_fixed, -1)).status, "fail")

        cleared = security.virtio_net_verdict(between, line=lower_line)
        self.assertEqual(cleared.status, "pass")
        self.assertEqual(cleared.minimum, lower_fixed)
        exposed = security.virtio_net_verdict(between, line=higher_line)
        self.assertEqual(exposed.status, "fail")
        self.assertEqual(exposed.minimum, higher_fixed)

    def test_single_line_prefixes_grade_without_the_line(self) -> None:
        group = self.shared_prefix_lines()
        for name, fixed in self.fixed.items():
            if name in group:
                continue
            with self.subTest(line=name):
                self.assertEqual(security.virtio_net_verdict(fixed).status, "pass")
                self.assertEqual(security.virtio_net_verdict(_shift_patch(fixed, -1)).status, "fail")

    def test_retired_unknown_absent_and_advisory_metadata(self) -> None:
        threshold = max(self.legacy.values(), key=lambda v: security.numeric_version(v, parts=3))
        self.assertEqual(security.virtio_net_verdict(threshold).status, "fail")
        self.assertEqual(security.virtio_net_verdict(_shift_patch(threshold, -1)).status, "fail")
        self.assertEqual(security.virtio_net_verdict("1.6.0").status, "fail")

        above_retired = security.virtio_net_verdict("1.9.13")
        self.assertEqual(above_retired.status, "unknown")
        self.assertIn("release line", above_retired.detail)

        any_line, any_fixed = next(iter(self.fixed.items()))
        self.assertEqual(security.virtio_net_verdict(any_fixed, line="LTS99").status, "unknown")
        oldest = min(security.numeric_version(f, parts=3)[0] for f in self.fixed.values())
        unassessed = security.virtio_net_verdict(f"{oldest - 1}.10.1")
        self.assertEqual(unassessed.status, "unknown")
        self.assertIn("not assessed by the current bulletin", unassessed.detail)

        self.assertEqual(security.virtio_net_verdict("not-installed").status, "not_applicable")
        self.assertEqual(security.virtio_net_verdict("unknown").status, "unknown")

        verdict = security.virtio_net_verdict(any_fixed, line=any_line)
        self.assertEqual(verdict.advisory, read_minimum("components.virtioNetBluefield.advisory"))
        for cve in read_minimum("components.virtioNetBluefield.cves"):
            self.assertIn(cve, verdict.detail)


class VirtioNetPlatformModeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.lines = read_minimum("components.virtioNetBluefield.lines")
        self.fixed = {name: spec["fixed"] for name, spec in self.lines.items() if spec.get("fixed")}
        self.lowest = min(self.fixed.values(), key=lambda v: security.numeric_version(v, parts=3))
        self.below = _shift_patch(self.lowest, -1)
        self.highest = max(self.fixed.values(), key=lambda v: security.numeric_version(v, parts=3))

    def test_nic_mode_exposure_and_floor_semantics(self) -> None:
        below_rec = security.virtio_net_result(self.below, mode="nic")
        self.assertEqual(below_rec["status"], "pass")
        self.assertEqual(below_rec["exposure"], "none")
        self.assertEqual(below_rec["floorStatus"], "fail")
        self.assertEqual(below_rec["platformMode"], "nic")
        self.assertIs(below_rec["controllerRunning"], False)
        for fragment in ("NIC mode", "does not certify stored", "DPU mode", "Reassess"):
            self.assertIn(fragment, below_rec["detail"])

        unreadable = security.virtio_net_result(
            "unknown", mode="nic", version_reason="virtnet is not installed on the host"
        )
        self.assertEqual(unreadable["status"], "pass")
        self.assertEqual(unreadable["exposure"], "none")
        self.assertIn("does not certify stored", unreadable["detail"])
        self.assertEqual(unreadable["versionUnavailableReason"], "not-observed")
        self.assertEqual(unreadable["floorStatus"], "unknown")
        self.assertEqual(unreadable["versionUnavailableDetail"], "virtnet is not installed on the host")

        patched = security.virtio_net_result(self.highest, mode="nic")
        self.assertEqual(patched["status"], "pass")
        self.assertEqual(patched["exposure"], "none")
        self.assertIn("disables the virtio-net controller", patched["detail"])

    def test_idle_gapped_dpu_and_absent_platform_modes(self) -> None:
        gapped_patched = security.virtio_net_result(
            "unknown", worst_version=self.highest, worst_mode="nic", coverage_complete=False
        )
        self.assertEqual(gapped_patched["floorStatus"], "pass")
        self.assertEqual(gapped_patched["exposure"], "unknown")
        self.assertEqual(gapped_patched["status"], "unknown")

        for coverage in (True, False):
            with self.subTest(coverage_complete=coverage):
                rec = security.virtio_net_result(
                    "unknown", worst_version=self.below, worst_mode="nic", coverage_complete=coverage
                )
                self.assertEqual(rec["floorStatus"], "fail")
                self.assertEqual(rec["exposure"], "none" if coverage else "latent")

        live = security.virtio_net_result(self.below, mode="dpu")
        self.assertEqual(live["status"], "fail")
        self.assertEqual(live["exposure"], "live")
        self.assertIs(live["controllerRunning"], True)

        absent = security.virtio_net_result("unknown", mode="absent")
        self.assertEqual(absent["status"], "not_applicable")
        self.assertEqual(absent["exposure"], "none")
        self.assertEqual(absent["platformMode"], "absent")

    def test_unreported_mode_preserves_running_grade_and_provenance(self) -> None:
        samples = [
            *self.fixed.values(),
            *(_shift_patch(value, -1) for value in self.fixed.values()),
            "unknown",
            "not-installed",
        ]
        for version in samples:
            for line in (None, *sorted(self.fixed)):
                with self.subTest(version=version, line=line):
                    self.assertEqual(
                        security.virtio_net_verdict(version, line=line, mode=None),
                        security._virtio_running_verdict(version, line=line),
                    )
        record = security.virtio_net_result(self.highest, mode=None, version_source="virtnet-version")
        self.assertEqual(record["platformMode"], "unknown")
        self.assertIsNone(record["controllerRunning"])
        self.assertEqual(record["versionSource"], "virtnet-version")
        self.assertEqual(record["exposure"], "none")


class VirtioNetFleetCoverageTests(unittest.TestCase):
    def setUp(self) -> None:
        lines = read_minimum("components.virtioNetBluefield.lines")
        fixed = [spec["fixed"] for spec in lines.values() if spec.get("fixed")]
        self.lowest = min(fixed, key=lambda value: security.numeric_version(value, parts=3))
        self.below = _shift_patch(self.lowest, -1)
        self.highest = max(fixed, key=lambda value: security.numeric_version(value, parts=3))

    def test_proven_vulnerable_host_survives_gap_and_clean_partial_warns(self) -> None:
        failed = security.virtio_net_result(
            "unknown", mode=None, worst_version=self.below, worst_mode="dpu", coverage_complete=False
        )
        self.assertEqual(failed["status"], "fail")
        self.assertEqual(failed["exposure"], "live")
        self.assertEqual(failed["gradedVersion"], self.below)
        self.assertEqual(failed["gradedFrom"], "worst-observed-host")
        self.assertIs(failed["coverageComplete"], False)
        for fragment in ("below every release line", "confirmed on at least one host", "could not be assessed"):
            self.assertIn(fragment, failed["detail"])

        partial = security.virtio_net_result(
            "unknown", mode=None, worst_version=self.highest, worst_mode="dpu", coverage_complete=False
        )
        self.assertEqual(partial["status"], "unknown")
        self.assertIn("not cleared", partial["detail"])
        self.assertEqual(partial["exposure"], "unknown")

    def test_complete_coverage_matches_single_host_and_direct_rollup(self) -> None:
        for version, expected in ((self.below, "fail"), (self.highest, "pass")):
            with self.subTest(version=version):
                direct = security.virtio_net_result(version, mode="dpu")
                fleet = security.virtio_net_result(
                    "unknown", mode=None, worst_version=version, worst_mode="dpu", coverage_complete=True
                )
                self.assertEqual(direct["status"], expected)
                for key in ("status", "detail", "minimum", "exposure", "platformMode"):
                    self.assertEqual(fleet[key], direct[key], key)

        plain_pass = security.virtio_net_result(self.highest, mode="dpu")
        covered_pass = security.virtio_net_result(self.highest, mode="dpu", coverage_complete=True)
        self.assertEqual(covered_pass["status"], "pass")
        self.assertEqual(covered_pass["detail"], plain_pass["detail"])
        self.assertEqual(covered_pass["exposure"], plain_pass["exposure"])

        for mode in (None, "dpu", "nic", "absent"):
            for version in ("unknown", "not-installed"):
                with self.subTest(mode=mode, version=version):
                    plain = security.virtio_net_result(version, mode=mode)
                    covered = security.virtio_net_result(version, mode=mode, coverage_complete=True)
                    self.assertEqual(covered["detail"], plain["detail"])
                    self.assertEqual(covered["status"], plain["status"])

    def test_release_line_and_incomparable_readings_take_worst_host(self) -> None:
        lines = read_minimum("components.virtioNetBluefield.lines")
        by_prefix: dict[tuple[int, int], dict[str, str]] = {}
        for name, spec in lines.items():
            if spec.get("fixed"):
                by_prefix.setdefault(security.numeric_version(spec["fixed"], parts=3)[:2], {})[name] = spec["fixed"]
        group = max(by_prefix.values(), key=len)
        ordered = sorted(group.items(), key=lambda item: security.numeric_version(item[1], parts=3))
        between = _shift_patch(ordered[0][1], 1)
        cleared = security.virtio_net_result(
            "unknown", worst_version=between, worst_line=ordered[0][0], worst_mode="dpu"
        )
        exposed = security.virtio_net_result(
            "unknown", worst_version=between, worst_line=ordered[-1][0], worst_mode="dpu"
        )
        self.assertEqual(cleared["status"], "pass")
        self.assertEqual(cleared["releaseLine"], ordered[0][0])
        self.assertEqual(exposed["status"], "fail")

        threshold = max(
            (spec["legacyAffectedThrough"] for spec in lines.values() if spec.get("legacyAffectedThrough")),
            key=lambda value: security.numeric_version(value, parts=3),
        )
        major, minor, _ = security.numeric_version(threshold, parts=3)
        above_retired = f"{major}.{minor + 1}.0"
        below_lts24 = _shift_patch(lines["LTS24"]["fixed"], -1)
        self.assertEqual(security.virtio_net_verdict(above_retired).status, "unknown")
        self.assertEqual(security.virtio_net_verdict(below_lts24, line="LTS24").status, "fail")
        self.assertLess(
            security.numeric_version(above_retired, parts=3),
            security.numeric_version(below_lts24, parts=3),
        )
        record = security.virtio_net_result(
            "unknown",
            observed=[
                {"version": above_retired, "line": None, "mode": "dpu", "host": "node-a"},
                {"version": below_lts24, "line": "LTS24", "mode": "dpu", "host": "node-b"},
            ],
            coverage_complete=False,
        )
        self.assertEqual(record["status"], "fail")
        self.assertEqual(record["gradedVersion"], below_lts24)
        self.assertEqual(record["gradedHost"], "node-b")
        self.assertEqual(record["observedControllers"], 2)

    def test_no_host_reading_and_gapped_rollup_semantics(self) -> None:
        rollup = security.virtio_net_result("unknown", mode="dpu")
        for worst in (None, "", "unknown", "not-observed"):
            with self.subTest(worst=worst):
                fleet = security.virtio_net_result(
                    "unknown", mode="dpu", worst_version=worst, coverage_complete=True
                )
                self.assertEqual(fleet["status"], rollup["status"])
                self.assertEqual(fleet["detail"], rollup["detail"])
                self.assertEqual(fleet["gradedFrom"], "cluster-rollup")

        covered_unknown = security.virtio_net_result("unknown", mode="dpu", coverage_complete=True)
        gapped_unknown = security.virtio_net_result("unknown", mode="dpu", coverage_complete=False)
        self.assertEqual(gapped_unknown["status"], "unknown")
        self.assertEqual(covered_unknown["minimum"], gapped_unknown["minimum"])
        self.assertEqual(covered_unknown["exposure"], gapped_unknown["exposure"])
        self.assertEqual(gapped_unknown["gradedFrom"], "cluster-rollup")
        self.assertTrue(gapped_unknown["detail"].startswith(covered_unknown["detail"].rstrip(".")))
        self.assertIn(security.COVERAGE_GAP_CLEAN_CAVEAT, gapped_unknown["detail"])

        for label, version, mode in (
            ("hidden version", "unknown", "dpu"),
            ("controller absent", "not-installed", "dpu"),
            ("no bluefield", "unknown", "absent"),
            ("idle in nic mode", "unknown", "nic"),
        ):
            with self.subTest(case=label):
                covered = security.virtio_net_result(version, mode=mode, coverage_complete=True)
                gapped = security.virtio_net_result(version, mode=mode, coverage_complete=False)
                if label == "idle in nic mode":
                    self.assertEqual(covered["status"], "pass")
                    self.assertEqual(gapped["status"], "unknown")
                else:
                    self.assertEqual(covered["status"], gapped["status"])
                    self.assertEqual(covered["exposure"], gapped["exposure"])

        gapped_pass = security.virtio_net_result(self.highest, mode="dpu", coverage_complete=False)
        observed_pass = security.virtio_net_result(
            "unknown", worst_version=self.highest, worst_mode="dpu", coverage_complete=False
        )
        self.assertEqual(gapped_pass["status"], "unknown")
        self.assertIn(security.COVERAGE_GAP_CLEAN_CAVEAT, gapped_pass["detail"])
        self.assertEqual(gapped_pass["gradedFrom"], "cluster-rollup")
        self.assertEqual(gapped_pass["status"], observed_pass["status"])
        self.assertEqual(gapped_pass["exposure"], observed_pass["exposure"])

        gapped_fail = security.virtio_net_result(self.below, mode="dpu", coverage_complete=False)
        self.assertEqual(gapped_fail["status"], "fail")
        self.assertIn("confirmed on at least one host", gapped_fail["detail"])


class UnassessedDpuHostEvidenceTests(unittest.TestCase):
    def setUp(self) -> None:
        lines = read_minimum("components.virtioNetBluefield.lines")
        self.line = "LTS24"
        self.fixed = lines[self.line]["fixed"]
        self.below = _shift_patch(self.fixed, -1)

    def record(self, fleet_mode: str) -> dict:
        return security.evaluate(
            driver="unknown", nct="unknown", runc="unknown", connectx_firmware=[],
            virtio_net="unknown", virtio_net_mode=fleet_mode, virtio_net_state="unknown",
            virtio_net_worst=self.below, virtio_net_worst_line=self.line,
            virtio_net_worst_mode="nic", virtio_net_worst_host="node-a",
        )["virtioNetBluefield"]

    def test_the_fleet_mode_changes_the_evidence_and_never_the_grade(self) -> None:
        exposed_fleet = self.record("dpu")
        idle_fleet = self.record("nic")
        self.assertEqual(exposed_fleet["status"], "unknown")
        self.assertEqual(idle_fleet["status"], "unknown")
        self.assertEqual(exposed_fleet["exposure"], "latent")
        self.assertEqual(idle_fleet["exposure"], "latent")
        self.assertEqual(exposed_fleet["gradedVersion"], idle_fleet["gradedVersion"])
        self.assertEqual(exposed_fleet["minimum"], idle_fleet["minimum"])
        self.assertIs(exposed_fleet["unassessedDpuHostRisk"], True)
        self.assertIs(idle_fleet["unassessedDpuHostRisk"], False)
        self.assertEqual(exposed_fleet["fleetMode"], "dpu")
        self.assertEqual(idle_fleet["fleetMode"], "nic")
        for fragment in ("not currently running", "DPU mode could not be assessed", "actively exposed", "attestation"):
            self.assertIn(fragment, exposed_fleet["detail"])

    def test_the_flag_needs_a_below_minimum_reading_an_idle_host_and_a_gap(self) -> None:
        base = dict(worst_version=self.below, worst_line=self.line, worst_mode="nic", coverage_complete=False)
        self.assertIs(
            security.virtio_net_result("unknown", mode="dpu", **base)["unassessedDpuHostRisk"], True
        )
        for label, override in {
            "reading is at the minimum": {"worst_version": self.fixed},
            "graded host is in DPU mode": {"worst_mode": "dpu"},
            "coverage is complete": {"coverage_complete": True},
        }.items():
            with self.subTest(case=label):
                self.assertIs(
                    security.virtio_net_result("unknown", mode="dpu", **{**base, **override})["unassessedDpuHostRisk"],
                    False,
                )


class VirtioNetCollectorBindingTests(unittest.TestCase):
    def setUp(self) -> None:
        lines = read_minimum("components.virtioNetBluefield.lines")
        fixed = [spec["fixed"] for spec in lines.values() if spec.get("fixed")]
        self.lowest = min(fixed, key=lambda value: security.numeric_version(value, parts=3))
        self.highest = max(fixed, key=lambda value: security.numeric_version(value, parts=3))

    def graded(self, **kwargs):
        base = dict(driver="unknown", nct="unknown", runc="unknown", connectx_firmware=[])
        return security.evaluate(**base, **kwargs)["virtioNetBluefield"]

    def test_unresolved_rollup_does_not_soften_a_proven_host_failure(self) -> None:
        record = self.graded(
            virtio_net="unknown", virtio_net_state="unknown",
            virtio_net_worst=_shift_patch(self.lowest, -1),
            virtio_net_worst_mode="dpu", virtio_net_worst_host="node-a",
        )
        self.assertEqual(record["status"], "fail")
        self.assertEqual(record["exposure"], "live")
        self.assertEqual(record["gradedHost"], "node-a")
        self.assertIs(record["coverageComplete"], False)

    def test_every_state_the_check_settles_counts_as_complete_coverage(self) -> None:
        cleared = self.graded(
            virtio_net="unknown", virtio_net_state="version",
            virtio_net_worst=self.highest, virtio_net_worst_mode="dpu",
        )
        self.assertIs(cleared["coverageComplete"], True)
        self.assertIs(cleared["everyBluefieldHostRead"], True)
        self.assertEqual(cleared["status"], "pass")
        self.assertNotIn("could not be", cleared["detail"])

        mixed = self.graded(
            virtio_net="unknown", virtio_net_state="not_running",
            virtio_net_worst=self.highest, virtio_net_worst_mode="dpu",
        )
        self.assertIs(mixed["coverageComplete"], True)
        self.assertIs(mixed["everyBluefieldHostRead"], False)
        self.assertEqual(mixed["status"], "unknown")
        self.assertIn(security.COVERAGE_GAP_CLEAN_CAVEAT, mixed["detail"])

        for state in ("unknown", "incomplete", None):
            with self.subTest(state=state, coverage="gapped"):
                record = self.graded(
                    virtio_net="unknown", virtio_net_state=state,
                    virtio_net_worst=self.highest, virtio_net_worst_mode="dpu",
                )
                self.assertIs(record["coverageComplete"], False)
                self.assertEqual(record["status"], "unknown")
                self.assertIn(security.COVERAGE_GAP_CLEAN_CAVEAT, record["detail"])

        absent = self.graded(virtio_net="not-installed", virtio_net_mode="absent", virtio_net_state="not_applicable")
        self.assertIs(absent["coverageComplete"], True)
        self.assertIs(absent["everyBluefieldHostRead"], False)
        self.assertEqual(absent["status"], "not_applicable")
        self.assertNotIn("could not be assessed", absent["detail"])
        self.assertNotIn(security.COVERAGE_GAP_CLEAN_CAVEAT, absent["detail"])

    def test_observed_readings_and_explicit_worst_precedence(self) -> None:
        below = _shift_patch(self.lowest, -1)
        from_list = self.graded(
            virtio_net="unknown", virtio_net_state="unknown",
            virtio_net_observed=[
                {"version": self.highest, "line": None, "mode": "dpu", "host": "node-a"},
                {"version": below, "line": None, "mode": "dpu", "host": "node-b"},
            ],
        )
        self.assertEqual(from_list["status"], "fail")
        self.assertEqual(from_list["gradedHost"], "node-b")

        empty_worst = self.graded(
            virtio_net="unknown", virtio_net_state="unknown",
            virtio_net_worst="", virtio_net_worst_mode="unknown", virtio_net_worst_host="",
            virtio_net_observed=[{"version": below, "line": None, "mode": "dpu", "host": "node-b"}],
        )
        self.assertEqual(empty_worst["status"], "fail")
        self.assertEqual(empty_worst["gradedHost"], "node-b")

        explicit = self.graded(
            virtio_net="unknown", virtio_net_state="unknown",
            virtio_net_worst=below, virtio_net_worst_mode="dpu", virtio_net_worst_host="node-a",
            virtio_net_observed=[{"version": below, "line": None, "mode": "nic", "host": "node-a"}],
        )
        self.assertEqual(explicit["status"], "fail")
        self.assertEqual(explicit["exposure"], "live")
        self.assertEqual(explicit["platformMode"], "dpu")

        self.assertEqual(security._parse_observed_json("{not json"), [])
        self.assertEqual(security._parse_observed_json(None), [])
        self.assertEqual(security._parse_observed_json('{"version": "25.10.1"}'), [])
        self.assertEqual(
            security._parse_observed_json('[{"version": "25.10.1"}, 7]'),
            [{"version": "25.10.1"}],
        )


class VirtioNetRollupReachesTheVerdictTests(unittest.TestCase):
    COLLECTOR_FLAGS = {
        "virtioNet": "--virtio-net",
        "virtioNetLine": "--virtio-net-line",
        "virtioNetMode": "--virtio-net-mode",
        "virtioNetSource": "--virtio-net-source",
        "virtioNetReason": "--virtio-net-reason",
        "state": "--virtio-net-state",
        "virtioNetWorstObserved": "--virtio-net-worst",
        "virtioNetWorstObservedLine": "--virtio-net-worst-line",
        "virtioNetWorstObservedMode": "--virtio-net-worst-mode",
        "virtioNetWorstObservedHost": "--virtio-net-worst-host",
        "virtioNetObservedJson": "--virtio-net-observed-json",
        "dpuIsolationJson": "--dpu-isolation-json",
        "snap4Json": "--snap4-json",
    }

    @classmethod
    def setUpClass(cls) -> None:
        cls.check = bashtest.load_python_script(
            AUDIT_SCRIPTS / "checks" / "fabric" / "virtio-net-check.py", "virtio_net_check"
        )
        cls.line = "LTS24"
        cls.patched = read_minimum(f"components.virtioNetBluefield.lines.{cls.line}.fixed")

    def host(self, **fields):
        record = {
            "host": "node", "scanComplete": True, "bluefield3Present": True,
            "version": None, "line": None, "versionSource": None, "mode": None,
            "rshimHostAccess": {}, **fields,
        }
        record["state"], record["reason"] = self.check.decide(record)
        return record

    def verdict(self, records):
        summary = self.check.summarize(records)
        collected = self.check.collector_summary({"virtio_net_bluefield": {"summary": summary}})
        args = ["--driver", "unknown", "--nct", "unknown", "--runc", "unknown"]
        for key, flag in self.COLLECTOR_FLAGS.items():
            value = collected.get(key)
            if value:
                args.extend([flag, str(value)])
        return summary, _run_cli(*args)["virtioNetBluefield"]

    def test_a_patched_peer_never_clears_a_host_whose_card_went_unread(self) -> None:
        summary, record = self.verdict([
            self.host(host="node-a", mode="dpu", version=self.patched, line=self.line, versionSource="virtnet-version"),
            self.host(host="node-b", mode="nic"),
        ])
        self.assertEqual(summary["state"], "not_running")
        self.assertEqual(record["gradedVersion"], self.patched)
        self.assertEqual(record["floorStatus"], "pass")
        self.assertIs(record["coverageComplete"], True)
        self.assertIs(record["everyBluefieldHostRead"], False)
        self.assertEqual(record["status"], "unknown")
        self.assertNotEqual(record["exposure"], "none")
        self.assertIn(security.COVERAGE_GAP_CLEAN_CAVEAT, record["detail"])

    def test_idle_below_minimum_card_beside_running_dpu_peer(self) -> None:
        summary, clean = self.verdict([
            self.host(host="node-a", mode="nic", version="24.10.17", line=self.line, versionSource="virtnet-version"),
            self.host(host="node-b", mode="dpu", version=self.patched, line=self.line, versionSource="virtnet-version"),
        ])
        self.assertIsNone(summary["worstObserved"])
        self.assertEqual(clean["exposure"], "none")
        self.assertEqual(clean["status"], "pass")
        self.assertEqual(clean["gradedHost"], "node-b")
        self.assertTrue(any(r["host"] == "node-a" and r["floorStatus"] == "fail" for r in clean["storedFirmwareFindings"]))

        _, unknown_dpu = self.verdict([
            self.host(host="node-a", mode="nic", version="24.10.17", line=self.line, versionSource="virtnet-version"),
            self.host(host="node-b", mode="dpu", version="25.10.4", versionSource="virtnet-version"),
        ])
        self.assertEqual(unknown_dpu["gradedHost"], "node-b")
        self.assertEqual(unknown_dpu["floorStatus"], "unknown")
        self.assertEqual(unknown_dpu["exposure"], "unknown")
        self.assertTrue(any(r["host"] == "node-a" and r["floorStatus"] == "fail" for r in unknown_dpu["storedFirmwareFindings"]))

        _, tied = self.verdict([
            self.host(host="node-a", mode="nic", version=self.patched, line=self.line, versionSource="virtnet-version"),
            self.host(host="node-b", mode="dpu", version=self.patched, line=self.line, versionSource="virtnet-version"),
        ])
        self.assertEqual(tied["status"], "pass")
        self.assertEqual(tied["gradedHost"], "node-b")
        self.assertNotIn("not currently running", tied["detail"])

    def test_mixed_and_lineless_fleet_grading(self) -> None:
        summary, failed_lineless = self.verdict([
            self.host(host="node-a", mode="dpu", version="23.10.30", versionSource="virtnet-version"),
            self.host(host="node-b", mode="dpu", version="24.10.17", versionSource="virtnet-version"),
        ])
        self.assertIsNone(summary["worstObserved"])
        self.assertEqual(failed_lineless["status"], "fail")
        self.assertEqual(failed_lineless["exposure"], "live")

        _, clean_lineless = self.verdict([
            self.host(host="node-a", mode="dpu", version="23.10.30", versionSource="virtnet-version"),
            self.host(host="node-b", mode="dpu", version="24.10.60", versionSource="virtnet-version"),
        ])
        self.assertEqual(clean_lineless["status"], "pass")
        self.assertEqual(clean_lineless["exposure"], "none")

        summary_live, live = self.verdict([
            self.host(host="node-a", mode="nic", version="24.10.17", line=self.line, versionSource="virtnet-version"),
            self.host(host="node-b", mode="dpu", version="24.10.40", line=self.line, versionSource="virtnet-version"),
        ])
        self.assertIsNone(summary_live["worstObserved"])
        self.assertEqual(live["status"], "fail")
        self.assertEqual(live["exposure"], "live")

    def test_complete_and_not_applicable_rollups(self) -> None:
        summary, cleared = self.verdict([
            self.host(host="node-a", mode="dpu", version=self.patched, line=self.line, versionSource="virtnet-version"),
            self.host(host="node-b", bluefield3Present=False),
        ])
        self.assertEqual(summary["state"], "version")
        self.assertIs(cleared["coverageComplete"], True)
        self.assertIs(cleared["everyBluefieldHostRead"], True)
        self.assertEqual(cleared["status"], "pass")
        self.assertNotIn(security.COVERAGE_GAP_CLEAN_CAVEAT, cleared["detail"])

        empty = self.check.summarize([
            self.host(host="node-a", bluefield3Present=False),
            self.host(host="node-b", bluefield3Present=False),
        ])
        self.assertEqual(empty["state"], "not_applicable")
        self.assertEqual(empty["observedControllers"], [])
        self.assertIsNone(empty["worstObserved"])

        reader = self.host(host="node-a", mode="dpu", version=self.patched, line=self.line, versionSource="virtnet-version")
        for label, peer in {
            "no bluefield": self.host(host="node-b", bluefield3Present=False),
            "nic mode": self.host(host="node-b", mode="nic"),
            "unreadable dpu": self.host(host="node-b", mode="dpu"),
            "scan failed": self.host(host="node-b", scanComplete=False, scanError="lspci is not installed"),
        }.items():
            with self.subTest(peer=label):
                rolled = self.check.summarize([reader, peer])
                self.assertNotEqual(rolled["state"], "not_applicable")
                self.assertEqual(len(rolled["observedControllers"]), 1)


class UnreadableVirtioVersionCorrelationTests(unittest.TestCase):
    HARDENED = {
        "scanComplete": True,
        "bluefield3Present": True,
        "rshimHostAccess": {"rshimRestricted": True, "rshimDeviceNode": False, "tmfifoNet0": False, "internalCpuRshim": "1"},
    }
    OPEN = {
        "scanComplete": True,
        "bluefield3Present": True,
        "rshimHostAccess": {"rshimRestricted": False, "rshimDeviceNode": True, "tmfifoNet0": False, "internalCpuRshim": "0"},
    }
    UNREADABLE_POSTURE = {"scanComplete": False, "scanError": "lspci is not installed"}

    @staticmethod
    def graded(isolation: dict) -> dict:
        return security.evaluate(
            driver="unknown", nct="unknown", runc="unknown", connectx_firmware=[],
            virtio_net="unknown", virtio_net_mode="dpu", dpu_isolation=isolation,
        )

    def test_dpu_posture_explains_unknown_without_changing_statuses(self) -> None:
        hardened_all = self.graded(self.HARDENED)
        exposed_all = self.graded(self.OPEN)
        hardened = hardened_all["virtioNetBluefield"]
        exposed = exposed_all["virtioNetBluefield"]

        self.assertEqual(hardened["version"], exposed["version"])
        self.assertEqual(hardened["status"], "unknown")
        self.assertEqual(exposed["status"], "unknown")
        self.assertEqual(hardened_all["dpuHostIsolation"]["status"], "pass")
        self.assertEqual(exposed_all["dpuHostIsolation"]["status"], "fail")
        self.assertEqual(hardened["versionUnavailableReason"], "dpu-hardened")
        self.assertEqual(exposed["versionUnavailableReason"], "not-observed")
        self.assertIn("correctly isolated", hardened["detail"])
        self.assertIn("attestation", hardened["detail"])
        self.assertNotIn("correctly isolated", exposed["detail"])

    def test_unverified_or_incomplete_posture_is_not_hardened(self) -> None:
        incomplete_closed = {
            **self.UNREADABLE_POSTURE,
            "rshimHostAccess": self.HARDENED["rshimHostAccess"],
        }
        for label, posture in (("unreadable", self.UNREADABLE_POSTURE), ("incomplete-closed", incomplete_closed)):
            with self.subTest(posture=label):
                record = self.graded(posture)
                virtio = record["virtioNetBluefield"]
                self.assertEqual(record["dpuHostIsolation"]["status"], "unknown")
                self.assertEqual(virtio["status"], "unknown")
                self.assertEqual(virtio["versionUnavailableReason"], "not-observed")
                self.assertNotIn("correctly isolated", virtio["detail"])

    def test_a_readable_version_carries_no_unavailable_reason(self) -> None:
        lines = read_minimum("components.virtioNetBluefield.lines")
        highest = max(
            (spec["fixed"] for spec in lines.values() if spec.get("fixed")),
            key=lambda value: security.numeric_version(value, parts=3),
        )
        record = security.evaluate(
            driver="unknown", nct="unknown", runc="unknown", connectx_firmware=[],
            virtio_net=highest, virtio_net_mode="dpu", virtio_net_state="version",
            dpu_isolation=self.HARDENED,
        )["virtioNetBluefield"]
        self.assertEqual(record["status"], "pass")
        self.assertIsNone(record["versionUnavailableReason"])
        self.assertNotIn("correctly isolated", record["detail"])


class DpuHostIsolationTests(unittest.TestCase):
    @staticmethod
    def evidence(**rshim) -> dict:
        base = {"rshimRestricted": True, "rshimDeviceNode": False, "tmfifoNet0": False, "internalCpuRshim": "1"}
        base.update(rshim)
        return {"scanComplete": True, "bluefield3Present": True, "rshimHostAccess": base}

    def test_restricted_rshim_and_host_side_exposure_paths(self) -> None:
        passed = security.dpu_host_isolation_verdict(self.evidence())
        self.assertEqual(passed.status, "pass")
        self.assertEqual(passed.advisory, read_minimum("components.virtioNetBluefield.advisory"))

        for label, override in {
            "rshim device node": {"rshimDeviceNode": True},
            "tmfifo interface": {"tmfifoNet0": True},
            "rshim enabled": {"rshimRestricted": False, "internalCpuRshim": "0"},
        }.items():
            with self.subTest(case=label):
                verdict = security.dpu_host_isolation_verdict(self.evidence(**override))
                self.assertEqual(verdict.status, "fail")
                for fragment in ("zero-trust", "mlxprivhost", "--disable_rshim"):
                    self.assertIn(fragment, verdict.detail)

        for mode in ("dpu", "unknown", None):
            with self.subTest(mode=mode):
                ev = {**self.evidence(rshimRestricted=False, internalCpuRshim="0"), "platformMode": mode}
                verdict = security.dpu_host_isolation_verdict(ev)
                self.assertEqual(verdict.status, "fail")
                self.assertIn("mlxprivhost", verdict.detail)

    def test_nic_mode_rshim_failures_prescribe_nic_mode_remediation(self) -> None:
        ev = {**self.evidence(rshimRestricted=False, internalCpuRshim="0"), "platformMode": "nic"}
        verdict = security.dpu_host_isolation_verdict(ev)
        self.assertEqual(verdict.status, "fail")
        for fragment in (
            "INTERNAL_CPU_RSHIM=1", "power cycle", "does not support the zero-trust",
            "can set it back", "re-image the card", "off the BlueField",
        ):
            self.assertIn(fragment, verdict.detail)
        self.assertNotIn("--disable_rshim", verdict.detail)
        result = security.dpu_host_isolation_result(ev)
        self.assertEqual(result["remediation"], security.NIC_MODE_RSHIM_REMEDIATION)
        self.assertEqual(result["platformMode"], "nic")

        open_dev = security.dpu_host_isolation_verdict(
            {**self.evidence(rshimRestricted=False, rshimDeviceNode=True), "platformMode": "nic"}
        )
        self.assertEqual(open_dev.status, "fail")
        self.assertIn("INTERNAL_CPU_RSHIM=1", open_dev.detail)
        self.assertNotIn("--disable_rshim", open_dev.detail)

        with_unassessed = security.dpu_host_isolation_verdict({**ev, "unassessedHosts": ["worker-9"]})
        self.assertEqual(with_unassessed.status, "fail")
        self.assertIn("worker-9", with_unassessed.detail)

    def test_missing_pci_scan_preserves_proven_rshim_and_otherwise_stays_unknown(self) -> None:
        for label, paths in (
            ("device node", {"rshimDeviceNode": True, "tmfifoNet0": False}),
            ("tmfifo interface", {"rshimDeviceNode": False, "tmfifoNet0": True}),
        ):
            with self.subTest(case=label):
                verdict = security.dpu_host_isolation_verdict({
                    "scanComplete": False, "bluefield3Present": None,
                    "scanError": "lspci not found", "rshimHostAccess": paths,
                })
                self.assertEqual(verdict.status, "fail")
                for fragment in ("mlxprivhost", "did not complete", "already stands"):
                    self.assertIn(fragment, verdict.detail)

        unknown_cases = {
            "no evidence": None,
            "scan failed": {"scanComplete": False, "scanError": "lspci is not installed"},
            "presence unknown": {"scanComplete": True, "bluefield3Present": None},
            "missing scan no path": {
                "scanComplete": False, "bluefield3Present": None, "scanError": "lspci not found",
                "rshimHostAccess": {"rshimDeviceNode": False, "tmfifoNet0": False},
            },
            "missing scan with mlxconfig": {
                "scanComplete": False, "bluefield3Present": None, "scanError": "lspci not found",
                "rshimHostAccess": {"rshimRestricted": False, "rshimDeviceNode": False, "tmfifoNet0": False, "internalCpuRshim": "0"},
            },
        }
        for label, evidence in unknown_cases.items():
            with self.subTest(case=label):
                self.assertEqual(security.dpu_host_isolation_verdict(evidence).status, "unknown")

        self.assertEqual(
            security.dpu_host_isolation_verdict({"scanComplete": True, "bluefield3Present": False}).status,
            "not_applicable",
        )
        rootless = security.dpu_host_isolation_verdict({
            "scanComplete": True, "bluefield3Present": True,
            "modeError": "mlxconfig failed: permission denied",
            "rshimHostAccess": {"rshimRestricted": None, "rshimDeviceNode": False, "tmfifoNet0": False, "internalCpuRshim": "unknown"},
        })
        self.assertEqual(rootless.status, "unknown")
        self.assertIn("permission denied", rootless.detail)

    def test_unassessed_hosts_caveat_and_result_record_fields(self) -> None:
        base = security.dpu_host_isolation_verdict(self.evidence(rshimDeviceNode=True))
        gapped = security.dpu_host_isolation_verdict(
            {**self.evidence(rshimDeviceNode=True), "unassessedHosts": ["node-b"]}
        )
        self.assertEqual(gapped.status, "fail")
        self.assertEqual(base.minimum, gapped.minimum)
        for fragment in (
            "does not prove usable RShim access or DPU login",
            "confirmed on at least one host",
            "could not be assessed",
            "node-b",
        ):
            self.assertIn(fragment, gapped.detail)

        for label, evidence in {
            "empty list": {**self.evidence(rshimDeviceNode=True), "unassessedHosts": []},
            "blank names": {**self.evidence(rshimDeviceNode=True), "unassessedHosts": ["", "   "]},
        }.items():
            with self.subTest(case=label):
                self.assertEqual(security.dpu_host_isolation_verdict(evidence).detail, base.detail)

        rootless = {
            "scanComplete": True, "bluefield3Present": True,
            "modeError": "mlxconfig failed: permission denied",
            "rshimHostAccess": {"rshimRestricted": None, "rshimDeviceNode": False, "tmfifoNet0": False, "internalCpuRshim": "unknown"},
        }
        for label, ev in (("pass", self.evidence()), ("unknown", rootless)):
            with self.subTest(caveat=label):
                covered = security.dpu_host_isolation_verdict(ev)
                with_gap = security.dpu_host_isolation_verdict({**ev, "unassessedHosts": ["node-b"]})
                self.assertEqual(covered.status, with_gap.status)
                self.assertEqual(covered.detail, with_gap.detail)

        rec = security.dpu_host_isolation_result(
            {**self.evidence(rshimDeviceNode=True), "unassessedHosts": ["node-c", "node-b"]}
        )
        self.assertEqual(rec["status"], "fail")
        self.assertIs(rec["rshimDeviceNode"], True)
        self.assertIs(rec["rshimRestricted"], True)
        self.assertEqual(rec["internalCpuRshim"], "1")
        self.assertIn("--disable_port_owner", rec["remediation"])
        self.assertEqual(rec["unassessedHosts"], ["node-c", "node-b"])
        self.assertEqual(security.dpu_host_isolation_result(self.evidence())["unassessedHosts"], [])


class EvaluateTests(unittest.TestCase):
    def test_evaluate_presence_and_amd_vendor_defaults(self) -> None:
        missing = security.evaluate(
            driver=newest_driver_minimum(), nct="not-installed", runc="not-installed",
            docker="not-installed", connectx_firmware=[],
        )
        self.assertEqual(missing["nvidiaContainerToolkit"]["status"], "not_applicable")
        self.assertEqual(missing["docker"]["status"], "not_applicable")
        self.assertEqual(missing["runc"]["status"], "not_applicable")

        hidden = security.evaluate(
            driver=newest_driver_minimum(), nct="unknown", runc="unknown", connectx_firmware=[]
        )
        self.assertEqual(hidden["nvidiaDriver"]["status"], "pass")
        self.assertEqual(hidden["nvidiaContainerToolkit"]["status"], "unknown")
        self.assertEqual(hidden["runc"]["status"], "unknown")
        self.assertEqual(hidden["connectxFirmware"]["status"], "unknown")

        amd = security.evaluate(
            driver="6.16.13", nct="unknown",
            runc=sorted(read_minimum("components.runc.ladder").values())[-1],
            connectx_firmware=[], gpu_vendor="amd",
        )
        for key in ("nvidiaDriver", "nvidiaContainerToolkit", "dcgm", "dcgmExporter"):
            self.assertEqual(amd[key]["status"], "not_applicable")
        self.assertEqual(amd["runc"]["status"], "pass")

    def test_containerd_is_graded_via_evaluate_and_cli(self) -> None:
        newest = sorted(
            read_minimum("components.containerd.ladder").values(),
            key=lambda value: security.numeric_version(value, parts=3),
        )[-1]
        for expected, arguments in {
            "unknown": {},
            "not_applicable": {"containerd": "not-installed"},
            "pass": {"containerd": f"containerd://{newest}"},
            "fail": {"containerd": "1.0.0"},
        }.items():
            with self.subTest(expected=expected):
                result = security.evaluate(
                    driver="unknown", nct="unknown", runc="unknown", connectx_firmware=[], **arguments
                )
                self.assertEqual(result["containerd"]["status"], expected)

        cli_out = _run_cli("--driver", "unknown", "--nct", "unknown", "--runc", "unknown", "--containerd", "not-installed")
        self.assertEqual(cli_out["containerd"]["status"], "not_applicable")

    def test_evaluate_virtio_and_dpu_isolation_wiring(self) -> None:
        base = dict(driver="unknown", nct="unknown", runc="unknown", connectx_firmware=[])
        baseline = security.evaluate(**base)
        self.assertEqual(baseline["virtioNetBluefield"]["status"], "unknown")
        self.assertEqual(baseline["dpuHostIsolation"]["status"], "unknown")

        lines = read_minimum("components.virtioNetBluefield.lines")
        line, spec = next(iter(sorted(lines.items())))
        graded = security.evaluate(**base, virtio_net=spec["fixed"], virtio_net_line=line, virtio_net_state="version")
        self.assertEqual(graded["virtioNetBluefield"]["status"], "pass")
        self.assertEqual(graded["virtioNetBluefield"]["minimum"], spec["fixed"])

        unstated = security.evaluate(**base, virtio_net=spec["fixed"], virtio_net_line=line)
        self.assertEqual(unstated["virtioNetBluefield"]["status"], "unknown")

        lowest = min((s["fixed"] for s in lines.values() if s.get("fixed")), key=lambda v: security.numeric_version(v, parts=3))
        nic = security.evaluate(**base, virtio_net=_shift_patch(lowest, -1), virtio_net_mode="nic")
        self.assertEqual(nic["virtioNetBluefield"]["exposure"], "latent")
        self.assertEqual(nic["virtioNetBluefield"]["platformMode"], "nic")

        iso = security.evaluate(**base, dpu_isolation={
            "scanComplete": True, "bluefield3Present": True,
            "rshimHostAccess": {"rshimRestricted": False, "rshimDeviceNode": True, "tmfifoNet0": False, "internalCpuRshim": "0"},
        })
        self.assertEqual(iso["dpuHostIsolation"]["status"], "fail")
        self.assertIs(iso["dpuHostIsolation"]["rshimDeviceNode"], True)

    def test_evaluate_dcgm_and_floors_metadata(self) -> None:
        base = dict(driver="unknown", nct="unknown", runc="unknown", connectx_firmware=[])
        baseline = security.evaluate(**base)
        self.assertEqual(baseline["dcgm"]["status"], "unknown")
        self.assertEqual(baseline["dcgmExporter"]["status"], "unknown")

        dcgm_min = read_minimum("components.dcgm.minimum")
        exp_min = read_minimum("components.dcgmExporter.minimum")
        graded = security.evaluate(**base, dcgm=dcgm_min, dcgm_exporter=exp_min)
        self.assertEqual(graded["dcgm"]["status"], "pass")
        self.assertEqual(graded["dcgmExporter"]["status"], "pass")
        self.assertEqual(graded["dcgm"]["minimum"], dcgm_min)
        self.assertEqual(graded["dcgmExporter"]["minimum"], exp_min)

        metadata = baseline["floorsMetadata"]
        self.assertEqual(metadata["schemaVersion"], minimums.load()["schemaVersion"])
        self.assertEqual(metadata["generated"], minimums.load()["generated"])
        self.assertEqual(metadata["maxAgeDays"], minimums.max_age_days())
        self.assertIn("stale", metadata)
        self.assertEqual(metadata["sources"]["nvidiaDriver"], read_minimum("components.nvidiaDriver.source"))


class MissingMinimumTableTests(unittest.TestCase):
    def test_every_check_reports_unknown_and_names_the_missing_table(self) -> None:
        with unreadable_minimum_table():
            result = security.evaluate(
                driver="580.159.03", nct="1.19.1", runc="1.4.3", containerd="2.2.10",
                docker="29.4.3", cuda="13.1", connectx_firmware=["mlx5_0=40.46.3008"],
                connectx_inventory_complete=True, virtio_net="25.10.6", virtio_net_line="GA",
                dcgm="4.5.3", dcgm_exporter="4.8.2",
            )
            vulnerable_nct = security.nvidia_container_toolkit_verdict("1.0.0")
        for component in (
            "nvidiaDriver", "nvidiaContainerToolkit", "cudaToolkit", "docker", "runc",
            "containerd", "connectxFirmware", "virtioNetBluefield", "dcgm", "dcgmExporter",
        ):
            with self.subTest(component=component):
                self.assertEqual(result[component]["status"], "unknown")
        self.assertEqual(vulnerable_nct.status, "unknown")
        self.assertIn("minimum-versions.json", result["nvidiaDriver"]["detail"])
        self.assertIn("minimum-versions.json", result["containerd"]["detail"])
        self.assertIn("minimum-versions.json", result["floorsMetadata"]["error"])


class GpuAbsentDriverPolicyTests(unittest.TestCase):
    def evaluate_driver(self, **kwargs) -> dict:
        base = dict(driver="unknown", nct="unknown", runc="unknown", connectx_firmware=[])
        base.update(kwargs)
        return security.evaluate(**base)["nvidiaDriver"]

    def test_nvidia_gpu_absence_rules(self) -> None:
        absent = self.evaluate_driver(nvidia_gpu_present=False)
        self.assertEqual(absent["status"], "not_applicable")
        self.assertEqual(absent["version"], "not-present")
        self.assertIn("No NVIDIA GPU is present", absent["detail"])

        # Direct version evidence outranks an absence claim.
        present = self.evaluate_driver(driver="580.126.09", nvidia_gpu_present=False)
        self.assertEqual(present["status"], "fail")
        self.assertEqual(present["version"], "580.126.09")

        self.assertEqual(self.evaluate_driver(nvidia_gpu_present=None)["status"], "unknown")

    def test_cli_nvidia_gpu_absent_flag(self) -> None:
        self.assertEqual(_run_cli("--nvidia-gpu-absent")["nvidiaDriver"]["status"], "not_applicable")
        self.assertEqual(_run_cli()["nvidiaDriver"]["status"], "unknown")
