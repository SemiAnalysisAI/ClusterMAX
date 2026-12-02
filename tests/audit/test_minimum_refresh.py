"""Offline generator tests use frozen feeds, never the daily-refreshed live table."""

from __future__ import annotations

import copy
import io
import json
import os
import re
import subprocess
import tempfile
import sys
import threading
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

from cmax import minimum_refresh as fr

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "minimum_refresh"

GENERATED = "2026-07-30T00:00:00Z"


def fixture(name: str) -> dict:
    return json.loads((FIXTURES / name).read_text())


def baseline() -> dict:
    """Return an isolated copy of the frozen fixture baseline."""
    return json.loads(_BASELINE_JSON)


def write_baseline(directory) -> Path:
    path = Path(directory) / "minimum-versions.json"
    path.write_text(_BASELINE_JSON)
    return path


def affects(vuln: dict, version: str) -> bool:
    target = fr.version_key(version)
    for entry in vuln.get("affected", []):
        for rng in entry.get("ranges", []):
            introduced = None
            for event in rng.get("events", []):
                if "introduced" in event:
                    introduced = event["introduced"]
                elif "fixed" in event and introduced is not None:
                    low = fr.version_key(introduced)
                    if low <= target < fr.version_key(event["fixed"]):
                        return True
                    introduced = None
    return False


class StubFetcher(fr.Fetcher):
    def __init__(self, *, toolkit: str = "nvidia-container-toolkit-5850.json") -> None:
        self.calls: list[str] = []
        self.post_bodies: list[dict] = []
        self.json_by_url: dict[str, object] = {
            fr.NVIDIA_CSAF_TREE: fixture("nvidia-csaf-tree.json"),
            fr.bulletin_url(2026, 5821): fixture("nvidia-driver-5821.json"),
            fr.bulletin_url(2026, 5747): fixture("nvidia-driver-5747.json"),
            fr.bulletin_url(2026, 5861): fixture("nvidia-driver-5861.json"),
            fr.bulletin_url(2026, 9999): fixture("nvidia-driver-lexical-trap.json"),
            fr.bulletin_url(2026, 5699): fixture("nvidia-connectx-5699.json"),
            fr.bulletin_url(2026, 5744): fixture("nvidia-snap4-5744.json"),
            fr.bulletin_url(2026, 5847): fixture("nvidia-connectx-5847.json"),
            fr.bulletin_url(2026, 5755): fixture("nvidia-cuda-5755.json"),
            fr.bulletin_url(2026, 5850): fixture(toolkit),
            fr.bulletin_url(2026, 5815): fixture("nvidia-virtio-net-5815.json"),
            fr.bulletin_url(2026, 5857): fixture("nvidia-dcgm-5857.json"),
            fr.GITHUB_CONTENTS.format(year=2026): fixture("github-contents-2026.json"),
        }
        for bulletin in (5821, 5747, 5861):
            driver = self.json_by_url[fr.bulletin_url(2026, bulletin)]
            for version, release in driver.get("_releases", {}).items():
                self.json_by_url[
                    fr.github_release_url(fr.NVIDIA_DRIVER_RELEASE_REPO, version)
                ] = release
        toolkit_doc = self.json_by_url[fr.bulletin_url(2026, 5850)]
        if toolkit_doc.get("_release"):
            self.json_by_url[
                fr.github_release_url(
                    fr.NVIDIA_CONTAINER_TOOLKIT_RELEASE_REPO, "v1.19.1"
                )
            ] = toolkit_doc["_release"]
        dcgm_doc = self.json_by_url[fr.bulletin_url(2026, 5857)]
        self.json_by_url[
            fr.github_release_url(fr.DCGM_EXPORTER_RELEASE_REPO, "4.5.3-4.8.2")
        ] = dcgm_doc["_release"]
        ubuntu_fixture = fixture("ubuntu-security-api.json")
        ubuntu = ubuntu_fixture["responses"]
        for spec in fr.UBUNTU_PACKAGES:
            cve = spec["cve"]
            if cve not in ubuntu:
                raise AssertionError(
                    f"ubuntu-security-api.json has no response for {cve}, which "
                    f"UBUNTU_PACKAGES asks the generator to fetch"
                )
            self.json_by_url[f"{fr.UBUNTU_CVE_URL}{cve}.json"] = ubuntu[cve]
        # The USN database, in the shape Fetcher.ubuntu_usns returns.
        self.usns: dict[str, dict] = {}
        for notice in [
            *fixture("ubuntu-notices-linux.json")["notices"],
            *fixture("ubuntu-notices-qemu.json")["notices"],
            *ubuntu_fixture["notices"].values(),
        ]:
            self.usns.setdefault(notice["id"], {"cves": []}).update(
                {key: value for key, value in notice.items() if key != "cves"}
            )
            self.usns[notice["id"]]["cves"] += notice.get("cves", [])
        # The database lists only USNs and, per release, source packages.
        self.usns = {key: value for key, value in self.usns.items() if key.startswith("USN-")}
        for notice in self.usns.values():
            for entries in notice["release_packages"].values():
                entries[:] = [entry for entry in entries if entry.get("is_source")]
        # The API supplies pending fixes that OSV cannot represent.
        ubuntu_osv = fixture("ubuntu-osv.json")
        for spec in fr.UBUNTU_PACKAGES:
            cve = spec["cve"]
            if cve not in ubuntu_osv["cves"]:
                raise AssertionError(
                    f"ubuntu-osv.json has no record for {cve}, which "
                    f"UBUNTU_PACKAGES asks the generator to fetch"
                )
            self.json_by_url[fr.ubuntu_osv_urls(cve)[0]] = ubuntu_osv["cves"][cve]
        for notice_id, notice in ubuntu_osv["notices"].items():
            self.json_by_url[f"{fr.UBUNTU_OSV_VULN_URL}{notice_id}"] = notice
        # The Ubuntu CVE tracker repository lists one CVE from before the
        # discovery floor unless a test adds files. None makes the read fail.
        self.tracker_files: dict[str, str] | None = {
            "retired/CVE-2020-0001": (
                "Candidate: CVE-2020-0001\nPublicDate: 2020-01-01\n"
                "Priority: high\nnoble_linux: released (6.8.0-1.1)\n"
            ),
        }
        self.osv = fixture("osv-runc.json")
        for version, release in self.osv.get("_releases", {}).items():
            self.json_by_url[
                fr.github_release_url(fr.RUNC_RELEASE_REPO, f"v{version}")
            ] = release
        self.osv_containerd = fixture("osv-containerd.json")
        for version, release in self.osv_containerd.get("_releases", {}).items():
            self.json_by_url[
                fr.github_release_url(fr.CONTAINERD_RELEASE_REPO, f"v{version}")
            ] = release
        self.md_heads = fixture("nvidia-bulletin-md-heads.json")
        self.changelog_heads: dict[str, str] = {}
        for spec in fr.LINUX_KERNEL_CVE_SPECS:
            record = fixture(f"linux-cna-{spec['cve'].lower()}.json")
            self.json_by_url[fr.linux_cna_record_url(spec["cve"])] = record
            for version, head in record["_changelogHeads"].items():
                url = fr.KERNEL_CHANGELOG.format(major=version.split(".")[0], version=version)
                self.changelog_heads[url] = head
        self.json_by_url[fr.DOCKER_DOCS_CONTENTS] = fixture(
            "docker-docs-release-notes-listing.json"
        )
        self.text_by_url: dict[str, str] = {
            fr.NVHPC_RELEASES_PAGE: (
                FIXTURES / "nvhpc-releases.html"
            ).read_text(),
            fr.docker_release_notes_url(29): (
                FIXTURES / "docker-release-notes-29.txt"
            ).read_text(),
            fr.AMD_SECURITY_INDEX: (
                FIXTURES / "amd-product-security-index.html"
            ).read_text(),
        }
        for sb_id in (
            "amd-sb-6018",
            "amd-sb-6024",
            "amd-sb-6027",
            "amd-sb-6033",
            "amd-sb-6034",
        ):
            self.text_by_url[fr.amd_bulletin_page(sb_id)] = (
                FIXTURES / f"{sb_id}.html"
            ).read_text()
        amd_non_instinct = (FIXTURES / "amd-non-instinct.html").read_text()
        for sb_id in (
            "amd-sb-6025",
            "amd-sb-6026",
            "amd-sb-6031",
            "amd-sb-6032",
        ):
            self.text_by_url[fr.amd_bulletin_page(sb_id)] = amd_non_instinct

    def get_json(self, url: str):
        self.calls.append(url)
        if url not in self.json_by_url:
            raise fr.MinimumRefreshError(f"cannot read {url}: no fixture")
        return copy.deepcopy(self.json_by_url[url])

    def ubuntu_usns(self) -> dict[str, dict]:
        self.calls.append(fr.UBUNTU_USN_DB_URL)
        return self.usns

    def get_optional_json(self, url: str):
        self.calls.append(url)
        value = self.json_by_url.get(url)
        return copy.deepcopy(value) if value is not None else None

    def read_git_files(self, url: str, paths) -> dict[str, str]:
        self.calls.append(f"git:{url}")
        if self.tracker_files is None or url != fr.UBUNTU_CVE_TRACKER_GIT:
            raise fr.MinimumRefreshError(f"cannot read {url}: git clone exited 128")
        return {path: self.tracker_files[path] for path in paths if path in self.tracker_files}

    def grep_git_files(self, url: str, pattern: str, paths) -> dict[str, str]:
        self.calls.append(f"git:{url}")
        if self.tracker_files is None or url != fr.UBUNTU_CVE_TRACKER_GIT:
            raise fr.MinimumRefreshError(f"cannot read {url}: git clone exited 128")
        regex = re.compile(pattern.replace("[[:space:]]", r"\s"), re.M)
        return {
            path: text for path, text in self.tracker_files.items()
            if path.split("/", 1)[0] in paths and regex.search(text)
        }

    def post_json(self, url: str, body: dict):
        self.calls.append(url)
        self.post_bodies.append(copy.deepcopy(body))
        if url != fr.OSV_QUERY_URL:
            raise fr.MinimumRefreshError(f"cannot query {url}: no fixture")
        package = (body.get("package") or {}).get("name")
        if package in fr.CONTAINERD_PACKAGES:
            # Like OSV, return only the advisories that affect the queried module.
            vulns = [
                vuln
                for vuln in copy.deepcopy(self.osv_containerd).get("vulns", [])
                if any(
                    entry["package"]["name"] == package for entry in vuln["affected"]
                )
            ]
        else:
            vulns = copy.deepcopy(self.osv).get("vulns", [])
        version = body.get("version")
        if version:
            # Version-scoped OSV queries omit advisories for other releases.
            vulns = [vuln for vuln in vulns if affects(vuln, version)]
        return {"vulns": vulns}

    def get_text_head(self, url: str, max_bytes: int = 1200) -> str | None:
        self.calls.append(url)
        if url in self.changelog_heads:
            return self.changelog_heads[url][:max_bytes]
        for a_id, text in self.md_heads.items():
            if url.endswith(f"/{a_id}/{a_id}.md"):
                return text[:max_bytes]
        return None

    def get_text(self, url: str) -> str:
        self.calls.append(url)
        if url not in self.text_by_url:
            raise fr.MinimumRefreshError(f"cannot read {url}: no fixture")
        return self.text_by_url[url]


# Build before tests patch source fixtures to avoid an order-dependent baseline.
_BASELINE_JSON = fr.serialize(
    fr.build_minimums(generated=GENERATED, existing={}, fetch=StubFetcher())
)


def arch_kids(doc: dict, arch_name: str) -> list[dict]:
    for arch, kids in fr.csaf_arch_branches(doc):
        if arch == arch_name:
            return kids
    raise AssertionError(f"no architecture branch named {arch_name!r}")


class ExtractorTest(unittest.TestCase):
    def setUp(self) -> None:
        self.stub = StubFetcher()

    def test_driver_branches_take_the_highest_version_across_bulletins(self) -> None:
        block = fr.nvidia_driver_minimums(fetch=self.stub)
        self.assertEqual(
            block["branches"],
            {
                "580": "580.178.04",
                "595": "595.91.07",
                "610": "610.57.04",
                "615": "615.71.09",
            },
        )

    def test_a_branch_a_newer_bulletin_skips_has_no_minimum(self) -> None:
        # 5821 lists R595 / R580 / R535 and skips R570 and R590 from 5747.
        # 5861 lists R580 to R615 and skips R535. A skipped branch has no fix.
        block = fr.nvidia_driver_minimums(fetch=self.stub)
        self.assertEqual(block["retiredBranches"], {"535": 5861, "570": 5821, "590": 5821})
        pair = fr.nvidia_driver_minimums(
            refs=[{"year": 2026, "aId": 5747}, {"year": 2026, "aId": 5821}], fetch=self.stub
        )
        self.assertEqual(sorted(pair["branches"]), ["535", "580", "595"])
        self.assertEqual(pair["retiredBranches"], {"570": 5821, "590": 5821})

    def test_forgeptr_leaves_the_earlier_5861_branches_without_a_fix(self) -> None:
        block = fr.nvidia_driver_minimums(fetch=self.stub)
        forgeptr = {"cve": "CVE-2026-47501", "upgradeTo": "615", "source": "https://stealthium.io/blog/forgeptr"}
        self.assertEqual(block["unfixedBranches"], {b: forgeptr for b in ("580", "595", "610")})
        pair = fr.nvidia_driver_minimums(
            refs=[{"year": 2026, "aId": 5747}, {"year": 2026, "aId": 5821}], fetch=self.stub
        )
        self.assertEqual(pair["unfixedBranches"], {})

    def test_driver_merge_does_not_depend_on_bulletin_order(self) -> None:
        newest_first = fr.nvidia_driver_minimums(
            refs=[{"year": 2026, "aId": 5821}, {"year": 2026, "aId": 5747}],
            fetch=self.stub,
        )
        oldest_first = fr.nvidia_driver_minimums(
            refs=[{"year": 2026, "aId": 5747}, {"year": 2026, "aId": 5821}],
            fetch=self.stub,
        )
        self.assertEqual(newest_first["branches"], oldest_first["branches"])
        self.assertEqual(newest_first["branchSources"], oldest_first["branchSources"])
        self.assertEqual(
            newest_first["floorAvailability"], oldest_first["floorAvailability"]
        )
        self.assertEqual(newest_first["sources"], oldest_first["sources"])

    def test_the_merge_compares_branch_versions_numerically(self) -> None:
        for refs in (
            [{"year": 2026, "aId": 5821}, {"year": 2026, "aId": 9999}],
            [{"year": 2026, "aId": 9999}, {"year": 2026, "aId": 5821}],
        ):
            with self.subTest(order=[ref["aId"] for ref in refs]):
                block = fr.nvidia_driver_minimums(refs=refs, fetch=self.stub)
                self.assertEqual(block["branches"]["580"], "580.159.03")
                self.assertEqual(block["branchSources"]["580"], 5821)

    def test_driver_records_which_bulletin_produced_each_branch(self) -> None:
        block = fr.nvidia_driver_minimums(fetch=self.stub)
        self.assertEqual(
            block["branchSources"],
            {
                "580": 5861,
                "595": 5861,
                "610": 5861,
                "615": 5861,
            },
        )
        self.assertEqual([item["aId"] for item in block["sources"]], [5747, 5821, 5861])
        self.assertEqual(block["source"]["aId"], 5861)

    def test_connectx_trains_come_from_the_bulletin(self) -> None:
        block = fr.connectx_minimums(fetch=self.stub)
        self.assertEqual(
            [str(train) for train in block["trains"]],
            ["28", "32", "35", "39", "43", "46"],
        )
        self.assertEqual(block["trains"]["35"], 8002)
        self.assertEqual([item["aId"] for item in block["sources"]], [5699])
        self.assertTrue(
            all(
                item["status"] == "confirmed"
                for item in block["floorAvailability"].values()
            )
        )

    def test_multiple_connectx_bulletins_keep_the_highest_matching_ga_floor(self) -> None:
        older = fixture("nvidia-connectx-5699.json")
        newer = copy.deepcopy(older)
        baseline_ranges = fr.connectx_minimums(
            documents=[({"year": 2026, "aId": 5699}, older)], fetch=self.stub
        )["gaRanges"]
        selected = baseline_ranges[0]
        for architecture, products in fr.csaf_arch_branches(newer):
            if architecture != selected["architectures"]:
                continue
            for product in products:
                if (
                    product["name"] == selected["product"]
                    and product["product"]["name"].endswith(" or newer")
                ):
                    product["product"]["name"] = "99.9999 or newer"
        combined = fr.connectx_minimums(
            documents=[
                ({"year": 2026, "aId": 5700}, newer),
                ({"year": 2026, "aId": 5699}, older),
            ],
            fetch=self.stub,
        )["gaRanges"]
        expected = copy.deepcopy(baseline_ranges)
        expected[0]["minimum"] = "99.9999"
        self.assertEqual(combined, expected)

    def test_network_bulletin_for_legacy_products_is_not_applied(self) -> None:
        doc = fixture("nvidia-connectx-5847.json")
        self.assertEqual(fr.connectx_trains_in(doc), {})

    def test_a_truncated_nvidia_tree_fails_closed(self) -> None:
        self.stub.json_by_url[fr.NVIDIA_CSAF_TREE]["truncated"] = True
        with self.assertRaisesRegex(fr.MinimumRefreshError, "truncated"):
            fr.nvidia_csaf_documents(fetch=self.stub)

    def test_an_unreadable_enumerated_csaf_document_fails_closed(self) -> None:
        del self.stub.json_by_url[fr.bulletin_url(2026, 5861)]
        with self.assertRaisesRegex(fr.MinimumRefreshError, "5861"):
            fr.nvidia_csaf_documents(fetch=self.stub)

    def test_cuda_toolkit_minimum_and_cves(self) -> None:
        block = fr.simple_product_minimum(2026, 5755, fetch=self.stub)
        self.assertEqual(block["minimum"], "13.1")
        self.assertEqual(block["fixAvailability"]["status"], "confirmed")

    def test_container_toolkit_picks_its_own_product(self) -> None:
        block = fr.simple_product_minimum(
            2026, 5850, product="NVIDIA Container Toolkit", fetch=self.stub
        )
        self.assertEqual(block["minimum"], "1.19.1")
        self.assertEqual(block["cves"], ["CVE-2026-24260"])
        self.assertEqual(
            block["fixAvailability"]["available"], "2026-05-21T23:32:36Z"
        )

    def test_catalog_routes_every_graded_nvidia_product_without_an_id_allowlist(
        self,
    ) -> None:
        documents = fr.nvidia_csaf_documents(fetch=self.stub)
        simple = fr.nvidia_simple_product_minimums(documents, fetch=self.stub)
        dcgm = fr.nvidia_dcgm_minimums(documents, fetch=self.stub)
        virtio = fr.nvidia_virtio_net_minimums(documents)
        self.assertEqual(simple["cudaToolkit"]["source"]["aId"], 5755)
        self.assertEqual(simple["nvidiaContainerToolkit"]["source"]["aId"], 5850)
        self.assertEqual(dcgm["dcgm"]["source"]["aId"], 5857)
        self.assertEqual(dcgm["dcgmExporter"]["source"]["aId"], 5857)
        self.assertEqual(virtio["source"]["aId"], 5815)

    def test_aistore_minimum_joins_both_product_names(self) -> None:
        # 5889 names the product "NVIDIA AIStore framework" and fixes 5.0.
        # 5928 names it "NVIDIA AIStore" and fixes 5.1.
        documents = [
            ({"year": 2026, "aId": 5889}, fixture("nvidia-aistore-5889.json")),
            ({"year": 2026, "aId": 5928}, fixture("nvidia-aistore-5928.json")),
        ]
        blocks = fr.nvidia_simple_product_minimums(documents, fetch=self.stub)
        aistore = blocks["aistore"]
        self.assertEqual(aistore["minimum"], "5.1")
        self.assertEqual(aistore["source"]["aId"], 5928)
        self.assertEqual([item["aId"] for item in aistore["sources"]], [5889, 5928])
        self.assertIn("CVE-2026-65162", aistore["cves"])
        self.assertIn("CVE-2026-100986", aistore["cves"])
        only_october = fr.nvidia_simple_product_minimums(documents[:1], fetch=self.stub)
        self.assertEqual(only_october["aistore"]["minimum"], "5.0")
        self.assertNotIn("aistore", fr.nvidia_simple_product_minimums([], fetch=self.stub))

    def test_new_cuda_bulletin_raises_the_floor_without_a_code_change(self) -> None:
        original = copy.deepcopy(self.stub.json_by_url[fr.bulletin_url(2026, 5755)])
        newer = copy.deepcopy(original)
        for _arch, kids in fr.csaf_arch_branches(newer):
            for kid in kids:
                kid["product"]["name"] = kid["product"]["name"].replace("13.1", "13.2")
        blocks = fr.nvidia_simple_product_minimums(
            [
                ({"year": 2026, "aId": 5755}, original),
                ({"year": 2026, "aId": 5904}, newer),
            ],
            fetch=self.stub,
        )
        self.assertEqual(blocks["cudaToolkit"]["minimum"], "13.2")
        self.assertEqual(blocks["cudaToolkit"]["source"]["aId"], 5904)
        self.assertEqual(
            [item["aId"] for item in blocks["cudaToolkit"]["sources"]],
            [5755, 5904],
        )

    def test_unbranded_cuda_update_bulletin_resolves_to_its_nvcc_version(self) -> None:
        # 5910 shape: "CUDA Toolkit" without the brand, an "All" platform
        # branch, a fixed "13.4 U1" update release, and an unrelated NVJPEG line.
        doc = {
            "document": {
                "title": "Security Bulletin: NVIDIA CUDA Toolkit - November 2026",
                "tracking": {
                    "id": "5910",
                    "initial_release_date": "2026-11-03T00:00:00Z",
                    "current_release_date": "2026-11-03T00:00:00Z",
                },
            },
            "product_tree": {"branches": [{"category": "vendor", "name": "NVIDIA", "branches": [
                {"category": "architecture", "name": "All", "branches": [
                    {"category": "product_version", "name": "CUDA Toolkit",
                     "product": {"name": "0 to 13.4.1", "product_id": "a"}},
                    {"category": "product_version", "name": "CUDA Toolkit",
                     "product": {"name": "13.4 U1", "product_id": "b"}},
                ]},
                {"category": "architecture", "name": "Linux x86_64, Windows", "branches": [
                    {"category": "product_version", "name": "NVJPEG",
                     "product": {"name": "26.07", "product_id": "c"}},
                ]},
            ]}]},
            "vulnerabilities": [{"cve": "CVE-2026-65160"}],
        }
        self.stub.text_by_url[fr.CUDA_REDIST_INDEX] = "".join(
            f"<a href='redistrib_{v}.json'>redistrib_{v}.json</a>\n"
            for v in ("13.3.1", "13.4.1", "13.4.2", "13.4.3", "13.5.0")
        )
        self.stub.json_by_url[fr.CUDA_REDIST_MANIFEST.format(release="13.4.2")] = {
            "cuda_nvcc": {"version": "13.4.92"}
        }
        original = self.stub.json_by_url[fr.bulletin_url(2026, 5755)]
        blocks = fr.nvidia_simple_product_minimums(
            [({"year": 2026, "aId": 5755}, original), ({"year": 2026, "aId": 5910}, doc)],
            fetch=self.stub,
        )
        cuda = blocks["cudaToolkit"]
        # "13.4 U1" is 13.4.1, which the same bulletin also lists as affected
        # ("0 to 13.4.1"). The later release, 13.4.2, becomes the floor.
        self.assertEqual(cuda["minimum"], "13.4.92")
        self.assertEqual(cuda["fixAvailability"]["toolkitRelease"], "13.4.2")
        self.assertEqual(cuda["source"]["aId"], 5910)
        self.assertEqual([item["aId"] for item in cuda["sources"]], [5755, 5910])
        self.assertIn("5910", fr.known_bulletin_ids({"components": blocks}))
        # Without the manifest the toolkit number is not published.
        del self.stub.json_by_url[fr.CUDA_REDIST_MANIFEST.format(release="13.4.2")]
        with self.assertRaises(fr.MinimumRefreshError):
            fr.nvidia_simple_product_minimums(
                [({"year": 2026, "aId": 5910}, doc)], fetch=self.stub
            )

    def test_a_consistent_cuda_update_release_maps_to_its_own_nvcc(self) -> None:
        doc = copy.deepcopy(self.stub.json_by_url[fr.bulletin_url(2026, 5755)])
        for _arch, kids in fr.csaf_arch_branches(doc):
            for kid in kids:
                name = kid["product"]["name"]
                kid["product"]["name"] = (
                    "All versions prior to CUDA Toolkit 13.4 Update 1"
                    if "prior" in name else "CUDA Toolkit 13.4 Update 1"
                )
        self.stub.json_by_url[fr.CUDA_REDIST_MANIFEST.format(release="13.4.1")] = {
            "cuda_nvcc": {"version": "13.4.59"}
        }
        blocks = fr.nvidia_simple_product_minimums(
            [({"year": 2026, "aId": 5910}, doc)], fetch=self.stub
        )
        self.assertEqual(blocks["cudaToolkit"]["minimum"], "13.4.59")

    def test_snap4_keeps_one_floor_per_train(self) -> None:
        documents = fr.nvidia_csaf_documents(fetch=self.stub)
        block = fr.nvidia_snap4_minimums(documents)
        self.assertEqual(block["kind"], "releaseLines")
        self.assertEqual(
            block["lines"], {"4.5": {"fixed": "4.5.5"}, "4.9": {"fixed": "4.9.1"}}
        )
        self.assertEqual(block["cves"], ["CVE-2025-33215", "CVE-2025-33216"])
        self.assertEqual(block["source"]["aId"], 5744)
        self.assertEqual(block["floorAvailability"]["4.5"]["version"], "4.5.5")
        self.assertEqual(fr.nvidia_snap4_minimums([]), {})

    def test_applicable_cuda_document_with_unknown_grammar_fails_closed(self) -> None:
        doc = copy.deepcopy(self.stub.json_by_url[fr.bulletin_url(2026, 5755)])
        for _arch, kids in fr.csaf_arch_branches(doc):
            for kid in kids:
                kid["product"]["name"] = "All affected versions"
        with self.assertRaisesRegex(fr.MinimumRefreshError, "cudaToolkit"):
            fr.nvidia_simple_product_minimums(
                [({"year": 2026, "aId": 5904}, doc)], fetch=self.stub
            )

    def test_runc_ladder_and_advisories(self) -> None:
        block = fr.runc_ladder(fetch=self.stub)
        self.assertEqual(
            block["ladder"],
            {
                "0.1": "0.1.0",
                "1.0": "1.0.3",
                "1.1": "1.1.14",
                "1.2": "1.2.8",
                "1.3": "1.3.6",
                "1.4": "1.4.3",
                "1.5": "1.5.0-rc.3",
            },
        )

    def test_runc_advisory_ranges_carry_each_advisorys_affected_ranges(self) -> None:
        block = fr.runc_ladder(fetch=self.stub)
        self.assertIn(
            {"introduced": "0", "fixed": "1.3.6"},
            block["advisoryRanges"]["GHSA-xjvp-4fhw-gc47"],
        )
        self.assertIn(
            {"introduced": "1.3.0-rc.1", "fixed": "1.3.3"},
            block["advisoryRanges"]["GHSA-9493-h29p-rfm2"],
        )

    def test_a_withdrawn_advisory_holds_no_minimum(self) -> None:
        stub = StubFetcher()
        for vuln in stub.osv["vulns"]:
            if vuln["id"] == "GHSA-xjvp-4fhw-gc47":
                vuln["withdrawn"] = "2026-08-01T00:00:00Z"
        block = fr.runc_ladder(fetch=stub)
        self.assertNotIn("GHSA-xjvp-4fhw-gc47", block["advisories"])
        self.assertNotIn("GHSA-xjvp-4fhw-gc47", block["advisoryRanges"])
        self.assertEqual(block["ladder"]["1.3"], "1.3.3")

    def test_a_git_range_cannot_poison_the_ladder(self) -> None:
        stub = StubFetcher()
        stub.osv["vulns"].append(
            {
                "id": "GHSA-git0-0000-0000",
                "published": "2026-01-01T00:00:00Z",
                "affected": [
                    {
                        "package": {
                            "name": "github.com/opencontainers/runc",
                            "ecosystem": "Go",
                        },
                        "ranges": [
                            {
                                "type": "GIT",
                                "repo": "https://github.com/opencontainers/runc",
                                "events": [
                                    {"introduced": "0"},
                                    {"fixed": "aad4c8ec8155c8a72808d7da062d6f9b9e5d8438"},
                                ],
                            }
                        ],
                    }
                ],
            }
        )
        block = fr.runc_ladder(fetch=stub)
        self.assertNotIn("GHSA-git0-0000-0000", block["advisoryRanges"])

    def test_the_osv_query_is_not_version_scoped(self) -> None:
        fr.runc_ladder(fetch=self.stub)
        self.assertEqual(len(self.stub.post_bodies), 1)
        body = self.stub.post_bodies[0]
        self.assertNotIn("version", body)
        self.assertEqual(
            body["package"], {"name": fr.RUNC_PACKAGE, "ecosystem": fr.RUNC_ECOSYSTEM}
        )

    def test_an_advisory_that_misses_1_2_7_still_reaches_the_ladder(self) -> None:
        block = fr.runc_ladder(fetch=self.stub)
        self.assertIn("GHSA-jfvp-7x6p-h2pv", block["advisories"])
        self.assertEqual(block["ladder"]["1.1"], "1.1.14")

    def test_a_stable_release_outranks_its_own_release_candidate(self) -> None:
        stub = StubFetcher()
        stub.osv = fixture("osv-runc-rc-vs-stable.json")
        self.assertEqual(fr.runc_ladder(fetch=stub)["ladder"], {"1.5": "1.5.0"})

    def test_the_ladder_follows_every_osv_page(self) -> None:
        first, second = {"vulns": [], "next_page_token": "page-2"}, fixture("osv-runc.json")
        pages = [first, second]

        class PagedStub(StubFetcher):
            def post_json(self, url: str, body: dict):
                self.post_bodies.append(copy.deepcopy(body))
                return copy.deepcopy(pages[len(self.post_bodies) - 1])

        stub = PagedStub()
        block = fr.runc_ladder(fetch=stub)
        self.assertEqual(len(stub.post_bodies), 2)
        self.assertEqual(stub.post_bodies[1]["page_token"], "page-2")
        self.assertEqual(block["ladder"], fr.runc_ladder(fetch=StubFetcher())["ladder"])

    def test_runc_ignores_go_duplicates_and_other_packages(self) -> None:
        block = fr.runc_ladder(fetch=self.stub)
        self.assertFalse([item for item in block["advisories"] if item.startswith("GO-")])
        self.assertNotIn("1.13", block["ladder"])

    def test_containerd_ladder_reads_both_go_modules(self) -> None:
        block = fr.containerd_ladder(fetch=self.stub)
        self.assertEqual(
            block["ladder"],
            {
                "1.2": "1.2.14",
                "1.3": "1.3.10",
                "1.4": "1.4.13",
                "1.5": "1.5.18",
                "1.6": "1.6.38",
                "1.7": "1.7.36",
                "2.0": "2.0.13",
                "2.1": "2.1.9",
                "2.2": "2.2.10",
                "2.3": "2.3.7",
                "2.4": "2.4.2",
            },
        )
        self.assertEqual(
            [body["package"] for body in self.stub.post_bodies],
            [
                {"name": package, "ecosystem": fr.RUNC_ECOSYSTEM}
                for package in fr.CONTAINERD_PACKAGES
            ],
        )
        for body in self.stub.post_bodies:
            self.assertNotIn("version", body)
        self.assertEqual(block["advisory"], fr.CONTAINERD_ADVISORY)
        self.assertEqual(block["source"]["packages"], list(fr.CONTAINERD_PACKAGES))
        self.assertEqual(sorted(block["floorAvailability"]), sorted(block["ladder"]))
        for branch, availability in block["floorAvailability"].items():
            with self.subTest(branch=branch):
                self.assertEqual(availability["status"], "confirmed")
                self.assertEqual(availability["repo"], fr.CONTAINERD_RELEASE_REPO)

    def test_an_advisory_in_both_containerd_modules_is_recorded_once(self) -> None:
        block = fr.containerd_ladder(fetch=self.stub)
        self.assertEqual(len(block["advisories"]), len(set(block["advisories"])))
        self.assertFalse([item for item in block["advisories"] if item.startswith("GO-")])
        # OSV files the 1.7 range under the v1 module and the 2.x ranges under
        # the v2 module. One record holds both.
        ranges = block["advisoryRanges"]["GHSA-pg57-6jwg-q645"]
        self.assertIn({"introduced": "0", "fixed": "1.7.36"}, ranges)
        self.assertIn({"introduced": "2.0.0", "fixed": "2.0.13"}, ranges)

    def test_a_v2_module_range_starts_at_its_first_release(self) -> None:
        # OSV writes "introduced: 0" for the v2 module. A range from 0 to
        # 2.0.4 would hold every 1.x release.
        block = fr.containerd_ladder(fetch=self.stub)
        ranges = block["advisoryRanges"]["GHSA-265r-hfxg-fhmg"]
        self.assertIn({"introduced": "2.0.0-0", "fixed": "2.0.4"}, ranges)
        self.assertIn({"introduced": "0", "fixed": "1.6.38"}, ranges)
        for vuln_id, entries in block["advisoryRanges"].items():
            for entry in entries:
                if entry["introduced"] == "0":
                    with self.subTest(advisory=vuln_id):
                        self.assertLess(fr.version_key(entry["fixed"]), fr.version_key("2.0.0-0"))

    def test_a_single_module_ladder_records_no_module_list(self) -> None:
        self.assertNotIn("packages", fr.runc_ladder(fetch=self.stub)["source"])
        self.assertEqual(fr._go_module_major(fr.RUNC_PACKAGE), None)
        self.assertEqual(fr._go_module_major(fr.CONTAINERD_PACKAGES[1]), 2)

    def test_the_table_includes_the_containerd_ladder(self) -> None:
        data = fr.build_minimums(generated=GENERATED, existing={}, fetch=self.stub)
        self.assertEqual(data["components"]["containerd"]["kind"], "ladder")
        self.assertEqual(
            data["components"]["containerd"]["ladder"],
            fr.containerd_ladder(fetch=StubFetcher())["ladder"],
        )

    def test_virtio_net_release_lines_come_from_the_bulletin(self) -> None:
        block = fr.virtio_net_minimums(2026, 5815, fetch=self.stub)
        self.assertEqual(block["cves"], ["CVE-2026-65094"])
        self.assertEqual(
            block["lines"],
            {
                "GA": {"fixed": "25.10.6"},
                "LTS23": {"fixed": "23.10.23", "legacyAffectedThrough": "1.7.21"},
                "LTS24": {"fixed": "24.10.50"},
                "LTS25": {"fixed": "25.10.2"},
            },
        )

    def test_one_bulletin_yields_both_dcgm_components(self) -> None:
        blocks = fr.bulletin_product_minimums(2026, 5857, fr.DCGM_PRODUCTS, fetch=self.stub)
        self.assertEqual(sorted(blocks), ["dcgm", "dcgmExporter"])
        self.assertEqual(blocks["dcgm"]["minimum"], "4.5.3")
        self.assertEqual(blocks["dcgmExporter"]["minimum"], "4.8.2")
        for key in ("dcgm", "dcgmExporter"):
            self.assertEqual(
                blocks[key]["fixAvailability"]["available"],
                "2026-05-07T00:28:58Z",
            )

    def test_dcgm_products_share_one_cve_and_one_source(self) -> None:
        blocks = fr.bulletin_product_minimums(2026, 5857, fr.DCGM_PRODUCTS, fetch=self.stub)
        self.assertEqual(blocks["dcgm"]["cves"], ["CVE-2026-47483"])
        self.assertEqual(blocks["dcgm"]["cves"], blocks["dcgmExporter"]["cves"])
        self.assertEqual(blocks["dcgm"]["source"], blocks["dcgmExporter"]["source"])
        self.assertEqual(blocks["dcgm"]["source"]["aId"], 5857)

    def test_bad_epoll_uses_release_and_source_package_specific_fixes(self) -> None:
        noble = fr.ubuntu_minimums(fetch=self.stub)
        self.assertEqual(
            noble["packages"]["linuxBadEpollNvidia617"]["fixed"], "6.17.0-1031.31"
        )
        self.assertEqual(
            noble["packages"]["linuxBadEpollNvidia617"]["package"], "linux-nvidia-6.17"
        )
        self.assertEqual(
            noble["packages"]["linuxBadEpoll"]["fixed"], "6.8.0-137.137"
        )
        jammy = fr.ubuntu_minimums(
            codename="jammy",
            specs=({"key": "linuxBadEpoll", "cve": "CVE-2026-46242",
                    "package": "linux-hwe-6.8"},),
            package_policy=(),
            fetch=self.stub,
        )
        self.assertEqual(
            jammy["packages"]["linuxBadEpoll"]["fixed"], "6.8.0-138.138~22.04.1"
        )
        resolute = fr.ubuntu_minimums(
            codename="resolute", specs=fr.UBUNTU_RESOLUTE_PACKAGES,
            package_policy=(), fetch=self.stub,
        )
        self.assertEqual(resolute["release"], "resolute")
        self.assertEqual(resolute["releaseVersion"], "26.04")
        self.assertEqual(jammy["releaseVersion"], "22.04")
        bad_epoll = resolute["packages"]["linuxBadEpoll"]
        self.assertEqual(bad_epoll["fixed"], "7.0.0-28.28")
        self.assertEqual(bad_epoll["package"], "linux")
        self.assertEqual(bad_epoll["source"]["id"], "USN-8566-1")
        fragnesia = resolute["packages"]["linuxFragnesia"]
        self.assertEqual(fragnesia["fixed"], "7.0.0-22.22")
        self.assertEqual(fragnesia["abi"], 22)
        self.assertEqual(fragnesia["relatedCves"], ["CVE-2026-43284", "CVE-2026-43500"])
        # The Noble and Jammy fixes for the same CVEs are untouched.
        self.assertEqual(noble["packages"]["linuxFragnesia"]["fixed"], "6.8.0-124.124")

    def test_pwnescape_refresh_preserves_pending_and_needed_vendor_states(self) -> None:
        data = fr.build_minimums(generated=GENERATED, existing={}, fetch=self.stub)
        for component, source, state, fixed in (
            ("ubuntuNoble", "linux", "pending", "6.8.0-149.149i1"),
            ("ubuntuResolute", "linux", "pending", "7.0.0-43.43i1"),
            ("ubuntuJammy", "linux-hwe-6.8", "needed", ""),
        ):
            entry = data["components"][component]["packages"]["linuxPwnescape"]
            self.assertEqual(entry["cve"], "CVE-2026-99999")
            self.assertEqual(entry["package"], source)
            self.assertEqual(entry["status"], state)
            self.assertEqual(entry["fixed"], fixed)
            if fixed:
                self.assertEqual(entry["fixAvailability"]["status"], "unconfirmed")

    def test_pwnescape_refresh_picks_up_a_released_fix(self) -> None:
        # Synthetic release event: this does not assert real fix availability.
        record = self.stub.json_by_url[fr.ubuntu_osv_urls("CVE-2026-99999")[0]]
        record["affected"][0]["ranges"][0]["events"].append({"fixed": "6.8.0-150.150"})
        entry = fr.ubuntu_entry("CVE-2026-99999", "linux", "noble", fetch=self.stub)
        self.assertEqual(entry["status"], "released")
        self.assertEqual(entry["fixed"], "6.8.0-150.150")

    def test_pwnescape_refresh_rejects_unknown_states_and_loss_of_a_released_fix(self) -> None:
        old = baseline()
        for state in ("needs-triage", "ignored", "not-found"):
            data = baseline()
            data["components"]["ubuntuJammy"]["packages"]["linuxPwnescape"]["status"] = state
            with self.subTest(state=state), self.assertRaises(fr.MinimumRefreshError):
                fr.verify(data, old)
        old_entry = old["components"]["ubuntuNoble"]["packages"]["linuxPwnescape"]
        old_entry.update(status="released", fixed="6.8.0-150.150")
        with self.assertRaisesRegex(fr.MinimumRefreshError, "released PwnEscape fix disappeared"):
            fr.verify(baseline(), old)

    def test_ga_kernel_cves_are_published_for_jammy_and_noble(self) -> None:
        data = fr.build_minimums(generated=GENERATED, existing={}, fetch=self.stub)
        for component, fixed, abi in (
            ("ubuntuNoble", "6.8.0-138.138", 138),
            ("ubuntuJammy", "5.15.0-190.200", 190),
        ):
            packages = data["components"][component]["packages"]
            ovs = packages["linuxOpenvswitchNestedActions"]
            self.assertEqual(ovs["cve"], "CVE-2026-64531")
            self.assertEqual(ovs["package"], "linux")
            self.assertEqual(ovs["status"], "released")
            self.assertEqual(ovs["fixed"], fixed)
            self.assertEqual(ovs["abi"], abi)
            self.assertIs(ovs["allowUnfixed"], True)
            cgroup = packages["linuxCgroupWriteback"]
            self.assertEqual(cgroup["cve"], "CVE-2026-64378")
            self.assertEqual(cgroup["status"], "needed")
            self.assertFalse(cgroup.get("fixed"))
            self.assertIs(cgroup["allowUnfixed"], True)
        for component, fixed, abi, notice in (
            ("ubuntuNoble", "6.8.0-136.136", 136, "USN-8567-1"),
            ("ubuntuJammy", "5.15.0-186.196", 186, "USN-8575-1"),
        ):
            sctp = data["components"][component]["packages"]["linuxSctpSendall"]
            self.assertEqual(sctp["cve"], "CVE-2026-46227")
            self.assertEqual(sctp["package"], "linux")
            self.assertEqual(sctp["status"], "released")
            self.assertEqual(sctp["fixed"], fixed)
            self.assertEqual(sctp["abi"], abi)
            self.assertEqual(sctp["source"]["id"], notice)
            self.assertIs(sctp["allowUnfixed"], True)
        fr.verify(data, data)

    def test_sctp_sendall_publishes_one_row_per_kernel_source_package(self) -> None:
        spec = fr.UBUNTU_ALL_KERNEL_CVE_PACKAGES[0]
        self.assertEqual(spec["key"], "linuxSctpSendall")
        rows = {
            codename: fr.ubuntu_kernel_cve_rows(
                spec, codename, fetch=fr._MemoFetcher(StubFetcher())
            )
            for codename in ("jammy", "noble", "resolute")
        }
        self.assertEqual(set(rows["jammy"]), {"linuxSctpSendall", "linuxSctpSendallHwe6_8"})
        self.assertEqual(set(rows["resolute"]), {"linuxSctpSendall"})
        self.assertEqual(set(rows["noble"]), {
            "linuxSctpSendall",
            "linuxSctpSendallLowlatency",
            "linuxSctpSendallNvidia",
            "linuxSctpSendallNvidia6_17",
            "linuxSctpSendallHwe6_17",
            "linuxSctpSendallAzureNvidia",
            "linuxSctpSendallAws7_0",
        })
        for codename_rows in rows.values():
            for entry in codename_rows.values():
                self.assertEqual(entry["kernelGroup"], "linuxSctpSendall")
                self.assertEqual(entry["cve"], "CVE-2026-46227")
                self.assertIs(entry["allowUnfixed"], True)
        hwe = rows["jammy"]["linuxSctpSendallHwe6_8"]
        self.assertEqual(hwe["package"], "linux-hwe-6.8")
        self.assertEqual((hwe["status"], hwe["abi"]), ("released", 136))
        self.assertEqual(hwe["kernelFamily"], "6.8")
        self.assertEqual(hwe["kernelFlavors"], ["generic", "generic-64k"])
        self.assertEqual(hwe["source"]["id"], "USN-8619-1")
        nvidia = rows["noble"]["linuxSctpSendallNvidia"]
        self.assertEqual((nvidia["abi"], nvidia["kernelFamily"]), (1059, "6.8"))
        self.assertEqual(nvidia["kernelFlavors"], ["nvidia", "nvidia-64k"])
        lowlatency = rows["noble"]["linuxSctpSendallLowlatency"]
        self.assertEqual(lowlatency["kernelFlavors"], ["lowlatency", "lowlatency-64k"])
        eol = rows["noble"]["linuxSctpSendallNvidia6_17"]
        self.assertEqual((eol["status"], eol["fixed"]), ("ignored", ""))
        self.assertEqual(eol["kernelFamily"], "6.17")
        self.assertEqual(eol["trackerNote"], "end of life, was needed")
        self.assertNotIn("abi", eol)
        pending = rows["noble"]["linuxSctpSendallAzureNvidia"]
        self.assertEqual((pending["status"], pending["fixed"]), ("pending", ""))
        self.assertEqual(pending["trackerNote"], "6.8.0-1046.49")
        self.assertEqual(rows["noble"]["linuxSctpSendallHwe6_17"]["status"], "needed")
        self.assertEqual(rows["noble"]["linuxSctpSendallAws7_0"]["status"], "not-affected")
        self.assertEqual(rows["resolute"]["linuxSctpSendall"]["abi"], 28)

    def test_ipv4_inet_opt_rows_carry_the_unfixed_tracker_state(self) -> None:
        # CVE-2026-98432 has no released fix on any Ubuntu kernel. Every row is
        # an unfixed tracker state, so the audit reports each kernel as unfixed.
        spec = next(
            s for s in fr.UBUNTU_ALL_KERNEL_CVE_PACKAGES if s["cve"] == "CVE-2026-98432"
        )
        self.assertEqual(spec["key"], "linuxIpv4InetOptUaf")
        rows = {
            codename: fr.ubuntu_kernel_cve_rows(
                spec, codename, fetch=fr._MemoFetcher(StubFetcher())
            )
            for codename in ("jammy", "noble", "resolute")
        }
        self.assertEqual(set(rows["jammy"]), {
            "linuxIpv4InetOptUaf",
            "linuxIpv4InetOptUafHwe6_8",
            "linuxIpv4InetOptUafNvidia",
            "linuxIpv4InetOptUafAws",
        })
        self.assertEqual(set(rows["noble"]), {
            "linuxIpv4InetOptUaf",
            "linuxIpv4InetOptUafHwe6_17",
            "linuxIpv4InetOptUafNvidia",
            "linuxIpv4InetOptUafNvidia6_17",
            "linuxIpv4InetOptUafAws",
        })
        self.assertEqual(set(rows["resolute"]), {
            "linuxIpv4InetOptUaf",
            "linuxIpv4InetOptUafNvidia",
            "linuxIpv4InetOptUafAws",
        })
        for codename, codename_rows in rows.items():
            for key, entry in codename_rows.items():
                with self.subTest(codename=codename, key=key):
                    self.assertEqual(entry["cve"], "CVE-2026-98432")
                    self.assertEqual(entry["kernelGroup"], "linuxIpv4InetOptUaf")
                    self.assertIn(entry["status"], {"needed", "pending", "ignored"})
                    self.assertEqual(entry["fixed"], "")
                    self.assertNotIn("abi", entry)
        for codename, note in (
            ("jammy", "5.15.0-203.213"),
            ("noble", "6.8.0-149.149"),
            ("resolute", "7.0.0-43.43"),
        ):
            ga = rows[codename]["linuxIpv4InetOptUaf"]
            self.assertEqual((ga["status"], ga["trackerNote"]), ("pending", note))
        self.assertEqual(rows["noble"]["linuxIpv4InetOptUafNvidia6_17"]["status"], "ignored")
        self.assertEqual(rows["noble"]["linuxIpv4InetOptUafHwe6_17"]["status"], "needed")

    def test_shipped_table_has_ipv4_inet_opt_rows(self) -> None:
        shipped = fr.load_table(Path(fr.__file__).resolve().parent / fr.DEFAULT_RELATIVE_PATH)
        for component in ("ubuntuJammy", "ubuntuNoble", "ubuntuResolute"):
            with self.subTest(component=component):
                packages = shipped["components"][component]["packages"]
                ga = packages["linuxIpv4InetOptUaf"]
                self.assertEqual((ga["cve"], ga["package"]), ("CVE-2026-98432", "linux"))
                group = [
                    entry for entry in packages.values()
                    if entry.get("kernelGroup") == "linuxIpv4InetOptUaf"
                ]
                self.assertGreater(len(group), 1)

    # Ubuntu kernel CVE discovery. CVE-2026-12345 is a made-up CVE that no
    # named spec covers, so the refresh can only find it by discovery.
    DISCOVERY_NOW = datetime(2026, 10, 28, tzinfo=timezone.utc)

    @staticmethod
    def search_record(
        cve: str,
        priority: str,
        cvss3: float | None,
        published: str,
        linux: dict[str, str],
        status: str = "active",
    ) -> dict:
        return {
            "id": cve,
            "priority": priority,
            "cvss3": cvss3,
            "published": f"{published}T00:00:00",
            "status": status,
            "packages": [{
                "name": "linux",
                "statuses": [
                    {"release_codename": codename, "status": state, "description": ""}
                    for codename, state in linux.items()
                ],
            }],
        }

    # A CVSS v3.1 vector per base score the tests use.
    CVSS3_VECTORS = {
        9.8: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        9.1: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
        9.0: "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:H",
        8.8: "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
        7.8: "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
    }

    def add_tracker_cve(
        self,
        cve: str,
        priority: str,
        cvss3: float | None,
        published: str,
        linux: dict[str, str],
        directory: str = "active",
    ) -> None:
        """Add an ubuntu-cve-tracker file and, with a score, its OSV record."""
        assert self.stub.tracker_files is not None
        self.stub.tracker_files[f"{directory}/{cve}"] = "".join((
            f"PublicDateAtUSN: {published} 09:18:00 UTC\n",
            f"Candidate: {cve}\n",
            f"PublicDate: {published} 09:18:00 UTC\n",
            "Description:\n A flaw in the kernel.\n",
            f"Priority: {priority}\n",
            "\nPatches_linux:\n",
            "upstream_linux: released (7.3~rc4)\n",
            *(f"{codename}_linux: {state}\n" for codename, state in linux.items()),
        ))
        if cvss3 is not None:
            self.add_osv_score(cve, priority, cvss3)

    def add_osv_score(self, cve: str, priority: str, cvss3: float) -> None:
        self.stub.json_by_url[
            f"{fr.UBUNTU_OSV_RAW_URL}{cve.split('-')[1]}/UBUNTU-{cve}.json"
        ] = {"id": f"UBUNTU-{cve}", "severity": [
            {"type": "CVSS_V4", "score": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N"},
            {"type": "CVSS_V3", "score": self.CVSS3_VECTORS[cvss3]},
            {"type": "Ubuntu", "score": priority},
        ]}

    def add_unseen_kernel_cve(self) -> None:
        cve = "CVE-2026-12345"
        self.add_tracker_cve(
            cve, "critical", None, "2026-10-20",
            {"noble": "needed", "resolute": "pending (7.0.0-43.43)"},
        )
        self.stub.tracker_files[f"active/{cve}"] += (
            "noble_linux-nvidia: needs-triage\n"
            "resolute_linux-nvidia: needed\n"
            "noble_linux-hwe-6.17: not-affected\n"
        )
        # The API still shows the untriaged defaults of a new CVE.
        self.stub.json_by_url[f"{fr.UBUNTU_CVE_URL}{cve}.json"] = {
            "id": cve,
            "priority": "medium",
            "notices": [],
            "packages": [
                {"name": name, "statuses": [
                    {"release_codename": codename, "status": "needs-triage", "description": ""}
                    for codename in ("noble", "resolute")
                ]}
                for name in ("linux", "linux-nvidia", "linux-hwe-6.17")
            ],
        }

    def test_kernel_cve_discovery_policy(self) -> None:
        listed = {"jammy": "needed", "noble": "pending"}
        cases = (
            (self.search_record("CVE-2026-1", "critical", None, "2026-10-20", listed), True),
            (self.search_record("CVE-2026-2", "high", 9.8, "2026-10-20", listed), True),
            (self.search_record("CVE-2026-3", "high", 9.0, "2026-10-20", listed), True),
            (self.search_record("CVE-2026-4", "high", 8.8, "2026-10-20", listed), False),
            (self.search_record("CVE-2026-5", "high", None, "2026-10-20", listed), False),
            (self.search_record("CVE-2026-6", "medium", 9.8, "2026-10-20", listed), False),
            # Not on a graded release, or not affected there.
            (self.search_record("CVE-2026-7", "critical", 9.8, "2026-10-20",
                                {"jammy": "DNE", "noble": "not-affected",
                                 "focal": "needed"}), False),
            (self.search_record("CVE-2026-8", "critical", 9.8, "2026-10-20",
                                listed, status="rejected"), False),
        )
        for record, selected in cases:
            with self.subTest(cve=record["id"]):
                self.assertIs(fr.ubuntu_kernel_cve_selected(record), selected)

    def test_kernel_cve_discovery_reads_the_tracker_back_to_the_floor(self) -> None:
        # The floor is the later of UBUNTU_KERNEL_DISCOVERY_SINCE and the
        # 30-day window before the run.
        self.assertEqual(fr.ubuntu_discovery_floor(self.DISCOVERY_NOW), "2026-10-01")
        self.assertEqual(
            fr.ubuntu_discovery_floor(datetime(2026, 12, 15, tzinfo=timezone.utc)),
            "2026-11-15",
        )
        listed = {"noble": "needed"}
        for n in range(3):
            self.add_tracker_cve(f"CVE-2026-{900 + n}", "high", 7.8, "2026-10-25", listed)
        self.add_tracker_cve("CVE-2026-950", "high", 9.8, "2026-10-21", listed)
        # A closed CVE in the window is still discovered.
        self.add_tracker_cve(
            "CVE-2026-951", "high", 9.1, "2026-10-02", {"noble": "released (6.8.0-9.9)"},
            directory="retired",
        )
        self.add_tracker_cve("CVE-2026-800", "high", 9.8, "2026-09-30", listed)
        # Canonical has not published the OSV record yet: no score, no pick.
        self.add_tracker_cve("CVE-2026-952", "high", None, "2026-10-22", listed)
        self.add_tracker_cve("CVE-2026-953", "medium", 9.8, "2026-10-22", listed)
        self.add_tracker_cve(
            "CVE-2026-954", "high", 9.8, "2026-10-22",
            {"jammy": "DNE", "noble": "not-affected", "focal": "needed"},
        )
        self.add_tracker_cve("CVE-2026-12345", "critical", None, "2026-10-20", listed)
        found = fr.discover_ubuntu_kernel_cves(fetch=self.stub, now=self.DISCOVERY_NOW)
        self.assertEqual(found, ["CVE-2026-950", "CVE-2026-951", "CVE-2026-12345"])
        # A score is read only for a high CVE that passes the rest of the policy.
        osv = {url.rsplit("/", 1)[1] for url in self.stub.calls
               if url.startswith(fr.UBUNTU_OSV_RAW_URL)}
        self.assertEqual(osv, {
            "UBUNTU-CVE-2026-900.json", "UBUNTU-CVE-2026-901.json",
            "UBUNTU-CVE-2026-902.json", "UBUNTU-CVE-2026-950.json",
            "UBUNTU-CVE-2026-951.json", "UBUNTU-CVE-2026-952.json",
        })
        # The tracker search API is not read.
        self.assertFalse([url for url in self.stub.calls if "cves.json" in url])

    def test_tracker_files_parse_into_tracker_records(self) -> None:
        record = fr.ubuntu_tracker_record(
            "PublicDateAtUSN: 2026-10-06 09:18:00 UTC\n"
            "Candidate: CVE-2026-98365\n"
            "PublicDate: 2026-10-06 09:18:00 UTC\n"
            "Priority: critical\n"
            "Priority_linux-aws: high\n"
            "\nPatches_linux:\n"
            "upstream_linux: released (7.3~rc4)\n"
            "bionic_linux: ignored (end of standard support, was needed)\n"
            "jammy_linux: needed\n"
            "noble_linux: pending (6.8.0-148.148)\n"
            "\nPatches_linux-fips:\n"
            "noble_linux-fips: DNE\n"
            "fips-updates/noble_linux-fips: pending (6.8.0-148.148+fips1)\n"
            "fips-preview/noble_linux-fips: needed\n"
            "noble_linux-realtime: ignored (superseded by Ubuntu Pro ppa version)\n"
            "realtime/noble_linux-realtime: pending (6.8.1-1063.64)\n"
            "noble_linux-bluefield: DNE\n"
            "bluefield/noble_linux-bluefield: pending (6.8.0-1035.40)\n"
        )
        self.assertEqual(record, {
            "id": "CVE-2026-98365", "priority": "critical", "published": "2026-10-06",
            "status": "active", "cvss3": None, "notices": [],
            "packages": [
                {"name": "linux", "statuses": [
                    {"release_codename": "bionic", "status": "ignored",
                     "description": "end of standard support, was needed"},
                    {"release_codename": "jammy", "status": "needed", "description": ""},
                    {"release_codename": "noble", "status": "pending",
                     "description": "6.8.0-148.148"},
                ]},
                # A published subproject line (Ubuntu Pro FIPS, realtime)
                # overrides the plain release line; bluefield and fips-preview
                # lines are not published by the Ubuntu security API.
                {"name": "linux-fips", "statuses": [
                    {"release_codename": "noble", "status": "pending",
                     "description": "6.8.0-148.148+fips1"},
                ]},
                {"name": "linux-realtime", "statuses": [
                    {"release_codename": "noble", "status": "pending",
                     "description": "6.8.1-1063.64"},
                ]},
                {"name": "linux-bluefield", "statuses": [
                    {"release_codename": "noble", "status": "DNE", "description": ""},
                ]},
            ],
        })
        rejected = fr.ubuntu_tracker_record(
            "Candidate: CVE-2026-7\nPublicDate: unknown\nDescription:\n ** REJECT **\n"
        )
        self.assertEqual((rejected["status"], rejected["published"]), ("rejected", ""))
        self.assertIsNone(fr.ubuntu_tracker_record("Candidate: \nPriority: high\n"))

    def test_a_timed_out_cve_record_falls_back_to_the_tracker_file(self) -> None:
        cve = "CVE-2026-12345"
        self.add_tracker_cve(cve, "critical", None, "2026-10-20",
                             {"noble": "pending (6.8.0-999.999)"})
        # No API fixture: the API read fails, as with an HTTP 504.
        self.stub.json_by_url.pop(f"{fr.UBUNTU_CVE_URL}{cve}.json", None)
        doc = fr.ubuntu_cve_doc(cve, fetch=self.stub)
        self.assertEqual(fr._linux_states(doc)["noble"], "pending")
        # The notice list is unreachable here too, so the record has no USNs.
        self.assertEqual(doc["notices"], [])
        # Every later reader shares the one result; the API is not retried.
        self.assertTrue(fr.ubuntu_kernel_cve_listed(cve, "noble", fetch=self.stub))
        entry, notices = fr._ubuntu_api_entry(cve, "linux", "noble", self.stub)
        self.assertEqual((entry["status"], entry["fixed"], notices),
                         ("pending", "6.8.0-999.999", []))
        self.assertEqual(self.stub.calls.count(f"{fr.UBUNTU_CVE_URL}{cve}.json"), 1)
        # Without a tracker file the API error stands.
        with self.assertRaisesRegex(fr.MinimumRefreshError, "CVE-2026-777"):
            fr.ubuntu_cve_doc("CVE-2026-777", fetch=self.stub)

    def test_the_fetcher_reads_git_files_from_one_shallow_clone(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "uct"
            (repo / "active").mkdir(parents=True)
            (repo / "retired").mkdir()
            (repo / "active/CVE-2026-1").write_text("Candidate: CVE-2026-1\nPriority: high\n")
            (repo / "active/CVE-2026-2").write_text("Candidate: CVE-2026-2\nPriority: low\n")
            (repo / "retired/CVE-2026-3").write_text("Candidate: CVE-2026-3\nPriority: critical\n")
            env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t",
                   "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@t"}
            for args in (["init", "-q"], ["add", "-A"], ["commit", "-q", "-m", "x"]):
                subprocess.run(["git", *args], cwd=repo, env=env, check=True)
            url = repo.as_uri()
            fetch = fr.Fetcher()
            found = fetch.grep_git_files(
                url, "^Priority:[[:space:]]*(critical|high)[[:space:]]*$", ("active", "retired")
            )
            self.assertEqual(sorted(found), ["active/CVE-2026-1", "retired/CVE-2026-3"])
            self.assertEqual(
                fetch.read_git_files(url, ["retired/CVE-2026-1", "active/CVE-2026-2"]),
                {"active/CVE-2026-2": "Candidate: CVE-2026-2\nPriority: low\n"},
            )
            # One clone serves every read of the run.
            self.assertEqual(len(fetch.__dict__["_git_clones"]), 1)
            for clone in fetch.__dict__["_git_clones"].values():
                clone.cleanup()
            # A failed clone is retried after each delay, then stops the refresh.
            fetch = fr.Fetcher()
            fetch.git_retry_delays = (0, 0)
            with (
                self.assertLogs(fr.__name__, level="WARNING") as logs,
                self.assertRaisesRegex(fr.MinimumRefreshError, "git clone exited"),
            ):
                fetch.grep_git_files((Path(tmp) / "none").as_uri(), "x", ("active",))
            self.assertEqual(sum("retry git clone" in line for line in logs.output), 2)

    def test_the_tracker_fallback_dates_fixes_from_the_cve_notice_list(self) -> None:
        cve = "CVE-2026-12346"
        self.add_tracker_cve(cve, "critical", None, "2026-10-20",
                             {"noble": "released (6.8.0-999.999)"})

        def usn(notice_id: str, published: str, listed: str) -> None:
            self.stub.usns[notice_id] = {
                "id": notice_id, "published": published,
                "release_packages": {}, "cves": [{"id": listed}],
            }

        for n in range(19):
            usn(f"USN-9{n:03d}-1", f"2026-10-{n % 28 + 1:02d}T00:00:00", cve)
        # A notice that does not list the CVE is dropped.
        usn("USN-1-1", "2026-10-01T00:00:00", "CVE-2026-1")
        usn("USN-8999-1", "2026-09-30T00:00:00", cve)
        doc = fr.ubuntu_cve_doc(cve, fetch=self.stub)
        ids = [notice["id"] for notice in doc["notices"]]
        self.assertEqual(len(ids), 20)
        self.assertEqual(ids[0], "USN-8999-1")
        self.assertNotIn("USN-1-1", ids)

    def test_cvss3_base_scores(self) -> None:
        for score, vector in self.CVSS3_VECTORS.items():
            with self.subTest(vector=vector):
                self.assertEqual(fr.cvss3_base_score(vector), score)
        self.assertEqual(
            fr.cvss3_base_score("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H"), 9.9
        )
        self.assertEqual(
            fr.cvss3_base_score("CVSS:3.0/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N"), 3.1
        )
        self.assertEqual(
            fr.cvss3_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"), 0.0
        )
        for vector in ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N", "CVSS:3.1/AV:N", ""):
            self.assertIsNone(fr.cvss3_base_score(vector))

    def test_kernel_cve_discovery_fails_closed(self) -> None:
        self.stub.tracker_files = None
        with self.assertRaisesRegex(fr.MinimumRefreshError, "ubuntu-cve-tracker"):
            fr.discover_ubuntu_kernel_cves(fetch=self.stub, now=self.DISCOVERY_NOW)
        # A tracker read that lists nothing is a broken read, not "no CVEs".
        self.stub.tracker_files = {}
        with self.assertRaisesRegex(fr.MinimumRefreshError, "lists no critical or high"):
            fr.discover_ubuntu_kernel_cves(fetch=self.stub, now=self.DISCOVERY_NOW)
        # A failed OSV read (other than a missing record) stops the scan.
        self.stub.tracker_files = {}
        self.add_tracker_cve("CVE-2026-950", "high", 9.8, "2026-10-21", {"noble": "needed"})
        with mock.patch.object(
            self.stub, "get_optional_json",
            side_effect=fr.MinimumRefreshError("cannot fetch OSV: HTTP 500"),
        ), self.assertRaisesRegex(fr.MinimumRefreshError, "HTTP 500"):
            fr.discover_ubuntu_kernel_cves(fetch=self.stub, now=self.DISCOVERY_NOW)

    def test_kernel_cve_discovery_skips_named_cves(self) -> None:
        self.add_tracker_cve("CVE-2026-98432", "high", 9.8, "2026-10-15", {"noble": "pending"})
        specs = fr.ubuntu_discovered_kernel_specs({}, fetch=self.stub, now=self.DISCOVERY_NOW)
        self.assertEqual(specs, ())

    def test_an_unseen_kernel_cve_reaches_the_table_and_the_audit(self) -> None:
        self.add_unseen_kernel_cve()
        table = fr.build_minimums(
            generated=GENERATED, existing=baseline(), fetch=self.stub,
            now=self.DISCOVERY_NOW,
        )
        components = table["components"]
        noble = components["ubuntuNoble"]["packages"]
        resolute = components["ubuntuResolute"]["packages"]
        # The tracker lists no GA linux package on jammy, so jammy gets no group.
        self.assertFalse(
            [k for k in components["ubuntuJammy"]["packages"] if k.startswith("linuxCve")]
        )
        self.assertEqual(
            {k: v["status"] for k, v in noble.items() if k.startswith("linuxCve2026_12345")},
            {"linuxCve2026_12345": "needed", "linuxCve2026_12345Nvidia": "needs-triage",
             "linuxCve2026_12345Hwe6_17": "not-affected"},
        )
        self.assertEqual(
            {k: v["status"] for k, v in resolute.items()
             if k.startswith("linuxCve2026_12345")},
            {"linuxCve2026_12345": "pending", "linuxCve2026_12345Nvidia": "needed"},
        )
        for entry in (*noble.values(), *resolute.values()):
            if entry.get("kernelGroup") == "linuxCve2026_12345":
                self.assertIs(entry["discovered"], True)
                self.assertEqual(entry["cve"], "CVE-2026-12345")
                self.assertEqual(entry["fixed"], "")
                self.assertEqual(entry["priority"], "critical")

        # The audit grades the new CVE from the table with no client change. It
        # has no fix yet, so the kernels pass and list it as unfixed.
        script = Path(fr.__file__).resolve().parent / "scripts/1-audit/ubuntu_kernel_cves.py"
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "minimum-versions.json"
            path.write_text(fr.serialize(table))
            env = {**os.environ, "CLUSTERMAX_MINIMUM_VERSIONS": str(path)}
            for release, kernel, status, expected in (
                ("24.04", "6.8.0-999-generic", "pass", "CVE-2026-12345"),
                ("26.04", "7.0.0-999-generic", "pass", "CVE-2026-12345"),
                # The other groups list no NVIDIA row on resolute.
                ("26.04", "7.0.0-9999-nvidia", "unknown", "CVE-2026-12345"),
            ):
                with self.subTest(kernel=kernel):
                    run = subprocess.run(
                        [sys.executable, str(script), "ubuntu", release, kernel],
                        capture_output=True, text=True, env=env, check=True,
                    )
                    lines = run.stdout.splitlines()
                    self.assertEqual(lines[0], status)
                    self.assertIn(expected, json.loads(lines[3]))

    def test_a_discovered_kernel_cve_stays_after_it_leaves_the_scan(self) -> None:
        self.add_unseen_kernel_cve()
        first = fr.build_minimums(
            generated=GENERATED, existing=baseline(), fetch=self.stub,
            now=self.DISCOVERY_NOW,
        )
        # A later scan no longer lists the CVE, because it left the window.
        # The rebuild keeps the group from the existing table.
        later = datetime(2026, 12, 15, tzinfo=timezone.utc)
        second = fr.build_minimums(
            generated=GENERATED, existing=first, fetch=self.stub, now=later
        )
        self.assertIn("linuxCve2026_12345", second["components"]["ubuntuNoble"]["packages"])
        # If the GA row of a discovered group would vanish, the refresh fails.
        dropped = copy.deepcopy(first)
        del dropped["components"]["ubuntuNoble"]["packages"]["linuxCve2026_12345"]
        with self.assertRaisesRegex(fr.MinimumRefreshError, "CVE-2026-12345 disappeared"):
            fr.verify(dropped, first)

    def test_a_discovered_kernel_cve_leaves_when_its_priority_drops(self) -> None:
        self.add_unseen_kernel_cve()
        first = fr.build_minimums(
            generated=GENERATED, existing=baseline(), fetch=self.stub,
            now=self.DISCOVERY_NOW,
        )
        later = datetime(2026, 12, 15, tzinfo=timezone.utc)
        assert self.stub.tracker_files is not None
        tracker = self.stub.tracker_files["active/CVE-2026-12345"]
        for priority, cvss3, kept in (("high", 9.8, True), ("high", 7.8, False),
                                      ("medium", None, False)):
            with self.subTest(priority=priority, cvss3=cvss3):
                self.stub.tracker_files["active/CVE-2026-12345"] = tracker.replace(
                    "Priority: critical", f"Priority: {priority}"
                )
                self.stub.json_by_url.pop(
                    f"{fr.UBUNTU_OSV_RAW_URL}2026/UBUNTU-CVE-2026-12345.json", None
                )
                if cvss3 is not None:
                    self.add_osv_score("CVE-2026-12345", priority, cvss3)
                self.stub.__dict__.pop("_memo_values", None)
                second = fr.build_minimums(
                    generated=GENERATED, existing=first, fetch=self.stub, now=later
                )
                packages = second["components"]["ubuntuNoble"]["packages"]
                self.assertEqual("linuxCve2026_12345" in packages, kept)
                self.assertEqual(
                    any(k.startswith("linuxCve2026_12345") for k in packages), kept
                )

    def test_the_table_stays_below_the_client_fetch_limit(self) -> None:
        from cmax import minimum_sync

        self.assertLess(fr.TABLE_SIZE_LIMIT, minimum_sync.MAX_BYTES)
        shipped = (Path(fr.__file__).resolve().parent / fr.DEFAULT_RELATIVE_PATH).read_bytes()
        self.assertLess(len(shipped), fr.TABLE_SIZE_LIMIT)
        old = baseline()
        with mock.patch.object(fr, "TABLE_SIZE_LIMIT", 1000), \
                self.assertRaisesRegex(fr.MinimumRefreshError, "client fetch limit"):
            fr.verify(baseline(), old)

    def test_named_kernel_cve_rows_still_reject_needs_triage(self) -> None:
        old = baseline()
        data = baseline()
        data["components"]["ubuntuNoble"]["packages"]["linuxCve2026_12345Nvidia"] = {
            "cve": "CVE-2026-12345", "package": "linux-nvidia", "status": "needs-triage",
            "fixed": "", "allowUnfixed": True, "kernelGroup": "linuxCve2026_12345",
            "kernelFamily": "6.8", "kernelFlavors": ["nvidia"], "discovered": True,
        }
        fr.verify(data, old)
        del data["components"]["ubuntuNoble"]["packages"]["linuxCve2026_12345Nvidia"]["discovered"]
        with self.assertRaisesRegex(fr.MinimumRefreshError, "needs-triage"):
            fr.verify(data, old)

    def test_kernel_identity_skips_riscv_and_names_flavors(self) -> None:
        cases = {
            "linux": ("6.8", ["generic", "generic-64k"]),
            "linux-hwe-6.17": ("6.17", ["generic", "generic-64k"]),
            "linux-lowlatency-hwe-6.8": ("6.8", ["lowlatency", "lowlatency-64k"]),
            "linux-aws-fips": ("6.8", ["aws-fips", "aws-fips-64k"]),
            "linux-nvidia-tegra": ("6.8", ["nvidia-tegra", "nvidia-tegra-64k"]),
        }
        for package, expected in cases.items():
            with self.subTest(package=package):
                self.assertEqual(fr.ubuntu_kernel_identity(package, "noble"), expected)
        # riscv64 kernels also call their flavor "generic".
        self.assertIsNone(fr.ubuntu_kernel_identity("linux-riscv", "noble"))
        self.assertIsNone(fr.ubuntu_kernel_identity("linux-riscv-6.14", "noble"))
        self.assertEqual(
            fr.ubuntu_kernel_row_key("linuxSctpSendall", "linux-lowlatency-hwe-6.8"),
            "linuxSctpSendallLowlatencyHwe6_8",
        )

    def test_kernel_rows_accept_unfixed_tracker_states(self) -> None:
        old = baseline()
        for state in ("ignored", "deferred", "not-affected", "needed", "pending"):
            data = baseline()
            data["components"]["ubuntuNoble"]["packages"]["linuxSctpSendallNvidia6_17"] = {
                "cve": "CVE-2026-46227", "package": "linux-nvidia-6.17",
                "status": state, "fixed": "", "allowUnfixed": True,
                "kernelGroup": "linuxSctpSendall", "kernelFamily": "6.17",
                "kernelFlavors": ["nvidia", "nvidia-64k"],
            }
            with self.subTest(state=state):
                fr.verify(data, old)
        data = baseline()
        data["components"]["ubuntuNoble"]["packages"]["linuxSctpSendallNvidia6_17"] = {
            "cve": "CVE-2026-46227", "package": "linux-nvidia-6.17",
            "status": "needs-triage", "fixed": "", "allowUnfixed": True,
            "kernelGroup": "linuxSctpSendall",
        }
        with self.assertRaisesRegex(fr.MinimumRefreshError, "linuxSctpSendallNvidia6_17"):
            fr.verify(data, old)

    def test_ga_kernel_cve_refresh_rejects_unknown_states_and_loss_of_a_fix(self) -> None:
        old = baseline()
        for state in ("needs-triage", "ignored", "not-found"):
            data = baseline()
            entry = data["components"]["ubuntuJammy"]["packages"]["linuxCgroupWriteback"]
            entry["status"] = state
            with self.subTest(state=state), self.assertRaisesRegex(
                fr.MinimumRefreshError, "linuxCgroupWriteback"
            ):
                fr.verify(data, old)
        data = baseline()
        entry = data["components"]["ubuntuNoble"]["packages"]["linuxOpenvswitchNestedActions"]
        entry.update(status="needed", fixed="")
        with self.assertRaisesRegex(fr.MinimumRefreshError, "released fix 6.8.0-138.138"):
            fr.verify(data, old)

    def test_ubuntu_noble_packages(self) -> None:
        osv_url = fr.ubuntu_osv_urls("CVE-2024-3446")[0]
        self.stub.json_by_url[osv_url]["related"] = [
            "USN-unreadable",
            "USN-malformed",
            *self.stub.json_by_url[osv_url]["related"],
        ]
        self.stub.json_by_url[f"{fr.UBUNTU_OSV_VULN_URL}USN-malformed"] = {
            "id": "USN-malformed",
            "published": "2025-09-01T00:00:00Z",
            "affected": "not a list",
        }
        block = fr.ubuntu_minimums(fetch=self.stub)
        qemu = block["packages"]["qemu"]
        self.assertEqual(qemu["fixed"], "1:8.2.2+ds-0ubuntu1.16")
        self.assertEqual(qemu["source"]["id"], "USN-8161-1")
        self.assertEqual(qemu["released"], "2026-04-09T14:22:10.893048")
        linux = block["packages"]["linux"]
        self.assertEqual(linux["fixed"], "6.8.0-147.147")
        self.assertEqual(linux["abi"], 147)
        self.assertEqual(linux["source"]["id"], "USN-8917-1")
        # USN-7861-1, USN-8373-1, and USN-8917-1. The LSN is not a USN.
        self.assertEqual(linux["coverage"]["matchedNotices"], 3)
        self.assertEqual(linux["cveCount"], 2)
        self.assertEqual(qemu["cve"], "CVE-2024-3446")
        self.assertEqual(block["packages"]["linuxVmscape"]["source"]["id"], "USN-7861-1")
        self.assertEqual(block["packages"]["linuxFragnesia"]["abi"], 124)
        self.assertEqual(block["packages"]["linuxJanuscape"]["status"], "pending")
        self.assertEqual(
            block["packages"]["linuxJanuscape"]["fixAvailability"]["status"],
            "unconfirmed",
        )
        api_calls = [url for url in self.stub.calls if url.startswith(fr.UBUNTU_CVE_URL)]
        self.assertCountEqual(api_calls, [
            f"{fr.UBUNTU_CVE_URL}CVE-2026-99999.json",
            # Each CVE record is read once per refresh, however many entries
            # use it.
            f"{fr.UBUNTU_CVE_URL}CVE-2026-46242.json",
            f"{fr.UBUNTU_CVE_URL}CVE-2026-46300.json",
            f"{fr.UBUNTU_CVE_URL}CVE-2026-53359.json",
            f"{fr.UBUNTU_CVE_URL}CVE-2026-64378.json",
            # One read covers every per-kernel row of CVE-2026-46227.
            f"{fr.UBUNTU_CVE_URL}CVE-2026-46227.json",
            # The same holds for CVE-2026-98432.
            f"{fr.UBUNTU_CVE_URL}CVE-2026-98432.json",
        ])

    def test_ubuntu_notice_discovery_requires_an_exact_source_package(self) -> None:
        for notice in self.stub.usns.values():
            for entry in notice["release_packages"].get("noble", []):
                if entry["name"] == "qemu":
                    entry["name"] = "qemu-utils"
        with self.assertRaisesRegex(fr.MinimumRefreshError, "no qemu source-package"):
            fr.ubuntu_package_notices("qemu", fetch=self.stub)

    def test_ubuntu_reads_the_github_mirror_when_osv_dev_fails(self) -> None:
        api_url, mirror_url = fr.ubuntu_osv_urls("CVE-2024-3446")
        self.stub.json_by_url[mirror_url] = self.stub.json_by_url.pop(api_url)
        entry = fr.ubuntu_entry("CVE-2024-3446", "qemu", fetch=self.stub)
        self.assertIn(mirror_url, self.stub.calls)
        self.assertEqual(entry["fixed"], "1:8.2.2+ds-0ubuntu1.10")
        self.assertEqual(entry["source"]["id"], "USN-7744-1")
        self.assertNotIn(f"{fr.UBUNTU_CVE_URL}CVE-2024-3446.json", self.stub.calls)

    def test_ubuntu_falls_back_to_the_security_api_when_no_osv_mirror_answers(
        self,
    ) -> None:
        del self.stub.json_by_url[fr.ubuntu_osv_urls("CVE-2024-3446")[0]]
        entry = fr.ubuntu_entry("CVE-2024-3446", "qemu", fetch=self.stub)
        self.assertIn(f"{fr.UBUNTU_CVE_URL}CVE-2024-3446.json", self.stub.calls)
        self.assertEqual(entry["fixed"], "1:8.2.2+ds-0ubuntu1.10")
        self.assertEqual(entry["source"]["id"], "USN-7744-1")

    def test_ubuntu_fix_is_dated_from_osv_when_the_usn_database_lacks_it(
        self,
    ) -> None:
        del self.stub.usns["USN-7744-1"]
        entry = fr.ubuntu_entry("CVE-2024-3446", "qemu", fetch=self.stub)
        self.assertEqual(entry["fixed"], "1:8.2.2+ds-0ubuntu1.10")
        self.assertEqual(entry["released"], "2025-09-11T12:41:28Z")
        self.assertEqual(entry["fixAvailability"]["status"], "confirmed")
        self.assertEqual(entry["fixAvailability"]["feed"], "ubuntu-osv")
        self.assertEqual(
            entry["fixAvailability"]["url"], f"{fr.UBUNTU_OSV_VULN_URL}USN-7744-1"
        )

    def test_ubuntu_reads_usn_records_from_the_github_mirror(self) -> None:
        api_url, mirror_url = fr.ubuntu_osv_notice_urls("USN-7744-1")
        self.assertTrue(mirror_url.endswith("/osv/usn/USN-7744-1.json"))
        self.stub.json_by_url[mirror_url] = self.stub.json_by_url.pop(api_url)
        entry = fr.ubuntu_entry("CVE-2024-3446", "qemu", fetch=self.stub)
        self.assertIn(mirror_url, self.stub.calls)
        self.assertEqual(entry["fixAvailability"]["status"], "confirmed")
        self.assertEqual(entry["source"]["id"], "USN-7744-1")

    def test_ubuntu_fix_is_dated_from_the_security_api_when_no_usn_record_reads(
        self,
    ) -> None:
        # An unreadable USN must not leave a known fix permanently unconfirmed.
        for notice_id in ("USN-7744-1", "USN-8412-1"):
            del self.stub.json_by_url[fr.ubuntu_osv_notice_urls(notice_id)[0]]
        entry = fr.ubuntu_entry("CVE-2024-3446", "qemu", fetch=self.stub)
        self.assertIn(f"{fr.UBUNTU_CVE_URL}CVE-2024-3446.json", self.stub.calls)
        self.assertEqual(entry["fixAvailability"]["status"], "confirmed")
        self.assertEqual(entry["source"]["id"], "USN-7744-1")
        self.assertEqual(entry["released"], "2025-09-11T12:41:28.262010")

    def test_ubuntu_osv_ignores_other_releases(self) -> None:
        # This fixture also includes a Jammy fix to test release filtering.
        listed, fixed = fr._osv_fixed(
            self.stub.json_by_url[fr.ubuntu_osv_urls("CVE-2024-3446")[0]],
            "qemu",
            fr.UBUNTU_OSV_ECOSYSTEMS["noble"],
        )
        self.assertTrue(listed)
        self.assertEqual(fixed, "1:8.2.2+ds-0ubuntu1.10")


class VersionPhraseTest(unittest.TestCase):
    def setUp(self) -> None:
        self.doc = fixture("csaf-version-phrases.json")

    def test_each_phrase_variant(self) -> None:
        cases = {
            "PriorToOnly": "4.2.1",
            "UpToAndIncludingOnly": None,  # Y itself is vulnerable.
            "OrNewer": "46.3008",
            "BareVersion": "28.4702",
            "DoubleSpaceRange": "4.5.3",
            # A fixed entry wins even when the affected range names the same release.
            "FixedEqualsAffectedUpperBound": "4.8.2",
            "DriverWording": "595.71.05",
            "TrailingComma": "24.10.50",  # "24.10.50 or newer," keeps no comma.
            "AndOlderVersionsOnly": None,  # A retired scheme is not a minimum.
            "AndOlderWithFix": "23.10.23",
            "NoVersionAtAll": None,
        }
        for arch, expected in cases.items():
            with self.subTest(arch=arch):
                self.assertEqual(fr.resolve_fixed(arch_kids(self.doc, arch)), expected)

    def test_version_key_ranks_a_release_above_its_own_prerelease(self) -> None:
        ordered = ["1.5.0-rc.2", "1.5.0-rc.3", "1.5.0", "1.5.1"]
        for lower, higher in zip(ordered, ordered[1:]):
            with self.subTest(pair=(lower, higher)):
                self.assertLess(fr.version_key(lower), fr.version_key(higher))

    def test_version_key_handles_versions_with_no_prerelease(self) -> None:
        self.assertLess(fr.version_key("580.99.01"), fr.version_key("580.126.09"))
        self.assertLess(fr.version_key("1.4.0-rc.3"), fr.version_key("1.4.3"))
        self.assertLess(fr.version_key("1.0.0-rc95"), fr.version_key("1.0.3"))

    def test_version_key_reads_debian_style_versions_without_raising(self) -> None:
        # Debian versions must remain comparable without raising.
        self.assertLess(
            fr.version_key("6.8.0-124.124"), fr.version_key("6.8.0-137.137")
        )
        self.assertLess(
            fr.version_key("1:8.2.2+ds-0ubuntu1.9"),
            fr.version_key("1:8.2.2+ds-0ubuntu1.10"),
        )

    def test_phrase_roles(self) -> None:
        cases = {
            "All versions prior to 4.2.1": ("priorTo", "4.2.1"),
            "All versions up to and including 1.19.0": ("affected", "1.19.0"),
            "0.0  to 4.5.2": ("affected", "0.0"),
            "46.3008 or newer": ("fixed", "46.3008"),
            "24.10.50 or newer,": ("fixed", "24.10.50"),
            "28.4702": ("fixed", "28.4702"),
            "1.7.21 and older versions": ("legacy", "1.7.21"),
            "All supported versions": (None, None),
        }
        for phrase, expected in cases.items():
            with self.subTest(phrase=phrase):
                self.assertEqual(fr.classify_phrase(phrase), expected)

    def test_release_line_names_are_derived_from_the_label(self) -> None:
        self.assertEqual(fr.release_line_name("VIRTIO-Net GA"), "GA")
        self.assertEqual(fr.release_line_name("VIRTIO-Net LTS25"), "LTS25")
        self.assertIsNone(fr.release_line_name("VIRTIO-Net"))
        self.assertIsNone(fr.release_line_name(""))

    def test_product_filter_selects_one_product(self) -> None:
        kids = arch_kids(self.doc, "TwoProducts")
        self.assertEqual(fr.resolve_fixed(kids, product_filter="Widget"), "1.19.1")
        self.assertEqual(fr.resolve_fixed(kids, product_filter="Gadget"), "26.3.2")
        self.assertIsNone(fr.resolve_fixed(kids, product_filter="Absent"))

    def test_csaf_name_roles_are_inverted(self) -> None:
        kids = arch_kids(fixture("nvidia-driver-5821.json"), "Linux(R595)")
        labels = {kid["name"] for kid in kids}
        phrases = {kid["product"]["name"] for kid in kids}
        self.assertIn("Tesla", labels)
        self.assertIn("All driver versions prior to 595.71.05", phrases)
        self.assertEqual(fr.resolve_fixed(kids, product_filter="Tesla"), "595.71.05")
        self.assertIsNone(fr.resolve_fixed(kids, product_filter="595.71.05"))


class BuildMinimumsTest(unittest.TestCase):
    def test_serialize_sorts_keys_so_a_rebuild_diffs_cleanly(self) -> None:
        self.assertEqual(fr.serialize({"b": 1, "a": 2}), '{\n  "a": 2,\n  "b": 1\n}\n')

    def test_nvhpc_tracks_current_and_previous_official_releases(self) -> None:
        block = fr.nvhpc_release_window(fetch=StubFetcher())

        self.assertEqual(block["current"], "26.5")
        self.assertEqual(block["minimum"], "26.3")
        self.assertEqual(block["policy"], "current-or-previous")

    def test_nvhpc_release_page_format_change_fails_closed(self) -> None:
        stub = StubFetcher()
        stub.text_by_url[fr.NVHPC_RELEASES_PAGE] = "HPC SDK 26.5"

        with self.assertRaisesRegex(fr.MinimumRefreshError, "fewer than two"):
            fr.nvhpc_release_window(fetch=stub)


class LinuxKernelCveTest(unittest.TestCase):
    SPEC = fr.LINUX_KERNEL_CVE_SPECS[0]
    RECORD = fr.linux_cna_record_url(SPEC["cve"])

    def test_branch_minimums_come_from_the_kernel_cna_record(self) -> None:
        stub = StubFetcher()
        # A release with no readable changelog keeps its minimum and is unconfirmed.
        del stub.changelog_heads[fr.KERNEL_CHANGELOG.format(major="7", version="7.3.5")]
        block = fr.linux_kernel_cve_minimums(self.SPEC, fetch=stub)

        self.assertEqual(block["kind"], "kernelBranches")
        self.assertEqual(
            block["branches"], {"6.12": "6.12.118", "6.18": "6.18.64", "7.3": "7.3.5"}
        )
        self.assertEqual(block["mainline"], "7.4-rc2")
        self.assertEqual(block["affectedSince"], "6.1")
        self.assertEqual(block["affectedFrom"], {"5.15": "5.15.81", "6.0": "6.0.11"})
        self.assertEqual(
            block["floorAvailability"]["6.12"],
            {
                "status": "confirmed",
                "available": "2026-11-17T10:07:15Z",
                "feed": "kernel-org-changelog",
                "version": "6.12.118",
                "url": "https://cdn.kernel.org/pub/linux/kernel/v6.x/ChangeLog-6.12.118",
            },
        )
        self.assertEqual(block["floorAvailability"]["7.3"]["status"], "unconfirmed")
        # The full build dates each branch minimum from the CVE publication.
        built = baseline()["components"][self.SPEC["key"]]
        self.assertEqual(
            built["floorAvailability"]["7.3"]["bulletinReleased"],
            "2026-11-18T08:42:06.136Z",
        )

    def test_an_unusable_cna_record_fails_closed(self) -> None:
        def drop_mainline_fix(record: dict) -> None:
            for product in record["containers"]["cna"]["affected"]:
                product["versions"] = [
                    entry for entry in product["versions"]
                    if entry.get("versionType") != "original_commit_for_fix"
                ]

        def reject(record: dict) -> None:
            record["cveMetadata"]["state"] = "REJECTED"

        for name, change in (("no mainline fix", drop_mainline_fix), ("rejected", reject)):
            with self.subTest(name):
                stub = StubFetcher()
                change(stub.json_by_url[self.RECORD])
                with self.assertRaises(fr.MinimumRefreshError):
                    fr.linux_kernel_cve_minimums(self.SPEC, fetch=stub)

    def test_a_lowered_kernel_branch_minimum_fails_closed(self) -> None:
        existing = baseline()
        existing["components"][self.SPEC["key"]]["branches"]["6.12"] = "6.12.119"
        with self.assertRaises(fr.MinimumRefreshError) as caught:
            fr.build_minimums(generated=GENERATED, existing=existing, fetch=StubFetcher())
        self.assertIn("linuxKvmSvm.6.12", str(caught.exception))


class DockerMinimumTest(unittest.TestCase):
    def setUp(self) -> None:
        self.stub = StubFetcher()

    def docker_page(self) -> str:
        return self.stub.text_by_url[fr.docker_release_notes_url(29)]

    def test_minimum_is_the_highest_release_with_a_security_subsection(self) -> None:
        block = fr.docker_minimums(fetch=self.stub)
        self.assertEqual(block["minimum"], "29.7.0")
        self.assertEqual(block["cves"], ["CVE-2026-17106"])
        self.assertEqual(block["advisories"], ["GHSA-hfg8-hc9c-6c3h"])
        self.assertEqual(
            block["advisory"],
            "https://docs.docker.com/engine/release-notes/29/#2970",
        )
        fix = block["fixAvailability"]
        self.assertEqual(fix["status"], "confirmed")
        self.assertEqual(fix["available"], "2026-07-30T00:00:00Z")
        self.assertEqual(fix["version"], "29.7.0")
        self.assertEqual(fix["id"], "docker-engine-29.7.0")
        self.assertEqual(fix["feed"], "docker-release-notes")
        self.assertEqual(block["source"]["feed"], "docker-release-notes")
        self.assertEqual(block["source"]["majors"], [29])

    def test_cve_ids_outside_a_security_subsection_do_not_count(self) -> None:
        releases = {
            release["version"]: release
            for release in fr.parse_docker_release_notes(self.docker_page())
        }
        self.assertFalse(releases["29.7.2"]["security"])
        self.assertEqual(releases["29.7.2"]["cves"], [])
        self.assertFalse(releases["29.7.1"]["security"])
        self.assertTrue(releases["29.7.0"]["security"])
        self.assertFalse(releases["29.0.0"]["security"])

    def test_a_security_subsection_with_only_ghsa_ids_still_counts(self) -> None:
        releases = {
            release["version"]: release
            for release in fr.parse_docker_release_notes(self.docker_page())
        }
        self.assertTrue(releases["29.6.1"]["security"])
        self.assertEqual(releases["29.6.1"]["cves"], [])
        self.assertEqual(
            releases["29.6.1"]["advisories"],
            ["GHSA-7236-3392-c5c6", "GHSA-jpcc-p29g-p8mq", "GHSA-mjcv-p78q-w5fw"],
        )
        self.assertEqual(
            releases["29.6.2"]["cves"],
            [
                "CVE-2026-15788",
                "CVE-2026-15789",
                "CVE-2026-15791",
                "CVE-2026-15792",
                "CVE-2026-15793",
            ],
        )

    def test_a_release_candidate_never_becomes_the_minimum(self) -> None:
        page = (
            self.docker_page()
            + '\n## 29.8.0-rc.1\n\n{{< release-date date="2026-08-15" >}}\n\n'
            + "### Security\n\n- Fix [CVE-2026-15788](https://example.invalid/cve).\n"
        )
        self.stub.text_by_url[fr.docker_release_notes_url(29)] = page
        block = fr.docker_minimums(fetch=self.stub)
        self.assertEqual(block["minimum"], "29.7.0")

    def test_a_page_without_releases_fails_closed(self) -> None:
        self.stub.text_by_url[fr.docker_release_notes_url(29)] = (
            "# Docker Engine version 29 release notes\n\nNo entries yet.\n"
        )
        with self.assertRaises(fr.MinimumRefreshError) as caught:
            fr.docker_minimums(fetch=self.stub)
        self.assertIn("docker", str(caught.exception))
        self.assertIn("no releases", str(caught.exception))

    def test_a_page_without_any_security_subsection_fails_closed(self) -> None:
        reworded = self.docker_page().replace("### Security", "### Fixes")
        self.stub.text_by_url[fr.docker_release_notes_url(29)] = reworded
        with self.assertRaises(fr.MinimumRefreshError) as caught:
            fr.docker_minimums(fetch=self.stub)
        self.assertIn("Security subsection", str(caught.exception))

    def test_a_hardening_only_security_release_does_not_move_the_minimum(self) -> None:
        page = (
            '## 29.8.0\n\n{{< release-date date="2026-09-03" >}}\n\n'
            "### Security\n\n"
            "- Add daemon support for configuring the default container AppArmor "
            "profile template. [moby/moby#52771](https://github.com/moby/moby/pull/52771)\n"
            "- Prevent containers from using the 32-bit `socketcall(2)` path to "
            "create `AF_VSOCK` sockets by adding AppArmor and SELinux policy rules. "
            "[moby/moby#53551](https://github.com/moby/moby/pull/53551)\n\n"
            "### Networking\n\n- Fix a Swarm lookup.\n\n"
            + self.docker_page()
        )
        self.stub.text_by_url[fr.docker_release_notes_url(29)] = page
        block = fr.docker_minimums(fetch=self.stub)
        self.assertEqual(block["minimum"], "29.7.0")
        self.assertEqual(block["cves"], ["CVE-2026-17106"])

    def test_a_page_where_no_security_release_names_an_identifier_fails_closed(self) -> None:
        page = (
            '## 29.9.0\n\n{{< release-date date="2026-09-01" >}}\n\n'
            "### Security\n\n- Hardening only, identifiers withheld.\n"
        )
        self.stub.text_by_url[fr.docker_release_notes_url(29)] = page
        with self.assertRaises(fr.MinimumRefreshError) as caught:
            fr.docker_minimums(fetch=self.stub)
        self.assertIn("names no CVE or GHSA identifier", str(caught.exception))
        self.assertIn("29.9.0", str(caught.exception))

    def test_a_security_release_without_a_date_fails_closed(self) -> None:
        page = (
            "## 29.9.0\n\n### Security\n\n"
            "- Fix [CVE-2026-15788](https://example.invalid/cve).\n"
        )
        self.stub.text_by_url[fr.docker_release_notes_url(29)] = page
        with self.assertRaises(fr.MinimumRefreshError) as caught:
            fr.docker_minimums(fetch=self.stub)
        self.assertIn("release-date", str(caught.exception))

    def test_an_unreadable_page_fails_closed(self) -> None:
        del self.stub.text_by_url[fr.docker_release_notes_url(29)]
        with self.assertRaises(fr.MinimumRefreshError):
            fr.docker_minimums(fetch=self.stub)

    def test_a_page_that_lost_the_minimum_release_cannot_lower_the_minimum(self) -> None:
        existing = baseline()
        page = self.docker_page()
        self.stub.text_by_url[fr.docker_release_notes_url(29)] = page[
            page.index("## 29.6.2"):
        ]
        with self.assertRaises(fr.MinimumRefreshError) as caught:
            fr.build_minimums(generated=GENERATED, existing=existing, fetch=self.stub)
        message = str(caught.exception)
        self.assertIn("docker", message)
        self.assertIn("a minimum only moves up", message)

    def test_confirmed_availability_is_preserved_while_the_minimum_stays(self) -> None:
        existing = baseline()
        existing["components"]["docker"]["fixAvailability"].update(
            {
                "bulletinReleased": "2026-07-30T21:33:46Z",
                "commit": "34dfa2b7389ef29b28ee9147cf4bbdaf4bf765f6",
            }
        )
        doc = fr.build_minimums(generated=GENERATED, existing=existing, fetch=self.stub)
        self.assertEqual(
            doc["components"]["docker"]["fixAvailability"],
            existing["components"]["docker"]["fixAvailability"],
        )


def amd_page(
    rows: list[list[str]],
    header: tuple[str, ...] = ("Program", "CVE", "Mitigation", "Release Date"),
    revision: str | None = "2026-01-01",
    extra: str = "",
) -> str:
    head = "<tr>" + "".join(f"<th>{cell}</th>" for cell in header) + "</tr>"
    body = "".join(
        "<tr>" + "".join(f"<td>{cell}</td>" for cell in row) + "</tr>"
        for row in rows
    )
    revisions = ""
    if revision:
        revisions = (
            "<table><tr><th>Revision Date</th><th>Description</th></tr>"
            f"<tr><td>{revision}</td><td>Initial publication</td></tr></table>"
        )
    return (
        f"<html><body><table>{head}{body}</table>{extra}{revisions}"
        "</body></html>"
    )


class AmdRocmMinimumTest(unittest.TestCase):
    def setUp(self) -> None:
        self.stub = StubFetcher()

    def set_page(self, sb_id: str, text: str) -> None:
        self.stub.text_by_url[fr.amd_bulletin_page(sb_id)] = text

    def test_each_program_keeps_the_highest_release_across_bulletins(self) -> None:
        block = fr.amd_rocm_minimums(fetch=self.stub)
        self.assertEqual(block["kind"], "programMap")
        self.assertEqual(
            block["programs"],
            {
                "MI210": "7.14",
                "MI250": "7.14",
                "MI250X": "7.14",
                "MI300A": "7.14",
                "MI300X": "7.14",
                "MI308X": "7.14",
                "MI325X": "7.14",
                "MI350X": "7.14",
                "MI355X": "7.14",
            },
        )
        self.assertEqual(
            block["programSources"],
            {
                "MI210": "AMD-SB-6033",
                "MI250": "AMD-SB-6033",
                "MI250X": "AMD-SB-6033",
                "MI300A": "AMD-SB-6033",
                "MI300X": "AMD-SB-6033",
                "MI308X": "AMD-SB-6033",
                "MI325X": "AMD-SB-6033",
                "MI350X": "AMD-SB-6033",
                "MI355X": "AMD-SB-6033",
            },
        )
        self.assertEqual(block["cves"], ["CVE-2026-43598"])
        self.assertEqual(
            [source["aId"] for source in block["sources"]],
            ["AMD-SB-6018", "AMD-SB-6024", "AMD-SB-6027", "AMD-SB-6033"],
        )
        self.assertEqual(block["source"]["aId"], "AMD-SB-6033")
        self.assertEqual(block["source"]["released"], "2026-09-30T00:00:00Z")
        self.assertEqual(
            block["advisory"],
            "https://www.amd.com/en/resources/product-security/bulletin/amd-sb-6033.html",
        )

    def test_the_minimum_availability_carries_the_mitigation_date(self) -> None:
        block = fr.amd_rocm_minimums(fetch=self.stub)
        available = {
            program: entry["available"]
            for program, entry in block["floorAvailability"].items()
        }
        self.assertEqual(
            available,
            {
                "MI210": "2026-07-15T00:00:00Z",
                "MI250": "2026-07-15T00:00:00Z",
                "MI250X": "2026-07-15T00:00:00Z",
                "MI300A": "2026-07-15T00:00:00Z",
                "MI300X": "2026-07-15T00:00:00Z",
                "MI308X": "2026-07-15T00:00:00Z",
                "MI325X": "2026-07-15T00:00:00Z",
                "MI350X": "2026-07-15T00:00:00Z",
                "MI355X": "2026-07-15T00:00:00Z",
            },
        )
        mi210 = block["floorAvailability"]["MI210"]
        self.assertEqual(mi210["status"], "confirmed")
        self.assertEqual(mi210["version"], "7.14")
        self.assertEqual(mi210["feed"], "amd-security-bulletin")
        self.assertEqual(mi210["aId"], "AMD-SB-6033")
        self.assertEqual(
            mi210["url"],
            "https://www.amd.com/en/resources/product-security/bulletin/amd-sb-6033.html",
        )

    def test_wording_variants_parse_to_one_exact_release(self) -> None:
        self.set_page(
            "amd-sb-6027",
            amd_page(
                [
                    [
                        "AMD Instinct\u2122 MI210 AMD Instinct\u2122 MI250",
                        "CVE-2025-11111",
                        "ROCm\u2122 6.4",
                        "2025-01-02",
                    ],
                    [
                        "AMD Instinct MI300A",
                        "CVE-2025-22222 (non-AMD)",
                        "BKC 26 (ROCm 7.0.1)",
                        "2025-03-04",
                    ],
                    ["AMD Instinct MI300X", "CVE-2025-33333", "ROC 6.3", "2025-05-06"],
                ]
            ),
        )
        block = fr.amd_rocm_minimums(bulletins=["amd-sb-6027"], fetch=self.stub)
        self.assertEqual(
            block["programs"],
            {"MI210": "6.4", "MI250": "6.4", "MI300A": "7.0.1", "MI300X": "6.3"},
        )
        self.assertEqual(block["programCves"]["MI300A"], ["CVE-2025-22222"])
        self.assertEqual(
            block["floorAvailability"]["MI250"]["available"],
            "2025-01-02T00:00:00Z",
        )

    def test_inline_tags_inside_cells_separate_tokens(self) -> None:
        # Keep footnote digits separate from CVE and release tokens.
        self.set_page(
            "amd-sb-6027",
            amd_page(
                [
                    [
                        "AMD Instinct MI300X<sup>1</sup>",
                        '<a href="#footnotes">CVE-2025-11111</a><sup>2</sup>',
                        "ROCm 6.4",
                        "2025-01-02",
                    ],
                ]
            ),
        )
        block = fr.amd_rocm_minimums(bulletins=["amd-sb-6027"], fetch=self.stub)
        self.assertEqual(block["programs"], {"MI300X": "6.4"})
        self.assertEqual(block["programCves"]["MI300X"], ["CVE-2025-11111"])

    def test_a_footnote_marker_on_the_release_fails_closed(self) -> None:
        # A footnote must not turn release 6.4 into a fictitious 6.41.
        self.set_page(
            "amd-sb-6027",
            amd_page(
                [
                    [
                        "AMD Instinct MI300X",
                        "CVE-2025-11111",
                        "ROCm 6.4<sup>1</sup>",
                        "2025-01-02",
                    ],
                ]
            ),
        )
        with self.assertRaisesRegex(
            fr.MinimumRefreshError, "does not parse as one exact release"
        ):
            fr.amd_rocm_minimums(bulletins=["amd-sb-6027"], fetch=self.stub)

    def test_rows_without_a_rocm_release_never_become_a_minimum(self) -> None:
        self.set_page(
            "amd-sb-6027",
            amd_page(
                [
                    ["AMD Instinct MI300X", "CVE-2025-11111", "ROCm 6.4", "2025-01-02"],
                    ["AMD Instinct MI300X", "CVE-2025-22222", "GIM 8.4.0.K", "2025-01-02"],
                    ["AMD Instinct MI325X", "CVE-2025-33333", "BKC 26", "2025-01-02"],
                    ["AMD Instinct MI355X", "CVE-2025-44444", "No fix planned", ""],
                    [
                        "AMD Instinct MI250",
                        "CVE-2025-55555",
                        "Contact your AMD Customer Engineering representative",
                        "",
                    ],
                ]
            ),
        )
        block = fr.amd_rocm_minimums(bulletins=["amd-sb-6027"], fetch=self.stub)
        self.assertEqual(block["programs"], {"MI300X": "6.4"})

    def test_the_first_publication_of_the_minimum_release_keeps_the_date(self) -> None:
        self.set_page(
            "amd-sb-6024",
            amd_page(
                [["AMD Instinct MI300X", "CVE-2025-11111", "ROCm 6.4", "2025-06-01"]]
            ),
        )
        self.set_page(
            "amd-sb-6027",
            amd_page(
                [["AMD Instinct MI300X", "CVE-2025-22222", "ROCm 6.4", "2025-02-01"]]
            ),
        )
        block = fr.amd_rocm_minimums(
            bulletins=["amd-sb-6024", "amd-sb-6027"], fetch=self.stub
        )
        entry = block["floorAvailability"]["MI300X"]
        self.assertEqual(entry["available"], "2025-02-01T00:00:00Z")
        self.assertEqual(entry["aId"], "AMD-SB-6027")
        self.assertEqual(
            block["programCves"]["MI300X"], ["CVE-2025-11111", "CVE-2025-22222"]
        )

    def test_every_tracked_header_wording_still_matches(self) -> None:
        for sb_id in ("amd-sb-6018", "amd-sb-6024", "amd-sb-6027"):
            with self.subTest(sb_id=sb_id):
                block = fr.amd_rocm_minimums(bulletins=[sb_id], fetch=self.stub)
                self.assertTrue(block["programs"])

    def test_a_rocm_mention_that_is_not_one_exact_release_fails_closed(self) -> None:
        self.set_page(
            "amd-sb-6027",
            amd_page(
                [
                    [
                        "AMD Instinct MI300X",
                        "CVE-2025-11111",
                        "Upgrade to ROCm 6.4 or later",
                        "2025-01-02",
                    ]
                ]
            ),
        )
        with self.assertRaises(fr.MinimumRefreshError) as caught:
            fr.amd_rocm_minimums(bulletins=["amd-sb-6027"], fetch=self.stub)
        self.assertIn("does not parse as one exact release", str(caught.exception))

    def test_a_page_without_a_dated_mitigation_table_fails_closed(self) -> None:
        self.set_page(
            "amd-sb-6027",
            amd_page(
                [["AMD Instinct MI300X", "CVE-2025-11111", "ROCm 6.4", "2025-01-02"]],
                header=("Product", "CVE", "Mitigation"),
            ),
        )
        with self.assertRaises(fr.MinimumRefreshError) as caught:
            fr.amd_rocm_minimums(bulletins=["amd-sb-6027"], fetch=self.stub)
        self.assertIn("outside the dated mitigation tables", str(caught.exception))

    def test_a_page_without_an_initial_publication_revision_fails_closed(self) -> None:
        self.set_page(
            "amd-sb-6027",
            amd_page(
                [["AMD Instinct MI300X", "CVE-2025-11111", "ROCm 6.4", "2025-01-02"]],
                revision=None,
            ),
        )
        with self.assertRaises(fr.MinimumRefreshError) as caught:
            fr.amd_rocm_minimums(bulletins=["amd-sb-6027"], fetch=self.stub)
        self.assertIn("found no Initial publication revision", str(caught.exception))

    def test_a_rocm_release_outside_the_dated_tables_fails_closed(self) -> None:
        self.set_page(
            "amd-sb-6027",
            amd_page(
                [["AMD Instinct MI300X", "CVE-2025-11111", "ROCm 6.4", "2025-01-02"]],
                extra=(
                    "<table><tr><th>Product</th><th>Fix</th></tr>"
                    "<tr><td>AMD Instinct MI355X</td><td>ROCm 9.9</td></tr></table>"
                ),
            ),
        )
        with self.assertRaises(fr.MinimumRefreshError) as caught:
            fr.amd_rocm_minimums(bulletins=["amd-sb-6027"], fetch=self.stub)
        self.assertIn(
            "outside the dated mitigation tables", str(caught.exception)
        )

    def test_malformed_rows_in_a_dated_table_fail_closed(self) -> None:
        cases = {
            "fewer than four cells": [["AMD Instinct MI300X", "CVE-2025-11111", "ROCm 6.4"]],
            "names no recognized MI program": [
                ["AMD Instinct accelerator", "CVE-2025-11111", "ROCm 6.4", "2025-01-02"]
            ],
            "carries no CVE identifier": [
                ["AMD Instinct MI300X", "N/A", "ROCm 6.4", "2025-01-02"]
            ],
            "carries no release date": [
                ["AMD Instinct MI300X", "CVE-2025-11111", "ROCm 6.4", "May 2025"]
            ],
        }
        for expected, rows in cases.items():
            with self.subTest(expected=expected):
                self.set_page("amd-sb-6027", amd_page(rows))
                with self.assertRaises(fr.MinimumRefreshError) as caught:
                    fr.amd_rocm_minimums(bulletins=["amd-sb-6027"], fetch=self.stub)
                self.assertIn(expected, str(caught.exception))

    def test_an_unreadable_bulletin_fails_closed(self) -> None:
        del self.stub.text_by_url[fr.amd_bulletin_page("amd-sb-6027")]
        with self.assertRaises(fr.MinimumRefreshError):
            fr.amd_rocm_minimums(fetch=self.stub)

    def test_a_rebuild_that_lowers_a_program_minimum_is_rejected(self) -> None:
        existing = baseline()
        rocm_catalog = [
            {
                "aId": "AMD-SB-6018",
                "url": fr.amd_bulletin_page("amd-sb-6018"),
            }
        ]
        driver_catalog = [
            {
                "aId": "AMD-SB-6034",
                "url": fr.amd_bulletin_page("amd-sb-6034"),
            }
        ]
        with mock.patch.object(
            fr, "amd_bulletin_catalog", side_effect=[rocm_catalog, driver_catalog]
        ):
            with self.assertRaises(fr.MinimumRefreshError) as caught:
                fr.build_minimums(
                    generated=GENERATED, existing=existing, fetch=self.stub
                )
        message = str(caught.exception)
        self.assertIn("rocm", message)
        self.assertIn("a minimum only moves up", message)

    def test_a_rebuild_that_drops_a_program_is_rejected(self) -> None:
        existing = baseline()
        page = amd_page(
            [
                [
                    "AMD Instinct MI210 AMD Instinct MI250 AMD Instinct MI300A "
                    "AMD Instinct MI300X AMD Instinct MI308X",
                    "CVE-2026-11111",
                    "ROCm 7.0.1",
                    "2026-01-02",
                ]
            ]
        )
        self.set_page("amd-sb-6027", page)
        rocm_catalog = [
            {
                "aId": "AMD-SB-6027",
                "url": fr.amd_bulletin_page("amd-sb-6027"),
            }
        ]
        driver_catalog = [
            {
                "aId": "AMD-SB-6034",
                "url": fr.amd_bulletin_page("amd-sb-6034"),
            }
        ]
        with mock.patch.object(
            fr, "amd_bulletin_catalog", side_effect=[rocm_catalog, driver_catalog]
        ):
            with self.assertRaises(fr.MinimumRefreshError) as caught:
                fr.build_minimums(
                    generated=GENERATED, existing=existing, fetch=self.stub
                )
        message = str(caught.exception)
        self.assertIn("rocm.MI325X", message)
        self.assertIn("a published minimum is never removed", message)

    def test_confirmed_availability_is_preserved_while_the_minimum_stays(self) -> None:
        existing = baseline()
        existing["components"]["rocm"]["floorAvailability"]["MI210"].update(
            {"bulletinReleased": "2026-05-12T00:00:00Z", "note": "first sighting"}
        )
        doc = fr.build_minimums(generated=GENERATED, existing=existing, fetch=self.stub)
        self.assertEqual(
            doc["components"]["rocm"]["floorAvailability"]["MI210"],
            existing["components"]["rocm"]["floorAvailability"]["MI210"],
        )


class FailClosedTest(unittest.TestCase):
    def test_missing_ubuntu_fix_raises_and_names_the_package(self) -> None:
        stub = StubFetcher()
        url = f"{fr.UBUNTU_CVE_URL}CVE-2026-53359.json"
        doc = copy.deepcopy(stub.json_by_url[url])
        for package in doc["packages"]:
            package["statuses"] = [
                status
                for status in package["statuses"]
                if status["release_codename"] != "noble"
            ]
        stub.json_by_url[url] = doc
        with self.assertRaises(fr.MinimumRefreshError) as caught:
            fr.build_minimums(generated="2026-07-30T00:00:00Z", existing=baseline(), fetch=stub)
        message = str(caught.exception)
        self.assertIn("ubuntuNoble.linuxJanuscape", message)
        self.assertIn("6.8.0-137.137", message)

    def test_virtio_net_without_any_fixed_release_raises(self) -> None:
        stub = StubFetcher()
        url = fr.bulletin_url(2026, 5815)
        doc = copy.deepcopy(stub.json_by_url[url])
        arch = doc["product_tree"]["branches"][0]["branches"][0]
        arch["branches"] = [
            kid
            for kid in arch["branches"]
            if not kid["product"]["name"].lower().startswith("all versions prior")
            and "newer" not in kid["product"]["name"]
        ]
        stub.json_by_url[url] = doc
        with self.assertRaises(fr.MinimumRefreshError) as caught:
            fr.build_minimums(generated="2026-07-30T00:00:00Z", existing=baseline(), fetch=stub)
        self.assertIn("virtioNetBluefield", str(caught.exception))

    def test_a_dropped_virtio_net_line_raises(self) -> None:
        stub = StubFetcher()
        url = fr.bulletin_url(2026, 5815)
        doc = copy.deepcopy(stub.json_by_url[url])
        arch = doc["product_tree"]["branches"][0]["branches"][0]
        arch["branches"] = [
            kid for kid in arch["branches"] if kid["name"] != "VIRTIO-Net LTS24"
        ]
        stub.json_by_url[url] = doc
        with self.assertRaises(fr.MinimumRefreshError) as caught:
            fr.build_minimums(generated="2026-07-30T00:00:00Z", existing=baseline(), fetch=stub)
        message = str(caught.exception)
        self.assertIn("virtioNetBluefield.LTS24", message)
        self.assertIn("24.10.50", message)

    def test_one_lost_dcgm_product_still_fails_the_whole_rebuild(self) -> None:
        stub = StubFetcher()
        url = fr.bulletin_url(2026, 5857)
        doc = copy.deepcopy(stub.json_by_url[url])
        doc["vulnerabilities"][0]["product_status"] = {
            "fixed": [
                "all4_5_dcgm_4_5_3",
                "all4_8_dcgm_exporter_4_8_2",
            ]
        }
        vendor = doc["product_tree"]["branches"][0]
        vendor["branches"] = [
            arch for arch in vendor["branches"] if arch["name"] != "All(4.8)"
        ]
        stub.json_by_url[url] = doc
        with self.assertRaises(fr.MinimumRefreshError) as caught:
            fr.build_minimums(generated="2026-07-30T00:00:00Z", existing=baseline(), fetch=stub)
        message = str(caught.exception)
        self.assertIn("dcgmExporter", message)
        self.assertNotIn("dcgm:", message)  # The surviving product is fine.

    def test_a_reworded_dcgm_range_fails_closed(self) -> None:
        stub = StubFetcher()
        url = fr.bulletin_url(2026, 5857)
        doc = copy.deepcopy(stub.json_by_url[url])
        for arch in doc["product_tree"]["branches"][0]["branches"]:
            for kid in arch["branches"]:
                phrase = kid["product"]["name"]
                if " to " not in phrase:
                    kid["product"]["name"] = f"All versions up to and including {phrase}"
        stub.json_by_url[url] = doc
        with self.assertRaises(fr.MinimumRefreshError) as caught:
            fr.build_minimums(generated="2026-07-30T00:00:00Z", existing=baseline(), fetch=stub)
        message = str(caught.exception)
        self.assertIn("dcgm", message)
        self.assertIn("dcgmExporter", message)

    def test_a_bulletin_set_that_would_lower_a_branch_minimum_fails(self) -> None:
        stub = StubFetcher()
        stub.json_by_url[fr.NVIDIA_CSAF_TREE]["tree"] = [
            {"path": "2026/5699/5699.json", "type": "blob"},
            {"path": "2026/5747/5747.json", "type": "blob"},
        ]
        with self.assertRaises(fr.MinimumRefreshError) as caught:
            fr.build_minimums(
                generated="2026-07-30T00:00:00Z", existing=baseline(), fetch=stub
            )
        message = str(caught.exception)
        self.assertIn("nvidiaDriver.580", message)
        self.assertIn("580.178.04", message)
        self.assertIn("580.126.09", message)
        self.assertIn("nvidiaDriver.595", message)

    def test_a_lowered_branch_minimum_writes_nothing(self) -> None:
        stub = StubFetcher()
        with tempfile.TemporaryDirectory() as tmp:
            target = write_baseline(tmp)
            before = target.read_text()
            err = io.StringIO()
            stub.json_by_url[fr.NVIDIA_CSAF_TREE]["tree"] = [
                {"path": "2026/5699/5699.json", "type": "blob"},
                {"path": "2026/5747/5747.json", "type": "blob"},
            ]
            with mock.patch.object(fr, "_DEFAULT_FETCHER", stub), redirect_stderr(err):
                code = fr.main(
                    ["--write", str(target), "--generated", "2026-07-30T00:00:00Z"]
                )
            self.assertEqual(code, 2)
            self.assertEqual(target.read_text(), before)
            self.assertIn("nvidiaDriver.580", err.getvalue())

    def test_a_rung_that_vanishes_from_the_rebuild_fails_closed(self) -> None:
        existing = baseline()
        existing["components"]["runc"]["ladder"]["9.9"] = "9.9.1"
        with self.assertRaises(fr.MinimumRefreshError) as caught:
            fr.build_minimums(
                generated=GENERATED, existing=existing, fetch=StubFetcher()
            )
        message = str(caught.exception)
        self.assertIn("runc.9.9", message)
        self.assertIn("disappeared", message)

    def test_a_lowered_ladder_rung_fails_closed(self) -> None:
        existing = baseline()
        existing["components"]["runc"]["ladder"]["1.3"] = "1.3.9"
        with self.assertRaises(fr.MinimumRefreshError) as caught:
            fr.build_minimums(
                generated="2026-07-30T00:00:00Z", existing=existing, fetch=StubFetcher()
            )
        message = str(caught.exception)
        self.assertIn("runc.1.3", message)
        self.assertIn("1.3.9", message)
        self.assertIn("1.3.6", message)

    def test_a_lowered_rung_or_train_fails_closed(self) -> None:
        # A release candidate replacing a stable rung, and a lowered firmware train.
        for component, table, key, value, label in (
            ("runc", "ladder", "1.5", "1.5.0", "runc.1.5"),
            ("connectxFirmware", "trains", "46", 9999, "connectxFirmware.46"),
        ):
            existing = baseline()
            existing["components"][component][table][key] = value
            with self.subTest(label), self.assertRaises(fr.MinimumRefreshError) as caught:
                fr.build_minimums(generated="2026-07-30T00:00:00Z", existing=existing, fetch=StubFetcher())
            self.assertIn(label, str(caught.exception))

    def test_a_lowered_minimum_fails_closed(self) -> None:
        existing = baseline()
        existing["components"]["cudaToolkit"]["minimum"] = "14.0"
        with self.assertRaises(fr.MinimumRefreshError) as caught:
            fr.build_minimums(
                generated="2026-07-30T00:00:00Z", existing=existing, fetch=StubFetcher()
            )
        self.assertIn("cudaToolkit", str(caught.exception))

    def test_branch_minimums_are_compared_numerically(self) -> None:
        # Lexical and numeric version ordering differ here.
        existing = baseline()
        existing["components"]["nvidiaDriver"]["branches"]["580"] = "580.99.01"
        doc = fr.build_minimums(
            generated="2026-07-30T00:00:00Z", existing=existing, fetch=StubFetcher()
        )
        self.assertEqual(doc["components"]["nvidiaDriver"]["branches"]["580"], "580.178.04")

    def test_write_leaves_no_file_when_the_rebuild_fails_closed(self) -> None:
        stub = StubFetcher(toolkit="nvidia-container-toolkit-5850-reworded.json")
        with tempfile.TemporaryDirectory() as tmp:
            existing = write_baseline(tmp)
            target = Path(tmp) / "written-minimums.json"
            err = io.StringIO()
            with mock.patch.object(fr, "_DEFAULT_FETCHER", stub), redirect_stderr(err):
                code = fr.main(
                    ["--write", str(target), "--existing", str(existing),
                     "--generated", GENERATED]
                )
            self.assertEqual(code, 2)
            self.assertFalse(target.exists())
            self.assertIn("nvidiaContainerToolkit", err.getvalue())


class CliTest(unittest.TestCase):
    def run_cli(self, argv: list[str], stub: fr.Fetcher | None = None) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(fr, "_DEFAULT_FETCHER", stub or StubFetcher()):
            with redirect_stdout(out), redirect_stderr(err):
                code = fr.main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_check_fails_on_a_modified_table(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "minimum-versions.json"
            table = baseline()
            table["components"]["nvidiaDriver"]["branches"]["595"] = "1.2.3"
            target.write_text(json.dumps(table, indent=2, sort_keys=True) + "\n")
            code, out, err = self.run_cli(["--check", str(target)])
            self.assertEqual(code, 1)
            self.assertIn("595.91.07", out)
            self.assertIn("differs", err)

    def test_print_pins_the_generated_timestamp(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            existing = write_baseline(tmp)
            code, out, err = self.run_cli(
                ["--print", "--existing", str(existing),
                 "--generated", "2001-02-03T04:05:06Z"]
            )
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out)["generated"], "2001-02-03T04:05:06Z")


class DetectNewBulletinsTest(unittest.TestCase):
    def scan(self, years: list[int] | None = None, fetch: fr.Fetcher | None = None) -> list[dict]:
        return fr.detect_new_bulletins(
            existing=baseline(), years=years or [2026], fetch=fetch or StubFetcher()
        )

    def detect_cli(self, stub: fr.Fetcher | None = None) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with tempfile.TemporaryDirectory() as tmp:
            existing = write_baseline(tmp)
            with mock.patch.object(fr, "_DEFAULT_FETCHER", stub or StubFetcher()):
                with redirect_stdout(out), redirect_stderr(err):
                    code = fr.main(["--detect-new-bulletins", "--existing", str(existing)])
        return code, out.getvalue(), err.getvalue()

    def test_reports_an_unknown_relevant_bulletin(self) -> None:
        new = [item for item in self.scan() if item["status"] == "new"]
        self.assertEqual([item["id"] for item in new], [5871])
        self.assertEqual(new[0]["product"], "GPU Display Driver")
        self.assertEqual(
            new[0]["title"], "Security Bulletin: GPU Display Driver - August 2026"
        )
        self.assertEqual(
            new[0]["url"],
            "https://github.com/NVIDIA/product-security/blob/main/2026/5871/5871.json",
        )

    def test_skips_known_ids_unrelated_products_and_unreadable_files(self) -> None:
        stub = StubFetcher()
        ids = {item["id"] for item in self.scan(fetch=stub)}
        self.assertNotIn(5851, ids)  # Jetson AGX Orin: not a graded product line.
        self.assertNotIn(5869, ids)  # No markdown file in the fixture set.
        for known in (5699, 5755, 5815, 5821, 5850, 5857):
            self.assertNotIn(known, ids)
            self.assertNotIn(f"/{known}/{known}.md", " ".join(stub.calls))

    def test_a_listing_that_cannot_be_read_does_not_crash_the_scan(self) -> None:
        new = [item for item in self.scan(years=[2026, 2027]) if item["status"] == "new"]
        self.assertEqual([item["id"] for item in new], [5871])

    def test_tracked_docker_majors_are_not_reported(self) -> None:
        found = self.scan()
        self.assertFalse(
            [item for item in found if item["product"] == "Docker Engine"]
        )

    def test_a_new_docker_major_is_tracked_without_a_code_change(self) -> None:
        stub = StubFetcher()
        stub.json_by_url[fr.DOCKER_DOCS_CONTENTS] = fixture(
            "docker-docs-release-notes-listing.json"
        ) + [{"name": "30.md", "type": "file"}]
        self.assertEqual(fr.docker_engine_majors(fetch=stub), (29, 30))
        self.assertEqual(fr.untracked_docker_majors(fetch=stub), [])
        self.assertFalse(
            [item for item in self.scan(fetch=stub) if item["product"] == "Docker Engine"]
        )

    def test_an_unreadable_listing_keeps_the_pinned_docker_majors(self) -> None:
        stub = StubFetcher()
        del stub.json_by_url[fr.DOCKER_DOCS_CONTENTS]
        self.assertEqual(fr.docker_engine_majors(fetch=stub), fr.DOCKER_ENGINE_MAJORS)

    def test_an_unreadable_docker_listing_does_not_crash_the_scan(self) -> None:
        stub = StubFetcher()
        del stub.json_by_url[fr.DOCKER_DOCS_CONTENTS]
        self.assertEqual(fr.untracked_docker_majors(fetch=stub), [])
        new = [item for item in self.scan(fetch=stub) if item["status"] == "new"]
        self.assertEqual([item["id"] for item in new], [5871])

    def test_cli_exits_three_when_a_new_bulletin_exists(self) -> None:
        code, out, err = self.detect_cli()
        self.assertEqual(code, 3)
        self.assertIn("5871", out)
        self.assertNotIn("5744", out)
        self.assertIn("generator gap", err)

    def test_5744_is_tracked_and_not_reported(self) -> None:
        self.assertNotIn("5744", fr.DEFERRED_BULLETINS)
        self.assertNotIn(5744, [item["id"] for item in self.scan()])

    def test_5847_is_not_applicable_to_supported_networking_products(self) -> None:
        found = self.scan()
        item = next(item for item in found if item["id"] == 5847)
        self.assertEqual(item["status"], "not_applicable")
        self.assertIn("BlueField-3", item["reason"])
        self.assertNotIn(5847, [item["id"] for item in found if item["status"] == "new"])

    def test_a_deferred_only_result_exits_zero_and_still_names_the_bulletin(self) -> None:
        with mock.patch.dict(fr.DEFERRED_BULLETINS, {"5871": "parser work pending"}):
            code, out, err = self.detect_cli()
        self.assertEqual(code, 0)
        self.assertIn("Deferred bulletins", out)
        self.assertIn("5871", out)
        self.assertIn("parser work pending", out)
        self.assertIn("no unknown bulletins", out)
        self.assertEqual(err, "")

    def test_a_deferred_bulletin_is_reported_even_when_the_scan_misses_it(self) -> None:
        with mock.patch.dict(fr.DEFERRED_BULLETINS, {"4001": "retired product line"}):
            found = self.scan()
        missing = next(item for item in found if item["id"] == 4001)
        self.assertEqual(missing["status"], "deferred")
        self.assertIsNone(missing["title"])
        self.assertEqual(missing["reason"], "retired product line")

    def test_a_bulletin_that_is_tracked_and_deferred_raises(self) -> None:
        with mock.patch.dict(fr.DEFERRED_BULLETINS, {"5755": "cannot be both"}):
            with self.assertRaises(fr.MinimumRefreshError) as caught:
                self.scan()
            self.assertIn("5755", str(caught.exception))

    def test_a_deferred_bulletin_without_a_reason_raises(self) -> None:
        for reason in ("", "   "):
            with self.subTest(reason=repr(reason)):
                with mock.patch.dict(fr.DEFERRED_BULLETINS, {"4002": reason}):
                    with self.assertRaises(fr.MinimumRefreshError) as caught:
                        fr.validate_bulletin_lists()
                    self.assertIn("4002", str(caught.exception))

    def test_a_new_amd_bulletin_automatically_changes_the_floor(self) -> None:
        stub = StubFetcher()
        row = (
            "<tr><td>AMD-SB-6099</td>"
            '<td><a href="/en/resources/product-security/bulletin/amd-sb-6099.html">'
            "AMD Instinct GPU Vulnerabilities</a></td>"
            "<td>Security Bulletin</td><td>CVE-2026-11111</td>"
            "<td>Jun 01, 2026</td><td>Jun 01, 2026</td></tr>"
        )
        stub.text_by_url[fr.AMD_SECURITY_INDEX] = stub.text_by_url[
            fr.AMD_SECURITY_INDEX
        ].replace(
            "Showing 1 to 27 of 27 entries", "Showing 1 to 28 of 28 entries"
        ).replace("</tbody>", row + "</tbody>")
        stub.text_by_url[fr.amd_bulletin_page("amd-sb-6099")] = amd_page(
            [
                [
                    "AMD Instinct MI350",
                    "CVE-2026-11111",
                    "ROCm 8.0",
                    "2026-06-01",
                ]
            ]
        )
        block = fr.amd_rocm_minimums(fetch=stub)
        self.assertEqual(block["programs"]["MI350"], "8.0")
        self.assertEqual(block["floorAvailability"]["MI350"]["aId"], "AMD-SB-6099")

    def test_non_6000_amd_bulletin_families_are_ignored(self) -> None:
        ids = {item["aId"] for item in fr.amd_bulletin_catalog(StubFetcher())}
        self.assertNotIn("AMD-SB-7064", ids)
        self.assertNotIn("AMD-SB-8015", ids)

    def test_an_unreadable_amd_index_fails_closed(self) -> None:
        stub = StubFetcher()
        del stub.text_by_url[fr.AMD_SECURITY_INDEX]
        with self.assertRaises(fr.MinimumRefreshError):
            fr.amd_bulletin_catalog(fetch=stub)

    def test_a_paginated_amd_index_fails_closed(self) -> None:
        stub = StubFetcher()
        stub.text_by_url[fr.AMD_SECURITY_INDEX] = stub.text_by_url[
            fr.AMD_SECURITY_INDEX
        ].replace("Showing 1 to 27 of 27 entries", "Showing 1 to 10 of 27 entries")
        with self.assertRaises(fr.MinimumRefreshError) as caught:
            fr.amd_bulletin_catalog(fetch=stub)
        self.assertIn("paginated or truncated", str(caught.exception))

class PullRequestBodyTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        yaml = __import__("importlib").import_module("yaml")
        path = (
            Path(__file__).resolve().parents[2]
            / ".github/workflows/minimum-versions-refresh.yml"
        )
        workflow = yaml.safe_load(path.read_text())
        (job,) = workflow["jobs"].values()
        (step,) = [
            candidate
            for candidate in job["steps"]
            if candidate.get("name") == "Write the pull request description"
        ]
        run = step["run"]
        start = run.index("<<'PY'\n") + len("<<'PY'\n")
        cls.script = run[start : run.rindex("\nPY")]

    def body(self, *, found: str | None, report: str, before=None, after=None,
             summary: list | None = None) -> str:
        with tempfile.TemporaryDirectory() as temp:
            minimums = Path(temp) / "minimum-versions.json"
            if before is None:
                before = {"schemaVersion": 2, "components": {"docker": {"minimum": "29.4.2"}}}
            if after is None:
                after = {"schemaVersion": 2, "components": {"docker": {"minimum": "29.4.3"}}}
            minimums.write_text(json.dumps(after))
            (Path(temp) / "minimums-before.json").write_text(json.dumps(before))
            (Path(temp) / "new-bulletins.txt").write_text(report)
            env = {
                "MINIMUMS_PATH": str(minimums),
                "RUNNER_TEMP": temp,
                "RUN_URL": "https://example.invalid/run/1",
                "GITHUB_STEP_SUMMARY": str(Path(temp) / "summary.md"),
            }
            if found is not None:
                env["NEW_BULLETINS"] = found
            with mock.patch.dict("os.environ", env, clear=False):
                if found is None:
                    __import__("os").environ.pop("NEW_BULLETINS", None)
                # The step runs from the repository root, as in Actions.
                cwd = os.getcwd()
                os.chdir(Path(__file__).resolve().parents[2])
                try:
                    with redirect_stdout(io.StringIO()):
                        exec(compile(self.script, "pr-body", "exec"), {"__name__": "__main__"})
                finally:
                    os.chdir(cwd)
            if summary is not None and (Path(temp) / "summary.md").exists():
                summary.append((Path(temp) / "summary.md").read_text())
            return (Path(temp) / "pr-body.md").read_text()

    @staticmethod
    def kernel_tables(rows: int, *, released: bool) -> tuple[dict, dict]:
        def row(index: int, fixed: bool) -> dict:
            entry = {
                "cve": "CVE-2026-98432",
                "kernelGroup": "linuxIpv4InetOptUaf",
                "kernelFamily": "6.8",
                "kernelFlavors": [f"flavor{index}", f"flavor{index}-64k"],
                "package": f"linux-flavor{index}",
                "status": "pending",
                "fixed": "",
            }
            if fixed:
                notice = {
                    "id": "USN-9027-1",
                    "url": "https://ubuntu.com/security/notices/USN-9027-1.json",
                    "feed": "ubuntu-security-notice",
                    "status": "confirmed",
                    "available": "2026-11-10T08:45:39.949765",
                    "bulletinReleased": "2026-11-10T08:45:39.949765",
                    "version": f"6.8.0-{1000 + index}.1",
                }
                entry.update(
                    status="released", fixed=f"6.8.0-{1000 + index}.1", abi=1000 + index,
                    released=notice["available"], fixAvailability=notice,
                    source={"feed": notice["feed"], "id": notice["id"], "url": notice["url"]},
                )
            return entry

        def table(fixed: bool) -> dict:
            packages = {f"linuxIpv4InetOptUafFlavor{index}": row(index, fixed) for index in range(rows)}
            return {"schemaVersion": 2, "components": {"ubuntuNoble": {"packages": packages}}}

        return table(False), table(released)

    def test_a_released_kernel_fix_gets_one_line_per_row(self) -> None:
        # Ubuntu released CVE-2026-98432 on every kernel at once. The leaf
        # table made a 130 KB body, which GitHub rejects over 65536.
        before, after = self.kernel_tables(150, released=True)
        body = self.body(found="false", report="", before=before, after=after)
        self.assertLess(len(body), 65536)
        self.assertIn("### Named Ubuntu kernel CVEs", body)
        self.assertIn(
            "| ubuntuNoble | `linuxIpv4InetOptUafFlavor7` | CVE-2026-98432 | "
            "pending → released | (none) → 6.8.0-1007.1 | "
            "[USN-9027-1](https://ubuntu.com/security/notices/USN-9027-1.json) |",
            body,
        )
        self.assertNotIn("fixAvailability.bulletinReleased", body)
        self.assertNotIn("no minimum changed", body)

    def test_an_oversized_change_list_moves_to_the_job_summary(self) -> None:
        before = {"schemaVersion": 2, "components": {"docker": {
            f"item{index}": "1" for index in range(3000)}}}
        after = {"schemaVersion": 2, "components": {"docker": {
            f"item{index}": "2" * 20 for index in range(3000)}}}
        summary: list = []
        body = self.body(found="false", report="", before=before, after=after, summary=summary)
        self.assertLess(len(body), 65536)
        self.assertIn("too long for a pull request body", body)
        self.assertIn("https://example.invalid/run/1", body)
        self.assertEqual(len(summary), 1)
        self.assertIn("`item2999`", summary[0])

    def test_a_failed_scan_is_never_described_as_a_clean_scan(self) -> None:
        for found in (None, ""):
            with self.subTest(found=repr(found)):
                body = self.body(
                    found=found, report="Traceback: MinimumRefreshError: read timed out"
                )
                self.assertIn("failed on every attempt", body)
                self.assertNotIn("found no new relevant bulletin", body)
                self.assertNotIn("found no new bulletin", body)
                self.assertIn("minimum changes above are unaffected", body)
                self.assertIn("read timed out", body)

    def test_a_clean_scan_still_reports_a_clean_scan(self) -> None:
        body = self.body(found="false", report="no unknown bulletins for the graded product lines")
        self.assertIn("no new relevant bulletin", body)
        self.assertNotIn("failed on every attempt", body)

    def test_an_untracked_bulletin_is_still_reported(self) -> None:
        body = self.body(found="true", report="  5744  Networking SNAP4: title")
        self.assertIn("the generator could not add them", body)
        self.assertIn("5744  Networking SNAP4: title", body)
        self.assertNotIn("failed on every attempt", body)

    def test_a_deferred_bulletin_keeps_its_recorded_reason(self) -> None:
        report = (
            "Deferred bulletins (a recorded decision, reviewed every run):\n"
            "  5744  Networking SNAP4  https://example.invalid\n"
            "      reason: two fixed trains in one phrase"
        )
        body = self.body(found="false", report=report)
        self.assertIn("two fixed trains in one phrase", body)
        self.assertNotIn("failed on every attempt", body)


class RefreshWorkflowGatingTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        yaml = __import__("importlib").import_module("yaml")
        path = (
            Path(__file__).resolve().parents[2]
            / ".github/workflows/minimum-versions-refresh.yml"
        )
        workflow = yaml.safe_load(path.read_text())
        (cls.job,) = workflow["jobs"].values()
        cls.steps = cls.job["steps"]
        cls.names = [str(step.get("name", "")) for step in cls.steps]

    def step(self, fragment: str) -> dict:
        matches = [
            step
            for step, name in zip(self.steps, self.names)
            if fragment.lower() in name.lower()
        ]
        self.assertEqual(
            len(matches), 1, f"expected exactly one step matching {fragment!r}"
        )
        return matches[0]

    def index(self, fragment: str) -> int:
        return self.steps.index(self.step(fragment))

    def test_a_failed_bulletin_scan_cannot_skip_the_pull_request(self) -> None:
        scan = self.step("Detect new upstream bulletins")
        self.assertIs(
            scan.get("continue-on-error"),
            True,
            "failed scans must not skip refreshed-table pull requests",
        )
        for fragment in ("Write the pull request", "Open or update the pull request"):
            self.assertGreater(self.index(fragment), self.index("Detect new upstream"))

    def test_the_pull_request_steps_gate_only_on_a_changed_table(self) -> None:
        for fragment in ("Write the pull request", "Open or update the pull request"):
            with self.subTest(step=fragment):
                condition = str(self.step(fragment)["if"])
                self.assertEqual(condition, "steps.compare.outputs.changed == 'true'")

    def test_a_failed_bulletin_scan_still_turns_the_run_red(self) -> None:
        gate = self.step("Fail the run when the bulletin scan")
        condition = str(gate["if"])
        self.assertIn("steps.bulletins.outcome == 'failure'", condition)
        self.assertNotIn("conclusion", condition)
        self.assertIn("cancelled()", condition)
        self.assertIn("exit 1", gate["run"])
        self.assertGreater(
            self.steps.index(gate), self.index("Open or update the pull request")
        )

    def test_the_policy_tests_still_gate_the_pull_request(self) -> None:
        for fragment in (
            "Refresh the minimum table",
            "Check that the refreshed table is complete",
            "Compare the new table",
            "Run the offline audit policy tests",
        ):
            with self.subTest(step=fragment):
                step = self.step(fragment)
                self.assertNotIn("if", step)
                self.assertNotIn("continue-on-error", step)
                self.assertLess(
                    self.steps.index(step), self.index("Open or update the pull request")
                )
        self.assertEqual(
            self.step("Refresh the minimum table").get("env", {}).get("GITHUB_TOKEN"),
            "${{ secrets.GITHUB_TOKEN }}",
        )
        with mock.patch.dict(fr.os.environ, {"GITHUB_TOKEN": "test-token"}, clear=True):
            fetcher = fr.Fetcher()
            self.assertEqual(
                fetcher._headers("https://api.github.com/repos/example/releases").get(
                    "Authorization"
                ),
                "Bearer test-token",
            )
            for url in (fr.OSV_QUERY_URL, fr.UBUNTU_CVE_URL, fr.NVIDIA_RAW):
                self.assertNotIn("Authorization", fetcher._headers(url))

    def test_github_token_does_not_cross_a_redirect_origin(self) -> None:
        request = fr.urllib.request.Request(
            "https://api.github.com/repos/example/releases",
            headers={"Authorization": "Bearer test-token"},
        )
        redirected = fr.SameOriginAuthRedirectHandler().redirect_request(
            request,
            None,
            302,
            "Found",
            {},
            "https://objects.githubusercontent.com/release.json",
        )
        self.assertIsNotNone(redirected)
        self.assertNotIn("Authorization", redirected.headers)

    def test_github_token_survives_a_same_origin_redirect(self) -> None:
        request = fr.urllib.request.Request(
            "https://api.github.com/repos/example/releases",
            headers={"Authorization": "Bearer test-token"},
        )
        redirected = fr.SameOriginAuthRedirectHandler().redirect_request(
            request,
            None,
            302,
            "Found",
            {},
            "https://api.github.com/repositories/1/releases",
        )
        self.assertIsNotNone(redirected)
        self.assertEqual(redirected.headers["Authorization"], "Bearer test-token")


class FetchLoggingTests(unittest.TestCase):
    def test_json_fetch_logs_url_and_duration_without_credentials(self):
        url = "https://api.github.com/repos/example/releases"
        with (
            mock.patch.dict(fr.os.environ, {"GITHUB_TOKEN": "private-test-token"}),
            mock.patch.object(fr.SAFE_OPENER, "open", return_value=io.BytesIO(b"{}")),
            self.assertLogs(fr.__name__, level="INFO") as logs,
        ):
            self.assertEqual(fr.Fetcher().get_json(url), {})
        output = "\n".join(logs.output)
        self.assertIn("fetch GET " + url, output)
        self.assertIn("finished " + url + " after ", output)
        self.assertNotIn("private-test-token", output)
        self.assertNotIn("Authorization", output)

    def test_failed_request_logs_duration_and_still_raises(self):
        url = "https://example.com/feed"
        with (
            mock.patch.object(fr.SAFE_OPENER, "open", side_effect=TimeoutError("timed out")) as opener,
            mock.patch.object(fr.time, "sleep") as sleep,
            self.assertLogs(fr.__name__, level="INFO") as logs,
            self.assertRaisesRegex(fr.MinimumRefreshError, "timed out"),
        ):
            fr.Fetcher().get_text(url)
        self.assertIn("finished " + url, "\n".join(logs.output))
        # A timeout is transient: the request is tried once per retry delay
        # plus once, and then the error stops the refresh.
        self.assertEqual(opener.call_count, len(fr.Fetcher.retry_delays) + 1)
        self.assertEqual([c.args[0] for c in sleep.call_args_list], list(fr.Fetcher.retry_delays))

    def test_a_gateway_error_is_retried_and_a_404_is_not(self):
        url = "https://ubuntu.com/security/notices/USN-1-1.json"

        def http_error(code):
            return fr.urllib.error.HTTPError(url, code, "error", {}, None)

        with (
            mock.patch.object(
                fr.SAFE_OPENER, "open", side_effect=[http_error(502), io.BytesIO(b'{"ok": 1}')]
            ) as opener,
            mock.patch.object(fr.time, "sleep"),
        ):
            self.assertEqual(fr.Fetcher().get_json(url), {"ok": 1})
        self.assertEqual(opener.call_count, 2)

        with (
            mock.patch.object(fr.SAFE_OPENER, "open", side_effect=http_error(404)) as opener,
            mock.patch.object(fr.time, "sleep") as sleep,
        ):
            self.assertIsNone(fr.Fetcher().get_optional_json(url))
        self.assertEqual(opener.call_count, 1)
        sleep.assert_not_called()


class UbuntuConcurrencyTests(unittest.TestCase):
    def test_packages_run_concurrently_and_keep_input_order(self):
        barrier = threading.Barrier(4, timeout=5)
        specs = [
            {"key": str(n), "cve": str(n), "package": "package"}
            for n in range(4)
        ]

        def entry(cve, *args, **kwargs):
            barrier.wait()
            return {"fixed": cve}

        with mock.patch.object(fr, "ubuntu_entry", side_effect=entry):
            result = fr.ubuntu_minimums(specs=specs, package_policy=())
        self.assertEqual(list(result["packages"]), ["0", "1", "2", "3"])
        self.assertEqual(result["packages"]["2"]["fixed"], "2")

    def test_a_failed_package_still_stops_the_build(self):
        with (
            mock.patch.object(
                fr, "ubuntu_entry", side_effect=fr.MinimumRefreshError("feed unavailable")
            ),
            self.assertRaisesRegex(fr.MinimumRefreshError, "feed unavailable"),
        ):
            fr.ubuntu_minimums(
                specs=[{"key": "x", "cve": "x", "package": "x"}],
                package_policy=(),
            )


    def test_kernel_cves_run_concurrently_and_keep_spec_order(self):
        barrier = threading.Barrier(4, timeout=5)
        specs = [
            {"key": f"k{n}", "cve": f"CVE-2026-{n}", "package": "linux", "allKernels": True}
            for n in range(4)
        ]

        def rows(spec, codename, fetch=None):
            barrier.wait()
            return {spec["key"]: {"cve": spec["cve"]}, "shared": {"cve": spec["cve"]}}

        with mock.patch.object(fr, "ubuntu_kernel_cve_rows", side_effect=rows):
            result = fr.ubuntu_minimums(specs=specs, package_policy=())
        self.assertEqual(list(result["packages"]), ["k0", "shared", "k1", "k2", "k3"])
        # A later spec still wins a shared row key, as in the serial loop.
        self.assertEqual(result["packages"]["shared"]["cve"], "CVE-2026-3")


class FetcherSharingTests(unittest.TestCase):
    def test_parallel_readers_of_one_url_send_one_request(self):
        fetch = fr.Fetcher()
        calls: list[str] = []
        started = threading.Event()

        def read(url):
            calls.append(url)
            started.set()
            time.sleep(0.2)
            return {"url": url}

        with mock.patch.object(fetch, "_read_json", side_effect=read):
            with fr.ThreadPoolExecutor(max_workers=8) as pool:
                results = list(pool.map(fetch.get_json, ["https://example.test/a"] * 8))
        self.assertEqual(calls, ["https://example.test/a"])
        self.assertTrue(all(result == {"url": "https://example.test/a"} for result in results))
        # Callers get copies, so one caller cannot change another's record.
        results[0]["url"] = "changed"
        self.assertEqual(fetch.get_json("https://example.test/a"), {"url": "https://example.test/a"})

    def test_a_failed_read_is_retried(self):
        fetch = fr.Fetcher()
        outcomes = [fr.MinimumRefreshError("timed out"), {"ok": True}]

        def read(url):
            outcome = outcomes.pop(0)
            if isinstance(outcome, Exception):
                raise outcome
            return outcome

        with mock.patch.object(fetch, "_read_json", side_effect=read):
            with self.assertRaisesRegex(fr.MinimumRefreshError, "timed out"):
                fetch.get_json("https://example.test/b")
            self.assertEqual(fetch.get_json("https://example.test/b"), {"ok": True})

    def test_ubuntu_com_keeps_its_connection_bound(self):
        limit = fr.HOST_CONCURRENCY["ubuntu.com"]
        lock = threading.Lock()
        state = {"open": 0, "peak": 0}

        class Response(io.BytesIO):
            def __enter__(self):
                return self

            def __exit__(self, *exc):
                with lock:
                    state["open"] -= 1
                return False

        def opener(request, timeout=None):
            with lock:
                state["open"] += 1
                state["peak"] = max(state["peak"], state["open"])
            time.sleep(0.05)
            return Response(b"{}")

        fetch = fr.Fetcher()
        urls = [f"https://ubuntu.com/security/cves/CVE-2026-{n}.json" for n in range(limit * 4)]
        with mock.patch.object(fr.SAFE_OPENER, "open", side_effect=opener):
            with fr.ThreadPoolExecutor(max_workers=limit * 4) as pool:
                list(pool.map(fetch.get_json, urls))
        self.assertLessEqual(state["peak"], limit)
        self.assertGreater(state["peak"], 1)


class BulletinShellTests(unittest.TestCase):
    def test_scan_exit_codes_under_github_errexit(self):
        import yaml

        path = Path(__file__).resolve().parents[2] / ".github/workflows/minimum-versions-refresh.yml"
        steps = yaml.safe_load(path.read_text())["jobs"]["refresh"]["steps"]
        script = next(s["run"] for s in steps if s.get("id") == "bulletins")
        for code, found, attempts in ((0, "false", 1), (3, "true", 1), (2, None, 3)):
            with self.subTest(code=code), tempfile.TemporaryDirectory() as directory:
                output = Path(directory) / "output"
                stub = (
                    '(printf "attempt\\n" >> "$RUNNER_TEMP/attempts"; '
                    f'exit {code}) > "$report" 2>&1'
                )
                run, replacements = re.subn(
                    r'python3[^\n]+> "\$report" 2>&1', lambda _: stub, script
                )
                self.assertEqual(replacements, 1)
                result = subprocess.run(
                    ["bash", "-e", "-c", "sleep() { :; }\n" + run],
                    env={**os.environ, "RUNNER_TEMP": directory, "GITHUB_OUTPUT": str(output)},
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(result.returncode, 0 if found else 1)
                self.assertEqual(
                    (Path(directory) / "attempts").read_text().splitlines(),
                    ["attempt"] * attempts,
                )
                if found:
                    self.assertEqual(output.read_text(), f"found={found}\n")
                else:
                    self.assertFalse(output.exists())


if __name__ == "__main__":
    unittest.main()


class FetcherDiskCacheTest(unittest.TestCase):
    def test_a_later_attempt_reuses_successful_reads(self) -> None:
        reads = []

        def read(url):
            reads.append(url)
            return None if url.endswith("missing") else {"url": url}

        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(
            os.environ, {"CMAX_REFRESH_CACHE": tmp}
        ):
            for _attempt in range(2):
                fetcher = fr.Fetcher()
                fetcher._read_json = read
                fetcher._read_optional_json = read
                self.assertEqual(fetcher.get_json("https://x/a"), {"url": "https://x/a"})
                self.assertIsNone(fetcher.get_optional_json("https://x/missing"))
        self.assertEqual(reads, ["https://x/a", "https://x/missing"])

    def test_a_failed_read_is_not_kept(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(
            os.environ, {"CMAX_REFRESH_CACHE": tmp}
        ):
            fetcher = fr.Fetcher()
            fetcher._read_json = mock.Mock(side_effect=fr.MinimumRefreshError("down"))
            with self.assertRaises(fr.MinimumRefreshError):
                fetcher.get_json("https://x/a")
            self.assertEqual(list(Path(tmp).iterdir()), [])


class UbuntuUsnIndexTest(unittest.TestCase):
    def test_the_database_maps_onto_the_notice_api_shape(self) -> None:
        raw = {
            "9173-1": {
                "id": "9173-1",
                "timestamp": 1795101184.2340386,
                "cves": ["CVE-2026-1", "https://launchpad.net/bugs/1"],
                "releases": {"noble": {"sources": {"linux": {"version": "6.8.0-151.151"}}}},
            },
            "5185-1": {"id": "USN-5185-1", "timestamp": 1660115229, "releases": {}},
        }
        usns = fr.ubuntu_usn_index(raw)
        self.assertEqual(usns["USN-9173-1"], {
            "id": "USN-9173-1",
            # The ISO time USN-9173-1 carries on ubuntu.com.
            "published": "2026-11-19T15:13:04.234039",
            "release_packages": {
                "noble": [{"name": "linux", "version": "6.8.0-151.151", "is_source": True}]
            },
            "cves": [{"id": "CVE-2026-1"}, {"id": "https://launchpad.net/bugs/1"}],
        })
        self.assertEqual(usns["USN-5185-1"]["published"], "2022-08-10T07:07:09")
        with self.assertRaises(fr.MinimumRefreshError):
            fr.ubuntu_usn_index({})

    def test_newer_api_notices_fill_a_stale_database(self) -> None:
        def notice(n: int, **extra) -> dict:
            return {"id": f"USN-{n}-1", "published": f"2026-11-{n:02}T00:00:00", **extra}

        pages = {
            0: [notice(30, release_packages={"noble": [
                {"name": "linux", "version": "6.8.0-160.160", "is_source": True},
                {"name": "linux-image-generic", "version": "6.8.0-160.160", "is_source": False},
            ]}, cves=[{"id": "CVE-2026-9"}]), {"id": "LSN-0200-1"}, notice(29, is_hidden=True)],
            1: [notice(28), notice(10)],
        }
        urls: list[str] = []

        def get_json(url: str) -> dict:
            urls.append(url)
            return {"notices": pages[int(url.rsplit("offset=", 1)[1]) // 20]}

        usns = fr.ubuntu_usn_catch_up({"USN-10-1": notice(10)}, get_json)
        self.assertEqual(sorted(usns), ["USN-10-1", "USN-28-1", "USN-30-1"])
        self.assertEqual(usns["USN-30-1"]["release_packages"]["noble"], pages[0][0]["release_packages"]["noble"][:1])
        self.assertEqual(usns["USN-30-1"]["cves"], [{"id": "CVE-2026-9"}])
        self.assertEqual(len(urls), 2)
        # A current database overlaps the first page: one request, nothing added.
        self.assertEqual(len(fr.ubuntu_usn_catch_up(dict(usns), get_json)), 3)
        self.assertEqual(len(urls), 3)
        with self.assertRaises(fr.MinimumRefreshError):
            fr.ubuntu_usn_catch_up({}, lambda url: {"notices": [notice(int(url.rsplit("=", 1)[1]))]})
