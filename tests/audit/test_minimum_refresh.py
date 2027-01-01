from __future__ import annotations

import copy
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

import yaml

from cmax import minimum_refresh as fr

REPO_ROOT = Path(__file__).resolve().parents[2]
FIXTURES = Path(__file__).resolve().parent / "fixtures" / "minimum_refresh"
GENERATED = "2026-07-30T00:00:00Z"


def fixture(name: str) -> dict:
    return json.loads((FIXTURES / name).read_text())


def baseline() -> dict:
    return json.loads(_BASELINE_JSON)


def write_baseline(directory) -> Path:
    path = Path(directory) / "minimum-versions.json"
    path.write_text(_BASELINE_JSON)
    return path


def _refresh_workflow_steps() -> list[dict]:
    workflow = yaml.safe_load((REPO_ROOT / ".github/workflows/minimum-versions-refresh.yml").read_text())
    (job,) = workflow["jobs"].values()
    return job["steps"]


def affects(vuln: dict, version: str) -> bool:
    target = fr.version_key(version)
    for entry in vuln.get("affected", []):
        for rng in entry.get("ranges", []):
            introduced = None
            for event in rng.get("events", []):
                if "introduced" in event:
                    introduced = event["introduced"]
                elif "fixed" in event and introduced is not None:
                    if fr.version_key(introduced) <= target < fr.version_key(event["fixed"]):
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
                self.json_by_url[fr.github_release_url(fr.NVIDIA_DRIVER_RELEASE_REPO, version)] = release
        toolkit_doc = self.json_by_url[fr.bulletin_url(2026, 5850)]
        if toolkit_doc.get("_release"):
            self.json_by_url[
                fr.github_release_url(fr.NVIDIA_CONTAINER_TOOLKIT_RELEASE_REPO, "v1.19.1")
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
                raise AssertionError(f"ubuntu-security-api.json has no response for {cve}")
            self.json_by_url[f"{fr.UBUNTU_CVE_URL}{cve}.json"] = ubuntu[cve]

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
        self.usns = {key: value for key, value in self.usns.items() if key.startswith("USN-")}
        for notice in self.usns.values():
            for entries in notice["release_packages"].values():
                entries[:] = [entry for entry in entries if entry.get("is_source")]

        ubuntu_osv = fixture("ubuntu-osv.json")
        for spec in fr.UBUNTU_PACKAGES:
            cve = spec["cve"]
            if cve not in ubuntu_osv["cves"]:
                raise AssertionError(f"ubuntu-osv.json has no record for {cve}")
            self.json_by_url[fr.ubuntu_osv_urls(cve)[0]] = ubuntu_osv["cves"][cve]
        for notice_id, notice in ubuntu_osv["notices"].items():
            self.json_by_url[f"{fr.UBUNTU_OSV_VULN_URL}{notice_id}"] = notice

        # Seed one pre-floor CVE so discovery reads succeed unless a test sets tracker_files=None.
        self.tracker_files: dict[str, str] | None = {
            "retired/CVE-2020-0001": (
                "Candidate: CVE-2020-0001\nPublicDate: 2020-01-01\n"
                "Priority: high\nnoble_linux: released (6.8.0-1.1)\n"
            ),
        }
        self.osv = fixture("osv-runc.json")
        for version, release in self.osv.get("_releases", {}).items():
            self.json_by_url[fr.github_release_url(fr.RUNC_RELEASE_REPO, f"v{version}")] = release
        self.osv_containerd = fixture("osv-containerd.json")
        for version, release in self.osv_containerd.get("_releases", {}).items():
            self.json_by_url[fr.github_release_url(fr.CONTAINERD_RELEASE_REPO, f"v{version}")] = release
        self.md_heads = fixture("nvidia-bulletin-md-heads.json")
        self.changelog_heads: dict[str, str] = {}
        for spec in fr.LINUX_KERNEL_CVE_SPECS:
            record = fixture(f"linux-cna-{spec['cve'].lower()}.json")
            self.json_by_url[fr.linux_cna_record_url(spec["cve"])] = record
            for version, head in record["_changelogHeads"].items():
                url = fr.KERNEL_CHANGELOG.format(major=version.split(".")[0], version=version)
                self.changelog_heads[url] = head
        self.json_by_url[fr.DOCKER_DOCS_CONTENTS] = fixture("docker-docs-release-notes-listing.json")
        self.text_by_url: dict[str, str] = {
            fr.NVHPC_RELEASES_PAGE: (FIXTURES / "nvhpc-releases.html").read_text(),
            fr.docker_release_notes_url(29): (FIXTURES / "docker-release-notes-29.txt").read_text(),
            fr.AMD_SECURITY_INDEX: (FIXTURES / "amd-product-security-index.html").read_text(),
        }
        for sb_id in ("amd-sb-6018", "amd-sb-6024", "amd-sb-6027", "amd-sb-6033", "amd-sb-6034"):
            self.text_by_url[fr.amd_bulletin_page(sb_id)] = (FIXTURES / f"{sb_id}.html").read_text()
        amd_non_instinct = (FIXTURES / "amd-non-instinct.html").read_text()
        for sb_id in ("amd-sb-6025", "amd-sb-6026", "amd-sb-6031", "amd-sb-6032"):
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
            vulns = [
                vuln
                for vuln in copy.deepcopy(self.osv_containerd).get("vulns", [])
                if any(entry["package"]["name"] == package for entry in vuln["affected"])
            ]
        else:
            vulns = copy.deepcopy(self.osv).get("vulns", [])
        version = body.get("version")
        if version:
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


# Build before tests mutate fixtures.
_BASELINE_JSON = fr.serialize(fr.build_minimums(generated=GENERATED, existing={}, fetch=StubFetcher()))


def arch_kids(doc: dict, arch_name: str) -> list[dict]:
    for arch, kids in fr.csaf_arch_branches(doc):
        if arch == arch_name:
            return kids
    raise AssertionError(f"no architecture branch named {arch_name!r}")


class ExtractorTest(unittest.TestCase):
    DISCOVERY_NOW = datetime(2026, 10, 28, tzinfo=timezone.utc)
    CVSS3_VECTORS = {
        9.8: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        9.1: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
        9.0: "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:H",
        8.8: "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
        7.8: "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
    }

    def setUp(self) -> None:
        self.stub = StubFetcher()

    def test_driver_branches_retired_unfixed_and_sources(self) -> None:
        block = fr.nvidia_driver_minimums(fetch=self.stub)
        self.assertEqual(
            block["branches"],
            {"580": "580.178.04", "595": "595.91.07", "610": "610.57.04", "615": "615.71.09"},
        )
        self.assertEqual(block["retiredBranches"], {"535": 5861, "570": 5821, "590": 5821})
        forgeptr = {"cve": "CVE-2026-47501", "upgradeTo": "615", "source": "https://stealthium.io/blog/forgeptr"}
        self.assertEqual(block["unfixedBranches"], {b: forgeptr for b in ("580", "595", "610")})
        self.assertEqual(block["branchSources"], {"580": 5861, "595": 5861, "610": 5861, "615": 5861})
        self.assertEqual([item["aId"] for item in block["sources"]], [5747, 5821, 5861])
        self.assertEqual(block["source"]["aId"], 5861)
        self.assertEqual(block["bulletinBranches"]["5861"], {"580": "580.178.04", "595": "595.91.07", "610": "610.57.04", "615": "615.71.09"})

        # A later bulletin that retires R615 keeps ForgePtr's unfixed branches,
        # which now upgrade to the lowest listed branch above R615.
        def arch(branch: str, fixed: str) -> dict:
            kid = {"category": "product_version", "name": "Tesla", "product": {"name": fixed, "product_id": branch}}
            return {"category": "architecture", "name": f"Linux(R{branch})", "branches": [kid]}

        later = {
            "document": {"title": "later", "tracking": {"id": "5950", "initial_release_date": "2026-12-07T00:00:00Z"}},
            "product_tree": {"branches": [{"category": "vendor", "name": "NVIDIA", "branches": [arch("580", "580.196.11"), arch("620", "620.70.10")]}]},
        }
        refs = [{"year": 2026, "aId": a_id} for a_id in (5747, 5821, 5861)]
        documents = [(ref, self.stub.get_json(fr.bulletin_url(2026, ref["aId"]))) for ref in refs]
        retired = fr.nvidia_driver_minimums(documents=[*documents, ({"year": 2026, "aId": 5950}, later)], fetch=self.stub)
        self.assertEqual(retired["retiredBranches"]["615"], 5950)
        self.assertEqual(retired["unfixedBranches"], {"580": {**forgeptr, "upgradeTo": "620"}})
        self.assertEqual(retired["bulletinBranches"]["5861"], block["bulletinBranches"]["5861"])

        pair = fr.nvidia_driver_minimums(
            refs=[{"year": 2026, "aId": 5747}, {"year": 2026, "aId": 5821}], fetch=self.stub
        )
        self.assertEqual(sorted(pair["branches"]), ["535", "580", "595"])
        self.assertEqual(pair["retiredBranches"], {"570": 5821, "590": 5821})
        self.assertEqual(pair["unfixedBranches"], {})

        # A retired branch leaves `branches` without tripping the downgrade guard.
        data = baseline()
        driver = data["components"]["nvidiaDriver"]
        del driver["branches"]["610"]
        with self.assertRaisesRegex(fr.MinimumRefreshError, "nvidiaDriver.610: branch minimum"):
            fr.verify(data, baseline())
        driver["retiredBranches"]["610"] = 5950
        fr.verify(data, baseline())

    def test_driver_merge_order_and_numeric_comparison(self) -> None:
        newest_first = fr.nvidia_driver_minimums(
            refs=[{"year": 2026, "aId": 5821}, {"year": 2026, "aId": 5747}], fetch=self.stub
        )
        oldest_first = fr.nvidia_driver_minimums(
            refs=[{"year": 2026, "aId": 5747}, {"year": 2026, "aId": 5821}], fetch=self.stub
        )
        for key in ("branches", "branchSources", "floorAvailability", "sources"):
            self.assertEqual(newest_first[key], oldest_first[key])

        for refs in (
            [{"year": 2026, "aId": 5821}, {"year": 2026, "aId": 9999}],
            [{"year": 2026, "aId": 9999}, {"year": 2026, "aId": 5821}],
        ):
            with self.subTest(order=[ref["aId"] for ref in refs]):
                block = fr.nvidia_driver_minimums(refs=refs, fetch=self.stub)
                self.assertEqual((block["branches"]["580"], block["branchSources"]["580"]), ("580.159.03", 5821))

    def test_connectx_trains_and_ga_floor_merge(self) -> None:
        block = fr.connectx_minimums(fetch=self.stub)
        self.assertEqual([str(t) for t in block["trains"]], ["28", "32", "35", "39", "43", "46"])
        self.assertEqual(block["trains"]["35"], 8002)
        self.assertEqual([item["aId"] for item in block["sources"]], [5699])
        self.assertTrue(all(item["status"] == "confirmed" for item in block["floorAvailability"].values()))
        self.assertEqual(fr.connectx_trains_in(fixture("nvidia-connectx-5847.json")), {})

        older = fixture("nvidia-connectx-5699.json")
        newer = copy.deepcopy(older)
        baseline_ranges = fr.connectx_minimums(documents=[({"year": 2026, "aId": 5699}, older)], fetch=self.stub)["gaRanges"]
        selected = baseline_ranges[0]
        for architecture, products in fr.csaf_arch_branches(newer):
            if architecture != selected["architectures"]:
                continue
            for product in products:
                if product["name"] == selected["product"] and product["product"]["name"].endswith(" or newer"):
                    product["product"]["name"] = "99.9999 or newer"
        combined = fr.connectx_minimums(
            documents=[({"year": 2026, "aId": 5700}, newer), ({"year": 2026, "aId": 5699}, older)],
            fetch=self.stub,
        )["gaRanges"]
        expected = copy.deepcopy(baseline_ranges)
        expected[0]["minimum"] = "99.9999"
        self.assertEqual(combined, expected)

    def test_nvidia_csaf_documents_fail_closed(self) -> None:
        self.stub.json_by_url[fr.NVIDIA_CSAF_TREE]["truncated"] = True
        with self.assertRaisesRegex(fr.MinimumRefreshError, "truncated"):
            fr.nvidia_csaf_documents(fetch=self.stub)

        stub = StubFetcher()
        del stub.json_by_url[fr.bulletin_url(2026, 5861)]
        with self.assertRaisesRegex(fr.MinimumRefreshError, "5861"):
            fr.nvidia_csaf_documents(fetch=stub)

    def test_simple_product_minimums_and_catalog_routing(self) -> None:
        cuda = fr.simple_product_minimum(2026, 5755, fetch=self.stub)
        self.assertEqual((cuda["minimum"], cuda["fixAvailability"]["status"]), ("13.1", "confirmed"))

        nct = fr.simple_product_minimum(2026, 5850, product="NVIDIA Container Toolkit", fetch=self.stub)
        self.assertEqual(nct["minimum"], "1.19.1")
        self.assertEqual(nct["cves"], ["CVE-2026-24260"])
        self.assertEqual(nct["fixAvailability"]["available"], "2026-05-21T23:32:36Z")

        documents = fr.nvidia_csaf_documents(fetch=self.stub)
        simple = fr.nvidia_simple_product_minimums(documents, fetch=self.stub)
        dcgm = fr.nvidia_dcgm_minimums(documents, fetch=self.stub)
        virtio = fr.nvidia_virtio_net_minimums(documents)
        self.assertEqual(simple["cudaToolkit"]["source"]["aId"], 5755)
        self.assertEqual(simple["nvidiaContainerToolkit"]["source"]["aId"], 5850)
        self.assertEqual((dcgm["dcgm"]["source"]["aId"], dcgm["dcgmExporter"]["source"]["aId"]), (5857, 5857))
        self.assertEqual(virtio["source"]["aId"], 5815)

    def test_aistore_minimum_joins_both_product_names(self) -> None:
        documents = [
            ({"year": 2026, "aId": 5889}, fixture("nvidia-aistore-5889.json")),
            ({"year": 2026, "aId": 5928}, fixture("nvidia-aistore-5928.json")),
        ]
        aistore = fr.nvidia_simple_product_minimums(documents, fetch=self.stub)["aistore"]
        self.assertEqual((aistore["minimum"], aistore["source"]["aId"]), ("5.1", 5928))
        self.assertEqual([item["aId"] for item in aistore["sources"]], [5889, 5928])
        self.assertIn("CVE-2026-65162", aistore["cves"])
        self.assertIn("CVE-2026-100986", aistore["cves"])
        self.assertEqual(fr.nvidia_simple_product_minimums(documents[:1], fetch=self.stub)["aistore"]["minimum"], "5.0")
        self.assertNotIn("aistore", fr.nvidia_simple_product_minimums([], fetch=self.stub))

    def test_cuda_bulletin_updates_and_unknown_grammar(self) -> None:
        original = copy.deepcopy(self.stub.json_by_url[fr.bulletin_url(2026, 5755)])
        newer = copy.deepcopy(original)
        for _arch, kids in fr.csaf_arch_branches(newer):
            for kid in kids:
                kid["product"]["name"] = kid["product"]["name"].replace("13.1", "13.2")
        blocks = fr.nvidia_simple_product_minimums(
            [({"year": 2026, "aId": 5755}, original), ({"year": 2026, "aId": 5904}, newer)],
            fetch=self.stub,
        )
        self.assertEqual((blocks["cudaToolkit"]["minimum"], blocks["cudaToolkit"]["source"]["aId"]), ("13.2", 5904))
        self.assertEqual([item["aId"] for item in blocks["cudaToolkit"]["sources"]], [5755, 5904])

        # Consistent Update release maps to its own nvcc manifest.
        consistent = copy.deepcopy(original)
        for _arch, kids in fr.csaf_arch_branches(consistent):
            for kid in kids:
                kid["product"]["name"] = (
                    "All versions prior to CUDA Toolkit 13.4 Update 1"
                    if "prior" in kid["product"]["name"]
                    else "CUDA Toolkit 13.4 Update 1"
                )
        self.stub.json_by_url[fr.CUDA_REDIST_MANIFEST.format(release="13.4.1")] = {"cuda_nvcc": {"version": "13.4.59"}}
        self.assertEqual(
            fr.nvidia_simple_product_minimums([({"year": 2026, "aId": 5910}, consistent)], fetch=self.stub)["cudaToolkit"]["minimum"],
            "13.4.59",
        )

        bad = copy.deepcopy(original)
        for _arch, kids in fr.csaf_arch_branches(bad):
            for kid in kids:
                kid["product"]["name"] = "All affected versions"
        with self.assertRaisesRegex(fr.MinimumRefreshError, "cudaToolkit"):
            fr.nvidia_simple_product_minimums([({"year": 2026, "aId": 5904}, bad)], fetch=self.stub)

    def test_unbranded_cuda_update_bulletin_resolves_to_its_nvcc_version(self) -> None:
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
                    {"category": "product_version", "name": "CUDA Toolkit", "product": {"name": "0 to 13.4.1", "product_id": "a"}},
                    {"category": "product_version", "name": "CUDA Toolkit", "product": {"name": "13.4 U1", "product_id": "b"}},
                ]},
                {"category": "architecture", "name": "Linux x86_64, Windows", "branches": [
                    {"category": "product_version", "name": "NVJPEG", "product": {"name": "26.07", "product_id": "c"}},
                ]},
            ]}]},
            "vulnerabilities": [{"cve": "CVE-2026-65160"}],
        }
        self.stub.text_by_url[fr.CUDA_REDIST_INDEX] = "".join(
            f"<a href='redistrib_{v}.json'>redistrib_{v}.json</a>\n"
            for v in ("13.3.1", "13.4.1", "13.4.2", "13.4.3", "13.5.0")
        )
        self.stub.json_by_url[fr.CUDA_REDIST_MANIFEST.format(release="13.4.2")] = {"cuda_nvcc": {"version": "13.4.92"}}
        original = self.stub.json_by_url[fr.bulletin_url(2026, 5755)]
        blocks = fr.nvidia_simple_product_minimums(
            [({"year": 2026, "aId": 5755}, original), ({"year": 2026, "aId": 5910}, doc)],
            fetch=self.stub,
        )
        cuda = blocks["cudaToolkit"]
        # 13.4 U1 (13.4.1) is also listed as affected, so 13.4.2 becomes the floor.
        self.assertEqual((cuda["minimum"], cuda["fixAvailability"]["toolkitRelease"], cuda["source"]["aId"]), ("13.4.92", "13.4.2", 5910))
        self.assertEqual([item["aId"] for item in cuda["sources"]], [5755, 5910])
        self.assertIn("5910", fr.known_bulletin_ids({"components": blocks}))

        del self.stub.json_by_url[fr.CUDA_REDIST_MANIFEST.format(release="13.4.2")]
        with self.assertRaises(fr.MinimumRefreshError):
            fr.nvidia_simple_product_minimums([({"year": 2026, "aId": 5910}, doc)], fetch=self.stub)

    def test_snap4_keeps_one_floor_per_train(self) -> None:
        documents = fr.nvidia_csaf_documents(fetch=self.stub)
        block = fr.nvidia_snap4_minimums(documents)
        self.assertEqual(block["kind"], "releaseLines")
        self.assertEqual(block["lines"], {"4.5": {"fixed": "4.5.5"}, "4.9": {"fixed": "4.9.1"}})
        self.assertEqual(block["cves"], ["CVE-2025-33215", "CVE-2025-33216"])
        self.assertEqual((block["source"]["aId"], block["floorAvailability"]["4.5"]["version"]), (5744, "4.5.5"))
        self.assertEqual(fr.nvidia_snap4_minimums([]), {})

    def test_runc_ladder_ranges_and_query(self) -> None:
        block = fr.runc_ladder(fetch=self.stub)
        self.assertEqual(
            block["ladder"],
            {"0.1": "0.1.0", "1.0": "1.0.3", "1.1": "1.1.14", "1.2": "1.2.8", "1.3": "1.3.6", "1.4": "1.4.3", "1.5": "1.5.0-rc.3"},
        )
        self.assertIn({"introduced": "0", "fixed": "1.3.6"}, block["advisoryRanges"]["GHSA-xjvp-4fhw-gc47"])
        self.assertIn({"introduced": "1.3.0-rc.1", "fixed": "1.3.3"}, block["advisoryRanges"]["GHSA-9493-h29p-rfm2"])
        self.assertIn("GHSA-jfvp-7x6p-h2pv", block["advisories"])
        self.assertFalse([item for item in block["advisories"] if item.startswith("GO-")])
        self.assertNotIn("1.13", block["ladder"])
        self.assertNotIn("packages", block["source"])
        self.assertIsNone(fr._go_module_major(fr.RUNC_PACKAGE))
        self.assertEqual(fr._go_module_major(fr.CONTAINERD_PACKAGES[1]), 2)
        self.assertEqual(len(self.stub.post_bodies), 1)
        body = self.stub.post_bodies[0]
        self.assertNotIn("version", body)
        self.assertEqual(body["package"], {"name": fr.RUNC_PACKAGE, "ecosystem": fr.RUNC_ECOSYSTEM})

    def test_containerd_open_ranges_end_before_the_next_module(self) -> None:
        for package, start, limit in zip(fr.CONTAINERD_PACKAGES, ("0", "2.0.0-0"), ("2.0.0-0", "3.0.0-0")):
            stub = StubFetcher()
            stub.osv_containerd["vulns"].append({
                "id": "GHSA-test", "affected": [{"package": {"name": package},
                    "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}]}],
            })
            ranges = fr.containerd_ladder(fetch=stub)["advisoryRanges"]["GHSA-test"]
            self.assertEqual(ranges, [{"introduced": start, "limit": limit}])

    def test_runc_ladder_filtering_and_ordering(self) -> None:
        withdrawn = StubFetcher()
        for vuln in withdrawn.osv["vulns"]:
            if vuln["id"] == "GHSA-xjvp-4fhw-gc47":
                vuln["withdrawn"] = "2026-08-01T00:00:00Z"
        block = fr.runc_ladder(fetch=withdrawn)
        self.assertNotIn("GHSA-xjvp-4fhw-gc47", block["advisories"])
        self.assertNotIn("GHSA-xjvp-4fhw-gc47", block["advisoryRanges"])
        self.assertEqual(block["ladder"]["1.3"], "1.3.3")

        git_stub = StubFetcher()
        git_stub.osv["vulns"].append({
            "id": "GHSA-git0-0000-0000",
            "published": "2026-01-01T00:00:00Z",
            "affected": [{
                "package": {"name": "github.com/opencontainers/runc", "ecosystem": "Go"},
                "ranges": [{"type": "GIT", "repo": "https://github.com/opencontainers/runc",
                            "events": [{"introduced": "0"}, {"fixed": "aad4c8ec8155c8a72808d7da062d6f9b9e5d8438"}]}],
            }],
        })
        self.assertNotIn("GHSA-git0-0000-0000", fr.runc_ladder(fetch=git_stub)["advisoryRanges"])
        entry = git_stub.osv["vulns"][-1]["affected"][0]["ranges"][0]
        entry.update(type="SEMVER", events=[{"introduced": "0"}, {"limit": "1.0.0"},
                                            {"introduced": "2.0.0"}])
        self.assertEqual(fr.runc_ladder(fetch=git_stub)["advisoryRanges"]["GHSA-git0-0000-0000"],
                         [{"introduced": "0", "limit": "1.0.0"}, {"introduced": "2.0.0"}])

        rc_stub = StubFetcher()
        rc_stub.osv = fixture("osv-runc-rc-vs-stable.json")
        self.assertEqual(fr.runc_ladder(fetch=rc_stub)["ladder"], {"1.5": "1.5.0"})

    def test_the_ladder_follows_every_osv_page(self) -> None:
        pages = [{"vulns": [], "next_page_token": "page-2"}, fixture("osv-runc.json")]

        class PagedStub(StubFetcher):
            def post_json(self, url: str, body: dict):
                self.post_bodies.append(copy.deepcopy(body))
                return copy.deepcopy(pages[len(self.post_bodies) - 1])

        stub = PagedStub()
        block = fr.runc_ladder(fetch=stub)
        self.assertEqual((len(stub.post_bodies), stub.post_bodies[1]["page_token"]), (2, "page-2"))
        self.assertEqual(block["ladder"], fr.runc_ladder(fetch=StubFetcher())["ladder"])

    def test_containerd_ladder_modules_ranges_and_table(self) -> None:
        block = fr.containerd_ladder(fetch=self.stub)
        self.assertEqual(
            block["ladder"],
            {
                "1.2": "1.2.14", "1.3": "1.3.10", "1.4": "1.4.13", "1.5": "1.5.18",
                "1.6": "1.6.38", "1.7": "1.7.36", "2.0": "2.0.13", "2.1": "2.1.9",
                "2.2": "2.2.10", "2.3": "2.3.7", "2.4": "2.4.2",
            },
        )
        self.assertEqual(
            [body["package"] for body in self.stub.post_bodies],
            [{"name": package, "ecosystem": fr.RUNC_ECOSYSTEM} for package in fr.CONTAINERD_PACKAGES],
        )
        for body in self.stub.post_bodies:
            self.assertNotIn("version", body)
        self.assertEqual(block["advisory"], fr.CONTAINERD_ADVISORY)
        self.assertEqual(block["source"]["packages"], list(fr.CONTAINERD_PACKAGES))
        self.assertEqual(sorted(block["floorAvailability"]), sorted(block["ladder"]))
        for branch, availability in block["floorAvailability"].items():
            with self.subTest(branch=branch):
                self.assertEqual((availability["status"], availability["repo"]), ("confirmed", fr.CONTAINERD_RELEASE_REPO))

        self.assertEqual(len(block["advisories"]), len(set(block["advisories"])))
        self.assertFalse([item for item in block["advisories"] if item.startswith("GO-")])
        ranges = block["advisoryRanges"]["GHSA-pg57-6jwg-q645"]
        self.assertIn({"introduced": "0", "fixed": "1.7.36"}, ranges)
        self.assertIn({"introduced": "2.0.0", "fixed": "2.0.13"}, ranges)

        # v2 module "introduced: 0" must start at 2.0.0-0 so it does not cover 1.x releases.
        v2_ranges = block["advisoryRanges"]["GHSA-265r-hfxg-fhmg"]
        self.assertIn({"introduced": "2.0.0-0", "fixed": "2.0.4"}, v2_ranges)
        self.assertIn({"introduced": "0", "fixed": "1.6.38"}, v2_ranges)
        for vuln_id, entries in block["advisoryRanges"].items():
            for entry in entries:
                if entry["introduced"] == "0":
                    with self.subTest(advisory=vuln_id):
                        self.assertLess(fr.version_key(entry["fixed"]), fr.version_key("2.0.0-0"))

        data = fr.build_minimums(generated=GENERATED, existing={}, fetch=StubFetcher())
        self.assertEqual(data["components"]["containerd"]["kind"], "ladder")
        self.assertEqual(data["components"]["containerd"]["ladder"], block["ladder"])

    def test_virtio_net_and_dcgm_bulletins(self) -> None:
        virtio = fr.virtio_net_minimums(2026, 5815, fetch=self.stub)
        self.assertEqual(virtio["cves"], ["CVE-2026-65094"])
        self.assertEqual(
            virtio["lines"],
            {
                "GA": {"fixed": "25.10.6"},
                "LTS23": {"fixed": "23.10.23", "legacyAffectedThrough": "1.7.21"},
                "LTS24": {"fixed": "24.10.50"},
                "LTS25": {"fixed": "25.10.2"},
            },
        )

        blocks = fr.bulletin_product_minimums(2026, 5857, fr.DCGM_PRODUCTS, fetch=self.stub)
        self.assertEqual(sorted(blocks), ["dcgm", "dcgmExporter"])
        self.assertEqual((blocks["dcgm"]["minimum"], blocks["dcgmExporter"]["minimum"]), ("4.5.3", "4.8.2"))
        for key in ("dcgm", "dcgmExporter"):
            self.assertEqual(blocks[key]["fixAvailability"]["available"], "2026-05-07T00:28:58Z")
        self.assertEqual(blocks["dcgm"]["cves"], ["CVE-2026-47483"])
        self.assertEqual(blocks["dcgm"]["cves"], blocks["dcgmExporter"]["cves"])
        self.assertEqual(blocks["dcgm"]["source"], blocks["dcgmExporter"]["source"])
        self.assertEqual(blocks["dcgm"]["source"]["aId"], 5857)

    def test_bad_epoll_uses_release_and_source_package_specific_fixes(self) -> None:
        noble = fr.ubuntu_minimums(fetch=self.stub)
        self.assertEqual(noble["packages"]["linuxBadEpollNvidia617"]["fixed"], "6.17.0-1031.31")
        self.assertEqual(noble["packages"]["linuxBadEpollNvidia617"]["package"], "linux-nvidia-6.17")
        self.assertEqual(noble["packages"]["linuxBadEpoll"]["fixed"], "6.8.0-137.137")

        jammy = fr.ubuntu_minimums(
            codename="jammy",
            specs=({"key": "linuxBadEpoll", "cve": "CVE-2026-46242", "package": "linux-hwe-6.8"},),
            package_policy=(),
            fetch=self.stub,
        )
        self.assertEqual((jammy["releaseVersion"], jammy["packages"]["linuxBadEpoll"]["fixed"]), ("22.04", "6.8.0-138.138~22.04.1"))

        resolute = fr.ubuntu_minimums(
            codename="resolute", specs=fr.UBUNTU_RESOLUTE_PACKAGES, package_policy=(), fetch=self.stub
        )
        self.assertEqual((resolute["release"], resolute["releaseVersion"]), ("resolute", "26.04"))
        bad_epoll = resolute["packages"]["linuxBadEpoll"]
        self.assertEqual((bad_epoll["fixed"], bad_epoll["package"], bad_epoll["source"]["id"]), ("7.0.0-28.28", "linux", "USN-8566-1"))
        fragnesia = resolute["packages"]["linuxFragnesia"]
        self.assertEqual((fragnesia["fixed"], fragnesia["abi"]), ("7.0.0-22.22", 22))
        self.assertEqual(fragnesia["relatedCves"], ["CVE-2026-43284", "CVE-2026-43500"])
        self.assertEqual(noble["packages"]["linuxFragnesia"]["fixed"], "6.8.0-124.124")

    def test_pwnescape_refresh_states_release_and_verify_guards(self) -> None:
        data = fr.build_minimums(generated=GENERATED, existing={}, fetch=self.stub)
        for component, source, state, fixed in (
            ("ubuntuNoble", "linux", "pending", "6.8.0-149.149i1"),
            ("ubuntuResolute", "linux", "pending", "7.0.0-43.43i1"),
            ("ubuntuJammy", "linux-hwe-6.8", "needed", ""),
        ):
            entry = data["components"][component]["packages"]["linuxPwnescape"]
            self.assertEqual((entry["cve"], entry["package"], entry["status"], entry["fixed"]), ("CVE-2026-99999", source, state, fixed))
            if fixed:
                self.assertEqual(entry["fixAvailability"]["status"], "unconfirmed")

        fresh = StubFetcher()
        record = fresh.json_by_url[fr.ubuntu_osv_urls("CVE-2026-99999")[0]]
        record["affected"][0]["ranges"][0]["events"].append({"fixed": "6.8.0-150.150"})
        released = fr.ubuntu_entry("CVE-2026-99999", "linux", "noble", fetch=fresh)
        self.assertEqual((released["status"], released["fixed"]), ("released", "6.8.0-150.150"))

        old = baseline()
        for state in ("needs-triage", "ignored", "not-found"):
            mutated = baseline()
            mutated["components"]["ubuntuJammy"]["packages"]["linuxPwnescape"]["status"] = state
            with self.subTest(state=state), self.assertRaises(fr.MinimumRefreshError):
                fr.verify(mutated, old)
        old["components"]["ubuntuNoble"]["packages"]["linuxPwnescape"].update(status="released", fixed="6.8.0-150.150")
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
            self.assertEqual(
                (ovs["cve"], ovs["package"], ovs["status"], ovs["fixed"], ovs["abi"]),
                ("CVE-2026-64531", "linux", "released", fixed, abi),
            )
            self.assertIs(ovs["allowUnfixed"], True)
            cgroup = packages["linuxCgroupWriteback"]
            self.assertEqual((cgroup["cve"], cgroup["status"]), ("CVE-2026-64378", "needed"))
            self.assertFalse(cgroup.get("fixed"))
            self.assertIs(cgroup["allowUnfixed"], True)
        for component, fixed, abi, notice in (
            ("ubuntuNoble", "6.8.0-136.136", 136, "USN-8567-1"),
            ("ubuntuJammy", "5.15.0-186.196", 186, "USN-8575-1"),
        ):
            sctp = data["components"][component]["packages"]["linuxSctpSendall"]
            self.assertEqual(
                (sctp["cve"], sctp["package"], sctp["status"], sctp["fixed"], sctp["abi"], sctp["source"]["id"]),
                ("CVE-2026-46227", "linux", "released", fixed, abi, notice),
            )
            self.assertIs(sctp["allowUnfixed"], True)
        fr.verify(data, data)

        real = fr.ubuntu_entry

        def pending(cve, package, codename, fetch=None):
            entry = real(cve, package, codename, fetch=fetch)
            if (cve, codename) == ("CVE-2026-64378", "jammy"):
                entry.update(status="pending", fixed="5.15.0-217.227i1", fixAvailability={"status": "unconfirmed"})
            return entry

        with mock.patch.object(fr, "ubuntu_entry", side_effect=pending):
            cgroup = fr.build_minimums(generated=GENERATED, existing={}, fetch=self.stub)["components"]["ubuntuJammy"]["packages"]["linuxCgroupWriteback"]
        self.assertEqual((cgroup["status"], cgroup["fixed"], cgroup["trackerNote"]), ("pending", "", "5.15.0-217.227i1"))
        self.assertFalse({"abi", "fixAvailability"} & set(cgroup))

    def test_sctp_sendall_publishes_one_row_per_kernel_source_package(self) -> None:
        spec = fr.UBUNTU_ALL_KERNEL_CVE_PACKAGES[0]
        self.assertEqual(spec["key"], "linuxSctpSendall")
        rows = {
            codename: fr.ubuntu_kernel_cve_rows(spec, codename, fetch=fr._MemoFetcher(StubFetcher()))
            for codename in ("jammy", "noble", "resolute")
        }
        self.assertEqual(set(rows["jammy"]), {"linuxSctpSendall", "linuxSctpSendallHwe6_8"})
        self.assertEqual(set(rows["resolute"]), {"linuxSctpSendall"})
        self.assertEqual(
            set(rows["noble"]),
            {
                "linuxSctpSendall", "linuxSctpSendallLowlatency", "linuxSctpSendallNvidia",
                "linuxSctpSendallNvidia6_17", "linuxSctpSendallHwe6_17",
                "linuxSctpSendallAzureNvidia", "linuxSctpSendallAws7_0",
            },
        )
        for codename_rows in rows.values():
            for entry in codename_rows.values():
                self.assertEqual((entry["kernelGroup"], entry["cve"]), ("linuxSctpSendall", "CVE-2026-46227"))
                self.assertIs(entry["allowUnfixed"], True)
        hwe = rows["jammy"]["linuxSctpSendallHwe6_8"]
        self.assertEqual((hwe["package"], hwe["status"], hwe["abi"], hwe["kernelFamily"], hwe["source"]["id"]), ("linux-hwe-6.8", "released", 136, "6.8", "USN-8619-1"))
        self.assertEqual(hwe["kernelFlavors"], ["generic", "generic-64k"])
        nvidia = rows["noble"]["linuxSctpSendallNvidia"]
        self.assertEqual((nvidia["abi"], nvidia["kernelFamily"], nvidia["kernelFlavors"]), (1059, "6.8", ["nvidia", "nvidia-64k"]))
        self.assertEqual(rows["noble"]["linuxSctpSendallLowlatency"]["kernelFlavors"], ["lowlatency", "lowlatency-64k"])
        eol = rows["noble"]["linuxSctpSendallNvidia6_17"]
        self.assertEqual((eol["status"], eol["fixed"], eol["kernelFamily"], eol["trackerNote"]), ("ignored", "", "6.17", "end of life, was needed"))
        self.assertNotIn("abi", eol)
        pending = rows["noble"]["linuxSctpSendallAzureNvidia"]
        self.assertEqual((pending["status"], pending["fixed"], pending["trackerNote"]), ("pending", "", "6.8.0-1046.49"))
        self.assertEqual(rows["noble"]["linuxSctpSendallHwe6_17"]["status"], "needed")
        self.assertEqual(rows["noble"]["linuxSctpSendallAws7_0"]["status"], "not-affected")
        self.assertEqual(rows["resolute"]["linuxSctpSendall"]["abi"], 28)

    def test_ipv4_inet_opt_rows_and_shipped_table(self) -> None:
        spec = next(s for s in fr.UBUNTU_ALL_KERNEL_CVE_PACKAGES if s["cve"] == "CVE-2026-98432")
        self.assertEqual(spec["key"], "linuxIpv4InetOptUaf")
        rows = {
            codename: fr.ubuntu_kernel_cve_rows(spec, codename, fetch=fr._MemoFetcher(StubFetcher()))
            for codename in ("jammy", "noble", "resolute")
        }
        self.assertEqual(set(rows["jammy"]), {"linuxIpv4InetOptUaf", "linuxIpv4InetOptUafHwe6_8", "linuxIpv4InetOptUafNvidia", "linuxIpv4InetOptUafAws"})
        self.assertEqual(set(rows["noble"]), {"linuxIpv4InetOptUaf", "linuxIpv4InetOptUafHwe6_17", "linuxIpv4InetOptUafNvidia", "linuxIpv4InetOptUafNvidia6_17", "linuxIpv4InetOptUafAws"})
        self.assertEqual(set(rows["resolute"]), {"linuxIpv4InetOptUaf", "linuxIpv4InetOptUafNvidia", "linuxIpv4InetOptUafAws"})
        for codename, codename_rows in rows.items():
            for key, entry in codename_rows.items():
                with self.subTest(codename=codename, key=key):
                    self.assertEqual((entry["cve"], entry["kernelGroup"], entry["fixed"]), ("CVE-2026-98432", "linuxIpv4InetOptUaf", ""))
                    self.assertIn(entry["status"], {"needed", "pending", "ignored"})
                    self.assertNotIn("abi", entry)
        for codename, note in (("jammy", "5.15.0-203.213"), ("noble", "6.8.0-149.149"), ("resolute", "7.0.0-43.43")):
            ga = rows[codename]["linuxIpv4InetOptUaf"]
            self.assertEqual((ga["status"], ga["trackerNote"]), ("pending", note))
        self.assertEqual(rows["noble"]["linuxIpv4InetOptUafNvidia6_17"]["status"], "ignored")
        self.assertEqual(rows["noble"]["linuxIpv4InetOptUafHwe6_17"]["status"], "needed")

        shipped = fr.load_table(Path(fr.__file__).resolve().parent / fr.DEFAULT_RELATIVE_PATH)
        for component in ("ubuntuJammy", "ubuntuNoble", "ubuntuResolute"):
            with self.subTest(component=component):
                packages = shipped["components"][component]["packages"]
                ga = packages["linuxIpv4InetOptUaf"]
                self.assertEqual((ga["cve"], ga["package"]), ("CVE-2026-98432", "linux"))
                self.assertGreater(sum(e.get("kernelGroup") == "linuxIpv4InetOptUaf" for e in packages.values()), 1)

    @staticmethod
    def search_record(cve: str, priority: str, cvss3: float | None, published: str, linux: dict[str, str], status: str = "active") -> dict:
        return {
            "id": cve,
            "priority": priority,
            "cvss3": cvss3,
            "published": f"{published}T00:00:00",
            "status": status,
            "packages": [{
                "name": "linux",
                "statuses": [{"release_codename": c, "status": s, "description": ""} for c, s in linux.items()],
            }],
        }

    def add_tracker_cve(self, cve: str, priority: str, cvss3: float | None, published: str, linux: dict[str, str], directory: str = "active") -> None:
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
        self.stub.json_by_url[f"{fr.UBUNTU_OSV_RAW_URL}{cve.split('-')[1]}/UBUNTU-{cve}.json"] = {
            "id": f"UBUNTU-{cve}",
            "severity": [
                {"type": "CVSS_V4", "score": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N"},
                {"type": "CVSS_V3", "score": self.CVSS3_VECTORS[cvss3]},
                {"type": "Ubuntu", "score": priority},
            ],
        }

    def add_unseen_kernel_cve(self) -> None:
        cve = "CVE-2026-12345"
        self.add_tracker_cve(cve, "critical", None, "2026-10-20", {"noble": "needed", "resolute": "pending (7.0.0-43.43)"})
        self.stub.tracker_files[f"active/{cve}"] += (
            "noble_linux-nvidia: needs-triage\nresolute_linux-nvidia: needed\nnoble_linux-hwe-6.17: not-affected\n"
        )
        self.stub.json_by_url[f"{fr.UBUNTU_CVE_URL}{cve}.json"] = {
            "id": cve,
            "priority": "medium",
            "notices": [],
            "packages": [
                {"name": name, "statuses": [{"release_codename": c, "status": "needs-triage", "description": ""} for c in ("noble", "resolute")]}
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
            (self.search_record("CVE-2026-7", "critical", 9.8, "2026-10-20", {"jammy": "DNE", "noble": "not-affected", "focal": "needed"}), False),
            (self.search_record("CVE-2026-8", "critical", 9.8, "2026-10-20", listed, status="rejected"), False),
        )
        for record, selected in cases:
            with self.subTest(cve=record["id"]):
                self.assertIs(fr.ubuntu_kernel_cve_selected(record), selected)

    def test_kernel_cve_discovery_reads_the_tracker_back_to_the_floor(self) -> None:
        self.assertEqual(fr.ubuntu_discovery_floor(self.DISCOVERY_NOW), "2026-10-01")
        self.assertEqual(fr.ubuntu_discovery_floor(datetime(2026, 12, 15, tzinfo=timezone.utc)), "2026-11-15")
        listed = {"noble": "needed"}
        for n in range(3):
            self.add_tracker_cve(f"CVE-2026-{900 + n}", "high", 7.8, "2026-10-25", listed)
        self.add_tracker_cve("CVE-2026-950", "high", 9.8, "2026-10-21", listed)
        self.add_tracker_cve("CVE-2026-951", "high", 9.1, "2026-10-02", {"noble": "released (6.8.0-9.9)"}, directory="retired")
        self.add_tracker_cve("CVE-2026-800", "high", 9.8, "2026-09-30", listed)
        self.add_tracker_cve("CVE-2026-952", "high", None, "2026-10-22", listed)
        self.add_tracker_cve("CVE-2026-953", "medium", 9.8, "2026-10-22", listed)
        self.add_tracker_cve("CVE-2026-954", "high", 9.8, "2026-10-22", {"jammy": "DNE", "noble": "not-affected", "focal": "needed"})
        self.add_tracker_cve("CVE-2026-12345", "critical", None, "2026-10-20", listed)

        self.assertEqual(
            fr.discover_ubuntu_kernel_cves(fetch=self.stub, now=self.DISCOVERY_NOW),
            ["CVE-2026-950", "CVE-2026-951", "CVE-2026-12345"],
        )
        osv = {url.rsplit("/", 1)[1] for url in self.stub.calls if url.startswith(fr.UBUNTU_OSV_RAW_URL)}
        self.assertEqual(osv, {
            "UBUNTU-CVE-2026-900.json", "UBUNTU-CVE-2026-901.json", "UBUNTU-CVE-2026-902.json",
            "UBUNTU-CVE-2026-950.json", "UBUNTU-CVE-2026-951.json", "UBUNTU-CVE-2026-952.json",
        })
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
                    {"release_codename": "bionic", "status": "ignored", "description": "end of standard support, was needed"},
                    {"release_codename": "jammy", "status": "needed", "description": ""},
                    {"release_codename": "noble", "status": "pending", "description": "6.8.0-148.148"},
                ]},
                {"name": "linux-fips", "statuses": [{"release_codename": "noble", "status": "pending", "description": "6.8.0-148.148+fips1"}]},
                {"name": "linux-realtime", "statuses": [{"release_codename": "noble", "status": "pending", "description": "6.8.1-1063.64"}]},
                {"name": "linux-bluefield", "statuses": [{"release_codename": "noble", "status": "DNE", "description": ""}]},
            ],
        })
        rejected = fr.ubuntu_tracker_record("Candidate: CVE-2026-7\nPublicDate: unknown\nDescription:\n ** REJECT **\n")
        self.assertEqual((rejected["status"], rejected["published"]), ("rejected", ""))
        self.assertIsNone(fr.ubuntu_tracker_record("Candidate: \nPriority: high\n"))

    def test_a_timed_out_cve_record_falls_back_to_the_tracker_file(self) -> None:
        cve = "CVE-2026-12345"
        self.add_tracker_cve(cve, "critical", None, "2026-10-20", {"noble": "pending (6.8.0-999.999)"})
        self.stub.json_by_url.pop(f"{fr.UBUNTU_CVE_URL}{cve}.json", None)
        doc = fr.ubuntu_cve_doc(cve, fetch=self.stub)
        self.assertEqual((fr._linux_states(doc)["noble"], doc["notices"]), ("pending", []))
        self.assertTrue(fr.ubuntu_kernel_cve_listed(cve, "noble", fetch=self.stub))
        entry, notices = fr._ubuntu_api_entry(cve, "linux", "noble", self.stub)
        self.assertEqual((entry["status"], entry["fixed"], notices), ("pending", "6.8.0-999.999", []))
        self.assertEqual(self.stub.calls.count(f"{fr.UBUNTU_CVE_URL}{cve}.json"), 1)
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
            found = fetch.grep_git_files(url, "^Priority:[[:space:]]*(critical|high)[[:space:]]*$", ("active", "retired"))
            self.assertEqual(sorted(found), ["active/CVE-2026-1", "retired/CVE-2026-3"])
            self.assertEqual(
                fetch.read_git_files(url, ["retired/CVE-2026-1", "active/CVE-2026-2"]),
                {"active/CVE-2026-2": "Candidate: CVE-2026-2\nPriority: low\n"},
            )
            self.assertEqual(len(fetch.__dict__["_git_clones"]), 1)
            for clone in fetch.__dict__["_git_clones"].values():
                clone.cleanup()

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
        self.add_tracker_cve(cve, "critical", None, "2026-10-20", {"noble": "released (6.8.0-999.999)"})

        def usn(notice_id: str, published: str, listed: str) -> None:
            self.stub.usns[notice_id] = {"id": notice_id, "published": published, "release_packages": {}, "cves": [{"id": listed}]}

        for n in range(19):
            usn(f"USN-9{n:03d}-1", f"2026-10-{n % 28 + 1:02d}T00:00:00", cve)
        usn("USN-1-1", "2026-10-01T00:00:00", "CVE-2026-1")
        usn("USN-8999-1", "2026-09-30T00:00:00", cve)
        ids = [notice["id"] for notice in fr.ubuntu_cve_doc(cve, fetch=self.stub)["notices"]]
        self.assertEqual((len(ids), ids[0]), (20, "USN-8999-1"))
        self.assertNotIn("USN-1-1", ids)

    def test_cvss3_base_scores(self) -> None:
        for score, vector in self.CVSS3_VECTORS.items():
            with self.subTest(vector=vector):
                self.assertEqual(fr.cvss3_base_score(vector), score)
        for vector, expected in (
            ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H", 9.9),
            ("CVSS:3.0/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N", 3.1),
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
            ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N", None),
            ("CVSS:3.1/AV:N", None),
            ("", None),
        ):
            with self.subTest(vector=vector):
                self.assertEqual(fr.cvss3_base_score(vector), expected)

    def test_kernel_cve_discovery_fail_closed_and_skips_named(self) -> None:
        self.stub.tracker_files = None
        with self.assertRaisesRegex(fr.MinimumRefreshError, "ubuntu-cve-tracker"):
            fr.discover_ubuntu_kernel_cves(fetch=self.stub, now=self.DISCOVERY_NOW)

        self.stub.tracker_files = {}
        with self.assertRaisesRegex(fr.MinimumRefreshError, "lists no critical or high"):
            fr.discover_ubuntu_kernel_cves(fetch=self.stub, now=self.DISCOVERY_NOW)

        self.add_tracker_cve("CVE-2026-950", "high", 9.8, "2026-10-21", {"noble": "needed"})
        with (
            mock.patch.object(self.stub, "get_optional_json", side_effect=fr.MinimumRefreshError("cannot fetch OSV: HTTP 500")),
            self.assertRaisesRegex(fr.MinimumRefreshError, "HTTP 500"),
        ):
            fr.discover_ubuntu_kernel_cves(fetch=self.stub, now=self.DISCOVERY_NOW)

        stub = StubFetcher()
        self.stub = stub
        self.add_tracker_cve("CVE-2026-98432", "high", 9.8, "2026-10-15", {"noble": "pending"})
        self.assertEqual(fr.ubuntu_discovered_kernel_specs({}, fetch=stub, now=self.DISCOVERY_NOW), ())

    def test_an_unseen_kernel_cve_reaches_the_table_and_the_audit(self) -> None:
        self.add_unseen_kernel_cve()
        table = fr.build_minimums(generated=GENERATED, existing=baseline(), fetch=self.stub, now=self.DISCOVERY_NOW)
        components = table["components"]
        noble = components["ubuntuNoble"]["packages"]
        resolute = components["ubuntuResolute"]["packages"]
        self.assertFalse([k for k in components["ubuntuJammy"]["packages"] if k.startswith("linuxCve")])
        self.assertEqual(
            {k: v["status"] for k, v in noble.items() if k.startswith("linuxCve2026_12345")},
            {"linuxCve2026_12345": "needed", "linuxCve2026_12345Nvidia": "needs-triage", "linuxCve2026_12345Hwe6_17": "not-affected"},
        )
        self.assertEqual(
            {k: v["status"] for k, v in resolute.items() if k.startswith("linuxCve2026_12345")},
            {"linuxCve2026_12345": "pending", "linuxCve2026_12345Nvidia": "needed"},
        )
        for entry in (*noble.values(), *resolute.values()):
            if entry.get("kernelGroup") == "linuxCve2026_12345":
                self.assertIs(entry["discovered"], True)
                self.assertEqual((entry["cve"], entry["fixed"], entry["priority"]), ("CVE-2026-12345", "", "critical"))

        script = Path(fr.__file__).resolve().parent / "scripts/1-audit/ubuntu_kernel_cves.py"
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "minimum-versions.json"
            path.write_text(fr.serialize(table))
            env = {**os.environ, "CLUSTERMAX_MINIMUM_VERSIONS": str(path)}
            for release, kernel, status, expected in (
                ("24.04", "6.8.0-999-generic", "pass", "CVE-2026-12345"),
                ("26.04", "7.0.0-999-generic", "pass", "CVE-2026-12345"),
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

    def test_discovered_kernel_cve_persistence_and_priority_drop(self) -> None:
        self.add_unseen_kernel_cve()
        first = fr.build_minimums(generated=GENERATED, existing=baseline(), fetch=self.stub, now=self.DISCOVERY_NOW)
        later = datetime(2026, 12, 15, tzinfo=timezone.utc)
        second = fr.build_minimums(generated=GENERATED, existing=first, fetch=self.stub, now=later)
        self.assertIn("linuxCve2026_12345", second["components"]["ubuntuNoble"]["packages"])

        dropped = copy.deepcopy(first)
        del dropped["components"]["ubuntuNoble"]["packages"]["linuxCve2026_12345"]
        with self.assertRaisesRegex(fr.MinimumRefreshError, "CVE-2026-12345 disappeared"):
            fr.verify(dropped, first)

        assert self.stub.tracker_files is not None
        tracker = self.stub.tracker_files["active/CVE-2026-12345"]
        for priority, cvss3, kept in (("high", 9.8, True), ("high", 7.8, False), ("medium", None, False)):
            with self.subTest(priority=priority, cvss3=cvss3):
                self.stub.tracker_files["active/CVE-2026-12345"] = tracker.replace("Priority: critical", f"Priority: {priority}")
                self.stub.json_by_url.pop(f"{fr.UBUNTU_OSV_RAW_URL}2026/UBUNTU-CVE-2026-12345.json", None)
                if cvss3 is not None:
                    self.add_osv_score("CVE-2026-12345", priority, cvss3)
                self.stub.__dict__.pop("_memo_values", None)
                rebuilt = fr.build_minimums(generated=GENERATED, existing=first, fetch=self.stub, now=later)
                packages = rebuilt["components"]["ubuntuNoble"]["packages"]
                self.assertEqual("linuxCve2026_12345" in packages, kept)
                self.assertEqual(any(k.startswith("linuxCve2026_12345") for k in packages), kept)

    def test_the_table_stays_below_the_client_fetch_limit(self) -> None:
        from cmax import minimum_sync

        self.assertLess(fr.TABLE_SIZE_LIMIT, minimum_sync.MAX_BYTES)
        shipped = (Path(fr.__file__).resolve().parent / fr.DEFAULT_RELATIVE_PATH).read_bytes()
        self.assertLess(len(shipped), fr.TABLE_SIZE_LIMIT)
        old = baseline()
        with mock.patch.object(fr, "TABLE_SIZE_LIMIT", 1000), self.assertRaisesRegex(fr.MinimumRefreshError, "client fetch limit"):
            fr.verify(baseline(), old)

    def test_kernel_row_identity_and_state_verification(self) -> None:
        for package, expected in {
            "linux": ("6.8", ["generic", "generic-64k"]),
            "linux-hwe-6.17": ("6.17", ["generic", "generic-64k"]),
            "linux-lowlatency-hwe-6.8": ("6.8", ["lowlatency", "lowlatency-64k"]),
            "linux-aws-fips": ("6.8", ["aws-fips", "aws-fips-64k"]),
            "linux-nvidia-tegra": ("6.8", ["nvidia-tegra", "nvidia-tegra-64k"]),
            "linux-riscv": None,
            "linux-riscv-6.14": None,
        }.items():
            with self.subTest(package=package):
                self.assertEqual(fr.ubuntu_kernel_identity(package, "noble"), expected)
        self.assertEqual(fr.ubuntu_kernel_row_key("linuxSctpSendall", "linux-lowlatency-hwe-6.8"), "linuxSctpSendallLowlatencyHwe6_8")

        old = baseline()
        # Discovered rows allow needs-triage; named rows reject it.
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

        for state in ("ignored", "deferred", "not-affected", "needed", "pending"):
            data = baseline()
            data["components"]["ubuntuNoble"]["packages"]["linuxSctpSendallNvidia6_17"] = {
                "cve": "CVE-2026-46227", "package": "linux-nvidia-6.17",
                "status": state, "fixed": "", "allowUnfixed": True,
                "kernelGroup": "linuxSctpSendall", "kernelFamily": "6.17",
                "kernelFlavors": ["nvidia", "nvidia-64k"],
            }
            with self.subTest(kernel_state=state):
                fr.verify(data, old)
        data = baseline()
        data["components"]["ubuntuNoble"]["packages"]["linuxSctpSendallNvidia6_17"] = {
            "cve": "CVE-2026-46227", "package": "linux-nvidia-6.17",
            "status": "needs-triage", "fixed": "", "allowUnfixed": True,
            "kernelGroup": "linuxSctpSendall",
        }
        with self.assertRaisesRegex(fr.MinimumRefreshError, "linuxSctpSendallNvidia6_17"):
            fr.verify(data, old)

        for state in ("needs-triage", "ignored", "not-found"):
            data = baseline()
            data["components"]["ubuntuJammy"]["packages"]["linuxCgroupWriteback"]["status"] = state
            with self.subTest(ga_state=state), self.assertRaisesRegex(fr.MinimumRefreshError, "linuxCgroupWriteback"):
                fr.verify(data, old)
        data = baseline()
        data["components"]["ubuntuNoble"]["packages"]["linuxOpenvswitchNestedActions"].update(status="needed", fixed="")
        with self.assertRaisesRegex(fr.MinimumRefreshError, "released fix 6.8.0-138.138"):
            fr.verify(data, old)
        pending = copy.deepcopy(data)
        pending["components"]["ubuntuNoble"]["packages"]["linuxOpenvswitchNestedActions"].update(status="pending", fixed="6.8.0-139.139")
        fr.verify(data, pending)
        # A released per-kernel fix the tracker later marks not-affected follows the tracker.
        row = {"cve": "CVE-2026-46227", "package": "linux-nvidia-6.17", "status": "released", "fixed": "6.17.0-1010.10",
               "allowUnfixed": True, "kernelGroup": "linuxSctpSendall", "kernelFamily": "6.17", "kernelFlavors": ["nvidia"]}
        released, data = baseline(), baseline()
        released["components"]["ubuntuNoble"]["packages"]["linuxSctpSendallNvidia6_17"] = row
        data["components"]["ubuntuNoble"]["packages"]["linuxSctpSendallNvidia6_17"] = {**row, "status": "not-affected", "fixed": ""}
        fr.verify(data, released)

    def test_ubuntu_noble_packages(self) -> None:
        osv_url = fr.ubuntu_osv_urls("CVE-2024-3446")[0]
        self.stub.json_by_url[osv_url]["related"] = [
            "USN-unreadable", "USN-malformed", *self.stub.json_by_url[osv_url]["related"],
        ]
        self.stub.json_by_url[f"{fr.UBUNTU_OSV_VULN_URL}USN-malformed"] = {
            "id": "USN-malformed", "published": "2025-09-01T00:00:00Z", "affected": "not a list",
        }
        block = fr.ubuntu_minimums(fetch=self.stub)
        qemu = block["packages"]["qemu"]
        self.assertEqual((qemu["fixed"], qemu["source"]["id"], qemu["released"], qemu["cve"]), ("1:8.2.2+ds-0ubuntu1.16", "USN-8161-1", "2026-04-09T14:22:10.893048", "CVE-2024-3446"))
        linux = block["packages"]["linux"]
        self.assertEqual((linux["fixed"], linux["abi"], linux["source"]["id"], linux["coverage"]["matchedNotices"], linux["cveCount"]), ("6.8.0-147.147", 147, "USN-8917-1", 3, 2))
        self.assertEqual(block["packages"]["linuxVmscape"]["source"]["id"], "USN-7861-1")
        self.assertEqual(block["packages"]["linuxFragnesia"]["abi"], 124)
        self.assertEqual((block["packages"]["linuxJanuscape"]["status"], block["packages"]["linuxJanuscape"]["fixAvailability"]["status"]), ("pending", "unconfirmed"))
        api_calls = [url for url in self.stub.calls if url.startswith(fr.UBUNTU_CVE_URL)]
        self.assertCountEqual(api_calls, [
            f"{fr.UBUNTU_CVE_URL}{cve}.json"
            for cve in ("CVE-2026-99999", "CVE-2026-46242", "CVE-2026-46300", "CVE-2026-53359", "CVE-2026-64378", "CVE-2026-46227", "CVE-2026-98432")
        ])

    def test_ubuntu_notice_discovery_requires_an_exact_source_package(self) -> None:
        for notice in self.stub.usns.values():
            for entry in notice["release_packages"].get("noble", []):
                if entry["name"] == "qemu":
                    entry["name"] = "qemu-utils"
        with self.assertRaisesRegex(fr.MinimumRefreshError, "no qemu source-package"):
            fr.ubuntu_package_notices("qemu", fetch=self.stub)

    def test_ubuntu_osv_mirror_and_api_fallbacks(self) -> None:
        # GitHub OSV mirror fallback.
        stub = StubFetcher()
        api_url, mirror_url = fr.ubuntu_osv_urls("CVE-2024-3446")
        stub.json_by_url[mirror_url] = stub.json_by_url.pop(api_url)
        entry = fr.ubuntu_entry("CVE-2024-3446", "qemu", fetch=stub)
        self.assertIn(mirror_url, stub.calls)
        self.assertNotIn(f"{fr.UBUNTU_CVE_URL}CVE-2024-3446.json", stub.calls)
        self.assertEqual((entry["fixed"], entry["source"]["id"]), ("1:8.2.2+ds-0ubuntu1.10", "USN-7744-1"))

        # Security API fallback when no OSV mirror answers.
        stub = StubFetcher()
        del stub.json_by_url[fr.ubuntu_osv_urls("CVE-2024-3446")[0]]
        entry = fr.ubuntu_entry("CVE-2024-3446", "qemu", fetch=stub)
        self.assertIn(f"{fr.UBUNTU_CVE_URL}CVE-2024-3446.json", stub.calls)
        self.assertEqual((entry["fixed"], entry["source"]["id"]), ("1:8.2.2+ds-0ubuntu1.10", "USN-7744-1"))

        # OSV dating when USN database lacks the notice.
        stub = StubFetcher()
        del stub.usns["USN-7744-1"]
        entry = fr.ubuntu_entry("CVE-2024-3446", "qemu", fetch=stub)
        self.assertEqual((entry["fixed"], entry["released"]), ("1:8.2.2+ds-0ubuntu1.10", "2025-09-11T12:41:28Z"))
        self.assertEqual(
            (entry["fixAvailability"]["status"], entry["fixAvailability"]["feed"], entry["fixAvailability"]["url"]),
            ("confirmed", "ubuntu-osv", f"{fr.UBUNTU_OSV_VULN_URL}USN-7744-1"),
        )

        # GitHub USN mirror fallback.
        stub = StubFetcher()
        usn_api, usn_mirror = fr.ubuntu_osv_notice_urls("USN-7744-1")
        self.assertTrue(usn_mirror.endswith("/osv/usn/USN-7744-1.json"))
        stub.json_by_url[usn_mirror] = stub.json_by_url.pop(usn_api)
        entry = fr.ubuntu_entry("CVE-2024-3446", "qemu", fetch=stub)
        self.assertIn(usn_mirror, stub.calls)
        self.assertEqual((entry["fixAvailability"]["status"], entry["source"]["id"]), ("confirmed", "USN-7744-1"))

        # Security API dating when no USN OSV record reads.
        stub = StubFetcher()
        for notice_id in ("USN-7744-1", "USN-8412-1"):
            del stub.json_by_url[fr.ubuntu_osv_notice_urls(notice_id)[0]]
        entry = fr.ubuntu_entry("CVE-2024-3446", "qemu", fetch=stub)
        self.assertIn(f"{fr.UBUNTU_CVE_URL}CVE-2024-3446.json", stub.calls)
        self.assertEqual((entry["fixAvailability"]["status"], entry["source"]["id"], entry["released"]), ("confirmed", "USN-7744-1", "2025-09-11T12:41:28.262010"))

        # Release ecosystem filtering.
        listed, fixed = fr._osv_fixed(
            self.stub.json_by_url[fr.ubuntu_osv_urls("CVE-2024-3446")[0]],
            "qemu",
            fr.UBUNTU_OSV_ECOSYSTEMS["noble"],
        )
        self.assertEqual((listed, fixed), (True, "1:8.2.2+ds-0ubuntu1.10"))


class VersionPhraseTest(unittest.TestCase):
    def setUp(self) -> None:
        self.doc = fixture("csaf-version-phrases.json")

    def test_each_phrase_variant(self) -> None:
        cases = {
            "PriorToOnly": "4.2.1",
            "UpToAndIncludingOnly": None,
            "OrNewer": "46.3008",
            "BareVersion": "28.4702",
            "DoubleSpaceRange": "4.5.3",
            "FixedEqualsAffectedUpperBound": "4.8.2",
            "DriverWording": "595.71.05",
            "TrailingComma": "24.10.50",
            "AndOlderVersionsOnly": None,
            "AndOlderWithFix": "23.10.23",
            "NoVersionAtAll": None,
        }
        for arch, expected in cases.items():
            with self.subTest(arch=arch):
                self.assertEqual(fr.resolve_fixed(arch_kids(self.doc, arch)), expected)

    def test_version_key_ordering(self) -> None:
        pairs = [
            ("1.5.0-rc.2", "1.5.0-rc.3"),
            ("1.5.0-rc.3", "1.5.0"),
            ("1.5.0", "1.5.1"),
            ("580.99.01", "580.126.09"),
            ("1.4.0-rc.3", "1.4.3"),
            ("1.0.0-rc95", "1.0.3"),
            ("6.8.0-124.124", "6.8.0-137.137"),
            ("1:8.2.2+ds-0ubuntu1.9", "1:8.2.2+ds-0ubuntu1.10"),
        ]
        for lower, higher in pairs:
            with self.subTest(pair=(lower, higher)):
                self.assertLess(fr.version_key(lower), fr.version_key(higher))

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
            "R580(All driver versions prior to 580.196.11 )": ("priorTo", "580.196.11"),
            "580.196.11(Available December 7, 2026)": ("fixed", "580.196.11"),
            "580.196.07(All versions prior to and including vGPU Software 19.7)": (None, "580.196.07"),
        }
        for phrase, expected in cases.items():
            with self.subTest(phrase=phrase):
                self.assertEqual(fr.classify_phrase(phrase), expected)

    def test_release_line_and_product_filters(self) -> None:
        self.assertEqual(fr.release_line_name("VIRTIO-Net GA"), "GA")
        self.assertEqual(fr.release_line_name("VIRTIO-Net LTS25"), "LTS25")
        self.assertIsNone(fr.release_line_name("VIRTIO-Net"))
        self.assertIsNone(fr.release_line_name(""))

        kids = arch_kids(self.doc, "TwoProducts")
        self.assertEqual(fr.resolve_fixed(kids, product_filter="Widget"), "1.19.1")
        self.assertEqual(fr.resolve_fixed(kids, product_filter="Gadget"), "26.3.2")
        self.assertIsNone(fr.resolve_fixed(kids, product_filter="Absent"))

        driver_kids = arch_kids(fixture("nvidia-driver-5821.json"), "Linux(R595)")
        self.assertIn("Tesla", {kid["name"] for kid in driver_kids})
        self.assertIn("All driver versions prior to 595.71.05", {kid["product"]["name"] for kid in driver_kids})
        self.assertEqual(fr.resolve_fixed(driver_kids, product_filter="Tesla"), "595.71.05")
        self.assertIsNone(fr.resolve_fixed(driver_kids, product_filter="595.71.05"))


class BuildMinimumsTest(unittest.TestCase):
    def test_serialize_and_nvhpc_release_window(self) -> None:
        self.assertEqual(fr.serialize({"b": 1, "a": 2}), '{\n  "a": 2,\n  "b": 1\n}\n')
        block = fr.nvhpc_release_window(fetch=StubFetcher())
        self.assertEqual((block["current"], block["minimum"], block["policy"]), ("26.5", "26.3", "current-or-previous"))

        stub = StubFetcher()
        stub.text_by_url[fr.NVHPC_RELEASES_PAGE] = "HPC SDK 26.5"
        with self.assertRaisesRegex(fr.MinimumRefreshError, "fewer than two"):
            fr.nvhpc_release_window(fetch=stub)


class LinuxKernelCveTest(unittest.TestCase):
    SPEC = fr.LINUX_KERNEL_CVE_SPECS[0]
    RECORD = fr.linux_cna_record_url(SPEC["cve"])

    def test_branch_minimums_come_from_the_kernel_cna_record(self) -> None:
        stub = StubFetcher()
        del stub.changelog_heads[fr.KERNEL_CHANGELOG.format(major="7", version="7.3.5")]
        block = fr.linux_kernel_cve_minimums(self.SPEC, fetch=stub)
        self.assertEqual(block["kind"], "kernelBranches")
        self.assertEqual(block["branches"], {"6.12": "6.12.118", "6.18": "6.18.64", "7.3": "7.3.5"})
        self.assertEqual((block["mainline"], block["affectedSince"]), ("7.4-rc2", "6.1"))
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
        built = baseline()["components"][self.SPEC["key"]]
        self.assertEqual(built["floorAvailability"]["7.3"]["bulletinReleased"], "2026-11-18T08:42:06.136Z")

    def test_unusable_cna_or_lowered_branch_fails_closed(self) -> None:
        def drop_mainline_fix(record: dict) -> None:
            for product in record["containers"]["cna"]["affected"]:
                product["versions"] = [e for e in product["versions"] if e.get("versionType") != "original_commit_for_fix"]

        def reject(record: dict) -> None:
            record["cveMetadata"]["state"] = "REJECTED"

        for name, change in (("no mainline fix", drop_mainline_fix), ("rejected", reject)):
            with self.subTest(name):
                stub = StubFetcher()
                change(stub.json_by_url[self.RECORD])
                with self.assertRaises(fr.MinimumRefreshError):
                    fr.linux_kernel_cve_minimums(self.SPEC, fetch=stub)

        existing = baseline()
        existing["components"][self.SPEC["key"]]["branches"]["6.12"] = "6.12.119"
        with self.assertRaisesRegex(fr.MinimumRefreshError, "linuxKvmSvm.6.12"):
            fr.build_minimums(generated=GENERATED, existing=existing, fetch=StubFetcher())

    def test_restated_later_fix_keeps_the_earlier_confirmed_one(self) -> None:
        existing = baseline()
        earlier = existing["components"][self.SPEC["key"]]["mainline"]
        stub = StubFetcher()
        for product in stub.json_by_url[self.RECORD]["containers"]["cna"]["affected"]:
            for entry in product["versions"]:
                if entry.get("versionType") == "original_commit_for_fix":
                    entry["version"] = earlier.split("-rc")[0]
        doc = fr.build_minimums(generated=GENERATED, existing=existing, fetch=stub)
        self.assertEqual(doc["components"][self.SPEC["key"]]["mainline"], earlier)

        confirmed = {"status": "confirmed", "available": "2026-11-10T09:09:50Z", "id": "USN-1-1"}
        prior = {"cve": "CVE-1", "status": "released", "fixed": "6.8.0-10.10", "abi": 10, "fixAvailability": confirmed}
        for availability, expected in (({"status": "unconfirmed"}, "6.8.0-10.10"), (confirmed, "6.8.0-11.11")):
            with self.subTest(availability=availability["status"]):
                package = {**prior, "fixed": "6.8.0-11.11", "abi": 11, "fixAvailability": availability}
                doc = {"components": {"u": {"kind": "distroPackages", "packages": {"k": package}}}}
                fr.keep_earlier_fixes(doc, {"components": {"u": {"packages": {"k": prior}}}})
                self.assertEqual(package["fixed"], expected)


class DockerMinimumTest(unittest.TestCase):
    def setUp(self) -> None:
        self.stub = StubFetcher()

    def docker_page(self) -> str:
        return self.stub.text_by_url[fr.docker_release_notes_url(29)]

    def test_minimum_is_the_highest_release_with_a_security_subsection(self) -> None:
        block = fr.docker_minimums(fetch=self.stub)
        self.assertEqual((block["minimum"], block["cves"], block["advisories"]), ("29.7.0", ["CVE-2026-17106"], ["GHSA-hfg8-hc9c-6c3h"]))
        self.assertEqual(block["advisory"], "https://docs.docker.com/engine/release-notes/29/#2970")
        fix = block["fixAvailability"]
        self.assertEqual(
            (fix["status"], fix["available"], fix["version"], fix["id"], fix["feed"]),
            ("confirmed", "2026-07-30T00:00:00Z", "29.7.0", "docker-engine-29.7.0", "docker-release-notes"),
        )
        self.assertEqual((block["source"]["feed"], block["source"]["majors"]), ("docker-release-notes", [29]))

    def test_docker_release_note_security_parsing(self) -> None:
        releases = {r["version"]: r for r in fr.parse_docker_release_notes(self.docker_page())}
        self.assertEqual((releases["29.7.2"]["security"], releases["29.7.2"]["cves"]), (False, []))
        self.assertFalse(releases["29.7.1"]["security"])
        self.assertTrue(releases["29.7.0"]["security"])
        self.assertFalse(releases["29.0.0"]["security"])
        self.assertEqual((releases["29.6.1"]["security"], releases["29.6.1"]["cves"]), (True, []))
        self.assertEqual(releases["29.6.1"]["advisories"], ["GHSA-7236-3392-c5c6", "GHSA-jpcc-p29g-p8mq", "GHSA-mjcv-p78q-w5fw"])
        self.assertEqual(releases["29.6.2"]["cves"], [f"CVE-2026-157{n}" for n in (88, 89, 91, 92, 93)])

    def test_non_cve_or_rc_releases_do_not_move_minimum(self) -> None:
        rc_page = (
            self.docker_page()
            + '\n## 29.8.0-rc.1\n\n{{< release-date date="2026-08-15" >}}\n\n'
            + "### Security\n\n- Fix [CVE-2026-15788](https://example.invalid/cve).\n"
        )
        hardening_page = (
            '## 29.8.0\n\n{{< release-date date="2026-09-03" >}}\n\n'
            "### Security\n\n"
            "- Add daemon support for configuring the default container AppArmor profile template. "
            "[moby/moby#52771](https://github.com/moby/moby/pull/52771)\n"
            "- Prevent containers from using the 32-bit `socketcall(2)` path to create `AF_VSOCK` sockets. "
            "[moby/moby#53551](https://github.com/moby/moby/pull/53551)\n\n"
            "### Networking\n\n- Fix a Swarm lookup.\n\n"
            + self.docker_page()
        )
        for label, page in (("rc", rc_page), ("hardening-only", hardening_page)):
            with self.subTest(case=label):
                self.stub.text_by_url[fr.docker_release_notes_url(29)] = page
                block = fr.docker_minimums(fetch=self.stub)
                self.assertEqual((block["minimum"], block["cves"]), ("29.7.0", ["CVE-2026-17106"]))

    def test_invalid_or_unreadable_docker_pages_fail_closed(self) -> None:
        cases = (
            ("no-releases", "# Docker Engine version 29 release notes\n\nNo entries yet.\n", ("docker", "no releases")),
            ("no-security", self.docker_page().replace("### Security", "### Fixes"), ("Security subsection",)),
            (
                "no-identifier",
                '## 29.9.0\n\n{{< release-date date="2026-09-01" >}}\n\n### Security\n\n- Hardening only, identifiers withheld.\n',
                ("names no CVE or GHSA identifier", "29.9.0"),
            ),
            (
                "no-date",
                "## 29.9.0\n\n### Security\n\n- Fix [CVE-2026-15788](https://example.invalid/cve).\n",
                ("release-date",),
            ),
            ("unreadable", None, ()),
        )
        for label, page, fragments in cases:
            with self.subTest(case=label):
                stub = StubFetcher()
                if page is None:
                    del stub.text_by_url[fr.docker_release_notes_url(29)]
                else:
                    stub.text_by_url[fr.docker_release_notes_url(29)] = page
                with self.assertRaises(fr.MinimumRefreshError) as caught:
                    fr.docker_minimums(fetch=stub)
                for fragment in fragments:
                    self.assertIn(fragment, str(caught.exception))

    def test_lowered_minimum_rejected_and_confirmed_availability_preserved(self) -> None:
        existing = baseline()
        page = self.docker_page()
        self.stub.text_by_url[fr.docker_release_notes_url(29)] = page[page.index("## 29.6.2"):]
        with self.assertRaises(fr.MinimumRefreshError) as caught:
            fr.build_minimums(generated=GENERATED, existing=existing, fetch=self.stub)
        self.assertIn("docker", str(caught.exception))
        self.assertIn("a minimum only moves up", str(caught.exception))

        existing = baseline()
        existing["components"]["docker"]["fixAvailability"].update({
            "bulletinReleased": "2026-07-30T21:33:46Z",
            "commit": "34dfa2b7389ef29b28ee9147cf4bbdaf4bf765f6",
        })
        doc = fr.build_minimums(generated=GENERATED, existing=existing, fetch=StubFetcher())
        self.assertEqual(doc["components"]["docker"]["fixAvailability"], existing["components"]["docker"]["fixAvailability"])


def amd_page(
    rows: list[list[str]],
    header: tuple[str, ...] = ("Program", "CVE", "Mitigation", "Release Date"),
    revision: str | None = "2026-01-01",
    extra: str = "",
) -> str:
    head = "<tr>" + "".join(f"<th>{cell}</th>" for cell in header) + "</tr>"
    body = "".join("<tr>" + "".join(f"<td>{cell}</td>" for cell in row) + "</tr>" for row in rows)
    revisions = (
        f"<table><tr><th>Revision Date</th><th>Description</th></tr><tr><td>{revision}</td><td>Initial publication</td></tr></table>"
        if revision
        else ""
    )
    return f"<html><body><table>{head}{body}</table>{extra}{revisions}</body></html>"


class AmdRocmMinimumTest(unittest.TestCase):
    PROGRAMS = ("MI210", "MI250", "MI250X", "MI300A", "MI300X", "MI308X", "MI325X", "MI350X", "MI355X")

    def setUp(self) -> None:
        self.stub = StubFetcher()

    def set_page(self, sb_id: str, text: str) -> None:
        self.stub.text_by_url[fr.amd_bulletin_page(sb_id)] = text

    def test_programs_sources_and_availability_across_bulletins(self) -> None:
        block = fr.amd_rocm_minimums(fetch=self.stub)
        self.assertEqual(block["kind"], "programMap")
        self.assertEqual(block["programs"], {p: "7.14" for p in self.PROGRAMS})
        self.assertEqual(block["programSources"], {p: "AMD-SB-6033" for p in self.PROGRAMS})
        self.assertEqual(block["cves"], ["CVE-2026-43598"])
        self.assertEqual([s["aId"] for s in block["sources"]], ["AMD-SB-6018", "AMD-SB-6024", "AMD-SB-6027", "AMD-SB-6033"])
        self.assertEqual((block["source"]["aId"], block["source"]["released"]), ("AMD-SB-6033", "2026-09-30T00:00:00Z"))
        self.assertEqual(block["advisory"], "https://www.amd.com/en/resources/product-security/bulletin/amd-sb-6033.html")
        self.assertEqual({p: e["available"] for p, e in block["floorAvailability"].items()}, {p: "2026-07-15T00:00:00Z" for p in self.PROGRAMS})
        mi210 = block["floorAvailability"]["MI210"]
        self.assertEqual(
            (mi210["status"], mi210["version"], mi210["feed"], mi210["aId"], mi210["url"]),
            ("confirmed", "7.14", "amd-security-bulletin", "AMD-SB-6033", "https://www.amd.com/en/resources/product-security/bulletin/amd-sb-6033.html"),
        )
        for sb_id in ("amd-sb-6018", "amd-sb-6024", "amd-sb-6027"):
            with self.subTest(sb_id=sb_id):
                self.assertTrue(fr.amd_rocm_minimums(bulletins=[sb_id], fetch=self.stub)["programs"])

    def test_wording_variants_inline_tags_and_non_rocm_rows(self) -> None:
        self.set_page("amd-sb-6027", amd_page([
            ["AMD Instinct\u2122 MI210 AMD Instinct\u2122 MI250", "CVE-2025-11111", "MU4 & ROCm\u2122 6.4<sup>1</sup>", "2025-01-02"],
            ["AMD Instinct MI300A", "CVE-2025-22222 (non-AMD)", "BKC 26 (ROCm 7.0.1)", "2025-03-04"],
            ["AMD Instinct MI300X<sup>1</sup>", '<a href="#footnotes">CVE-2025-33333</a><sup>2</sup>', "ROC 6.3", "2025-05-06"],
            ["AMD Instinct MI300X", "CVE-2025-44444", "GIM 8.4.0.K", "2025-01-02"],
            ["AMD Instinct MI325X", "CVE-2025-55555", "BKC 26", "2025-01-02"],
            ["AMD Instinct MI355X", "CVE-2025-66666", "No fix planned", ""],
            ["AMD Instinct MI250", "CVE-2025-77777", "Contact your AMD Customer Engineering representative", ""],
        ]))
        block = fr.amd_rocm_minimums(bulletins=["amd-sb-6027"], fetch=self.stub)
        self.assertEqual(block["programs"], {"MI210": "6.4", "MI250": "6.4", "MI300A": "7.0.1", "MI300X": "6.3"})
        self.assertEqual(block["programCves"]["MI300A"], ["CVE-2025-22222"])
        self.assertEqual(block["programCves"]["MI300X"], ["CVE-2025-33333"])
        self.assertEqual(block["floorAvailability"]["MI250"]["available"], "2025-01-02T00:00:00Z")

    def test_the_first_publication_of_the_minimum_release_keeps_the_date(self) -> None:
        self.set_page("amd-sb-6024", amd_page([["AMD Instinct MI300X", "CVE-2025-11111", "ROCm 6.4", "2025-06-01"]]))
        self.set_page("amd-sb-6027", amd_page([["AMD Instinct MI300X", "CVE-2025-22222", "ROCm 6.4", "2025-02-01"]]))
        block = fr.amd_rocm_minimums(bulletins=["amd-sb-6024", "amd-sb-6027"], fetch=self.stub)
        entry = block["floorAvailability"]["MI300X"]
        self.assertEqual((entry["available"], entry["aId"]), ("2025-02-01T00:00:00Z", "AMD-SB-6027"))
        self.assertEqual(block["programCves"]["MI300X"], ["CVE-2025-11111", "CVE-2025-22222"])

    def test_malformed_or_unreadable_bulletins_fail_closed(self) -> None:
        cases = (
            ("two-rocm-releases", amd_page([["AMD Instinct MI300X", "CVE-2025-11111", "ROCm 6.3 & ROCm 6.4", "2025-01-02"]]), "does not parse as one exact release"),
            ("range-wording", amd_page([["AMD Instinct MI300X", "CVE-2025-11111", "Upgrade to ROCm 6.4 or later", "2025-01-02"]]), "does not parse as one exact release"),
            ("no-dated-header", amd_page([["AMD Instinct MI300X", "CVE-2025-11111", "ROCm 6.4", "2025-01-02"]], header=("Product", "CVE", "Mitigation")), "outside the dated mitigation tables"),
            ("no-revision", amd_page([["AMD Instinct MI300X", "CVE-2025-11111", "ROCm 6.4", "2025-01-02"]], revision=None), "found no Initial publication revision"),
            ("rocm-outside-dated-table", amd_page([["AMD Instinct MI300X", "CVE-2025-11111", "ROCm 6.4", "2025-01-02"]], extra="<table><tr><th>Product</th><th>Fix</th></tr><tr><td>AMD Instinct MI355X</td><td>ROCm 9.9</td></tr></table>"), "outside the dated mitigation tables"),
            ("fewer-than-four-cells", amd_page([["AMD Instinct MI300X", "CVE-2025-11111", "ROCm 6.4"]]), "fewer than four cells"),
            ("no-mi-program", amd_page([["AMD Instinct accelerator", "CVE-2025-11111", "ROCm 6.4", "2025-01-02"]]), "names no recognized MI program"),
            ("no-cve", amd_page([["AMD Instinct MI300X", "N/A", "ROCm 6.4", "2025-01-02"]]), "carries no CVE identifier"),
            ("no-release-date", amd_page([["AMD Instinct MI300X", "CVE-2025-11111", "ROCm 6.4", "May 2025"]]), "carries no release date"),
        )
        for label, html, expected in cases:
            with self.subTest(case=label):
                self.set_page("amd-sb-6027", html)
                with self.assertRaisesRegex(fr.MinimumRefreshError, re.escape(expected)):
                    fr.amd_rocm_minimums(bulletins=["amd-sb-6027"], fetch=self.stub)

        stub = StubFetcher()
        del stub.text_by_url[fr.amd_bulletin_page("amd-sb-6027")]
        with self.assertRaises(fr.MinimumRefreshError):
            fr.amd_rocm_minimums(fetch=stub)

    def test_rebuild_rejects_lowered_or_dropped_programs_and_keeps_availability(self) -> None:
        driver_catalog = [{"aId": "AMD-SB-6034", "url": fr.amd_bulletin_page("amd-sb-6034")}]
        lowered_catalog = [{"aId": "AMD-SB-6018", "url": fr.amd_bulletin_page("amd-sb-6018")}]
        with mock.patch.object(fr, "amd_bulletin_catalog", side_effect=[lowered_catalog, driver_catalog]):
            with self.assertRaises(fr.MinimumRefreshError) as caught:
                fr.build_minimums(generated=GENERATED, existing=baseline(), fetch=self.stub)
        self.assertIn("rocm", str(caught.exception))
        self.assertIn("a minimum only moves up", str(caught.exception))

        self.set_page("amd-sb-6027", amd_page([[
            "AMD Instinct MI210 AMD Instinct MI250 AMD Instinct MI300A AMD Instinct MI300X AMD Instinct MI308X",
            "CVE-2026-11111", "ROCm 7.0.1", "2026-01-02",
        ]]))
        dropped_catalog = [{"aId": "AMD-SB-6027", "url": fr.amd_bulletin_page("amd-sb-6027")}]
        with mock.patch.object(fr, "amd_bulletin_catalog", side_effect=[dropped_catalog, driver_catalog]):
            with self.assertRaises(fr.MinimumRefreshError) as caught:
                fr.build_minimums(generated=GENERATED, existing=baseline(), fetch=self.stub)
        self.assertIn("rocm.MI325X", str(caught.exception))
        self.assertIn("a published minimum is never removed", str(caught.exception))

        existing = baseline()
        existing["components"]["rocm"]["floorAvailability"]["MI210"].update(
            {"bulletinReleased": "2026-05-12T00:00:00Z", "note": "first sighting"}
        )
        doc = fr.build_minimums(generated=GENERATED, existing=existing, fetch=StubFetcher())
        self.assertEqual(doc["components"]["rocm"]["floorAvailability"]["MI210"], existing["components"]["rocm"]["floorAvailability"]["MI210"])


class FailClosedTest(unittest.TestCase):
    def test_missing_ubuntu_fix_raises_and_names_the_package(self) -> None:
        stub = StubFetcher()
        url = f"{fr.UBUNTU_CVE_URL}CVE-2026-53359.json"
        doc = copy.deepcopy(stub.json_by_url[url])
        for package in doc["packages"]:
            package["statuses"] = [s for s in package["statuses"] if s["release_codename"] != "noble"]
        stub.json_by_url[url] = doc
        with self.assertRaises(fr.MinimumRefreshError) as caught:
            fr.build_minimums(generated=GENERATED, existing=baseline(), fetch=stub)
        self.assertIn("ubuntuNoble.linuxJanuscape", str(caught.exception))
        self.assertIn("6.8.0-137.137", str(caught.exception))

    def test_virtio_net_missing_fix_or_line_raises(self) -> None:
        url = fr.bulletin_url(2026, 5815)
        for label, keep, fragments in (
            (
                "no-fixed-release",
                lambda kid: not kid["product"]["name"].lower().startswith("all versions prior") and "newer" not in kid["product"]["name"],
                ("virtioNetBluefield",),
            ),
            ("dropped-line", lambda kid: kid["name"] != "VIRTIO-Net LTS24", ("virtioNetBluefield.LTS24", "24.10.50")),
        ):
            with self.subTest(case=label):
                stub = StubFetcher()
                doc = copy.deepcopy(stub.json_by_url[url])
                arch = doc["product_tree"]["branches"][0]["branches"][0]
                arch["branches"] = [kid for kid in arch["branches"] if keep(kid)]
                stub.json_by_url[url] = doc
                with self.assertRaises(fr.MinimumRefreshError) as caught:
                    fr.build_minimums(generated=GENERATED, existing=baseline(), fetch=stub)
                for fragment in fragments:
                    self.assertIn(fragment, str(caught.exception))

    def test_dcgm_lost_product_or_reworded_range_fails_closed(self) -> None:
        url = fr.bulletin_url(2026, 5857)
        stub = StubFetcher()
        doc = copy.deepcopy(stub.json_by_url[url])
        doc["vulnerabilities"][0]["product_status"] = {"fixed": ["all4_5_dcgm_4_5_3", "all4_8_dcgm_exporter_4_8_2"]}
        vendor = doc["product_tree"]["branches"][0]
        vendor["branches"] = [arch for arch in vendor["branches"] if arch["name"] != "All(4.8)"]
        stub.json_by_url[url] = doc
        with self.assertRaises(fr.MinimumRefreshError) as caught:
            fr.build_minimums(generated=GENERATED, existing=baseline(), fetch=stub)
        self.assertIn("dcgmExporter", str(caught.exception))
        self.assertNotIn("dcgm:", str(caught.exception))

        stub = StubFetcher()
        doc = copy.deepcopy(stub.json_by_url[url])
        for arch in doc["product_tree"]["branches"][0]["branches"]:
            for kid in arch["branches"]:
                phrase = kid["product"]["name"]
                if " to " not in phrase:
                    kid["product"]["name"] = f"All versions up to and including {phrase}"
        stub.json_by_url[url] = doc
        with self.assertRaises(fr.MinimumRefreshError) as caught:
            fr.build_minimums(generated=GENERATED, existing=baseline(), fetch=stub)
        self.assertIn("dcgm", str(caught.exception))
        self.assertIn("dcgmExporter", str(caught.exception))

    def test_lowered_driver_branch_fails_and_writes_nothing(self) -> None:
        stub = StubFetcher()
        stub.json_by_url[fr.NVIDIA_CSAF_TREE]["tree"] = [
            {"path": "2026/5699/5699.json", "type": "blob"},
            {"path": "2026/5747/5747.json", "type": "blob"},
        ]
        with self.assertRaises(fr.MinimumRefreshError) as caught:
            fr.build_minimums(generated=GENERATED, existing=baseline(), fetch=stub)
        for text in ("nvidiaDriver.580", "580.178.04", "580.126.09", "nvidiaDriver.595"):
            self.assertIn(text, str(caught.exception))

        with tempfile.TemporaryDirectory() as tmp:
            target = write_baseline(tmp)
            before = target.read_text()
            err = io.StringIO()
            with mock.patch.object(fr, "_DEFAULT_FETCHER", stub), redirect_stderr(err):
                code = fr.main(["--write", str(target), "--generated", GENERATED])
            self.assertEqual((code, target.read_text()), (2, before))
            self.assertIn("nvidiaDriver.580", err.getvalue())

    def test_lowered_or_vanished_minimums_fail_closed(self) -> None:
        cases = (
            ("vanished-rung", "runc", "ladder", "9.9", "9.9.1", ("runc.9.9", "disappeared")),
            ("lowered-rung", "runc", "ladder", "1.3", "1.3.9", ("runc.1.3", "1.3.9", "1.3.6")),
            ("rc-below-stable", "runc", "ladder", "1.5", "1.5.0", ("runc.1.5",)),
            ("lowered-train", "connectxFirmware", "trains", "46", 9999, ("connectxFirmware.46",)),
            ("lowered-cuda", "cudaToolkit", None, "minimum", "14.0", ("cudaToolkit",)),
        )
        for label, component, subkey, key, value, fragments in cases:
            with self.subTest(case=label):
                existing = baseline()
                target = existing["components"][component] if subkey is None else existing["components"][component][subkey]
                target[key] = value
                with self.assertRaises(fr.MinimumRefreshError) as caught:
                    fr.build_minimums(generated=GENERATED, existing=existing, fetch=StubFetcher())
                for fragment in fragments:
                    self.assertIn(fragment, str(caught.exception))

    def test_branch_minimums_compared_numerically_and_failed_write_leaves_no_file(self) -> None:
        existing = baseline()
        existing["components"]["nvidiaDriver"]["branches"]["580"] = "580.99.01"
        doc = fr.build_minimums(generated=GENERATED, existing=existing, fetch=StubFetcher())
        self.assertEqual(doc["components"]["nvidiaDriver"]["branches"]["580"], "580.178.04")

        stub = StubFetcher(toolkit="nvidia-container-toolkit-5850-reworded.json")
        with tempfile.TemporaryDirectory() as tmp:
            existing_path = write_baseline(tmp)
            target = Path(tmp) / "written-minimums.json"
            err = io.StringIO()
            with mock.patch.object(fr, "_DEFAULT_FETCHER", stub), redirect_stderr(err):
                code = fr.main(["--write", str(target), "--existing", str(existing_path), "--generated", GENERATED])
            self.assertEqual(code, 2)
            self.assertFalse(target.exists())
            self.assertIn("nvidiaContainerToolkit", err.getvalue())


class CliTest(unittest.TestCase):
    def run_cli(self, argv: list[str], stub: fr.Fetcher | None = None) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(fr, "_DEFAULT_FETCHER", stub or StubFetcher()), redirect_stdout(out), redirect_stderr(err):
            code = fr.main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_check_and_print_cli(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "minimum-versions.json"
            table = baseline()
            table["components"]["nvidiaDriver"]["branches"]["595"] = "1.2.3"
            target.write_text(json.dumps(table, indent=2, sort_keys=True) + "\n")
            code, out, err = self.run_cli(["--check", str(target)])
            self.assertEqual(code, 1)
            self.assertIn("595.91.07", out)
            self.assertIn("differs", err)

            existing = write_baseline(tmp)
            code, out, err = self.run_cli(["--print", "--existing", str(existing), "--generated", "2001-02-03T04:05:06Z"])
            self.assertEqual(code, 0, err)
            self.assertEqual(json.loads(out)["generated"], "2001-02-03T04:05:06Z")


class DetectNewBulletinsTest(unittest.TestCase):
    def scan(self, years: list[int] | None = None, fetch: fr.Fetcher | None = None) -> list[dict]:
        return fr.detect_new_bulletins(existing=baseline(), years=years or [2026], fetch=fetch or StubFetcher())

    def detect_cli(self, stub: fr.Fetcher | None = None) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with tempfile.TemporaryDirectory() as tmp:
            existing = write_baseline(tmp)
            with mock.patch.object(fr, "_DEFAULT_FETCHER", stub or StubFetcher()), redirect_stdout(out), redirect_stderr(err):
                code = fr.main(["--detect-new-bulletins", "--existing", str(existing)])
        return code, out.getvalue(), err.getvalue()

    def test_bulletin_filtering_and_classification(self) -> None:
        stub = StubFetcher()
        found = self.scan(fetch=stub)
        new = [item for item in found if item["status"] == "new"]
        self.assertEqual([item["id"] for item in new], [5871])
        self.assertEqual(new[0]["product"], "GPU Display Driver")
        self.assertEqual(new[0]["title"], "Security Bulletin: GPU Display Driver - August 2026")
        self.assertEqual(new[0]["url"], "https://github.com/NVIDIA/product-security/blob/main/2026/5871/5871.json")

        ids = {item["id"] for item in found}
        self.assertNotIn(5851, ids)
        self.assertNotIn(5869, ids)
        self.assertNotIn("5744", fr.DEFERRED_BULLETINS)
        self.assertNotIn(5744, ids)
        for known in (5699, 5755, 5815, 5821, 5850, 5857):
            self.assertNotIn(known, ids)
            self.assertNotIn(f"/{known}/{known}.md", " ".join(stub.calls))

        na = next(item for item in found if item["id"] == 5847)
        self.assertEqual(na["status"], "not_applicable")
        self.assertIn("BlueField-3", na["reason"])
        self.assertNotIn(5847, [item["id"] for item in new])

        # Unreadable listing year does not crash the scan.
        multi_year = [item for item in self.scan(years=[2026, 2027]) if item["status"] == "new"]
        self.assertEqual([item["id"] for item in multi_year], [5871])

        code, out, err = self.detect_cli()
        self.assertEqual(code, 3)
        self.assertIn("5871", out)
        self.assertNotIn("5744", out)
        self.assertIn("generator gap", err)

    def test_docker_major_discovery_and_fallback(self) -> None:
        self.assertFalse([item for item in self.scan() if item["product"] == "Docker Engine"])

        stub = StubFetcher()
        stub.json_by_url[fr.DOCKER_DOCS_CONTENTS] = fixture("docker-docs-release-notes-listing.json") + [{"name": "30.md", "type": "file"}]
        self.assertEqual(fr.docker_engine_majors(fetch=stub), (29, 30))
        self.assertEqual(fr.untracked_docker_majors(fetch=stub), [])
        self.assertFalse([item for item in self.scan(fetch=stub) if item["product"] == "Docker Engine"])

        unreadable = StubFetcher()
        del unreadable.json_by_url[fr.DOCKER_DOCS_CONTENTS]
        self.assertEqual(fr.docker_engine_majors(fetch=unreadable), fr.DOCKER_ENGINE_MAJORS)
        self.assertEqual(fr.untracked_docker_majors(fetch=unreadable), [])
        self.assertEqual([item["id"] for item in self.scan(fetch=unreadable) if item["status"] == "new"], [5871])

    def test_deferred_bulletins_and_validation(self) -> None:
        with mock.patch.dict(fr.DEFERRED_BULLETINS, {"5871": "parser work pending"}):
            code, out, err = self.detect_cli()
        self.assertEqual((code, err), (0, ""))
        for text in ("Deferred bulletins", "5871", "parser work pending", "no unknown bulletins"):
            self.assertIn(text, out)

        with mock.patch.dict(fr.DEFERRED_BULLETINS, {"4001": "retired product line"}):
            missing = next(item for item in self.scan() if item["id"] == 4001)
        self.assertEqual((missing["status"], missing["title"], missing["reason"]), ("deferred", None, "retired product line"))

        with mock.patch.dict(fr.DEFERRED_BULLETINS, {"5755": "cannot be both"}):
            with self.assertRaisesRegex(fr.MinimumRefreshError, "5755"):
                self.scan()

        for reason in ("", "   "):
            with self.subTest(reason=repr(reason)), mock.patch.dict(fr.DEFERRED_BULLETINS, {"4002": reason}):
                with self.assertRaisesRegex(fr.MinimumRefreshError, "4002"):
                    fr.validate_bulletin_lists()

    def test_a_new_amd_bulletin_automatically_changes_the_floor(self) -> None:
        stub = StubFetcher()
        row = (
            "<tr><td>AMD-SB-6099</td>"
            '<td><a href="/en/resources/product-security/bulletin/amd-sb-6099.html">AMD Instinct GPU Vulnerabilities</a></td>'
            "<td>Security Bulletin</td><td>CVE-2026-11111</td>"
            "<td>Jun 01, 2026</td><td>Jun 01, 2026</td></tr>"
        )
        stub.text_by_url[fr.AMD_SECURITY_INDEX] = (
            stub.text_by_url[fr.AMD_SECURITY_INDEX]
            .replace("Showing 1 to 27 of 27 entries", "Showing 1 to 28 of 28 entries")
            .replace("</tbody>", row + "</tbody>")
        )
        stub.text_by_url[fr.amd_bulletin_page("amd-sb-6099")] = amd_page(
            [["AMD Instinct MI350", "CVE-2026-11111", "ROCm 8.0", "2026-06-01"]]
        )
        block = fr.amd_rocm_minimums(fetch=stub)
        self.assertEqual((block["programs"]["MI350"], block["floorAvailability"]["MI350"]["aId"]), ("8.0", "AMD-SB-6099"))

    def test_amd_index_filtering_and_fail_closed(self) -> None:
        ids = {item["aId"] for item in fr.amd_bulletin_catalog(StubFetcher())}
        self.assertNotIn("AMD-SB-7064", ids)
        self.assertNotIn("AMD-SB-8015", ids)

        stub = StubFetcher()
        del stub.text_by_url[fr.AMD_SECURITY_INDEX]
        with self.assertRaises(fr.MinimumRefreshError):
            fr.amd_bulletin_catalog(fetch=stub)

        stub = StubFetcher()
        stub.text_by_url[fr.AMD_SECURITY_INDEX] = stub.text_by_url[fr.AMD_SECURITY_INDEX].replace(
            "Showing 1 to 27 of 27 entries", "Showing 1 to 10 of 27 entries"
        )
        with self.assertRaisesRegex(fr.MinimumRefreshError, "paginated or truncated"):
            fr.amd_bulletin_catalog(fetch=stub)


class PullRequestBodyTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        (step,) = [s for s in _refresh_workflow_steps() if s.get("name") == "Write the pull request description"]
        run = step["run"]
        start = run.index("<<'PY'\n") + len("<<'PY'\n")
        cls.script = run[start : run.rindex("\nPY")]

    def body(self, *, found: str | None, report: str, before=None, after=None, summary: list | None = None) -> str:
        with tempfile.TemporaryDirectory() as temp:
            minimums = Path(temp) / "minimum-versions.json"
            before = before if before is not None else {"schemaVersion": 2, "components": {"docker": {"minimum": "29.4.2"}}}
            after = after if after is not None else {"schemaVersion": 2, "components": {"docker": {"minimum": "29.4.3"}}}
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
                    os.environ.pop("NEW_BULLETINS", None)
                cwd = os.getcwd()
                os.chdir(REPO_ROOT)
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
            entry: dict = {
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
        before = {"schemaVersion": 2, "components": {"docker": {f"item{i}": "1" for i in range(3000)}}}
        after = {"schemaVersion": 2, "components": {"docker": {f"item{i}": "2" * 20 for i in range(3000)}}}
        summary: list = []
        body = self.body(found="false", report="", before=before, after=after, summary=summary)
        self.assertLess(len(body), 65536)
        self.assertIn("too long for a pull request body", body)
        self.assertIn("https://example.invalid/run/1", body)
        self.assertEqual(len(summary), 1)
        self.assertIn("`item2999`", summary[0])

    def test_bulletin_scan_sections_in_pr_body(self) -> None:
        deferred_report = (
            "Deferred bulletins (a recorded decision, reviewed every run):\n"
            "  5744  Networking SNAP4  https://example.invalid\n"
            "      reason: two fixed trains in one phrase"
        )
        cases = (
            ("failed-none", None, "Traceback: MinimumRefreshError: read timed out", ("failed on every attempt", "minimum changes above are unaffected", "read timed out"), ("found no new relevant bulletin", "found no new bulletin")),
            ("failed-empty", "", "Traceback: MinimumRefreshError: read timed out", ("failed on every attempt", "minimum changes above are unaffected", "read timed out"), ("found no new relevant bulletin", "found no new bulletin")),
            ("clean", "false", "no unknown bulletins for the graded product lines", ("no new relevant bulletin",), ("failed on every attempt",)),
            ("untracked", "true", "  5744  Networking SNAP4: title", ("the generator could not add them", "5744  Networking SNAP4: title"), ("failed on every attempt",)),
            ("deferred", "false", deferred_report, ("two fixed trains in one phrase",), ("failed on every attempt",)),
        )
        for label, found, report, must_have, must_lack in cases:
            with self.subTest(case=label):
                body = self.body(found=found, report=report)
                for text in must_have:
                    self.assertIn(text, body)
                for text in must_lack:
                    self.assertNotIn(text, body)


class RefreshWorkflowGatingTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.steps = _refresh_workflow_steps()
        cls.names = [str(step.get("name", "")) for step in cls.steps]

    def step(self, fragment: str) -> dict:
        matches = [step for step, name in zip(self.steps, self.names) if fragment.lower() in name.lower()]
        self.assertEqual(len(matches), 1, f"expected one step matching {fragment!r}")
        return matches[0]

    def index(self, fragment: str) -> int:
        return self.steps.index(self.step(fragment))

    def test_bulletin_scan_and_pr_step_gating(self) -> None:
        scan = self.step("Detect new upstream bulletins")
        self.assertIs(scan.get("continue-on-error"), True)
        for fragment in ("Write the pull request", "Open or update the pull request"):
            with self.subTest(step=fragment):
                self.assertGreater(self.index(fragment), self.index("Detect new upstream"))
                self.assertEqual(str(self.step(fragment)["if"]), "steps.compare.outputs.changed == 'true'")

        gate = self.step("Fail the run when the bulletin scan")
        condition = str(gate["if"])
        self.assertIn("steps.bulletins.outcome == 'failure'", condition)
        self.assertNotIn("conclusion", condition)
        self.assertIn("cancelled()", condition)
        self.assertIn("exit 1", gate["run"])
        self.assertGreater(self.steps.index(gate), self.index("Open or update the pull request"))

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
                self.assertLess(self.steps.index(step), self.index("Open or update the pull request"))
        self.assertEqual(
            self.step("Refresh the minimum table").get("env", {}).get("GITHUB_TOKEN"),
            "${{ secrets.GITHUB_TOKEN }}",
        )
        with mock.patch.dict(fr.os.environ, {"GITHUB_TOKEN": "test-token"}, clear=True):
            fetcher = fr.Fetcher()
            self.assertEqual(
                fetcher._headers("https://api.github.com/repos/example/releases").get("Authorization"),
                "Bearer test-token",
            )
            for url in (fr.OSV_QUERY_URL, fr.UBUNTU_CVE_URL, fr.NVIDIA_RAW):
                self.assertNotIn("Authorization", fetcher._headers(url))

    def test_github_token_redirect_origin_policy(self) -> None:
        handler = fr.SameOriginAuthRedirectHandler()
        for label, dest, kept in (
            ("cross-origin", "https://objects.githubusercontent.com/release.json", False),
            ("same-origin", "https://api.github.com/repositories/1/releases", True),
        ):
            with self.subTest(case=label):
                request = fr.urllib.request.Request(
                    "https://api.github.com/repos/example/releases",
                    headers={"Authorization": "Bearer test-token"},
                )
                redirected = handler.redirect_request(request, None, 302, "Found", {}, dest)
                self.assertIsNotNone(redirected)
                if kept:
                    self.assertEqual(redirected.headers["Authorization"], "Bearer test-token")
                else:
                    self.assertNotIn("Authorization", redirected.headers)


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

    def test_failed_request_logs_duration_and_retries(self):
        url = "https://example.com/feed"
        with (
            mock.patch.object(fr.SAFE_OPENER, "open", side_effect=TimeoutError("timed out")) as opener,
            mock.patch.object(fr.time, "sleep") as sleep,
            self.assertLogs(fr.__name__, level="INFO") as logs,
            self.assertRaisesRegex(fr.MinimumRefreshError, "timed out"),
        ):
            fr.Fetcher().get_text(url)
        self.assertIn("finished " + url, "\n".join(logs.output))
        self.assertEqual(opener.call_count, len(fr.Fetcher.retry_delays) + 1)
        self.assertEqual([c.args[0] for c in sleep.call_args_list], list(fr.Fetcher.retry_delays))

    def test_a_gateway_error_is_retried_and_a_404_is_not(self):
        url = "https://ubuntu.com/security/notices/USN-1-1.json"
        http_error = lambda code: fr.urllib.error.HTTPError(url, code, "error", {}, None)

        with (
            mock.patch.object(fr.SAFE_OPENER, "open", side_effect=[http_error(502), io.BytesIO(b'{"ok": 1}')]) as opener,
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
        specs = [{"key": str(n), "cve": str(n), "package": "package"} for n in range(4)]

        def entry(cve, *args, **kwargs):
            barrier.wait()
            return {"fixed": cve}

        with mock.patch.object(fr, "ubuntu_entry", side_effect=entry):
            result = fr.ubuntu_minimums(specs=specs, package_policy=())
        self.assertEqual(list(result["packages"]), ["0", "1", "2", "3"])
        self.assertEqual(result["packages"]["2"]["fixed"], "2")

    def test_a_failed_package_still_stops_the_build(self):
        with (
            mock.patch.object(fr, "ubuntu_entry", side_effect=fr.MinimumRefreshError("feed unavailable")),
            self.assertRaisesRegex(fr.MinimumRefreshError, "feed unavailable"),
        ):
            fr.ubuntu_minimums(specs=[{"key": "x", "cve": "x", "package": "x"}], package_policy=())

    def test_kernel_cves_run_concurrently_and_keep_spec_order(self):
        barrier = threading.Barrier(4, timeout=5)
        specs = [{"key": f"k{n}", "cve": f"CVE-2026-{n}", "package": "linux", "allKernels": True} for n in range(4)]

        def rows(spec, codename, fetch=None):
            barrier.wait()
            return {spec["key"]: {"cve": spec["cve"]}, "shared": {"cve": spec["cve"]}}

        with mock.patch.object(fr, "ubuntu_kernel_cve_rows", side_effect=rows):
            result = fr.ubuntu_minimums(specs=specs, package_policy=())
        self.assertEqual(list(result["packages"]), ["k0", "shared", "k1", "k2", "k3"])
        self.assertEqual(result["packages"]["shared"]["cve"], "CVE-2026-3")


class FetcherSharingTests(unittest.TestCase):
    def test_parallel_readers_of_one_url_send_one_request(self):
        fetch = fr.Fetcher()
        calls: list[str] = []

        def read(url):
            calls.append(url)
            time.sleep(0.2)
            return {"url": url}

        with mock.patch.object(fetch, "_read_json", side_effect=read):
            with fr.ThreadPoolExecutor(max_workers=8) as pool:
                results = list(pool.map(fetch.get_json, ["https://example.test/a"] * 8))
        self.assertEqual(calls, ["https://example.test/a"])
        self.assertTrue(all(result == {"url": "https://example.test/a"} for result in results))
        # Returned copies prevent callers from mutating cached records.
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
        script = next(s["run"] for s in _refresh_workflow_steps() if s.get("id") == "bulletins")
        for code, found, attempts in ((0, "false", 1), (3, "true", 1), (2, None, 3)):
            with self.subTest(code=code), tempfile.TemporaryDirectory() as directory:
                output = Path(directory) / "output"
                stub = f'(printf "attempt\\n" >> "$RUNNER_TEMP/attempts"; exit {code}) > "$report" 2>&1'
                run, replacements = re.subn(r'python3[^\n]+> "\$report" 2>&1', lambda _: stub, script)
                self.assertEqual(replacements, 1)
                result = subprocess.run(
                    ["bash", "-e", "-c", "sleep() { :; }\n" + run],
                    env={**os.environ, "RUNNER_TEMP": directory, "GITHUB_OUTPUT": str(output)},
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(result.returncode, 0 if found else 1)
                self.assertEqual((Path(directory) / "attempts").read_text().splitlines(), ["attempt"] * attempts)
                if found:
                    self.assertEqual(output.read_text(), f"found={found}\n")
                else:
                    self.assertFalse(output.exists())


class FetcherDiskCacheTest(unittest.TestCase):
    def test_disk_cache_reuses_successes_and_skips_failures(self) -> None:
        reads = []

        def read(url):
            reads.append(url)
            return None if url.endswith("missing") else {"url": url}

        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, {"CMAX_REFRESH_CACHE": tmp}):
            for _ in range(2):
                fetcher = fr.Fetcher()
                fetcher._read_json = read
                fetcher._read_optional_json = read
                self.assertEqual(fetcher.get_json("https://x/a"), {"url": "https://x/a"})
                self.assertIsNone(fetcher.get_optional_json("https://x/missing"))
        self.assertEqual(reads, ["https://x/a", "https://x/missing"])

        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, {"CMAX_REFRESH_CACHE": tmp}):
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
            "published": "2026-11-19T15:13:04.234039",
            "release_packages": {"noble": [{"name": "linux", "version": "6.8.0-151.151", "is_source": True}]},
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
        self.assertEqual(len(fr.ubuntu_usn_catch_up(dict(usns), get_json)), 3)
        self.assertEqual(len(urls), 3)
        with self.assertRaises(fr.MinimumRefreshError):
            fr.ubuntu_usn_catch_up({}, lambda url: {"notices": [notice(int(url.rsplit("=", 1)[1]))]})
