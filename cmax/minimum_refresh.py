#!/usr/bin/env python3
"""Regenerate the ClusterMAX minimum version table from upstream feeds.

`cmax/scripts/1-audit/minimum-versions.json` holds every published
minimum version the audit grades against. This module rebuilds that file from
machine-readable upstream sources only:

  * NVIDIA CSAF bulletins (GPU driver, ConnectX / BlueField firmware, CUDA
    Toolkit, Container Toolkit) from the NVIDIA/product-security repository
  * OSV for the runc and containerd branch ladders
  * Canonical's Ubuntu Security Notices for complete Noble package floors,
    plus Ubuntu OSV records for named vulnerability-specific checks
  * The Docker Engine release notes that Docker authors as markdown in the
    docker/docs repository
  * The AMD security bulletins for the AMD Instinct ROCm minimum, read from the
    bulletin HTML pages on amd.com
  * The NVIDIA HPC SDK release index for the current and previous supported
    SDK releases
  * The CVE records of the Linux kernel CNA for the fixed release of each
    upstream stable branch, and the kernel.org changelogs for the date of each
    fixed release

The same refresh records when each exact fix became available. It reads
official GitHub release records where a product publishes them, exact Ubuntu
Security Notices for distro packages, and the first NVIDIA CSAF revision that
confirms a fixed product when no exact release API exists.

Docker Engine publishes no advisory feed that maps onto Engine release
numbers, so the generator reads the official release-note markdown instead.
The Docker minimum is the highest stable release whose notes carry a Security
subsection, and a bug-fix release above it does not move the minimum.

AMD publishes no CSAF provider and no OSV entries for ROCm, so the AMD
Instinct ROCm minimum comes from the dated mitigation tables of the tracked AMD
graphics bulletins. Each Instinct program keeps the highest ROCm release any
tracked bulletin names for it.

The generator fails closed. When an extractor returns nothing for a component
that the existing table populates, the run stops with a non-zero exit and
writes no file. Upstream version phrasing is a text convention, so a reword
must produce a red job instead of a silently emptied minimum.

Command line::

    python3 -m cmax.minimum_refresh --print
    python3 -m cmax.minimum_refresh --write cmax/scripts/1-audit/minimum-versions.json
    python3 -m cmax.minimum_refresh --check cmax/scripts/1-audit/minimum-versions.json
    python3 -m cmax.minimum_refresh --detect-new-bulletins
    python3 -m cmax.minimum_refresh --print --generated 2026-07-30T00:00:00Z

Exit codes: 0 success, 1 `--check` mismatch, 2 fetch or fail-closed error,
3 unknown relevant NVIDIA bulletins or untracked Docker Engine majors found by
`--detect-new-bulletins`. A bulletin listed in DEFERRED_BULLETINS is reported
on every run but is a recorded decision rather than a discovery, so it does
not produce exit 3.
"""

from __future__ import annotations

import argparse
import bz2
import copy
import difflib
import hashlib
import importlib.util
import json
import logging
import os
import re
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, Iterator, Sequence

from cmax import runtime_paths

_reader_spec = importlib.util.spec_from_file_location(
    "cmax_minimum_versions_reader",
    Path(__file__).resolve().parent / runtime_paths.MINIMUMS_READER_RELATIVE,
)
reader = importlib.util.module_from_spec(_reader_spec)
_reader_spec.loader.exec_module(reader)

SCHEMA_VERSION = 2
MAX_AGE_DAYS = 10
GRACE_PERIOD_DAYS = 3

USER_AGENT = "clustermax-minimum-refresh/1.0"
NVIDIA_RAW = "https://raw.githubusercontent.com/NVIDIA/product-security/main"
NVIDIA_BLOB = "https://github.com/NVIDIA/product-security/blob/main"
NVIDIA_ADVISORY = "https://nvidia.custhelp.com/app/answers/detail/a_id/{a_id}/"
GITHUB_CONTENTS = "https://api.github.com/repos/NVIDIA/product-security/contents/{year}"
NVIDIA_CSAF_TREE = (
    "https://api.github.com/repos/NVIDIA/product-security/git/trees/main?recursive=1"
)
# ClusterMAX's NVIDIA minimum-version policy began with the 2026 bulletin set.
# Keep that policy boundary explicit, but discover every bulletin at and after
# it instead of keeping a list of bulletin IDs.
NVIDIA_CSAF_START_YEAR = 2026
NVIDIA_NETWORK_SUPPORTED_PRODUCTS = ("BlueField-3", "ConnectX-7", "ConnectX-8")
GITHUB_RELEASE = "https://api.github.com/repos/{repo}/releases/tags/{tag}"
OSV_QUERY_URL = "https://api.osv.dev/v1/query"
UBUNTU_CVE_URL = "https://ubuntu.com/security/cves/"
# Canonical publishes its CVE tracker as OSV records. OSV.dev serves them, and
# the canonical/ubuntu-security-notices repository holds the same files. The
# Ubuntu security API above times out (HTTP 504) on CVEs with a long package
# list such as CVE-2024-3446, so it is only a last resort for fixes that OSV
# cannot describe yet (Ubuntu's "pending" state).
UBUNTU_OSV_VULN_URL = "https://api.osv.dev/v1/vulns/"
UBUNTU_OSV_RAW_URL = (
    "https://raw.githubusercontent.com/canonical/ubuntu-security-notices/main/osv/cve/"
)
UBUNTU_OSV_ECOSYSTEMS = {
    "noble": "Ubuntu:24.04:LTS",
    "jammy": "Ubuntu:22.04:LTS",
    "resolute": "Ubuntu:26.04:LTS",
}
UBUNTU_NOTICE_URL = "https://ubuntu.com/security/notices/"
UBUNTU_NOTICES_URL = "https://ubuntu.com/security/notices.json"
# Every USN in one file, served by usn.ubuntu.com. ubuntu.com answers some
# notice requests in 20 to 120 seconds, and the refresh read about a hundred.
UBUNTU_USN_DB_URL = "https://usn.ubuntu.com/usn-db/database.json.bz2"
# Newest notice-list pages read to fill a gap if the database falls behind.
UBUNTU_USN_GAP_PAGES = 10
# Source packages whose floor is the newest version any Noble USN released.
UBUNTU_PACKAGE_POLICY: tuple[str, ...] = ("linux", "qemu")
DOCKER_RELEASE_NOTES_RAW = (
    "https://raw.githubusercontent.com/docker/docs/main"
    "/content/manuals/engine/release-notes/{major}.md"
)
DOCKER_RELEASE_NOTES_PAGE = "https://docs.docker.com/engine/release-notes/{major}/"
DOCKER_DOCS_CONTENTS = (
    "https://api.github.com/repos/docker/docs/contents"
    "/content/manuals/engine/release-notes"
)
NVHPC_RELEASES_PAGE = "https://developer.nvidia.com/hpc-sdk/releases"
NVHPC_RELEASE_RE = re.compile(r"\bHPC SDK\s+([0-9]{2}\.[0-9]{1,2})\b", re.IGNORECASE)

# Bulletins that match a graded product line and that we have decided not to
# track yet, each with the written reason. `--detect-new-bulletins` reports
# these as a separate group and does not treat them as a discovery, so the
# daily job stays green on a quiet day. Every entry is printed on every run:
# this list records a decision, and it must never become a quiet place to bury
# a bulletin nobody wants to deal with. Removing an entry puts the bulletin
# straight back on the untracked list.
DEFERRED_BULLETINS: dict[str, str] = {}


def validate_bulletin_lists() -> None:
    """Fail on a contradiction between the tracked and deferred lists.

    A deferred bulletin without a written reason is an undocumented decision.
    Nvidia tracked coverage is derived from the CSAF catalog, not a second
    configuration list.
    """
    problems: list[str] = []
    for a_id, reason in DEFERRED_BULLETINS.items():
        if not str(reason).strip():
            problems.append(f"{a_id}: deferred bulletin has no written reason")
    if problems:
        raise MinimumRefreshError(
            "bulletin configuration is inconsistent:\n  - " + "\n  - ".join(problems)
        )


# Graded DCGM products, as component key and exact CSAF product label.
DCGM_PRODUCTS: tuple[tuple[str, str], ...] = (
    ("dcgm", "DCGM"),
    ("dcgmExporter", "DCGM Exporter"),
)
NVIDIA_DCGM_PRODUCT_ID_PATTERNS: dict[str, re.Pattern[str]] = {
    "dcgm": re.compile(r"(?:^|_)dcgm_(?!exporter(?:_|$))", re.IGNORECASE),
    "dcgmExporter": re.compile(r"(?:^|_)dcgm_exporter(?:_|$)", re.IGNORECASE),
}

# Explicit policy labels for graded Nvidia products. Bulletin IDs and floors
# are deliberately absent: every matching CSAF document in the catalog enters
# the reducer automatically. The first label is the canonical one. NVIDIA
# writes the same product with and without its brand prefix (5755 says "NVIDIA
# CUDA Toolkit", 5910 says "CUDA Toolkit"), so each product accepts both.
NVIDIA_SIMPLE_PRODUCTS: tuple[tuple[str, str], ...] = (
    ("cudaToolkit", "NVIDIA CUDA Toolkit"),
    ("nvidiaContainerToolkit", "NVIDIA Container Toolkit"),
    ("aistore", "NVIDIA AIStore"),
)
NVIDIA_SIMPLE_PRODUCT_ALIASES: dict[str, tuple[str, ...]] = {
    "NVIDIA CUDA Toolkit": ("NVIDIA CUDA Toolkit", "CUDA Toolkit"),
    "NVIDIA Container Toolkit": ("NVIDIA Container Toolkit",),
    # 5889 names the product "NVIDIA AIStore framework" and 5928 names it
    # "NVIDIA AIStore". Both are the same AIStore release line.
    "NVIDIA AIStore": ("NVIDIA AIStore", "NVIDIA AIStore framework"),
}
# The audit reads the CUDA Toolkit version from `nvcc --version`, whose build
# number does not follow the toolkit update number: toolkit 13.4 Update 1
# (13.4.1) ships nvcc 13.4.59. A bulletin that names an update release is
# therefore resolved to that release's nvcc version through NVIDIA's official
# redistributable manifest, so a 13.4 GA host cannot pass a 13.4.1 floor.
CUDA_REDIST_MANIFEST = (
    "https://developer.download.nvidia.com/compute/cuda/redist/redistrib_{release}.json"
)
CUDA_REDIST_INDEX = "https://developer.download.nvidia.com/compute/cuda/redist/"
CUDA_REDIST_RELEASE = re.compile(r"redistrib_(\d+\.\d+\.\d+)\.json")
# NVIDIA Networking SNAP-4 Container, a BlueField-3 storage service with
# several supported trains (4.9, 4.5 LTS). One fixed phrase can name a version
# per train, "SNAP-4.9.1, SNAP4 4.5.5", so each train keeps its own floor.
NVIDIA_SNAP4_PRODUCT = "SNAP-4 Container"
CUDA_UPDATE_RELEASE = re.compile(r"\b(\d+\.\d+)\s*U(?:pdate)?\s*(\d+)\b", re.IGNORECASE)
NVIDIA_VIRTIO_PRODUCT_PREFIX = "VIRTIO-Net"

# Product lines the audit grades. A new bulletin whose title matches one of
# these is reported by `--detect-new-bulletins`.
RELEVANT_PRODUCTS: tuple[tuple[str, str], ...] = (
    ("GPU Display Driver", r"gpu\s+display\s+driver"),
    ("NVIDIA Container Toolkit", r"container\s+toolkit"),
    ("CUDA Toolkit", r"cuda\s+toolkit"),
    ("ConnectX / BlueField", r"connectx|bluefield|nvidia\s+networking"),
    ("DCGM", r"\bdcgm\b"),
)

RUNC_PACKAGE = "github.com/opencontainers/runc"
RUNC_ECOSYSTEM = "Go"
# OSV pages large result sets. Follow every page, and stop rather than build a
# ladder from a truncated advisory set.
OSV_MAX_PAGES = 20
RUNC_ADVISORY = (
    "https://github.com/opencontainers/runc/security/advisories/GHSA-9493-h29p-rfm2"
)

# containerd 2.x changed its Go module path, and OSV files each advisory range
# under the module that holds the affected release. Both modules are one
# product on a host, so one ladder reads both.
CONTAINERD_PACKAGES = (
    "github.com/containerd/containerd",
    "github.com/containerd/containerd/v2",
)
CONTAINERD_ADVISORY = "https://github.com/containerd/containerd/security/advisories"

NVIDIA_DRIVER_RELEASE_REPO = "NVIDIA/open-gpu-kernel-modules"
# Stealthium exploited ForgePtr on 610.43.02 and 610.57.04, which bulletin 5861
# lists as fixed. Only the R615 fix is confirmed, so the earlier 5861 branches
# have no ForgePtr fix. CVE -> (bulletin, fixed branch, evidence).
NVIDIA_UNCONFIRMED_FIXES = {
    "CVE-2026-47501": (5861, "615", "https://stealthium.io/blog/forgeptr"),
}
NVIDIA_CONTAINER_TOOLKIT_RELEASE_REPO = "NVIDIA/nvidia-container-toolkit"
RUNC_RELEASE_REPO = "opencontainers/runc"
CONTAINERD_RELEASE_REPO = "containerd/containerd"
DCGM_EXPORTER_RELEASE_REPO = "NVIDIA/dcgm-exporter"

# Upstream Linux kernel CVEs that the audit grades per stable branch. The Linux
# kernel CNA publishes one CVE record with the fixed release of every branch.
# Each spec becomes one `kernelBranches` component. Distribution kernels are
# not graded from these rows, because a vendor backports into its own release.
LINUX_CNA_RECORD = (
    "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/"
    "{year}/{bucket}xxx/{cve}.json"
)
LINUX_CVE_PAGE = "https://www.cve.org/CVERecord?id={cve}"
KERNEL_CHANGELOG = "https://cdn.kernel.org/pub/linux/kernel/v{major}.x/ChangeLog-{version}"
KERNEL_RELEASE = re.compile(r"\d+\.\d+(?:\.\d+)?(?:-rc[1-9]\d*)?")
LINUX_KERNEL_CVE_SPECS: tuple[dict[str, str], ...] = (
    {
        "key": "linuxKvmSvm",
        "cve": "CVE-2026-99312",
        "label": "Linux kernel: KVM on AMD hosts",
    },
)

UBUNTU_RELEASE = "noble"
UBUNTU_PACKAGES: tuple[dict[str, Any], ...] = (
    {"key": "linuxPwnescape", "cve": "CVE-2026-99999", "package": "linux"},
    {"key": "linuxBadEpoll", "cve": "CVE-2026-46242", "package": "linux"},
    {"key": "linuxBadEpollNvidia617", "cve": "CVE-2026-46242",
     "package": "linux-nvidia-6.17"},
    {"key": "linuxFragnesiaNvidia617", "cve": "CVE-2026-46300",
     "relatedCves": ["CVE-2026-43284", "CVE-2026-43500"],
     "package": "linux-nvidia-6.17"},
    {"key": "qemu", "cve": "CVE-2024-3446", "package": "qemu"},
    {"key": "linuxVmscape", "cve": "CVE-2025-40300", "package": "linux"},
    {
        "key": "linuxFragnesia",
        "cve": "CVE-2026-46300",
        "package": "linux",
        "relatedCves": ["CVE-2026-43284", "CVE-2026-43500"],
        "abi": True,
    },
    {"key": "linuxJanuscape", "cve": "CVE-2026-53359", "package": "linux"},
)

# Container-relevant GA kernel CVEs that the audit grades per CVE on Ubuntu
# 22.04 (5.15) and 24.04 (6.8). Ubuntu can track any of these CVEs as `needed`
# or `pending` before it releases a fix. The audit reports that state as unfixed,
# so `allowUnfixed` lets the entry publish without a fixed version.
UBUNTU_KERNEL_CVE_PACKAGES: tuple[dict[str, Any], ...] = (
    {
        "key": "linuxOpenvswitchNestedActions",
        "cve": "CVE-2026-64531",
        "package": "linux",
        "abi": True,
        "allowUnfixed": True,
    },
    {
        "key": "linuxCgroupWriteback",
        "cve": "CVE-2026-64378",
        "package": "linux",
        "abi": True,
        "allowUnfixed": True,
    },
    # SCTP SCTP_SENDALL stale list cursor (container escape to the host kernel).
    # `allKernels` publishes one row for every kernel source package that the
    # Ubuntu tracker lists on the release, not only the GA `linux` package.
    {
        "key": "linuxSctpSendall",
        "cve": "CVE-2026-46227",
        "package": "linux",
        "abi": True,
        "allowUnfixed": True,
        "allKernels": True,
    },
    # IPv4 inet_opt/ireq_opt use-after-free in ip_options_build() (TCP SYNACK
    # race with child socket free). Same per-kernel-package grading as SCTP.
    {
        "key": "linuxIpv4InetOptUaf",
        "cve": "CVE-2026-98432",
        "package": "linux",
        "abi": True,
        "allowUnfixed": True,
        "allKernels": True,
    },
)
UBUNTU_PACKAGES += UBUNTU_KERNEL_CVE_PACKAGES
UBUNTU_ALL_KERNEL_CVE_PACKAGES = tuple(
    spec for spec in UBUNTU_KERNEL_CVE_PACKAGES if spec.get("allKernels")
)

# The GA kernel family of each release. A kernel source package without a
# version suffix (linux, linux-aws, linux-nvidia, ...) builds this family.
UBUNTU_GA_KERNEL_FAMILY = {"jammy": "5.15", "noble": "6.8", "resolute": "7.0"}
# Tracker states an `allKernels` row can carry. DNE packages get no row.
UBUNTU_KERNEL_ROW_STATES = {
    "released", "needed", "pending", "deferred", "ignored", "not-affected",
}
# A discovered CVE is often new to the tracker, so some kernels are still
# `needs-triage`. Such a row is kept, and the audit grades that kernel unknown.
# A named CVE was reviewed, so the refresh still rejects that state for it.
UBUNTU_DISCOVERED_KERNEL_ROW_STATES = UBUNTU_KERNEL_ROW_STATES | {"needs-triage"}
# riscv64 kernels use the "generic" flavor name, so a running release string
# cannot tell them apart from the GA or HWE generic kernel of the same family.
# A row for them would grade every amd64 and arm64 generic host as well.
UBUNTU_KERNEL_EXCLUDED = re.compile(r"linux-riscv(?:-\d+\.\d+)?")

# Ubuntu kernel CVE discovery. The named specs above cover CVEs a reviewer
# chose. Discovery adds every other `linux` CVE that the Ubuntu tracker rates
# at or above UBUNTU_KERNEL_DISCOVERY_MIN_CVSS for its priority, so a severe
# kernel CVE is graded on the day the tracker lists it, before any fix exists.
# A discovered CVE gets the `allKernels` rows of a named spec, under the key
# `linuxCve<year>_<number>`, and every row carries `"discovered": true`.
#
# The scan reads the Ubuntu CVE tracker's own data, the ubuntu-cve-tracker git
# repository, back to the later of UBUNTU_KERNEL_DISCOVERY_SINCE and
# UBUNTU_KERNEL_DISCOVERY_WINDOW_DAYS before the run. The tracker search API
# (`ubuntu.com/security/cves.json`) serves the same records but times out for
# days at a time, so it is no longer read. The tracker files carry the
# priority, the public date, and the `linux` state per release. They do not
# carry the NVD CVSS v3 score that the policy needs for a `high` CVE, so that
# score is read from Canonical's OSV record of the CVE.
# A CVE that the existing table already carries as discovered
# stays in the table after it leaves the window, so a released fix and its
# grace record cannot vanish. It is dropped when the tracker lowers its
# priority, or its CVSS v3 score, below the policy.
# Published CVEs from before UBUNTU_KERNEL_DISCOVERY_SINCE are not backfilled;
# a reviewer adds such a CVE as a named spec.
UBUNTU_CVE_TRACKER_GIT = "https://git.launchpad.net/ubuntu-cve-tracker"
# Tracker directories that hold CVE files: open, closed, and ignored CVEs.
UBUNTU_CVE_TRACKER_DIRS = ("active", "retired", "ignored")
UBUNTU_KERNEL_DISCOVERY_SINCE = "2026-10-01"
UBUNTU_KERNEL_DISCOVERY_WINDOW_DAYS = 30
# Ubuntu priority -> lowest CVSS v3 base score that selects the CVE. A critical
# CVE is selected without a score, because the tracker can rate it before NVD
# scores it.
UBUNTU_KERNEL_DISCOVERY_MIN_CVSS: dict[str, float] = {"critical": 0.0, "high": 9.0}
UBUNTU_KERNEL_DISCOVERY_RELEASES = ("jammy", "noble", "resolute")
# The refresh fails above this serialized size. It stays below the client
# fetch limit (`minimum_sync.MAX_BYTES`, 4 MiB) so a published table is never
# rejected by clients.
TABLE_SIZE_LIMIT = 3 * 1024 * 1024
UBUNTU_DISCOVERED_KERNEL_KEY = re.compile(r"linuxCve(\d{4})_(\d+)")

# Ubuntu 26.04 (resolute) GA kernel fixes the audit grades by source package.
UBUNTU_RESOLUTE_PACKAGES: tuple[dict[str, Any], ...] = (
    {"key": "linuxPwnescape", "cve": "CVE-2026-99999", "package": "linux"},
    {"key": "linuxBadEpoll", "cve": "CVE-2026-46242", "package": "linux"},
    {
        "key": "linuxFragnesia",
        "cve": "CVE-2026-46300",
        "package": "linux",
        "relatedCves": ["CVE-2026-43284", "CVE-2026-43500"],
        "abi": True,
    },
    *UBUNTU_ALL_KERNEL_CVE_PACKAGES,
)

# Docker Engine majors whose release-note pages feed the Docker minimum. Docker
# ships no CSAF feed that maps advisories onto Engine release numbers (the
# moby Go module uses 2.0.0-beta numbering), so the generator reads the
# release-note markdown that Docker authors in the docker/docs repository.
# This tuple is the floor of the set: a newer major that gets a page there is
# added automatically by `docker_engine_majors`.
DOCKER_ENGINE_MAJORS: tuple[int, ...] = (29,)

# One release on a Docker release-note page: a `## X.Y.Z` heading, a
# release-date shortcode below it, and a `### Security` subsection when the
# release ships a security fix.
DOCKER_RELEASE_HEADING = re.compile(
    r"^## +(\d+\.\d+\.\d+(?:-rc\.?\d+)?)\s*$", re.MULTILINE
)
DOCKER_RELEASE_DATE = re.compile(r'release-date\s+date="(\d{4}-\d{2}-\d{2})"')
DOCKER_SECURITY_HEADING = re.compile(r"^### +Security\s*$", re.MULTILINE)
DOCKER_NEXT_HEADING = re.compile(r"^#{2,3} ", re.MULTILINE)
CVE_ID = re.compile(r"\bCVE-\d{4}-\d{4,}\b")
GHSA_ID = re.compile(r"\bGHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4}\b")

# AMD publishes no CSAF provider and no OSV entries for ROCm. The generator
# therefore enumerates AMD's official bulletin index and evaluates every
# 6000-series bulletin published after the policy start date. Instinct rows,
# not bulletin titles or IDs, decide applicability.
AMD_FEED = "amd-security-bulletin"
AMD_SECURITY_INDEX = "https://www.amd.com/en/resources/product-security.html"
AMD_BULLETIN_PAGE = (
    "https://www.amd.com/en/resources/product-security/bulletin/{sb_id}.html"
)
AMD_POLICY_START_DATE = datetime(2025, 8, 1).date()
AMD_GPU_BULLETIN_ID = re.compile(r"^AMD-SB-6\d{3}$", re.IGNORECASE)

# An index row whose title matches this pattern concerns GPUs, so
# `--detect-new-bulletins` reports the bulletin when it is neither tracked nor
# deferred. The consolidated bulletins carry generic titles such as "AMD
# Graphics Vulnerabilities", so the pattern stays broad and each irrelevant
# match is deferred with a reason instead of narrowing the pattern.
AMD_GPU_TITLE = re.compile(r"graphics|instinct|rocm|gpu|radeon", re.IGNORECASE)
AMD_SB_ID = re.compile(r"\bAMD-SB-\d+\b", re.IGNORECASE)
# A mitigation cell that names one exact ROCm release: "ROCm 6.4.2", the typo
# form "ROC 6.3", and the wrapped form "BKC 26 (ROCm 7.0.1)". Trademark glyphs
# are stripped before the match, so "ROCm(TM) 6.4" also parses.
AMD_ROCM_MITIGATION = re.compile(r"^(?:BKC\s+\d+\s+\()?ROCm?\s+(\d+(?:\.\d+){1,2})\)?$")
# Any mention of ROCm in a mitigation cell. A cell that mentions ROCm and does
# not parse as one exact release stops the refresh instead of dropping a fix.
AMD_ROCM_HINT = re.compile(r"\bROCm?\b", re.IGNORECASE)
# A ROCm release outside the dated mitigation tables. Text such as "ROCm
# ecosystem" carries no digit and does not match.
AMD_ROCM_STRAY = re.compile(r"\bROCm?\W+\d", re.IGNORECASE)
AMD_DRIVER_HINT = re.compile(r"\bLinux GPU Driver\b", re.IGNORECASE)
AMD_DRIVER_STRAY = re.compile(r"\bLinux GPU Driver\W+\d", re.IGNORECASE)
# One Instinct program token, such as MI210 or MI300A. A single program cell
# can name two programs at once ("AMD Instinct MI210  AMD Instinct MI250").
AMD_PROGRAM = re.compile(r"\bMI\d+[A-Za-z]*\b")
AMD_DATE = re.compile(r"\d{4}-\d{2}-\d{2}")
AMD_TRADEMARKS = re.compile("[\u2122\u00ae]")

DEFAULT_RELATIVE_PATH = runtime_paths.MINIMUMS_TABLE_RELATIVE

VERSION = re.compile(r"\d+(?:\.\d+){1,3}(?:-rc\.?\d+)?")
# "All versions prior to X", "All driver versions up to and including Y", the
# bare-range form "0.0  to 4.5.2", and "1.7.21 and older versions" all describe
# affected versions. None of them may become a minimum on its own.
AFFECTED_PHRASE = re.compile(
    r"^(all\s+(driver\s+)?versions\s+(prior\s+to|up\s+to\s+and\s+including)\b"
    r"|[\d.]+\s+to\s+"
    r"|[\d.]+\s+and\s+older\b)",
    re.IGNORECASE,
)
# "1.7.21 and older versions" retires a whole earlier versioning scheme. The
# named version is the last vulnerable release of that scheme, so it is
# recorded as legacy evidence and never as a fixed release.
LEGACY_PHRASE = re.compile(r"^[\d.]+\s+and\s+older\b", re.IGNORECASE)
FIXED_PHRASE = re.compile(r"\bor\s+newer\b|\bor\s+later\b", re.IGNORECASE)
# Prerelease marker of a version string: the "-rc.3" of "1.5.0-rc.3", the
# "-rc95" of "1.0.0-rc95". Everything before it is the release.
PRERELEASE = re.compile(r"-(?:rc|alpha|beta)\.?(\d*)", re.IGNORECASE)
# Release-line suffix of a product label, such as GA or LTS25 in
# "VIRTIO-Net LTS25".
RELEASE_LINE = re.compile(r"[A-Z]{2,}\d*")


class MinimumRefreshError(RuntimeError):
    """A feed could not be read, or an extractor produced nothing usable."""


# ---------------------------------------------------------------------------
# Fetching
# ---------------------------------------------------------------------------


def _origin(url: str) -> tuple[str, str | None, int | None]:
    parsed = urllib.parse.urlsplit(url)
    default_port = 443 if parsed.scheme.lower() == "https" else 80
    return parsed.scheme.lower(), parsed.hostname, parsed.port or default_port


class SameOriginAuthRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Keep authorization only when a redirect stays on the same origin."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        redirected = super().redirect_request(req, fp, code, msg, headers, newurl)
        if redirected is not None and _origin(req.full_url) != _origin(newurl):
            redirected.remove_header("Authorization")
        return redirected


SAFE_OPENER = urllib.request.build_opener(SameOriginAuthRedirectHandler())


# Open requests allowed at one time per host, for the whole refresh. The
# components refresh in parallel, so without a per-host bound their thread
# pools would multiply against one upstream. ubuntu.com drops parallel
# connections and answers slowly (20 to 60 seconds per record on some days), so
# it keeps the four requests that one Ubuntu pool already sent before the
# components ran in parallel. A slot is held only while one request is open and
# never across a nested call, so the bound cannot deadlock.
HOST_CONCURRENCY = {"ubuntu.com": 4}
DEFAULT_HOST_CONCURRENCY = 16


class Fetcher:
    """HTTP access for the generator. Tests substitute an offline stand-in."""

    timeout: int = 60
    _host_slots: dict[str, threading.BoundedSemaphore] = {}
    _host_slots_lock = threading.Lock()

    @classmethod
    def _host_slot(cls, url: str) -> threading.BoundedSemaphore:
        host = (urllib.parse.urlsplit(url).hostname or "").lower()
        with cls._host_slots_lock:
            slot = cls._host_slots.get(host)
            if slot is None:
                slot = threading.BoundedSemaphore(
                    HOST_CONCURRENCY.get(host, DEFAULT_HOST_CONCURRENCY)
                )
                cls._host_slots[host] = slot
            return slot

    # Seconds to wait before each retry of one request. ubuntu.com answers
    # HTTP 502 or 504 for a few requests in each run, and one such answer used
    # to fail the whole refresh attempt after ten minutes of work. A retry here
    # costs seconds. Only a transient answer is retried: a 404 or another
    # definite answer is returned at once.
    retry_delays: tuple[float, ...] = (2, 5)
    RETRY_HTTP_CODES = frozenset({429, 500, 502, 503, 504})

    @classmethod
    def _transient(cls, exc: BaseException) -> bool:
        if isinstance(exc, urllib.error.HTTPError):
            return exc.code in cls.RETRY_HTTP_CODES
        return isinstance(exc, (urllib.error.URLError, TimeoutError, ConnectionError))

    @contextmanager
    def _open(self, request):
        """Log request progress without printing headers or credentials.

        A transient failure to open the request is retried after each of
        `retry_delays`. The host slot is released while the retry waits.
        """
        logger = logging.getLogger(__name__)
        delays = list(self.retry_delays)
        while True:
            with self._host_slot(request.full_url):
                started = time.monotonic()
                logger.info("fetch %s %s", request.get_method(), request.full_url)
                try:
                    response = SAFE_OPENER.open(request, timeout=self.timeout)
                except BaseException as exc:
                    logger.info(
                        "finished %s after %.1fs", request.full_url,
                        time.monotonic() - started,
                    )
                    if not delays or not self._transient(exc):
                        raise
                    error = exc
                else:
                    try:
                        with response:
                            yield response
                    finally:
                        logger.info(
                            "finished %s after %.1fs", request.full_url,
                            time.monotonic() - started,
                        )
                    return
            delay = delays.pop(0)
            logger.warning("retry %s in %ss after %s", request.full_url, delay, error)
            time.sleep(delay)

    def _headers(self, url: str, **extra: str) -> dict[str, str]:
        headers = {"User-Agent": USER_AGENT, **extra}
        token = os.environ.get("GITHUB_TOKEN")
        if token and url.startswith("https://api.github.com/"):
            headers["Authorization"] = f"Bearer {token}"
        return headers

    def get_json(self, url: str) -> Any:
        """Return the JSON at a URL, read once per fetcher.

        Every Ubuntu release and kernel row reads the same CVE, OSV, and USN
        records, and the releases now refresh in parallel. One read per URL
        keeps those repeats off the slow upstreams. A failed read is not kept,
        so a later caller retries it.
        """
        return self.memo(f"json:{url}", lambda: self._disk("json", url, self._read_json))

    def _read_json(self, url: str) -> Any:
        request = urllib.request.Request(url, headers=self._headers(url))
        try:
            with self._open(request) as response:
                return json.load(response)
        except (urllib.error.URLError, OSError, ValueError) as exc:
            raise MinimumRefreshError(f"cannot read {url}: {exc}") from exc

    def get_optional_json(self, url: str) -> Any | None:
        """Return JSON, or None only when an exact upstream object is absent.

        A missing release means its availability is not confirmed yet. Other
        HTTP, network, and JSON failures must stop the refresh, because treating
        an unavailable feed as an unavailable fix would grant an indefinite
        audit pass. Read once per fetcher, like `get_json`.
        """
        return self.memo(
            f"optional-json:{url}",
            lambda: self._disk("optional-json", url, self._read_optional_json),
        )

    def _disk(self, kind: str, url: str, read) -> Any:
        """Keep a successful read in CMAX_REFRESH_CACHE for the next attempt.

        The workflow kills an attempt that runs out of time and starts over.
        Without this, every attempt re-read the same slow ubuntu.com records
        and none finished. Unset outside the workflow step.
        """
        root = os.environ.get("CMAX_REFRESH_CACHE")
        if not root:
            return read(url)
        path = Path(root) / f"{hashlib.sha256(f'{kind}:{url}'.encode()).hexdigest()}.json"
        try:
            return json.loads(path.read_text(encoding="utf-8"))["value"]
        except (OSError, ValueError, KeyError):
            pass
        value = read(url)
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(f".{os.getpid()}.{threading.get_ident()}.tmp")
        tmp.write_text(json.dumps({"url": url, "value": value}), encoding="utf-8")
        os.replace(tmp, path)
        return value

    def _read_optional_json(self, url: str) -> Any | None:
        request = urllib.request.Request(url, headers=self._headers(url))
        try:
            with self._open(request) as response:
                return json.load(response)
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                return None
            raise MinimumRefreshError(f"cannot read {url}: {exc}") from exc
        except (urllib.error.URLError, OSError, ValueError) as exc:
            raise MinimumRefreshError(f"cannot read {url}: {exc}") from exc

    def post_json(self, url: str, body: dict) -> Any:
        request = urllib.request.Request(
            url,
            data=json.dumps(body).encode(),
            headers=self._headers(url, **{"Content-Type": "application/json"}),
        )
        try:
            with self._open(request) as response:
                return json.load(response)
        except (urllib.error.URLError, OSError, ValueError) as exc:
            raise MinimumRefreshError(f"cannot query {url}: {exc}") from exc

    git_timeout: int = 900
    # git.launchpad.net answers HTTP 504 for a minute or two at a time.
    git_retry_delays: tuple[float, ...] = (15, 45, 90)
    _shared_lock = threading.RLock()

    def _state(self, name: str) -> dict:
        """A per-instance cache, created on first use (Fetcher has no __init__)."""
        with Fetcher._shared_lock:
            if name not in self.__dict__:
                self.__dict__[name] = {}
            return self.__dict__[name]

    def memo(self, key: str, compute) -> Any:
        """Compute a value once per fetcher and key, one caller at a time.

        For reads that every release and kernel row repeats and that can take
        a long time to fail, such as the Ubuntu CVE record of an `allKernels`
        CVE. Failures are not kept.
        """
        values, locks = self._state("_memo_values"), self._state("_memo_locks")
        with Fetcher._shared_lock:
            lock = locks.setdefault(key, threading.Lock())
        with lock:
            if key not in values:
                values[key] = compute()
            return copy.deepcopy(values[key])

    def _git(self, url: str, *args: str, cwd: str | None = None,
             data: bytes | None = None) -> bytes:
        try:
            done = subprocess.run(
                ["git", *args], cwd=cwd, input=data, capture_output=True,
                timeout=self.git_timeout, check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise MinimumRefreshError(f"cannot read {url}: git {args[0]}: {exc}") from exc
        # git grep exits 1 when nothing matches.
        if done.returncode != 0 and not (args[0] == "grep" and done.returncode == 1):
            detail = done.stderr.decode("utf-8", "replace").strip().splitlines()
            raise MinimumRefreshError(
                f"cannot read {url}: git {args[0]} exited {done.returncode}: "
                f"{detail[-1] if detail else ''}"
            )
        return done.stdout

    def _git_clone(self, url: str) -> str:
        """Clone a repository shallow, once per fetcher, and return its path.

        The clone has no checkout: files are read from HEAD. The directory is
        removed when the fetcher is garbage collected or the process exits.
        """
        def clone() -> tempfile.TemporaryDirectory:
            logger = logging.getLogger(__name__)
            started = time.monotonic()
            logger.info("git clone --depth 1 %s", url)
            delays = list(self.git_retry_delays)
            while True:
                tmp = tempfile.TemporaryDirectory(prefix="cmax-git-")
                try:
                    self._git(url, "clone", "--quiet", "--depth", "1", "--no-checkout", url, tmp.name)
                    break
                except MinimumRefreshError as exc:
                    tmp.cleanup()
                    if not delays:
                        raise
                    delay = delays.pop(0)
                    logger.warning("retry git clone %s in %ss after %s", url, delay, exc)
                    time.sleep(delay)
                except BaseException:
                    tmp.cleanup()
                    raise
            logger.info("finished %s after %.1fs", url, time.monotonic() - started)
            return tmp

        clones, locks = self._state("_git_clones"), self._state("_git_clone_locks")
        with Fetcher._shared_lock:
            lock = locks.setdefault(url, threading.Lock())
        with lock:
            if url not in clones:
                clones[url] = clone()
            return clones[url].name

    def read_git_files(self, url: str, paths: Sequence[str]) -> dict[str, str]:
        """Return {path: text} for the files at HEAD of a git repository.

        A path that HEAD does not have is left out.
        """
        repo = self._git_clone(url)
        texts: dict[str, str] = {}
        if not paths:
            return texts
        out = self._git(
            url, "cat-file", "--batch", cwd=repo,
            data="".join(f"HEAD:{path}\n" for path in paths).encode(),
        )
        pos = 0
        for path in paths:
            end = out.index(b"\n", pos)
            header = out[pos:end].split()
            if header[-1:] == [b"missing"]:
                pos = end + 1
                continue
            if len(header) != 3:
                raise MinimumRefreshError(f"cannot read {url}: git cat-file {path}")
            size = int(header[2])
            texts[path] = out[end + 1:end + 1 + size].decode("utf-8", "replace")
            pos = end + 1 + size + 1
        return texts

    def grep_git_files(
        self, url: str, pattern: str, paths: Sequence[str]
    ) -> dict[str, str]:
        """Return {path: text} for the files under `paths` whose text matches
        the extended regular expression `pattern`, at HEAD of a git repository.

        Any git failure stops the refresh, because a partial read would drop a
        file without a trace.
        """
        repo = self._git_clone(url)
        listed = self._git(
            url, "grep", "-l", "-I", "-E", pattern, "HEAD", "--", *paths, cwd=repo
        ).decode("utf-8", "replace").split()
        names = [name.split(":", 1)[1] for name in listed if ":" in name]
        texts = self.read_git_files(url, names)
        logging.getLogger(__name__).info(
            "git grep %s: %d files", url, len(texts)
        )
        return texts

    def get_text_head(self, url: str, max_bytes: int = 1200) -> str | None:
        """Return the first bytes of a text file, or None when it is unreadable.

        A missing file or any non-success status returns None so the bulletin
        scan keeps going instead of failing the whole run.
        """
        request = urllib.request.Request(
            url,
            headers=self._headers(url, Range=f"bytes=0-{max_bytes - 1}"),
        )
        try:
            with self._open(request) as response:
                if response.status not in (200, 206):
                    return None
                return response.read(max_bytes).decode("utf-8", "replace")
        except (urllib.error.URLError, OSError):
            return None

    def ubuntu_usns(self) -> dict[str, dict]:
        """Every USN in the notice API shape, keyed by ID. Read once; do not modify."""
        with Fetcher._shared_lock:
            lock = self._state("_memo_locks").setdefault("ubuntu-usns", threading.Lock())
        with lock:
            state = self._state("_ubuntu_usns")
            if "value" not in state:
                usns = self._disk("usn-db", UBUNTU_USN_DB_URL, self._read_usn_db)
                state["value"] = ubuntu_usn_catch_up(usns, self.get_json)
            return state["value"]

    def _read_usn_db(self, url: str) -> dict[str, dict]:
        request = urllib.request.Request(url, headers=self._headers(url))
        try:
            with self._open(request) as response:
                raw = json.loads(bz2.decompress(response.read()))
        except (urllib.error.URLError, OSError, ValueError) as exc:
            raise MinimumRefreshError(f"cannot read {url}: {exc}") from exc
        return ubuntu_usn_index(raw)

    def get_text(self, url: str) -> str:
        """Return the whole text of a page, or stop the refresh.

        The Docker minimum extractor reads a full release-note page, so a page
        that cannot be read must fail the run instead of publishing an
        emptied minimum.
        """
        request = urllib.request.Request(url, headers=self._headers(url))
        try:
            with self._open(request) as response:
                return response.read().decode("utf-8", "replace")
        except (urllib.error.URLError, OSError) as exc:
            raise MinimumRefreshError(f"cannot read {url}: {exc}") from exc


_DEFAULT_FETCHER = Fetcher()


def _fetcher(fetch: Fetcher | None) -> Fetcher:
    return fetch if fetch is not None else _DEFAULT_FETCHER


def bulletin_url(year: int, a_id: int) -> str:
    return f"{NVIDIA_RAW}/{year}/{a_id}/{a_id}.json"


def bulletin_blob_url(year: int, a_id: int) -> str:
    return f"{NVIDIA_BLOB}/{year}/{a_id}/{a_id}.json"


def github_release_url(repo: str, tag: str) -> str:
    encoded = urllib.parse.quote(tag, safe="")
    return GITHUB_RELEASE.format(repo=repo, tag=encoded)


def github_release_availability(
    repo: str, tag: str, version: str, fetch: Fetcher | None = None
) -> dict[str, Any]:
    """Return availability evidence for one exact official GitHub release."""
    api_url = github_release_url(repo, tag)
    release = _fetcher(fetch).get_optional_json(api_url)
    encoded_tag = urllib.parse.quote(tag, safe="")
    release_url = f"https://github.com/{repo}/releases/tag/{encoded_tag}"
    if not isinstance(release, dict):
        return {
            "status": "unconfirmed",
            "feed": "github-release",
            "repo": repo,
            "tag": tag,
            "version": version,
            "url": release_url,
        }
    available = release.get("published_at")
    if not isinstance(available, str) or not available.strip():
        return {
            "status": "unconfirmed",
            "feed": "github-release",
            "repo": repo,
            "tag": tag,
            "version": version,
            "url": release.get("html_url") or release_url,
        }
    return {
        "status": "confirmed",
        "available": available,
        "feed": "github-release",
        "repo": repo,
        "tag": tag,
        "version": version,
        "url": release.get("html_url") or release_url,
    }


def nvidia_csaf_fix_availability(a_id: int, year: int, doc: dict) -> dict[str, Any]:
    """Record when NVIDIA's CSAF revision confirms the exact fixed product.

    Some NVIDIA products have no exact public release API. The revision date of
    the CSAF document that lists the fixed product is conservative evidence that
    the fix is available. A later refresh preserves the first confirmed date
    while that exact minimum stays unchanged.
    """
    tracking = doc.get("document", {}).get("tracking", {})
    available = tracking.get("current_release_date")
    bulletin_released = tracking.get("initial_release_date") or available
    result: dict[str, Any] = {
        "status": "confirmed" if available else "unconfirmed",
        "feed": "nvidia-csaf-fixed-product",
        "aId": a_id,
        "url": bulletin_blob_url(year, a_id),
    }
    if available:
        result["available"] = available
    if bulletin_released:
        result["bulletinReleased"] = bulletin_released
    return result


# ---------------------------------------------------------------------------
# CSAF product-tree walking
# ---------------------------------------------------------------------------


def csaf_arch_branches(doc: dict) -> Iterator[tuple[str, list[dict]]]:
    """Yield (architecture name, product_version children) for every arch branch."""

    def walk(node: dict) -> Iterator[tuple[str, list[dict]]]:
        for child in node.get("branches") or []:
            if child.get("category") == "architecture":
                kids = [
                    kid
                    for kid in (child.get("branches") or [])
                    if kid.get("category") == "product_version"
                ]
                if kids:
                    yield child.get("name", ""), kids
            yield from walk(child)

    for top in doc.get("product_tree", {}).get("branches") or []:
        yield from walk(top)


def csaf_product_labels(doc: dict) -> set[str]:
    """Return exact product labels declared anywhere in a CSAF product tree."""

    labels: set[str] = set()

    def walk(value: Any) -> None:
        if isinstance(value, dict):
            name = value.get("name")
            if isinstance(name, str) and name.strip():
                labels.add(name.strip())
            for child in value.values():
                walk(child)
        elif isinstance(value, list):
            for child in value:
                walk(child)

    walk(doc.get("product_tree") or {})
    return labels


def csaf_has_product(doc: dict, label: str) -> bool:
    wanted = label.casefold()
    return any(item.casefold() == wanted for item in csaf_product_labels(doc))


def csaf_has_product_prefix(doc: dict, prefix: str) -> bool:
    wanted = prefix.casefold()
    return any(item.casefold().startswith(wanted) for item in csaf_product_labels(doc))


def csaf_product_status_ids(doc: dict) -> set[str]:
    ids: set[str] = set()
    for vulnerability in doc.get("vulnerabilities") or []:
        for values in (vulnerability.get("product_status") or {}).values():
            if isinstance(values, list):
                ids.update(str(value) for value in values)
    return ids


def nvidia_csaf_documents(
    fetch: Fetcher | None = None,
    *,
    years: Sequence[int] | None = None,
) -> list[tuple[dict[str, int], dict]]:
    """Enumerate and fetch every NVIDIA bulletin CSAF document in policy scope.

    The Git tree is one atomic repository snapshot. A truncated tree, malformed
    path, missing document, or tracking-id mismatch blocks the refresh; otherwise
    a source outage could silently remove a security floor.
    """
    client = _fetcher(fetch)
    tree = client.get_json(NVIDIA_CSAF_TREE)
    if not isinstance(tree, dict) or not isinstance(tree.get("tree"), list):
        raise MinimumRefreshError(
            f"NVIDIA CSAF tree has an unexpected shape: {NVIDIA_CSAF_TREE}"
        )
    if tree.get("truncated"):
        raise MinimumRefreshError(
            f"NVIDIA CSAF tree is truncated: {NVIDIA_CSAF_TREE}"
        )
    selected_years = (
        {int(year) for year in years}
        if years is not None
        else set(range(NVIDIA_CSAF_START_YEAR, datetime.now(timezone.utc).year + 1))
    )
    refs: list[dict[str, int]] = []
    pattern = re.compile(r"^(\d{4})/(\d+)/(\d+)\.json$")
    for entry in tree["tree"]:
        if entry.get("type") != "blob":
            continue
        match = pattern.fullmatch(str(entry.get("path", "")))
        if not match or match.group(2) != match.group(3):
            continue
        year, a_id = int(match.group(1)), int(match.group(2))
        if year in selected_years:
            refs.append({"year": year, "aId": a_id})
    refs.sort(key=lambda ref: (ref["year"], ref["aId"]))
    if not refs:
        years_text = ", ".join(str(year) for year in sorted(selected_years))
        raise MinimumRefreshError(
            f"NVIDIA CSAF tree contains no bulletin documents for {years_text}"
        )

    def read(ref: dict[str, int]) -> tuple[dict[str, int], dict]:
        doc = client.get_json(bulletin_url(ref["year"], ref["aId"]))
        tracking_id = str(doc.get("document", {}).get("tracking", {}).get("id", ""))
        if tracking_id != str(ref["aId"]):
            raise MinimumRefreshError(
                f"NVIDIA CSAF {bulletin_url(ref['year'], ref['aId'])} "
                f"declares tracking id {tracking_id!r}"
            )
        return ref, doc

    with ThreadPoolExecutor(max_workers=min(8, len(refs))) as pool:
        return list(pool.map(read, refs))


def version_key(version: str) -> tuple:
    """Order versions numerically and rank a release above its own prerelease.

    Returns (release numbers, stable flag, prerelease number). The release part
    stops at the prerelease marker, so 1.5.0 and 1.5.0-rc.3 share a release
    tuple and the stable flag decides between them. Ordering the prerelease
    digits inside the release tuple instead would rank 1.5.0-rc.3 as
    ((1,5,0,3),) above 1.5.0 as ((1,5,0),), which let the runc ladder keep a
    release candidate as the published minimum and grade a vulnerable host as a
    pass.

    Examples::

        version_key("1.5.0")      > version_key("1.5.0-rc.3")
        version_key("1.5.0-rc.3") > version_key("1.5.0-rc.2")
        version_key("1.4.3")      > version_key("1.4.0-rc.3")

    Any other string is read as its digits in order, so Debian-style values
    such as "6.8.0-124.124" and "1:8.2.2+ds-0ubuntu1.10" still compare without
    raising.
    """
    text = str(version)
    marker = PRERELEASE.search(text)
    release_text = text[: marker.start()] if marker else text
    release = tuple(int(part) for part in re.findall(r"\d+", release_text))
    if marker is None:
        return (release, 1, 0)
    return (release, 0, int(marker.group(1) or 0))


def classify_phrase(phrase: str | None) -> tuple[str | None, str | None]:
    """Classify one upstream version phrase and return (role, version).

    Roles:
      ``fixed``   the named version is patched ("X or newer", a bare "X")
      ``priorTo`` everything below the named version is affected
      ``legacy``  a retired versioning scheme, "1.7.21 and older versions"
      ``affected`` any other affected wording, such as
                  "All versions up to and including Y" or "0.0  to 4.5.2"
      ``None``    no version, or wording this parser does not recognize

    The version always comes from the version regex, never from the raw
    string, so decoration such as the trailing comma in "24.10.50 or newer,"
    stays out of the result.
    """
    # "13.4 U1" and "13.4 Update 1" name the update release 13.4.1.
    text = CUDA_UPDATE_RELEASE.sub(r"\1.\2", (phrase or "").strip())
    match = VERSION.search(text)
    if not match:
        return None, None
    version = match.group(0)
    if LEGACY_PHRASE.match(text):
        return "legacy", version
    if AFFECTED_PHRASE.match(text):
        if re.search(r"prior\s+to", text, re.IGNORECASE):
            return "priorTo", version
        return "affected", version
    if FIXED_PHRASE.search(text) or text == version or text.endswith(version):
        return "fixed", version
    return None, version


def resolve_fixed(kids: list[dict], product_filter: str | None = None) -> str | None:
    """Pick the fixed version out of a set of product_version siblings.

    The CSAF field roles here are the reverse of the intuitive reading: the
    branch ``name`` is the product label ("Tesla", "NVIDIA Container Toolkit")
    and ``product.name`` carries the version phrase ("All versions prior to X").
    Reading them the other way round yields nothing at all.

    Preference order:
      1. a sibling whose version phrase carries no "all versions ..." wording
      2. the version named inside "All versions prior to X"
    "All versions up to and including Y" never yields a minimum on its own,
    because Y itself is vulnerable, and neither does "X and older versions".
    """
    if product_filter:
        kids = [kid for kid in kids if kid.get("name") == product_filter]
    fixed_candidates: list[str] = []
    prior_to: list[str] = []
    for kid in kids:
        role, version = classify_phrase(kid.get("product", {}).get("name"))
        if role == "fixed":
            fixed_candidates.append(version)
        elif role == "priorTo":
            prior_to.append(version)
    pool = fixed_candidates or prior_to
    if not pool:
        return None
    return max(pool, key=version_key)


def release_line_name(label: str | None) -> str | None:
    """Return the release line of a product label: "VIRTIO-Net LTS25" -> "LTS25".

    Line names come from the bulletin, so a new line appears without a code
    change. A label with no release-line suffix yields None and contributes no
    line, which the fail-closed check then reports.
    """
    parts = (label or "").split()
    if not parts:
        return None
    candidate = parts[-1]
    return candidate if RELEASE_LINE.fullmatch(candidate) else None


# ---------------------------------------------------------------------------
# Per-component extractors
# ---------------------------------------------------------------------------


def nvidia_source(a_id: int, year: int, doc: dict) -> dict:
    tracking = doc["document"]["tracking"]
    return {
        "feed": "nvidia-csaf",
        "aId": a_id,
        "title": doc["document"]["title"],
        "released": tracking.get("initial_release_date")
        or tracking["current_release_date"],
        "url": bulletin_blob_url(year, a_id),
    }


def driver_branches_in(doc: dict) -> dict[str, str]:
    """Return the data-center Linux driver branches one bulletin publishes.

    Linux Tesla branches only: no vGPU guest driver, no Virtual GPU Manager,
    no cloud gaming, no Windows.
    """
    branches: dict[str, str] = {}
    for arch, kids in csaf_arch_branches(doc):
        match = re.fullmatch(r"Linux\(R(\d+)\)", arch.strip())
        if not match:
            continue
        fixed = resolve_fixed(kids, product_filter="Tesla")
        if fixed:
            branches[match.group(1)] = fixed
    return branches


def nvidia_driver_minimums(
    refs: Sequence[dict[str, Any]] | None = None,
    fetch: Fetcher | None = None,
    *,
    documents: Sequence[tuple[dict[str, int], dict]] | None = None,
) -> dict:
    """Merge every applicable driver bulletin into one minimum per branch.

    A branch keeps the highest fixed version any applicable bulletin publishes for
    it, compared numerically. The result does not depend on the order of `refs`.

    A newer bulletin that skips a branch below its newest listed branch retires
    that branch. NVIDIA tells users of an earlier branch with no listed update to
    upgrade to the latest branch, so the branch has no fix for that bulletin's
    CVEs and no release passes. 5821 lists R595 / R580 / R535 and skips R570 and
    R590, which only the earlier 5747 lists. A CVE record does not say otherwise:
    its defaultStatus applies only inside each listed product and branch entry.
    """
    if refs is not None and documents is not None:
        raise ValueError("pass refs or documents, not both")
    if documents is None:
        if refs is None:
            documents = nvidia_csaf_documents(fetch=fetch)
        else:
            documents = [
                (ref, _fetcher(fetch).get_json(bulletin_url(ref["year"], ref["aId"])))
                for ref in refs
            ]
    branches: dict[str, str] = {}
    branch_sources: dict[str, int] = {}
    sources: list[dict] = []
    listed: list[tuple[str, int, set[int]]] = []
    for ref, doc in documents:
        year, a_id = ref["year"], ref["aId"]
        extracted = driver_branches_in(doc)
        if not extracted:
            continue
        source = nvidia_source(a_id, year, doc)
        sources.append(source)
        listed.append((str(source["released"])[:10], a_id, {int(b) for b in extracted}))
        for branch, fixed in extracted.items():
            current = branches.get(branch)
            if current is None or version_key(fixed) > version_key(current):
                branches[branch] = fixed
                branch_sources[branch] = a_id
    released = {a_id: day for day, a_id, _ in listed}
    retired: dict[str, int] = {}
    for branch in list(branches):
        skipped_by = [
            (day, a_id) for day, a_id, names in listed
            if day > released[branch_sources[branch]]
            and int(branch) not in names and int(branch) < max(names)
        ]
        if skipped_by:
            retired[branch] = min(skipped_by)[1]
            del branches[branch], branch_sources[branch]
    unfixed = {
        branch: {"cve": cve, "upgradeTo": target, "source": url}
        for cve, (a_id, target, url) in NVIDIA_UNCONFIRMED_FIXES.items()
        if branch_sources.get(target) == a_id
        for branch in branches
        if int(branch) < int(target) and branch_sources[branch] == a_id
    }
    # `source` stays the newest bulletin so the block keeps the single-source
    # shape every other component uses; `sources` and `branchSources` carry the
    # merge detail.
    sources.sort(key=lambda item: (str(item["released"])[:10], item["aId"]))
    newest = sources[-1] if sources else {}
    sources_by_id = {str(item["aId"]): item for item in sources}
    by_branch = sorted(branches.items(), key=lambda kv: int(kv[0]))
    minimum_availability: dict[str, dict[str, Any]] = {}
    for branch, fixed in by_branch:
        availability = github_release_availability(
            NVIDIA_DRIVER_RELEASE_REPO, fixed, fixed, fetch=fetch
        )
        source = sources_by_id.get(str(branch_sources[branch]))
        if source and source.get("released"):
            availability["bulletinReleased"] = source["released"]
        minimum_availability[branch] = availability
    return {
        "kind": "branchMap",
        "branches": dict(by_branch),
        "branchSources": {branch: branch_sources[branch] for branch, _ in by_branch},
        "retiredBranches": dict(sorted(retired.items(), key=lambda kv: int(kv[0]))),
        "unfixedBranches": dict(sorted(unfixed.items(), key=lambda kv: int(kv[0]))),
        "floorAvailability": minimum_availability,
        "advisory": NVIDIA_ADVISORY.format(a_id=newest.get("aId", "")),
        "source": newest,
        "sources": sorted(sources, key=lambda item: item["aId"]),
    }


def connectx_document_applies(doc: dict) -> bool:
    """Whether a networking bulletin covers ClusterMAX's supported hardware."""
    for arch, kids in csaf_arch_branches(doc):
        if not any(
            product.lower() in arch.lower()
            for product in NVIDIA_NETWORK_SUPPORTED_PRODUCTS
        ):
            continue
        if any(
            re.match(r"^(?:connectx|bluefield)(?:\s|$)", str(kid.get("name", "")), re.I)
            for kid in kids
        ):
            return True
    return False


def connectx_trains_in(doc: dict) -> dict[str, int]:
    """Return firmware train -> fixed patch for ConnectX / BlueField products."""
    if not connectx_document_applies(doc):
        return {}

    trains: dict[str, int] = {}
    network = re.compile(r"connectx|bluefield", re.IGNORECASE)
    for arch, kids in csaf_arch_branches(doc):
        product_text = " ".join(
            [
                arch,
                *[str(kid.get("name", "")) for kid in kids],
                *[
                    str(kid.get("product", {}).get("product_id", ""))
                    for kid in kids
                ],
            ]
        )
        if not network.search(product_text):
            continue
        for label in {str(kid.get("name", "")) for kid in kids}:
            fixed = resolve_fixed(kids, product_filter=label)
            parts = [int(part) for part in re.findall(r"\d+", fixed or "")]
            if len(parts) < 2:
                continue
            # Full NIC firmware is hardware-family.train.patch (16.35.8008);
            # some CSAF products omit the hardware family (47.1020).
            train, patch = str(parts[-2]), parts[-1]
            trains[train] = max(patch, trains.get(train, 0))
    return trains


def connectx_minimums(
    year: int | None = None,
    a_id: int | None = None,
    fetch: Fetcher | None = None,
    *,
    documents: Sequence[tuple[dict[str, int], dict]] | None = None,
) -> dict:
    """Merge every applicable CSAF bulletin into firmware train minimums."""
    if documents is not None and (year is not None or a_id is not None):
        raise ValueError("pass year/a_id or documents, not both")
    if documents is None:
        if year is not None or a_id is not None:
            if year is None or a_id is None:
                raise ValueError("year and a_id must be passed together")
            ref = {"year": year, "aId": a_id}
            documents = [(ref, _fetcher(fetch).get_json(bulletin_url(year, a_id)))]
        else:
            documents = nvidia_csaf_documents(fetch=fetch)
    trains: dict[str, int] = {}
    train_availability: dict[str, dict[str, Any]] = {}
    sources: list[dict] = []
    ga_ranges: list[dict[str, str]] = []
    for ref, doc in documents:
        extracted = connectx_trains_in(doc)
        if not extracted:
            continue
        # Preserve explicit vendor GA ranges from every applicable bulletin.
        for arch, kids in csaf_arch_branches(doc):
            for kid in kids:
                product = str(kid.get("name") or "")
                phrase = str(kid.get("product", {}).get("name") or "")
                match = re.fullmatch(r"(\d+\.\d+)\s+or newer", phrase.strip(), re.I)
                if product in {"ConnectX GA", "BlueField GA"} and match:
                    ga_range = {
                        "product": product, "architectures": arch,
                        "minimum": match.group(1), "relation": "or-newer",
                    }
                    previous = next((
                        item for item in ga_ranges
                        if item["product"] == product and item["architectures"] == arch
                    ), None)
                    if previous is None:
                        ga_ranges.append(ga_range)
                    elif version_key(ga_range["minimum"]) > version_key(previous["minimum"]):
                        previous["minimum"] = ga_range["minimum"]
        year, a_id = ref["year"], ref["aId"]
        source = nvidia_source(a_id, year, doc)
        sources.append(source)
        availability = nvidia_csaf_fix_availability(a_id, year, doc)
        for train, patch in extracted.items():
            if patch <= trains.get(train, -1):
                continue
            trains[train] = patch
            train_availability[train] = {
                **availability,
                "version": f"{train}.{patch}",
            }
    sources.sort(key=lambda item: (str(item["released"])[:10], item["aId"]))
    newest = sources[-1] if sources else {}
    return {
        "kind": "trainMap",
        "trains": dict(sorted(trains.items(), key=lambda kv: int(kv[0]))),
        "gaRanges": ga_ranges,
        "floorAvailability": dict(
            sorted(train_availability.items(), key=lambda kv: int(kv[0]))
        ),
        "advisory": NVIDIA_ADVISORY.format(a_id=newest.get("aId", "")),
        "source": newest,
        "sources": sorted(sources, key=lambda item: item["aId"]),
    }


def _virtio_net_minimums_from_document(year: int, a_id: int, doc: dict) -> dict:
    """VIRTIO-Net for BlueField release lines: GA and the LTS lines.

    This is a separate product from the ConnectX / BlueField firmware trains
    and carries its own versioning, so it is its own component. CVE-2026-65094
    is a tenant-to-host escape class defect: a VM user can reach a
    Write-What-Where condition in Virtio-Net on a BlueField-3 DPU.
    """
    fixed: dict[str, list[str]] = {}
    prior_to: dict[str, list[str]] = {}
    legacy: dict[str, list[str]] = {}
    for _arch, kids in csaf_arch_branches(doc):
        for kid in kids:
            line = release_line_name(kid.get("name"))
            if not line:
                continue
            role, version = classify_phrase(kid.get("product", {}).get("name"))
            if role == "fixed":
                fixed.setdefault(line, []).append(version)
            elif role == "priorTo":
                prior_to.setdefault(line, []).append(version)
            elif role == "legacy":
                legacy.setdefault(line, []).append(version)
    lines: dict[str, dict[str, str]] = {}
    for line in sorted(set(fixed) | set(prior_to)):
        pool = fixed.get(line) or prior_to.get(line) or []
        if not pool:
            continue
        entry = {"fixed": max(pool, key=version_key)}
        if legacy.get(line):
            entry["legacyAffectedThrough"] = max(legacy[line], key=version_key)
        lines[line] = entry
    availability = nvidia_csaf_fix_availability(a_id, year, doc)
    return {
        "kind": "releaseLines",
        "lines": lines,
        "floorAvailability": {
            line: {**availability, "version": entry["fixed"]}
            for line, entry in lines.items()
        },
        "cves": [item["cve"] for item in doc.get("vulnerabilities", []) if item.get("cve")],
        "advisory": NVIDIA_ADVISORY.format(a_id=a_id),
        "source": nvidia_source(a_id, year, doc),
    }


def virtio_net_minimums(year: int, a_id: int, fetch: Fetcher | None = None) -> dict:
    """Extract one VIRTIO-Net bulletin; production merges the CSAF catalog."""

    doc = _fetcher(fetch).get_json(bulletin_url(year, a_id))
    return _virtio_net_minimums_from_document(year, a_id, doc)


def nvidia_virtio_net_minimums(
    documents: Sequence[tuple[dict[str, int], dict]],
) -> dict:
    """Merge every catalog document that explicitly declares VIRTIO-Net."""

    lines: dict[str, dict[str, str]] = {}
    availability: dict[str, dict[str, Any]] = {}
    cves: set[str] = set()
    sources: list[dict] = []
    for ref, doc in documents:
        if not csaf_has_product_prefix(doc, NVIDIA_VIRTIO_PRODUCT_PREFIX):
            continue
        block = _virtio_net_minimums_from_document(ref["year"], ref["aId"], doc)
        if not block["lines"]:
            raise MinimumRefreshError(
                f"virtioNetBluefield: NVIDIA CSAF {ref['aId']} declares "
                f"{NVIDIA_VIRTIO_PRODUCT_PREFIX} but yields no fixed release lines"
            )
        sources.append(block["source"])
        cves.update(block["cves"])
        for line, entry in block["lines"].items():
            current = lines.get(line)
            if current is not None and version_key(entry["fixed"]) <= version_key(
                current["fixed"]
            ):
                continue
            lines[line] = entry
            availability[line] = block["floorAvailability"][line]
    sources.sort(key=lambda item: (str(item["released"])[:10], item["aId"]))
    newest = sources[-1] if sources else {}
    result = {
        "kind": "releaseLines",
        "lines": dict(sorted(lines.items())),
        "floorAvailability": dict(sorted(availability.items())),
        "cves": sorted(cves),
        "advisory": NVIDIA_ADVISORY.format(a_id=newest.get("aId", "")),
        "source": newest,
    }
    if len(sources) > 1:
        result["sources"] = sorted(sources, key=lambda item: item["aId"])
    return result


def _simple_product_minimum_from_document(
    year: int,
    a_id: int,
    doc: dict,
    *,
    product: str,
    fetch: Fetcher | None = None,
) -> dict:
    best: str | None = None
    affected_through: str | None = None
    labels = NVIDIA_SIMPLE_PRODUCT_ALIASES.get(product, (product,))
    for arch, kids in csaf_arch_branches(doc):
        # "All" covers Linux too (5910 lists CUDA Toolkit under "All").
        if "linux" not in arch.lower() and arch.strip().casefold() != "all":
            continue
        for label in labels:
            fixed = resolve_fixed(kids, product_filter=label)
            if fixed and (best is None or version_key(fixed) > version_key(best)):
                best = fixed
            for kid in kids:
                if kid.get("name") != label:
                    continue
                bound = inclusive_affected_bound(kid.get("product", {}).get("name"))
                if bound and (
                    affected_through is None
                    or version_key(bound) > version_key(affected_through)
                ):
                    affected_through = bound
    source = nvidia_source(a_id, year, doc)
    toolkit_release: str | None = None
    if best and affected_through and version_key(best) <= version_key(affected_through):
        # The bulletin contradicts itself: its fixed version is inside its own
        # affected range (5910: affected "0 to 13.4.1", fixed "13.4 U1"). Take
        # the later reading, the first release published after the affected
        # range, so the floor never admits a version the bulletin calls
        # affected.
        if product != "NVIDIA CUDA Toolkit":
            raise MinimumRefreshError(
                f"NVIDIA CSAF {a_id}: {product} fixed version {best} is inside "
                f"its own affected range through {affected_through}"
            )
        best = cuda_release_after(affected_through, fetch=fetch)
    if best and product == "NVIDIA CUDA Toolkit" and best.count(".") == 2:
        toolkit_release = best
        best = cuda_nvcc_version(toolkit_release, fetch=fetch)
    if best and product == "NVIDIA Container Toolkit":
        availability = github_release_availability(
            NVIDIA_CONTAINER_TOOLKIT_RELEASE_REPO, f"v{best}", best, fetch=fetch
        )
        availability["bulletinReleased"] = source["released"]
    else:
        availability = nvidia_csaf_fix_availability(a_id, year, doc)
        if best:
            availability["version"] = best
        if toolkit_release:
            availability["toolkitRelease"] = toolkit_release
    return {
        "kind": "minimum",
        "minimum": best,
        "fixAvailability": availability,
        "cves": [item["cve"] for item in doc.get("vulnerabilities", []) if item.get("cve")],
        "advisory": NVIDIA_ADVISORY.format(a_id=a_id),
        "source": source,
    }


def inclusive_affected_bound(phrase: str | None) -> str | None:
    """Return the last affected version of an inclusive range phrase.

    "0 to 13.4.1" and "All versions up to and including 13.4.1" both name
    13.4.1 as affected. "All versions prior to X" is exclusive and yields None.
    """
    text = CUDA_UPDATE_RELEASE.sub(r"\1.\2", (phrase or "").strip())
    if not re.search(r"\bto\b", text, re.IGNORECASE) or re.search(
        r"prior\s+to", text, re.IGNORECASE
    ):
        return None
    versions = VERSION.findall(text)
    return versions[-1] if versions else None


def cuda_release_after(release: str, fetch: Fetcher | None = None) -> str:
    """Return the first CUDA Toolkit release NVIDIA published after `release`."""
    text = _fetcher(fetch).get_text(CUDA_REDIST_INDEX)
    later = sorted(
        {
            found
            for found in CUDA_REDIST_RELEASE.findall(text)
            if version_key(found) > version_key(release)
        },
        key=version_key,
    )
    if not later:
        raise MinimumRefreshError(
            f"cudaToolkit: {CUDA_REDIST_INDEX} lists no release after {release}"
        )
    return later[0]


def cuda_nvcc_version(release: str, fetch: Fetcher | None = None) -> str:
    """Return the nvcc version that CUDA Toolkit `release` (X.Y.Z) ships.

    The manifest is NVIDIA's own release record. A missing manifest or nvcc
    entry stops the refresh instead of publishing a toolkit number that the
    audit would compare against an nvcc build number.
    """
    url = CUDA_REDIST_MANIFEST.format(release=release)
    manifest = _fetcher(fetch).get_json(url)
    version = ((manifest or {}).get("cuda_nvcc") or {}).get("version")
    if not isinstance(version, str) or not VERSION.fullmatch(version.strip()):
        raise MinimumRefreshError(
            f"cudaToolkit: {url} names no cuda_nvcc version for toolkit {release}"
        )
    return version.strip()


def csaf_has_simple_product(doc: dict, label: str) -> bool:
    return any(
        csaf_has_product(doc, alias)
        for alias in NVIDIA_SIMPLE_PRODUCT_ALIASES.get(label, (label,))
    )


def simple_product_minimum(
    year: int, a_id: int, product: str | None = None, fetch: Fetcher | None = None
) -> dict:
    """Extract one Linux product bulletin; production merges the CSAF catalog."""

    doc = _fetcher(fetch).get_json(bulletin_url(year, a_id))
    return _simple_product_minimum_from_document(
        year, a_id, doc, product=product or "", fetch=fetch
    )


def nvidia_simple_product_minimums(
    documents: Sequence[tuple[dict[str, int], dict]],
    fetch: Fetcher | None = None,
) -> dict[str, dict]:
    """Reduce all catalog bulletins for CUDA and Container Toolkit."""

    results: dict[str, dict] = {}
    for key, label in NVIDIA_SIMPLE_PRODUCTS:
        candidates: list[dict] = []
        cves: set[str] = set()
        sources: list[dict] = []
        for ref, doc in documents:
            if not csaf_has_simple_product(doc, label):
                continue
            block = _simple_product_minimum_from_document(
                ref["year"], ref["aId"], doc, product=label, fetch=fetch
            )
            if not block["minimum"]:
                raise MinimumRefreshError(
                    f"{key}: NVIDIA CSAF {ref['aId']} declares {label} "
                    "but yields no Linux minimum"
                )
            candidates.append(block)
            cves.update(block["cves"])
            sources.append(block["source"])
        if not candidates:
            continue
        winner = max(candidates, key=lambda block: version_key(block["minimum"]))
        result = {**winner, "cves": sorted(cves)}
        if len(sources) > 1:
            result["sources"] = sorted(sources, key=lambda item: item["aId"])
        results[key] = result
    return results


def _snap4_minimums_from_document(year: int, a_id: int, doc: dict) -> dict:
    """SNAP-4 Container trains from one bulletin.

    Every version in a fixed phrase is a fix for its own major.minor train:
    "SNAP-4.9.1, SNAP4 4.5.5" gives 4.9 -> 4.9.1 and 4.5 -> 4.5.5. Each train
    keeps the highest fixed version any CVE in the bulletin needs.
    """
    lines: dict[str, dict[str, str]] = {}
    for _arch, kids in csaf_arch_branches(doc):
        for kid in kids:
            if kid.get("name") != NVIDIA_SNAP4_PRODUCT:
                continue
            phrase = str(kid.get("product", {}).get("name") or "")
            if AFFECTED_PHRASE.match(phrase.strip()) or re.search(
                r"prior\s+to|up\s+to", phrase, re.IGNORECASE
            ):
                continue
            for version in VERSION.findall(phrase):
                if version.count(".") != 2:
                    continue
                train = ".".join(version.split(".")[:2])
                current = lines.get(train)
                if current is None or version_key(version) > version_key(current["fixed"]):
                    lines[train] = {"fixed": version}
    availability = nvidia_csaf_fix_availability(a_id, year, doc)
    return {
        "kind": "releaseLines",
        "lines": dict(sorted(lines.items(), key=lambda kv: version_key(kv[0]))),
        "floorAvailability": {
            train: {**availability, "version": entry["fixed"]}
            for train, entry in lines.items()
        },
        "cves": [item["cve"] for item in doc.get("vulnerabilities", []) if item.get("cve")],
        "advisory": NVIDIA_ADVISORY.format(a_id=a_id),
        "source": nvidia_source(a_id, year, doc),
    }


def nvidia_snap4_minimums(documents: Sequence[tuple[dict[str, int], dict]]) -> dict:
    """Merge every catalog document that declares the SNAP-4 Container."""

    lines: dict[str, dict[str, str]] = {}
    availability: dict[str, dict[str, Any]] = {}
    cves: set[str] = set()
    sources: list[dict] = []
    for ref, doc in documents:
        if not csaf_has_product(doc, NVIDIA_SNAP4_PRODUCT):
            continue
        block = _snap4_minimums_from_document(ref["year"], ref["aId"], doc)
        if not block["lines"]:
            raise MinimumRefreshError(
                f"snap4Container: NVIDIA CSAF {ref['aId']} declares "
                f"{NVIDIA_SNAP4_PRODUCT} but yields no fixed train"
            )
        sources.append(block["source"])
        cves.update(block["cves"])
        for train, entry in block["lines"].items():
            current = lines.get(train)
            if current is not None and version_key(entry["fixed"]) <= version_key(
                current["fixed"]
            ):
                continue
            lines[train] = entry
            availability[train] = block["floorAvailability"][train]
    if not sources:
        return {}
    sources.sort(key=lambda item: (str(item["released"])[:10], item["aId"]))
    newest = sources[-1]
    result = {
        "kind": "releaseLines",
        "lines": dict(sorted(lines.items(), key=lambda kv: version_key(kv[0]))),
        "floorAvailability": dict(
            sorted(availability.items(), key=lambda kv: version_key(kv[0]))
        ),
        "cves": sorted(cves),
        "advisory": NVIDIA_ADVISORY.format(a_id=newest["aId"]),
        "source": newest,
    }
    if len(sources) > 1:
        result["sources"] = sources
    return result


def _bulletin_product_minimums_from_document(
    year: int,
    a_id: int,
    doc: dict,
    products: Sequence[tuple[str, str]],
    fetch: Fetcher | None = None,
) -> dict[str, dict]:
    """One bulletin, one `minimum` component per product it covers.

    Every product is resolved from the same fetched document and every one
    gets a block, so a product that stops resolving yields an empty minimum
    that the fail-closed check reports, instead of disappearing.

    Architecture branch names are not filtered here. DCGM bulletins use
    product-wide architecture labels such as "All(4.5)" and "All(4.8)".
    """
    cves = [item["cve"] for item in doc.get("vulnerabilities", []) if item.get("cve")]
    source = nvidia_source(a_id, year, doc)
    blocks: dict[str, dict] = {}
    for key, label in products:
        best: str | None = None
        for _arch, kids in csaf_arch_branches(doc):
            fixed = resolve_fixed(kids, product_filter=label)
            if fixed and (best is None or version_key(fixed) > version_key(best)):
                best = fixed
        blocks[key] = {
            "kind": "minimum",
            "minimum": best,
            "cves": list(cves),
            "advisory": NVIDIA_ADVISORY.format(a_id=a_id),
            "source": source,
        }
    dcgm_version = blocks.get("dcgm", {}).get("minimum")
    exporter_version = blocks.get("dcgmExporter", {}).get("minimum")
    if dcgm_version and exporter_version:
        tag = f"{dcgm_version}-{exporter_version}"
        for block in blocks.values():
            block["fixAvailability"] = github_release_availability(
                DCGM_EXPORTER_RELEASE_REPO,
                tag,
                str(block.get("minimum")),
                fetch=fetch,
            )
            block["fixAvailability"]["bulletinReleased"] = source["released"]
    for block in blocks.values():
        if "fixAvailability" not in block:
            availability = nvidia_csaf_fix_availability(a_id, year, doc)
            if block.get("minimum"):
                availability["version"] = block["minimum"]
            block["fixAvailability"] = availability
    return blocks


def bulletin_product_minimums(
    year: int,
    a_id: int,
    products: Sequence[tuple[str, str]],
    fetch: Fetcher | None = None,
) -> dict[str, dict]:
    """Extract one multi-product bulletin; production merges the CSAF catalog."""

    doc = _fetcher(fetch).get_json(bulletin_url(year, a_id))
    return _bulletin_product_minimums_from_document(
        year, a_id, doc, products, fetch=fetch
    )


def nvidia_dcgm_minimums(
    documents: Sequence[tuple[dict[str, int], dict]],
    fetch: Fetcher | None = None,
) -> dict[str, dict]:
    """Reduce every CSAF document that explicitly declares DCGM products."""

    candidates: dict[str, list[dict]] = {key: [] for key, _label in DCGM_PRODUCTS}
    cves: dict[str, set[str]] = {key: set() for key, _label in DCGM_PRODUCTS}
    sources: dict[str, list[dict]] = {key: [] for key, _label in DCGM_PRODUCTS}
    for ref, doc in documents:
        status_ids = csaf_product_status_ids(doc)
        applicable = [
            (key, label)
            for key, label in DCGM_PRODUCTS
            if csaf_has_product(doc, label)
            or any(NVIDIA_DCGM_PRODUCT_ID_PATTERNS[key].search(item) for item in status_ids)
        ]
        if not applicable:
            continue
        blocks = _bulletin_product_minimums_from_document(
            ref["year"], ref["aId"], doc, applicable, fetch=fetch
        )
        missing = [key for key, _label in applicable if not blocks[key]["minimum"]]
        if missing:
            raise MinimumRefreshError(
                f"NVIDIA CSAF {ref['aId']} yields no minimum for: "
                + ", ".join(missing)
            )
        for key, _label in applicable:
            block = blocks[key]
            candidates[key].append(block)
            cves[key].update(block["cves"])
            sources[key].append(block["source"])
    results: dict[str, dict] = {}
    for key, _label in DCGM_PRODUCTS:
        if not candidates[key]:
            continue
        winner = max(candidates[key], key=lambda block: version_key(block["minimum"]))
        result = {**winner, "cves": sorted(cves[key])}
        if len(sources[key]) > 1:
            result["sources"] = sorted(sources[key], key=lambda item: item["aId"])
        results[key] = result
    return results


def osv_package_vulns(
    package: str, ecosystem: str, fetch: Fetcher | None = None
) -> list[dict]:
    """Return every OSV advisory for a package, across every page.

    The query carries no version. A version-scoped query returns only the
    advisories that affect that one release, so an advisory published later
    against a newer branch never arrives and that branch keeps grading against
    a retired minimum.
    """
    client = _fetcher(fetch)
    query: dict[str, Any] = {"package": {"name": package, "ecosystem": ecosystem}}
    vulns: list[dict] = []
    seen: set[str] = set()
    for _page in range(OSV_MAX_PAGES):
        hits = client.post_json(OSV_QUERY_URL, query)
        for vuln in hits.get("vulns", []) or []:
            vuln_id = vuln.get("id", "")
            if vuln_id in seen:
                continue
            seen.add(vuln_id)
            vulns.append(vuln)
        token = hits.get("next_page_token")
        if not token:
            return vulns
        query = {**query, "page_token": token}
    raise MinimumRefreshError(
        f"OSV returned more than {OSV_MAX_PAGES} pages for {package}; "
        f"the ladder would be built from a truncated advisory set"
    )


def _go_module_major(package: str) -> int | None:
    """Return the major version that a Go module path pins, if any.

    A module at major version 2 or later carries a ``/vN`` path suffix. A
    module without the suffix holds the 0.x and 1.x releases.
    """
    match = re.search(r"/v(\d+)$", package)
    return int(match.group(1)) if match else None


def osv_ladder(
    packages: Sequence[str],
    release_repo: str,
    advisory: str,
    fetch: Fetcher | None = None,
) -> dict:
    """Highest fixed release per major.minor across every GHSA advisory.

    ``packages`` names every Go module path of one product. A product that
    changed its module path at a major version has one OSV package per path,
    and the ladder reads all of them.

    Beside the ladder, the block records ``advisoryRanges``: the SEMVER
    affected ranges of every advisory that contributed to it. The audit is
    offline at run time, so this is the only evidence it has to name the
    advisories that actually affect one observed version instead of the whole
    historical advisory set. A withdrawn advisory contributes nothing: its
    minimum is retracted upstream, so grading against it would fail a version
    the ecosystem no longer considers vulnerable. Only SEMVER ranges are read.
    A GIT range carries commit hashes, and a hash split on dots would enter
    the ladder as a branch key that no observed version can ever parse to,
    which the audit reads as an unusable table.

    OSV writes ``introduced: 0`` for a range that starts at the first release
    of its module. For a ``/vN`` module that release is N.0.0, not 0. The
    recorded range therefore starts at ``N.0.0-0``, the lowest pre-release of
    N.0.0. Without that, a range from the v2 module would hold every 1.x
    release, and the audit would name an advisory that 1.x never had.
    """
    names = tuple(packages)
    ladder: dict[str, str] = {}
    advisories: list[str] = []
    advisory_ranges: dict[str, list[dict[str, str]]] = {}
    candidates: dict[str, list[tuple[str, dict[str, Any] | None]]] = {}
    sources: dict[str, dict[str, Any]] = {}
    vulns: dict[str, dict] = {}
    for package in names:
        for vuln in osv_package_vulns(package, RUNC_ECOSYSTEM, fetch=fetch):
            # One advisory that affects two module paths arrives once per query.
            vulns.setdefault(vuln.get("id", ""), vuln)
    for vuln_id, vuln in vulns.items():
        if not vuln_id.startswith("GHSA-"):
            continue  # GO- entries duplicate the GHSA record.
        if vuln.get("withdrawn"):
            continue  # A retracted advisory must not hold a minimum in place.
        advisories.append(vuln_id)
        published = vuln.get("published")
        source = None
        if isinstance(published, str) and published.strip():
            source = {
                "id": vuln_id,
                "feed": "osv",
                "released": published,
                "url": f"https://osv.dev/vulnerability/{vuln_id}",
            }
            sources[vuln_id] = source
        ranges: list[dict[str, str]] = []
        for affected in vuln.get("affected", []):
            package = affected.get("package", {}).get("name")
            if package not in names:
                continue
            major = _go_module_major(package)
            first_release = "0" if major is None else f"{major}.0.0-0"
            for entry in affected.get("ranges", []):
                if entry.get("type") not in ("SEMVER", "ECOSYSTEM"):
                    continue
                introduced = first_release
                for event in entry.get("events", []):
                    if event.get("introduced"):
                        introduced = str(event["introduced"])
                        if introduced == "0":
                            introduced = first_release
                        continue
                    last_affected = event.get("last_affected")
                    if last_affected:
                        ranges.append(
                            {
                                "introduced": introduced,
                                "lastAffected": str(last_affected),
                            }
                        )
                        continue
                    fixed = event.get("fixed")
                    if not fixed:
                        continue
                    ranges.append({"introduced": introduced, "fixed": str(fixed)})
                    key = ".".join(fixed.split(".")[:2])
                    candidates.setdefault(key, []).append((fixed, source))
                    previous = ladder.get(key)
                    if previous is None or version_key(fixed) > version_key(previous):
                        ladder[key] = fixed
        if ranges:
            advisory_ranges[vuln_id] = ranges
    minimum_sources: dict[str, str] = {}
    for key, fixed in ladder.items():
        matching = [source for candidate, source in candidates[key] if candidate == fixed]
        # If one advisory that established this minimum has no publication date,
        # the audit cannot prove that the minimum is recent and grants no grace.
        if matching and all(source is not None for source in matching):
            earliest = min(matching, key=lambda item: str(item["released"]))
            minimum_sources[key] = str(earliest["id"])
    minimum_availability: dict[str, dict[str, Any]] = {}
    for key, fixed in sorted(ladder.items()):
        availability = github_release_availability(
            release_repo, f"v{fixed}", fixed, fetch=fetch
        )
        source = sources.get(minimum_sources.get(key, ""))
        if source and source.get("released"):
            availability["bulletinReleased"] = source["released"]
        minimum_availability[key] = availability
    result = {
        "kind": "ladder",
        "ladder": ladder,
        "floorAvailability": minimum_availability,
        "advisories": sorted(advisories),
        "advisoryRanges": {
            vuln_id: advisory_ranges[vuln_id] for vuln_id in sorted(advisory_ranges)
        },
        "advisory": advisory,
        "source": {
            "feed": "osv",
            "package": names[0],
            **({"packages": list(names)} if len(names) > 1 else {}),
            "ecosystem": RUNC_ECOSYSTEM,
            "url": OSV_QUERY_URL,
        },
    }
    if minimum_sources:
        result["floorSources"] = minimum_sources
        result["sources"] = [sources[source_id] for source_id in sorted(sources)]
    return result


def runc_ladder(fetch: Fetcher | None = None) -> dict:
    """Highest fixed runc release per major.minor. See ``osv_ladder``."""
    return osv_ladder((RUNC_PACKAGE,), RUNC_RELEASE_REPO, RUNC_ADVISORY, fetch=fetch)


def containerd_ladder(fetch: Fetcher | None = None) -> dict:
    """Highest fixed containerd release per major.minor. See ``osv_ladder``."""
    return osv_ladder(
        CONTAINERD_PACKAGES, CONTAINERD_RELEASE_REPO, CONTAINERD_ADVISORY, fetch=fetch
    )


def ubuntu_notice_url(notice_id: str) -> str:
    return f"{UBUNTU_NOTICE_URL}{notice_id}.json"


def ubuntu_usn_index(raw: Any) -> dict[str, dict]:
    """Canonical's USN database in the ubuntu.com notice API shape.

    Keeps only what the refresh reads: the publication time, the source
    packages of each release, and the CVEs. The database dates a USN with a
    Unix timestamp, which as UTC ISO text equals the API's `published`.
    """
    if not isinstance(raw, dict) or not raw:
        raise MinimumRefreshError("ubuntu: the USN database is empty")
    notices: dict[str, dict] = {}
    for key, usn in raw.items():
        if not isinstance(usn, dict):
            continue
        notice_id = str(usn.get("id") or key)
        notice_id = notice_id if notice_id.startswith("USN-") else f"USN-{notice_id}"
        try:
            published = datetime.fromtimestamp(
                float(usn["timestamp"]), timezone.utc
            ).replace(tzinfo=None).isoformat()
        except (KeyError, TypeError, ValueError, OverflowError):
            published = None
        notices[notice_id] = {
            "id": notice_id,
            "published": published,
            "release_packages": {
                codename: [
                    {"name": name, "version": source.get("version"), "is_source": True}
                    for name, source in (release.get("sources") or {}).items()
                    if isinstance(source, dict)
                ]
                for codename, release in (usn.get("releases") or {}).items()
                if isinstance(release, dict)
            },
            "cves": [{"id": cve} for cve in usn.get("cves") or [] if isinstance(cve, str)],
        }
    return notices


def ubuntu_usn_catch_up(usns: dict[str, dict], get_json) -> dict[str, dict]:
    """Add the newest notice-API USNs that the database lacks.

    Canonical rebuilds the database on each publish, so the first page
    normally overlaps it and nothing is added. If the file goes stale, newer
    pages fill the gap; a gap past UBUNTU_USN_GAP_PAGES stops the refresh.
    """
    for page in range(UBUNTU_USN_GAP_PAGES):
        query = urllib.parse.urlencode({"limit": 20, "offset": page * 20})
        notices = get_json(f"{UBUNTU_NOTICES_URL}?{query}").get("notices") or []
        found = [n for n in notices if str(n.get("id", "")).startswith("USN-")]
        overlap = not notices or any(n["id"] in usns for n in found)
        for n in found:
            if n.get("is_hidden") or n["id"] in usns:
                continue
            usns[n["id"]] = {
                "id": n["id"],
                "published": n.get("published"),
                "release_packages": {
                    codename: [p for p in packages if p.get("is_source")]
                    for codename, packages in (n.get("release_packages") or {}).items()
                },
                "cves": [{"id": c["id"]} for c in n.get("cves") or [] if c.get("id")],
            }
        if overlap:
            return usns
    raise MinimumRefreshError(
        f"ubuntu: {UBUNTU_USN_DB_URL} is more than {UBUNTU_USN_GAP_PAGES * 20} notices behind"
    )


def ubuntu_package_notices(
    package: str,
    codename: str = UBUNTU_RELEASE,
    fetch: Fetcher | None = None,
) -> list[dict]:
    """Return every USN that released one source package for one Ubuntu release."""

    matched: list[dict] = []
    for notice_id, notice in _fetcher(fetch).ubuntu_usns().items():
        source = next(
            (
                entry
                for entry in notice["release_packages"].get(codename, [])
                if entry.get("name") == package
                and isinstance(entry.get("version"), str)
                and entry["version"].strip()
            ),
            None,
        )
        if source is None:
            continue
        matched.append(
            {
                "id": notice_id,
                "published": notice["published"],
                "version": source["version"],
                "cves": sorted(
                    {item["id"] for item in notice["cves"] if item["id"].startswith("CVE-")}
                ),
            }
        )
    if not matched:
        raise MinimumRefreshError(
            f"Ubuntu notice discovery found no {package} source-package fixes for {codename}"
        )
    return matched


def ubuntu_package_minimum(
    package: str,
    codename: str = UBUNTU_RELEASE,
    fetch: Fetcher | None = None,
) -> dict:
    """Latest security-pocket source version published by an applicable USN."""

    notices = ubuntu_package_notices(package, codename=codename, fetch=fetch)
    minimum = max((notice["version"] for notice in notices), key=version_key)
    forcing = sorted(
        (notice for notice in notices if notice["version"] == minimum),
        key=lambda notice: (str(notice.get("published") or ""), notice["id"]),
    )[-1]
    published = forcing.get("published")
    if not isinstance(published, str) or not published.strip():
        raise MinimumRefreshError(
            f"Ubuntu notice {forcing['id']} does not date the {package} fix {minimum}"
        )
    url = ubuntu_notice_url(forcing["id"])
    entry = {
        "package": package,
        "status": "released",
        "fixed": minimum,
        "cveCount": len(forcing["cves"]),
        "released": published,
        "source": {
            "feed": "ubuntu-security-notice",
            "id": forcing["id"],
            "url": url,
        },
        "coverage": {
            "feed": UBUNTU_USN_DB_URL,
            "matchedNotices": len(notices),
        },
        "fixAvailability": {
            "status": "confirmed",
            "feed": "ubuntu-security-notice",
            "id": forcing["id"],
            "url": url,
            "version": minimum,
            "available": published,
            "bulletinReleased": published,
        },
    }
    if package == "linux":
        abi = kernel_abi(minimum)
        if abi is None:
            raise MinimumRefreshError(
                f"Ubuntu notice {forcing['id']} returned an unreadable kernel version "
                f"{minimum!r}"
            )
        entry["abi"] = abi
    return entry


def ubuntu_osv_urls(cve: str) -> tuple[str, str]:
    """The OSV.dev record and its GitHub mirror for one Ubuntu CVE."""
    year = cve.split("-")[1]
    return (
        f"{UBUNTU_OSV_VULN_URL}UBUNTU-{cve}",
        f"{UBUNTU_OSV_RAW_URL}{year}/UBUNTU-{cve}.json",
    )


def ubuntu_osv_notice_urls(notice_id: str) -> tuple[str, str]:
    """The OSV.dev record and its GitHub mirror for one USN."""
    return (
        f"{UBUNTU_OSV_VULN_URL}{notice_id}",
        f"{UBUNTU_OSV_RAW_URL.removesuffix('cve/')}usn/{notice_id}.json",
    )


def ubuntu_osv_record(cve: str, fetch: Fetcher | None = None) -> dict | None:
    """Canonical's OSV record for one CVE, or None when no mirror answers."""
    logger = logging.getLogger(__name__)
    for url in ubuntu_osv_urls(cve):
        try:
            doc = _fetcher(fetch).get_json(url)
        except MinimumRefreshError as exc:
            logger.warning("ubuntu osv: %s", exc)
            continue
        if isinstance(doc, dict) and doc.get("id") == f"UBUNTU-{cve}":
            return doc
        logger.warning("ubuntu osv: %s did not return UBUNTU-%s", url, cve)
    return None


def _osv_fixed_index(record: dict) -> dict[str, str | None]:
    """{"<ecosystem>\\n<package>": fixed} for every package an OSV record lists."""
    names = {
        ((affected.get("package") or {}).get("ecosystem"),
         (affected.get("package") or {}).get("name"))
        for affected in record.get("affected", [])
        if isinstance(affected, dict)
    }
    return {
        f"{eco}\n{name}": _osv_fixed(record, name, eco)[1]
        for eco, name in names
        if isinstance(eco, str) and isinstance(name, str)
    }


def _ubuntu_osv_entry_index(cve: str, fetch: Fetcher | None = None) -> dict | None:
    """The parts of a CVE's OSV record that `ubuntu_entry` reads, once per CVE.

    Each kernel row of each release reads the same record. Copying the whole
    record per row took most of the refresh's time. An unreachable record is
    not kept, so the next row retries it.
    """
    client = _fetcher(fetch)

    def index() -> dict:
        record = ubuntu_osv_record(cve, fetch=client)
        if record is None:
            raise MinimumRefreshError(f"ubuntu osv: no record of {cve}")
        return {
            "priority": _osv_priority(record),
            "fixes": _osv_fixed_index(record),
            "notices": sorted(
                {r for r in record.get("related", []) if isinstance(r, str) and r.startswith("USN-")},
                key=_usn_order,
            ),
        }

    try:
        return client.memo(f"ubuntu-osv-index:{cve}", index)
    except MinimumRefreshError:
        return None


def _osv_fixed(record: dict, package: str, ecosystem: str) -> tuple[bool, str | None]:
    """Return (listed, fixed) for one source package in one OSV ecosystem."""
    listed = False
    fixed: str | None = None
    for affected in record.get("affected", []):
        if not isinstance(affected, dict):
            continue
        pkg = affected.get("package") or {}
        if pkg.get("ecosystem") != ecosystem or pkg.get("name") != package:
            continue
        listed = True
        for rng in affected.get("ranges", []):
            if not isinstance(rng, dict) or rng.get("type") != "ECOSYSTEM":
                continue
            for event in rng.get("events", []):
                if isinstance(event, dict) and isinstance(event.get("fixed"), str):
                    fixed = event["fixed"]
    return listed, fixed


def _osv_priority(record: dict) -> str | None:
    for severity in record.get("severity", []):
        if isinstance(severity, dict) and severity.get("type") == "Ubuntu":
            return severity.get("score")
    return None


def _usn_order(notice_id: str) -> tuple[int, int]:
    match = re.fullmatch(r"USN-(\d+)-(\d+)", notice_id)
    return (int(match.group(1)), int(match.group(2))) if match else (0, 0)


def ubuntu_fix_notice(
    notices: Sequence[dict],
    package: str,
    codename: str,
    fixed: str,
    fetch: Fetcher | None = None,
) -> dict | None:
    """Return the first USN that published one exact source-package fix.

    The CVE publication date can precede the package fix. The grace period must
    start from the USN that made the exact fixed version available. `notices`
    holds {"id", "published"} pairs; they are read in publication order. An
    notice missing from the USN database is skipped because a later matching
    notice still gives a conservative availability date.
    """
    candidates = sorted(
        (
            notice
            for notice in notices
            if isinstance(notice, dict)
            and isinstance(notice.get("id"), str)
            and isinstance(notice.get("published"), str)
        ),
        key=lambda notice: notice["published"],
    )
    usns = _fetcher(fetch).ubuntu_usns()
    for notice in candidates:
        notice_id = notice["id"]
        detail = usns.get(notice_id)
        if detail is None:
            continue
        release_packages = detail.get("release_packages") or {}
        if not isinstance(release_packages, dict):
            continue
        entries = release_packages.get(codename, [])
        if not isinstance(entries, list):
            continue
        for candidate in entries:
            if (
                isinstance(candidate, dict)
                and candidate.get("is_source") is True
                and candidate.get("name") == package
                and candidate.get("version") == fixed
            ):
                detail_release = detail.get("published")
                released = (
                    detail_release
                    if isinstance(detail_release, str) and detail_release.strip()
                    else notice["published"]
                )
                return _ubuntu_notice_record(
                    released, notice_id, fixed, "ubuntu-security-notice",
                    ubuntu_notice_url(notice_id),
                )
    return None


def _ubuntu_notice_record(
    released: str, notice_id: str, fixed: str, feed: str, url: str
) -> dict:
    return {
        "released": released,
        "fixAvailability": {
            "status": "confirmed",
            "available": released,
            "bulletinReleased": released,
            "feed": feed,
            "id": notice_id,
            "version": fixed,
            "url": url,
        },
        "source": {"feed": feed, "id": notice_id, "url": url},
    }


def ubuntu_osv_fix_notices(
    notice_ids: Sequence[str],
    package: str,
    ecosystem: str,
    fixed: str,
    fetch: Fetcher | None = None,
) -> list[dict]:
    """The OSV USN records that ship one exact fix, oldest first.

    OSV.dev serves each USN as an OSV record with its publication date, so the
    first notice can be chosen without fanning out to ubuntu.com, which drops
    parallel connections. An unreadable record is skipped.
    """

    client = _fetcher(fetch)

    def summary(notice_id: str) -> dict | None:
        # A kernel USN record lists every binary of every kernel package and
        # is several megabytes. Each kernel row of every release asks for the
        # same records, and a cached read is deep-copied for each caller, so
        # copying the whole record per row took most of the refresh's time.
        # Keep only what this check reads: the publication date and the
        # fixed version of each source package.
        doc = None
        for url in ubuntu_osv_notice_urls(notice_id):
            try:
                candidate = client.get_json(url)
            except MinimumRefreshError:
                continue
            if isinstance(candidate, dict) and candidate.get("id") == notice_id:
                doc = candidate
                break
        if doc is None:
            raise MinimumRefreshError(f"ubuntu osv: no readable record of {notice_id}")
        published = doc.get("published")
        if not isinstance(published, str) or not published.strip():
            return None
        return {"published": published, "fixes": _osv_fixed_index(doc)}

    def read(notice_id: str) -> dict | None:
        # memo keeps no failure, so a later row retries an unreadable record,
        # as before. An unreadable record is skipped.
        try:
            found = client.memo(
                f"ubuntu-osv-notice:{notice_id}", lambda: summary(notice_id)
            )
        except MinimumRefreshError:
            return None
        if found is None:
            return None
        if found["fixes"].get(f"{ecosystem}\n{package}") != fixed:
            return None
        return {"id": notice_id, "published": found["published"]}

    with ThreadPoolExecutor(max_workers=8) as pool:
        found = [notice for notice in pool.map(read, notice_ids) if notice]
    return sorted(found, key=lambda n: (n["published"], _usn_order(n["id"])))


def _ubuntu_api_entry(cve: str, package: str, codename: str, fetch: Fetcher | None) -> tuple[dict, list]:
    """Read one package status from the Ubuntu security API (last resort)."""
    client = _fetcher(fetch)

    def summary() -> dict:
        # Every kernel row of a CVE reads this record, and a kernel CVE record
        # lists hundreds of packages. Index it once instead of copying the
        # whole record for each row. The last status of a package and release
        # wins, as in a scan of the full record.
        doc = ubuntu_cve_doc(cve, fetch=client)
        statuses = {}
        for candidate in doc.get("packages", []):
            for status in candidate.get("statuses", []):
                statuses[f"{candidate.get('name')}\n{status.get('release_codename')}"] = (
                    status.get("status"), status.get("description"),
                )
        return {
            "priority": doc.get("priority"),
            "statuses": statuses,
            "notices": list(doc.get("notices", [])),
        }

    found = client.memo(f"ubuntu-cve-index:{cve}", summary)
    status, fixed = found["statuses"].get(f"{package}\n{codename}", ("not-found", None))
    entry = {
        "cve": cve,
        "package": package,
        "priority": found["priority"],
        "status": status,
        "fixed": fixed,
    }
    return entry, found["notices"]


def ubuntu_entry(
    cve: str, package: str, codename: str = UBUNTU_RELEASE, fetch: Fetcher | None = None
) -> dict:
    """One Ubuntu package status for one CVE on one release.

    Canonical's OSV record is the primary source: it names the exact released
    source-package fix per Ubuntu release and the USNs that shipped it. The
    Ubuntu security API is read only when OSV is unreachable or carries no
    released fix, because only that API reports a tracked but unreleased
    ("pending") fix.
    """
    ecosystem = UBUNTU_OSV_ECOSYSTEMS.get(codename)
    if ecosystem is None:
        raise MinimumRefreshError(f"ubuntu: no OSV ecosystem for release {codename}")
    record = _ubuntu_osv_entry_index(cve, fetch=fetch)
    entry: dict | None = None
    notices: list = []
    if record is not None:
        fixed = record["fixes"].get(f"{ecosystem}\n{package}")
        if fixed:
            entry = {
                "cve": cve,
                "package": package,
                "priority": record["priority"],
                "status": "released",
                "fixed": fixed,
            }
            notices = [{"id": related} for related in record["notices"]]
    if entry is not None:
        osv_notices = ubuntu_osv_fix_notices(
            [notice["id"] for notice in notices], package, ecosystem, entry["fixed"],
            fetch=fetch,
        )
        # Confirm the earliest notice in the USN database, so the table keeps
        # the USN's own URL and timestamp. When the database has none of
        # them, OSV's own USN record still dates the fix.
        notice = ubuntu_fix_notice(
            osv_notices, package, codename, entry["fixed"], fetch=fetch
        )
        if notice is None and osv_notices:
            first = osv_notices[0]
            notice = _ubuntu_notice_record(
                first["published"], first["id"], entry["fixed"], "ubuntu-osv",
                f"{UBUNTU_OSV_VULN_URL}{first['id']}",
            )
        if notice is None:
            # No OSV USN record could date the fix. Without a date the fix
            # stays unconfirmed and its grace period never ends, so read the
            # dated notice list from the Ubuntu security API as a last resort.
            try:
                api_entry, api_notices = _ubuntu_api_entry(
                    cve, package, codename, fetch
                )
            except MinimumRefreshError as exc:
                logging.getLogger(__name__).warning("ubuntu: %s", exc)
            else:
                if api_entry.get("fixed") == entry["fixed"]:
                    notice = ubuntu_fix_notice(
                        api_notices, package, codename, entry["fixed"], fetch=fetch
                    )
        if notice:
            entry.update(notice)
    else:
        entry, notices = _ubuntu_api_entry(cve, package, codename, fetch)
        if entry["status"] == "released" and entry["fixed"]:
            notice = ubuntu_fix_notice(
                notices, package, codename, entry["fixed"], fetch=fetch
            )
            if notice:
                entry.update(notice)
    if entry.get("fixed") and "fixAvailability" not in entry:
        entry["fixAvailability"] = {
            "status": "unconfirmed",
            "feed": "ubuntu-security-api",
            "version": entry["fixed"],
            "url": f"{UBUNTU_CVE_URL}{cve}",
        }
    return entry


class _MemoFetcher:
    """Share one response per URL across the rows of one Ubuntu release.

    Every `allKernels` row reads the same CVE record and the same USN records,
    so without this a CVE with a hundred kernel rows would fetch each feed a
    hundred times. Only successful JSON reads are kept.
    """

    def __init__(self, inner: Fetcher | None) -> None:
        self._inner = _fetcher(inner)
        self._json: dict[str, Any] = {}
        self._optional: dict[str, Any] = {}
        self._lock = threading.Lock()
        self._url_locks: dict[tuple[str, str], threading.Lock] = {}

    def _once(self, kind: str, cache: dict[str, Any], url: str, read) -> Any:
        # The kernel rows of one release resolve in parallel. A per-URL lock
        # makes a second row wait for the first read instead of sending its own.
        with self._lock:
            lock = self._url_locks.setdefault((kind, url), threading.Lock())
        with lock:
            if url not in cache:
                cache[url] = read(url)
            return copy.deepcopy(cache[url])

    def get_json(self, url: str) -> Any:
        return self._once("json", self._json, url, self._inner.get_json)

    def get_optional_json(self, url: str) -> Any | None:
        return self._once("optional", self._optional, url, self._inner.get_optional_json)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)


def ubuntu_kernel_identity(package: str, codename: str) -> tuple[str, list[str]] | None:
    """Return the kernel family and release-string flavors of one source package.

    Ubuntu names a kernel source package `linux[-<flavor>][-<x.y>]`. The
    version suffix marks a backport of that family to an older release; no
    suffix means the release's GA family. HWE packages build the generic (or
    lowlatency) flavor. The running release string is
    `<x.y.z>-<abi>-<flavor>`, so family plus flavor names one package.
    """
    match = re.fullmatch(r"linux((?:-[a-z][a-z0-9]*)*)(?:-(\d+\.\d+))?", package)
    if match is None or UBUNTU_KERNEL_EXCLUDED.fullmatch(package):
        return None
    family = match.group(2) or UBUNTU_GA_KERNEL_FAMILY.get(codename)
    if family is None:
        return None
    tokens = [token for token in match.group(1).split("-") if token and token != "hwe"]
    flavor = "-".join(tokens) or "generic"
    return family, [flavor, f"{flavor}-64k"]


def ubuntu_kernel_row_key(key: str, package: str) -> str:
    """`linuxSctpSendall` + `linux-hwe-6.8` -> `linuxSctpSendallHwe6_8`.

    The key stays a single dotted-path segment for minimum_versions.py.
    """
    parts = [part for part in package.split("-")[1:] if part]
    return key + "".join(
        part.replace(".", "_") if part[0].isdigit() else part.capitalize()
        for part in parts
    )


def ubuntu_kernel_cve_rows(
    spec: dict, codename: str, fetch: Fetcher | None = None
) -> dict[str, dict]:
    """One row per kernel source package the Ubuntu tracker lists for one CVE.

    The tracker is the only source that names every kernel package and its
    state on a release. A `released` row carries the fixed ABI. `needed`,
    `pending`, `deferred`, and `ignored` rows carry no fixed version: Ubuntu
    has not shipped a fix, or never will for an end-of-life kernel. The audit
    passes the unfixed states and fails `ignored`. The tracker text for such rows is kept as
    `trackerNote`. The GA `linux` row is required.
    """
    cve = spec["cve"]
    doc = ubuntu_cve_doc(cve, fetch=fetch)
    listed: list[tuple[str, str, list[str]]] = []
    for candidate in doc.get("packages", []) if isinstance(doc, dict) else []:
        name = candidate.get("name") if isinstance(candidate, dict) else None
        if not isinstance(name, str):
            continue
        states = [
            status for status in candidate.get("statuses", [])
            if isinstance(status, dict) and status.get("release_codename") == codename
        ]
        if not states or str(states[-1].get("status")) == "DNE":
            continue
        identity = ubuntu_kernel_identity(name, codename)
        if identity is None:
            continue
        listed.append((name, *identity))
    if not any(name == spec["package"] for name, _, _ in listed):
        raise MinimumRefreshError(
            f"ubuntu: {cve} lists no {spec['package']} status on {codename}"
        )

    def resolve(item: tuple[str, str, list[str]]) -> tuple[str, dict]:
        name, family, flavors = item
        entry = ubuntu_entry(cve, name, codename, fetch=fetch)
        state = str(entry.get("status") or "")
        if state != "released":
            note = entry.get("fixed")
            entry["fixed"] = ""
            entry.pop("fixAvailability", None)
            if note:
                entry["trackerNote"] = note
        if state == "released":
            abi = kernel_abi(entry.get("fixed"))
            if abi is not None:
                entry["abi"] = abi
            fixed_family = re.match(r"(\d+\.\d+)\.", str(entry.get("fixed") or ""))
            if fixed_family:
                family = fixed_family.group(1)
        entry["allowUnfixed"] = True
        entry["kernelGroup"] = spec["key"]
        entry["kernelFamily"] = family
        entry["kernelFlavors"] = flavors
        if spec.get("discovered"):
            entry["discovered"] = True
        return ubuntu_kernel_row_key(spec["key"], name), entry

    with ThreadPoolExecutor(max_workers=4) as pool:
        return dict(pool.map(resolve, listed))


def _linux_states(record: dict) -> dict[str, str]:
    """Return the tracker state of the GA `linux` package per release codename."""
    for candidate in record.get("packages") or []:
        if isinstance(candidate, dict) and candidate.get("name") == "linux":
            return {
                str(status.get("release_codename")): str(status.get("status") or "")
                for status in candidate.get("statuses") or []
                if isinstance(status, dict)
            }
    return {}


def ubuntu_kernel_cve_selected(record: dict) -> bool:
    """True when a tracker CVE record meets the kernel discovery policy.

    The record must be an active CVE that lists the `linux` package on a graded
    release, with a priority and a CVSS v3 score that meet
    UBUNTU_KERNEL_DISCOVERY_MIN_CVSS.
    """
    if not isinstance(record, dict) or not re.fullmatch(r"CVE-\d{4}-\d+", str(record.get("id"))):
        return False
    if str(record.get("status") or "active") != "active":
        return False
    floor = UBUNTU_KERNEL_DISCOVERY_MIN_CVSS.get(str(record.get("priority") or ""))
    if floor is None:
        return False
    score = record.get("cvss3")
    if floor > 0 and (isinstance(score, bool) or not isinstance(score, (int, float)) or score < floor):
        return False
    states = _linux_states(record)
    return any(
        states.get(codename) not in (None, "", "DNE", "not-affected")
        for codename in UBUNTU_KERNEL_DISCOVERY_RELEASES
    )


def ubuntu_discovery_floor(now: datetime | None = None) -> str:
    """Return the oldest publication date (YYYY-MM-DD) the scan reads."""
    now = now or datetime.now(timezone.utc)
    window = (now - timedelta(days=UBUNTU_KERNEL_DISCOVERY_WINDOW_DAYS)).strftime("%Y-%m-%d")
    return max(window, UBUNTU_KERNEL_DISCOVERY_SINCE)


_CVSS3_WEIGHTS: dict[str, dict[str, float]] = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},
    "I": {"H": 0.56, "L": 0.22, "N": 0.0},
    "A": {"H": 0.56, "L": 0.22, "N": 0.0},
}


def cvss3_base_score(vector: str) -> float | None:
    """CVSS v3.x base score of a vector string, or None when it is not v3."""
    parts = str(vector or "").split("/")
    if not re.fullmatch(r"CVSS:3\.[01]", parts[0]):
        return None
    try:
        metric = dict(part.split(":", 1) for part in parts[1:])
        changed = {"U": False, "C": True}[metric["S"]]
        privileges = {"N": 0.85, "L": 0.68 if changed else 0.62,
                      "H": 0.5 if changed else 0.27}[metric["PR"]]
        weight = {key: _CVSS3_WEIGHTS[key][metric[key]] for key in _CVSS3_WEIGHTS}
    except (KeyError, ValueError):
        return None
    base = 1 - (1 - weight["C"]) * (1 - weight["I"]) * (1 - weight["A"])
    impact = (
        7.52 * (base - 0.029) - 3.25 * (base - 0.02) ** 15 if changed else 6.42 * base
    )
    if impact <= 0:
        return 0.0
    exploitability = 8.22 * weight["AV"] * weight["AC"] * privileges * weight["UI"]
    total = min((1.08 if changed else 1.0) * (impact + exploitability), 10.0)
    # The specification's Roundup: the smallest one-decimal number >= total.
    scaled = round(total * 100000)
    if scaled % 10000 == 0:
        return scaled / 100000.0
    return (scaled // 10000 + 1) / 10.0


def ubuntu_osv_cvss3(cve: str, fetch: Fetcher | None = None) -> float | None:
    """The CVSS v3 base score in Canonical's OSV record of a CVE.

    None when Canonical has not published the record yet, or the record has
    no CVSS v3 vector. Any other read failure stops the refresh.
    """
    year = cve.split("-")[1]
    doc = _fetcher(fetch).get_optional_json(f"{UBUNTU_OSV_RAW_URL}{year}/UBUNTU-{cve}.json")
    severities = doc.get("severity") if isinstance(doc, dict) else None
    for severity in severities if isinstance(severities, list) else []:
        if isinstance(severity, dict) and severity.get("type") == "CVSS_V3":
            return cvss3_base_score(str(severity.get("score")))
    return None


# Tracker subprojects whose `<subproject>/<release>_<package>` lines the Ubuntu
# security API does not publish. Every other subproject line (for example
# `fips-updates/` or `realtime/`) overrides the plain release line, as the API
# does for the Ubuntu Pro kernels.
UBUNTU_TRACKER_UNPUBLISHED_SUBPROJECTS = frozenset({"bluefield", "fips-preview"})


def ubuntu_tracker_record(text: str) -> dict | None:
    """Parse one ubuntu-cve-tracker CVE file into the tracker API record shape.

    Returns the id, priority, publication date, status, and each package's
    state and note per release codename, or None when the file names no CVE.
    The tracker file has no CVSS v3 score and no USN list.
    """
    fields: dict[str, str] = {}
    states: dict[str, dict[str, dict]] = {}
    for line in text.splitlines():
        match = re.match(r"(Candidate|PublicDate|Priority):[ \t]*(.*?)\s*$", line)
        if match and match.group(1) not in fields:
            fields[match.group(1)] = match.group(2)
            continue
        match = re.match(
            r"(?:([a-z0-9-]+)/)?([a-z]+)_([a-z0-9][a-z0-9.+-]*):[ \t]*([A-Za-z-]+)"
            r"(?:[ \t]*\((.*)\))?\s*$",
            line,
        )
        if not match or match.group(1) in UBUNTU_TRACKER_UNPUBLISHED_SUBPROJECTS:
            continue
        subproject, codename, package, state, note = match.groups()
        if codename in ("upstream", "devel", "product", "snap"):
            continue
        current = states.setdefault(package, {})
        # A subproject line overrides the plain one, never the reverse.
        if subproject is None and codename in current and current[codename]["sub"]:
            continue
        current[codename] = {"status": state, "description": note or "", "sub": subproject}
    cve = fields.get("Candidate", "")
    if not re.fullmatch(r"CVE-\d{4}-\d+", cve):
        return None
    published = fields.get("PublicDate", "")
    return {
        "id": cve,
        "priority": fields.get("Priority", ""),
        "published": published[:10] if re.match(r"\d{4}-\d{2}-\d{2}", published) else "",
        "status": "rejected" if "** REJECT **" in text else "active",
        "cvss3": None,
        "notices": [],
        "packages": [
            {
                "name": package,
                "statuses": [
                    {"release_codename": codename, "status": item["status"],
                     "description": item["description"]}
                    for codename, item in by_release.items()
                ],
            }
            for package, by_release in states.items()
        ],
    }


def ubuntu_tracker_file(cve: str, fetch: Fetcher | None = None) -> str | None:
    """The ubuntu-cve-tracker file of one CVE, or None when it has none."""
    files = _fetcher(fetch).read_git_files(
        UBUNTU_CVE_TRACKER_GIT, [f"{d}/{cve}" for d in UBUNTU_CVE_TRACKER_DIRS]
    )
    return next(iter(files.values()), None)


def ubuntu_cve_notices(cve: str, fetch: Fetcher | None = None) -> list[dict]:
    """The {"id", "published"} USNs that list one CVE, oldest first."""
    found = [
        {"id": notice_id, "published": notice["published"]}
        for notice_id, notice in _fetcher(fetch).ubuntu_usns().items()
        if notice["published"] and any(item["id"] == cve for item in notice["cves"])
    ]
    return sorted(found, key=lambda notice: (notice["published"], notice["id"]))


def ubuntu_cve_doc(
    cve: str, fetch: Fetcher | None = None, tracker_first: bool = False
) -> dict:
    """The Ubuntu tracker record of one CVE, read once per refresh.

    The Ubuntu security API is the primary source because it also lists the
    USNs of a CVE. It times out (HTTP 504) on CVEs with a long package list,
    sometimes for days, so the tracker file in the ubuntu-cve-tracker
    repository is the fallback. That record has no USN list, so a fix it
    reports stays unconfirmed until the API answers again. `tracker_first`
    reads the tracker file first, because the API can lag it by hours on a
    new CVE and still show the untriaged defaults.
    """
    client = _fetcher(fetch)
    logger = logging.getLogger(__name__)

    def tracker() -> dict | None:
        text = ubuntu_tracker_file(cve, fetch=client)
        record = ubuntu_tracker_record(text) if text else None
        if record is None or record["id"] != cve:
            return None
        # The notice list still dates each fix from its USN. Without it a
        # fix stays unconfirmed, which is safe but loses the grace start.
        try:
            record["notices"] = ubuntu_cve_notices(cve, fetch=client)
        except MinimumRefreshError as notice_exc:
            logger.warning("ubuntu: %s", notice_exc)
        return record

    def read() -> dict:
        if tracker_first and (record := tracker()) is not None:
            return record
        try:
            doc = client.get_json(f"{UBUNTU_CVE_URL}{cve}.json")
        except MinimumRefreshError as exc:
            record = None if tracker_first else tracker()
            if record is None:
                raise
            logger.warning("ubuntu: %s; using the ubuntu-cve-tracker file of %s", exc, cve)
            return record
        return doc if isinstance(doc, dict) else {}

    return client.memo(f"ubuntu-cve:{cve}", read)


def discover_ubuntu_kernel_cves(
    fetch: Fetcher | None = None, now: datetime | None = None
) -> list[str]:
    """Return the tracker CVEs that meet the kernel discovery policy.

    The ubuntu-cve-tracker repository is read at its head for CVE files of a
    discovery priority published on or after the floor date. A `high` CVE
    also needs its CVSS v3 score, read from Canonical's OSV record. A failed
    read stops the refresh, because a partial scan would drop a CVE without a
    trace.
    """
    client = _fetcher(fetch)
    floor = ubuntu_discovery_floor(now)
    priorities = sorted(UBUNTU_KERNEL_DISCOVERY_MIN_CVSS)
    files = client.grep_git_files(
        UBUNTU_CVE_TRACKER_GIT,
        rf"^Priority:[[:space:]]*({'|'.join(priorities)})[[:space:]]*$",
        UBUNTU_CVE_TRACKER_DIRS,
    )
    if not files:
        raise MinimumRefreshError(
            f"ubuntu: the CVE tracker lists no {' or '.join(priorities)} CVEs"
        )
    candidates: list[dict] = []
    for text in files.values():
        record = ubuntu_tracker_record(text)
        if record is None or not record["published"] or record["published"] < floor:
            continue
        if record["priority"] not in UBUNTU_KERNEL_DISCOVERY_MIN_CVSS:
            continue
        # The tracker file has no CVSS v3 score, so test the rest of the
        # policy with the top score and read the real one only for these.
        if ubuntu_kernel_cve_selected(dict(record, cvss3=10.0)):
            candidates.append(record)

    def score(record: dict) -> dict:
        if UBUNTU_KERNEL_DISCOVERY_MIN_CVSS[record["priority"]] > 0:
            record = dict(record, cvss3=ubuntu_osv_cvss3(record["id"], fetch=client))
        return record

    with ThreadPoolExecutor(max_workers=8) as pool:
        scored = list(pool.map(score, candidates))
    return sorted(
        {record["id"] for record in scored if ubuntu_kernel_cve_selected(record)},
        key=_cve_order,
    )


def _cve_order(cve: str) -> tuple[int, int]:
    _, year, number = cve.split("-")
    return int(year), int(number)


def ubuntu_discovered_kernel_key(cve: str) -> str:
    """`CVE-2026-98432` -> `linuxCve2026_98432`."""
    _, year, number = cve.split("-")
    return f"linuxCve{year}_{number}"


def known_discovered_kernel_cves(existing: dict | None) -> set[str]:
    """Return the CVEs that the existing table carries as discovered groups."""
    found: set[str] = set()
    components = (existing or {}).get("components") or {}
    for block in components.values() if isinstance(components, dict) else []:
        packages = block.get("packages") if isinstance(block, dict) else None
        for key, entry in (packages or {}).items():
            if (
                isinstance(entry, dict)
                and entry.get("discovered") is True
                and UBUNTU_DISCOVERED_KERNEL_KEY.fullmatch(str(entry.get("kernelGroup")))
                and re.fullmatch(r"CVE-\d{4}-\d+", str(entry.get("cve")))
            ):
                found.add(str(entry["cve"]))
    return found


def ubuntu_kernel_cve_lowered(cve: str, fetch: Fetcher | None = None) -> bool:
    """True when the tracker now rates a discovered CVE below the discovery policy.

    Only the tracker file decides: the API shows untriaged defaults on new
    CVEs. A missing tracker file or CVSS v3 score keeps the CVE.
    """
    text = ubuntu_tracker_file(cve, fetch=fetch)
    record = ubuntu_tracker_record(text) if text else None
    if record is None:
        return False
    floor = UBUNTU_KERNEL_DISCOVERY_MIN_CVSS.get(str(record.get("priority") or ""))
    if floor is None:
        return True
    if floor == 0:
        return False
    score = ubuntu_osv_cvss3(cve, fetch=fetch)
    return isinstance(score, (int, float)) and not isinstance(score, bool) and score < floor


def ubuntu_discovered_kernel_specs(
    existing: dict | None = None,
    fetch: Fetcher | None = None,
    now: datetime | None = None,
) -> tuple[dict[str, Any], ...]:
    """Return one `allKernels` spec per discovered CVE that no named spec covers."""
    named = {spec["cve"] for spec in UBUNTU_KERNEL_CVE_PACKAGES}
    named.update(spec["cve"] for spec in UBUNTU_PACKAGES)
    cves = set(discover_ubuntu_kernel_cves(fetch=fetch, now=now))
    known = sorted(known_discovered_kernel_cves(existing) - cves - named, key=_cve_order)
    with ThreadPoolExecutor(max_workers=8) as pool:
        lowered = list(pool.map(lambda cve: ubuntu_kernel_cve_lowered(cve, fetch=fetch), known))
    cves.update(cve for cve, drop in zip(known, lowered) if not drop)
    return tuple(
        {
            "key": ubuntu_discovered_kernel_key(cve),
            "cve": cve,
            "package": "linux",
            "abi": True,
            "allowUnfixed": True,
            "allKernels": True,
            "discovered": True,
        }
        for cve in sorted(cves - named, key=_cve_order)
    )


def ubuntu_kernel_cve_listed(cve: str, codename: str, fetch: Fetcher | None = None) -> bool:
    """True when the tracker lists the GA `linux` package of a CVE on a release."""
    doc = ubuntu_cve_doc(cve, fetch=fetch)
    state = _linux_states(doc if isinstance(doc, dict) else {}).get(codename)
    return state not in (None, "", "DNE")


def ubuntu_minimums(
    codename: str = UBUNTU_RELEASE,
    specs: Sequence[dict] = UBUNTU_PACKAGES,
    package_policy: Sequence[str] = UBUNTU_PACKAGE_POLICY,
    fetch: Fetcher | None = None,
) -> dict:
    def resolve(spec: dict) -> tuple[str, dict]:
        entry = ubuntu_entry(spec["cve"], spec["package"], codename, fetch=fetch)
        if spec.get("relatedCves"):
            entry["relatedCves"] = list(spec["relatedCves"])
        if spec.get("abi"):
            abi = kernel_abi(entry.get("fixed"))
            if abi is not None:
                entry["abi"] = abi
        if spec.get("allowUnfixed"):
            entry["allowUnfixed"] = True
        return spec["key"], entry

    # Independent package lookups must not add every slow Ubuntu response to
    # the refresh's wall time. map preserves the input order and propagates
    # failures: no partial package table is returned.
    single = [spec for spec in specs if not spec.get("allKernels")]
    with ThreadPoolExecutor(max_workers=4) as pool:
        packages = dict(pool.map(resolve, single))
    memo = _MemoFetcher(fetch)

    def kernel_rows(spec: dict) -> dict[str, dict]:
        # A discovered CVE applies only where the tracker lists the GA
        # `linux` package. A named spec requires that row and fails closed.
        # The tracker selected a discovered CVE, so its rows read the same
        # tracker file. This first read sets the record every later row reuses.
        if spec.get("discovered"):
            ubuntu_cve_doc(spec["cve"], fetch=memo, tracker_first=True)
        if spec.get("discovered") and not ubuntu_kernel_cve_listed(
            spec["cve"], codename, fetch=memo
        ):
            return {}
        return ubuntu_kernel_cve_rows(spec, codename, fetch=memo)

    # One CVE at a time made the refresh wait for every slow ubuntu.com record
    # in turn, and the discovered CVE list grows each day. The CVEs are
    # independent. map keeps the spec order for the update below and stops the
    # build on the first failure, so no partial package table is returned.
    # The per-host bound in Fetcher keeps ubuntu.com at its usual load.
    kernel_specs = [spec for spec in specs if spec.get("allKernels")]
    # Named CVE entries remain because the audit reports those findings
    # separately. Package-wide floors are discovered from every matching Noble
    # USN, so a new kernel or QEMU advisory cannot wait for a code edit.
    dynamic: dict[str, dict] = {}
    with ThreadPoolExecutor(max_workers=max(1, len(package_policy))) as policy_pool:
        policy_futures = [
            (
                policy,
                policy_pool.submit(
                    ubuntu_package_minimum, policy, codename=codename, fetch=fetch,
                ),
            )
            for policy in package_policy
        ]
        if kernel_specs:
            with ThreadPoolExecutor(max_workers=4) as pool:
                for rows in pool.map(kernel_rows, kernel_specs):
                    packages.update(rows)
        for key, future in policy_futures:
            dynamic[key] = future.result()
    for key, entry in dynamic.items():
        # The QEMU collector still reports its named CVE probe even though the
        # package floor now advances with every USN. Preserve that report
        # metadata while replacing its stale, vulnerability-specific floor.
        named_cve = packages.get(key, {}).get("cve")
        if named_cve:
            entry["cve"] = named_cve
        packages[key] = entry
    return {
        "kind": "distroPackages",
        "release": codename,
        # The numbered release, such as 24.04, so readers can name the block
        # without their own codename list.
        "releaseVersion": UBUNTU_OSV_ECOSYSTEMS[codename].split(":")[1],
        "packages": packages,
        "advisory": "https://ubuntu.com/security/notices",
        "source": {"feed": "ubuntu-security-notices", "url": UBUNTU_NOTICES_URL},
    }


def kernel_abi(fixed: str | None) -> int | None:
    """Return the kernel ABI number of an Ubuntu version such as 6.8.0-124.124."""
    if not fixed:
        return None
    match = re.search(r"-(\d+)", fixed)
    return int(match.group(1)) if match else None


# ---------------------------------------------------------------------------
# Assembly, fail-closed verification, serialization
# ---------------------------------------------------------------------------


def _now_stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def docker_release_notes_url(major: int) -> str:
    return DOCKER_RELEASE_NOTES_RAW.format(major=major)


def docker_release_notes_page(major: int) -> str:
    return DOCKER_RELEASE_NOTES_PAGE.format(major=major)


def _docker_security_section(body: str) -> str | None:
    """Return the text of the `### Security` subsection, or None."""
    heading = DOCKER_SECURITY_HEADING.search(body)
    if not heading:
        return None
    rest = body[heading.end():]
    next_heading = DOCKER_NEXT_HEADING.search(rest)
    return rest[: next_heading.start()] if next_heading else rest


def parse_docker_release_notes(text: str) -> list[dict]:
    """Read every release on one Docker Engine release-note page.

    The page is authored markdown in the docker/docs repository. Each release
    is a `## X.Y.Z` heading, the publication date is a `release-date`
    shortcode under the heading, and a release that ships a security fix
    carries a `### Security` subsection that names the CVE or GHSA
    identifiers.
    """
    releases: list[dict] = []
    headings = list(DOCKER_RELEASE_HEADING.finditer(text))
    for index, match in enumerate(headings):
        end = headings[index + 1].start() if index + 1 < len(headings) else len(text)
        body = text[match.end():end]
        date_match = DOCKER_RELEASE_DATE.search(body)
        security = _docker_security_section(body)
        releases.append(
            {
                "version": match.group(1),
                "date": date_match.group(1) if date_match else None,
                "security": security is not None,
                "cves": sorted(set(CVE_ID.findall(security or ""))),
                "advisories": sorted(set(GHSA_ID.findall(security or ""))),
            }
        )
    return releases


def docker_minimums(
    existing: dict | None = None,
    majors: Sequence[int] | None = None,
    fetch: Fetcher | None = None,
) -> dict:
    """Derive the Docker Engine minimum from the official release notes.

    The minimum is the highest stable release whose `### Security` subsection
    names a CVE or GHSA identifier. A release without a Security subsection
    ships no security fix, so it does not move the minimum. A Security
    subsection that names no identifier is a hardening-only release (Docker
    29.8.0 added AppArmor and SELinux policy rules this way); it fixes no
    tracked vulnerability, so it does not move the minimum either. A release
    candidate never becomes the minimum. The notes are a text convention, so a
    page that yields no releases, a page that yields no security release, or a
    page on which no security release names an identifier stops the refresh
    instead of publishing a weakened minimum.

    The `existing` table is not read here. The shared checks in `verify()`
    compare the rebuild against it and reject any lowered minimum.
    """
    del existing
    client = _fetcher(fetch)
    if majors is None:
        majors = docker_engine_majors(fetch=fetch)
    candidates: list[tuple[tuple, int, dict]] = []
    hardening_only: list[str] = []
    for major in majors:
        url = docker_release_notes_url(major)
        releases = parse_docker_release_notes(client.get_text(url))
        if not releases:
            raise MinimumRefreshError(
                f"docker: extracted no releases from {url}; "
                f"the release-note format probably changed"
            )
        for release in releases:
            if PRERELEASE.search(release["version"]):
                continue
            if not release["security"]:
                continue
            if not release["cves"] and not release["advisories"]:
                # A Security subsection with no identifier is hardening, not a
                # fix for a tracked vulnerability. It cannot move the minimum,
                # and it must not stop the refresh either: Docker 29.8.0 held
                # the daily job red for weeks this way while the real minimum
                # sat unchanged one release below it.
                hardening_only.append(release["version"])
                continue
            candidates.append((version_key(release["version"]), major, release))
    if not candidates:
        pages = ", ".join(docker_release_notes_url(major) for major in majors)
        if hardening_only:
            raise MinimumRefreshError(
                "docker: every Security subsection on "
                + pages
                + " names no CVE or GHSA identifier ("
                + ", ".join(hardening_only)
                + "); the wording probably changed"
            )
        raise MinimumRefreshError(
            "docker: no release carries a Security subsection on "
            + pages
            + "; the heading convention probably changed"
        )
    _, major, release = max(candidates, key=lambda item: item[0])
    version = release["version"]
    if not release["date"]:
        raise MinimumRefreshError(
            f"docker: release {version} carries no release-date shortcode; "
            f"the page format probably changed"
        )
    anchor = version.replace(".", "")
    advisory = f"{docker_release_notes_page(major)}#{anchor}"
    available = f"{release['date']}T00:00:00Z"
    block: dict[str, Any] = {
        "kind": "minimum",
        "minimum": version,
        "cves": release["cves"],
        "advisory": advisory,
        "fixAvailability": {
            "status": "confirmed",
            "available": available,
            "feed": "docker-release-notes",
            "id": f"docker-engine-{version}",
            "version": version,
            "url": advisory,
        },
        "source": {
            "feed": "docker-release-notes",
            "majors": list(majors),
            "released": available,
            "url": docker_release_notes_page(major),
        },
    }
    if release["advisories"]:
        block["advisories"] = release["advisories"]
    return block


# ---------------------------------------------------------------------------
# NVIDIA HPC SDK supported release window
# ---------------------------------------------------------------------------


def nvhpc_release_window(fetch: Fetcher | None = None) -> dict:
    """Return the current and immediately previous NVIDIA HPC SDK releases.

    NVIDIA publishes a new SDK every few months and keeps older releases on the
    same official index. Cluster images do not need to move on release day, but
    they should remain within one release of current. The generated table makes
    that moving policy reproducible for every audit that consumes it.
    """
    text = _fetcher(fetch).get_text(NVHPC_RELEASES_PAGE)
    releases = sorted(
        set(NVHPC_RELEASE_RE.findall(text)), key=version_key, reverse=True
    )
    if len(releases) < 2:
        raise MinimumRefreshError(
            f"nvhpc: found fewer than two HPC SDK releases on {NVHPC_RELEASES_PAGE}; "
            "the release page format probably changed"
        )
    current, minimum = releases[:2]
    return {
        "kind": "releaseWindow",
        "current": current,
        "minimum": minimum,
        "policy": "current-or-previous",
        "source": {
            "feed": "nvidia-hpc-sdk-releases",
            "url": NVHPC_RELEASES_PAGE,
        },
    }


def linux_cna_record_url(cve: str) -> str:
    _, year, number = cve.split("-")
    return LINUX_CNA_RECORD.format(year=year, bucket=number[:-3], cve=cve)


def kernel_changelog_availability(
    version: str, fetch: Fetcher | None = None
) -> dict[str, Any]:
    """Return availability evidence for one exact kernel.org stable release.

    The changelog of a stable release starts with the release commit. Its
    subject names the release and its date is the time of the tag.
    """
    url = KERNEL_CHANGELOG.format(major=version.split(".", 1)[0], version=version)
    result: dict[str, Any] = {
        "status": "unconfirmed",
        "feed": "kernel-org-changelog",
        "version": version,
        "url": url,
    }
    head = _fetcher(fetch).get_text_head(url) or ""
    release_commit = head.split("\ncommit ", 1)[0]
    released = re.search(r"^Date:\s+(.+?)\s*$", release_commit, re.MULTILINE)
    named = re.search(
        rf"^\s+Linux {re.escape(version)}\s*$", release_commit, re.MULTILINE
    )
    if released is None or named is None:
        return result
    try:
        available = datetime.strptime(released.group(1), "%a %b %d %H:%M:%S %Y %z")
    except ValueError:
        return result
    result.update(
        status="confirmed",
        available=available.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    )
    return result


def linux_kernel_cve_minimums(spec: dict[str, str], fetch: Fetcher | None = None) -> dict:
    """Return the fixed release of each stable branch for one kernel CVE.

    The Linux kernel CNA record carries two version lists. The list whose
    default status is "affected" names the mainline release that introduced
    the defect, the fixed release of each stable branch, and the mainline
    release that carries the fix. The list whose default status is
    "unaffected" names the older branches that received a backport of the
    defect. A branch with no fixed release stays affected.
    """
    cve = spec["cve"]
    url = linux_cna_record_url(cve)
    record = _fetcher(fetch).get_json(url)
    metadata = record.get("cveMetadata") or {}
    cna = (record.get("containers") or {}).get("cna") or {}
    published = metadata.get("datePublished")
    if (
        metadata.get("cveId") != cve
        or metadata.get("state") != "PUBLISHED"
        or not isinstance(published, str)
        or not published.strip()
    ):
        raise MinimumRefreshError(f"{spec['key']}: {url} is not the published record of {cve}")

    branches: dict[str, str] = {}
    affected_from: dict[str, str] = {}
    affected_since: list[str] = []
    mainline: list[str] = []
    for product in cna.get("affected") or []:
        default = product.get("defaultStatus")
        for entry in product.get("versions") or []:
            version = str(entry.get("version") or "")
            status = entry.get("status")
            version_type = entry.get("versionType")
            if version_type == "git" or KERNEL_RELEASE.fullmatch(version) is None:
                continue
            branch = ".".join(version.split("-")[0].split(".")[:2])
            if default == "affected" and status == "affected" and version_type is None:
                affected_since.append(version)
            elif default == "affected" and status == "unaffected":
                if version_type == "original_commit_for_fix":
                    mainline.append(version)
                elif entry.get("lessThanOrEqual") == f"{branch}.*":
                    branches[branch] = version
            elif default == "unaffected" and status == "affected":
                affected_from[branch] = version
    if len(affected_since) != 1 or len(mainline) != 1 or not branches:
        raise MinimumRefreshError(
            f"{spec['key']}: {url} does not name one affected release, one mainline "
            "fix, and a fixed stable release; the record format probably changed"
        )
    page = LINUX_CVE_PAGE.format(cve=cve)
    return {
        "kind": "kernelBranches",
        "label": spec["label"],
        "cve": cve,
        "cves": [cve],
        "branches": branches,
        "mainline": mainline[0],
        "affectedSince": affected_since[0],
        "affectedFrom": affected_from,
        "floorAvailability": {
            branch: kernel_changelog_availability(version, fetch=fetch)
            for branch, version in branches.items()
        },
        "advisory": page,
        "cnaRecord": url,
        "source": {
            "feed": "linux-kernel-cna",
            "id": cve,
            "title": cna.get("title"),
            "released": published,
            "url": page,
        },
    }


# ---------------------------------------------------------------------------
# AMD Instinct ROCm minimum
# ---------------------------------------------------------------------------


def amd_bulletin_page(sb_id: str) -> str:
    return AMD_BULLETIN_PAGE.format(sb_id=sb_id.lower())


class _HtmlTables(HTMLParser):
    """Collect every table of an HTML page as rows of (text, rowspan) cells.

    The AMD pages nest no table inside another table, so the parser reads
    depth-one tables only and folds the text of any deeper markup into the
    open cell.
    """

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.tables: list[list[list[tuple[str, int]]]] = []
        self._depth = 0
        self._row: list[tuple[str, int]] | None = None
        self._cell: list[str] | None = None
        self._rowspan = 1

    def handle_starttag(self, tag: str, attrs: list) -> None:
        if tag == "table":
            self._depth += 1
            if self._depth == 1:
                self.tables.append([])
            return
        if self._depth != 1:
            return
        if tag == "tr":
            self._row = []
        elif tag in ("td", "th"):
            self._cell = []
            rowspan = dict(attrs).get("rowspan") or "1"
            self._rowspan = int(rowspan) if str(rowspan).isdigit() else 1
        elif self._cell is not None:
            # Any other tag inside a cell separates tokens. Without the
            # separator the text of an inline tag, such as a sup footnote
            # marker, glues onto the preceding token and can turn a CVE
            # identifier or a ROCm release into a different value that
            # still looks valid.
            self._cell.append(" ")

    def handle_endtag(self, tag: str) -> None:
        if tag == "table":
            self._depth = max(0, self._depth - 1)
            return
        if self._depth != 1:
            return
        if tag in ("td", "th") and self._cell is not None and self._row is not None:
            self._row.append((" ".join("".join(self._cell).split()), self._rowspan))
            self._cell = None
        elif tag == "tr" and self._row is not None:
            if self._row:
                self.tables[-1].append(self._row)
            self._row = None
        elif self._cell is not None:
            self._cell.append(" ")

    def handle_data(self, data: str) -> None:
        if self._depth == 1 and self._cell is not None:
            self._cell.append(data)


def _expand_rowspans(rows: list[list[tuple[str, int]]]) -> list[list[str]]:
    """Copy each cell that spans rows down into every row it covers.

    The AMD tables give one program cell a rowspan over all of its CVE rows,
    so without the expansion only the first row of each program would carry
    the program name.
    """
    pending: dict[int, tuple[str, int]] = {}
    out: list[list[str]] = []
    for cells in rows:
        row: list[str] = []
        column = 0
        index = 0
        while index < len(cells) or column in pending:
            if column in pending:
                text, remaining = pending[column]
                row.append(text)
                if remaining > 1:
                    pending[column] = (text, remaining - 1)
                else:
                    del pending[column]
            else:
                text, span = cells[index]
                index += 1
                row.append(text)
                if span > 1:
                    pending[column] = (text, span - 1)
            column += 1
        out.append(row)
    return out


def html_tables(text: str) -> list[list[list[str]]]:
    """Return every table of an HTML page with rowspans expanded."""
    parser = _HtmlTables()
    parser.feed(text)
    return [_expand_rowspans(rows) for rows in parser.tables if rows]


def amd_bulletin_catalog(fetch: Fetcher | None = None) -> list[dict[str, str]]:
    """Enumerate AMD GPU-software bulletins covered by the current policy."""

    text = _fetcher(fetch).get_text(AMD_SECURITY_INDEX)
    page = re.search(r"Showing\s+1\s+to\s+(\d+)\s+of\s+(\d+)\s+entries", text)
    if page and int(page.group(1)) < int(page.group(2)):
        raise MinimumRefreshError(
            "amd: product-security index is paginated or truncated "
            f"({page.group(1)} of {page.group(2)} rows)"
        )

    catalog: dict[str, dict[str, str]] = {}
    for table in html_tables(text):
        for row in table:
            if len(row) < 5:
                continue
            match = AMD_SB_ID.search(row[0])
            if not match:
                continue
            sb_id = match.group(0).upper()
            if not AMD_GPU_BULLETIN_ID.fullmatch(sb_id):
                continue
            try:
                published = datetime.strptime(row[4].strip(), "%b %d, %Y").date()
            except ValueError as exc:
                raise MinimumRefreshError(
                    f"amd: bulletin {sb_id} has an unparseable publication date "
                    f"{row[4]!r}"
                ) from exc
            if published < AMD_POLICY_START_DATE:
                continue
            if sb_id in catalog:
                raise MinimumRefreshError(
                    f"amd: product-security index lists {sb_id} more than once"
                )
            catalog[sb_id] = {
                "aId": sb_id,
                "published": f"{published.isoformat()}T00:00:00Z",
                "title": row[1].strip(),
                "url": amd_bulletin_page(sb_id),
            }

    if not catalog:
        raise MinimumRefreshError(
            "amd: product-security index contains no in-policy 6000-series bulletins"
        )
    return sorted(catalog.values(), key=lambda item: (item["published"], item["aId"]))


def _amd_mitigation_header(row: list[str]) -> bool:
    """Match the dated mitigation-table header of the tracked AMD series.

    The wording drifts between bulletins ("Program" or "Product", "CVE" or
    "CVE ID", "Release Date" or "Mitigation Release Date"), so each column is
    matched by meaning rather than by exact text.
    """
    if len(row) < 4:
        return False
    cells = [AMD_TRADEMARKS.sub("", cell).strip().lower() for cell in row[:4]]
    return (
        cells[0] in {"program", "product"}
        and cells[1] in {"cve", "cve id"}
        and cells[2] == "mitigation"
        and "date" in cells[3]
    )


def amd_initial_publication(tables: list[list[list[str]]], url: str) -> str:
    """Read the Initial publication date from the Revisions table."""
    for table in tables:
        for row in table:
            if len(row) >= 2 and row[1].strip().lower() == "initial publication":
                date = AMD_DATE.search(row[0])
                if date:
                    return f"{date.group(0)}T00:00:00Z"
    raise MinimumRefreshError(
        f"rocm: found no Initial publication revision on {url}; "
        f"the bulletin page format probably changed"
    )


def parse_amd_bulletin(
    text: str, url: str, catalog_published: str | None = None
) -> dict:
    """Read one in-policy AMD bulletin page.

    A bulletin may concern another 6000-series product and have no applicable
    Instinct mitigation table. That is a valid empty result. An Instinct ROCm
    or Linux GPU Driver release outside the recognized table shape still stops
    the refresh.
    """
    tables = html_tables(text)
    try:
        published = amd_initial_publication(tables, url)
    except MinimumRefreshError:
        if catalog_published is None:
            raise
        published = catalog_published
    rows: list[list[str]] = []
    other_tables: list[list[list[str]]] = []
    for table in tables:
        if _amd_mitigation_header(table[0]):
            rows.extend(table[1:])
        else:
            other_tables.append(table)
    for table in other_tables:
        body = AMD_TRADEMARKS.sub(
            " ", " ".join(" ".join(row) for row in table)
        )
        if AMD_PROGRAM.search(body) and (
            AMD_ROCM_STRAY.search(body) or AMD_DRIVER_STRAY.search(body)
        ):
            raise MinimumRefreshError(
                f"amd: an Instinct ROCm or Linux GPU Driver release appears "
                f"outside the dated mitigation "
                f"tables on {url}; the table format probably changed"
            )
    return {"published": published, "rows": rows}


def amd_rocm_minimums(
    existing: dict | None = None,
    bulletins: Sequence[str] | None = None,
    fetch: Fetcher | None = None,
) -> dict:
    """Build ROCm floors without mixing in packaged host-driver releases."""
    return _amd_program_minimums(existing, bulletins, fetch)


def amd_driver_minimums(fetch: Fetcher | None = None) -> dict:
    """Build the independent AMD Linux GPU Driver floors for Instinct."""
    return _amd_program_minimums(fetch=fetch, host_driver=True)


def _amd_program_minimums(
    existing: dict | None = None,
    bulletins: Sequence[str] | None = None,
    fetch: Fetcher | None = None,
    *,
    host_driver: bool = False,
) -> dict:
    """Merge every tracked AMD bulletin into one ROCm minimum per program.

    A program keeps the highest ROCm release any tracked bulletin names for
    it, compared numerically, and the earliest date any tracked bulletin
    gives for that exact release. AMD repeats a fix across consecutive
    bulletins, so the maximum keeps the newest fix and the minimum date keeps
    its first publication. A mitigation that names no ROCm release, such as a
    GIM driver release, a platform BKC without a ROCm release inside, "No fix
    planned", or a referral to AMD Customer Engineering, never becomes a
    minimum. A program that no tracked bulletin gives a ROCm release for, such
    as the MI355X today, gets no minimum and stays clean in the audit.

    The `existing` table is not read here. The shared checks in `verify()`
    compare the rebuild against it and reject any lowered or dropped program.
    """
    del existing
    component = "amdDriver" if host_driver else "rocm"
    release_label = "driver" if host_driver else "ROCm"
    client = _fetcher(fetch)
    if bulletins is None:
        catalog = amd_bulletin_catalog(client)
    else:
        catalog = [
            {
                "aId": sb_id.upper(),
                "url": amd_bulletin_page(sb_id),
            }
            for sb_id in bulletins
        ]
    sources: list[dict] = []
    records: dict[str, dict[str, Any]] = {}
    for bulletin in catalog:
        sb_id = bulletin["aId"]
        url = bulletin["url"]
        parsed = parse_amd_bulletin(
            client.get_text(url), url, bulletin.get("published")
        )
        used = False
        for row in parsed["rows"]:
            program_cell = row[0] if row else ""
            programs = AMD_PROGRAM.findall(AMD_TRADEMARKS.sub(" ", program_cell))
            if not programs and "instinct" not in program_cell.lower():
                # Client products often use a shorter table shape. They are
                # outside the graded Instinct policy and do not constrain it.
                continue
            if len(row) < 4:
                raise MinimumRefreshError(
                    f"{component}: a mitigation row on {url} has fewer than four "
                    f"cells: {row!r}"
                )
            program_cell, cve_cell, mitigation_cell, date_cell = row[:4]
            mitigation = " ".join(AMD_TRADEMARKS.sub(" ", mitigation_cell).split())
            if not programs:
                if (
                    "instinct" in program_cell.lower()
                    and (
                        AMD_DRIVER_HINT.search(mitigation)
                        if host_driver
                        else AMD_ROCM_HINT.search(mitigation)
                    )
                ):
                    raise MinimumRefreshError(
                        f"{component}: an applicable mitigation {mitigation!r} on {url} "
                        f"names no recognized MI program in {program_cell!r}"
                    )
                continue
            if host_driver:
                if not AMD_DRIVER_HINT.search(mitigation):
                    continue
                match = re.fullmatch(
                    r"Linux GPU Driver (\d+(?:\.\d+){1,2})", mitigation
                )
                if not match:
                    raise MinimumRefreshError(
                        f"amdDriver: unrecognized Instinct mitigation "
                        f"{mitigation!r} on {url}"
                    )
            else:
                if not AMD_ROCM_HINT.search(mitigation):
                    continue
                match = AMD_ROCM_MITIGATION.fullmatch(mitigation)
                if not match:
                    raise MinimumRefreshError(
                        f"rocm: mitigation {mitigation_cell!r} on {url} "
                        f"mentions ROCm and does not parse as one exact "
                        f"release; the wording probably changed"
                    )
            fixed = match.group(1)
            cves = sorted(set(CVE_ID.findall(cve_cell)))
            if not cves:
                raise MinimumRefreshError(
                    f"{component}: {release_label} release {fixed} on {url} carries no CVE "
                    f"identifier in {cve_cell!r}; the wording probably changed"
                )
            date = AMD_DATE.fullmatch(date_cell.strip())
            if not date:
                raise MinimumRefreshError(
                    f"{component}: {release_label} release {fixed} on {url} carries no release "
                    f"date in {date_cell!r}; the wording probably changed"
                )
            available = f"{date.group(0)}T00:00:00Z"
            key = version_key(fixed)
            used = True
            for program in dict.fromkeys(programs):
                record = records.get(program)
                if record is None or key > record["key"]:
                    records[program] = {
                        "key": key,
                        "version": fixed,
                        "available": available,
                        "aId": sb_id.upper(),
                        "url": url,
                        "cves": set(cves),
                    }
                elif key == record["key"]:
                    record["cves"].update(cves)
                    if available < record["available"]:
                        record["available"] = available
                        record["aId"] = sb_id.upper()
                        record["url"] = url
        if used:
            sources.append(
                {
                    "aId": sb_id.upper(),
                    "feed": AMD_FEED,
                    "released": parsed["published"],
                    "url": url,
                }
            )
    if not records:
        raise MinimumRefreshError(
            f"{component}: extracted no {release_label} minimum from "
            + ", ".join(item["url"] for item in catalog)
            + "; the mitigation wording probably changed"
        )
    sources.sort(key=lambda item: (str(item["released"]), item["aId"]))
    newest = sources[-1]
    ordered = sorted(records)
    return {
        "kind": "programMap",
        "programs": {program: records[program]["version"] for program in ordered},
        "programSources": {program: records[program]["aId"] for program in ordered},
        "programCves": {
            program: sorted(records[program]["cves"]) for program in ordered
        },
        "floorAvailability": {
            program: {
                "aId": records[program]["aId"],
                "available": records[program]["available"],
                "feed": AMD_FEED,
                "status": "confirmed",
                "url": records[program]["url"],
                "version": records[program]["version"],
            }
            for program in ordered
        },
        "cves": sorted(set().union(*(records[p]["cves"] for p in ordered))),
        "advisory": newest["url"],
        "source": newest,
        "sources": sorted(sources, key=lambda item: item["aId"]),
    }


# The kinds that keep one minimum per key, with the field that holds the map.
# Each key has its own record in `floorAvailability`.
KEYED_MINIMUM_FIELDS = {
    "branchMap": "branches",
    "trainMap": "trains",
    "programMap": "programs",
    "ladder": "ladder",
    "releaseLines": "lines",
    "kernelBranches": "branches",
}


def _confirmed_availability(value: Any) -> bool:
    return (
        isinstance(value, dict)
        and value.get("status") == "confirmed"
        and isinstance(value.get("available"), str)
        and bool(value["available"].strip())
    )


def _source_release(source: Any) -> str | None:
    if not isinstance(source, dict):
        return None
    released = source.get("released") or source.get("published")
    return released if isinstance(released, str) and released.strip() else None


def _minimum_bulletin_released(block: dict, selector: str | None = None) -> str | None:
    kind = block.get("kind")
    source: Any = None
    if kind in {"branchMap", "programMap"} and selector is not None:
        field = "branchSources" if kind == "branchMap" else "programSources"
        source_id = (block.get(field) or {}).get(str(selector))
        source = next(
            (
                item
                for item in block.get("sources") or []
                if isinstance(item, dict) and str(item.get("aId")) == str(source_id)
            ),
            None,
        )
    elif kind == "ladder" and selector is not None:
        source_id = (block.get("floorSources") or {}).get(str(selector))
        source = next(
            (
                item
                for item in block.get("sources") or []
                if isinstance(item, dict) and str(item.get("id")) == str(source_id)
            ),
            None,
        )
    elif kind == "distroPackages" and selector is not None:
        package = (block.get("packages") or {}).get(str(selector))
        if isinstance(package, dict):
            released = package.get("released") or package.get("published")
            if isinstance(released, str) and released.strip():
                return released
            source = package.get("source")
    else:
        source = block.get("source")
    return _source_release(source)


def record_minimum_bulletin_dates(doc: dict) -> None:
    """Store the publication date beside each exact minimum availability record."""
    for block in (doc.get("components") or {}).values():
        kind = block.get("kind")
        if kind in KEYED_MINIMUM_FIELDS:
            for selector, availability in (block.get("floorAvailability") or {}).items():
                released = _minimum_bulletin_released(block, str(selector))
                if isinstance(availability, dict) and released:
                    availability["bulletinReleased"] = released
            continue
        if kind == "distroPackages":
            for selector, package in (block.get("packages") or {}).items():
                availability = (
                    package.get("fixAvailability") if isinstance(package, dict) else None
                )
                released = _minimum_bulletin_released(block, str(selector))
                if isinstance(availability, dict) and released:
                    availability["bulletinReleased"] = released
            continue
        availability = block.get("fixAvailability")
        released = _minimum_bulletin_released(block)
        if isinstance(availability, dict) and released:
            availability["bulletinReleased"] = released


def _preserved_availability(
    availability: dict, old_block: dict, selector: str | None = None
) -> dict:
    preserved = copy.deepcopy(availability)
    if "bulletinReleased" not in preserved:
        released = _minimum_bulletin_released(old_block, selector)
        if released:
            preserved["bulletinReleased"] = released
    return preserved


def preserve_confirmed_availability(doc: dict, existing: dict | None) -> None:
    """Keep first fix and bulletin dates while an exact minimum stays unchanged.

    NVIDIA CSAF gives the latest document revision date. For products without
    an exact release API, the first refresh that sees the fixed product is the
    conservative availability date. A later editorial revision must not restart
    the vendor window for an unchanged minimum.
    """
    old_components = ((existing or {}).get("components") or {})
    for name, block in (doc.get("components") or {}).items():
        old = old_components.get(name) or {}
        kind = block.get("kind")
        if kind == "minimum":
            if block.get("minimum") == old.get("minimum") and _confirmed_availability(
                old.get("fixAvailability")
            ):
                block["fixAvailability"] = _preserved_availability(
                    old["fixAvailability"], old
                )
            continue
        field = KEYED_MINIMUM_FIELDS.get(str(kind))
        if field:
            current_values = block.get(field) or {}
            old_values = old.get(field) or {}
            current_availability = block.get("floorAvailability") or {}
            old_availability = old.get("floorAvailability") or {}
            for key, minimum in current_values.items():
                old_minimum = old_values.get(key)
                same_minimum = (
                    minimum.get("fixed") == (old_minimum or {}).get("fixed")
                    if kind == "releaseLines" and isinstance(minimum, dict)
                    else minimum == old_minimum
                )
                if same_minimum and _confirmed_availability(
                    old_availability.get(key)
                ):
                    current_availability[key] = _preserved_availability(
                        old_availability[key], old, str(key)
                    )
            block["floorAvailability"] = current_availability
            continue
        if kind != "distroPackages":
            continue
        old_packages = old.get("packages") or {}
        for key, package in (block.get("packages") or {}).items():
            old_package = old_packages.get(key) or {}
            if package.get("fixed") == old_package.get("fixed") and _confirmed_availability(
                old_package.get("fixAvailability")
            ):
                package["fixAvailability"] = _preserved_availability(
                    old_package["fixAvailability"], old, str(key)
                )


def build_minimums(
    generated: str | None = None,
    existing: dict | None = None,
    fetch: Fetcher | None = None,
    now: datetime | None = None,
) -> dict:
    """Fetch every feed and return the full minimum table.

    Raises MinimumRefreshError when a feed cannot be read or when a component
    that the existing table populates now extracts empty.
    """
    # The components read different upstreams and do not depend on each other,
    # except that the NVIDIA products share one CSAF document set and the
    # Ubuntu releases share the discovered kernel CVEs. Run them in parallel so
    # the refresh takes as long as its slowest upstream instead of the sum of
    # all of them. Each future's result() re-raises its error, so a failed
    # component still stops the build and nothing is written.
    with ThreadPoolExecutor(max_workers=8) as pool:
        nvidia_documents_future = pool.submit(nvidia_csaf_documents, fetch=fetch)
        discovered_future = pool.submit(
            ubuntu_discovered_kernel_specs, existing, fetch=fetch, now=now
        )
        nvhpc_future = pool.submit(nvhpc_release_window, fetch=fetch)
        runc_future = pool.submit(runc_ladder, fetch=fetch)
        containerd_future = pool.submit(containerd_ladder, fetch=fetch)
        docker_future = pool.submit(docker_minimums, fetch=fetch)
        # The two AMD readers share one bulletin catalog reader and stay in
        # their usual order: ROCm, then the GPU driver.
        amd_future = pool.submit(
            lambda: (amd_rocm_minimums(fetch=fetch), amd_driver_minimums(fetch=fetch))
        )
        linux_kernel_futures = {
            spec["key"]: pool.submit(linux_kernel_cve_minimums, spec, fetch=fetch)
            for spec in LINUX_KERNEL_CVE_SPECS
        }

        discovered = discovered_future.result()
        noble_future = pool.submit(
            ubuntu_minimums, specs=(*UBUNTU_PACKAGES, *discovered), fetch=fetch
        )
        jammy_future = pool.submit(
            ubuntu_minimums,
            codename="jammy",
            specs=(
                {"key": "linuxBadEpoll", "cve": "CVE-2026-46242",
                 "package": "linux-hwe-6.8"},
                {"key": "linuxPwnescape", "cve": "CVE-2026-99999",
                 "package": "linux-hwe-6.8"},
                *UBUNTU_KERNEL_CVE_PACKAGES,
                *discovered,
            ),
            package_policy=(),
            fetch=fetch,
        )
        resolute_future = pool.submit(
            ubuntu_minimums,
            codename="resolute",
            specs=(*UBUNTU_RESOLUTE_PACKAGES, *discovered),
            package_policy=(),
            fetch=fetch,
        )

        nvidia_documents = nvidia_documents_future.result()
        driver = nvidia_driver_minimums(fetch=fetch, documents=nvidia_documents)
        connectx = connectx_minimums(fetch=fetch, documents=nvidia_documents)
        simple_products = nvidia_simple_product_minimums(nvidia_documents, fetch=fetch)
        dcgm = nvidia_dcgm_minimums(nvidia_documents, fetch=fetch)
        snap4 = nvidia_snap4_minimums(nvidia_documents)
        doc = {
            "schemaVersion": SCHEMA_VERSION,
            "generated": generated or _now_stamp(),
            "maxAgeDays": MAX_AGE_DAYS,
            "gracePeriodDays": GRACE_PERIOD_DAYS,
            "components": {
                **dcgm,
                "nvidiaDriver": driver,
                "nvidiaContainerToolkit": simple_products.get("nvidiaContainerToolkit", {}),
                "nvhpc": nvhpc_future.result(),
                "cudaToolkit": simple_products.get("cudaToolkit", {}),
                **(
                    {"aistore": simple_products["aistore"]}
                    if simple_products.get("aistore")
                    else {}
                ),
                "connectxFirmware": connectx,
                "virtioNetBluefield": nvidia_virtio_net_minimums(nvidia_documents),
                **({"snap4Container": snap4} if snap4 else {}),
                "runc": runc_future.result(),
                "containerd": containerd_future.result(),
                "docker": docker_future.result(),
                "rocm": amd_future.result()[0],
                "amdDriver": amd_future.result()[1],
                **{key: future.result() for key, future in linux_kernel_futures.items()},
                "ubuntuNoble": noble_future.result(),
                "ubuntuJammy": jammy_future.result(),
                "ubuntuResolute": resolute_future.result(),
            },
        }
    record_minimum_bulletin_dates(doc)
    preserve_confirmed_availability(doc, existing)
    # Known discovered CVEs missing from the specs had their priority lowered.
    dropped = known_discovered_kernel_cves(existing) - {spec["cve"] for spec in discovered}
    verify(doc, existing, dropped=dropped)
    return doc


def _payload(block: dict) -> Any:
    kind = block.get("kind")
    if kind in KEYED_MINIMUM_FIELDS:
        return block.get(KEYED_MINIMUM_FIELDS[kind])
    if kind == "minimum":
        return block.get("minimum")
    if kind == "distroPackages":
        return block.get("packages")
    if kind == "releaseWindow":
        return block.get("minimum")
    return block


def _source_url(block: dict) -> str:
    return (block.get("source") or {}).get("url", "unknown source")


def _availability_problems(label: str, availability: Any) -> list[str]:
    if not isinstance(availability, dict):
        return [f"{label}: fix availability metadata is missing"]
    status = availability.get("status")
    if status not in {"confirmed", "unconfirmed"}:
        return [f"{label}: fix availability status is invalid"]
    if status == "confirmed":
        available = availability.get("available")
        if not isinstance(available, str) or not available.strip():
            return [f"{label}: confirmed fix availability has no date"]
        try:
            datetime.fromisoformat(available.replace("Z", "+00:00"))
        except ValueError:
            return [f"{label}: fix availability date is invalid: {available!r}"]
    return []


def _minimum_downgrades(name: str, label: str, new_map: dict, old_map: dict) -> list[str]:
    """Report every keyed minimum the rebuild would lower or drop.

    Versions are compared numerically through `version_key`. A lexical
    comparison would call 580.126.09 lower than 580.99.01, and it would rank a
    release candidate above its own stable release, so a real downgrade would
    pass this guard unnoticed.
    """
    problems: list[str] = []
    for key, old_fixed in (old_map or {}).items():
        new_fixed = new_map.get(key)
        if new_fixed is None:
            problems.append(
                f"{name}.{key}: {label} minimum {old_fixed} disappeared from the "
                f"rebuild; a published minimum is never removed"
            )
        elif version_key(str(new_fixed)) < version_key(str(old_fixed)):
            problems.append(
                f"{name}.{key}: {label} minimum would drop from {old_fixed} to "
                f"{new_fixed}; a minimum only moves up"
            )
    return problems


def verify(doc: dict, existing: dict | None = None, dropped: set[str] = frozenset()) -> None:
    """Fail closed on any component that lost its data.

    Every component must carry a non-empty minimum, except for the named
    PwnEscape check's verified "needed" vendor state. On top of that, an Ubuntu
    package or a VIRTIO-Net release line that the existing table records as
    fixed must still report a fixed version, so a feed change cannot quietly
    drop one entry.

    A rebuild must never lower or remove a minimum the existing table already
    publishes. A minimum only moves up. A new bulletin, a catalog change, a
    wider upstream query, or a parsing regression that lowered one
    would turn a vulnerable fleet green, so it is a hard error rather than a
    warning. The rule covers every keyed minimum (driver branches, ConnectX
    firmware trains, Instinct ROCm programs, runc and containerd ladder rungs,
    release lines) and the single-value `minimum` components. Only the rows
    of a `dropped` discovered kernel CVE, whose tracker priority fell below
    the discovery policy, may leave the table.
    """
    problems: list[str] = []
    old_components = ((existing or {}).get("components") or {})
    for name, block in doc.get("components", {}).items():
        payload = _payload(block)
        old_block = old_components.get(name) or {}
        if not payload:
            problems.append(
                f"{name}: extracted no minimum from {_source_url(block)}; "
                f"the upstream format or wording probably changed"
            )
            continue
        kind = block.get("kind")
        if kind == "minimum":
            problems.extend(
                _availability_problems(name, block.get("fixAvailability"))
            )
        elif kind in KEYED_MINIMUM_FIELDS:
            availability = block.get("floorAvailability") or {}
            for key in payload:
                problems.extend(
                    _availability_problems(f"{name}.{key}", availability.get(str(key)))
                )
        elif kind == "distroPackages":
            for key, entry in payload.items():
                if entry.get("fixed"):
                    problems.extend(
                        _availability_problems(
                            f"{name}.{key}", entry.get("fixAvailability")
                        )
                    )
        if kind in {"branchMap", "kernelBranches"}:
            problems.extend(
                _minimum_downgrades(name, "branch", payload, old_block.get("branches"))
            )
            continue
        if kind == "trainMap":
            problems.extend(
                _minimum_downgrades(name, "firmware train", payload, old_block.get("trains"))
            )
            ranges = block.get("gaRanges") or []
            old_ranges = old_block.get("gaRanges") or []
            for old_range in old_ranges:
                matching = next((
                    new for new in ranges
                    if new.get("product") == old_range.get("product")
                    and new.get("architectures") == old_range.get("architectures")
                    and new.get("relation") == "or-newer"
                ), None)
                if matching is None:
                    problems.append(f"{name}: missing previously published GA range {old_range}")
                elif version_key(matching.get("minimum", "")) < version_key(old_range.get("minimum", "")):
                    problems.append(f"{name}: GA minimum moved backwards for {old_range.get('product')}")
            continue
        if kind == "programMap":
            problems.extend(
                _minimum_downgrades(name, "program", payload, old_block.get("programs"))
            )
            continue
        if kind == "ladder":
            problems.extend(
                _minimum_downgrades(name, "ladder rung", payload, old_block.get("ladder"))
            )
            continue
        if kind == "minimum":
            old_minimum = old_block.get("minimum")
            if old_minimum and version_key(payload) < version_key(old_minimum):
                problems.append(
                    f"{name}: minimum would drop from {old_minimum} to {payload}; "
                    f"a minimum only moves up"
                )
            continue
        if kind == "releaseWindow":
            current = block.get("current")
            minimum = block.get("minimum")
            if not current or version_key(str(current)) < version_key(str(minimum)):
                problems.append(
                    f"{name}: current release {current!r} is below minimum {minimum!r}"
                )
            old_minimum = old_block.get("minimum")
            if old_minimum and version_key(str(minimum)) < version_key(str(old_minimum)):
                problems.append(
                    f"{name}: minimum would drop from {old_minimum} to {minimum}; "
                    "a minimum only moves up"
                )
            continue
        if kind == "releaseLines":
            old_lines = old_block.get("lines") or {}
            for key, entry in payload.items():
                if not entry.get("fixed"):
                    problems.append(
                        f"{name}.{key}: no fixed release from {_source_url(block)}"
                    )
            problems.extend(
                _minimum_downgrades(
                    name,
                    "release line",
                    {key: entry.get("fixed") for key, entry in payload.items()},
                    {
                        key: entry.get("fixed")
                        for key, entry in old_lines.items()
                        if entry.get("fixed")
                    },
                )
            )
            continue
        if kind != "distroPackages":
            continue
        # Ubuntu versions are Debian-style, so this block checks only that a
        # package that was fixed is still fixed and is still present. It does
        # not compare two Debian versions for order.
        old_packages = old_block.get("packages") or {}
        for key, entry in payload.items():
            old_entry = old_packages.get(key) or {}
            # This named check also reports a vendor-confirmed vulnerable
            # package before a fix exists. Preserve that evidence, but never
            # allow a released fix to regress to an unfixed/unknown state.
            pwnescape = key == "linuxPwnescape" and entry.get("cve") == "CVE-2026-99999"
            if pwnescape:
                state = entry.get("status")
                if state not in {"needed", "pending", "released"}:
                    problems.append(f"{name}.{key}: PwnEscape vendor status is unverified")
                if old_entry.get("status") == "released" and state != "released":
                    problems.append(f"{name}.{key}: released PwnEscape fix disappeared")
                if state == "needed" and not old_entry.get("fixed"):
                    continue
            # A per-CVE kernel entry graded from the tracker state. `needed`
            # and `pending` are valid findings without a fixed version, but a
            # released fix must never regress.
            if entry.get("allowUnfixed") is True and not pwnescape:
                state = entry.get("status")
                if old_entry.get("fixed") and not entry.get("fixed"):
                    problems.append(
                        f"{name}.{key}: released fix {old_entry.get('fixed')} for "
                        f"{entry.get('cve')} disappeared"
                    )
                    continue
                if entry.get("kernelGroup"):
                    # A per-kernel row. Unfixed and not-affected states are
                    # valid tracker evidence; anything else is unverified.
                    allowed = (
                        UBUNTU_DISCOVERED_KERNEL_ROW_STATES
                        if entry.get("discovered") is True
                        else UBUNTU_KERNEL_ROW_STATES
                    )
                    if state not in allowed:
                        problems.append(
                            f"{name}.{key}: Ubuntu tracker status for {entry.get('cve')} "
                            f"is unverified ({state!r})"
                        )
                        continue
                    if state != "released" or entry.get("fixed"):
                        continue
                if state in {"needed", "pending"} and not entry.get("fixed"):
                    continue
                if state not in {"needed", "pending", "released"}:
                    problems.append(
                        f"{name}.{key}: Ubuntu tracker status for {entry.get('cve')} "
                        f"is unverified ({state!r})"
                    )
                    continue
            if entry.get("fixed"):
                continue
            was_fixed = old_entry.get("fixed")
            detail = f" (was {was_fixed})" if was_fixed else ""
            problems.append(
                f"{name}.{key}: no fixed version for {entry.get('cve')} "
                f"on {block.get('release')}{detail} from {_source_url(block)}"
            )
        for key, old_entry in old_packages.items():
            if old_entry.get("discovered") is True and old_entry.get("cve") in dropped:
                continue
            if key not in payload and old_entry.get("fixed"):
                problems.append(f"{name}.{key}: package disappeared from the rebuild")
            elif (
                key not in payload
                and old_entry.get("discovered") is True
                and old_entry.get("kernelGroup") == key
            ):
                # The GA row of a discovered kernel CVE. Dropping it would stop
                # grading that CVE on the release without a reviewer seeing it.
                problems.append(
                    f"{name}.{key}: discovered kernel CVE {old_entry.get('cve')} "
                    "disappeared from the rebuild"
                )
    size = len(serialize(doc).encode("utf-8"))
    if size > TABLE_SIZE_LIMIT:
        # Clients reject a fetched table above minimum_sync.MAX_BYTES and keep
        # grading against an older one. Discovered kernel CVEs are the main
        # source of growth, so fail here while there is headroom.
        problems.append(
            f"the table is {size} bytes, above the {TABLE_SIZE_LIMIT}-byte limit "
            "that keeps it below the client fetch limit"
        )
    if problems:
        raise MinimumRefreshError(
            "minimum version refresh failed closed; nothing was written:\n  - "
            + "\n  - ".join(problems)
        )


def serialize(doc: dict) -> str:
    """Render the table exactly as it is committed, so --check is a clean diff."""
    return json.dumps(reader.compact(doc), indent=2, sort_keys=True) + "\n"


# ---------------------------------------------------------------------------
# New-bulletin detection
# ---------------------------------------------------------------------------


def bulletin_title(year: int, a_id: str, fetch: Fetcher | None = None) -> str | None:
    """Read a bulletin title from the first bytes of its markdown file."""
    text = _fetcher(fetch).get_text_head(f"{NVIDIA_RAW}/{year}/{a_id}/{a_id}.md")
    if not text:
        return None
    for line in text.splitlines():
        stripped = line.strip().lstrip("#").strip()
        if stripped:
            return stripped
    return None


def relevant_product(title: str) -> str | None:
    for label, pattern in RELEVANT_PRODUCTS:
        if re.search(pattern, title, re.IGNORECASE):
            return label
    return None


def known_bulletin_ids(existing: dict | None = None) -> set[str]:
    known: set[str] = set()
    for block in ((existing or {}).get("components") or {}).values():
        a_id = (block.get("source") or {}).get("aId")
        if a_id is not None:
            known.add(str(a_id))
        for source in block.get("sources") or []:
            source_id = source.get("aId")
            if source_id is not None:
                known.add(str(source_id))
    return known


def docker_engine_majors(fetch: Fetcher | None = None) -> tuple[int, ...]:
    """DOCKER_ENGINE_MAJORS plus every newer major with a release-note page.

    A listing that cannot be read leaves the pinned majors only. That cannot
    lower the minimum, because `verify()` rejects a lowered minimum.
    """
    client = _fetcher(fetch)
    found = set(DOCKER_ENGINE_MAJORS)
    try:
        listing = client.get_json(DOCKER_DOCS_CONTENTS)
    except MinimumRefreshError:
        return tuple(sorted(found))
    tracked = max(DOCKER_ENGINE_MAJORS)
    for entry in listing if isinstance(listing, list) else []:
        stem, _, suffix = str(entry.get("name", "")).partition(".")
        if entry.get("type") == "file" and suffix == "md" and stem.isdigit():
            if int(stem) > tracked:
                found.add(int(stem))
    return tuple(sorted(found))


def untracked_docker_majors(
    majors: Sequence[int] | None = None,
    fetch: Fetcher | None = None,
) -> list[int]:
    """List Docker Engine majors with a release-note page this module ignores.

    One directory listing of the docker/docs release-note folder. Only a major
    above the highest tracked one counts, because an older page cannot raise
    the minimum. A listing that cannot be read is skipped, because this scan is
    a discovery aid and the minimum build fails closed on its own.
    """
    client = _fetcher(fetch)
    if majors is None:
        majors = docker_engine_majors(fetch=fetch)
    try:
        listing = client.get_json(DOCKER_DOCS_CONTENTS)
    except MinimumRefreshError:
        return []
    if not isinstance(listing, list):
        return []
    tracked = max(majors)
    found: set[int] = set()
    for entry in listing:
        name = str(entry.get("name", ""))
        stem, _, suffix = name.partition(".")
        if entry.get("type") != "file" or suffix != "md" or not stem.isdigit():
            continue
        if int(stem) > tracked:
            found.add(int(stem))
    return sorted(found)


def detect_new_bulletins(
    existing: dict | None = None,
    years: Sequence[int] | None = None,
    fetch: Fetcher | None = None,
) -> list[dict]:
    """Report NVIDIA bulletins that match a graded product line and Docker
    Engine majors whose release-note page DOCKER_ENGINE_MAJORS does not track.

    Every item carries a ``status``. ``new`` means the table does not reference
    the bulletin and nobody has decided about it, which is a discovery.
    ``deferred`` means the bulletin is in DEFERRED_BULLETINS and the item
    carries the written ``reason``. A deferred bulletin is reported on every
    run, whether or not the scan finds it and whether or not its title still
    matches a graded product line, so the decision stays in view.

    One directory listing per year, then one ranged read of the first bytes of
    each candidate bulletin's markdown file. A listing or a file that cannot be
    read is skipped instead of failing the run.
    """
    validate_bulletin_lists()
    client = _fetcher(fetch)
    if years is None:
        years = list(range(NVIDIA_CSAF_START_YEAR, datetime.now(timezone.utc).year + 1))
    known = known_bulletin_ids(existing)
    contradictory = sorted(set(DEFERRED_BULLETINS) & known)
    if contradictory:
        raise MinimumRefreshError(
            "NVIDIA bulletins are both applied and deferred: "
            + ", ".join(contradictory)
        )
    found: list[dict] = []
    seen_deferred: set[str] = set()
    for year in years:
        try:
            listing = client.get_json(GITHUB_CONTENTS.format(year=year))
        except MinimumRefreshError:
            continue
        if not isinstance(listing, list):
            continue
        for entry in listing:
            name = str(entry.get("name", ""))
            if entry.get("type") != "dir" or not name.isdigit() or name in known:
                continue
            deferred = name in DEFERRED_BULLETINS
            title = bulletin_title(year, name, fetch=fetch)
            product = relevant_product(title) if title else None
            if not deferred and not product:
                continue
            not_applicable = False
            if not deferred and product == "ConnectX / BlueField":
                doc = client.get_json(bulletin_url(year, int(name)))
                not_applicable = not connectx_document_applies(doc)
            item = {
                "id": int(name),
                "year": year,
                "status": (
                    "deferred"
                    if deferred
                    else "not_applicable"
                    if not_applicable
                    else "new"
                ),
                "product": product,
                "title": title,
                "url": bulletin_blob_url(year, int(name)),
            }
            if deferred:
                seen_deferred.add(name)
                item["reason"] = DEFERRED_BULLETINS[name]
            elif not_applicable:
                item["reason"] = (
                    "CSAF product data does not include any supported networking product: "
                    + ", ".join(NVIDIA_NETWORK_SUPPORTED_PRODUCTS)
                )
            found.append(item)
    # A deferred bulletin that the scan did not reach is still reported, so an
    # entry cannot go quiet by moving year, losing its markdown file, or being
    # retitled out of the relevance patterns.
    for a_id, reason in DEFERRED_BULLETINS.items():
        if a_id in seen_deferred:
            continue
        year = min(years) if years else datetime.now(timezone.utc).year
        found.append(
            {
                "id": int(a_id),
                "year": year,
                "status": "deferred",
                "product": None,
                "title": None,
                "url": bulletin_blob_url(year, int(a_id)),
                "reason": reason,
            }
        )
    for major in untracked_docker_majors(fetch=fetch):
        found.append(
            {
                "id": major,
                "year": datetime.now(timezone.utc).year,
                "status": "new",
                "product": "Docker Engine",
                "title": f"Docker Engine {major} release notes",
                "url": docker_release_notes_page(major),
            }
        )
    return sorted(
        found, key=lambda item: (item["status"], item["year"], str(item["id"]))
    )


# ---------------------------------------------------------------------------
# Paths and CLI
# ---------------------------------------------------------------------------


def default_minimums_path() -> Path | None:
    """Locate the committed table, in a checkout or in an installed wheel."""
    try:
        candidate = runtime_paths.package_runtime_root() / DEFAULT_RELATIVE_PATH
    except RuntimeError:
        return None
    return candidate if candidate.is_file() else None


def load_table(path: Path) -> dict:
    try:
        return reader.expand(json.loads(path.read_text()))
    except FileNotFoundError as exc:
        raise MinimumRefreshError(f"minimum table is missing: {path}") from exc
    except json.JSONDecodeError as exc:
        raise MinimumRefreshError(f"minimum table is not valid JSON: {path}: {exc}") from exc


def _existing_table(explicit: str | None, fallback: Path | None) -> dict | None:
    if explicit:
        return load_table(Path(explicit))
    if fallback is not None and fallback.is_file():
        return load_table(fallback)
    discovered = default_minimums_path()
    return load_table(discovered) if discovered else None


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python3 -m cmax.minimum_refresh",
        description="Regenerate the ClusterMAX minimum version table from upstream feeds.",
    )
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--print", action="store_true", help="print the rebuilt table")
    action.add_argument("--write", metavar="PATH", help="write the rebuilt table to PATH")
    action.add_argument(
        "--check",
        metavar="PATH",
        help="compare the rebuild with PATH; exit 1 when they differ",
    )
    action.add_argument(
        "--detect-new-bulletins",
        action="store_true",
        help=(
            "report relevant NVIDIA bulletins the table does not reference, "
            "untracked Docker Engine majors, untracked AMD GPU bulletins, and "
            "the deferred lists; exit 3 only when an untracked item exists"
        ),
    )
    parser.add_argument("--generated", metavar="ISO8601", help="pin the generated timestamp")
    parser.add_argument("--existing", metavar="PATH", help="read the existing table from PATH")
    parser.add_argument("--verbose", action="store_true", help="log feed requests to stderr")
    args = parser.parse_args(argv)

    if args.verbose:
        logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")

    try:
        if args.detect_new_bulletins:
            existing = _existing_table(args.existing, None)
            found = detect_new_bulletins(existing)
            new = [item for item in found if item["status"] == "new"]
            deferred = [item for item in found if item["status"] == "deferred"]
            not_applicable = [
                item for item in found if item["status"] == "not_applicable"
            ]
            if not_applicable:
                print("Not-applicable bulletins (from structured product matching):")
                for item in not_applicable:
                    print(f"  {item['id']}  {item['title']}  {item['url']}")
                    print(f"      reason: {item['reason']}")
                print()
            if deferred:
                print("Deferred bulletins (a recorded decision, reviewed every run):")
                for item in deferred:
                    title = item["title"] or "title unavailable"
                    print(f"  {item['id']}  {title}  {item['url']}")
                    print(f"      reason: {item['reason']}")
                print()
            if new:
                print("Untracked bulletins that match a graded product line:")
                for item in new:
                    print(
                        f"  {item['id']}  {item['product']}: {item['title']}  {item['url']}"
                    )
                print(
                    f"{len(new)} bulletin(s) match a graded product line, but the "
                    "refresh could not add them. The refresh adds every matching "
                    "NVIDIA CSAF bulletin and every new Docker Engine major on its "
                    "own, so each item above is a generator gap: fix the product "
                    "label or version grammar the reducer does not recognize.",
                    file=sys.stderr,
                )
                return 3
            print("no unknown bulletins for the graded product lines")
            return 0

        target = Path(args.write or args.check) if (args.write or args.check) else None
        existing = _existing_table(args.existing, target)
        generated = args.generated
        if generated is None and args.check and existing is not None:
            generated = existing.get("generated")
        rendered = serialize(build_minimums(generated=generated, existing=existing, fetch=None))

        if args.check:
            current = Path(args.check).read_text()
            if current == rendered:
                print(f"{args.check} matches the rebuilt table")
                return 0
            diff = difflib.unified_diff(
                current.splitlines(True),
                rendered.splitlines(True),
                fromfile=str(args.check),
                tofile="rebuilt",
            )
            sys.stdout.writelines(diff)
            print(f"{args.check} differs from the rebuilt table", file=sys.stderr)
            return 1
        if args.write:
            Path(args.write).write_text(rendered)
            print(f"wrote {args.write}")
            return 0
        sys.stdout.write(rendered)
        return 0
    except MinimumRefreshError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
