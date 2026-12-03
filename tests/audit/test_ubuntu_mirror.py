"""Ubuntu package mirror: apt source parsing, K8s fold, and report grades."""

from __future__ import annotations

from pathlib import Path

import bashtest
import pytest

from cmax import audit_report, runtime_paths

WORKLOAD = Path(__file__).resolve().parents[2] / "cmax" / "scripts" / "1-audit"
FUNC = bashtest.extract_function(WORKLOAD / "host-check.sh", "collect_ubuntu_mirror")
merge_audit = bashtest.load_python_script(WORKLOAD / "merge_audit.py", "merge_audit_ubuntu_mirror")

NOBLE_DEFAULT = """\
Types: deb
URIs: http://archive.ubuntu.com/ubuntu/
Suites: noble noble-updates noble-backports
Components: main restricted universe multiverse

Types: deb
URIs: http://security.ubuntu.com/ubuntu/
Suites: noble-security
Components: main restricted universe multiverse
"""
THIRD_PARTY = (
    "deb [signed-by=/usr/share/keyrings/docker.gpg] https://download.docker.com/linux/ubuntu noble stable\n"
    "deb https://ppa.example.com/ubuntu noble main\n"
    "deb http://mirror.example/nvidia-cuda/ noble-20260804 main\n"
)


def facts(tmp_path: Path, os_id: str = "ubuntu", **files: str) -> dict[str, str]:
    (tmp_path / "etc/apt/sources.list.d").mkdir(parents=True)
    (tmp_path / "etc/os-release").write_text(f"ID={os_id}\n")
    for name, body in files.items():
        (tmp_path / "etc/apt" / name.replace("__", "/")).write_text(body)
    run = bashtest.run_bash(FUNC + "\ncollect_ubuntu_mirror", env={"CLUSTERMAX_AUDIT_ROOT": str(tmp_path)})
    assert run.returncode == 0, run.stderr
    return dict(line.split("=", 1) for line in run.stdout.splitlines())


def test_canonical_deb822_sources_are_default(tmp_path: Path) -> None:
    out = facts(tmp_path, **{"sources.list.d__ubuntu.sources": NOBLE_DEFAULT, "sources.list.d__extra.list": THIRD_PARTY})
    assert out == {"WORKER_APT_MIRROR": "default", "WORKER_APT_ARCHIVE_HOSTS": "archive.ubuntu.com,security.ubuntu.com"}


@pytest.mark.parametrize("host", ["mirror.provider.example", "azure.archive.ubuntu.com"])
def test_provider_host_in_one_line_sources_is_custom(tmp_path: Path, host: str) -> None:
    out = facts(tmp_path, **{"sources.list": f"deb [arch=amd64] http://{host}/ubuntu jammy-20260710 main universe\n"
                             "deb http://us.archive.ubuntu.com/ubuntu jammy-security main\n"})
    assert out["WORKER_APT_MIRROR"] == "custom"
    assert host in out["WORKER_APT_ARCHIVE_HOSTS"].split(",")


def test_disabled_and_commented_entries_are_ignored(tmp_path: Path) -> None:
    disabled = NOBLE_DEFAULT.replace("Components:", "Enabled: no\nComponents:", 1).replace("archive.ubuntu", "mirror.example", 1)
    out = facts(tmp_path, **{"sources.list": "# deb http://mirror.example/ubuntu noble-updates main universe\n",
                             "sources.list.d__ubuntu.sources": disabled})
    assert out == {"WORKER_APT_MIRROR": "default", "WORKER_APT_ARCHIVE_HOSTS": "security.ubuntu.com"}


def test_no_archive_entry_is_unknown_and_other_os_is_not_applicable(tmp_path: Path) -> None:
    assert facts(tmp_path / "a", **{"sources.list": THIRD_PARTY})["WORKER_APT_MIRROR"] == "unknown"
    assert facts(tmp_path / "b", os_id="rocky") == {"WORKER_APT_MIRROR": "not_applicable"}


def test_k8s_host_check_folds_onto_software() -> None:
    audit = {"hostCheck": {"WORKER_APT_MIRROR": "custom", "WORKER_APT_ARCHIVE_HOSTS": "mirror.example"}}
    merge_audit.remap_k8s_canonical(audit)
    assert audit["software"]["ubuntuMirror"] == {"status": "custom", "archiveHosts": "mirror.example"}


@pytest.mark.parametrize(
    ("status", "grade"),
    [("custom", audit_report.PASS), ("default", audit_report.WARNING),
     ("unknown", audit_report.WARNING), ("not_applicable", audit_report.SKIPPED)],
)
def test_report_grades(status: str, grade: str) -> None:
    values = {"cluster": {"orchestrator": "slurm"},
              "audit_data": {"software": {"ubuntuMirror": {"status": status, "archiveHosts": "archive.ubuntu.com"}}}}
    check = next(c for c in audit_report.evaluate(values, runtime_paths.package_runtime_root())
                 if c.key == "software.ubuntuMirror.status")
    assert check.status == grade
    if status == "default":
        assert "ask the provider" in check.recommendation.lower()
