"""Offline Bad Epoll checks: no cluster contact and no exploit execution."""

import importlib.util
import json
from pathlib import Path
import shlex
import subprocess
import sys

import pytest

from cmax import audit_report, security

WORKLOAD = Path(__file__).resolve().parents[2] / "cmax/scripts/1-audit"
sys.path.insert(0, str(WORKLOAD))
spec = importlib.util.spec_from_file_location("bad_epoll", WORKLOAD / "bad_epoll.py")
bad_epoll = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bad_epoll)
sys.path.insert(0, str(Path(__file__).resolve().parent))
import bashtest


def table():
    # Frozen fixtures, deliberately independent of daily minimum refreshes.
    doc = {"schemaVersion": 1, "components": {
        component: {"packages": {"linuxBadEpoll": {
            "cve": "CVE-2026-46242", "package": package,
            "fixed": fixed, "status": "released",
        }}}
        for component, package, fixed in (
            ("ubuntuNoble", "linux", "6.8.0-137.137"),
            ("ubuntuJammy", "linux-hwe-6.8", "6.8.0-138.138~22.04.1"),
        )
    }}
    doc["components"]["ubuntuNoble"]["packages"]["linuxBadEpollNvidia617"] = {
        "cve": "CVE-2026-46242", "package": "linux-nvidia-6.17",
        "fixed": "6.17.0-1031.31", "status": "released",
    }
    for name, package, fixed in (("linuxFragnesia", "linux", "6.8.0-124.124"),
                                  ("linuxFragnesiaNvidia617", "linux-nvidia-6.17", "6.17.0-1021.21")):
        doc["components"]["ubuntuNoble"]["packages"][name] = {
            "cve": "CVE-2026-46300", "package": package, "fixed": fixed, "status": "released",
            "relatedCves": ["CVE-2026-43284", "CVE-2026-43500"]}
    doc["components"]["ubuntuResolute"] = {"packages": {
        "linuxBadEpoll": {
            "cve": "CVE-2026-46242", "package": "linux",
            "fixed": "7.0.0-28.28", "status": "released",
        },
        "linuxFragnesia": {
            "cve": "CVE-2026-46300", "package": "linux",
            "relatedCves": ["CVE-2026-43284", "CVE-2026-43500"],
            "fixed": "7.0.0-22.22", "status": "released",
        },
    }}
    return doc


def facts(abi=137, release="24.04", upload=None):
    version = f"6.8.0-{abi}.{upload or abi}"
    source = "linux"
    if release == "22.04":
        version += "~22.04.1"
        source = "linux-hwe-6.8"
    return dict(
        os_id="ubuntu", release=release, running=f"6.8.0-{abi}-generic",
        signature=f"Ubuntu {version}-generic 6.8.12",
        package=f"ii |{source}|{version}", livepatch="none",
    )


@pytest.fixture(autouse=True)
def minimums(tmp_path, monkeypatch):
    path = tmp_path / "minimums.json"
    path.write_text(json.dumps(table()))
    monkeypatch.setenv("CLUSTERMAX_MINIMUM_VERSIONS", str(path))
    bad_epoll.minimum_versions._CACHE = None
    yield path
    bad_epoll.minimum_versions._CACHE = None


@pytest.mark.parametrize("abi,expected", [
    (117, "fail"), (124, "fail"), (136, "fail"), (137, "pass"), (138, "pass"),
])
def test_noble_boundaries(abi, expected):
    assert bad_epoll.evaluate(**facts(abi))["status"] == expected


@pytest.mark.parametrize("abi,expected", [(137, "fail"), (138, "pass"), (139, "pass")])
def test_jammy_hwe_uses_its_own_minimum(abi, expected):
    assert bad_epoll.evaluate(**facts(abi, "22.04"))["status"] == expected


def resolute_facts(abi=28, upload=None, flavor="generic"):
    version = f"7.0.0-{abi}.{upload or abi}"
    return dict(
        os_id="ubuntu", release="26.04", running=f"7.0.0-{abi}-{flavor}",
        signature=f"Ubuntu {version}-{flavor} 7.0.14",
        package=f"ii |linux-signed|{version}", livepatch="none",
    )


@pytest.mark.parametrize("abi,upload,expected", [
    (22, None, "fail"), (27, None, "fail"), (28, 27, "fail"),
    (28, None, "pass"), (38, None, "pass"),
])
def test_resolute_bad_epoll_boundaries(abi, upload, expected):
    result = bad_epoll.evaluate(**resolute_facts(abi, upload))
    assert result["status"] == expected
    assert result["minimum"] == "7.0.0-28.28"
    assert result["sourcePackage"] == "linux"


@pytest.mark.parametrize("abi,expected", [(21, "fail"), (22, "pass"), (38, "pass")])
def test_resolute_fragnesia_boundaries(abi, expected):
    result = bad_epoll.evaluate(**resolute_facts(abi), advisory="fragnesia")
    assert result["status"] == expected
    assert result["minimum"] == "7.0.0-22.22"
    assert result["relatedCves"] == ["CVE-2026-43284", "CVE-2026-43500"]


@pytest.mark.parametrize("change", [
    {"release": "24.04"},                       # a 7.0 kernel is not a Noble GA kernel
    {"running": "7.0.0-38-nvidia"},             # no Resolute NVIDIA mapping
    {"package": "ii |linux-signed-hwe-7.0|7.0.0-38.38"},
    {"package": "ii |linux-signed|7.0.0-37.37"},  # not the running image
    {"signature": "Ubuntu 7.0.0-38.38-generic"},
    {"livepatch": "active"},
])
def test_resolute_needs_exact_running_package_evidence(change):
    assert bad_epoll.evaluate(**{**resolute_facts(38), **change})["status"] == "unknown"


def nvidia_facts(abi=1031, upload=31, flavor="nvidia-64k", signed=True):
    version = f"6.17.0-{abi}.{upload}"
    source = "linux-signed-nvidia-6.17" if signed else "linux-nvidia-6.17"
    return dict(
        os_id="ubuntu", release="24.04", running=f"6.17.0-{abi}-{flavor}",
        signature=f"Ubuntu {version}-{flavor} 6.17.13",
        package=f"hi |{source}|{version}", livepatch="none",
    )


@pytest.mark.parametrize("abi,upload,expected", [
    (1021, 21, "fail"), (1030, 30, "fail"), (1031, 30, "fail"),
    (1031, 31, "pass"), (1031, 32, "pass"), (1032, 32, "pass"),
])
@pytest.mark.parametrize("flavor", ["nvidia", "nvidia-64k"])
@pytest.mark.parametrize("signed", [True, False])
def test_nvidia_617_fixed_boundary(abi, upload, expected, flavor, signed):
    result = bad_epoll.evaluate(**nvidia_facts(abi, upload, flavor, signed))
    assert result["status"] == expected
    assert result["minimum"] == "6.17.0-1031.31"
    assert result["sourcePackage"] == "linux-nvidia-6.17"


@pytest.mark.parametrize("change", [
    {"release": "22.04"}, {"running": "6.17.0-1031-nvidia-lowlatency"},
    {"running": "6.17.0-1031-generic"},
    {"package": "hi |linux-signed|6.17.0-1031.31"},
    {"package": "hi |linux-signed-nvidia|6.17.0-1031.31"},
    {"package": "hi |linux-signed-nvidia-6.17|6.17.0-1031.31+custom"},
    {"signature": "Ubuntu 6.17.0-1031.31-nvidia 6.17.13"},
    {"signature": "unknown"}, {"livepatch": "active"},
])
def test_nvidia_617_identity_mismatches_remain_unknown(change):
    assert bad_epoll.evaluate(**(nvidia_facts() | change))["status"] == "unknown"


def test_nvidia_mapping_cannot_fall_back_to_generic(minimums):
    doc = table()
    del doc["components"]["ubuntuNoble"]["packages"]["linuxBadEpollNvidia617"]
    minimums.write_text(json.dumps(doc))
    assert bad_epoll.evaluate(**nvidia_facts())["status"] == "unknown"


@pytest.mark.parametrize("change", [
    {"os_id": "debian"}, {"release": "26.04"}, {"release": "unknown"},
    {"running": "6.8.0-1062-aws"}, {"running": "6.8.0-1064-azure"},
    {"running": "6.8.0-137-nvidia"}, {"running": "6.8.0-137-custom"},
    {"running": "6.17.0-42-generic"}, {"running": "unknown"},
    {"signature": "unknown"}, {"signature": "Ubuntu 6.8.0-136.136-generic 6.8.12"},
    {"package": "unknown"}, {"package": "rc |linux|6.8.0-137.137"},
    {"package": "ii |custom-linux|6.8.0-137.137"},
    {"package": "ii |linux|6.8.0-137.137+custom"},
    {"package": "hiR|linux|6.8.0-137.137"},
    {"package": "ii |linux|6.8.0-137.138"},
    {"livepatch": "active"}, {"livepatch": "unknown"},
])
def test_unverifiable_evidence_never_passes(change):
    assert bad_epoll.evaluate(**(facts() | change))["status"] == "unknown"


def test_signed_distribution_package():
    data = facts()
    data["package"] = data["package"].replace("|linux|", "|linux-signed|")
    assert bad_epoll.evaluate(**data)["status"] == "pass"


@pytest.mark.parametrize("selection", ["h", "r", "p", "u"])
@pytest.mark.parametrize("abi,expected", [(136, "fail"), (138, "pass")])
def test_installed_packages_are_graded_regardless_of_selection(selection, abi, expected):
    data = facts(abi)
    data["package"] = data["package"].replace("ii ", f"{selection}i ", 1)
    assert bad_epoll.evaluate(**data)["status"] == expected


@pytest.mark.parametrize("broken", ["missing", "invalid", "removed", "wrong-cve", "wrong-source"])
def test_bad_minimums_fail_closed(minimums, broken):
    doc = table()
    if broken == "missing":
        minimums.unlink()
    elif broken == "invalid":
        minimums.write_text("{")
    else:
        entry = doc["components"]["ubuntuNoble"]["packages"]["linuxBadEpoll"]
        if broken == "removed":
            doc["components"] = {}
        elif broken == "wrong-cve":
            entry["cve"] = "CVE-other"
        else:
            entry["package"] = "linux-aws"
        minimums.write_text(json.dumps(doc))
    assert bad_epoll.evaluate(**facts())["status"] == "unknown"


@pytest.mark.parametrize("entry,fixed", [
    ("linuxBadEpoll", "6.8.0-200.200"),
    ("linuxBadEpollNvidia617", "6.17.0-1040.40"),
])
def test_source_minimum_is_table_driven(minimums, entry, fixed):
    doc = table()
    doc["components"]["ubuntuNoble"]["packages"][entry]["fixed"] = fixed
    minimums.write_text(json.dumps(doc))
    evidence = facts(138) if entry == "linuxBadEpoll" else nvidia_facts()
    assert bad_epoll.evaluate(**evidence)["status"] == "fail"


@pytest.mark.parametrize("state,expected", [("pass", "PASS"), ("fail", "FAIL"), ("unknown", "WARNING")])
def test_full_and_security_report_share_one_result(state, expected):
    record = bad_epoll.evaluate(**facts())
    record["status"] = state
    values = {"audit_data": {"security": {"badEpoll": record}}}
    root = security.find_runtime_root()
    checks = audit_report.evaluate(values, root)
    matches = [check for check in checks if check.key == "security.badEpoll.status"]
    assert len(matches) == 1
    assert matches[0].status.upper() == expected
    assert "CVE-2026-46242" in matches[0].observed
    from cmax.audit_profiles import profile_includes
    assert profile_includes("security", "security.badEpoll.status")
    legacy = next(c for c in security.evaluate_security(values) if c.id == "bad-epoll")
    assert legacy.status == {
        "pass": security.PASS, "fail": security.CRITICAL, "unknown": security.WARNING,
    }[state]


def test_installed_update_does_not_override_running_failure():
    record = bad_epoll.evaluate(**facts(136))
    values = {"security": {
        "badEpoll": record,
        "guestKernel": {"running": "6.8.0-136-generic",
                        "newestInstalled": "6.8.0-137-generic", "newerInstalled": True},
    }}
    checks = audit_report.evaluate(values, security.find_runtime_root())
    result = next(c for c in checks if c.key == "security.badEpoll.status")
    assert result.status == audit_report.FAIL


@pytest.mark.parametrize("collector", ["common", "k8s", "security"])
def test_real_collector_argument_wiring(collector):
    data = facts(136)
    worker = {
        "WORKER_OS_ID": data["os_id"], "WORKER_OS_VERSION_ID": data["release"],
        "WORKER_GUEST_KERNEL_RUNNING": data["running"],
        "WORKER_BAD_EPOLL_SIGNATURE": data["signature"],
        "WORKER_BAD_EPOLL_PACKAGE": data["package"],
        "WORKER_BAD_EPOLL_LIVEPATCH": data["livepatch"],
    }
    if collector == "k8s":
        names = ["HP_OS_ID", "HP_OS_VERSION_ID", "HP_GUEST_KERNEL_RUNNING",
                 "HP_BAD_EPOLL_SIGNATURE", "HP_BAD_EPOLL_PACKAGE", "HP_BAD_EPOLL_LIVEPATCH"]
        worker = dict(zip(names, worker.values()))
        call = bashtest.extract_block(
            WORKLOAD / "cluster-audit-k8s.sh",
            "SECURITY_ADVISORY_JSON=$(build_security_advisory_json \\",
            '--vmscape-status "${HP_VMSCAPE_STATUS:-unknown}")',
        )
        output = 'printf "{%s \\"end\\":null}" "$SECURITY_ADVISORY_JSON"'
    elif collector == "security":
        # The per-host grade in the fleet stage that every collector runs.
        call = 'host_out=""\njanus=false\n' + bashtest.extract_block(
            WORKLOAD / "security-fleet.sh",
            "advisories=$(printf",
            "| jq -c 'del(._end)' 2>/dev/null) || advisories='{}'",
        )
        output = 'printf "%s" "$advisories"'
    else:
        call = bashtest.extract_block(
            WORKLOAD / "audit-common.sh",
            "security_advisory_json=$(build_security_advisory_json \\",
            '--vmscape-status "${WORKER_VMSCAPE_STATUS:-unknown}")',
        )
        output = 'printf "{%s \\"end\\":null}" "$security_advisory_json"'
    setup = "\n".join(f"{key}={shlex.quote(value)}" for key, value in worker.items())
    setup += '\njanuscape_exposed_json=false\nHP_JANUSCAPE_EXPOSED_JSON=false\nJANUSCAPE_EXPOSED_JSON=false\n'
    command = f'source "{WORKLOAD}/audit-common.sh"\n{setup}\n{call}\n{output}'
    run = subprocess.run(["bash", "-c", command], text=True, capture_output=True)
    assert run.returncode == 0, run.stderr
    record = json.loads(run.stdout)["badEpoll"]
    assert record["status"] == "fail"
    assert record["running"] == data["running"]


@pytest.mark.parametrize("patch_state,expected", [
    ("empty", "none"), ("0", "none"), ("1", "active"),
    ("unreadable", "unknown"), ("absent", "unknown"),
])
def test_host_probe_queries_exact_running_image(tmp_path, patch_state, expected):
    proc = tmp_path / "proc"
    proc.mkdir()
    (proc / "version_signature").write_text("Ubuntu 6.8.0-136.136-generic 6.8.12\n")
    livepatch = tmp_path / "sys/kernel/livepatch"
    if patch_state != "absent":
        livepatch.mkdir(parents=True)
    if patch_state not in {"empty", "absent"}:
        (livepatch / "test-patch").mkdir()
        if patch_state != "unreadable":
            (livepatch / "test-patch/enabled").write_text(patch_state)
    block = bashtest.extract_block(
        WORKLOAD / "host-check.sh", "# Bad Epoll identity evidence.",
        "# End Bad Epoll identity evidence.",
    )
    run = bashtest.run_bash(
        'WORKER_GUEST_KERNEL_RUNNING=6.8.0-136-generic\n'
        'dpkg-query() { [[ "${@: -1}" == linux-image-6.8.0-136-generic ]] || return 1; '
        'printf "ii |linux|6.8.0-136.136"; }\n' + block,
        env={"CLUSTERMAX_AUDIT_ROOT": str(tmp_path)},
    )
    assert run.returncode == 0, run.stderr
    assert "WORKER_BAD_EPOLL_PACKAGE=ii |linux|6.8.0-136.136" in run.stdout
    assert f"WORKER_BAD_EPOLL_LIVEPATCH={expected}" in run.stdout


def test_missing_grader_produces_unknown(tmp_path):
    run = subprocess.run(
        ["bash", "-c",
         f'source "{WORKLOAD}/audit-common.sh"\n'
         f'AUDIT_COMMON_DIR={shlex.quote(str(tmp_path))}\n'
         'result=$(build_security_advisory_json)\n'
         'printf "{%s \\"end\\":null}" "$result"'],
        capture_output=True, text=True,
    )
    assert run.returncode == 0, run.stderr
    assert json.loads(run.stdout)["badEpoll"]["status"] == "unknown"


# Fragnesia advisory built by the shared collector helper.
def fragnesia_advisory(running: str, os_id: str = "ubuntu", release: str = "24.04",
             host_status: str = "not-applicable") -> dict:
    script = f"""
source "{WORKLOAD / 'audit-common.sh'}"
build_security_advisory_json --bad-epoll-os {os_id} --bad-epoll-release {release} \\
    --bad-epoll-running {running} --fragnesia-status {host_status} \\
    --fragnesia-compared-abi 124
"""
    run = subprocess.run(["bash", "-c", script], capture_output=True, text=True, check=True)
    return json.loads("{" + run.stdout.strip().rstrip(",") + "}")["fragnesia"]


@pytest.mark.parametrize("running, os_id, release", [
    ("7.0.12-319-ge90ae78b-custom-amd64", "ubuntu", "24.04"),
    ("6.17.0-1021-nvidia-64k", "ubuntu", "24.04"),
    ("5.14.0-427.el9.x86_64", "rhel", "9.4"),
])
def test_kernel_outside_the_noble_generic_line_is_unknown(running, os_id, release):
    frag = fragnesia_advisory(running, os_id, release)
    assert frag["status"] == "unknown"
    assert frag["comparedAbiFloor"] == "unknown"
    assert frag["kernelEvidence"]["running"] == running
    assert "provider patch evidence" in frag["kernelEvidence"]["detail"]


@pytest.mark.parametrize("running, host_status", [
    ("6.8.0-130-generic", "pass"), ("6.8.0-130-generic", "fail"),
    ("6.8.0-130-generic", "unknown"), ("unknown", "unknown"),
])
def test_noble_generic_keeps_the_host_check_grade(running, host_status):
    frag = fragnesia_advisory(running, host_status=host_status)
    assert frag["kernelEvidence"] is None
    if running != "unknown":
        assert frag["comparedAbiFloor"] == "124"
    if host_status != "fail":
        assert frag["status"] == host_status


def fragnesia_graded(running: str, version: str, source: str, release: str = "24.04",
           livepatch: str = "none") -> dict:
    flavor = running.split("-", 2)[2]
    script = f"""
source "{WORKLOAD / 'audit-common.sh'}"
build_security_advisory_json --bad-epoll-os ubuntu --bad-epoll-release {release} \\
    --bad-epoll-running {running} --fragnesia-status not-applicable \\
    --bad-epoll-signature 'Ubuntu {version}-{flavor} 6.0' \\
    --bad-epoll-package 'ii|{source}|{version}' --bad-epoll-livepatch {livepatch}
"""
    run = subprocess.run(["bash", "-c", script], capture_output=True, text=True, check=True)
    return json.loads("{" + run.stdout.strip().rstrip(",") + "}")["fragnesia"]


@pytest.mark.parametrize("running, version, source, release, expected", [
    ("6.17.0-1021-nvidia-64k", "6.17.0-1021.21", "linux-nvidia-6.17", "24.04", "pass"),
    ("6.17.0-1031-nvidia", "6.17.0-1031.31", "linux-signed-nvidia-6.17", "24.04", "pass"),
    ("6.17.0-1020-nvidia", "6.17.0-1020.20", "linux-nvidia-6.17", "24.04", "fail"),
    ("7.0.0-22-generic", "7.0.0-22.22", "linux", "26.04", "pass"),
    ("7.0.0-21-generic", "7.0.0-21.21", "linux", "26.04", "fail"),
    ("6.8.0-124-generic", "6.8.0-124.124", "linux", "24.04", "pass"),
    ("6.8.0-123-generic", "6.8.0-123.123", "linux", "24.04", "fail"),
])
def test_fragnesia_package_grading(
        running, version, source, release, expected):
    frag = fragnesia_graded(running, version, source, release)
    assert frag["status"] == expected
    assert frag["kernelEvidence"]["status"] in {"pass", "fail"}
    assert frag["ubuntuNoblePackageMinimum"] == frag["kernelEvidence"]["minimum"]


@pytest.mark.parametrize("args", [
    ("6.17.0-1031-nvidia", "6.17.0-1031.31", "linux"),  # package for another kernel line
    ("7.0.0-22-generic", "7.0.0-22.22", "linux", "26.04", "enabled"),  # active livepatch
])
def test_fragnesia_without_exact_package_evidence_is_unknown(args):
    assert fragnesia_graded(*args)["status"] == "unknown"
