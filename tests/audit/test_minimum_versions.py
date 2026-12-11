from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import unittest
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parent))
import bashtest  # noqa: E402

WORKLOAD_DIR = Path(__file__).resolve().parents[2] / "cmax" / "scripts" / "1-audit"
READER_PATH = WORKLOAD_DIR / "minimum_versions.py"
security = bashtest.load_python_script(WORKLOAD_DIR / "security_version_audit.py", "security_version_audit")
minimums = security.minimum_versions

EVALUATORS = {
    "nvidiaDriver": security.nvidia_driver_verdict,
    "nvidiaContainerToolkit": security.nvidia_container_toolkit_verdict,
    "cudaToolkit": security.cuda_toolkit_verdict,
    "dcgm": security.dcgm_verdict,
    "dcgmExporter": security.dcgm_exporter_verdict,
    "docker": security.docker_verdict,
    "runc": security.runc_verdict,
    "connectxFirmware": security.connectx_firmware_verdict,
    "virtioNetBluefield": security.virtio_net_verdict,
}

_RC_RE = re.compile(r"^(?P<base>\d+(?:\.\d+)*)(?P<sep>[-.~+]rc[.-]?)(?P<rc>\d+)$", re.IGNORECASE)


def previous_release(version: str) -> str:
    match = _RC_RE.match(version)
    if match:
        candidate = int(match.group("rc"))
        if candidate > 1:
            return f"{match.group('base')}{match.group('sep')}{candidate - 1}"
        version = match.group("base")
    parts = [int(part) for part in version.split(".")]
    for index in range(len(parts) - 1, -1, -1):
        if parts[index] > 0:
            parts[index] -= 1
            return ".".join(str(part) for part in parts)
    raise ValueError(f"no release below {version!r}")


def minimum_samples(name: str, block: dict) -> list[tuple[str, str | None, str, str, dict]]:
    kind = block.get("kind")
    if kind == "minimum":
        minimum = block["minimum"]
        return [(name, None, minimum, previous_release(minimum), {})]
    if kind == "branchMap":
        return [
            (f"{name}.{branch}", branch, minimum, previous_release(minimum), {})
            for branch, minimum in sorted(block["branches"].items())
            if branch not in block.get("unfixedBranches", {})
        ]
    if kind == "ladder":
        # Retired branches keep a fixed entry that a later advisory still covers.
        # A rung opened by a clean x.y.0 release fails only on its own candidates.
        return [
            (f"{name}.{branch}", branch, minimum,
             f"{minimum}-rc.1" if minimum.endswith(".0") else previous_release(minimum), {})
            for branch, minimum in sorted(block["ladder"].items())
            if not security._applicable_advisories(block, minimum)
        ]
    if kind == "trainMap":
        return [
            (f"{name}.{train}", train, f"40.{train}.{patch}", f"40.{train}.{int(patch) - 1}", {})
            for train, patch in sorted(block["trains"].items())
        ]
    if kind == "releaseLines":
        return [
            (f"{name}.{line}", line, spec["fixed"], previous_release(spec["fixed"]), {"line": line})
            for line, spec in sorted(block["lines"].items())
            if spec.get("fixed")
        ]
    raise AssertionError(f"component {name!r} has unsupported kind {kind!r}")


def _minimum_values(block: dict) -> object:
    return (
        block.get("minimum")
        or block.get("branches")
        or block.get("ladder")
        or block.get("trains")
        or block.get("lines")
    )


def write_table(directory: Path, **overrides) -> Path:
    table = {
        "schemaVersion": 2,
        "generated": "2026-07-01T00:00:00Z",
        "gracePeriodDays": 3,
        "maxAgeDays": 10,
        "components": {
            "docker": {
                "advisory": "https://example.invalid/docker",
                "fixAvailability": {
                    "status": "confirmed",
                    "available": "2026-06-30T00:00:00Z",
                    "feed": "example-release",
                },
                "kind": "minimum",
                "minimum": "30.1.2",
                "source": {"feed": "manual"},
            }
        },
    }
    table.update(overrides)
    path = directory / "minimum-versions.json"
    path.write_text(json.dumps(table))
    return path


@contextmanager
def minimums_env(path: Path):
    previous = os.environ.get(minimums.MINIMUMS_ENV)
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


def reader_cli(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(READER_PATH), *args],
        capture_output=True,
        text=True,
        check=False,
    )


class MinimumTableContractTests(unittest.TestCase):
    def test_every_evaluated_component_has_minimum_and_advisory_url(self) -> None:
        for name in EVALUATORS:
            with self.subTest(component=name):
                block = minimums.component(name)
                self.assertTrue(_minimum_values(block), f"{name} has no minimum")
                self.assertTrue(block.get("advisory", "").startswith("http"))

    def test_docker_grace_period_starts_on_release_note_publication(self) -> None:
        fix = minimums.component("docker")["fixAvailability"]
        self.assertEqual(fix["status"], "confirmed")
        stamps = {
            key: datetime.fromisoformat(fix[key].replace("Z", "+00:00"))
            for key in ("available", "bulletinReleased")
        }
        start_key = max(stamps, key=lambda key: (stamps[key], key == "bulletinReleased"))
        start = stamps[start_key].astimezone(timezone.utc).date()
        enforcement = start + timedelta(days=minimums.grace_period_days() + 1)

        grace = minimums.active_grace_period("docker", today=start)
        self.assertIsNotNone(grace)
        assert grace is not None
        self.assertEqual(grace["fixAvailable"], fix["available"])
        self.assertEqual(grace["graceStart"], fix[start_key])
        self.assertEqual(grace["enforcementDate"], enforcement.isoformat())
        self.assertIsNotNone(minimums.active_grace_period("docker", today=enforcement - timedelta(days=1)))
        self.assertIsNone(minimums.active_grace_period("docker", today=enforcement))

    def test_generated_policy_grades_each_published_minimum(self) -> None:
        checked = 0
        reminders = {
            minimums.GRACE_REMINDER,
            minimums.FIX_GRACE_REMINDER,
            minimums.FIX_UNCONFIRMED_REMINDER,
            minimums.MINIMUM_NOT_EFFECTIVE_REMINDER,
        }
        for name, evaluate in EVALUATORS.items():
            block = minimums.component(name)
            for label, selector, passing, failing, keywords in minimum_samples(name, block):
                with self.subTest(minimum=label, version=passing):
                    self.assertEqual(evaluate(passing, **keywords).status, "pass")
                with self.subTest(minimum=label, version=failing):
                    verdict = evaluate(failing, **keywords)
                    self.assertEqual(verdict.status, "fail")
                    record = security._verdict_record(verdict, name, selector)
                    grace = minimums.active_grace_period(name, selector)
                    self.assertEqual(record["status"], "pass" if grace else "fail")
                    if grace:
                        self.assertEqual(record["gracePeriod"], grace)
                        self.assertIn(record["gracePeriod"]["message"], reminders)
                checked += 1
        self.assertGreaterEqual(checked, len(EVALUATORS))

    def test_posture_checks_carry_no_minimum_and_are_absent_by_design(self) -> None:
        with self.assertRaises(minimums.MinimumDataError):
            minimums.component("dpuHostIsolation")
        self.assertNotIn("dpuHostIsolation", EVALUATORS)
        verdict = security.dpu_host_isolation_verdict({"scanComplete": True, "bluefield3Present": False})
        self.assertEqual(verdict.status, "not_applicable")

    def test_table_declares_the_supported_schema_and_a_parsable_stamp(self) -> None:
        self.assertEqual(minimums.load()["schemaVersion"], 2)
        self.assertIsNotNone(minimums.generated_at())
        self.assertGreater(minimums.max_age_days(), 0)
        self.assertEqual(minimums.grace_period_days(), 3)


class KernelCveSchemaTests(unittest.TestCase):
    ROW = {
        "allowUnfixed": True, "cve": "CVE-2026-1", "fixed": "6.8.0-1020.22",
        "kernelFamily": "6.8", "kernelFlavors": ["aws", "aws-64k"],
        "kernelGroup": "linuxFoo", "package": "linux-aws-6.8", "priority": "high",
        "discovered": True, "released": "2026-11-01",
        "source": {"feed": "ubuntu-security-notice", "id": "USN-1-1",
                   "url": "https://ubuntu.com/security/notices/USN-1-1.json"},
        "fixAvailability": {"feed": "ubuntu-security-notice", "id": "USN-1-1",
                            "url": "https://ubuntu.com/security/notices/USN-1-1.json",
                            "version": "6.8.0-1020.22", "bulletinReleased": "2026-11-01"},
    }

    def table(self, packages: dict) -> dict:
        return {"schemaVersion": 2, "components": {"ubuntuJammy": {"release": "jammy", "packages": packages}}}

    def test_compact_stores_a_group_once_and_expands_back(self) -> None:
        ga = {**self.ROW, "package": "linux", "fixed": "", "kernelFamily": "5.15",
              "kernelFlavors": ["generic", "generic-64k"]}
        for key in ("released", "source", "fixAvailability"):
            ga.pop(key)
        table = self.table({"linuxFoo": ga, "linuxFooAws6_8": self.ROW, "other": {"minimum": "1"}})
        stored = minimums.compact(table)
        block = stored["components"]["ubuntuJammy"]
        self.assertEqual(block["packages"], {"other": {"minimum": "1"}})
        group = block["kernelCves"]["linuxFoo"]
        self.assertEqual(group["kernels"]["linux"], {})
        self.assertEqual(group["kernels"]["linux-aws-6.8"], {
            "fixed": "6.8.0-1020.22",
            "fixAvailability": {"id": "USN-1-1", "bulletinReleased": "2026-11-01"},
        })
        self.assertEqual(minimums.expand(stored), table)

    def test_rows_that_do_not_round_trip_stay_in_packages(self) -> None:
        row = {key: value for key, value in self.ROW.items() if key != "kernelFamily"}
        stored = minimums.compact(self.table({"linuxFooAws6_8": row}))
        self.assertNotIn("kernelCves", stored["components"]["ubuntuJammy"])
        self.assertEqual(minimums.expand(stored), self.table({"linuxFooAws6_8": row}))

    def test_shipped_table_round_trips_and_stays_small(self) -> None:
        path = Path(minimums.__file__).with_name("minimum-versions.json")
        stored = json.loads(path.read_text())
        self.assertEqual(minimums.compact(minimums.expand(stored)), stored)
        self.assertLess(path.stat().st_size, 3 * 1024 * 1024)


class MinimumReaderTests(unittest.TestCase):
    def test_invalid_table_and_unknown_component_are_rejected(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            bad_schema = write_table(root, schemaVersion=1)
            bad_json = root / "bad.json"
            bad_json.write_text("{not json")
            for label, action in (
                ("schemaVersion", lambda: minimums.load(bad_schema)),
                ("missing", lambda: minimums.load(root / "absent.json")),
                ("bad-json", lambda: minimums.load(bad_json)),
                ("unknown-component", lambda: minimums.component("noSuchComponent")),
            ):
                with self.subTest(case=label), self.assertRaises(minimums.MinimumDataError):
                    action()

    def test_environment_override_selects_another_table(self) -> None:
        with TemporaryDirectory() as tmp:
            path = write_table(Path(tmp))
            with minimums_env(path):
                self.assertEqual(minimums.minimums_path(), path)
                self.assertEqual(minimums.get("components.docker.minimum"), "30.1.2")
        self.assertNotEqual(minimums.get("components.docker.minimum"), "30.1.2")

    def test_staleness_and_message_use_declared_age_limit(self) -> None:
        with TemporaryDirectory() as tmp:
            path = write_table(Path(tmp), generated="2026-07-01T00:00:00Z", maxAgeDays=10)
            stamp = datetime(2026, 7, 1, tzinfo=timezone.utc)
            self.assertFalse(minimums.is_stale(path, now=stamp + timedelta(days=10)))
            self.assertTrue(minimums.is_stale(path, now=stamp + timedelta(days=11)))
            self.assertAlmostEqual(minimums.age_days(path, now=stamp + timedelta(days=11)), 11.0, places=6)
            self.assertIsNone(minimums.staleness_message(path, now=stamp + timedelta(days=10)))
            message = minimums.staleness_message(path, now=stamp + timedelta(days=40))
            self.assertIsNotNone(message)
            self.assertIn("`cmax audit security` to fetch", message)
            self.assertIn("2026-07-01", message)

    def test_the_remedy_follows_the_installation_shape(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = write_table(root, generated="2026-07-01T00:00:00Z")
            self.assertIn("`cmax audit security` to fetch", minimums.remedy(path))
            # An unrelated parent .git directory must not select git pull.
            (root / ".git").mkdir()
            self.assertIn("`cmax audit security` to fetch", minimums.remedy(path))
            (root / "cmax" / "scripts" / "1-audit").mkdir(parents=True)
            self.assertIn("git pull", minimums.remedy(path))

    def test_metadata_reports_provenance_and_staleness(self) -> None:
        with TemporaryDirectory() as tmp:
            path = write_table(Path(tmp), generated="2026-07-01T00:00:00Z", maxAgeDays=10)
            stamp = datetime(2026, 7, 1, tzinfo=timezone.utc)
            meta = minimums.metadata(path, now=stamp + timedelta(days=11))
            self.assertEqual(meta["schemaVersion"], 2)
            self.assertEqual(meta["generated"], "2026-07-01T00:00:00Z")
            self.assertEqual(meta["maxAgeDays"], 10)
            self.assertEqual(meta["gracePeriodDays"], 3)
            self.assertEqual(meta["ageDays"], 11.0)
            self.assertTrue(meta["stale"])
            self.assertEqual(meta["sources"]["docker"], {"feed": "manual"})
            self.assertEqual(meta["fixAvailability"]["docker"]["available"], "2026-06-30T00:00:00Z")


class MinimumReaderCliTests(unittest.TestCase):
    def test_get_cli_exit_codes_and_output(self) -> None:
        with TemporaryDirectory() as tmp:
            path = write_table(Path(tmp))
            for label, target, key, rc, stdout, stderr_sub in (
                ("found", path, "components.docker.minimum", 0, "30.1.2", ""),
                ("missing-key", path, "components.docker.absent", 1, "", ""),
                ("missing-file", Path(tmp) / "absent.json", "components.docker.minimum", 2, "", "error:"),
            ):
                with self.subTest(case=label):
                    result = reader_cli("--path", str(target), "--get", key)
                    self.assertEqual(result.returncode, rc)
                    self.assertEqual(result.stdout.strip(), stdout)
                    if stderr_sub:
                        self.assertIn(stderr_sub, result.stderr)

    def test_stale_and_reminder_cli(self) -> None:
        now = datetime.now(timezone.utc)
        with TemporaryDirectory() as tmp:
            (Path(tmp) / "fresh").mkdir()
            fresh = write_table(Path(tmp) / "fresh", generated=now.strftime("%Y-%m-%dT%H:%M:%SZ"))
            old = write_table(
                Path(tmp), generated=(now - timedelta(days=60)).strftime("%Y-%m-%dT%H:%M:%SZ")
            )
            self.assertEqual(reader_cli("--path", str(fresh), "--stale").returncode, 1)
            self.assertEqual(reader_cli("--path", str(old), "--stale").returncode, 0)
            quiet = reader_cli("--path", str(fresh), "--reminder")
            self.assertEqual((quiet.returncode, quiet.stdout.strip()), (1, ""))
            loud = reader_cli("--path", str(old), "--reminder")
            self.assertEqual(loud.returncode, 0)
            self.assertIn("`cmax audit security` to fetch", loud.stdout)
