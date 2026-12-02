from __future__ import annotations

import contextlib
import io
import json
import os
import tempfile
import unittest
import urllib.error
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from cmax import cli, minimum_sync, security

_MINIMUM_ENV = "CLUSTERMAX_MINIMUM_VERSIONS"
NOW = datetime(2026, 8, 20, 7, 32, 9, tzinfo=timezone.utc)


def table(generated: datetime = NOW) -> dict:
    return {
        "schemaVersion": 2,
        "generated": generated.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "maxAgeDays": 10,
        "gracePeriodDays": 3,
        "components": {
            "docker": {
                "kind": "minimum",
                "minimum": "29.7.0",
                "source": {"feed": "docker-release-notes"},
            }
        },
    }


def body(payload: dict | str) -> bytes:
    text = payload if isinstance(payload, str) else json.dumps(payload)
    return text.encode("utf-8")


class FakeResponse:
    def __init__(
        self,
        payload: bytes,
        headers: dict[str, str] | None = None,
        url: str = minimum_sync.DEFAULT_URL,
    ) -> None:
        self._payload = payload
        self.headers = headers or {}
        self._url = url

    def read(self, amount: int | None = None) -> bytes:
        return self._payload if amount is None else self._payload[:amount]

    def geturl(self) -> str:
        return self._url

    def __enter__(self) -> "FakeResponse":
        return self

    def __exit__(self, *exc: object) -> bool:
        return False


class MinimumSyncTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.cache_home = Path(self.tmp.name) / "cache"
        patcher = mock.patch.dict(
            os.environ, {"XDG_CACHE_HOME": str(self.cache_home), _MINIMUM_ENV: ""}
        )
        patcher.start()
        self.addCleanup(patcher.stop)

    def _installed(self, data_or_dt: datetime | dict) -> Path:
        data = table(data_or_dt) if isinstance(data_or_dt, datetime) else data_or_dt
        path = Path(self.tmp.name) / "installed" / "minimum-versions.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(data))
        return path

    @contextlib.contextmanager
    def server(self, *answers: object):
        queue = list(answers)
        self.requests: list[object] = []

        def fake_urlopen(request, timeout=None):  # noqa: ANN001
            self.requests.append(request)
            answer = queue.pop(0) if queue else FakeResponse(body(table()))
            if isinstance(answer, Exception):
                raise answer
            return answer

        with mock.patch.object(minimum_sync.urllib.request, "urlopen", fake_urlopen):
            yield


class FetchTests(MinimumSyncTestCase):
    def test_a_valid_table_is_cached_and_reported_as_updated(self) -> None:
        payload = body(table())
        with self.server(FakeResponse(payload, {"ETag": '"abc"'})):
            result = minimum_sync.sync()
        self.assertTrue(result.ok)
        self.assertTrue(result.updated)
        self.assertEqual(result.path, minimum_sync.cache_path())
        self.assertEqual(result.generated, "2026-08-20T07:32:09Z")
        self.assertEqual(minimum_sync.cache_path().read_bytes(), payload)
        self.assertEqual(minimum_sync.read_state(), {"etag": '"abc"'})

    def test_the_second_run_sends_the_stored_validators(self) -> None:
        headers = {"ETag": '"abc"', "Last-Modified": "Thu, 20 Aug 2026 07:40:00 GMT"}
        with self.server(FakeResponse(body(table()), headers)):
            minimum_sync.sync()
        with self.server(urllib.error.HTTPError("u", 304, "Not Modified", {}, None)):
            result = minimum_sync.sync()
            request = self.requests[0]
        self.assertEqual(request.get_header("If-none-match"), '"abc"')
        self.assertEqual(request.get_header("If-modified-since"), "Thu, 20 Aug 2026 07:40:00 GMT")
        self.assertTrue(result.ok)
        self.assertFalse(result.updated)
        self.assertEqual(result.generated, "2026-08-20T07:32:09Z")
        self.assertIn("unchanged", result.message)

    def test_a_not_modified_response_rejects_an_unusable_cached_table(self) -> None:
        with self.server(FakeResponse(body(table()), {"ETag": '"abc"'})):
            minimum_sync.sync()
        minimum_sync.cache_path().write_text('{"generated":"2026-08-20T07:32:09Z"}\n')
        with self.server(urllib.error.HTTPError("u", 304, "Not Modified", {}, None)):
            result = minimum_sync.sync()
        self.assertFalse(result.ok)
        self.assertIsNone(result.path)
        self.assertIn("could not be read", result.message)
        self.assertIsNone(minimum_sync.cached_table())
        self.assertEqual(minimum_sync.read_state(), {})

    def test_a_changed_address_starts_a_full_fetch(self) -> None:
        with self.server(FakeResponse(body(table()), {"ETag": '"abc"'})):
            minimum_sync.sync()
        with mock.patch.dict(os.environ, {minimum_sync.URL_ENV: "https://example.test/minimums.json"}):
            self.assertEqual(minimum_sync.read_state(), {})

    def test_transport_and_policy_errors_are_refused(self) -> None:
        cases = (
            ("http-503", {}, (urllib.error.HTTPError("u", 503, "Service Unavailable", {}, None),), "HTTP 503"),
            ("unreachable", {}, (urllib.error.URLError("no outbound network"),), "could not be read"),
            ("plain-http", {minimum_sync.URL_ENV: "http://www.clustermax.ai/minimum-versions.json"}, (), "must use https"),
            ("downgrade-redirect", {}, (FakeResponse(body(table()), url="http://mirror.test/minimum-versions.json"),), "not https"),
            ("oversize", {}, (FakeResponse(b"x" * (minimum_sync.MAX_BYTES + 1)),), "bytes"),
        )
        for label, env, answers, expected in cases:
            with self.subTest(case=label):
                with mock.patch.dict(os.environ, env), self.server(*answers):
                    result = minimum_sync.sync()
                self.assertFalse(result.ok)
                self.assertIn(expected, result.message)
                self.assertFalse(minimum_sync.cache_path().exists())


class ValidationTests(MinimumSyncTestCase):
    def _reject(self, payload: dict | str) -> str:
        with self.server(FakeResponse(body(payload))):
            result = minimum_sync.sync()
        self.assertFalse(result.ok)
        self.assertFalse(minimum_sync.cache_path().exists())
        return result.message

    def test_invalid_tables_are_refused(self) -> None:
        for name, overrides, expected in (
            ("json", None, ("not valid JSON",)),
            ("schema", {"schemaVersion": 3}, ("schema version 3", "Update clustermax")),
            ("components", {"components": {}}, ("no components",)),
            ("timestamp", {"generated": "not a date"}, ("generated timestamp",)),
        ):
            with self.subTest(case=name):
                document: dict | str = "{ this is not json" if overrides is None else {**table(), **overrides}
                message = self._reject(document)
                for text in expected:
                    self.assertIn(text, message)

    def test_published_table_recency_compared_to_installed(self) -> None:
        installed = NOW.strftime("%Y-%m-%dT%H:%M:%SZ")
        with self.server(FakeResponse(body(table(NOW - timedelta(days=30))))):
            older = minimum_sync.sync(installed_generated=installed)
        self.assertFalse(older.ok)
        self.assertIn("older", older.message)
        self.assertIn("Keeping the installed table", older.message)
        self.assertFalse(minimum_sync.cache_path().exists())

        with self.server(FakeResponse(body(table(NOW + timedelta(days=1))))):
            newer = minimum_sync.sync(installed_generated=installed)
        self.assertTrue(newer.updated)


class SecurityIntegrationTests(MinimumSyncTestCase):
    def _sync(self, *answers: object) -> tuple[bool, str]:
        output = io.StringIO()
        with self.server(*answers), contextlib.redirect_stdout(output):
            changed = security.sync_minimum_table()
        return changed, output.getvalue()

    def _clear_cache(self) -> None:
        os.environ[_MINIMUM_ENV] = ""
        for path in (minimum_sync.cache_path(), minimum_sync.state_path()):
            path.unlink(missing_ok=True)

    def test_a_fetched_table_becomes_the_table_for_this_run(self) -> None:
        installed = self._installed(NOW - timedelta(days=20))
        with mock.patch.object(security, "minimum_table_path", return_value=installed):
            changed, output = self._sync(FakeResponse(body(table())))
        self.assertTrue(changed)
        self.assertEqual(os.environ[_MINIMUM_ENV], str(minimum_sync.cache_path()))
        self.assertIn("minimum fetch:", output)
        self.assertIn("minimum table in use:", output)

    def test_fetched_table_must_preserve_required_mappings(self) -> None:
        def with_containerd(generated: datetime, present: bool) -> dict:
            data = table(generated)
            if present:
                data["components"]["containerd"] = {"kind": "ladder", "ladder": {"2.2": "2.2.10"}}
            return data

        def with_groups(generated: datetime, *groups: str) -> dict:
            data = table(generated)
            data["components"]["ubuntuNoble"] = {"kind": "packages", "packages": {
                group: {
                    "cve": "CVE-2026-12345", "package": "linux", "status": "needed",
                    "fixed": "", "allowUnfixed": True, "kernelGroup": group, "discovered": True,
                }
                for group in groups
            }}
            return data

        cases = (
            (
                "containerd",
                with_containerd(NOW - timedelta(days=20), True),
                with_containerd(NOW, False),
                with_containerd(NOW, True),
                "components.containerd",
            ),
            (
                "ubuntu-kernel-group",
                with_groups(NOW - timedelta(days=20), "linuxCve2026_12345"),
                with_groups(NOW),
                with_groups(NOW, "linuxCve2026_12345", "linuxCve2026_12346"),
                "components.ubuntuNoble.packages.linuxCve2026_12345",
            ),
        )
        for label, installed_doc, missing_doc, complete_doc, missing_path in cases:
            with self.subTest(case=label):
                self._clear_cache()
                installed = self._installed(installed_doc)
                with mock.patch.object(security, "minimum_table_path", return_value=installed):
                    changed, output = self._sync(FakeResponse(body(missing_doc)))
                self.assertFalse(changed)
                self.assertIn("lacks mappings required", output)
                self.assertIn(missing_path, output)
                self.assertFalse(os.environ.get(_MINIMUM_ENV))

                os.environ.pop(_MINIMUM_ENV, None)
                with mock.patch.object(security, "minimum_table_path", return_value=installed):
                    changed, _ = self._sync(FakeResponse(body(complete_doc)))
                self.assertTrue(changed)

    def test_failed_and_older_fetches_fallback_policy(self) -> None:
        net_err = urllib.error.URLError("no outbound network")
        not_mod = urllib.error.HTTPError("u", 304, "Not Modified", {}, None)
        cases = (
            (
                "no-cache",
                None,
                NOW,
                net_err,
                False,
                "",
                ("no outbound network", "Grading against the installed table (generated", "2026-08-20"),
                (),
            ),
            (
                "newer-cache",
                NOW,
                NOW - timedelta(days=20),
                net_err,
                True,
                "cache",
                ("Grading against the last fetched table", "generated 2026-08-20"),
                (),
            ),
            (
                "older-cache-on-error",
                NOW - timedelta(days=30),
                NOW,
                net_err,
                False,
                "",
                ("Grading against the installed table (generated",),
                (),
            ),
            (
                "rejected-older-publication",
                NOW,
                NOW - timedelta(days=10),
                FakeResponse(body(table(NOW - timedelta(days=30)))),
                False,
                "",
                ("Keeping the installed table",),
                ("last fetched table",),
            ),
            (
                "older-cache-on-304",
                NOW - timedelta(days=30),
                NOW,
                not_mod,
                False,
                "",
                ("older than the installed table",),
                (),
            ),
        )
        for label, cached_dt, installed_dt, answer, exp_changed, exp_env, must_have, must_lack in cases:
            with self.subTest(case=label):
                self._clear_cache()
                if cached_dt is not None:
                    with self.server(FakeResponse(body(table(cached_dt)))):
                        minimum_sync.sync()
                installed = self._installed(installed_dt)
                with mock.patch.object(security, "minimum_table_path", return_value=installed):
                    changed, output = self._sync(answer)
                self.assertEqual(changed, exp_changed)
                expected_path = str(minimum_sync.cache_path()) if exp_env == "cache" else exp_env
                self.assertEqual(os.environ.get(_MINIMUM_ENV, ""), expected_path)
                for text in must_have:
                    self.assertIn(text, output)
                for text in must_lack:
                    self.assertNotIn(text, output)

    def test_an_explicit_table_path_is_not_replaced(self) -> None:
        pinned = self._installed(NOW - timedelta(days=40))
        with mock.patch.dict(os.environ, {_MINIMUM_ENV: str(pinned)}):
            changed, output = self._sync(FakeResponse(body(table())))
            self.assertEqual(os.environ[_MINIMUM_ENV], str(pinned))
        self.assertFalse(changed)
        self.assertIn("pins the minimum table", output)


class StalenessTests(MinimumSyncTestCase):
    def _sync(self, now: datetime, *answers: object) -> tuple[bool, str]:
        output = io.StringIO()
        real = minimum_sync.stale_warning

        def at_now(refreshed, **kwargs):  # noqa: ANN001, ANN003
            return real(refreshed, now=now, **kwargs)

        with (
            self.server(*answers),
            mock.patch.object(minimum_sync, "stale_warning", at_now),
            contextlib.redirect_stdout(output),
        ):
            changed = security.sync_minimum_table()
        return changed, output.getvalue()

    def test_refreshed_stamp_and_seven_day_warning_threshold(self) -> None:
        data = {**table(NOW - timedelta(days=30)), "refreshed": "2026-08-19T07:00:00Z"}
        self.assertEqual(minimum_sync.refreshed_stamp(data), "2026-08-19T07:00:00Z")
        self.assertEqual(minimum_sync.refreshed_stamp(table(NOW)), "2026-08-20T07:32:09Z")

        stamp = "2026-08-20T07:32:09Z"
        self.assertIsNone(minimum_sync.stale_warning(stamp, now=NOW + timedelta(days=7)))
        warning = minimum_sync.stale_warning(stamp, now=NOW + timedelta(days=8))
        self.assertIsNotNone(warning)
        self.assertIn("8 days ago", warning)
        self.assertIsNotNone(minimum_sync.stale_warning(None, now=NOW))

    def test_sync_staleness_warning_outcomes(self) -> None:
        net_err = urllib.error.URLError("no outbound network")
        cases = (
            (
                "stale-installed",
                NOW - timedelta(days=9),
                NOW,
                net_err,
                ("Grading against the installed table", "last refreshed 2026-08-11T07:32:09Z (9 days ago)"),
                (),
            ),
            ("fresh-installed", NOW - timedelta(days=2), NOW, net_err, (), ("last refreshed",)),
            (
                "successful-fetch",
                NOW - timedelta(days=30),
                NOW + timedelta(days=30),
                FakeResponse(body(table(NOW))),
                ("minimum table in use:",),
                ("last refreshed",),
            ),
            (
                "rejected-older",
                NOW - timedelta(days=10),
                NOW,
                FakeResponse(body(table(NOW - timedelta(days=30)))),
                ("Keeping the installed table",),
                ("last refreshed",),
            ),
        )
        for label, installed_dt, now, answer, must_have, must_lack in cases:
            with self.subTest(case=label):
                os.environ[_MINIMUM_ENV] = ""
                installed = self._installed(installed_dt)
                with mock.patch.object(security, "minimum_table_path", return_value=installed):
                    _, output = self._sync(now, answer)
                for text in must_have:
                    self.assertIn(text, output)
                for text in must_lack:
                    self.assertNotIn(text, output)

    def test_the_cached_refreshed_stamp_decides_and_not_generated(self) -> None:
        published = {**table(NOW - timedelta(days=20)), "refreshed": "2026-08-19T07:30:00Z"}
        with self.server(FakeResponse(body(published))):
            minimum_sync.sync()
        installed = self._installed(NOW - timedelta(days=30))
        with mock.patch.object(security, "minimum_table_path", return_value=installed):
            changed, output = self._sync(NOW, urllib.error.URLError("no outbound network"))
        self.assertTrue(changed)
        self.assertIn("Grading against the last fetched table", output)
        self.assertNotIn("last refreshed", output)

        os.environ[_MINIMUM_ENV] = ""
        with mock.patch.object(security, "minimum_table_path", return_value=installed):
            _, output = self._sync(
                NOW + timedelta(days=10), urllib.error.URLError("no outbound network")
            )
        self.assertIn("last refreshed 2026-08-19T07:30:00Z", output)


class CommandLineTests(MinimumSyncTestCase):
    def _fetch_calls(self, argv: list[str]) -> int:
        target = security.SecurityTarget("standalone", "vm", True)
        with (
            mock.patch.object(security, "detect_target", return_value=target),
            mock.patch("cmax.audit_runner.run", return_value=0),
            mock.patch.object(security, "sync_minimum_table") as fetch,
            contextlib.redirect_stdout(io.StringIO()),
        ):
            self.assertEqual(cli.main(argv), 0)
        return fetch.call_count

    def test_cli_fetch_scopes_and_opt_out(self) -> None:
        for argv, expected in (
            (["audit", "--vm"], 1),
            (["audit", "security", "--vm"], 1),
            (["audit", "versions", "--vm"], 1),
            (["audit", "--vm", "--no-fetch-minimums"], 0),
            (["audit", "--no-fetch-minimums", "security", "--vm"], 0),
            (["audit", "security", "--vm", "--no-fetch-minimums"], 0),
            (["audit", "versions", "--vm", "--no-fetch-minimums"], 0),
            (["audit", "--vm", "--show"], 0),
        ):
            with self.subTest(argv=argv):
                self.assertEqual(self._fetch_calls(argv), expected)

    def test_the_default_fetch_runs_before_the_audit(self) -> None:
        order: list[str] = []
        target = security.SecurityTarget("standalone", "vm", True)
        with (
            mock.patch.object(security, "detect_target", return_value=target),
            mock.patch("cmax.audit_runner.run", side_effect=lambda *a, **kw: order.append("audit") or 0),
            mock.patch.object(
                security, "sync_minimum_table", side_effect=lambda **kw: order.append("fetch") or True
            ),
        ):
            self.assertEqual(cli.main(["audit", "security", "--vm"]), 0)
        self.assertEqual(order, ["fetch", "audit"])

    def test_module_cli_outcomes(self) -> None:
        out = io.StringIO()
        with self.server(FakeResponse(body(table()))), contextlib.redirect_stdout(out):
            self.assertEqual(minimum_sync.main([]), 0)
        self.assertIn("fetched the published minimum table", out.getvalue())

        with self.server(urllib.error.URLError("no outbound network")), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(minimum_sync.main([]), 1)
