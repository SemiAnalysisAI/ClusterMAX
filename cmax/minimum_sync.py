#!/usr/bin/env python3
"""Fetch and cache the published ClusterMAX minimum version table over HTTPS."""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
import urllib.error
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

DEFAULT_URL = "https://semianalysisai.github.io/ClusterMAX/minimum-versions.json"
URL_ENV = "CLUSTERMAX_MINIMUMS_URL"
USER_AGENT = "clustermax-minimum-sync/1.0"
DEFAULT_TIMEOUT = 15
# The published table is a small JSON document. The current table is under
# 100 kB. A 4 MB limit accepts years of growth, and it stops a wrong address
# from filling the cache directory.
MAX_BYTES = 4 * 1024 * 1024
SCHEMA_VERSION = 2
CACHE_FILE = "minimum-versions.json"
STATE_FILE = "minimum-versions.http.json"
# A failed fetch with a table in use that was last refreshed more than this many
# days ago gives a warning. The publish job moves `refreshed` every day, so 7
# days is a week of missed refreshes or a week without network access.
STALE_AFTER_DAYS = 7


class MinimumSyncError(RuntimeError):
    """The published table is unreachable, unreadable, or unusable."""


@dataclass
class SyncResult:
    """The outcome of one fetch attempt."""

    ok: bool
    updated: bool
    path: Path | None
    generated: str | None
    message: str


def published_url() -> str:
    """Return the address of the published table."""
    override = os.environ.get(URL_ENV, "").strip()
    return override or DEFAULT_URL


def cache_dir() -> Path:
    """Return the user-writable cache directory for the fetched minimum table."""
    base = os.environ.get("XDG_CACHE_HOME", "").strip()
    root = Path(base).expanduser() if base else Path.home() / ".cache"
    return root / "clustermax"


def cache_path() -> Path:
    return cache_dir() / CACHE_FILE


def state_path() -> Path:
    return cache_dir() / STATE_FILE


def read_state() -> dict[str, str]:
    """Return stored HTTP validators for the current published URL, or {}."""
    try:
        data = json.loads(state_path().read_text())
    except (OSError, json.JSONDecodeError):
        return {}
    if not isinstance(data, dict) or data.get("url") != published_url():
        return {}
    return {
        key: str(value)
        for key, value in data.items()
        if key in {"etag", "lastModified"} and value
    }


def write_state(validators: dict[str, str]) -> None:
    """Store the validators next to the cached table."""
    payload = {"url": published_url(), **validators}
    try:
        state_path().write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n")
    except OSError:
        # The validators are an optimization. A failed write costs one extra
        # body transfer on the next run, and it must not fail the fetch.
        return


def parse_stamp(value: Any) -> datetime | None:
    """Return the timestamp of a `generated` value, or None."""
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def refreshed_stamp(table: Any) -> str | None:
    """Return the table's `refreshed` (or fallback `generated`) timestamp string, or None."""
    if not isinstance(table, dict):
        return None
    for key in ("refreshed", "generated"):
        if parse_stamp(table.get(key)) is not None:
            return str(table.get(key))
    return None


def table_refreshed(path: Path) -> str | None:
    """Return `refreshed_stamp()` of the table file at `path`, or None."""
    try:
        return refreshed_stamp(json.loads(path.read_text()))
    except (OSError, ValueError):
        return None


def stale_warning(
    refreshed: str | None,
    *,
    now: datetime | None = None,
    max_days: int = STALE_AFTER_DAYS,
) -> str | None:
    """Return a staleness warning after a failed fetch when `refreshed` is missing or older than `max_days`."""
    stamp = parse_stamp(refreshed)
    if stamp is None:
        return (
            "minimum fetch warning: the minimum table in use has no usable "
            "refreshed or generated time, and the fetch of the published "
            "table failed. Its minimums can be out of date."
        )
    current = now or datetime.now(timezone.utc)
    age = current - stamp
    if age <= timedelta(days=max_days):
        return None
    return (
        f"minimum fetch warning: the minimum table in use was last refreshed "
        f"{refreshed} ({age.days} days ago), which is more than {max_days} "
        f"days, and the fetch of the published table failed. Its minimums can "
        f"miss recent vendor advisories. Let this host reach "
        f"{published_url()}, or update clustermax."
    )


def validate(payload: bytes) -> dict[str, Any]:
    """Parse and validate a fetched minimum table, or raise MinimumSyncError."""
    try:
        table = json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise MinimumSyncError(f"the published table is not valid JSON: {exc}") from exc
    if not isinstance(table, dict):
        raise MinimumSyncError("the published table is not a JSON object")
    if table.get("schemaVersion") != SCHEMA_VERSION:
        raise MinimumSyncError(
            f"the published table has schema version "
            f"{table.get('schemaVersion')!r} and this clustermax reads schema "
            f"version {SCHEMA_VERSION}. Update clustermax."
        )
    components = table.get("components")
    if not isinstance(components, dict) or not components:
        raise MinimumSyncError("the published table carries no components")
    if parse_stamp(table.get("generated")) is None:
        raise MinimumSyncError(
            f"the published table has no usable generated timestamp: "
            f"{table.get('generated')!r}"
        )
    return table


def fetch(
    url: str,
    *,
    timeout: float = DEFAULT_TIMEOUT,
    validators: dict[str, str] | None = None,
) -> tuple[bytes | None, dict[str, str]]:
    """Return the response body and the new validators.

    The body is None when the server answers 304 Not Modified, which means the
    cached table is current.
    """
    if not url.lower().startswith("https://"):
        # The table decides a pass or a fail result, so the transport must
        # authenticate the server.
        raise MinimumSyncError(f"the minimum table address must use https: {url}")
    headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    stored = validators or {}
    if stored.get("etag"):
        headers["If-None-Match"] = stored["etag"]
    if stored.get("lastModified"):
        headers["If-Modified-Since"] = stored["lastModified"]
    request = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            # urllib follows a redirect across schemes, so an origin or CDN rule
            # that bounces through http:// would hand back a body no one
            # authenticated. Check the address the body actually came from.
            final = response.geturl()
            if not final.lower().startswith("https://"):
                raise MinimumSyncError(
                    f"{url} redirected to an address that is not https: {final}"
                )
            body = response.read(MAX_BYTES + 1)
            fresh = {
                key: value
                for key, value in (
                    ("etag", response.headers.get("ETag", "")),
                    ("lastModified", response.headers.get("Last-Modified", "")),
                )
                if value
            }
    except urllib.error.HTTPError as exc:
        if exc.code == 304:
            return None, stored
        raise MinimumSyncError(f"{url} answered HTTP {exc.code}") from exc
    except (urllib.error.URLError, OSError, ValueError) as exc:
        raise MinimumSyncError(f"{url} could not be read: {exc}") from exc
    if len(body) > MAX_BYTES:
        raise MinimumSyncError(
            f"{url} returned more than {MAX_BYTES} bytes, so it is not the "
            f"minimum table"
        )
    return body, fresh


def store(payload: bytes) -> Path:
    """Atomically write the fetched table to cache and return its path."""
    target = cache_path()
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            dir=target.parent, prefix=f".{CACHE_FILE}.", delete=False
        ) as handle:
            temporary = Path(handle.name)
            handle.write(payload)
        os.replace(temporary, target)
    except OSError as exc:
        raise MinimumSyncError(f"the cache directory is not writable: {exc}") from exc
    return target


def cached_table() -> tuple[Path, str] | None:
    """Return (cache_path, generated) if the cached table exists and validates, else None."""
    try:
        payload = cache_path().read_bytes()
    except OSError:
        return None
    try:
        parsed = validate(payload)
    except MinimumSyncError:
        return None
    return cache_path(), str(parsed.get("generated"))


def sync(
    *,
    url: str | None = None,
    timeout: float = DEFAULT_TIMEOUT,
    installed_generated: str | None = None,
) -> SyncResult:
    """Fetch and validate the published table into cache without raising; reject copies older than installed_generated."""
    address = url or published_url()
    try:
        body, validators = fetch(address, timeout=timeout, validators=read_state())
    except MinimumSyncError as exc:
        return SyncResult(False, False, None, None, str(exc))
    cached = cache_path()
    if body is None:
        # The server reported no change, so the response has no body. The
        # cached file still has to pass the same checks as a new body.
        try:
            table = validate(cached.read_bytes())
        except (OSError, MinimumSyncError):
            # The validators and the cached file disagree. Drop the validators
            # so that the next run fetches the complete body again.
            write_state({})
            return SyncResult(
                False,
                False,
                None,
                None,
                f"{address} reported no change, and the cached table {cached} "
                f"could not be read. The next run fetches it again.",
            )
        generated = str(table.get("generated") or "")
        return SyncResult(
            True,
            False,
            cached,
            generated or None,
            f"the published minimum table is unchanged (generated {generated}).",
        )
    try:
        table = validate(body)
    except MinimumSyncError as exc:
        return SyncResult(False, False, None, None, str(exc))
    published = parse_stamp(table.get("generated"))
    installed = parse_stamp(installed_generated)
    if installed is not None and published is not None and published < installed:
        return SyncResult(
            False,
            False,
            None,
            str(table.get("generated")),
            f"the published table was generated {table.get('generated')} and "
            f"the installed table was generated {installed_generated}, so the "
            f"published table is older. Keeping the installed table.",
        )
    try:
        path = store(body)
    except MinimumSyncError as exc:
        return SyncResult(False, False, None, None, str(exc))
    write_state(validators)
    return SyncResult(
        True,
        True,
        path,
        str(table.get("generated")),
        f"fetched the published minimum table (generated {table.get('generated')}) "
        f"to {path}.",
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Fetch the published ClusterMAX minimum version table."
    )
    parser.add_argument(
        "--url",
        default=None,
        help=f"Read the table from this address. Default: {DEFAULT_URL}",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT,
        help=f"Stop the request after this many seconds. Default: {DEFAULT_TIMEOUT}",
    )
    args = parser.parse_args(argv)
    result = sync(url=args.url, timeout=args.timeout)
    print(result.message)
    return 0 if result.ok else 1


if __name__ == "__main__":
    sys.exit(main())
