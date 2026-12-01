"""Monitoring collector: Prometheus scrape freshness.

An installed stack can stop scraping while every pod stays Running.
check_prometheus_freshness grades the age of the newest sample, which a
series count cannot do because it stays high after scrapes stop.
"""

from __future__ import annotations

import json
import re

from pathlib import Path

import bashtest
import pytest

COLLECTOR = Path(__file__).resolve().parents[2] / "cmax" / "scripts" / "1-audit" / "monitoring-k8s.sh"
FRESHNESS = bashtest.extract_function(COLLECTOR, "check_prometheus_freshness")
NOW = 1_800_000_000
EMPTY = json.dumps({"status": "success", "data": {"resultType": "vector", "result": []}})


def prom(ts) -> str:
    return json.dumps({"status": "success", "data": {"resultType": "vector",
                                                     "result": [{"metric": {}, "value": [NOW, str(ts)]}]}})


def run(response: str | None, fallback: str | None = None) -> tuple[dict, bashtest.BashRun]:
    """Run the check with kubectl answering the instant query and the 6h fallback query."""
    first = response or ""
    second = first if fallback is None else fallback
    kubectl = (f"case \"$1\" in get) printf prometheus-0 ;; exec) case \"$*\" in "
               f"*max_over_time*) printf '%s' '{second}' ;; *) printf '%s' '{first}' ;; esac ;; esac")
    result = bashtest.run_bash(
        f'set -u\nPROMETHEUS_NAMESPACE=monitoring\n{FRESHNESS}\ncheck_prometheus_freshness\n'
        'printf "AGE=%s\\nFRESHNESS=%s\\n" "$PROMETHEUS_SCRAPE_AGE_SECONDS" "$PROMETHEUS_FRESHNESS"',
        stubs={"kubectl": kubectl, "date": f"printf {NOW}", "print_info": "", "print_warn": "echo WARN"},
    )
    assert result.returncode == 0, result.stderr
    out = dict(line.split("=", 1) for line in result.stdout.splitlines() if "=" in line)
    return out, result


@pytest.mark.parametrize("response, age, freshness", [
    (prom(NOW - 10), "10", "fresh"),
    (prom(NOW - 300), "300", "fresh"),
    (prom(NOW - 301), "301", "delayed"),
    (prom(NOW - 3600), "3600", "delayed"),
    (prom(NOW - 3601), "3601", "stale"),
    (prom(NOW - 86400), "86400", "stale"),
    # Small clock disagreement clamps to zero; a far-future sample is unknown.
    (prom(NOW + 2), "0", "fresh"),
    (prom(NOW + 86400), "", "unknown"),
    # An unreachable server, bad JSON or no series says nothing about data age.
    (None, "", "unknown"),
    ("not json at all", "", "unknown"),
    (EMPTY, "", "unknown"),
    (prom("NaN"), "", "unknown"),
    (prom("+Inf"), "", "unknown"),
    (prom("bad"), "", "unknown"),
])
def test_freshness_grade(response, age, freshness) -> None:
    out, _ = run(response)
    assert (out["AGE"], out["FRESHNESS"]) == (age, freshness)


def test_stale_scrapes_warn() -> None:
    assert "WARN" in run(prom(NOW - 3601))[1].stdout


def test_old_scrapes_are_found_after_instant_selector_goes_empty() -> None:
    out, result = run(EMPTY, fallback=prom(NOW - 7200))
    assert (out["AGE"], out["FRESHNESS"]) == ("7200", "stale")
    # Both queries read the newest sample timestamp, never a series count.
    queries = [argv[-1] for argv in result.calls("kubectl") if argv[0] == "exec"]
    assert len(queries) == 2 and all("max(timestamp(up))" in q and "count(" not in q for q in queries)


@pytest.mark.parametrize("age, freshness", [("10", "fresh"), ("", "unknown")])
def test_freshness_reaches_the_json(age, freshness) -> None:
    block = bashtest.extract_block(COLLECTOR, "JSON_OUTPUT=$(cat <<EOF", "\nEOF\n)")
    # Every other field gets a placeholder so the document parses.
    names = set(re.findall(r"\$\{(\w+)", block)) - {"PROMETHEUS_SCRAPE_AGE_SECONDS", "PROMETHEUS_FRESHNESS"}
    env = {**dict.fromkeys(names, "0"), "PROMETHEUS_SCRAPE_AGE_SECONDS": age, "PROMETHEUS_FRESHNESS": freshness}
    result = bashtest.run_bash(block + '\nprintf "%s" "$JSON_OUTPUT"', env=env)
    assert result.returncode == 0, result.stderr
    prometheus = json.loads(result.stdout)["prometheus"]
    assert (prometheus["scrapeAgeSeconds"], prometheus["freshness"]) == (int(age) if age else None, freshness)


@pytest.mark.parametrize("freshness, production", [
    ("fresh", True), ("stale", False), ("delayed", False), ("unknown", False),
])
def test_installation_score_cannot_clear_unreadable_or_dead_scrapes(freshness, production) -> None:
    block = bashtest.extract_block(COLLECTOR, 'if [[ "$SCORE" -ge 9', "\nfi")
    result = bashtest.run_bash(
        f'SCORE=10; PROMETHEUS_FRESHNESS="{freshness}"; GREEN=; YELLOW=; RED=; NC=\n'
        + block + '\nprintf "STATUS=%s\\n" "$MONITORING_STATUS"')
    assert result.returncode == 0, result.stderr
    assert ("STATUS=production" in result.stdout) is production
