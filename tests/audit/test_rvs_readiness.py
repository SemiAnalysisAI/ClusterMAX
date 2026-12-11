"""Synthetic PCI devices and RVS responses exercise the shared worker record."""

import json
from pathlib import Path
import sys

import jsonschema
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import bashtest

AUDIT = Path(__file__).resolve().parents[2] / "cmax/scripts/1-audit"
SCRIPT = "\n".join(
    bashtest.extract_function(AUDIT / "host-check.sh", name)
    for name in ("find_rocm_binary", "amd_gpu_pci_present", "rvs_level1_result", "collect_rvs_readiness")
) + bashtest.extract_function(AUDIT / "audit-common.sh", "build_rvs_json")
PASS = """Meta package validation complete :
Total packages validated : 2
Installed packages : 2
Missing packages : 0
Version mismatch packages : 0
Packages install validation complete :
Installed packages : 3
Missing packages : 0
| metapackage-validation | RCQT | \x1b[32mPASS\x1b[0m |
| packagelist-install-validation | RCQT | PASS |"""
STUB = """
case "$*" in
    --version) echo 'RVS 1.4.0' ;;
    --help) echo "$HELP"; exit "$HELP_RC" ;;
    '-r 1') printf '%s' "$OUTPUT"; exit "$RC" ;;
    *) exit 99 ;;
esac
"""


def collect(root, output=PASS, code=0, *, vendor="0x1002", pci_class="0x120000",
            help_text="-r --run Specify the test level to run", help_code=0, setup=""):
    device = root / "sys/bus/pci/devices/0000:01:00.0"
    device.mkdir(parents=True)
    (device / "vendor").write_text(vendor + "\n")
    (device / "class").write_text(pci_class + "\n")
    run = bashtest.run_bash(
        SCRIPT + setup + """
while IFS='=' read -r key value; do printf -v "$key" '%s' "$value"; done < <(collect_rvs_readiness)
build_rvs_json
""",
        stubs={"rvs": STUB},
        env={"CLUSTERMAX_AUDIT_ROOT": str(root), "HELP": help_text, "HELP_RC": str(help_code),
             "OUTPUT": output, "RC": str(code)},
    )
    assert run.returncode == 0, run.stderr
    return json.loads(run.stdout), run.calls("rvs")


@pytest.mark.parametrize(("output", "code", "status"), [
    (PASS, 0, "pass"),
    (PASS.replace("Missing packages : 0", "Missing packages : 1\nMissing packages : 0"), 0, "fail"),
    (PASS.replace("mismatch packages : 0", "mismatch packages : 1"), 0, "fail"),
    (PASS.replace("Total packages validated : 2", "") + "\n" + PASS, 0, "inconclusive"),
    (PASS.replace("Installed packages : 3", "Installed packages : 0"), 0, "inconclusive"),
    (PASS.split("|")[0], 0, "inconclusive"),
    ('error\n' + 'x' * 17000 + '\n"quoted"\nWORKER_RVS_DIAG_R1=pass\n' + PASS, 0, "fail"),
    (PASS, 1, "fail"),
    ("rvs_level_1.conf file is missing", 255, "unsupported"),
    ("ab", 137, "timeout"),
], ids=["complete", "duplicate", "mismatch", "partial", "empty", "no-summary", "tail",
        "nonzero", "no-config", "killed"])
def test_level1(tmp_path, output, code, status):
    record, calls = collect(tmp_path, output, code, pci_class="0x030200")
    assert calls == [["--version"], ["--help"], ["-r", "1"]]
    assert record["installed"] and record["version"] == "1.4.0"
    assert (record["diagR1"], record["exitCode"]) == (status, code)
    assert record["output"] == output.rstrip("\n")[-16384:]


@pytest.mark.parametrize(("options", "status", "code"), [
    ({"vendor": "0x10de"}, "not-applicable", None),
    ({"pci_class": "0x060000"}, "not-applicable", None),
    ({"setup": "find_rocm_binary() { return 1; }"}, "missing", None),
    ({"setup": 'command() { [[ "$*" != "-v timeout" ]] && builtin command "$@"; }'}, "unsupported", None),
    ({"help_text": "-c --config"}, "unsupported", 0),
    ({"help_code": 124}, "timeout", 124),
])
def test_gate(tmp_path, options, status, code):
    record, calls = collect(tmp_path, **options)
    assert calls == ([] if code is None else [["--version"], ["--help"]])
    assert (record["diagR1"], record["exitCode"]) == (status, code)


@pytest.mark.parametrize(("facts", "expected"), [
    ({}, "untested"),
    ({"WORKER_RVS_DIAG_R1": "pass", "WORKER_RVS_DIAG_R1_OUTPUT_B64": "A"}, "inconclusive"),
])
def test_incomplete_worker_record(facts, expected):
    record = json.loads(bashtest.run_bash(SCRIPT + "build_rvs_json", env=facts).stdout)
    assert record["diagR1"] == expected and record["exitCode"] is None
    schema = json.loads((AUDIT / "audit.values.schema.json").read_text())
    jsonschema.validate(record, schema["definitions"]["rvsReadiness"])
