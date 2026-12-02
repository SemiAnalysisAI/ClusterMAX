from __future__ import annotations

import unittest
from pathlib import Path

import pytest

import bashtest
from cmax import audit_report, runtime_paths


WORKLOAD = Path(__file__).resolve().parents[2] / "cmax/scripts/1-audit"
HOST_CHECK = WORKLOAD / "host-check.sh"
SLURM = WORKLOAD / "cluster-audit-slurm.sh"
STANDALONE = WORKLOAD / "cluster-audit-standalone.sh"
RUNTIME_ROOT = runtime_paths.package_runtime_root()
merge_audit = bashtest.load_python_script(WORKLOAD / "merge_audit.py", "merge_audit_worker_inventory")
audit_findings = bashtest.load_python_script(WORKLOAD / "audit_findings.py", "audit_findings_worker_inventory")
PASS, WARNING, FAIL, SKIPPED = audit_report.PASS, audit_report.WARNING, audit_report.FAIL, audit_report.SKIPPED
PRINT_STUBS = dict.fromkeys(
    ("print_section", "print_info", "print_detail", "print_warn"), ""
)


CUDA_REPORT = (
    '\nprintf "%s|%s|%s\\n" "$CUDA_HOME_VAL" '
    '"$CUDA_HOME_SOURCE" "$CUDA_HOME_EXISTS"\n'
)


WORKER_CUDA_SCRIPT = (
    bashtest.extract_function(HOST_CHECK, "collect_worker_cuda_home")
    + "\ncollect_worker_cuda_home"
)


SLURM_CUDA_SCRIPT = bashtest.extract_block(
    SLURM, 'CUDA_HOME_VAL="none"', "# NVIDIA HPC SDK"
) + CUDA_REPORT


STANDALONE_CUDA_SCRIPT = bashtest.extract_block(
    STANDALONE, 'CUDA_HOME_VAL="${CUDA_HOME:-}"', "# NVIDIA HPC SDK"
) + CUDA_REPORT


@pytest.mark.parametrize(
    ("use_environment", "expected_source"),
    [(True, "environment"), (False, "canonical-path")],
    ids=("environment", "canonical-path"),
)
def test_worker_cuda_home_selection(
    tmp_path: Path, use_environment: bool, expected_source: str
) -> None:
    canonical = tmp_path / "cuda-canonical"
    canonical.mkdir()
    environment = tmp_path / "cuda-env"
    if use_environment:
        environment.mkdir()
    expected_path = environment if use_environment else canonical
    run = bashtest.run_bash(
        WORKER_CUDA_SCRIPT,
        env={
            "CUDA_HOME": str(environment) if use_environment else "",
            "CLUSTERMAX_CUDA_CANONICAL_DIR": str(canonical),
        },
    )

    assert run.returncode == 0, run.stderr
    assert run.stdout.splitlines() == [
        f"WORKER_CUDA_HOME={expected_path}",
        f"WORKER_CUDA_HOME_SOURCE={expected_source}",
        "WORKER_CUDA_HOME_EXISTS=true",
    ]


def test_slurm_collector_does_not_use_the_controller_cuda_home() -> None:
    setup = (
        "WORKER_CHECK_OK=true; WORKER_CUDA_HOME=/worker/cuda; "
        "WORKER_CUDA_HOME_SOURCE=environment; WORKER_CUDA_HOME_EXISTS=true; "
        "WORKER_HOSTNAME=gpu-1; CUDA_HOME=/controller/cuda\n"
    )
    run = bashtest.run_bash(
        setup + SLURM_CUDA_SCRIPT,
        stubs=PRINT_STUBS,
    )

    assert run.returncode == 0, run.stderr
    assert run.stdout.strip() == "/worker/cuda|environment|true"


@pytest.mark.parametrize("exists", [True, False], ids=("exists", "missing"))
def test_standalone_cuda_home(tmp_path: Path, exists: bool) -> None:
    cuda_home = tmp_path / "cuda"
    if exists:
        cuda_home.mkdir()
    run = bashtest.run_bash(
        STANDALONE_CUDA_SCRIPT,
        env={
            "CUDA_HOME": str(cuda_home) if exists else "",
            "CLUSTERMAX_CUDA_CANONICAL_DIR": str(cuda_home),
        },
        stubs=PRINT_STUBS,
    )

    assert run.returncode == 0, run.stderr
    expected = f"{cuda_home}|environment|true" if exists else "none|not-found|false"
    assert run.stdout.strip() == expected


SLURM_GEO_SCRIPT = (
    bashtest.extract_block(
        SLURM,
        "# Geolocation must describe the compute node's egress path.",
        "# Build worker drive config JSON from parsed check variables.",
    )
    + '\nprintf "%s|%s|%s|%s\\n" "$GEO_IP" "$GEO_CITY" '
    '"$GEO_REGION" "$GEO_CHECK_SCOPE"\n'
)


def test_host_check_collects_geolocation_from_the_worker() -> None:
    function = bashtest.extract_function(HOST_CHECK, "collect_worker_geolocation")
    response = (
        "printf '%s\\n' "
        "'{\"ip\":\"203.0.113.8\",\"city\":\"Reno\",\"region\":\"Nevada\","
        "\"country\":\"US\",\"org\":\"AS64500 Example\",\"loc\":\"39.5,-119.8\"}'"
    )
    run = bashtest.run_bash(
        function + "\ncollect_worker_geolocation",
        stubs={"curl": response},
    )

    assert run.returncode == 0, run.stderr
    assert run.stdout.splitlines() == [
        "WORKER_GEO_CHECK_STATUS=success",
        "WORKER_GEO_IP=203.0.113.8",
        "WORKER_GEO_CITY=Reno",
        "WORKER_GEO_REGION=Nevada",
        "WORKER_GEO_COUNTRY=US",
        "WORKER_GEO_ORG=AS64500 Example",
        "WORKER_GEO_LOC=39.5,-119.8",
    ]
    assert run.calls("curl") == [["-sf", "--max-time", "10", "https://ipinfo.io/json"]]


def test_null_geolocation_fields_are_blank():
    function = bashtest.extract_function(HOST_CHECK, "collect_worker_geolocation")
    run = bashtest.run_bash(
        function + "\ncollect_worker_geolocation",
        stubs={"curl": """printf '%s' '{"ip":"203.0.113.8","city":null,"region":null,"org":null,"loc":null}'"""},
    )
    assert run.returncode == 0, run.stderr
    assert "None" not in run.stdout
    assert "WORKER_GEO_CITY=\n" in run.stdout


@pytest.mark.parametrize(
    ("worker_ok", "status", "geo", "expected"),
    [
        ("true", "success", ("203.0.113.9", "Chicago", "Illinois"), "203.0.113.9|Chicago|Illinois|worker"),
        ("false", "unavailable", ("", "", ""), "|||unverified"),
    ],
    ids=("worker-result", "no-controller-fallback"),
)
def test_slurm_geolocation_scope(
    worker_ok: str, status: str, geo: tuple[str, str, str], expected: str
) -> None:
    ip, city, region = geo
    setup = (
        f"WORKER_CHECK_OK={worker_ok}\nWORKER_GEO_CHECK_STATUS={status}\n"
        f"WORKER_GEO_IP={ip}\nWORKER_GEO_CITY={city}\nWORKER_GEO_REGION={region}\n"
        "WORKER_HOSTNAME=gpu-1\nGEO_CHECK_SCOPE=unverified\n"
    )
    run = bashtest.run_bash(
        setup + SLURM_GEO_SCRIPT,
        stubs={"curl": "printf '{\"ip\":\"198.51.100.1\"}'", **PRINT_STUBS},
    )

    assert run.returncode == 0, run.stderr
    assert run.stdout.strip() == expected
    assert run.calls("curl") == []


@pytest.mark.parametrize("running", [True, False], ids=["present", "absent"])
def test_worker_slurmd_detection(running: bool) -> None:
    block = bashtest.extract_block(
        HOST_CHECK, "# --- Slurm worker daemon ---",
        'echo "WORKER_SLURMD_RUNNING=${WORKER_SLURMD_RUNNING}"',
    )
    run = bashtest.run_bash(block, stubs={"pgrep": f"exit {0 if running else 1}"})
    assert run.returncode == 0, run.stderr
    assert run.stdout.strip() == f"WORKER_SLURMD_RUNNING={str(running).lower()}"
    assert run.calls("pgrep") == [["-x", "slurmd"]]


@pytest.mark.parametrize("visible", ["true", "false"], ids=["visible-process", "hidden-process"])
def test_worker_step_proves_slurmd_without_controller_fallback(visible: str) -> None:
    block = bashtest.extract_block(
        SLURM, "# The compute node is the only valid vantage point for slurmd.",
        "# Geolocation must describe the compute node's egress path.",
    )
    run = bashtest.run_bash(
        "WORKER_CHECK_OK=true; WORKER_HOSTNAME=gpu-1\n"
        f"WORKER_SLURMD_RUNNING={visible}; SLURMD_RUNNING=false; SLURMD_CHECK_SCOPE=unverified\n"
        + block + '\nprintf "%s %s\\n" "$SLURMD_RUNNING" "$SLURMD_CHECK_SCOPE"',
        stubs=PRINT_STUBS,
    )
    assert run.returncode == 0, run.stderr
    assert run.stdout.strip() == "true worker"
    assert run.calls("print_warn") == []


NHC_SCRIPT = (
    bashtest.extract_block(
        SLURM,
        "# NHC (Node Health Check)",
        "# Monitoring stack detection",
    )
    + '\nprintf "%s|%s|%s|%s\\n" "$NHC_INSTALLED" "$NHC_PATH" '
    '"$NHC_CONF_LINES" "$NHC_CHECK_SCOPE"\n'
)


STUBS = dict.fromkeys(("print_section", "print_info", "print_detail", "nhc"), "")


@pytest.mark.parametrize(
    ("worker_ok", "installed", "path", "checks", "host", "expected"),
    [
        ("true", "false", "none", 0, "gpu-1", "false|none|0|worker"),
        ("true", "true", "/usr/sbin/nhc", 12, "gpu-2", "true|/usr/sbin/nhc|12|worker"),
        ("false", "false", "none", 0, "none", "|head-fallback"),
    ],
    ids=("worker-absent", "worker-configured", "head-fallback"),
)
def test_nhc_scope(worker_ok: str, installed: str, path: str, checks: int, host: str, expected: str) -> None:
    setup = (
        f"WORKER_CHECK_OK={worker_ok}\nWORKER_NHC_INSTALLED={installed}\n"
        f"WORKER_NHC_PATH={path}\nWORKER_NHC_CONF_CHECKS={checks}\nWORKER_HOSTNAME={host}\n"
    )
    run = bashtest.run_bash(setup + NHC_SCRIPT, stubs=STUBS)

    assert run.returncode == 0, run.stderr
    assert run.stdout.strip().endswith(expected)


def facts(run: bashtest.BashRun) -> dict[str, str]:
    assert run.returncode == 0, run.stderr
    return dict(line.split("=", 1) for line in run.stdout.splitlines() if "=" in line)


def graded(key: str, audit_data: dict, cluster: dict | None = None):
    values = {"audit_data": audit_data, **({"cluster": cluster} if cluster else {})}
    found = [f for f in audit_findings.detect_findings(values) if f.key == key]
    row = next((c for c in audit_report.evaluate(values, RUNTIME_ROOT) if c.key == key), None)
    return found, row


DRIVER, GOVERNOR, THERMALS = "gpus.driverVersion", "computeNodeCpu.governors", "gpus.thermals.status"
SLURM_CLUSTER = {"orchestrator": "slurm"}


def driver(version: str, pci: str | None = "8", worker: bool = True) -> dict:
    gpus = {"driverVersion": version, **({"pciDeviceCount": pci} if pci is not None else {})}
    return {"gpus": gpus, "software": {"workerCheckOk": worker}}


def thermals(model: str, temp, power, amd: bool = False, **extra) -> dict:
    t = {k: v for k, v in (("idleTempMax", temp), ("idlePowerMax", power)) if v is not None}
    audit = {"gpus": {"model": model, "amd": {"present": amd}, "thermals": {**t, **extra}}}
    merge_audit.grade_idle_thermals(audit)
    return audit


class WorkerGradingTests(unittest.TestCase):
    def test_grading(self) -> None:
        cases = [
            (DRIVER, driver("570.133.20"), None, 0, PASS),
            (DRIVER, driver("6.10.5"), None, 0, PASS),
            (DRIVER, driver("unknown"), None, 1, FAIL),
            # nvidia-smi error text on stdout is not a driver version.
            (DRIVER, driver("NVIDIA-SMI has failed because it couldn't communicate"), None, None, FAIL),
            (DRIVER, driver("unknown", pci="0"), None, None, SKIPPED),
            (DRIVER, driver("unknown", pci=None), None, 0, SKIPPED),
            (DRIVER, driver("unknown", pci="unknown"), None, 0, SKIPPED),
            (DRIVER, driver("unknown", worker=False), None, 0, SKIPPED),
            (GOVERNOR, {"computeNodeCpu": {"governors": "performance"}}, SLURM_CLUSTER, 0, PASS),
            (GOVERNOR, {"computeNodeCpu": {"governors": "powersave"}}, SLURM_CLUSTER, 1, WARNING),
            (GOVERNOR, {"computeNodeCpu": {"governors": "unknown"}}, SLURM_CLUSTER, 0, WARNING),
            (GOVERNOR, {}, None, 0, None),
            # Only warn and fail grades raise a finding.
            (THERMALS, thermals("NVIDIA-H100", "32", "75"), None, 0, PASS),
            (THERMALS, thermals("NVIDIA-H100", "38", "120"), None, 1, WARNING),
            (THERMALS, thermals("NVIDIA-H100", "38", "400"), None, 1, FAIL),
            (THERMALS, thermals("NVIDIA-H100", "unknown", "unknown"), None, 0, WARNING),
            (THERMALS, thermals("NVIDIA-H100", None, None), None, 0, WARNING),
        ]
        for key, audit_data, cluster, n_findings, status in cases:
            with self.subTest(key=key, audit_data=audit_data):
                found, row = graded(key, audit_data, cluster)
                if n_findings is not None:
                    self.assertEqual(len(found), n_findings)
                self.assertEqual(row and row.status, status)
                if key == DRIVER and status == PASS:
                    self.assertEqual(row.observed, audit_data["gpus"]["driverVersion"])

    def test_powersave_finding_shows_governors_and_power_limit(self) -> None:
        for governors in ("powersave", "performance,powersave"):
            cpu = {"computeNodeCpu": {"governors": governors, "packagePowerLimitW": "300"}}
            (finding,), _ = graded(GOVERNOR, cpu, SLURM_CLUSTER)
            self.assertIn(governors, finding.detected)
            self.assertIn("300 W", finding.detected)

    def test_idle_thermal_envelopes(self) -> None:
        cases = [
            ("NVIDIA-H100-80GB-HBM3", "32", "75", False, "pass"),
            ("NVIDIA-H100-80GB-HBM3", "38", "120", False, "warn"),
            ("NVIDIA-H100-80GB-HBM3", "38", "176.96", False, "fail"),
            ("NVIDIA-H200", "65", "80", False, "fail"),
            # Blackwell SXM is not graded on the Hopper envelope.
            ("NVIDIA-B200", "35", "140", False, "pass"),
            ("NVIDIA-B300-SXM6-AC", "40", "220", False, "warn"),
            ("NVIDIA-B200", "40", "400", False, "fail"),
            ("NVIDIA GB300", 38, 176.96, False, "pass"),
            ("NVIDIA-GB200", "40", "300", False, "warn"),
            ("NVIDIA GB300", 45, 620, False, "fail"),
            ("AMD-Instinct-MI355X", "57", "250", True, "pass"),
            ("AMD-Instinct-MI300X", "70", "250", True, "warn"),
            ("AMD-Instinct-MI300X", "85", "250", True, "fail"),
            ("NVIDIA-H100", "unknown", "unknown", False, "unknown"),
            ("NVIDIA-H100", None, None, False, "unknown"),
            ("NVIDIA-H100", None, "60", False, "pass"),
        ]
        for model, temp, power, amd, status in cases:
            with self.subTest(model=model, temp=temp, power=power):
                self.assertEqual(thermals(model, temp, power, amd)["gpus"]["thermals"]["status"], status)
        busy = thermals("NVIDIA-H100-80GB-HBM3", "63", "693", busyCount="8")
        self.assertEqual(busy["gpus"]["thermals"]["status"], "unknown")
        self.assertIn("35C / 140W", thermals("NVIDIA-B200", "35", "140")["gpus"]["thermals"]["message"])


GPU_BLOCK = bashtest.extract_block(HOST_CHECK, "# --- GPU ---", 'echo "WORKER_GPU_COUNT=0"') + "\nfi\n"


def gpu_facts(tmp_path: Path, devices: dict[str, tuple[str, str]], module: str = "", smi: str | None = None) -> dict:
    pci = tmp_path / "sys" / "bus" / "pci" / "devices"
    pci.mkdir(parents=True)
    for name, (vendor, cls) in devices.items():
        (pci / name).mkdir()
        (pci / name / "vendor").write_text(vendor + "\n")
        (pci / name / "class").write_text(cls + "\n")
    if module:
        (tmp_path / "proc" / "driver" / "nvidia").mkdir(parents=True)
        (tmp_path / "proc" / "driver" / "nvidia" / "version").write_text(
            f"NVRM version: NVIDIA UNIX Open Kernel Module for x86_64  {module}  Release Build  (dvs-builder@U16)\n")
    stubs = {"nvidia-smi": smi} if smi is not None else {}
    return facts(bashtest.run_bash(GPU_BLOCK, stubs=stubs, env={"CLUSTERMAX_AUDIT_ROOT": str(tmp_path)}))


def test_gpu_count_includes_gpu_pci_functions_only(tmp_path: Path) -> None:
    found = gpu_facts(tmp_path, {
        "0000:18:00.0": ("0x10de", "0x030200"),  # H100
        "0000:2a:00.0": ("0x1002", "0x120000"),  # AMD accelerator
        "0000:07:00.0": ("0x10de", "0x068000"),  # NVSwitch bridge
        "0000:03:00.0": ("0x1a03", "0x030000"),  # BMC VGA
    })
    assert (found["WORKER_GPU_PCI_COUNT"], found["WORKER_DRIVER_VERSION"]) == ("2", "unknown")


@pytest.mark.parametrize("module, smi, version", [
    # An nvidia-smi error falls back to the loaded module.
    ("570.133.20", "echo \"NVIDIA-SMI has failed because it couldn't communicate\"; exit 9", "570.133.20"),
    ("", "echo 580.95.05", "580.95.05"),
])
def test_driver_version_collection(tmp_path: Path, module: str, smi: str, version: str) -> None:
    assert gpu_facts(tmp_path, {}, module, smi)["WORKER_DRIVER_VERSION"] == version


_KERNEL_GUARD = 'if [[ "$WORKER_GUEST_KERNEL_RUNNING" != unknown \\\n'
KERNEL_BLOCK = bashtest.extract_block(
    HOST_CHECK, "if command -v dpkg-query >/dev/null 2>&1; then\n    WORKER_GUEST_KERNEL_NEWEST_INSTALLED=$(", "\nfi\n")
# extract_block runs to the end of the guard line after the closing fi; drop it.
assert KERNEL_BLOCK.endswith(_KERNEL_GUARD), KERNEL_BLOCK
KERNEL_BLOCK = KERNEL_BLOCK[: -len(_KERNEL_GUARD)]


@pytest.mark.parametrize("rows, newest", [
    # A held vendor kernel counts as installed.
    ("hi linux-image-6.17.0-1021-nvidia-64k\nun linux-image-generic", "6.17.0-1021-nvidia-64k"),
    # Uninstalled packages and other flavors do not.
    ("un linux-image-6.17.0-1021-nvidia-64k\nii linux-image-6.8.0-147-generic", "unknown"),
])
def test_guest_kernel_inventory(rows: str, newest: str) -> None:
    run = bashtest.run_bash(
        KERNEL_BLOCK + 'printf "%s\\n" "$WORKER_GUEST_KERNEL_NEWEST_INSTALLED"',
        stubs={"dpkg-query": f"printf '{rows}'"}, env={"WORKER_GUEST_KERNEL_FLAVOR": "nvidia-64k"},
    )
    assert run.returncode == 0, run.stderr
    assert run.stdout.strip() == newest


DCGM_PROBE = bashtest.extract_block(HOST_CHECK, "# Read-only DCGM health-watches probe", "timeout 60 dcgmi diag -r 1")


GROUP_TABLE = """+-------------------+----------------------------------------------------------+
| GROUPS                                                                       |
| 3 groups found.                                                              |
+===================+==========================================================+
| Groups            |                                                          |
| -> 0              |                                                          |
|    -> Group ID    | 0                                                        |
|    -> Group Name  | DCGM_ALL_SUPPORTED_GPUS                                  |
|    -> Entities    | GPU 0, GPU 1, GPU 2, GPU 3, GPU 4, GPU 5, GPU 6, GPU 7   |
| -> 1              |                                                          |
|    -> Group ID    | 1                                                        |
|    -> Group Name  | DCGM_ALL_SUPPORTED_NVSWITCHES                            |
|    -> Entities    | None                                                     |
| -> 2              |                                                          |
|    -> Group ID    | 2                                                        |
|    -> Group Name  | dcgm_health                                              |
|    -> Entities    | GPU 0, GPU 1, GPU 2, GPU 3,                              |
|                   | GPU 4, GPU 5, GPU 6, GPU 7                               |
+-------------------+----------------------------------------------------------+
"""


def dcgmi_stub(on: dict[str, str], group_rc: int = 0) -> str:
    """dcgmi stub: `group -l` prints GROUP_TABLE, `health -g N -f` prints on[N] or exits 1."""
    cases = "".join(f'{g}) printf "%s\\n" "| PCIe | {w} |" "| IMEX | Off |" ;; ' for g, w in on.items())
    return (f'[[ "$1" == group ]] && {{ printf "%s" "$GROUPS_OUT"; exit {group_rc}; }}\n'
            f'[[ "$1" == health ]] && {{ case "$3" in {cases}*) exit 1 ;; esac; exit 0; }}; exit 0')


@pytest.mark.parametrize("on, group_rc, ok, query, groups, gpus", [
    ({"0": "On"}, 0, "true", "active-watches", "0", "8/8"),
    ({"0": "Off", "2": "On"}, 0, "true", "active-watches", "2", "8/8"),
    ({"0": "Off", "2": "Off"}, 0, "false", "no-watches", "", "0/8"),
    ({"0": "Off", "1": "On"}, 0, "false", "no-watches", "", "0/8"),
    ({}, 0, "false", "failed", "", ""),
    ({"0": "On"}, 1, "false", "failed", "", ""),
])
def test_dcgm_health_probe_reads_every_gpu_group(on, group_rc, ok, query, groups, gpus) -> None:
    # Setting watches (dcgmi health -s) can make a site health checker drain the node.
    script = bashtest.extract_block(HOST_CHECK, "dcgm_watch_state() {", "\n}") + DCGM_PROBE
    run = bashtest.run_bash(script, stubs={"dcgmi": dcgmi_stub(on, group_rc)}, env={"GROUPS_OUT": GROUP_TABLE})
    found = facts(run)
    assert (found["WORKER_DCGM_HEALTH_OK"], found["WORKER_DCGM_HEALTH_QUERY"]) == (ok, query)
    assert (found["WORKER_DCGM_HEALTH_GROUPS"], found["WORKER_DCGM_HEALTH_GPUS"]) == (groups, gpus)
    assert not any({"-s", "--set", "--clear"} & set(argv) for argv in run.calls("dcgmi"))


def test_dcgm_health_probe_needs_every_gpu_watched() -> None:
    half = GROUP_TABLE.replace("|    -> Entities    | GPU 0, GPU 1, GPU 2, GPU 3,  ", "|    -> Entities    | GPU 0, GPU 1, GPU 2, GPU 3   ")
    half = half.replace("|                   | GPU 4, GPU 5, GPU 6, GPU 7                               |\n", "")
    script = bashtest.extract_block(HOST_CHECK, "dcgm_watch_state() {", "\n}") + DCGM_PROBE
    run = bashtest.run_bash(script, stubs={"dcgmi": dcgmi_stub({"0": "Off", "2": "On"})}, env={"GROUPS_OUT": half})
    found = facts(run)
    assert (found["WORKER_DCGM_HEALTH_QUERY"], found["WORKER_DCGM_HEALTH_GPUS"]) == ("no-watches", "4/8")


@pytest.mark.parametrize("collector", ["cluster-audit-slurm.sh", "cluster-audit-standalone.sh"])
def test_collectors_distinguish_dcgm_watch_states(collector: str) -> None:
    block = bashtest.extract_block(
        WORKLOAD / collector, 'if [[ "$WORKER_DCGM_HEALTH_OK" == "true" ]]; then', 'case "$DCGM_DIAG_R1" in')
    for ok, query, printer, word in (
        ("true", "active-watches", "print_info", "Active"),
        ("false", "failed", "print_warn", "Could not read"),
        ("false", "no-watches", "print_warn", "Not enabled"),
    ):
        run = bashtest.run_bash(
            f"WORKER_DCGM_HEALTH_OK={ok}\nWORKER_DCGM_HEALTH_QUERY={query}\nDCGM_HEALTH_WATCHES_ENABLED=false\n"
            f"DCGM_DIAG_R1=pass\nDCGM_DIAG_R2=skipped\nset +e\n{block}\nesac\n", stubs=PRINT_STUBS)
        assert run.returncode == 0, run.stderr
        (message,), = run.calls(printer)
        assert word in message, (collector, query)


WORKER_NVCC_SCRIPT = bashtest.extract_block(
    HOST_CHECK, 'NVCC_P=$(which nvcc', 'echo "WORKER_NVCC_VERSION=not-found"'
) + "fi\n"


@pytest.mark.parametrize(
    ("banner", "expected"),
    [
        ("Cuda compilation tools, release 13.4, V13.4.92", "13.4.92"),
        ("Cuda compilation tools, release 12.8", "12.8"),
    ],
    ids=("build-version", "release-only"),
)
def test_worker_nvcc_version_reads_the_build_version(banner: str, expected: str) -> None:
    run = bashtest.run_bash(
        WORKER_NVCC_SCRIPT,
        stubs={"nvcc": f"printf '%s\\n' 'nvcc: NVIDIA (R) Cuda compiler driver' '{banner}'"},
    )

    assert run.returncode == 0, run.stderr
    assert f"WORKER_NVCC_VERSION={expected}" in run.stdout.splitlines()
