"""CPU, memory, and device-assignment inventory."""

from __future__ import annotations

import shlex
import tempfile
from pathlib import Path
import pytest

import bashtest

WORKLOAD = Path(__file__).resolve().parents[2] / "cmax" / "scripts" / "1-audit"
CPU_FUNC = bashtest.extract_function(WORKLOAD / "host-check.sh", "collect_cpu_inventory")
MERGE_AUDIT = bashtest.load_python_script(WORKLOAD / "merge_audit.py", "merge_audit_cpu_under_test")

X86_CPUINFO = "\n".join(
    line
    for cpu in range(8)
    for line in (
        f"processor\t: {cpu}",
        "model name\t: INTEL(R) XEON(R) PLATINUM 8570",
        f"physical id\t: {cpu // 4}",
        "",
    )
)

ARM_CPUINFO = "\n".join(
    line
    for cpu in range(4)
    for line in (
        f"processor\t: {cpu}",
        "BogoMIPS\t: 2000.00",
        "CPU implementer\t: 0x41",
        "",
    )
)

X86_LSCPU = (
    "Architecture:        x86_64\n"
    "Model name:          SHOULD NOT WIN over /proc/cpuinfo\n"
    "Socket(s):           4\n"
    "Core(s) per socket:  28\n"
    "Thread(s) per core:  2\n"
)

ARM_LSCPU = (
    "Architecture:        aarch64\n"
    "Model name:          Neoverse-V2\n"
    "Socket(s):           2\n"
    "Core(s) per socket:  72\n"
    "Thread(s) per core:  1\n"
)

def write_rapl_domain(
    powercap: Path,
    domain: str,
    name: str,
    constraints: dict[int, tuple[str, int]],
) -> None:
    d = powercap / domain
    d.mkdir(parents=True)
    (d / "name").write_text(name + "\n")
    for idx, (cname, uw) in constraints.items():
        (d / f"constraint_{idx}_name").write_text(cname + "\n")
        (d / f"constraint_{idx}_power_limit_uw").write_text(f"{uw}\n")

def make_x86_root(root: Path) -> None:
    (root / "proc").mkdir(parents=True)
    (root / "proc" / "cpuinfo").write_text(X86_CPUINFO)
    cpufreq = root / "sys" / "devices" / "system" / "cpu" / "cpu0" / "cpufreq"
    cpufreq.mkdir(parents=True)
    (cpufreq / "base_frequency").write_text("2100000\n")
    (cpufreq / "cpuinfo_max_freq").write_text("4000000\n")
    (cpufreq / "scaling_cur_freq").write_text("1800000\n")
    for cpu, governor in ((0, "performance"), (1, "performance"), (2, "powersave")):
        gov_dir = root / "sys" / "devices" / "system" / "cpu" / f"cpu{cpu}" / "cpufreq"
        gov_dir.mkdir(parents=True, exist_ok=True)
        (gov_dir / "scaling_governor").write_text(governor + "\n")
    powercap = root / "sys" / "class" / "powercap"
    write_rapl_domain(powercap, "intel-rapl:0", "package-0", {0: ("long_term", 350000000)})
    write_rapl_domain(
        powercap, "intel-rapl:1", "package-1",
        {0: ("short_term", 400000000), 1: ("long_term", 300000000)},
    )
    write_rapl_domain(powercap, "intel-rapl:0:0", "dram", {0: ("long_term", 100000000)})
    write_rapl_domain(powercap, "intel-rapl:2", "psys", {0: ("long_term", 900000000)})

def run_cpu_inventory(root: Path, lscpu_output: str) -> dict[str, str]:
    run = bashtest.run_bash(
        CPU_FUNC + "\ncollect_cpu_inventory",
        stubs={"lscpu": f"printf %s {shlex.quote(lscpu_output)}"},
        env={"CLUSTERMAX_AUDIT_ROOT": str(root)},
    )
    return inventory_facts(run)

def inventory_facts(run: bashtest.BashRun) -> dict[str, str]:
    assert run.returncode == 0, run.stderr
    return dict(line.split("=", 1) for line in run.stdout.splitlines())

def test_x86_inventory_reads_rerooted_proc_and_sys(tmp_path: Path) -> None:
    make_x86_root(tmp_path)
    facts = run_cpu_inventory(tmp_path, X86_LSCPU)
    expected = {
        "WORKER_CPU_MODEL": "INTEL(R) XEON(R) PLATINUM 8570",
        "WORKER_CPU_SOCKETS": "2",
        "WORKER_CPU_THREADS": "8",
        "WORKER_CPU_CORES_PER_SOCKET": "28",
        "WORKER_CPU_THREADS_PER_CORE": "2",
        "WORKER_CPU_BASE_MHZ": "2100",
        "WORKER_CPU_MAX_MHZ": "4000",
        "WORKER_CPU_CUR_MHZ": "1800",
        "WORKER_CPU_GOVERNOR": "performance,powersave",
        "WORKER_CPU_RAPL_PACKAGES": "2",
        "WORKER_CPU_PACKAGE_POWER_LIMIT_W": "350,300",
    }
    for key, val in expected.items():
        assert facts[key] == val, key

def test_rapl_falls_back_to_constraint_zero_without_long_term(tmp_path: Path) -> None:
    write_rapl_domain(
        tmp_path / "sys" / "class" / "powercap",
        "intel-rapl:0",
        "package-0",
        {0: ("peak_power", 500000000)},
    )
    facts = run_cpu_inventory(tmp_path, "")
    assert facts["WORKER_CPU_RAPL_PACKAGES"] == "1"
    assert facts["WORKER_CPU_PACKAGE_POWER_LIMIT_W"] == "500"

def test_arm_falls_back_to_lscpu_for_model_and_sockets(tmp_path: Path) -> None:
    (tmp_path / "proc").mkdir(parents=True)
    (tmp_path / "proc" / "cpuinfo").write_text(ARM_CPUINFO)
    facts = run_cpu_inventory(tmp_path, ARM_LSCPU)
    assert (
        facts["WORKER_CPU_MODEL"],
        facts["WORKER_CPU_SOCKETS"],
        facts["WORKER_CPU_CORES_PER_SOCKET"],
        facts["WORKER_CPU_THREADS_PER_CORE"],
        facts["WORKER_CPU_THREADS"],
    ) == ("Neoverse-V2", "2", "72", "1", "4")

def test_missing_cpu_inventory_degrades_to_unknown(tmp_path: Path) -> None:
    facts = run_cpu_inventory(tmp_path, "")
    for key in (
        "WORKER_CPU_MODEL", "WORKER_CPU_SOCKETS", "WORKER_CPU_CORES_PER_SOCKET",
        "WORKER_CPU_THREADS", "WORKER_CPU_THREADS_PER_CORE", "WORKER_CPU_BASE_MHZ",
        "WORKER_CPU_MAX_MHZ", "WORKER_CPU_CUR_MHZ", "WORKER_CPU_GOVERNOR",
        "WORKER_CPU_PACKAGE_POWER_LIMIT_W",
    ):
        assert facts[key] == "unknown", key
    assert facts["WORKER_CPU_RAPL_PACKAGES"] == "0"


def test_k8s_remap_builds_and_preserves_cpu_and_memory_blocks() -> None:
    audit = {
        "hostCheck": {
            "WORKER_CPU_MODEL": "Neoverse-V2",
            "WORKER_CPU_SOCKETS": "2",
            "WORKER_CPU_CORES_PER_SOCKET": "72",
            "WORKER_CPU_THREADS": "144",
            "WORKER_CPU_THREADS_PER_CORE": "1",
            "WORKER_CPU_BASE_MHZ": "unknown",
            "WORKER_CPU_MAX_MHZ": "3438",
            "WORKER_CPU_CUR_MHZ": "3438",
            "WORKER_CPU_GOVERNOR": "performance",
            "WORKER_CPU_RAPL_PACKAGES": "0",
            "WORKER_CPU_PACKAGE_POWER_LIMIT_W": "unknown",
            "WORKER_MEM_DIMMS": "16",
            "WORKER_MEM_DIMM_SIZES_GB": "64",
            "WORKER_MEM_TYPES": "DDR5",
            "WORKER_MEM_RATED_SPEED_MTS": "6400",
            "WORKER_MEM_CONFIGURED_SPEED_MTS": "4800,6400",
            "WORKER_MEM_BW_PER_SOCKET_GBS": "307.2",
            "WORKER_MEM_BW_PER_CORE_GBS": "3.20",
            "WORKER_MEM_SOURCE": "dmidecode",
        }
    }
    MERGE_AUDIT.remap_k8s_canonical(audit)
    assert audit["computeNodeCpu"] == {
        "model": "Neoverse-V2", "sockets": "2", "coresPerSocket": "72",
        "threads": "144", "threadsPerCore": "1", "baseMhz": "unknown",
        "maxMhz": "3438", "curMhz": "3438", "governors": "performance",
        "raplPackages": "0", "packagePowerLimitW": "unknown", "source": "host-check",
    }
    assert audit["computeNodeMemory"] == {
        "populatedDimms": "16", "dimmSizesGB": "64", "types": "DDR5",
        "ratedSpeedMts": "6400", "configuredSpeedMts": "4800,6400",
        "effectiveBandwidthPerSocketGBs": "307.2",
        "effectiveBandwidthPerCoreGBs": "3.20", "source": "dmidecode",
    }

    preserved = {
        "computeNodeCpu": {"model": "already-recorded", "source": "backfill"},
        "computeNodeMemory": {"populatedDimms": "24", "source": "backfill"},
        "hostCheck": {
            "WORKER_CPU_MODEL": "check-model", "WORKER_CPU_SOCKETS": "2",
            "WORKER_MEM_DIMMS": "16", "WORKER_MEM_TYPES": "DDR5",
        },
    }
    MERGE_AUDIT.remap_k8s_canonical(preserved)
    assert preserved["computeNodeCpu"] == {"model": "already-recorded", "source": "backfill", "sockets": "2"}
    assert preserved["computeNodeMemory"] == {"populatedDimms": "24", "source": "backfill", "types": "DDR5"}

    absent = {"hostCheck": {"WORKER_DRIVER_VERSION": "590.48.01"}}
    MERGE_AUDIT.remap_k8s_canonical(absent)
    assert "computeNodeCpu" not in absent and "computeNodeMemory" not in absent

MEM_FUNC = bashtest.extract_function(
    WORKLOAD / "host-check.sh", "collect_memory_inventory"
)

def dmi_device(
    size: str,
    mem_type: str,
    speed: str,
    configured: str,
    configured_label: str = "Configured Memory Speed",
) -> str:
    return (
        "Handle 0x1100, DMI type 17, 40 bytes\n"
        "Memory Device\n"
        "\tArray Handle: 0x1000\n"
        "\tTotal Width: 80 bits\n"
        "\tData Width: 64 bits\n"
        f"\tSize: {size}\n"
        "\tForm Factor: DIMM\n"
        "\tLocator: DIMM_A1\n"
        "\tBank Locator: P0 CHANNEL A\n"
        f"\tType: {mem_type}\n"
        "\tType Detail: Synchronous Registered (Buffered)\n"
        f"\tSpeed: {speed}\n"
        f"\t{configured_label}: {configured}\n"
        "\n"
    )

EMPTY_SLOT = dmi_device("No Module Installed", "Unknown", "Unknown", "Unknown")

FLASH_ROM = (
    "Handle 0x1108, DMI type 17, 40 bytes\n"
    "Memory Device\n"
    "\tArray Handle: 0x1000\n"
    "\tSize: 16384 kB\n"
    "\tForm Factor: Chip\n"
    "\tLocator: SYSTEM ROM\n"
    "\tType: Flash\n"
    "\tSpeed: Unknown\n"
    "\n"
)

def run_memory_inventory(
    root: Path, dmidecode_body: str, sockets: str = "", threads: str = ""
) -> dict[str, str]:
    # Disable real privilege escalation outside the explicit sudo fixture.

    run = bashtest.run_bash(
        MEM_FUNC + f"\ncollect_memory_inventory '{sockets}' '{threads}'",
        stubs={"dmidecode": dmidecode_body, "sudo": "exit 1"},
        env={"CLUSTERMAX_AUDIT_ROOT": str(root)},
    )
    return inventory_facts(run)

def test_dmidecode_counts_populated_slots_and_unique_speeds(tmp_path: Path) -> None:
    dmi = (
        "# dmidecode 3.4\n"
        "Getting SMBIOS data from sysfs.\n"
        + dmi_device("64 GB", "DDR5", "6400 MT/s", "6400 MT/s")
        + dmi_device("64 GB", "DDR5", "6400 MT/s", "4800 MT/s")
        + dmi_device("32768 MB", "DDR5", "6400 MT/s", "6400 MT/s")
        + EMPTY_SLOT
        + FLASH_ROM
    )
    facts = run_memory_inventory(tmp_path, f"printf %s {shlex.quote(dmi)}", sockets="2", threads="32")
    assert facts == {
        **facts,
        "WORKER_MEM_DIMMS": "3",
        "WORKER_MEM_DIMM_SIZES_GB": "32,64",
        "WORKER_MEM_TYPES": "DDR5",
        "WORKER_MEM_RATED_SPEED_MTS": "6400",
        "WORKER_MEM_CONFIGURED_SPEED_MTS": "4800,6400",
        "WORKER_MEM_BW_PER_SOCKET_GBS": "57.6",
        "WORKER_MEM_BW_PER_CORE_GBS": "3.60",
        "WORKER_MEM_SOURCE": "dmidecode",
    }

def test_old_dmidecode_configured_clock_speed_label(tmp_path: Path) -> None:
    dmi = dmi_device("32 GB", "DDR4", "2933 MT/s", "2400 MHz", configured_label="Configured Clock Speed")
    facts = run_memory_inventory(tmp_path, f"printf %s {shlex.quote(dmi)}", sockets="1")
    assert facts == {
        **facts,
        "WORKER_MEM_DIMMS": "1",
        "WORKER_MEM_TYPES": "DDR4",
        "WORKER_MEM_RATED_SPEED_MTS": "2933",
        "WORKER_MEM_CONFIGURED_SPEED_MTS": "2400",
        "WORKER_MEM_BW_PER_SOCKET_GBS": "19.2",
        "WORKER_MEM_BW_PER_CORE_GBS": "unknown",
        "WORKER_MEM_SOURCE": "dmidecode",
    }

def test_unprivileged_check_elevates_with_passwordless_sudo(tmp_path: Path) -> None:
    dmi = dmi_device("64 GB", "DDR5", "6400 MT/s", "6400 MT/s")
    dmidecode_stub = (
        'if [[ "${DMI_ELEVATED:-}" == 1 ]]; then\n'
        f"    printf %s {shlex.quote(dmi)}\n"
        "else\n    exit 1\nfi\n"
    )
    sudo_stub = (
        '[[ "$1" == "-n" ]] && shift\n'
        '[[ "$1" == "true" ]] && exit 0\n'
        'DMI_ELEVATED=1 exec "$@"\n'
    )
    run = bashtest.run_bash(
        MEM_FUNC + "\ncollect_memory_inventory '2' '64'",
        stubs={"dmidecode": dmidecode_stub, "sudo": sudo_stub},
        env={"CLUSTERMAX_AUDIT_ROOT": str(tmp_path)},
    )
    facts = inventory_facts(run)
    assert (facts["WORKER_MEM_DIMMS"], facts["WORKER_MEM_CONFIGURED_SPEED_MTS"], facts["WORKER_MEM_SOURCE"]) == (
        "1", "6400", "dmidecode"
    )

def make_edac_dimm(root: Path, mc: int, dimm: int, size_mb: str, mem_type: str) -> None:
    d = root / "sys" / "devices" / "system" / "edac" / "mc" / f"mc{mc}" / f"dimm{dimm}"
    d.mkdir(parents=True)
    (d / "size").write_text(size_mb + "\n")
    (d / "dimm_mem_type").write_text(mem_type + "\n")

def test_edac_fallback_when_dmidecode_fails(tmp_path: Path) -> None:
    make_edac_dimm(tmp_path, 0, 0, "65536", "DDR5")
    make_edac_dimm(tmp_path, 0, 1, "65536", "DDR5")
    make_edac_dimm(tmp_path, 1, 0, "65536", "Unknown")
    make_edac_dimm(tmp_path, 1, 1, "0", "Unknown")
    facts = run_memory_inventory(tmp_path, "exit 1", sockets="2", threads="64")
    assert facts == {
        **facts,
        "WORKER_MEM_DIMMS": "3",
        "WORKER_MEM_DIMM_SIZES_GB": "64",
        "WORKER_MEM_TYPES": "DDR5",
        "WORKER_MEM_RATED_SPEED_MTS": "unknown",
        "WORKER_MEM_CONFIGURED_SPEED_MTS": "unknown",
        "WORKER_MEM_BW_PER_SOCKET_GBS": "unknown",
        "WORKER_MEM_BW_PER_CORE_GBS": "unknown",
        "WORKER_MEM_SOURCE": "edac",
    }

def test_missing_memory_inventory_degrades_to_unknown(tmp_path: Path) -> None:
    facts = run_memory_inventory(tmp_path, "exit 1")
    for key in (
        "WORKER_MEM_DIMMS", "WORKER_MEM_DIMM_SIZES_GB", "WORKER_MEM_TYPES",
        "WORKER_MEM_RATED_SPEED_MTS", "WORKER_MEM_CONFIGURED_SPEED_MTS",
        "WORKER_MEM_BW_PER_SOCKET_GBS", "WORKER_MEM_BW_PER_CORE_GBS", "WORKER_MEM_SOURCE",
    ):
        assert facts[key] == "unknown", key

K8S_COLLECTOR = WORKLOAD / "cluster-audit-k8s.sh"
CHECK = bashtest.extract_block(
    WORKLOAD / "host-check.sh",
    'echo "WORKER_CUDA_VISIBLE_DEVICES=',
    'MPIRUN_P=""',
)

@pytest.mark.parametrize(
    ("env", "expected"),
    [
        ({"CUDA_VISIBLE_DEVICES": "GPU-a,GPU-b", "NVIDIA_VISIBLE_DEVICES": "GPU-a,GPU-b"}, "GPU-a,GPU-b"),
        ({}, "unset"),
    ],
    ids=("assigned", "unset"),
)
def test_cuda_visible_devices_recorded_from_worker_env(env: dict[str, str], expected: str) -> None:
    run = bashtest.run_bash(CHECK, env=env)
    assert run.returncode == 0, run.stderr
    assert f"WORKER_CUDA_VISIBLE_DEVICES={expected}" in run.stdout
    assert f"WORKER_NVIDIA_VISIBLE_DEVICES={expected}" in run.stdout


def run_gpu_smi_check_with_policy(
    driver: str, policy: str = "", env: dict[str, str] | None = None
) -> bashtest.BashRun:
    function = bashtest.extract_function(K8S_COLLECTOR, "run_gpu_smi_check")
    return bashtest.run_bash(
        function
        + f"""
K8S_AUDIT_CHECK_NS=clustermax-audit
K8S_AUDIT_GPU_CHECK_IMAGE=cuda-image
nvidia_driver_floors() {{ printf '%s\\n' '{policy}'; }}
apply_gpu_check_pod() {{ echo gpu-check-pod; }}
cleanup_audit_check_pod() {{ :; }}
check_deadline() {{ shift; "$@"; }}
run_gpu_smi_check worker-0
""",
        stubs={
            "kubectl": bashtest.exec_from("/usr/bin/env"),
            "nvidia-smi": f"""
case "$*" in
  *--query-gpu=driver_version*) echo {driver} ;;
  *--query-gpu=name*) echo "NVIDIA H100" ;;
  *--query-gpu=memory.total*) echo 81559 ;;
  *) echo "CUDA Version: 13.0" ;;
esac
""",
        },
        env=env,
    )


def gpu_smi_patched(driver: str, policy: str) -> tuple[str, list[list[str]]]:
    run = run_gpu_smi_check_with_policy(driver, policy)
    assert run.returncode == 0, run.stderr
    facts = dict(
        line.split("=", 1) for line in run.stdout.splitlines() if line.startswith("WORKER_")
    )
    return facts["WORKER_NVIDIA_MAY_2026_PATCHED"], run.calls("kubectl")


def test_k8s_gpu_check_records_the_assigned_devices() -> None:
    run = run_gpu_smi_check_with_policy(
        "590.48.01", env={"CUDA_VISIBLE_DEVICES": "GPU-a", "NVIDIA_VISIBLE_DEVICES": "GPU-a"}
    )
    assert run.returncode == 0, run.stderr
    assert "WORKER_CUDA_VISIBLE_DEVICES=GPU-a" in run.stdout
    assert "WORKER_NVIDIA_VISIBLE_DEVICES=GPU-a" in run.stdout


DEFAULT_FLOORS = "580=580.178.04 615=615.71.09"


@pytest.mark.parametrize(
    ("driver", "floors", "expected"),
    [
        ("580.126.09", DEFAULT_FLOORS, "false"),
        ("580.178.04", DEFAULT_FLOORS, "true"),
        ("580.178.05", DEFAULT_FLOORS, "true"),
        ("615.71.09", DEFAULT_FLOORS, "true"),
        ("615.71.08", DEFAULT_FLOORS, "false"),
        ("580.178.04-rc1", DEFAULT_FLOORS, "true"),
        ("580.178.05-rc2", DEFAULT_FLOORS, "true"),
        ("580.not-a-version", DEFAULT_FLOORS, "false"),
        ("not-a-version", DEFAULT_FLOORS, "unknown"),
        ("580.178.04", "580=580.178.04.0", "true"),
        ("580.178.4", DEFAULT_FLOORS, "true"),
        ("570.100.00", "570=570.211.01 580=580.178.04", "false"),
        ("590.48.01", "590=590.48.01", "true"),
        ("580.173.02", "580=580.170.00", "true"),
        ("580.173.02", "580=580.180.00", "false"),
        ("580.178.04", "", "unknown"),
        ("620.05.00", DEFAULT_FLOORS, "unknown"),
        ("600.10.00", DEFAULT_FLOORS, "unknown"),
        ("560.127.09", DEFAULT_FLOORS, "unknown"),
    ],
)
def test_k8s_gpu_check_grades_driver_against_injected_floors(
    driver: str, floors: str, expected: str
) -> None:
    assert gpu_smi_patched(driver, floors)[0] == expected


def test_k8s_gpu_check_sends_the_policy_to_the_pod() -> None:
    _, calls = gpu_smi_patched("580.178.04", DEFAULT_FLOORS)
    assert calls, "kubectl was never invoked"
    assert "/usr/bin/env" in calls[0]
    assert f"CLUSTERMAX_NVIDIA_BRANCH_FLOORS={DEFAULT_FLOORS}" in calls[0]


def test_host_check_stdin_delivers_the_whole_policy_to_the_payload() -> None:
    function = bashtest.extract_function(K8S_COLLECTOR, "host_check_stdin")
    with tempfile.TemporaryDirectory() as tmp:
        (Path(tmp) / "host-check.sh").write_text(
            'printf "policy=[%s]\\n" "${CLUSTERMAX_NVIDIA_BRANCH_FLOORS:-}"\n'
        )
        run = bashtest.run_bash(
            function
            + f"""
WORKLOAD_DIR="{tmp}"
nvidia_driver_floors() {{ printf '%s\\n' '{DEFAULT_FLOORS}'; }}
host_check_stdin | bash -s
"""
        )
    assert run.returncode == 0, run.stderr
    assert f"policy=[{DEFAULT_FLOORS}]" in run.stdout


def test_audit_scripts_use_modprobe_not_modcheck() -> None:
    for script in sorted(WORKLOAD.glob("*.sh")):
        text = script.read_text()
        assert "modcheck" not in text, f"corrupted modprobe reference in {script.name}"
    assert "/etc/modprobe.d/*.conf" in (WORKLOAD / "host-check.sh").read_text()
    assert "/etc/modprobe.d/*.conf" in (WORKLOAD / "cluster-audit-standalone.sh").read_text()
