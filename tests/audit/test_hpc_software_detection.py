"""HPC SDK collection, MPI detection, and OFED inventory."""

from __future__ import annotations

import shlex
import shutil
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
import pytest

import bashtest

WORKLOAD_DIR = Path(__file__).resolve().parents[2] / "cmax" / "scripts" / "1-audit"
HOST_CHECK = WORKLOAD_DIR / "host-check.sh"
SLURM_AUDIT = WORKLOAD_DIR / "cluster-audit-slurm.sh"
AUDIT_COMMON = WORKLOAD_DIR / "audit-common.sh"

COLLECTOR = bashtest.extract_block(
    HOST_CHECK,
    "# --- NVIDIA HPC SDK ---",
    "# --- HPC-X install tree under /opt",
)
GRADER = bashtest.extract_block(
    SLURM_AUDIT,
    'print_section "NVIDIA HPC SDK (on compute node)"',
    "# Head-vs-worker consistency",
)
VERSION_GE = bashtest.extract_function(AUDIT_COMMON, "version_ge")

class NvhpcCollectorTests(unittest.TestCase):
    def _sdk_tree(
        self, root: Path, version: str = "26.5", machine: str = "x86_64"
    ) -> Path:
        release = root / f"Linux_{machine}" / version
        compiler_bin = release / "compilers" / "bin"
        compiler_bin.mkdir(parents=True)
        for compiler in ("nvc", "nvc++", "nvfortran"):
            path = compiler_bin / compiler
            path.write_text(f"#!/bin/sh\necho '{compiler} {version}-0'\n")
            path.chmod(0o755)

        components = release / "component-fixtures"
        components.mkdir()
        names = [
            "libnccl.so.2",
            "libnvshmem_host.so.3",
            "libcublas.so.13",
            "libcufft.so.12",
            "libcurand.so.10",
            "libcusolver.so.12",
            "libcusparse.so.12",
            "libcutensor.so.2",
            "libscalapack.so.2",
            "nsys",
            "cuda-gdb",
        ]
        if machine == "aarch64":

            names += ["libnvpl_blas_lp64_gomp.so.0", "libnvpl_lapack_lp64_gomp.so.0"]
            headers = release / "compilers" / "include" / "openblas" / "lp64"
            headers.mkdir(parents=True)
            (headers / "openblas_config.h").touch()
        else:
            names.append("libopenblas.so.0")
        for name in names:
            (components / name).touch()

        (components / "ncu-target").touch()
        (components / "ncu").symlink_to("ncu-target")
        for name in ("hpcx-2.50", "thrust", "cub"):
            (components / name).mkdir()
        return release

    def _collect(self, root: Path, machine: str = "x86_64") -> bashtest.BashRun:

        return bashtest.run_bash(
            COLLECTOR,
            stubs={
                "uname": (
                    f'if [ "$1" = "-m" ]; then echo {machine}; '
                    'else exec /bin/uname "$@"; fi'
                )
            },
            env={"CLUSTERMAX_NVHPC_ROOT": str(root)},
        )

    def test_collects_matching_compilers_and_complete_bundle(self) -> None:
        for machine in ("x86_64", "aarch64"):
            with self.subTest(machine=machine), TemporaryDirectory() as tmp:
                root = Path(tmp) / "hpc_sdk"
                self._sdk_tree(root, machine=machine)
                run = self._collect(root, machine=machine)
                self.assertEqual(run.returncode, 0, run.stderr)
                self.assertIn("WORKER_NVHPC_VERSION=26.5", run.stdout)
                self.assertIn("WORKER_NVHPC_COMPILERS_OK=true", run.stdout)
                self.assertIn("WORKER_NVHPC_COMPONENTS_OK=true", run.stdout)
                self.assertIn("WORKER_NVHPC_COMPONENTS_MISSING=none", run.stdout)

    def test_names_a_missing_hpcx_payload(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp) / "hpc_sdk"
            release = self._sdk_tree(root)
            shutil.rmtree(release / "component-fixtures" / "hpcx-2.50")
            run = self._collect(root)

        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertIn("WORKER_NVHPC_COMPONENTS_OK=false", run.stdout)
        self.assertIn("WORKER_NVHPC_COMPONENTS_MISSING=hpcx", run.stdout)

@pytest.mark.parametrize(
    "machine,pattern,missing",
    [("aarch64", "libnvpl*", "nvpl"), ("x86_64", "libopenblas.so.0", "openblas")],
)
def test_architecture_specific_missing_component(tmp_path, machine, pattern, missing):
    sdk = NvhpcCollectorTests()
    root = tmp_path / "hpc_sdk"
    release = sdk._sdk_tree(root, machine=machine)
    for library in (release / "component-fixtures").glob(pattern):
        library.unlink()
    run = sdk._collect(root, machine=machine)
    assert run.returncode == 0, run.stderr
    assert "WORKER_NVHPC_COMPONENTS_OK=false" in run.stdout
    assert f"WORKER_NVHPC_COMPONENTS_MISSING={missing}" in run.stdout

class NvhpcGradingTests(unittest.TestCase):
    def _grade(
        self,
        *,
        version: str = "26.5",
        minimum: str = "26.3",
        current: str = "26.5",
        compilers_ok: str = "true",
        components_ok: str = "true",
        missing: str = "none",
    ) -> bashtest.BashRun:
        prelude = f"""
WORKER_CHECK_OK=true
WORKER_HOSTNAME=worker-0
WORKER_NVHPC_INSTALLED=true
WORKER_NVHPC_PATH=/opt/nvidia/hpc_sdk
WORKER_NVHPC_VERSION={version}
WORKER_NVHPC_NVC_VERSION={version}
WORKER_NVHPC_NVCXX_VERSION={version}
WORKER_NVHPC_NVFORTRAN_VERSION={version}
WORKER_NVHPC_COMPILERS_OK={compilers_ok}
WORKER_NVHPC_COMPONENTS_OK={components_ok}
WORKER_NVHPC_COMPONENTS_MISSING={missing}
print_section() {{ :; }}
print_info() {{ :; }}
print_detail() {{ :; }}
print_warn() {{ :; }}
print_error() {{ :; }}
minimum_version() {{
    case "$1" in
        components.nvhpc.minimum) printf '%s\\n' {minimum} ;;
        components.nvhpc.current) printf '%s\\n' {current} ;;
    esac
}}
"""
        return bashtest.run_bash(
            VERSION_GE + prelude + GRADER + '\nprintf "RESULT=%s\\n" "$NVHPC_STATUS"\n'
        )

    def test_only_current_and_previous_releases_pass(self) -> None:
        for version, result in (("26.3", "pass"), ("26.5", "pass"), ("26.1", "fail"), ("26.7", "fail")):
            with self.subTest(version=version):
                run = self._grade(version=version)
                self.assertEqual(run.returncode, 0, run.stderr)
                self.assertIn(f"RESULT={result}", run.stdout)

    def test_incomplete_bundle_fails(self) -> None:
        for kwargs in (
            {"compilers_ok": "false"},
            {"components_ok": "false", "missing": "hpcx"},
            {"minimum": "unknown", "current": "unknown", "components_ok": "false", "missing": "hpcx"},
        ):
            with self.subTest(**kwargs):
                run = self._grade(**kwargs)
                self.assertEqual(run.returncode, 0, run.stderr)
                self.assertIn("RESULT=fail", run.stdout)

DETECT_CHAIN = bashtest.extract_block(
    WORKLOAD_DIR / "host-check.sh",
    "MPI_VER=$(mpirun --version",
    "    fi",
)

HPCX_OMPI_INFO = (
    "                 Package: Open MPI\n"
    "                Open MPI: 4.1.9a1\n"
    "                MCA coll: hcoll (MCA v2.1.0, Component v4.1.9)\n"
    "                 MCA pml: ucx (MCA v2.1.0, Component v4.1.9)\n"
)

GENERIC_OMPI_INFO = (
    "                 Package: Open MPI\n"
    "                Open MPI: 4.1.6\n"
    "                MCA coll: basic (MCA v2.1.0, Component v4.1.6)\n"
    "                 MCA pml: ob1 (MCA v2.1.0, Component v4.1.6)\n"
)

def detect(mpirun_path: str, mpi_version_line: str, ompi_info_out: str) -> str:
    stubs = {
        "mpirun": f'echo "{mpi_version_line}"',
        "ompi_info": (
            'if [ "$1" = "--version" ]; then\n'
            f'  printf "%s\\n" "{mpi_version_line}"\n'
            "else\n"
            f'  printf %s {shlex.quote(ompi_info_out)}\n'
            "fi"
        ),
    }
    prelude = f'MPIRUN_P="{mpirun_path}"\n'
    run = bashtest.run_bash(prelude + DETECT_CHAIN, stubs=stubs)
    assert run.returncode == 0, run.stderr
    for line in run.stdout.splitlines():
        if line.startswith("WORKER_HPCX_DETECTED="):
            return line.split("=", 1)[1]
    raise AssertionError(f"no WORKER_HPCX_DETECTED in output: {run.stdout!r}")

@pytest.mark.parametrize(
    "path,version,components,expected",
    [
        ("/usr/mpi/gcc/openmpi-4.1.9a1/bin/mpirun", "mpirun (Open MPI) 4.1.9a1",
         HPCX_OMPI_INFO, "true"),
        ("/usr/bin/mpirun", "mpirun (Open MPI) 4.1.6", GENERIC_OMPI_INFO, "false"),
        ("/opt/hpcx/ompi/bin/mpirun", "mpirun (Open MPI) 4.1.9a1 (HPC-X)",
         HPCX_OMPI_INFO, "true"),
    ],
    ids=["mca-detection", "generic-openmpi", "explicit-hpcx"],
)
def test_hpcx_detection(path, version, components, expected):
    assert detect(path, version, components) == expected

# Installed HPC-X severity and PMIx guidance
REPORT_BLOCK = bashtest.extract_block(
    WORKLOAD_DIR / "cluster-audit-slurm.sh",
    'if [[ -n "$HPCX_OPT_PATH" ]]; then',
    "# srun --mpi=list / PMIx integration",
)

PRINT_STUBS = {"print_info": "", "print_warn": "", "print_detail": ""}

def run_block(hpcx_opt_path: str, hpcx_in_path: str) -> bashtest.BashRun:
    prelude = f'HPCX_OPT_PATH="{hpcx_opt_path}"\nHPCX_IN_PATH="{hpcx_in_path}"\n'
    return bashtest.run_bash(prelude + REPORT_BLOCK, stubs=PRINT_STUBS)

def all_print_args(run: bashtest.BashRun) -> str:
    joined = []
    for stub in PRINT_STUBS:
        for call in run.calls(stub):
            joined.append(" ".join(call))
    return "\n".join(joined)

@pytest.mark.parametrize(
    "install_path,on_path",
    [("/opt/hpcx-v2.26", "false"), ("/opt/hpcx-v2.26", "true"), ("", "false")],
    ids=["installed-off-path", "installed-on-path", "absent"],
)
def test_hpcx_installation_severity(install_path, on_path):
    run = run_block(install_path, on_path)
    if install_path:
        assert run.calls("print_info")
        assert not run.calls("print_warn")
        if on_path == "false":
            text = all_print_args(run)
            assert "FAIL" not in text
            assert "srun --mpi=pmix" in text
    else:
        assert run.calls("print_warn")

# MOFED and DOCA inventory
DETECT_BLOCK = (
    bashtest.extract_function(WORKLOAD_DIR / "host-check.sh", "scale_out_checks_enabled")
    + bashtest.extract_block(
        WORKLOAD_DIR / "host-check.sh",
        '_mofed_mlx5_path="${CLUSTERMAX_MLX5_VERSION_PATH',
        'echo "WORKER_MLX5_DRIVER_VERSION=',
    )
)

def run_detect(rdma_core_version: str, env: dict[str, str] | None = None) -> dict[str, str]:
    # Keep the host's sysfs and /opt installations out of the fixture.

    base_env = {
        "CLUSTERMAX_MLX5_VERSION_PATH": "/nonexistent/mlx5/version",
        "CLUSTERMAX_OPT_MELLANOX_DIR": "/nonexistent/opt/mellanox",
    }
    base_env.update(env or {})
    stubs = {"dpkg-query": f'echo "{rdma_core_version}"'}
    run = bashtest.run_bash(DETECT_BLOCK, stubs=stubs, env=base_env)
    assert run.returncode == 0, run.stderr
    out: dict[str, str] = {}
    for line in run.stdout.splitlines():
        if line.startswith("WORKER_") and "=" in line:
            key, val = line.split("=", 1)
            out[key] = val
    return out

@pytest.mark.parametrize(
    ("rdma_core", "mlx5_ver", "flavor", "mofed_ver"),
    [
        ("2507mlnx58-1.2507097", None, "doca-ofed", "DOCA-OFED rdma-core 2507mlnx58-1.2507097"),
        ("50.0-2ubuntu1", None, "none", "none"),
        ("50.0-2ubuntu1", "25.07-0.9.7", "doca-ofed", "DOCA-OFED mlx5_core 25.07-0.9.7"),
    ],
    ids=("doca-rdma-core", "plain-rdma-core", "opt-mellanox-driver"),
)
def test_mofed_and_doca_detection(tmp_path, rdma_core, mlx5_ver, flavor, mofed_ver) -> None:
    env: dict[str, str] = {}
    if mlx5_ver is not None:
        mlx5 = tmp_path / "version"
        mlx5.write_text(mlx5_ver + "\n")
        opt = tmp_path / "mellanox"
        opt.mkdir()
        env = {"CLUSTERMAX_MLX5_VERSION_PATH": str(mlx5), "CLUSTERMAX_OPT_MELLANOX_DIR": str(opt)}
    out = run_detect(rdma_core, env=env)
    assert out["WORKER_MOFED_FLAVOR"] == flavor
    assert out["WORKER_MOFED_VERSION"] == mofed_ver
    if mlx5_ver is not None:
        assert out["WORKER_MLX5_DRIVER_VERSION"] == mlx5_ver
