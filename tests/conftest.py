"""Isolate tests from host cluster tools, env vars, and host role."""

from __future__ import annotations

import atexit
import os
import shutil
import tempfile
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from cmax import host_role

HOST_TOOLS = frozenset({
    "sacct", "sacctmgr", "salloc", "sattach", "sbatch", "sbcast", "scancel",
    "scontrol", "scrontab", "sdiag", "sinfo", "sprio", "squeue", "sreport",
    "srun", "sshare", "sstat", "strigger", "sview",
    "kubectl", "helm", "crictl", "ctr", "docker", "podman", "nerdctl",
    "containerd", "runc", "crun", "enroot", "apptainer", "singularity",
    "nvidia-smi", "nvidia-ctk", "nvidia-container-cli",
    "nvidia-container-runtime", "nvidia-container-toolkit", "dcgmi",
    "nv-hostengine", "rocm-smi", "amd-smi", "rocminfo",
    "ibstat", "ibstatus", "ibv_devinfo", "ibv_devices", "mlxlink", "mst",
    "ipmitool",
})

HOST_ENV_PREFIXES = ("SLURM_", "SLURMD_", "KUBERNETES_")

_path_cache: dict[str, str] = {}
_path_root: Path | None = None


def _without_host_tools(path: str) -> str:
    """Return path with HOST_TOOLS symlinked out of matching directories."""
    global _path_root
    if path in _path_cache:
        return _path_cache[path]
    entries = []
    for entry in path.split(os.pathsep):
        directory = Path(entry)
        try:
            names = {child.name for child in directory.iterdir()}
        except OSError:
            entries.append(entry)
            continue
        if not names & HOST_TOOLS:
            entries.append(entry)
            continue
        if _path_root is None:
            _path_root = Path(tempfile.mkdtemp(prefix="cmax-tests-path-"))
            atexit.register(shutil.rmtree, _path_root, True)
        farm = _path_root / str(len(list(_path_root.iterdir())))
        farm.mkdir()
        for name in sorted(names - HOST_TOOLS):
            (farm / name).symlink_to(directory / name)
        entries.append(str(farm))
    _path_cache[path] = os.pathsep.join(entries)
    return _path_cache[path]


@pytest.fixture(autouse=True)
def _independent_of_the_host(monkeypatch, tmp_path_factory):
    for key in list(os.environ):
        if key.startswith(HOST_ENV_PREFIXES):
            monkeypatch.delenv(key)
    monkeypatch.setenv("PATH", _without_host_tools(os.environ.get("PATH", "")))
    # Avoid picking up a real GPU Operator toolkit dir on cluster hosts.
    monkeypatch.setenv(
        "CLUSTERMAX_NVIDIA_TOOLKIT_DIR",
        str(tmp_path_factory.getbasetemp() / "no-nvidia-toolkit"),
    )
    monkeypatch.setattr(
        host_role, "detect", lambda environ=None: host_role.HostRole(host_role.UNKNOWN)
    )


@pytest.fixture(autouse=True)
def _offline(monkeypatch, tmp_path):
    """Keep fetches such as `cmax audit`'s minimum table off the network and the user's cache."""

    def refuse(*args, **kwargs):
        raise urllib.error.URLError("tests do not use the network")

    monkeypatch.setattr(urllib.request, "urlopen", refuse)
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))


@pytest.fixture(autouse=True)
def _keep_the_minimum_table_pin():
    """Restore CLUSTERMAX_MINIMUM_VERSIONS after tests that fetch and pin a table."""
    key = "CLUSTERMAX_MINIMUM_VERSIONS"
    before = os.environ.get(key)
    yield
    if before is None:
        os.environ.pop(key, None)
    else:
        os.environ[key] = before
