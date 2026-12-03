"""Run bash scripts and snippets with argv-recording PATH stubs."""

from __future__ import annotations

import importlib.util
import os
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

_FS = "\x1f"
_RS = "\x1e"
_FLOCK = shutil.which("flock")  # Resolved before PATH is replaced by stubs.


def load_python_script(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def exec_from(command: str) -> str:
    """Stub body that shifts to command in argv and execs it."""
    return (
        f'while [[ $# -gt 0 && "$1" != "{command}" ]]; do shift; done\n'
        f'[[ $# -gt 0 ]] || {{ echo "exec_from: {command} not in argv" >&2; exit 127; }}\n'
        'exec "$@"\n'
    )


_RUN_MARKER = "BASHTEST_RUN"


def _stop_run_processes(run_id: str) -> None:
    """Kill Linux processes still carrying this run's env marker."""
    proc = Path("/proc")
    if not proc.is_dir():
        return
    marker = f"{_RUN_MARKER}={run_id}".encode()
    for _attempt in range(100):
        survivors = []
        for entry in proc.iterdir():
            if not entry.name.isdigit() or int(entry.name) == os.getpid():
                continue
            try:
                if marker in (entry / "environ").read_bytes().split(b"\0"):
                    survivors.append(int(entry.name))
            except OSError:
                continue
        if not survivors:
            return
        for pid in survivors:
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass
        time.sleep(0.02)


class BashRun:
    """Result of run_bash plus recorded stub calls."""

    def __init__(self, result: subprocess.CompletedProcess, calls_dir: Path) -> None:
        self.result = result
        self._calls_dir = calls_dir
        self._calls: dict[str, list[list[str]]] = {}
        for log in calls_dir.glob("*.calls"):
            parsed = []
            for record in log.read_text().split(_RS):
                if not record:
                    continue
                fields = record.split(_FS)[:-1]
                parsed.append(fields[1 : 1 + int(fields[0])])
            self._calls[log.name[: -len(".calls")]] = parsed

    @property
    def returncode(self) -> int:
        return self.result.returncode

    @property
    def stdout(self) -> str:
        return self.result.stdout

    @property
    def stderr(self) -> str:
        return self.result.stderr

    def calls(self, stub_name: str) -> list[list[str]]:
        return self._calls.get(stub_name, [])


def run_bash(
    snippet: str,
    *,
    stubs: dict[str, str] | None = None,
    env: dict[str, str] | None = None,
    cwd: str | Path | None = None,
    timeout: int = 30,
    path_only: bool = False,
) -> BashRun:
    """Run a bash snippet with argv-recording stubs prepended to PATH."""
    with tempfile.TemporaryDirectory(prefix="bashtest-") as tmp:
        stub_dir = Path(tmp) / "bin"
        calls_dir = Path(tmp) / "calls"
        stub_dir.mkdir()
        calls_dir.mkdir()
        for name, body in (stubs or {}).items():
            stub = stub_dir / name
            # Absolute /bin/bash and pre-resolved flock prevent stub recursion; flock serializes fan-out appends.
            log = f"{calls_dir}/{name}.calls"
            stub.write_text(
                "#!/bin/bash\n"
                f"printf -v __bashtest_rec '%s{_FS}' \"$#\" \"$@\"\n"
                "{\n"
                + (f"  {shlex.quote(_FLOCK)} -x 9\n" if _FLOCK else "")
                + f"  printf '%s{_RS}' \"$__bashtest_rec\" >&8\n"
                + f'}} 9>>"{log}.lock" 8>>"{log}"\n'
                "unset __bashtest_rec\n" + body + "\n"
            )
            stub.chmod(0o755)
        merged_env = {
            **os.environ,
            **(env or {}),
            "PATH": (
                str(stub_dir) if path_only
                else f"{stub_dir}{os.pathsep}{os.environ.get('PATH', '')}"
            ),
            _RUN_MARKER: tmp,
        }
        # Resolve outer bash from parent PATH so a stub named bash doesn't intercept the runner.
        try:
            result = subprocess.run(
                [shutil.which("bash") or "/bin/bash", "-c", snippet],
                capture_output=True,
                text=True,
                env=merged_env,
                cwd=str(cwd) if cwd is not None else None,
                timeout=timeout,
            )
        finally:
            _stop_run_processes(tmp)
        return BashRun(result, calls_dir)


def extract_function(script: str | Path, name: str) -> str:
    """Extract top-level 'name() { ... }' bash function from script."""
    text = Path(script).read_text()
    header = f"{name}() {{"
    assert header in text, f"{script}: function {name}() not found"
    start = text.index(header)
    end = text.find("\n}\n", start)
    assert end != -1, f"{script}: no closing brace found for {name}()"
    return text[start : end + len("\n}\n")]


def extract_block(script: str | Path, start_anchor: str, end_anchor: str) -> str:
    """Extract source between start_anchor and end_anchor lines inclusive."""
    text = Path(script).read_text()
    assert start_anchor in text, f"{script}: start anchor not found: {start_anchor!r}"
    start = text.index(start_anchor)
    end = text.find(end_anchor, start)
    assert end != -1, f"{script}: end anchor not found after start: {end_anchor!r}"
    end_line = text.index("\n", end + len(end_anchor))
    return text[start : end_line + 1]
