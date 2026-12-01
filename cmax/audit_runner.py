from __future__ import annotations

import json
import os
import re
import socket
import sys
from datetime import datetime, timezone
from pathlib import Path

from cmax import audit_report, k8s_topology, progress, report_style, runtime_paths, security

# The Slurm collector prints this too, but the progress display hides
# collector output, so the runner repeats it after the report.
SLURM_ALLOCATION_HINT = (
    "SLURM_JOB_ID is not set, so worker fan-out checks report unknown. "
    "Run the audit inside an allocation, for example: salloc -N2 --gres=gpu:1 cmax audit"
)


class AuditError(RuntimeError):
    pass


def _slug() -> str:
    configured = (
        os.environ.get("CLUSTER_SLUG")
        or os.environ.get("CLUSTER_NAME")
        or os.environ.get("CLUSTERMAX_CLUSTER")
    )
    value = configured or f"{socket.gethostname().split('.')[0]}-cluster"
    return re.sub(r"[^a-zA-Z0-9._-]+", "-", value).strip("-") or "cluster"


def _audit_dir() -> Path:
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S-%f")
    if "CLUSTERMAX_RUNS_ROOT" in os.environ:
        runs_root = Path(os.environ["CLUSTERMAX_RUNS_ROOT"]).expanduser().resolve()
        return runs_root / _slug() / timestamp / "audit"
    return Path.home() / ".clustermax" / "audit" / timestamp


def _discover_k8s_topology(env: dict[str, str], display) -> None:
    step = display.progress.running_step()
    if step is not None:
        step.detail = "Discovering Kubernetes GPU topology"
    k8s_topology.apply(env, display.print_above)
    if step is not None:
        step.detail = ""


def run(
    *,
    repo: str | None = None,
    verbosity: int = 1,
    target: str | None = None,
    category: str | None = None,
    resolved_target: security.SecurityTarget | None = None,
    exit_on_fail: bool = False,
    output_dir: str | None = None,
) -> int:
    try:
        runtime_root = security.find_runtime_root(repo)
        selected_target = resolved_target or security.detect_target(target)
    except security.SecurityAuditError as exc:
        raise AuditError(str(exc)) from exc

    runner = runtime_paths.audit_runner(runtime_root)
    audit_dir = Path(output_dir).resolve() if output_dir else _audit_dir()
    audit_dir.mkdir(parents=True, exist_ok=bool(output_dir))
    env = {
        **os.environ,
        "RUN_RESULTS_DIR": str(audit_dir),
        "CLUSTER_SLUG": _slug(),
        "CLUSTERMAX_AUDIT_HARNESS": selected_target.harness,
        "CLUSTERMAX_AUDIT_ENVIRONMENT": selected_target.environment,
        "CLUSTERMAX_AUDIT_SCOPE": category or "full",
        "CLUSTERMAX_REPO_ROOT": str(runtime_root),
    }
    print(f"==> cmax audit: {audit_dir}", flush=True)
    tracker = progress.AuditProgress(
        progress.audit_plan(
            runner.parent,
            selected_target.harness,
            scope=category or "full",
        ),
        title=(
            f"ClusterMAX {category} audit · {selected_target.harness}"
            if category
            else f"ClusterMAX audit · {selected_target.harness}"
        ),
    )
    returncode, output = progress.run_with_progress(
        ["bash", str(runner)],
        cwd=runtime_root,
        env=env,
        progress=tracker,
        prepare=(lambda display: _discover_k8s_topology(env, display))
        if selected_target.harness == "k8s"
        else None,
    )
    if returncode:
        progress.print_failure_tail(output)
    if returncode:
        raise AuditError(f"audit failed with exit {returncode}; results: {audit_dir}")

    values_path = audit_dir / "audit.values.json"
    if not values_path.is_file():
        raise AuditError(f"audit produced no results; logs: {audit_dir}")
    if category in (None, "security", "isolation"):
        values = json.loads(values_path.read_text())
        security._inject_observability(
            values,
            target=selected_target,
            progress=lambda message: print(f"Observability: {message}", file=sys.stderr, flush=True),
        )
        values_path.write_text(json.dumps(values, indent=2) + "\n")
    report = audit_report.render(
        values_path,
        runtime_root,
        verbosity=verbosity,
        rules_root=runtime_root,
        color=sys.stdout.isatty(),
        category=category,
        # Grade the printed report against the same confirmed target as the
        # exit-code path, so target-specific skipped checks cannot drift.
        harness=selected_target.harness,
        environment=selected_target.environment,
    )
    print(report)
    if selected_target.harness == "slurm" and not os.environ.get("SLURM_JOB_ID", "").strip():
        print(report_style.paint(SLURM_ALLOCATION_HINT, "yellow", color=sys.stdout.isatty()))
    if exit_on_fail:
        values = json.loads(values_path.read_text())
        checks = audit_report.evaluate(
            values,
            runtime_root,
            category=category,
            harness=selected_target.harness,
            environment=selected_target.environment,
        )
        if any(check.status == audit_report.FAIL for check in checks):
            return 2
    return 0
