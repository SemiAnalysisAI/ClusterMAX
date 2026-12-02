import json
from pathlib import Path
from unittest import mock

import pytest

from cmax import audit_profiles, audit_report, audit_runner, runtime_paths, security


@pytest.fixture(autouse=True)
def no_external_observability_discovery(monkeypatch):
    from cmax import obs_discovery
    monkeypatch.setattr(obs_discovery, "discover", lambda *a, **kw: obs_discovery.Discovery((), (), ()))


@pytest.fixture
def fake_runtime(tmp_path):
    runtime = tmp_path / "runtime"
    script = runtime_paths.audit_runner(runtime)
    script.parent.mkdir(parents=True)
    script.write_text("#!/bin/sh\n")
    return runtime


def _finish(envs=None, outputs=None, write_out=False):
    def run(*args, **kwargs):
        if envs is not None:
            envs.append(kwargs["env"])
        audit_dir = Path(kwargs["env"]["RUN_RESULTS_DIR"])
        if write_out:
            (audit_dir / "audit.out").write_text("collector output\n")
        path = audit_dir / "audit.values.json"
        path.write_text("{}")
        if outputs is not None:
            outputs.append(path)
        return 0, "collector output"
    return run


@pytest.mark.parametrize("category,probes", [(None, True), ("security", True), ("isolation", True), ("hardware", False)])
def test_observability_runs_for_its_profiles_and_emits_progress(fake_runtime, tmp_path, capsys, category, probes):
    selected = security.SecurityTarget("standalone", "bare-metal", True)
    outputs = []

    def inject(values, *, target, progress):
        assert target == selected
        progress("one backend checked")
        values["audit_data"] = {"security": {"observability": {"configured": False}}}

    with (
        mock.patch.object(security, "find_runtime_root", return_value=fake_runtime),
        mock.patch.object(audit_runner.progress, "run_with_progress", side_effect=_finish(outputs=outputs)),
        mock.patch.object(security, "_inject_observability", side_effect=inject) as probe,
        mock.patch.object(audit_report, "render", return_value="report"),
        mock.patch.dict(audit_runner.os.environ, {"CLUSTERMAX_RUNS_ROOT": str(tmp_path / "results"), "CLUSTER_SLUG": "fixture"}),
    ):
        assert audit_runner.run(category=category, resolved_target=selected) == 0
    assert probe.called == probes
    captured = capsys.readouterr()
    assert ("Observability: one backend checked" in captured.err) == probes
    assert ("audit_data" in json.loads(outputs[0].read_text())) == probes


def test_default_audit_directory_uses_private_audit_storage(tmp_path: Path) -> None:
    with mock.patch.dict(audit_runner.os.environ, {}, clear=True), mock.patch.object(
        audit_runner.Path, "home", return_value=tmp_path
    ):
        audit_dir = audit_runner._audit_dir()
    assert audit_dir.parent == tmp_path / ".clustermax" / "audit"


def test_runner_renders_with_installed_runtime_and_respects_resolved_target(fake_runtime, tmp_path: Path) -> None:
    results = tmp_path / "results"
    detected = security.SecurityTarget("standalone", "bare-metal")
    with (
        mock.patch.object(security, "find_runtime_root", return_value=fake_runtime),
        mock.patch.object(security, "detect_target", return_value=detected) as detect_target,
        mock.patch.object(audit_runner.progress, "run_with_progress", side_effect=_finish()),
        mock.patch.object(audit_runner.audit_report, "render", return_value="report") as render,
        mock.patch.dict(audit_runner.os.environ, {"CLUSTERMAX_RUNS_ROOT": str(results), "CLUSTER_SLUG": "test-cluster"}),
    ):
        assert audit_runner.run(verbosity=1, target="standalone", category="hardware") == 0
        detect_target.assert_called_once_with("standalone")
        detect_target.reset_mock()
        assert audit_runner.run(verbosity=1, resolved_target=security.SecurityTarget("standalone", "local", True)) == 0
        detect_target.assert_not_called()

    first_kwargs = render.call_args_list[0].kwargs
    assert first_kwargs["rules_root"] == fake_runtime
    assert first_kwargs["category"] == "hardware"
    assert first_kwargs["environment"] == "bare-metal"


def test_runner_forces_full_scope_for_each_selected_harness(fake_runtime, tmp_path: Path) -> None:
    collector_environments: list[dict[str, str]] = []
    with (
        mock.patch.object(security, "find_runtime_root", return_value=fake_runtime),
        mock.patch.object(audit_runner.progress, "run_with_progress", side_effect=_finish(envs=collector_environments)),
        mock.patch.object(audit_runner.audit_report, "render", return_value="report"),
        mock.patch.dict(
            audit_runner.os.environ,
            {
                "CLUSTERMAX_RUNS_ROOT": str(tmp_path / "results"),
                "CLUSTER_SLUG": "test-routing",
                "CLUSTERMAX_AUDIT_HARNESS": "wrong-harness",
                "CLUSTERMAX_AUDIT_SCOPE": "security",
            },
        ),
    ):
        for harness in ("slurm", "k8s", "standalone"):
            assert audit_runner.run(verbosity=1, resolved_target=security.SecurityTarget(harness, harness, True)) == 0

    assert [
        (env["CLUSTERMAX_AUDIT_HARNESS"], env["CLUSTERMAX_AUDIT_ENVIRONMENT"], env["CLUSTERMAX_AUDIT_SCOPE"])
        for env in collector_environments
    ] == [("slurm", "slurm", "full"), ("k8s", "k8s", "full"), ("standalone", "standalone", "full")]


def test_each_named_profile_uses_the_shared_runner_and_scope(fake_runtime, tmp_path: Path) -> None:
    collector_environments: list[dict[str, str]] = []
    with (
        mock.patch.object(security, "find_runtime_root", return_value=fake_runtime),
        mock.patch.object(
            audit_runner.progress, "run_with_progress", side_effect=_finish(envs=collector_environments, write_out=True)
        ),
        mock.patch.object(audit_runner.audit_report, "render", return_value="report") as render,
        mock.patch.object(audit_runner, "_audit_dir", side_effect=lambda: tmp_path / f"run-{len(collector_environments)}"),
    ):
        for profile in audit_profiles.AUDIT_PROFILE_NAMES:
            assert audit_runner.run(category=profile, resolved_target=security.SecurityTarget("standalone", "vm", True)) == 0

    assert [e["CLUSTERMAX_AUDIT_SCOPE"] for e in collector_environments] == list(audit_profiles.AUDIT_PROFILE_NAMES)
    assert all(e["CLUSTERMAX_AUDIT_ENVIRONMENT"] == "vm" for e in collector_environments)
    assert [c.kwargs["category"] for c in render.call_args_list] == list(audit_profiles.AUDIT_PROFILE_NAMES)
    for index in range(len(audit_profiles.AUDIT_PROFILE_NAMES)):
        assert {p.name for p in (tmp_path / f"run-{index}").iterdir()} == {"audit.out", "audit.values.json"}


def test_security_profile_returns_two_when_the_standard_report_fails(fake_runtime, tmp_path: Path) -> None:
    failed = audit_report.AuditCheck("security.test", "Security test", "isolation", audit_report.FAIL, False)
    with (
        mock.patch.object(security, "find_runtime_root", return_value=fake_runtime),
        mock.patch.object(audit_runner, "_audit_dir", return_value=tmp_path / "audit"),
        mock.patch.object(audit_runner.progress, "run_with_progress", side_effect=_finish()),
        mock.patch.object(audit_runner.audit_report, "render", return_value="report"),
        mock.patch.object(audit_runner.audit_report, "evaluate", return_value=[failed]) as evaluate,
    ):
        result = audit_runner.run(
            category="security",
            resolved_target=security.SecurityTarget("standalone", "vm", True),
            exit_on_fail=True,
        )

    assert result == 2
    assert evaluate.call_args.kwargs == {"category": "security", "harness": "standalone", "environment": "vm"}


@pytest.mark.parametrize(
    "harness,job_id,shown",
    [("slurm", None, True), ("slurm", " ", True), ("slurm", "2798", False), ("standalone", None, False), ("k8s", None, False)],
)
def test_runner_prints_the_allocation_hint_for_slurm_outside_a_job(fake_runtime, tmp_path, capsys, harness, job_id, shown):
    env = {"CLUSTERMAX_RUNS_ROOT": str(tmp_path / "results"), "CLUSTER_SLUG": "fixture"}
    if job_id is not None:
        env["SLURM_JOB_ID"] = job_id
    with (
        mock.patch.object(security, "find_runtime_root", return_value=fake_runtime),
        mock.patch.object(audit_runner.progress, "run_with_progress", side_effect=_finish()),
        mock.patch.object(audit_runner.audit_report, "render", return_value="report"),
        mock.patch.dict(audit_runner.os.environ, env),
    ):
        if job_id is None:
            audit_runner.os.environ.pop("SLURM_JOB_ID", None)
        assert audit_runner.run(category="hardware", resolved_target=security.SecurityTarget(harness, "bare-metal", True)) == 0

    out = capsys.readouterr().out
    assert ("salloc -N2 --gres=gpu:1 cmax audit" in out) == shown
    if shown:
        assert out.index("report") < out.index("SLURM_JOB_ID is not set")


def test_relative_output_dir_resolves_from_the_caller(fake_runtime, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    seen = []

    def finish(*args, **kwargs):
        seen.append(kwargs["env"]["RUN_RESULTS_DIR"])
        return 0, ""

    with (
        mock.patch.object(security, "find_runtime_root", return_value=fake_runtime),
        mock.patch.object(audit_runner.progress, "run_with_progress", side_effect=finish),
        pytest.raises(audit_runner.AuditError),
    ):
        audit_runner.run(resolved_target=security.SecurityTarget("standalone", "bare-metal", True), output_dir="out")
    assert seen == [str(tmp_path / "out")]
