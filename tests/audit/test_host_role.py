import argparse
import io
import subprocess
from pathlib import Path
from unittest import mock

import pytest

from cmax import cli, host_role, security, target_selection

SLURM_CLIENT = frozenset({"sbatch", "scontrol"})


def facts(**values) -> host_role.HostFacts:
    values.setdefault("environ", {})
    return host_role.HostFacts(**values)


def answers(*values):
    remaining = iter(values)
    prompts: list[str] = []

    def read(prompt: str) -> str:
        prompts.append(prompt)
        value = next(remaining)
        if isinstance(value, BaseException):
            raise value
        return value

    read.prompts = prompts
    return read


ROLE_CASES = {
    "slurm login node": (facts(commands=SLURM_CLIENT), host_role.SLURM_LOGIN),
    "slurm login node inside salloc": (
        facts(environ={"SLURM_JOB_ID": "1234"}, commands=SLURM_CLIENT, slurm_node=False),
        host_role.SLURM_LOGIN,
    ),
    "slurm login pod on kubernetes": (
        facts(environ={"KUBERNETES_SERVICE_HOST": "10.0.0.1"}, commands=SLURM_CLIENT),
        host_role.SLURM_LOGIN,
    ),
    "slurm compute node over ssh": (
        facts(processes=frozenset({"slurmd"}), commands=SLURM_CLIENT),
        host_role.SLURM_COMPUTE,
    ),
    "slurm job step with a private pid namespace": (
        facts(
            environ={"SLURM_JOB_ID": "1235", "SLURMD_NODENAME": "gpu-001"},
            commands=SLURM_CLIENT,
        ),
        host_role.SLURM_COMPUTE,
    ),
    "slurm node found by the controller": (
        facts(commands=SLURM_CLIENT, slurm_node=True),
        host_role.SLURM_COMPUTE,
    ),
    "slurm worker pod on kubernetes": (
        facts(
            environ={"KUBERNETES_SERVICE_HOST": "10.0.0.1"},
            processes=frozenset({"slurmd"}),
            commands=SLURM_CLIENT,
        ),
        host_role.SLURM_COMPUTE,
    ),
    "single-node slurm cluster head node": (
        facts(
            environ={"SLURM_JOB_ID": "1236", "SLURMD_NODENAME": "node-0"},
            processes=frozenset({"slurmd", "slurmctld"}),
            commands=SLURM_CLIENT,
        ),
        host_role.SLURM_LOGIN,
    ),
    "kubernetes worker host": (
        facts(
            processes=frozenset({"kubelet"}),
            paths=frozenset({"/var/lib/kubelet/config.yaml"}),
        ),
        host_role.K8S_NODE,
    ),
    "k3s agent host": (facts(processes=frozenset({"k3s-agent"})), host_role.K8S_NODE),
    "kubernetes node with a stopped kubelet": (
        facts(paths=frozenset({"/etc/kubernetes/kubelet.conf"})),
        host_role.K8S_NODE,
    ),
    "kubernetes pod": (
        facts(environ={"KUBERNETES_SERVICE_HOST": "10.0.0.1"}),
        host_role.K8S_POD,
    ),
    "operator laptop with kubectl": (
        facts(commands=frozenset({"kubectl"})),
        host_role.UNKNOWN,
    ),
    "standalone vm": (facts(), host_role.UNKNOWN),
}


@pytest.mark.parametrize("case", ROLE_CASES)
def test_host_roles_match_collected_host_types(case: str) -> None:
    observed, expected = ROLE_CASES[case]

    assert host_role.classify(observed).kind == expected


def test_role_summary_names_the_evidence() -> None:
    role = host_role.classify(
        facts(environ={"SLURMD_NODENAME": "gpu-001"}, processes=frozenset({"slurmd"}))
    )

    assert role.summary == (
        "Slurm compute node (SLURMD_NODENAME is set; slurmd is running)"
    )
    assert host_role.HostRole(host_role.UNKNOWN).summary == ""


@pytest.mark.parametrize(
    ("harness", "kind", "hint"),
    [
        ("standalone", host_role.SLURM_COMPUTE, "cmax audit --slurm"),
        ("standalone", host_role.SLURM_LOGIN, "cmax audit --slurm"),
        ("standalone", host_role.K8S_NODE, "cmax audit --k8s"),
        ("standalone", host_role.K8S_POD, "cmax audit --k8s"),
        ("slurm", host_role.SLURM_COMPUTE, "From a Slurm login node"),
    ],
)
def test_guard_names_the_command_to_run_instead(
    harness: str, kind: str, hint: str
) -> None:
    found = host_role.guard(harness, host_role.HostRole(kind))

    assert found is not None
    assert hint in found.instead


@pytest.mark.parametrize(
    ("harness", "kind"),
    [
        ("standalone", host_role.UNKNOWN),
        ("slurm", host_role.SLURM_LOGIN),
        ("k8s", host_role.K8S_POD),
        ("k8s", host_role.SLURM_COMPUTE),
    ],
)
def test_expected_runs_have_no_guard(harness: str, kind: str) -> None:
    assert host_role.guard(harness, host_role.HostRole(kind)) is None


def test_collect_reads_processes_paths_and_commands(tmp_path: Path) -> None:
    for pid, name in (("1", "systemd"), ("42", "kubelet"), ("self", "slurmd")):
        (tmp_path / pid).mkdir()
        (tmp_path / pid / "comm").write_text(f"{name}\n")

    processes = host_role._running_processes(tmp_path)
    observed = host_role.collect(
        {},
        which=lambda name: "/usr/bin/kubectl" if name == "kubectl" else None,
        exists=lambda path: path == "/var/lib/kubelet/config.yaml",
        processes=processes,
    )

    assert processes == frozenset({"kubelet"})
    assert observed.paths == frozenset({"/var/lib/kubelet/config.yaml"})
    assert observed.commands == frozenset({"kubectl"})
    assert observed.slurm_node is None
    assert host_role._running_processes(tmp_path / "missing") == frozenset()


@pytest.mark.parametrize(
    ("result", "expected"),
    [
        (subprocess.CompletedProcess([], 0, "NodeName=gpu-001 Arch=x86_64\n", ""), True),
        (subprocess.CompletedProcess([], 1, "", "Node gpu-001 not found\n"), False),
        (subprocess.CompletedProcess([], 1, "Node gpu-001 not found\n", ""), False),
        (subprocess.CompletedProcess([], 1, "", "Unable to contact slurm controller\n"), None),
    ],
)
def test_controller_lookup_finds_a_node_hidden_by_the_pid_namespace(
    result: subprocess.CompletedProcess[str], expected: bool | None
) -> None:
    with mock.patch.object(
        host_role.socket, "gethostname", return_value="gpu-001.cluster.local"
    ), mock.patch.object(host_role.subprocess, "run", return_value=result) as run:
        observed = host_role.collect(
            {},
            which=lambda name: f"/usr/bin/{name}" if name == "scontrol" else None,
            exists=lambda _path: False,
            processes=(),
        )

    assert observed.slurm_node is expected
    assert run.call_args.args[0] == ["/usr/bin/scontrol", "show", "node", "-o", "gpu-001"]


def test_controller_lookup_is_skipped_when_slurmd_is_visible() -> None:
    with mock.patch.object(host_role.subprocess, "run") as run:
        observed = host_role.collect(
            {},
            which=lambda name: f"/usr/bin/{name}",
            exists=lambda _path: False,
            processes=("slurmd",),
        )

    run.assert_not_called()
    assert host_role.classify(observed).kind == host_role.SLURM_COMPUTE


COMPUTE = host_role.HostRole(host_role.SLURM_COMPUTE, ("slurmd is running",))
LOGIN_POD = host_role.HostRole(
    host_role.SLURM_LOGIN, ("scontrol is in PATH",), ("Kubernetes pod", "container")
)
STANDALONE = security.SecurityTarget("standalone", "bare-metal", False)
EXPLICIT_STANDALONE = security.SecurityTarget("standalone", "bare-metal", True)


def prepare(target=STANDALONE, role=COMPUTE, **options):
    output = io.StringIO()
    options.setdefault("interactive", False)
    with mock.patch.object(security, "local_environment", return_value="bare-metal"):
        selected = target_selection.prepare_audit_target(
            target,
            command="cmax audit --standalone",
            stream=output,
            environ={},
            host_role=role,
            **options,
        )
    return selected, output.getvalue()


def test_standalone_on_a_compute_node_stops_without_a_terminal() -> None:
    output = io.StringIO()
    with mock.patch.object(security, "local_environment", return_value="bare-metal"):
        with pytest.raises(target_selection.TargetSelectionError) as error:
            target_selection.prepare_audit_target(
                STANDALONE,
                command="cmax audit --standalone",
                stream=output,
                environ={},
                interactive=False,
                host_role=COMPUTE,
            )

    text = output.getvalue()
    assert "Host role: Slurm compute node (slurmd is running)" in text
    assert "From a Slurm login node, run: cmax audit --slurm" in text
    assert host_role.ISSUE_URL in text
    assert "pass the target flag, --run-here, or --yes" in str(error.value)


@pytest.mark.parametrize(
    ("target", "kwargs", "phrase"),
    [
        (STANDALONE, {"assume_yes": True, "interactive": False}, "Host role check: accepted with --yes"),
        (STANDALONE, {"assume_yes": True, "interactive": True}, "Host role check: accepted with --yes"),
        (STANDALONE, {"run_here": True, "interactive": False}, "Host role check: accepted with --run-here"),
        (EXPLICIT_STANDALONE, {"interactive": False}, "Host role check: accepted with the target flag"),
    ],
)
def test_host_role_mismatch_overrides(target, kwargs, phrase: str) -> None:
    reader = answers()
    selected, text = prepare(target=target, reader=reader, **kwargs)
    assert selected == target
    assert phrase in text
    assert reader.prompts == []


def test_explicit_target_skips_the_mismatch_menu_in_a_terminal() -> None:
    reader = answers("y")
    selected, text = prepare(target=EXPLICIT_STANDALONE, interactive=True, reader=reader)
    assert selected == EXPLICIT_STANDALONE
    assert len(reader.prompts) == 1
    assert reader.prompts[0].startswith("Run this audit?")
    assert "Host role check: accepted with the target flag" in text


def test_interactive_run_asks_twice_and_ignores_unknown_answers() -> None:
    reader = answers("y", "invalid", "c", "y")
    selected, _text = prepare(interactive=True, reader=reader)
    assert selected == STANDALONE
    assert reader.prompts[-2:] == [
        "Host role mismatch: [Enter] cancel, [c] continue here, [r] detection looks wrong: ",
        "Run a standalone audit on this compute node anyway? [y/N]: ",
    ]
    assert len(reader.prompts) == 4


@pytest.mark.parametrize("values", [("",), ("c", ""), ("c", "n"), (EOFError(),), ("c", KeyboardInterrupt())])
def test_interactive_guard_cancels_without_running(values) -> None:
    with pytest.raises(target_selection.TargetSelectionCancelled):
        prepare(interactive=True, reader=answers(*values))


def test_report_preview_is_a_local_allowlist_and_does_not_confirm() -> None:
    output = io.StringIO()
    role = host_role.HostRole(
        host_role.SLURM_COMPUTE,
        ("slurmd is running", "SLURMD_NODENAME=private-host", "token=secret"),
        ("Kubernetes pod", "private-cluster"),
    )
    host_role.report_preview("standalone", role, stream=output)
    report = output.getvalue()
    assert "slurmd is running" in report
    assert "private-host" not in report
    assert "private-cluster" not in report
    assert "secret" not in report
    assert "nothing has been uploaded" in report
    assert host_role.ISSUE_URL in report

    ask = answers("r", "")
    with mock.patch.object(host_role.subprocess, "run") as run:
        with pytest.raises(target_selection.TargetSelectionCancelled):
            prepare(interactive=True, reader=ask)
    run.assert_not_called()
    assert len(ask.prompts) == 2


def test_mixed_cluster_preflight_behavior() -> None:
    # Unreachable K8s leaves Slurm as the only interface (both non-interactive and interactive).
    with mock.patch.object(target_selection, "_slurm_details", return_value=()), mock.patch.object(
        target_selection, "_kubernetes_details", side_effect=target_selection.TargetSelectionError("unreachable")
    ):
        selected, text = prepare(security.SecurityTarget("slurm", "slurm"), role=LOGIN_POD, interactive=False)
        assert selected.harness == "slurm"
        assert "only reachable interface" in text
        ask = answers("y")
        prepare(security.SecurityTarget("slurm", "slurm"), role=LOGIN_POD, interactive=True, reader=ask)
        assert len(ask.prompts) == 1

    # Explicit interface does not probe the other scheduler.
    with mock.patch.object(target_selection, "_slurm_details", return_value=()), mock.patch.object(
        target_selection, "_kubernetes_details"
    ) as kubernetes:
        prepare(security.SecurityTarget("slurm", "slurm", True), role=LOGIN_POD, interactive=False)
    kubernetes.assert_not_called()

    # Non-interactive mixed cluster without --yes refuses.
    with mock.patch.object(target_selection, "_slurm_details", return_value=()), mock.patch.object(
        target_selection, "_kubernetes_details", return_value=()
    ):
        with pytest.raises(target_selection.TargetSelectionError, match="Select --slurm or --k8s"):
            prepare(security.SecurityTarget("slurm", "slurm"), role=LOGIN_POD, interactive=False)

    # Mixed compute pod still asks double confirmation after interface choice.
    compute_pod = host_role.HostRole(COMPUTE.kind, COMPUTE.evidence, ("Kubernetes pod",))
    ask = answers("s", "c", "y")
    with mock.patch.object(target_selection, "_slurm_details", return_value=()), mock.patch.object(
        target_selection, "_kubernetes_details", return_value=()
    ):
        prepare(security.SecurityTarget("slurm", "slurm"), role=compute_pod, interactive=True, reader=ask)
    assert len(ask.prompts) == 3


@pytest.mark.parametrize("answer,harness", [("s", "slurm"), ("k", "k8s")])
def test_mixed_cluster_asks_for_interface_and_shows_context(answer: str, harness: str) -> None:
    with mock.patch.object(target_selection, "_slurm_details", return_value=()), mock.patch.object(
        target_selection, "_kubernetes_details", return_value=()
    ):
        selected, text = prepare(
            security.SecurityTarget("slurm", "slurm"), role=LOGIN_POD, interactive=True, reader=answers(answer, "y")
        )
    assert selected.harness == harness
    assert selected.explicit
    assert "Both Slurm and Kubernetes are reachable" in text
    assert "Host role: Slurm login node" in text
    assert "Runtime context: Kubernetes pod, container" in text


@pytest.mark.parametrize("answer", ["", EOFError(), KeyboardInterrupt()])
def test_mixed_cluster_can_cancel(answer) -> None:
    with mock.patch.object(target_selection, "_slurm_details", return_value=()), mock.patch.object(
        target_selection, "_kubernetes_details", return_value=()
    ), pytest.raises(target_selection.TargetSelectionCancelled):
        prepare(security.SecurityTarget("slurm", "slurm"), role=LOGIN_POD, interactive=True, reader=answers(answer))


@pytest.mark.parametrize(
    ("interactive", "harness", "role"),
    [
        (False, "slurm", LOGIN_POD),
        (True, "slurm", LOGIN_POD),
        (False, "k8s", LOGIN_POD),
        (True, "k8s", LOGIN_POD),
        (False, "slurm", host_role.HostRole(COMPUTE.kind, COMPUTE.evidence, ("Kubernetes pod",))),
    ],
)
def test_yes_keeps_auto_detected_interface_on_mixed_cluster(interactive: bool, harness: str, role) -> None:
    ask = answers()
    with mock.patch.object(target_selection, "_slurm_details", return_value=()), mock.patch.object(
        target_selection, "_kubernetes_details", return_value=()
    ):
        selected, text = prepare(
            security.SecurityTarget(harness, harness), role=role,
            interactive=interactive, assume_yes=True, reader=ask,
        )
    assert selected.harness == harness
    assert ask.prompts == []
    assert f"auto-detected {harness}, accepted with --yes" in text


def test_runtime_context_classification() -> None:
    role = host_role.classify(host_role.HostFacts(
        environ={"SLURMD_NODENAME": "private-host", "KUBERNETES_SERVICE_HOST": "private-ip"},
        processes=frozenset({"slurmd"}), paths=frozenset({"/.dockerenv"}),
    ))
    assert role.kind == host_role.SLURM_COMPUTE
    assert role.context == ("Kubernetes pod", "container")
    assert "private-host" not in role.summary

    # Service account mount marks a pod even without KUBERNETES_SERVICE_HOST.
    pod_facts = host_role.collect(
        {}, which=lambda name: f"/usr/bin/{name}" if name == "sbatch" else None,
        exists=lambda path: path in host_role.POD_PATHS, processes=(),
    )
    pod_role = host_role.classify(pod_facts)
    assert pod_role.kind == host_role.SLURM_LOGIN
    assert pod_role.context == ("Kubernetes pod",)
    assert host_role.may_have_both_interfaces(pod_role)

    container_role = host_role.classify(host_role.HostFacts(
        environ={}, processes=frozenset(), paths=frozenset({"/.dockerenv"}),
    ))
    assert container_role.context == ("container",)


def test_slurm_audit_from_a_compute_node_is_guarded() -> None:
    target = security.SecurityTarget("slurm", "slurm", False)
    with mock.patch.object(
        target_selection, "_slurm_details", return_value=(("Target", "Slurm cluster"),)
    ):
        with pytest.raises(target_selection.TargetSelectionError) as error:
            prepare(target=target)

    assert "Run the Slurm audit from a login node" in str(error.value)


def test_slurm_audit_from_a_login_node_runs() -> None:
    target = security.SecurityTarget("slurm", "slurm", True)
    login = host_role.HostRole(host_role.SLURM_LOGIN, ("sbatch is in PATH",))
    with mock.patch.object(
        target_selection, "_slurm_details", return_value=(("Target", "Slurm cluster"),)
    ):
        selected, text = prepare(target=target, role=login)

    assert selected == target
    assert "Host role: Slurm login node (sbatch is in PATH)" in text
    assert "cmax:" not in text


def test_standalone_on_an_unknown_host_runs() -> None:
    selected, text = prepare(
        target=EXPLICIT_STANDALONE, role=host_role.HostRole(host_role.UNKNOWN),
    )

    assert selected == EXPLICIT_STANDALONE
    assert "Host role" not in text
    assert "Warning" not in text


@pytest.mark.parametrize(
    ("selected", "detected", "flag"),
    [
        ("bare-metal", "vm", "--vm"),
        ("bare-metal", "container", "--container"),
        ("vm", "bare-metal", "--standalone"),
        ("container", "vm", "--vm"),
    ],
)
def test_explicit_host_type_is_checked_against_detection(
    selected: str, detected: str, flag: str
) -> None:
    target = security.SecurityTarget("standalone", selected, True)
    with mock.patch.object(security, "local_environment", return_value=detected):
        details = dict(target_selection.target_details(target))

    assert f"(use {flag})" in details["Warning"]


def test_auto_detected_host_type_has_no_mismatch_warning() -> None:
    target = security.SecurityTarget("standalone", "vm")
    with mock.patch.object(security, "local_environment", return_value="bare-metal"):
        details = dict(target_selection.target_details(target))

    assert "Warning" not in details


@pytest.mark.parametrize("flag", ["--run-here", "--allow-cluster-node"])
def test_cli_passes_run_here(flag: str, capsys) -> None:
    target = security.SecurityTarget("standalone", "bare-metal", True)
    with mock.patch.object(security, "detect_target", return_value=target), mock.patch.object(
        target_selection, "prepare_target", return_value=target
    ) as prepared, mock.patch.object(
        security, "sync_minimum_table", return_value=True
    ), mock.patch("cmax.audit_runner.run", return_value=0):
        result = cli.main(["--repo", "/runtime", "audit", "--standalone", flag])
    assert result == 0
    assert prepared.call_args.kwargs["run_here"] is True
    if flag == "--allow-cluster-node":
        with pytest.raises(SystemExit):
            cli.main(["audit", "--help"])
        text = capsys.readouterr().out
        assert "--run-here" in text
        assert "--allow-cluster-node" not in text


@pytest.mark.parametrize(
    ("ping_ok", "harness"),
    [(True, "slurm"), (False, "k8s")],
)
def test_slurm_login_pod_on_kubernetes_selects_slurm(ping_ok: bool, harness: str) -> None:
    with mock.patch.dict(
        "os.environ", {"KUBERNETES_SERVICE_HOST": "10.0.0.1"}, clear=True
    ), mock.patch.object(
        security.shutil, "which", side_effect=lambda name: f"/usr/bin/{name}"
    ), mock.patch.object(security, "_command_ok", return_value=ping_ok) as ping:
        target = security.detect_target()

    assert target.harness == harness
    ping.assert_called_once_with(["scontrol", "ping"])


def test_kubernetes_pod_without_slurm_client_selects_k8s() -> None:
    with mock.patch.dict(
        "os.environ", {"KUBERNETES_SERVICE_HOST": "10.0.0.1"}, clear=True
    ), mock.patch.object(security.shutil, "which", return_value=None), mock.patch.object(
        security, "_command_ok"
    ) as ping:
        assert security.detect_target().harness == "k8s"

    ping.assert_not_called()


# Slinky runs Slurm on Kubernetes. Each part of the cluster has its own role.
SLINKY = {
    "login pod": (
        facts(environ={"KUBERNETES_SERVICE_HOST": "10.0.0.1"}, commands=SLURM_CLIENT),
        host_role.SLURM_LOGIN,
        {"slurm": False, "standalone": True},
    ),
    "slurmd pod": (
        facts(
            environ={"KUBERNETES_SERVICE_HOST": "10.0.0.1", "SLURMD_NODENAME": "slinky-0"},
            processes=frozenset({"slurmd"}),
            commands=SLURM_CLIENT,
        ),
        host_role.SLURM_COMPUTE,
        {"slurm": True, "standalone": True},
    ),
    "kubernetes node that hosts the slurmd pod": (
        facts(processes=frozenset({"kubelet", "slurmd"})),
        host_role.SLURM_COMPUTE,
        {"slurm": True, "standalone": True},
    ),
    "operator machine with kubectl": (
        facts(commands=frozenset({"kubectl"})),
        host_role.UNKNOWN,
        {"k8s": False, "standalone": False},
    ),
}


@pytest.mark.parametrize("case", SLINKY)
def test_slinky_roles_and_guards(case: str) -> None:
    observed, expected, guarded = SLINKY[case]
    role = host_role.classify(observed)

    assert role.kind == expected
    for harness, expected_guard in guarded.items():
        assert (host_role.guard(harness, role) is not None) is expected_guard


def test_every_cli_command_has_the_host_role_guard() -> None:
    assert cli.host_role_unguarded_commands(cli.build_parser()) == []


def test_unguarded_command_and_stale_exemption_are_reported() -> None:
    parser = cli.build_parser()
    commands = next(
        action for action in parser._actions
        if isinstance(action, argparse._SubParsersAction)
    )
    commands.add_parser("bench", prog="cmax bench")
    guarded = commands.add_parser("burn", prog="cmax burn")
    cli._add_target_confirmation_options(guarded, noun="burn-in")

    assert cli.host_role_unguarded_commands(parser) == ["cmax bench"]
    assert guarded.parse_args([]).host_role_noun == "burn-in"
    with mock.patch.object(
        cli, "HOST_ROLE_EXEMPT_COMMANDS", cli.HOST_ROLE_EXEMPT_COMMANDS | {"cmax gone"}
    ):
        assert cli.host_role_unguarded_commands(cli.build_parser()) == [
            "cmax gone (exempt, but no such command)"
        ]


def test_target_flags_match_the_cli() -> None:
    assert host_role.TARGET_FLAGS == {f"--{name}" for name in cli.AUDIT_TARGET_NAMES}


def test_guard_messages_name_the_command_and_its_work() -> None:
    found = host_role.guard(
        "standalone", COMPUTE, noun="benchmark", command="cmax bench"
    )

    assert found.reason.startswith("This host looks like a Slurm compute node. A standalone benchmark")
    assert found.instead == "From a Slurm login node, run: cmax bench --slurm"
    assert "standalone benchmark" in found.prompt


def test_prepare_target_guards_any_command() -> None:
    output = io.StringIO()
    with mock.patch.object(security, "local_environment", return_value="bare-metal"):
        with pytest.raises(target_selection.TargetSelectionError) as error:
            target_selection.prepare_target(
                STANDALONE,
                command="cmax bench --standalone",
                noun="benchmark",
                stream=output,
                environ={},
                interactive=False,
                host_role=COMPUTE,
            )

    text = output.getvalue()
    assert "# ClusterMAX benchmark target" in text
    assert "From a Slurm login node, run: cmax bench --slurm" in text
    assert "--standalone --slurm" not in text
    assert "pass the target flag, --run-here, or --yes" in str(error.value)


def test_kubelet_process_alone_suggests_yes_for_a_local_cluster() -> None:
    # kind, minikube, and k3d show a kubelet process with no kubelet files.
    role = host_role.classify(facts(processes=frozenset({"kubelet"})))
    found = host_role.guard("standalone", role, noun="benchmark", command="cmax run nccl")

    assert found is not None
    assert "local kind, minikube, or k3d cluster" in found.note
    assert "--yes" in found.note
    with pytest.raises(host_role.HostRoleRefused, match="local kind, minikube, or k3d"):
        host_role.confirm(
            "standalone", role, noun="benchmark", command="cmax run nccl",
            reader=lambda _: "", stream=io.StringIO(), terminal=False,
        )


@pytest.mark.parametrize(
    "observed",
    [
        facts(
            processes=frozenset({"kubelet"}),
            paths=frozenset({"/var/lib/kubelet/config.yaml"}),
        ),
        facts(processes=frozenset({"k3s-agent"})),
        facts(paths=frozenset({"/etc/kubernetes/kubelet.conf"})),
    ],
)
def test_real_node_evidence_gets_no_local_cluster_hint(observed) -> None:
    found = host_role.guard("standalone", host_role.classify(observed))

    assert found is not None
    assert found.note == ""
