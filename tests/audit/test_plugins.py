import argparse
import sys
import types
from importlib.metadata import EntryPoint
from unittest import mock

import pytest

from cmax import audit_runner, cli, plugins, security, target_selection

TARGET = security.SecurityTarget("standalone", "vm", True)


class Hook:
    show = ("  extra: one more check",)
    plan = "extra:\n  enabled: true\n"

    def __init__(self, calls):
        self.calls = calls

    def run(self, target, audit):
        self.calls.append(("before", target))
        code = audit()
        self.calls.append(("after", code))
        return max(code, 3)


def fake_plugin(calls):
    def add_commands(parser, sub):
        parser.add_argument("--extra-top", action="store_true")
        bench = sub.add_parser("bench", prog="cmax bench", help="Run benchmarks.")
        cli._add_target_confirmation_options(bench, noun="benchmark")
        bench.set_defaults(plugin_main=lambda args, rest, _: calls.append(("bench", rest)) or 7)
        raw = sub.add_parser("raw", prog="cmax raw", aliases=["r"], add_help=False)
        raw.set_defaults(plugin_main=lambda args, rest, _: calls.append(("raw", rest)) or 0)
        sub.add_parser("logs", prog="cmax logs", help="Inspect saved logs.").set_defaults(
            plugin_main=lambda *_: 0
        )

    def audit_hook(args, parser):
        if args.audit_category == "security" and args.extra_check:
            return Hook(calls)
        return None

    return types.SimpleNamespace(
        add_commands=add_commands,
        add_audit_options=lambda audit: audit.set_defaults(extra_check=False),
        add_security_options=lambda p: p.add_argument("--extra-check", action="store_true"),
        audit_hook=audit_hook,
        host_role_exempt={"cmax logs", "cmax raw"},
        banner_commands={"bench"},
    )


@pytest.fixture
def calls(monkeypatch):
    found = []
    monkeypatch.setattr(plugins, "load", lambda: (fake_plugin(found),))
    return found


def test_entry_points_load_by_name(monkeypatch) -> None:
    monkeypatch.setitem(sys.modules, "cmax_fake_plugin", types.SimpleNamespace(b="B", a="A"))
    points = [
        EntryPoint(name, f"cmax_fake_plugin:{name}", plugins.GROUP) for name in ("b", "a")
    ]
    monkeypatch.setattr(plugins, "entry_points", lambda group: points if group == plugins.GROUP else [])
    assert plugins.load.__wrapped__() == ("A", "B")


def test_added_command_prog_is_cmax_name(monkeypatch) -> None:
    monkeypatch.setattr(plugins, "load", lambda: (types.SimpleNamespace(
        add_commands=lambda parser, sub: sub.add_parser("extra"),
    ),))
    parser = cli.build_parser()
    sub = next(a for a in parser._actions if isinstance(a, argparse._SubParsersAction))
    assert sub.choices["extra"].prog == "cmax extra"


def test_plugin_commands_run_and_are_listed(calls, capsys) -> None:
    assert cli.main(["bench", "--run-here", "x"]) == 7
    assert calls == [("bench", ["x"])]
    with pytest.raises(SystemExit):
        cli.main(["--help"])
    assert "  bench  Run benchmarks." in capsys.readouterr().out
    assert cli.build_parser().parse_args(["--extra-top", "logs"]).extra_top


def test_plugin_commands_get_raw_arguments_and_aliases(calls) -> None:
    assert cli.main(["raw", "-h", "--x"]) == 0
    assert cli.main(["r", "y"]) == 0
    assert calls == [("raw", ["-h", "--x"]), ("raw", ["y"])]


def test_plugin_banner_commands(calls) -> None:
    with mock.patch("cmax.banner.print_banner") as rendered:
        cli._show_banner(argparse.Namespace(command="bench"))
        cli._show_banner(argparse.Namespace(command="logs"))
    rendered.assert_called_once_with()


def test_plugin_commands_keep_the_host_role_guard(calls, monkeypatch) -> None:
    assert cli.host_role_unguarded_commands(cli.build_parser()) == []

    def unguarded(parser, sub):
        sub.add_parser("run", prog="cmax run")

    monkeypatch.setattr(plugins, "load", lambda: (fake_plugin(calls), types.SimpleNamespace(
        add_commands=unguarded, host_role_exempt={"cmax gone"},
    )))
    assert cli.host_role_unguarded_commands(cli.build_parser()) == [
        "cmax run", "cmax gone (exempt, but no such command)",
    ]


def test_hook_wraps_the_security_run(calls) -> None:
    with mock.patch.object(security, "detect_target", return_value=TARGET), mock.patch.object(
        target_selection, "prepare_target", return_value=TARGET
    ), mock.patch.object(security, "sync_minimum_table"), mock.patch.object(
        audit_runner, "run", return_value=2
    ) as run:
        assert cli.main(["audit", "security", "--vm", "--extra-check"]) == 3
        assert calls == [("before", TARGET), ("after", 2)]
        assert run.call_args.kwargs["exit_on_fail"] is True
        calls.clear()
        assert cli.main(["audit", "security", "--vm"]) == 2
        assert calls == []


def test_hook_adds_show_and_plan_lines(calls, capsys) -> None:
    with mock.patch.object(security, "detect_target", return_value=TARGET), mock.patch(
        "cmax.audit_report.list_check_specs", return_value=[]
    ), mock.patch("cmax.audit_report.format_check_specs", return_value="checks"), mock.patch.object(
        security, "find_runtime_root"
    ), mock.patch.object(security, "format_security_plan_yaml", return_value="plan: 1\n"):
        assert cli.main(["audit", "security", "--vm", "--show", "--extra-check"]) == 0
        assert capsys.readouterr().out == "checks\n  extra: one more check\n"
        assert cli.main(["audit", "security", "--vm", "--dry-run", "-o", "yaml", "--extra-check"]) == 0
        assert capsys.readouterr().out == "plan: 1\nextra:\n  enabled: true\n"


def test_audit_options_reach_every_audit(calls) -> None:
    args = cli.build_parser().parse_args(["audit", "versions"])
    assert args.extra_check is False
