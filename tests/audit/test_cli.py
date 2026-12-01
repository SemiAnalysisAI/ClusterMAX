import contextlib
import importlib
from importlib.metadata import PackageNotFoundError
import io
import unittest
import argparse
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from cmax import audit_cli, __version__, audit_profiles, audit_runner, banner, cli, security, target_selection


class PublicCliTests(unittest.TestCase):
    def test_banner_is_excluded_from_non_live_output(self) -> None:
        for fields in (
            {"command": "audit", "show": True},
            {"command": "audit", "dry_run": True},
            {"command": "audit", "output_format": "yaml"},
            {"command": "audit", "output_file": "audit.yaml"},
            {"command": "other"},
        ):
            with self.subTest(fields=fields), mock.patch.object(
                banner, "print_banner"
            ) as rendered:
                cli._show_banner(argparse.Namespace(**fields))
            rendered.assert_not_called()
        with mock.patch.object(banner, "print_banner") as rendered:
            cli._show_banner(argparse.Namespace(command="audit", show=False))
        rendered.assert_called_once_with()

    def test_help_and_version_exit_without_a_banner(self) -> None:
        for args in (["--help"], ["--version"], ["audit", "--help"]):
            with self.subTest(args=args), mock.patch.object(
                banner, "print_banner"
            ) as rendered, contextlib.redirect_stdout(io.StringIO()), self.assertRaises(
                SystemExit
            ) as raised:
                cli.main(args)
            self.assertEqual(raised.exception.code, 0)
            rendered.assert_not_called()

    def test_audit_verbosity_has_level_one_as_its_minimum_and_default(self) -> None:
        self.assertEqual(cli._audit_verbosity(0), 1)
        self.assertEqual(cli._audit_verbosity(1), 1)
        self.assertEqual(cli._audit_verbosity(2), 2)
        self.assertEqual(cli._audit_verbosity(3), 3)


    def test_missing_command_error_shows_the_command_slot(self) -> None:
        with contextlib.redirect_stderr(io.StringIO()) as error, self.assertRaises(
            SystemExit
        ) as raised:
            cli.main([])

        self.assertEqual(raised.exception.code, 2)
        self.assertIn("usage: cmax [-h] [-v] command ...", error.getvalue())

    def test_version_flag_reports_package_version(self) -> None:
        for flag in ("-v", "-V", "--version"):
            with self.subTest(flag=flag), self.assertRaises(
                SystemExit
            ) as raised, contextlib.redirect_stdout(io.StringIO()) as out:
                cli.main([flag])
            self.assertEqual(raised.exception.code, 0)
            self.assertEqual(out.getvalue(), f"cmax {__version__}\n")

    def test_version_uses_matching_installed_metadata(self) -> None:
        import cmax
        from cmax._version import __version__ as source

        missing = PackageNotFoundError("clustermax")
        for installed, expected in ((f"{source}+build.1", f"{source}+build.1"), ("9.9.9", source), (missing, source)):
            with self.subTest(installed=installed):
                try:
                    with mock.patch("importlib.metadata.version", side_effect=[installed]):
                        self.assertEqual(importlib.reload(cmax).__version__, expected)
                finally:
                    importlib.reload(cmax)

    def test_unreleased_commands_are_rejected(self) -> None:
        for command in ("init", "performance", "run"):
            with self.subTest(command=command), contextlib.redirect_stderr(
                io.StringIO()
            ) as stderr, self.assertRaises(SystemExit) as raised:
                cli.main([command])
            self.assertEqual(raised.exception.code, 2)
            self.assertIn("invalid choice", stderr.getvalue())

    def test_full_and_security_audits_have_separate_help(self) -> None:
        with self.assertRaises(SystemExit) as full_exit, contextlib.redirect_stdout(
            io.StringIO()
        ) as full_out:
            cli.main(["audit", "--help"])
        with self.assertRaises(
            SystemExit
        ) as security_exit, contextlib.redirect_stdout(io.StringIO()) as security_out:
            cli.main(["audit", "security", "--help"])

        self.assertEqual(full_exit.exception.code, 0)
        self.assertEqual(security_exit.exception.code, 0)
        self.assertIn("Run the cluster configuration and health audit.", full_out.getvalue())
        self.assertNotIn("--exit-zero", full_out.getvalue())
        self.assertIn("focused, read-only security report", security_out.getvalue())
        self.assertIn("--exit-zero", security_out.getvalue())

    def test_security_shared_options_work_before_the_profile(self) -> None:
        args = cli.build_parser().parse_args(
            [
                "audit",
                "--vm",
                "-vv",
                "--show",
                "--yes",
                "security",
            ]
        )
        self.assertEqual(args.profile, "security")
        self.assertEqual(args.target, "vm")
        self.assertEqual(args.verbose, 2)
        self.assertTrue(args.show)
        self.assertTrue(args.assume_yes)

    def test_security_rejects_target_flags_across_the_profile_boundary(self) -> None:
        with contextlib.redirect_stderr(io.StringIO()) as stderr, self.assertRaises(
            SystemExit
        ) as raised:
            cli.main(["audit", "--vm", "security", "--slurm"])
        self.assertEqual(raised.exception.code, 2)
        self.assertIn("audit target flags are mutually exclusive", stderr.getvalue())

    def test_audit_show_lists_full_audit_checks_without_running(self) -> None:
        selected = security.SecurityTarget("standalone", "local")
        checks = [
            SimpleNamespace(
                key="gpu.count", title="GPU / Count", category="hardware"
            ),
            SimpleNamespace(
                key="gpu.memory", title="GPU / Memory", category="hardware"
            ),
        ]
        for flag in ("--show",):
            with self.subTest(flag=flag), mock.patch(
                "cmax.security.find_runtime_root", return_value=Path("/runtime")
            ), mock.patch.object(
                security, "detect_target", return_value=selected
            ), mock.patch(
                "cmax.audit_report.list_check_specs", return_value=checks
            ) as list_checks, mock.patch("cmax.audit_runner.run") as run, (
                contextlib.redirect_stdout(io.StringIO())
            ) as out:
                result = cli.main(["audit", flag])

            self.assertEqual(result, 0)
            self.assertEqual(
                out.getvalue(),
                "[hardware] Hardware (2 checks)\n"
                "  gpu.count: GPU / Count\n"
                "  gpu.memory: GPU / Memory\n",
            )
            list_checks.assert_called_once_with(
                Path("/runtime"), category=None, harness="standalone"
            )
            run.assert_not_called()

    def test_audit_show_uses_the_user_selected_standalone_target(self) -> None:
        selected = security.SecurityTarget("standalone", "container", True)
        with mock.patch.object(
            security, "detect_target", return_value=selected
        ) as detect, mock.patch(
            "cmax.audit_report.list_check_specs", return_value=[]
        ) as list_checks, contextlib.redirect_stdout(io.StringIO()):
            result = cli.main(["audit", "--container", "--show"])

        self.assertEqual(result, 0)
        detect.assert_called_once_with("container")
        list_checks.assert_called_once_with(
            mock.ANY, category=None, harness="standalone"
        )

    def test_category_show_lists_only_the_selected_category(self) -> None:
        target = security.SecurityTarget("standalone", "local")
        with mock.patch.object(
            security,
            "detect_target",
            return_value=target,
        ), mock.patch("cmax.audit_runner.run") as run, contextlib.redirect_stdout(
            io.StringIO()
        ) as out:
            result = cli.main(["audit", "hardware", "--show"])

        self.assertEqual(result, 0)
        self.assertIn("[hardware] Hardware (15 checks)", out.getvalue())
        self.assertNotIn("[versions]", out.getvalue())
        run.assert_not_called()

    def test_audit_delegates_to_the_minimal_runner(self) -> None:
        target = security.SecurityTarget("standalone", "local")
        with mock.patch.object(
            security, "detect_target", return_value=target
        ), mock.patch("cmax.audit_runner.run", return_value=0) as run:
            result = cli.main(["--repo", "/runtime", "audit", "-vv", "--yes"])
        self.assertEqual(result, 0)
        run.assert_called_once_with(
            repo="/runtime",
            verbosity=2,
            category=None,
            resolved_target=target,
        )

    def test_audit_runner_error_is_reported_as_a_cli_error(self) -> None:
        with mock.patch(
            "cmax.audit_runner.run",
            side_effect=audit_runner.AuditError("audit runner failed"),
        ), contextlib.redirect_stderr(io.StringIO()) as stderr, self.assertRaises(
            SystemExit
        ) as raised:
            cli.main(["audit", "--yes"])
        self.assertEqual(raised.exception.code, 2)
        self.assertIn("audit runner failed", stderr.getvalue())

    def test_audit_forwards_each_explicit_target(self) -> None:
        for flag, target in (
            ("--local", security.SecurityTarget("standalone", "local", True)),
            ("--vm", security.SecurityTarget("standalone", "vm", True)),
            ("--container", security.SecurityTarget("standalone", "container", True)),
            ("--standalone", security.SecurityTarget("standalone", "bare-metal", True)),
            ("--slurm", security.SecurityTarget("slurm", "slurm", True)),
            ("--k8s", security.SecurityTarget("k8s", "k8s", True)),
        ):
            with self.subTest(flag=flag), mock.patch.object(
                security, "detect_target", return_value=target
            ), mock.patch.object(
                target_selection, "prepare_target", return_value=target
            ), mock.patch("cmax.audit_runner.run", return_value=0) as run:
                result = cli.main(["audit", flag])
            self.assertEqual(result, 0)
            run.assert_called_once_with(
                repo=None,
                verbosity=1,
                category=None,
                resolved_target=target,
            )

    def test_each_category_profile_filters_the_report(self) -> None:
        selected = security.SecurityTarget("standalone", "local")
        for category in audit_profiles.AUDIT_CATEGORY_NAMES:
            with self.subTest(category=category), mock.patch.object(
                security, "detect_target", return_value=selected
            ), mock.patch.object(
                target_selection, "prepare_target", return_value=selected
            ), mock.patch(
                "cmax.audit_runner.run", return_value=0
            ) as run:
                result = cli.main(["audit", category, "-vv"])
            self.assertEqual(result, 0)
            run.assert_called_once_with(
                repo=None,
                verbosity=2,
                category=category,
                resolved_target=selected,
            )

    def test_category_profile_accepts_a_target(self) -> None:
        selected = security.SecurityTarget("slurm", "slurm", True)
        with mock.patch.object(
            security, "detect_target", return_value=selected
        ), mock.patch.object(
            target_selection, "prepare_target", return_value=selected
        ), mock.patch("cmax.audit_runner.run", return_value=0) as run:
            result = cli.main(["audit", "hardware", "--slurm"])

        self.assertEqual(result, 0)
        run.assert_called_once_with(
            repo=None,
            verbosity=1,
            category="hardware",
            resolved_target=selected,
        )

    def test_a_profile_target_rejects_a_parent_target(self) -> None:
        with contextlib.redirect_stderr(io.StringIO()) as stderr, self.assertRaises(
            SystemExit
        ) as raised:
            cli.main(["audit", "--k8s", "hardware", "--slurm"])

        self.assertEqual(raised.exception.code, 2)
        self.assertIn("audit target flags are mutually exclusive", stderr.getvalue())

    def test_audit_cancel_stops_before_the_runner(self) -> None:
        with mock.patch.object(
            target_selection,
            "prepare_target",
            side_effect=target_selection.TargetSelectionCancelled("audit canceled"),
        ), mock.patch("cmax.audit_runner.run") as run, contextlib.redirect_stderr(
            io.StringIO()
        ) as error:
            result = cli.main(["audit"])
        self.assertEqual(result, cli.AUDIT_CANCEL_EXIT)
        run.assert_not_called()
        self.assertIn("cmax: audit canceled", error.getvalue())

    def test_removed_options_and_target_subcommands_are_rejected(self) -> None:
        for argv in (
            ["audit", "-s"],
            ["audit", "security", "-s"],
            ["audit", "--kubeconfig", "/tmp/config"],
            ["audit", "security", "--refresh-minimums"],
            ["audit", "slurm"],
            ["audit", "local"],
        ):
            with self.subTest(argv=argv), contextlib.redirect_stderr(
                io.StringIO()
            ), self.assertRaises(SystemExit) as raised:
                cli.main(argv)
            self.assertEqual(raised.exception.code, 2)

    def test_security_output_dir_reaches_the_runner(self) -> None:
        target = security.SecurityTarget("standalone", "vm", True)
        with mock.patch.object(
            security, "detect_target", return_value=target
        ), mock.patch.object(
            target_selection, "prepare_target", return_value=target
        ), mock.patch.object(
            security, "sync_minimum_table", return_value=True
        ), mock.patch("cmax.audit_runner.run", return_value=0) as run:
            result = cli.main(["audit", "security", "--vm", "--output-dir", "/tmp/out"])
        self.assertEqual(result, 0)
        self.assertEqual(run.call_args.kwargs["output_dir"], "/tmp/out")

    def test_output_dir_is_a_security_option(self) -> None:
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as raised:
            cli.main(["audit", "--output-dir", "/tmp/out"])
        self.assertEqual(raised.exception.code, 2)

    def test_the_audit_parser_matches_the_shared_module(self) -> None:
        commands = next(
            action
            for action in cli.build_parser()._subparsers._group_actions[0]
            .choices["audit"]._actions
            if isinstance(action, cli.argparse._SubParsersAction)
        )
        self.assertEqual(
            list(commands.choices),
            [*audit_cli.PROFILE_NAMES, "review"],
        )


if __name__ == "__main__":
    unittest.main()
