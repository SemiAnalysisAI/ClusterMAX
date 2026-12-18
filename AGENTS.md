# ClusterMAX

This repository contains the ClusterMAX command-line interface.

## UX, DX and AX

- Cut taglines, helper text and secondary labels. If a screen needs them to make sense, fix the layout.
- Make the best decision that will elevate all three: the user experience (UX), developer experience (DX), and agent experience (AX) always, without breaking anything.

## Repository layout

- `cmax/` contains the Python runtime code.
- `cmax/scripts/1-audit/` contains the audit collectors, grading scripts, and bundled `minimum-versions.json`. Each harness has one collector (`cluster-audit-{k8s,slurm,standalone}.sh`) that sources `security-fleet.sh`; `cmax audit`, `cmax audit security`, and named profiles run that same collector and filter the report.
- `minimum-versions.json` (schema `2`) stores Ubuntu kernel CVE groups once under `kernelCves`. Read it through `minimum_versions.load()` or `expand()` to get per-kernel `packages` rows; the generator writes it through `compact()` (see `docs/minimum-versions.md`).
- `cmax/scripts/1-audit/checks/` contains modular fabric, GPU, and system checks.
- `cmax/scripts/1-audit/audit.values.schema.json` is the JSON Schema for `audit.values.json`. Update it in the same change as the fields it covers; `tests/audit/test_merge_audit.py` validates `merge_audit.py` output against it.
- `tests/audit/` contains the automated audit tests, fixtures, and test helpers.

## New and ported commands

Every command that runs against a cluster or host target gets the host role
guard (`cmax/host_role.py`). The guard stops a standalone run on a cluster
node and a Slurm run from a compute node. A target flag, `--run-here`, or
`--yes` answers it, and the warning still prints.

- Add the target options with `_add_target_confirmation_options(parser, noun=...)`
  in `cmax/cli.py`. `noun` names the work in the messages, for example `"benchmark"`.
- Select the target with `target_selection.prepare_target(..., noun=...)`.
- A command that runs nothing on a target (for example, it reads saved files)
  goes in `HOST_ROLE_EXEMPT_COMMANDS` with a comment that says why.

`test_every_cli_command_has_the_host_role_guard` walks the whole parser tree
and fails for a command that does neither.

## Comments

Keep comments brief and explain only non-obvious invariants or why code exists.
Never write a comment that is longer than the command or block that it describes.

## Writing tests

- Test observable behavior, contracts, and real failure modes. Execute real
  code and parsers against realistic inputs; do not add source-grep,
  static-mirror, or prose/wording-pin tests unless they guard an explicit
  external contract that cannot execute in CI.
- Keep the test diff proportional to the code diff. Add the smallest test that
  fails if the fix is reverted, and merge overlapping cases into compact
  `@pytest.mark.parametrize` or table-driven tests rather than copy-pasting
  near-identical test functions.
- Cover each branch once. Do not add duplicate tests for the same branch, tests
  for trivial helpers or constants that end-to-end tests already exercise, or
  defensive checks for impossible states.
- Keep tests hermetic. Isolate mocked tool paths (such as `nvidia-smi` and
  `docker`), signal handlers, optional imports, and environment state so every
  test passes on GPU and bare-metal hosts as well as CI without leaking state.

## Tests on cluster hosts

`tests/conftest.py` applies to every test directory. It hides the host's Slurm,
Kubernetes, container, GPU, and fabric tools from PATH, removes `SLURM_*`,
`SLURMD_*`, and `KUBERNETES_*` variables, and makes host role detection return
unknown. It also makes `urllib.request.urlopen` fail and points
`XDG_CACHE_HOME` at a temporary directory, so `cmax audit`'s default
minimum-table fetch never reaches the network or the user's cache. The suite
then runs the same on a laptop, a CI runner, a login node, a compute node
under `srun`, and a pod. Stub a tool or set a variable in the
test that needs it. Put tests for a new module in a new `tests/<module>/`
directory; they get the same isolation.

## Audit tests

Put audit tests, fixtures, and test helpers in `tests/audit/`.

Tests that grade against the bundled `minimum-versions.json` read floors,
branches, ladders, and package fixes from the table, so the daily refresh can
raise, add, or retire them without breaking tests. Pin literal versions only
against a fixture table.

Install `pytest`, `pytest-xdist`, and `jsonschema`; `pyproject.toml` runs pytest with `-n auto --maxprocesses=8`. Keep code compatible with Python 3.10+ (CI runs the full suite on Python 3.10).

Run the full suite with:

```bash
python3 -m pytest -q
```

List the test files that cover a change with:

```bash
python3 .github/scripts/select_tests.py --base origin/master
```

Pull requests run only the selected tests. Pushes to `master`, the nightly run,
and pull requests with the `full-tests` label run the full suite.
When changing `.github/requirements/*.in`, recompile from inside `.github/requirements/`
with `uv pip compile` (using the flags in the lockfile header) and keep `setuptools`
pins aligned across `pyproject.toml`, `release.in`, and `release.txt`.
Run `python3 tools/check_public_data.py` and `git diff --check` before submitting changes.

After you complete all work, write the final user summary in accordance with [ASD-STE100 Simplified Technical English](https://www.asd-ste100.org/assets/files/ASD-STE100_ISSUE9.pdf).
