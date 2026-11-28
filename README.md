# ClusterMAX

`cmax` is a CLI for auditing GPU cluster configuration, health, and security.

## Quick start

```bash
uv venv
source .venv/bin/activate
uv pip install clustermax
cmax audit security
```

## Directory structure

```text
cmax/                        CLI entry points, target selection, report formatting, minimum-version sync
cmax/scripts/1-audit/        Audit collectors (k8s, slurm, standalone), grading scripts, bundled minimum-versions.json
cmax/scripts/1-audit/checks/ Modular fabric, GPU, and system checks
docs/                        Technical notes and policies
tests/                       Automated test suite and fixtures
tools/                       Public-data check script
```

## Dependencies

- Python >= 3.10
- `prompt-toolkit>=3.0.52,<4`
- `PyYAML>=6`
- Dev extras (`dev`): `build>=1`, `pytest>=8`, `pytest-xdist>=3`

## CLI options

### Top-level (`cmax`)

| Option | Description |
|---|---|
| `-h`, `--help` | Show help and exit. |
| `-v`, `-V`, `--version` | Show installed version and exit. |

### Commands

| Command | Description |
|---|---|
| `cmax audit` | Run the full cluster configuration, health, and security audit. |
| `cmax audit security` | Run the read-only security audit (`versions` and `isolation`). Exits with code 2 on critical findings. |
| `cmax audit <profile>` | Run one profile: `versions`, `isolation`, `hardware`, `software`, `containers`, `orchestration`, `networking`, `storage`, `health`, or `access`. |
| `cmax audit review [PATH]` | Review a saved audit directory, `audit.values.json`, or `audit.out` (defaults to the newest saved audit). |

### Audit options (`cmax audit`, `cmax audit security`, `cmax audit <profile>`)

| Option | Description |
|---|---|
| `--show` | List included checks for the target without running them. |
| `--local`, `--vm`, `--container`, `--standalone`, `--slurm`, `--k8s` | Select the audit target explicitly (mutually exclusive; auto-detected when omitted). |
| `-y`, `--yes` | Accept the reported target, host role check, and interface check without prompting. |
| `--run-here` | Run on this host even when it looks like a cluster node that does not fit the target (still prints the warning). |
| `--no-fetch-minimums` | Skip fetching the published minimum-version table at launch and grade against the cached or bundled table. |
| `-v`, `--verbose` | Increase report detail (default `-v`; repeat up to `-vvv`). |

### Additional options for `cmax audit security`

| Option | Description |
|---|---|
| `--dry-run` | Resolve the security audit plan without running checks. |
| `-o yaml`, `--output yaml` | Print the `--dry-run` plan as YAML (requires `--dry-run`). |
| `--output-file PATH` | Write `--dry-run -o yaml` output to a new file. |
| `--output-dir DIR` | Write audit logs and reports to a new directory (default: `~/.clustermax/audit/<timestamp>/`). |
| `--exit-zero` | Return exit code 0 even when critical findings are reported. |

### Review options (`cmax audit review [PATH]`)

| Option | Description |
|---|---|
| `-v`, `--verbose` | Increase report detail (default `-v`; repeat up to `-vvv`). |
| `--command COMMAND` | Run `summary`, `all`, `passes`, `show`, `find`, `raw`, or `paths` and exit. Repeatable. |
| `--no-interactive` | Print the saved audit report and exit without opening the interactive prompt. |

## Security audit table

Grading minimums and vendor advisories are published in the [ClusterMAX minimum-versions table](https://www.clustermax.ai/minimum-versions).

At launch, every live `cmax audit` run fetches the latest machine-readable table from [minimum-versions.json](https://semianalysisai.github.io/ClusterMAX/minimum-versions.json) and caches it in `~/.cache/clustermax/` (or `$XDG_CACHE_HOME/clustermax/`). When offline or when `--no-fetch-minimums` is passed, the CLI grades against the cached or bundled table.
