# Audit parity PR stack for cmax 0.3.0

This stack added the initial audit parity scope for the `cmax 0.3.0` public
release, following [PR #41](https://github.com/SemiAnalysisAI/ClusterMAX/pull/41).
All PRs in the table below merged to `master`, and additional PRs through `#105`
landed before the `v0.3.0` tag.
Each user-facing PR added its entry to `docs/releases/0.3.0.md`; `#70` also
added the entry for `#74`.

| PR | Scope |
|---|---|
| [#42](https://github.com/SemiAnalysisAI/ClusterMAX/pull/42) | Streamed worker transport, vendor-scoped GPU discovery, CI for the stack |
| [#43](https://github.com/SemiAnalysisAI/ClusterMAX/pull/43) | Tenant GPU pod defaults and admission |
| [#44](https://github.com/SemiAnalysisAI/ClusterMAX/pull/44) | Kubernetes scheduling policy inventory |
| [#45](https://github.com/SemiAnalysisAI/ClusterMAX/pull/45) | All-node storage consistency |
| [#46](https://github.com/SemiAnalysisAI/ClusterMAX/pull/46) | THP policy, HugeTLB inventory, explicit allocation-trial interface |
| [#47](https://github.com/SemiAnalysisAI/ClusterMAX/pull/47) | RDMA resource configuration and per-rail evidence |
| [#48](https://github.com/SemiAnalysisAI/ClusterMAX/pull/48) | Compute-worker Slurm evidence and SSH probe scope |
| [#49](https://github.com/SemiAnalysisAI/ClusterMAX/pull/49) | Bounded observability discovery and isolation checks |
| [#50](https://github.com/SemiAnalysisAI/ClusterMAX/pull/50) | QEMU and VMSCAPE report parity |
| [#65](https://github.com/SemiAnalysisAI/ClusterMAX/pull/65) | PwnEscape coverage of every worker and control-plane host (based on #50) |
| [#71](https://github.com/SemiAnalysisAI/ClusterMAX/pull/71) | Host-level security minimums graded on every GPU host (based on #65) |
| [#69](https://github.com/SemiAnalysisAI/ClusterMAX/pull/69) | NVIDIA GA firmware ranges for every listed NIC and DPU family (based on #71) |
| [#70](https://github.com/SemiAnalysisAI/ClusterMAX/pull/70) | Test consolidation, shared Kubernetes node listing, comment cleanup (based on #69) |
| [#74](https://github.com/SemiAnalysisAI/ClusterMAX/pull/74) | Read-only Kubernetes audit RBAC fix (based on `master`, independent of the stack) |

Merge order on `master`: #41, #42 through #50, #65, #71, #69, #70, #74.

## Validation

Every branch passed its full test suite and the public-data check before merge.
CI results and review findings remain on each PR.

## Release boundaries

Live Slurm and Kubernetes audits ran on the PR branch heads, and their results
stay private. The stable release gate requires a smoke test on the target master
commit.

Routine huge-page collection is read-only. The separate allocation trial requires
explicit opt-in (`--try-allocate`) and an approved idle host. Tenant pod
admission checks create temporary test pods only in the `full` and
`orchestration` profiles.

The stack preserved PwnEscape, Bad Epoll, cache validation, Ready-node
selection, the stable publication workflow, and the separate security-only
collectors shipped in 0.3.0. In PR #129, those separate security collectors were
unified into one `cluster-audit-<harness>.sh` collector per harness with a
shared `security-fleet.sh` stage.
The stack did not export private provider results, credentials, dashboards,
benchmark campaigns, draft security runners, or private Git history.

These PRs did not merge unrelated public contributor PRs, dispatch publication,
create release tags, or upload to PyPI.
