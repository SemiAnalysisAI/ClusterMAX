# AMD software readiness

The standalone, Slurm and Kubernetes collectors record ROCm Validation Suite
(RVS) results in `audit_data.gpus.amd.rvs` in `audit.values.json`. The result
describes packages visible on the sampled worker. On Kubernetes, facts from
the host root take precedence over facts from the driver container.
This check does not grade GPU health or establish readiness on other nodes.

## When the check runs

The worker looks for `rvs` on `PATH` and in `ROCM_BIN_DIR` (default
`/opt/rocm/bin`). It runs no RVS command unless PCI sysfs shows an AMD display
or compute device and `timeout` is available. Each version and help probe has
a five-second limit and a two-second grace period before forced termination.
The worker requests `rvs -r 1` only if help advertises the test level option.
The diagnostic has a 60-second limit and a five-second grace period.
The collector never requests the default configuration or a higher level.

RVS selects the installed configuration for the GPU. Operators must keep the
vendor's software-only level 1 configuration because the collector does not
inspect its contents. The [AMD example](https://github.com/ROCm/ROCmValidationSuite/blob/master/rvs/conf/MI300X/levels/rvs_level_1.conf)
uses the ROCm Configuration Qualification Tool (RCQT) to check dependencies
and a package list. Some images omit developer or driver packages by design.

## How to read the result

The record retains `installed`, `path`, `version` and `confDir`. `diagR1`
contains the status, and `detail` explains it. `exitCode` contains the status
of the diagnostic or the help probe that stopped collection. It is null if
neither ran. The worker classifies the full output, then encodes the last
16 KiB for transport. `output` contains the decoded text. Operators should
review this text for local information before sharing it.

| Status | Meaning |
| --- | --- |
| `pass` | Both RCQT actions report PASS. Both show positive installed counts and zero missing packages. The dependency total matches the installed count and no version mismatches occur. |
| `fail` | RVS reports an execution error or package failure. A later zero or PASS cannot clear a missing package or a mismatch. |
| `inconclusive` | RVS exits successfully without complete, recognized evidence, or the worker record cannot support a pass. |
| `missing` | The worker cannot find RVS. |
| `unsupported` | The worker lacks `timeout`, the level interface or a suitable configuration. |
| `timeout` | The help probe or diagnostic returns 124 or 137. A kill signal can also produce 137. |
| `not-applicable` | The worker cannot see an AMD GPU in PCI sysfs. |
| `untested` | The collector has no worker result. Older records may omit `diagR1` entirely. |

`python3 -m pytest -q tests/audit/test_rvs_readiness.py tests/audit/test_k8s_collector.py`
tests synthetic PCI devices, command responses and the precedence of host facts.
These tests cannot verify the installed configuration, output or package policy on a real AMD worker.
