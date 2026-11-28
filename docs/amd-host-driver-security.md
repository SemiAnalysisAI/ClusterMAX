# AMD host-driver security evidence

The audit treats AMD Linux GPU Driver releases separately from ROCm releases.
[AMD-SB-6034](https://www.amd.com/en/resources/product-security/bulletin/amd-sb-6034.html)
specifies driver 31.40 for CVE-2026-43603 on nine Instinct models. The daily
generator reads the affected models, minimums, CVEs, and dates into `amdDriver`.
Existing ROCm requirements are unchanged.

## Evidence and grading

The host check reads the loaded module version and source fingerprint from
`/sys/module/amdgpu`. It compares them with `modinfo` for the installed module.
An installed update does not pass while an older module remains loaded.

Automatic grading currently supports Debian/Ubuntu vendor packages:

- Prebuilt modules must belong to an installed package.
- DKMS modules must match the built module for the running kernel. Their source
  `dkms.conf` must belong to the installed `amdgpu-dkms` package.
- The installed package version must have exactly one repository origin in the
  local APT metadata, under `https://repo.radeon.com/amdgpu/<release>/ubuntu`.
  Candidate versions and installer package versions are not evidence.
- The loaded and installed module versions and source fingerprints must match.

The evaluator compares that vendor release with the minimum for the affected GPU
and writes the result under `securityVersions.amdDriver`. When `rocm-smi` and
`amd-smi` are unavailable or return unusable values, the host check identifies
Instinct models from `/sys/bus/pci/devices/*/product_name` and `lspci`. On mixed
inventories, an unassessed or unidentified GPU prevents a pass while any proven
below-minimum GPU still fails. Grace periods are enforced per Instinct model
from each model's bulletin release date.

Missing or conflicting evidence reports `unknown`, with a provider-evidence
finding. This includes RPM installations, inaccessible host package metadata,
custom builds, unlisted hardware, and distribution backports. A provider must
supply evidence that identifies the affected host, loaded build, and applicable
vendor or distribution fix. The check has no automatic attestation override.

The audit does not compare raw 6.x module versions or ROCm versions against
31.40. It does not run exploit code, install packages, or reload modules. The
single-host evaluator grades the inspected host; Slurm and Kubernetes cluster
audits merge per-host `amdDriver` verdicts across every GPU host via
`security_fleet.py`, reporting the worst host and marking the fleet `unknown` if
any GPU host is unread or the fleet grader fails. Package metadata and source
fingerprints provide operational evidence and do not constitute cryptographic
attestation against a compromised host.

## Validation limits

Tests use synthetic package and host evidence plus a trimmed AMD bulletin
fixture. The parser was also checked against the live bulletin. No AMD GPU host
was available for a hardware integration test.
