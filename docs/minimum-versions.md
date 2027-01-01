# Minimum version table, sync, and Ubuntu kernel CVE grading

ClusterMAX grades component versions against a committed minimum version table, publishes that table over GitHub Pages for installed clients, and evaluates Ubuntu kernel CVEs from tracker-backed per-kernel rows.

## Source of truth and publishing

`cmax/scripts/1-audit/minimum-versions.json` (schema version `2`) is the source of truth for all graded minimum versions. `cmax/scripts/1-audit/minimum_versions.py` is the single reader used by checks and shell collectors; setting `CLUSTERMAX_MINIMUM_VERSIONS` points it to an explicit file path.

Schema `2` stores each per-kernel Ubuntu CVE group once, under `components.<ubuntuRelease>.kernelCves.<kernelGroup>`: the group carries `cve`, `priority`, and `discovered`, and `kernels` maps each kernel source package to only the row fields its name and the group do not imply. The reader's `expand()` rebuilds the per-kernel `packages` rows (`linuxSctpSendallAws6_8`) that graders read, deriving `kernelFamily`, `kernelFlavors`, and the USN `source`/`url` from the package name and notice id. The generator writes through `compact()`, which moves a row only when `expand()` rebuilds it exactly. Clients that understand only schema `1` reject the published table and keep grading against their installed copy.

### Daily refresh

`.github/workflows/minimum-versions-refresh.yml` runs daily at 07:17 UTC (and on manual dispatch) and invokes `cmax/minimum_refresh.py` against machine-readable upstream feeds:

- NVIDIA CSAF bulletins (`NVIDIA/product-security`), CUDA redistributable manifests, and the NVIDIA HPC SDK release index
- OSV (`api.osv.dev`) for `runc` and `containerd` ladders
- Canonical Ubuntu Security Notices, Canonical OSV records (`canonical/ubuntu-security-notices`), and the `ubuntu-cve-tracker` Git repository
- Docker Engine release notes (`docker/docs`), AMD graphics security bulletins, and Linux kernel CNA records with `kernel.org` changelogs

The refresh fails closed if any populated component extracts empty, if a released Ubuntu kernel fix regresses (a per-kernel row the tracker later marks `not-affected` follows the tracker), if a discovered kernel CVE GA row disappears, or if the serialized JSON exceeds `TABLE_SIZE_LIMIT` (3 MiB). When a source restates a confirmed fix as a later one, the refresh keeps the earlier fix: a kernel CNA mainline fix moved from `X-rcN` to `X`, or an Ubuntu kernel row whose newer ABI no USN confirms yet. After running `pytest -q tests/audit/`, the workflow opens or updates a pull request from `automation/minimum-versions` whenever policy values or fix-availability evidence change, or when the committed table reaches `maxAgeDays - 2` days (8 days under the default 10-day `maxAgeDays` limit).

For below-minimum versions, `minimum_versions.py` applies a 3-UTC-calendar-day grace period (`gracePeriodDays`, default `3`) starting on the later of bulletin publication and confirmed fix availability; enforcement begins on the fourth UTC calendar day. Entries with unconfirmed fix availability pass with an upgrade reminder until availability is confirmed.

For `runc` and `containerd`, a matching advisory always fails, even during a grace period. An introduced range with no upper bound remains open within the affected module. For containerd, the table ends that range before the first prerelease of the next module. A `limit` excludes the boundary release without identifying a fix. A branch newer than the table returns `unknown` unless an advisory applies.

### GitHub Pages publishing

`.github/workflows/minimum-versions-publish.yml` runs on pushes to `master` that modify the table or publish scripts, on `minimum-versions-refresh` completion, and on a daily 08:43 UTC safety-net schedule. It runs `.github/scripts/minimum_pages.py`, signs the output with `actions/attest-build-provenance`, and deploys a single file via GitHub Pages OIDC (`pages: write`, `id-token: write`):

- Machine-readable JSON: `https://semianalysisai.github.io/ClusterMAX/minimum-versions.json`
- Human-readable table: `https://www.clustermax.ai/minimum-versions`

Publishing copies every component block verbatim and adds two top-level UTC timestamps:

| Field | Source | Behavior |
| --- | --- | --- |
| `refreshed` | Latest successful `minimum-versions-refresh` completion time | Advances daily even when no minimum changes; falls back to the previously published `refreshed` stamp or `generated`, clamped to at least `generated` and `changed`. |
| `changed` | `generated` timestamp of the oldest consecutive Git revision of `minimum-versions.json` with identical minimum values | Moves only when minimum values change; metadata or timestamp-only refreshes leave it unchanged. |

## Launch-time sync

`cmax/cli.py` calls `security.sync_minimum_table()` before every live `cmax audit` scope by default, using `cmax/minimum_sync.py`. On success, it sets `CLUSTERMAX_MINIMUM_VERSIONS` for the current process to the validated cached file.

| Control | Behavior |
| --- | --- |
| Default (`cmax audit ...`) | Fetches the published table over HTTPS before running checks. |
| `--no-fetch-minimums` | Skips launch-time sync and grades against the installed table. |
| `CLUSTERMAX_MINIMUM_VERSIONS` | Pins an explicit table file path and skips launch-time sync. |
| `CLUSTERMAX_MINIMUMS_URL` | Overrides the default HTTPS URL (`https://semianalysisai.github.io/ClusterMAX/minimum-versions.json`). |

### Transport, caching, and guards

- **HTTPS and size cap**: `minimum_sync.py` requires `https://` on both the initial URL and the final post-redirect URL, with a 15-second timeout and a 4 MiB client limit (`MAX_BYTES = 4 * 1024 * 1024`). `minimum_refresh.py` enforces a 3 MiB serialization limit (`TABLE_SIZE_LIMIT`) to preserve headroom below the client limit.
- **Conditional GET and user cache**: Fetched tables are written atomically to `$XDG_CACHE_HOME/clustermax/minimum-versions.json` (or `~/.cache/clustermax/minimum-versions.json`). HTTP `ETag` and `Last-Modified` validators are stored per URL in `minimum-versions.http.json` and sent as `If-None-Match` and `If-Modified-Since`. A `304 Not Modified` response skips body transfer and re-validates the cached file; if local validation fails, validators are cleared for the next run.
- **Forward-only guard**: A fetched or cached table whose `generated` timestamp is older than the installed table is rejected.
- **Kernel-group and release retention guard**: `supports_release_checks()` in `cmax/security.py` rejects a published or cached table that omits required release mappings (`linuxBadEpoll`, `linuxBadEpollNvidia617`, `linuxFragnesiaNvidia617`, `linuxFragnesia`, `linuxKvmSvm`, `containerd`, `connectxFirmware.gaRanges`) or any Ubuntu kernel CVE group GA row present in the installed table.
- **Offline fallback and staleness warning**: `sync()` never raises. When the fetch fails, the audit grades against the last valid cached table if it is at least as new as the installed table and passes retention checks; otherwise it uses the installed table. After a failed fetch, `stale_warning()` prints a warning if the active table's `refreshed` stamp (or `generated` when `refreshed` is absent) is older than 7 days (`STALE_AFTER_DAYS = 7`) or missing. The audit continues either way.

## NVIDIA driver branches

`nvidia_driver_minimums()` keeps the highest fix per branch across the NVIDIA driver bulletins. A newer bulletin that skips a branch below its newest listed branch retires that branch, because NVIDIA tells users of an earlier branch with no listed update to upgrade to the latest branch. A CVE record does not mark a skipped branch unaffected: its `defaultStatus` applies only inside each listed product and branch entry. A retired branch moves from `branches` to `retiredBranches`, with the bulletin that skipped it. `verify()` accepts that move, because a retired branch fails every release. `nvidia_driver_verdict()` fails every release on a retired branch and reports the minimum of the next listed branch. A branch that no bulletin lists stays `unknown`. A researcher can also show that a listed fix does not work. Stealthium exploited ForgePtr (`CVE-2026-47501`) on 610.43.02 and 610.57.04, which bulletin 5861 lists as fixed, so only R615 `615.71.09` fixes it. `NVIDIA_UNCONFIRMED_FIXES` records this, and every listed branch below R615 goes to `unfixedBranches` with the lowest listed branch at or above R615 to upgrade to, so the entry survives a later bulletin that retires R615. `bulletinBranches` keeps each driver bulletin's own fixes. `nvidia_driver_cve_findings()` reads the NvRoot and ForgePtr thresholds from `bulletinBranches["5861"]`, so a later bulletin cannot move or erase them, and a branch newer than every 5861 branch clears NvRoot at its published floor. `nvidia_driver_verdict()` fails every release on an unfixed branch and reports the minimum of the branch to upgrade to.

## Ubuntu kernel CVE grading and discovery

### Per-kernel CVE grading (`ubuntu_kernel_cves.py`)

`cmax/scripts/1-audit/ubuntu_kernel_cves.py` grades running Ubuntu kernels (`22.04` / `ubuntuJammy` GA `5.15`, `24.04` / `ubuntuNoble` GA `6.8`, `26.04` / `ubuntuResolute` GA `7.0`) strictly from the CVE groups present in `minimum-versions.json`. Each group is either a per-kernel `kernelGroup` (named or discovered) or a GA-only `allowUnfixed` `linux` row (`generic` and `generic-64k`).

The grader parses `<x.y.z>-<abi>-<flavor>` and selects the unique row matching `kernelFamily` and `kernelFlavors`. When a container reports a release that ships no kernel of the running family, the grader checks whether exactly one other supported Ubuntu release lists a per-kernel row for that family and flavor and grades against that release.

| Tracker state | Audit verdict | Notes |
| --- | --- | --- |
| `released` | `pass` or `fail` | Compares running ABI against fixed `abi`; below-minimum ABIs check `active_grace_period()` before failing. |
| `needed`, `pending`, `deferred` | `pass` | No fix shipped, so no update can fix the kernel. Listed in `ubuntuUnfixedCves`. |
| `ignored` | `fail` | Kernel is end of life; move to a supported kernel. |
| `not-affected`, `DNE` | `pass` | Checked and unaffected (`DNE` packages omit rows in the table). |
| `needs-triage` or other | `unknown` | Unverified tracker state. Missing or ambiguous rows in a per-kernel group or for a GA kernel also return `unknown`. |

### Automatic tracker discovery (`minimum_refresh.py`)

Alongside named kernel CVE specs (`linuxSctpSendall`, `linuxIpv4InetOptUaf`, `linuxOpenvswitchNestedActions`, `linuxCgroupWriteback`), `minimum_refresh.py` discovers severe Ubuntu kernel CVEs automatically from a shallow clone of `https://git.launchpad.net/ubuntu-cve-tracker` (`active`, `retired`, and `ignored` directories):

- **Window**: Active CVEs published on or after `max(now - 30 days, 2026-10-01)` (`UBUNTU_KERNEL_DISCOVERY_WINDOW_DAYS = 30`, `UBUNTU_KERNEL_DISCOVERY_SINCE = "2026-10-01"`).
- **Severity criteria**: Ubuntu tracker priority `critical` (selected immediately, CVSS threshold `0.0`), or priority `high` with a CVSS v3 base score of at least `9.0` computed from Canonical's OSV record (`canonical/ubuntu-security-notices/main/osv/cve/<year>/UBUNTU-<CVE>.json`).
- **Release filter**: Must list `linux` on at least one of `jammy`, `noble`, or `resolute` with a state other than `DNE` or `not-affected`.
- **Table output**: Emits per-kernel rows (stored in `kernelCves`, see above) under `kernelGroup: linuxCve<year>_<number>` with `"discovered": true`, excluding `linux-riscv*` packages because they reuse the `generic` flavor string. The package list, states, and priority come from the same tracker file that selected the CVE, because the Ubuntu security API can lag it by hours on a new CVE. A released fix still comes from OSV. Discovered rows accept `needs-triage` during refresh; named specs reject `needs-triage`.
- **Retention**: Once added, a discovered CVE stays in the table on subsequent refreshes after leaving the 30-day window, preserving released fixes and grace records. Each refresh rereads its tracker file, and the CVE is removed when the tracker lowers its priority below the policy (a `high` CVE also when its CVSS v3 score falls below 9.0). A missing tracker file or score keeps it. The refresh pull request lists such CVEs as `removed`.

### Named advisory graders (`bad_epoll.py` and `sctp_sendall.py`)

- **Bad Epoll and Fragnesia (`cmax/scripts/1-audit/bad_epoll.py`)**: Evaluates `CVE-2026-46242` (Bad Epoll) and `CVE-2026-46300` (Fragnesia / Dirty Frag, verifying combined coverage with `CVE-2026-43284` and `CVE-2026-43500`). Maps Ubuntu 24.04 GA `6.8.0-*-generic` (`linux`), 22.04 HWE `6.8.0-*-generic` (`linux-hwe-6.8`, `~22.04.` suffix), 26.04 GA `7.0.0-*-generic` (`linux`), and 24.04 NVIDIA `6.17.0-*-nvidia`/`nvidia-64k` (`linux-nvidia-6.17`). Requires `dpkg` package evidence for the running kernel matching `[uihrp]i` (so held `hi` and removal-selected installed packages still grade), an accepted source package (`linux`/`linux-signed` or matching HWE/NVIDIA source), and matching `/proc/version_signature` Ubuntu metadata and ABI. Any `livepatch` state other than `none` returns `unknown` and requires CVE-specific patch evidence.
- **SCTP `SCTP_SENDALL` (`cmax/scripts/1-audit/sctp_sendall.py`)**: Passive grader for `CVE-2026-46227` (opens no SCTP socket). Grades Ubuntu generic kernels (`5.15.0` ABI `>= 186`, `6.8.0` ABI `>= 136`) and upstream stable branches (`6.6.140`, `6.12.90`, `6.18.32`, `7.0.9`). Non-generic vendor flavors stay `unknown` and enumerate required provider evidence (distribution, flavor, ABI, source package version, fix commit presence, livepatch state); `ubuntu_kernel_cves.py` separately grades `linuxSctpSendall` across all Ubuntu kernel source packages from the minimum table. Any `livepatch` state other than `none` or `not-supported` sets `localKernelStatus` to `unknown`. When virtualization or container guest status is detected (`WORKER_VIRT_GUEST != "false"` or `WORKER_VIRT_TYPE != "none"`), the overall status is `host-version-required`.
