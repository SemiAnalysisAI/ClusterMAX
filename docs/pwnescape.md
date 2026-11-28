# PwnEscape kernel evidence

The PwnEscape check is passive. It reads kernel and package facts and does not
send probe traffic, open devices, or execute an exploit.

## Upstream kernels

The [Linux CNA record](https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2026/99xxx/CVE-2026-99999.json)
lists fixed stable releases for 5.10, 5.15, 6.1, 6.6, 6.12, 6.18, and 7.2,
and the mainline fix in 7.3. Exact upstream release strings are compared only
within their stable branch. Exact releases from 7.3.0 onward include the mainline
fix. Other exact upstream releases from 2.6.27 through 7.2 use the CNA's default
affected status unless their own branch has a listed fixed release.

For example, an upstream `6.8.12` is affected. An Ubuntu version signature that
ends in `6.8.12` does not establish the Ubuntu package's patch status.
Distribution suffixes and release candidates never use the upstream comparison.

## Ubuntu kernels

The check supports these image and source-package pairs:

| Ubuntu release | Running image | Source package |
|---|---|---|
| 24.04 | `6.8.0-<ABI>-generic` | `linux` or `linux-signed` |
| 24.04 | `6.17.0-<ABI>-nvidia-64k` | `linux-nvidia-6.17` or `linux-signed-nvidia-6.17` |
| 26.04 | `7.0.0-<ABI>-generic` | `linux` or `linux-signed` |
| 22.04 HWE | `6.8.0-<ABI>-generic` | `linux-hwe-6.8` or `linux-signed-hwe-6.8` |

The collector reads `/etc/os-release`, `/proc/version_signature`, and the
installed source-package identity for `linux-image-$(uname -r)`. The package
version must agree with the running image's ABI and version signature. A newer
installed image, another source package, or an unmapped flavor ABI does not
match. Held packages are accepted when their installation state is valid.

The daily minimum refresh tracks `linuxPwnescape` for Ubuntu 24.04 (`linux`),
26.04 (`linux`), and 22.04 HWE (`linux-hwe-6.8`). The grader reads matching
CVE-specific entries from `cmax/scripts/1-audit/minimum-versions.json` by CVE
and source package through the minimum-table reader. It makes no per-host
network requests.

The shipped `minimum-versions.json` records released security minimums from the
[Ubuntu tracker](https://ubuntu.com/security/CVE-2026-99999): `6.8.0-149.149`
for 24.04 (`USN-9022-1`), `7.0.0-43.43` for 26.04 (`USN-9018-1`), and
`6.8.0-149.149~22.04.1` for 22.04 HWE (`USN-9066-1`).

- `needed` and `pending` report a local failure for a verified running image.
  A pending build is never used as a passing minimum.
- `released` compares the complete source-package version within the mapped
  train. The ABI, upload revision, and HWE suffix are all preserved in the
  comparison.
- `ignored` reports `out-of-support` when the tracker note explicitly indicates
  end-of-life (`end-of-life` or `eol`), and `unknown` otherwise.
- Missing identity evidence, unknown vendor states, malformed records, custom
  builds, and unmapped flavors remain `unknown`. Non-generic distribution
  flavors record kernel distribution, flavor, ABI, source package, and the
  provider evidence needed to verify upstream fix commit
  `6785011f8b16abf40b1e9d8b2e332232b3e68822`.

The refresh rejects an unknown PwnEscape state or the loss of a previously
released PwnEscape fix. Future refreshes follow the reviewed minimum-table
publication path.

## Host and livepatch limits

A VM, container, or unresolved virtualization model returns
`host-version-required` for the hidden physical host even when the visible
kernel's local verdict is known, except when the local verdict is
`out-of-support`. Active or unreadable livepatch state requires CVE-specific
evidence, turns `pass` and `fail` local verdicts into `unknown`, and leaves
`out-of-support` unchanged.

Every reachable worker, login, and control-plane host is graded. An affected
host fails the fleet; an unreadable host or undiscovered control plane yields
`coverage-incomplete` and blocks a fleet pass. Each host record retains its
Ubuntu identity evidence and vendor state.

The same passive host-facts collection (`pwnescape-host-facts.sh`) also feeds
the fleet-scope SCTP `SCTP_SENDALL`, Fragnesia, Januscape, and AMD KVM
(`kvmSvm`) checks. The collector performs no device opens and sends no probe
traffic, and `host_fleet.py` grades all five host-kernel checks across every
host it reached, including the login host and every control-plane host.

This check provides advisory-based version evidence and does not
cryptographically verify the running binary. A provider with a private backport
must supply CVE-specific evidence. Device absence and disabled user namespaces
do not prove that this CVE is fixed.
