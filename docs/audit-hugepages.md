# Huge-page evidence

The `full` and `hardware` profiles inspect THP `madvise` policy (`thp_madvise`)
and static HugeTLB pools (`static_hugepages`) on workers across standalone,
Slurm, and Kubernetes runs. Routine audit collection reads host counters without
changing host memory settings. Slurm streams the collector source to workers.
Kubernetes mounts host paths read-only and streams the collector into check pods.

The collector (`cmax/scripts/1-audit/checks/system/hugepages.py`) also supports
a separate `--collect-host --try-allocate` trial (`hugepage_allocation`). This
requires root, the real host root (`--root /`), an exclusive lock at
`/run/clustermax-hugepages.lock`, an idle default pool, at least 2 GiB of
available memory, and an explicitly approved idle host. It temporarily grows the
default HugeTLB pool by 1 GiB and attempts to restore the original pool on normal
completion, errors, `SIGINT`, `SIGTERM`, `SIGHUP`, and `SIGQUIT`. No program can
guarantee cleanup after `SIGKILL` or host failure. Do not run it on a production
host without a maintenance plan.

The regular audit never supplies `--try-allocate`. An unrun trial reports
`skipped` and remains neutral in scoring. `thp_madvise` passes only when every
effective THP policy on every reporting worker is `madvise` (otherwise `neutral`),
and `static_hugepages` reports `neutral` capacity when counters are present.
Missing counters or missing worker reports stay `unknown`. Partial worker
coverage sets `coverageComplete` to `false` and downgrades `pass` or `neutral`
results to `warning`, while unrun `hugepage_allocation` stays `skipped`. Tests
cover pool restoration, signal interruption, disabled trials, partial coverage,
and read-only Kubernetes transport.
