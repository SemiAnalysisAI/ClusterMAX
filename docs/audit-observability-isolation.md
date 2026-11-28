# Observability tenant isolation

The `observability-isolation` check (`security-observability-isolation`) runs in the
full, `security`, and `isolation` audit profiles and stores sanitized results under
`audit_data.security.observability`.

The summary `discovery` source label covers the canonical checkable endpoints selected
for checking. Endpoints beyond the eight-target cap do not contribute to that label.
Discovery still records all detected platforms (`platforms_detected`) and skipped-target
counts (`targets_skipped`). URL aliases that differ only by trailing slash are
deduplicated and consume a single target slot.

Slurm and standalone audits discover query backends from collected monitoring evidence
(`audit_data.healthChecks.monitoringStack`), local listening sockets (`ss -tln` or
`netstat -tln`), and local process names (`ps -eo comm=`), without inspecting Kubernetes
Services. Kubernetes audits run from an operator host, so they skip local sockets,
local processes, and loopback audit endpoints; they inspect non-loopback monitoring
evidence and Services in the selected kube context (`kubectl get svc -A -o json`).
Per-node exporters (`node-exporter`, `dcgm-exporter`) and non-query services are
recorded as platform inventory evidence and excluded from tenant-isolation checks.

Before probing discovered Kubernetes Services, the CLI checks whether each distinct
Service hostname resolves from the operator host. Service names that do not resolve
locally are recorded in `unassessed_targets` (with the Service URL, platform, and
reason) and skipped during probing so they remain separate from unreachable endpoints.

Set `CLUSTERMAX_OBS_TARGETS` to a comma- or whitespace-separated list of approved
HTTP(S) endpoints to bypass discovery. Set `CLUSTERMAX_OBS_DISCOVER` to `0`, `false`, or
`no` to disable auto-discovery when `CLUSTERMAX_OBS_TARGETS` is unset. Set
`CMAX_OWN_NAMESPACE` to the audited tenant namespace when it differs from `default`.

The CLI issues bounded, anonymous, read-only HTTP `GET` requests. It never runs deletion
operations or modifies backend configuration; the admin API check sends a `GET` to
`/api/v1/admin/tsdb/delete_series` and inspects the status code. It verifies TLS
certificates against the host trust store and refuses redirects except a single
same-host HTTP-to-HTTPS upgrade that preserves hostname, port (including implicit 80 to
443), path, and query string.

Each run checks at most 8 unique targets (`MAX_TARGETS = 8`) in discovery order
(`audit`, `sockets`, `processes`, `k8s-services`) or operator-supplied order, with
limits of 448 total requests, 2 proxied Grafana data sources per target, 4 seconds per
request, 60 seconds of unanswered time per target, and 240 seconds of unanswered time
per run. Extra targets beyond the cap and checks cut short by request or
unanswered-time limits increment `targets_skipped`. Use `CLUSTERMAX_OBS_TARGETS` to
check remaining approved endpoints in batches of eight or fewer.

Confirmed exposure (cross-tenant series visible across `account`, `org_id`, `tenant`,
`project`, or non-infrastructure `namespace` labels; unauthenticated query reads; or an
exposed unauthenticated admin API) grades `CRITICAL` (`FAIL` in the audit report), even
when other targets are skipped or unassessed. A `PASS` requires at least one answered
query with no confirmed exposure, no skipped targets, and no unassessed targets. Absent
targets, unreachable endpoints, reachable endpoints that refuse every read, skipped
targets, and unassessed in-cluster Services grade `WARNING`.

The command stores counts, booleans, platform names, authentication schemes, and any
unassessed Service entries. It never stores metric series, foreign tenant names, or
credentials. Visible shared infrastructure namespaces alone do not trigger a
cross-tenant finding. Each query backend and proxied Grafana data source is classified
independently, and reported counts represent the largest observed foreign-label count
per query store (`maximum-per-query-store`). The result reflects access from the
operator's current network vantage and may differ from access inside a tenant pod.

The bundled `cmax.obs_check` library supports caller-supplied credentials routed per
canonical target for controlled tests. The CLI integration runs anonymously and does not
harvest credentials or try vendor defaults. Review discovered targets and endpoint
authorization before auditing a new environment.

Automated tests in `tests/audit/test_obs_check.py` and
`tests/audit/test_obs_discovery.py` use mocked requests and local fixture HTTP servers
without contacting external endpoints.
