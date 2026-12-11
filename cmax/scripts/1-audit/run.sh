#!/bin/bash
# Cluster audit entrypoint: runs collector, checks, and writes audit.values.json.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$(readlink -f "$0")")" && pwd)"
REPO_ROOT="${CLUSTERMAX_REPO_ROOT:-$(cd "$SCRIPT_DIR/../.." && pwd)}"

# Bridge bench's RESULT_DIR to RUN_RESULTS_DIR for plan_audit.py.
if [[ -z "${RUN_RESULTS_DIR:-}" && -n "${RESULT_DIR:-}" ]]; then
    export RUN_RESULTS_DIR="$RESULT_DIR"
fi

TMPDIR_AUDIT=$(mktemp -d)
cleanup() {
    rm -rf "$TMPDIR_AUDIT"
}
trap cleanup EXIT
trap 'trap - INT TERM HUP; cleanup; exit 143' INT TERM HUP

# Python buffers piped stdout, which hides the running check from cmax/progress.py.
export PYTHONUNBUFFERED=1

PLAN_ENV="$TMPDIR_AUDIT/audit-plan.env"
python3 "$SCRIPT_DIR/plan_audit.py" \
    "$REPO_ROOT" \
    "$PLAN_ENV"
# shellcheck disable=SC1090
. "$PLAN_ENV"

mkdir -p "$OUT_DIR"
exec > >(tee "$OUT_DIR/audit.out") 2>&1

echo "Cluster slug: $SLUG"
echo "Harness:      $HARNESS"
echo "Audit script: ${AUDIT_SCRIPT#$REPO_ROOT/}"
echo "Output dir:   $OUT_DIR"
echo ""

AUDIT_JSON_PATH="$TMPDIR_AUDIT/raw-audit.path"
export CLUSTERMAX_VIRTIO_NET_CHECK_CACHE="$TMPDIR_AUDIT/virtio-net-check.json"
LEGACY_CWD="$TMPDIR_AUDIT/legacy-cwd"
mkdir -p "$LEGACY_CWD"
export CLUSTERMAX_AUDIT_LEGACY_CWD="$LEGACY_CWD"
python3 "$SCRIPT_DIR/run_legacy_audit.py" \
    "$AUDIT_ROOT" \
    "$AUDIT_SCRIPT" \
    "$SLUG" \
    "$TMPDIR_AUDIT" \
    "$AUDIT_JSON_PATH"
AUDIT_JSON=$(<"$AUDIT_JSON_PATH")

python3 "$SCRIPT_DIR/validate_audit.py" "$AUDIT_JSON" "$HARNESS"

export CLUSTERMAX_AUDIT_GPU_MODEL
CLUSTERMAX_AUDIT_GPU_MODEL="$(python3 -c 'import json, sys; print((json.load(open(sys.argv[1])).get("gpus") or {}).get("model") or "")' "$AUDIT_JSON")"

CHECK_DATA_JSON="$TMPDIR_AUDIT/check-data.json"
# Match print_section's `─── name ───` format so cmax/progress.py parses these phases.
echo ""
printf '\033[0;36m─── Running checks ───\033[0m\n'
python3 "$SCRIPT_DIR/run_checks.py" \
    "$SCRIPT_DIR/checks" \
    "$CHECK_DATA_JSON" \
    "$HARNESS" \
    "${CLUSTERMAX_AUDIT_SCOPE:-full}"

echo ""
printf '\033[0;36m─── Writing results ───\033[0m\n'
python3 "$SCRIPT_DIR/merge_audit.py" \
    "$AUDIT_JSON" \
    "$OUT_DIR/audit.values.json" \
    "$SLUG" \
    "$HARNESS" \
    "$CHECK_DATA_JSON"

# Report-only findings summary; never fails the run.
if [[ "${CLUSTERMAX_AUDIT_SCOPE:-full}" == "full" ]]; then
    echo ""
    printf '\033[0;36m─── Summarizing findings ───\033[0m\n'
    python3 "$SCRIPT_DIR/audit_findings.py" "$OUT_DIR/audit.values.json" || true
fi

echo ""
echo "Results: $OUT_DIR"
