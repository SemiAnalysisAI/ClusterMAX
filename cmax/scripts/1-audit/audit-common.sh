# audit-common.sh - shared helpers sourced by the per-harness audit collectors
# (cluster-audit-slurm.sh, cluster-audit-standalone.sh). Sourced, not executed.
# Keeping these in one place avoids the copy-paste drift the collectors had.

# Directory of this library. The generated minimum version table
# (minimum-versions.json) and its reader (minimum_versions.py) are siblings, so
# every collector that sources this file resolves them the same way, whatever
# directory the collector was launched from.
AUDIT_COMMON_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MINIMUM_VERSIONS_READER="${AUDIT_COMMON_DIR}/minimum_versions.py"

# Lowercase a string without the bash 4 `${var,,}` expansion. The k8s collector
# sources this file and runs on the operator machine, which can be macOS with
# bash 3.2, where `${var,,}` is a fatal "bad substitution" that aborts the whole
# audit at its final step. `tr` is portable across bash 3.2, bash 5, and uutils.
audit_to_lower() {
    printf '%s' "${1-}" | tr '[:upper:]' '[:lower:]'
}

# IB tenant isolation from the checked worker's active InfiniBand PKey tables.
# A tenant PKey has a base other than the default 0x7fff. pass: every port has
# one and none is a full default member (0xffff). fail: no port has one.
ib_tenant_isolation_verdict() {
    local dev v pk ports=0 tenant=0 unread=0 full_default=0 has_tenant
    local -a pks
    IB_TENANT_ISOLATION="unknown"
    IB_TENANT_ISOLATION_DETAIL="worker check unavailable"
    [[ "${WORKER_CHECK_OK:-false}" == "true" ]] || return 0
    for dev in "${HCA_DEVICES_LIST[@]}"; do
        v="WORKER_IB_STATE_${dev}"; [[ "${!v:-}" == "ACTIVE" ]] || continue
        v="WORKER_IB_LINK_LAYER_${dev}"; [[ "${!v:-}" == "InfiniBand" ]] || continue
        ports=$((ports + 1))
        v="WORKER_PKEYS_${dev}"
        [[ -n "${!v:-}" ]] || { unread=$((unread + 1)); continue; }
        has_tenant=0
        IFS=',' read -ra pks <<< "${!v}"
        for pk in "${pks[@]}"; do
            pk=$(audit_to_lower "$pk")
            [[ "$pk" =~ ^0x[0-9a-f]{1,4}$ ]] || continue
            [[ "$pk" == "0xffff" ]] && full_default=1
            (( (pk & 0x7fff) != 0x7fff && (pk & 0x7fff) != 0 )) && has_tenant=1
        done
        tenant=$((tenant + has_tenant))
    done
    IB_TENANT_ISOLATION_DETAIL="${tenant}/${ports} active IB ports have a tenant PKey"
    [[ "$unread" -gt 0 ]] && IB_TENANT_ISOLATION_DETAIL+=", ${unread} unread"
    [[ "$full_default" -eq 1 ]] && IB_TENANT_ISOLATION_DETAIL+=", full default member (0xffff)"
    if [[ "$ports" -eq 0 ]]; then
        IB_TENANT_ISOLATION="not_applicable"
        IB_TENANT_ISOLATION_DETAIL="no active InfiniBand port on the checked worker"
    elif [[ "$unread" -gt 0 ]]; then
        IB_TENANT_ISOLATION="unknown"
    elif [[ "$tenant" -eq 0 ]]; then
        IB_TENANT_ISOLATION="fail"
    elif [[ "$tenant" -eq "$ports" && "$full_default" -eq 0 ]]; then
        IB_TENANT_ISOLATION="pass"
    fi
}

# host-check.sh is delivered to the worker over stdin (`bash -s`) by the slurm
# and k8s collectors, and copied to /tmp by the standalone collector, so it
# cannot find its own siblings. Export the reader path for the collectors whose
# check runs on a filesystem that holds this checkout. The k8s collector cannot
# rely on that (the check runs in a container), so it passes the resolved minimum
# to the check instead; see host_check_stdin in cluster-audit-k8s.sh.
export CLUSTERMAX_MINIMUM_VERSIONS_READER="$MINIMUM_VERSIONS_READER"

print_header() {
    echo -e "\n${BOLD}${BLUE}═══════════════════════════════════════════════════════════════${NC}"
    echo -e "${BOLD}${BLUE}  $1${NC}"
    echo -e "${BOLD}${BLUE}═══════════════════════════════════════════════════════════════${NC}\n"
}

print_section() {
    echo -e "${CYAN}─── $1 ───${NC}"
}

print_info() {
    echo -e "  ${GREEN}✓${NC} $1"
}

print_warn() {
    echo -e "  ${YELLOW}⚠${NC} $1"
}

print_error() {
    echo -e "  ${RED}✗${NC} $1"
}

print_detail() {
    echo -e "    $1"
}

# sanitize_git_remote_url - retain repository identity without serializing
# credentials that Git may embed in an HTTPS remote or scp-style URL.
sanitize_git_remote_url() {
    local remote="${1:-}"
    local scheme rest authority path

    case "$remote" in
        *://*)
            scheme="${remote%%://*}"
            rest="${remote#*://}"
            authority="${rest%%/*}"
            path=""
            [[ "$rest" == */* ]] && path="/${rest#*/}"
            authority="${authority##*@}"
            path="${path%%\?*}"
            path="${path%%\#*}"
            printf '%s://%s%s\n' "$scheme" "$authority" "$path"
            ;;
        *@*:*)
            printf '%s\n' "${remote#*@}"
            ;;
        *)
            printf '%s\n' "$remote"
            ;;
    esac
}

version_ge() {
    local version="${1%%[-+~]*}"
    local required="${2%%[-+~]*}"
    local version_major=0 version_minor=0 version_patch=0
    local required_major=0 required_minor=0 required_patch=0
    version="${version##*:}"
    required="${required##*:}"
    version=$(printf '%s' "$version" | sed 's/^[^0-9]*//; s/[^0-9.].*$//')
    required=$(printf '%s' "$required" | sed 's/^[^0-9]*//; s/[^0-9.].*$//')
    IFS=. read -r version_major version_minor version_patch <<< "$version"
    IFS=. read -r required_major required_minor required_patch <<< "$required"
    version_major=${version_major:-0}
    version_minor=${version_minor:-0}
    version_patch=${version_patch:-0}
    required_major=${required_major:-0}
    required_minor=${required_minor:-0}
    required_patch=${required_patch:-0}

    if (( version_major > required_major )); then return 0; fi
    if (( version_major < required_major )); then return 1; fi
    if (( version_minor > required_minor )); then return 0; fi
    if (( version_minor < required_minor )); then return 1; fi
    (( version_patch >= required_patch ))
}

# minimum_version - read one value out of the generated minimum version table.
#
# $1 is a dotted path accepted by minimum_versions.py --get. $2 is the value to
# print when the lookup cannot be completed, and defaults to "unknown".
#
# The fallback is deliberately a non-numeric, non-version string. python3 can be
# absent, the reader can be missing, the table can be corrupt, and the key can
# be gone after an upstream schema change; in every one of those cases the
# caller must report an explicit unknown. Substituting a permissive minimum (0, an
# empty string, or a stale literal) would grade a vulnerable host as a pass,
# which is worse than reporting that the minimum could not be read.
minimum_version() {
    local dotted="$1"
    local fallback="${2:-unknown}"
    local value=""
    if [[ -f "$MINIMUM_VERSIONS_READER" ]] && command -v python3 >/dev/null 2>&1; then
        value=$(python3 "$MINIMUM_VERSIONS_READER" --get "$dotted" 2>/dev/null) || value=""
    fi
    [[ -n "$value" ]] || value="$fallback"
    printf '%s\n' "$value"
}

# minimum_version_grace - print the active bulletin grace record for one minimum.
#
# A missing reader, timestamp, component, selector, or active window returns
# nonzero. The caller keeps the original audit status in every such case.
minimum_version_grace() {
    local component="$1"
    local selector="${2:-}"
    [[ -f "$MINIMUM_VERSIONS_READER" ]] && command -v python3 >/dev/null 2>&1 || return 1
    if [[ -n "$selector" ]]; then
        python3 "$MINIMUM_VERSIONS_READER" \
            --grace-period "$component" --selector "$selector" 2>/dev/null
    else
        python3 "$MINIMUM_VERSIONS_READER" --grace-period "$component" 2>/dev/null
    fi
}

# nvidia_driver_floors - print the NVIDIA driver branch floors that the
# minimum version table publishes, as "branch=floor" entries ordered by
# branch.
#
# The streamed host and pod checks cannot read the table, so the collector
# resolves the floors once and injects them into the check (the same delivery
# host_check_stdin uses for the kernel ABI minimums). An empty output means the
# policy could not be read, and the check must report an unknown verdict rather
# than grade against a guessed floor. Any malformed branch or floor fails the
# whole read: a partially valid table would grade its listed branches while
# silently dropping the rest, so the policy is all or nothing.
nvidia_driver_floors() {
    local branches=""
    if [[ -f "$MINIMUM_VERSIONS_READER" ]] && command -v python3 >/dev/null 2>&1; then
        branches=$(python3 "$MINIMUM_VERSIONS_READER" --get components.nvidiaDriver.branches 2>/dev/null) || branches=""
    fi
    [[ -n "$branches" ]] || return 0
    printf '%s\n' "$branches" | python3 -c '
import json
import sys

try:
    doc = json.load(sys.stdin)
except ValueError:
    sys.exit(1)
if not isinstance(doc, dict) or not doc:
    sys.exit(1)
floors = {}
for branch, floor in doc.items():
    text_branch = str(branch)
    text_floor = str(floor)
    parts = text_floor.split(".")
    if (
        not text_branch.isdigit()
        or len(parts) < 2
        or not all(part.isdigit() for part in parts)
        or parts[0] != text_branch
    ):
        sys.exit(1)
    floors[int(text_branch)] = text_floor
print(" ".join(f"{branch}={floors[branch]}" for branch in sorted(floors)))
' 2>/dev/null || return 0
}

# grade_ubuntu_kernel_cves - grade the running Ubuntu kernel against the exact
# tracker state for each container-relevant CVE that the minimum table
# publishes. ubuntu_kernel_cves.py selects the table row whose kernel family and
# flavor match the running release string, so GA, HWE, cloud, NVIDIA,
# lowlatency, FIPS, and realtime kernels each use their own source package row.
# The fixed ABI always comes from the table. A tracker status of needed,
# pending, or deferred passes and is listed as unfixed, because no update can
# fix it. An ignored (end of life) kernel is vulnerable. A released status compares the running ABI with the
# generated fixed ABI. A running kernel with no matching table row (custom,
# mainline, or newer than the table), a missing GA row, a missing reader, an
# unreadable release string, or an ambiguous row match is unknown.
grade_ubuntu_kernel_cves() {
    local os_id="${1:-unknown}" release="${2:-unknown}" running="${3:-unknown}"
    local grader="${AUDIT_COMMON_DIR}/ubuntu_kernel_cves.py" output=""
    UBUNTU_KERNEL_CVE_STATUS="not-applicable"
    UBUNTU_KERNEL_VULNERABLE_CVES_JSON="[]"
    UBUNTU_KERNEL_CVE_GRACE_PERIODS_JSON="[]"
    UBUNTU_KERNEL_UNFIXED_CVES_JSON="[]"

    [[ "$os_id" == ubuntu ]] || return 0
    case "$release" in
        22.04|24.04|26.04) ;;
        *) return 0 ;;
    esac
    UBUNTU_KERNEL_CVE_STATUS="unknown"
    [[ -f "$grader" ]] && command -v python3 >/dev/null 2>&1 || return 0
    output=$(python3 "$grader" "$os_id" "$release" "$running" 2>/dev/null) || return 0
    {
        IFS= read -r UBUNTU_KERNEL_CVE_STATUS
        IFS= read -r UBUNTU_KERNEL_VULNERABLE_CVES_JSON
        IFS= read -r UBUNTU_KERNEL_CVE_GRACE_PERIODS_JSON
        IFS= read -r UBUNTU_KERNEL_UNFIXED_CVES_JSON
    } <<<"$output"
    case "$UBUNTU_KERNEL_CVE_STATUS" in
        pass|fail|unknown|not-applicable) ;;
        *)
            UBUNTU_KERNEL_CVE_STATUS="unknown"
            UBUNTU_KERNEL_VULNERABLE_CVES_JSON="[]"
            UBUNTU_KERNEL_CVE_GRACE_PERIODS_JSON="[]"
            UBUNTU_KERNEL_UNFIXED_CVES_JSON="[]"
            ;;
    esac
}

# apply_k8s_nodeinfo_kernel_fallback - use read-only Kubernetes node facts when
# the privileged host check did not return its kernel or Ubuntu release. The
# fallback accepts a value only when all nodes agree on the kernel, distribution,
# and major/minor release. Different Ubuntu point releases remain compatible.
apply_k8s_nodeinfo_kernel_fallback() {
    local nodes_json="${1:-}" node_kernel="unknown" node_os_id="unknown"
    local node_os_version="unknown"
    command -v jq >/dev/null 2>&1 || return 0
    node_kernel=$(printf '%s' "$nodes_json" | jq -r \
        '[.items[].status.nodeInfo.kernelVersion // empty] | unique | if length == 1 then .[0] else "unknown" end' \
        2>/dev/null) || node_kernel="unknown"
    node_os_id=$(printf '%s' "$nodes_json" | jq -r \
        '[.items[].status.nodeInfo.osImage // "" | if test("^Ubuntu "; "i") then "ubuntu" else "unknown" end] | unique | if length == 1 then .[0] else "unknown" end' \
        2>/dev/null) || node_os_id="unknown"
    node_os_version=$(printf '%s' "$nodes_json" | jq -r \
        '[.items[].status.nodeInfo.osImage // "" | if test("^Ubuntu [0-9]+\\.[0-9]+"; "i") then capture("^Ubuntu (?<release>[0-9]+\\.[0-9]+)"; "i").release else "unknown" end] | unique | if length == 1 then .[0] else "unknown" end' \
        2>/dev/null) || node_os_version="unknown"

    if [[ -z "${HP_GUEST_KERNEL_RUNNING:-}" || "${HP_GUEST_KERNEL_RUNNING:-unknown}" == unknown ]]; then
        HP_GUEST_KERNEL_RUNNING="$node_kernel"
    fi
    if [[ -z "${HP_OS_ID:-}" || "${HP_OS_ID:-unknown}" == unknown ]]; then
        HP_OS_ID="$node_os_id"
    fi
    if [[ -z "${HP_OS_VERSION_ID:-}" || "${HP_OS_VERSION_ID:-unknown}" == unknown ]]; then
        HP_OS_VERSION_ID="$node_os_version"
    fi
}

# build_security_advisory_json - emit the Ubuntu Noble advisory members that
# every collector reports: fragnesia, januscape, qemuCve20243446, and vmscape.
#
# The CVE identifiers, the fixed package versions, the Fragnesia kernel ABI, and
# the Ubuntu fix status all come from the generated minimum table through
# minimum_version(). The slurm/standalone JSON and the k8s JSON therefore read one
# source and cannot drift apart the way the two hardcoded copies did. Check
# results stay caller-supplied because each collector names them differently
# (WORKER_* on slurm and standalone, HP_* on k8s).
#
# Output is a run of JSON object members, each terminated with a comma, meant to
# be spliced into a "security" object that still emits members of its own.
#
# Every option is optional and takes a value:
#   --fragnesia-status         graded Fragnesia state from the check
#   --fragnesia-compared-abi   ABI minimum the check actually compared against
#   --ubuntu-kernel-status     aggregate Noble linux package-floor verdict
#   --ubuntu-kernel-abi        running 6.8 kernel ABI observed by the check
#   --ubuntu-kernel-floor      aggregate ABI minimum the check compared against
#   --januscape-cpu-exposed    JSON bool: guest-visible svm/vmx
#   --januscape-kvm-exposed    JSON bool: /dev/kvm present
#   --januscape-module         loaded KVM module name
#   --januscape-nested-enabled nested KVM parameter state
#   --januscape-exposed        JSON bool or already-quoted "unknown"
#   --januscape-status         graded Januscape state from the check
#   --qemu-status              graded CVE-2024-3446 state from the check
#   --vmscape-status           graded VMSCAPE state from the check
#
# An omitted check status becomes "unknown", and an unresolved minimum becomes
# "unknown" as well. Neither ever becomes a value that reads as a pass.
build_security_advisory_json() {
    local host_facts="" pwnescape_json="" sctp_sendall_json="" kvm_svm_json=""
    local bad_epoll_os=unknown bad_epoll_release=unknown bad_epoll_running=unknown
    local bad_epoll_signature=unknown bad_epoll_package=unknown bad_epoll_livepatch=unknown
    local fragnesia_status="unknown" fragnesia_compared_abi="unknown"
    local ubuntu_kernel_status="unknown" ubuntu_kernel_abi="unknown"
    local ubuntu_kernel_floor="unknown"
    local januscape_cpu="false" januscape_kvm="false" januscape_module="none"
    local januscape_nested="unknown" januscape_exposed='"unknown"'
    local januscape_status="unknown"
    local qemu_status="unknown" vmscape_status="unknown"

    # Every option carries a value, so requiring two remaining words keeps a
    # truncated argument list from spinning here instead of shifting.
    while [[ $# -gt 1 ]]; do
        case "$1" in
            --host-facts) host_facts="$2"; shift 2 ;;
            --bad-epoll-os) bad_epoll_os="$2"; shift 2 ;;
            --bad-epoll-release) bad_epoll_release="$2"; shift 2 ;;
            --bad-epoll-running) bad_epoll_running="$2"; shift 2 ;;
            --bad-epoll-signature) bad_epoll_signature="$2"; shift 2 ;;
            --bad-epoll-package) bad_epoll_package="$2"; shift 2 ;;
            --bad-epoll-livepatch) bad_epoll_livepatch="$2"; shift 2 ;;
            --fragnesia-status) fragnesia_status="$2"; shift 2 ;;
            --fragnesia-compared-abi) fragnesia_compared_abi="$2"; shift 2 ;;
            --ubuntu-kernel-status) ubuntu_kernel_status="$2"; shift 2 ;;
            --ubuntu-kernel-abi) ubuntu_kernel_abi="$2"; shift 2 ;;
            --ubuntu-kernel-floor) ubuntu_kernel_floor="$2"; shift 2 ;;
            --januscape-cpu-exposed) januscape_cpu="$2"; shift 2 ;;
            --januscape-kvm-exposed) januscape_kvm="$2"; shift 2 ;;
            --januscape-module) januscape_module="$2"; shift 2 ;;
            --januscape-nested-enabled) januscape_nested="$2"; shift 2 ;;
            --januscape-exposed) januscape_exposed="$2"; shift 2 ;;
            --januscape-status) januscape_status="$2"; shift 2 ;;
            --qemu-status) qemu_status="$2"; shift 2 ;;
            --vmscape-status) vmscape_status="$2"; shift 2 ;;
            *) shift ;;
        esac
    done

    local bad_epoll_json
    bad_epoll_json=$(python3 "${AUDIT_COMMON_DIR}/bad_epoll.py" \
        --os-id "$bad_epoll_os" --release "$bad_epoll_release" \
        --running "$bad_epoll_running" --signature "$bad_epoll_signature" \
        --package "$bad_epoll_package" --livepatch "$bad_epoll_livepatch" 2>/dev/null) \
        || bad_epoll_json='{"status":"unknown","cve":"CVE-2026-46242","detail":"Bad Epoll grader unavailable; requires provider patch evidence."}'
    local frag_cve frag_related frag_fixed frag_abi frag_fix_status
    local ubuntu_kernel_fixed ubuntu_kernel_abi_min ubuntu_kernel_fix_status
    local frag_grace="null"
    local jan_cve jan_fixed jan_fix_status
    local qemu_cve qemu_fixed qemu_fix_status
    local vmscape_cve vmscape_fixed vmscape_fix_status
    local frag_key="components.ubuntuNoble.packages.linuxFragnesia"
    local ubuntu_kernel_key="components.ubuntuNoble.packages.linux"
    local jan_key="components.ubuntuNoble.packages.linuxJanuscape"
    local qemu_key="components.ubuntuNoble.packages.qemu"
    local vmscape_key="components.ubuntuNoble.packages.linuxVmscape"

    frag_cve=$(minimum_version "${frag_key}.cve")
    frag_related=$(minimum_version "${frag_key}.relatedCves" "[]")
    frag_fixed=$(minimum_version "${frag_key}.fixed")
    frag_abi=$(minimum_version "${frag_key}.abi")
    frag_fix_status=$(minimum_version "${frag_key}.status")
    ubuntu_kernel_fixed=$(minimum_version "${ubuntu_kernel_key}.fixed")
    ubuntu_kernel_abi_min=$(minimum_version "${ubuntu_kernel_key}.abi")
    ubuntu_kernel_fix_status=$(minimum_version "${ubuntu_kernel_key}.status")
    if [[ "$fragnesia_status" == "fail" ]] && \
        frag_grace=$(minimum_version_grace ubuntuNoble linuxFragnesia); then
        fragnesia_status="pass"
    else
        frag_grace="null"
    fi
    jan_cve=$(minimum_version "${jan_key}.cve")
    # Use source-package identity where current collectors provide it. This
    # prevents NVIDIA ABIs from being compared against Ubuntu generic floors.
    local frag_record=""
    if [[ "$bad_epoll_running" != unknown ]] && ! {
        [[ "$bad_epoll_os" == ubuntu && "$bad_epoll_release" == 24.04 \
            && "$bad_epoll_running" =~ ^6\.8\.0-[0-9]+-generic$ ]] \
        && [[ "$bad_epoll_signature" == unknown || "$bad_epoll_package" == unknown ]]
    }; then
        frag_record=$(python3 "${AUDIT_COMMON_DIR}/bad_epoll.py" \
            --advisory fragnesia --os-id "$bad_epoll_os" \
            --release "$bad_epoll_release" --running "$bad_epoll_running" \
            --signature "$bad_epoll_signature" --package "$bad_epoll_package" \
            --livepatch "$bad_epoll_livepatch" 2>/dev/null) \
            || frag_record='{"status":"unknown","cve":"CVE-2026-46300","detail":"Kernel package advisory grader unavailable"}'
        fragnesia_status=$(printf '%s' "$frag_record" | jq -r '.status // "unknown"')
        frag_fixed=$(printf '%s' "$frag_record" | jq -r '.minimum // "unknown"')
        frag_cve=CVE-2026-46300
        frag_grace=null
        frag_abi=unknown
        if [[ "$frag_fixed" =~ ^[0-9]+\.[0-9]+\.[0-9]+-([0-9]+)\. ]]; then
            frag_abi="${BASH_REMATCH[1]}"
        fi
        fragnesia_compared_abi="$frag_abi"
        if [[ "$fragnesia_status" == fail ]]; then
            local frag_entry=linuxFragnesia
            [[ "$bad_epoll_running" == 6.17.0-*-nvidia* ]] && frag_entry=linuxFragnesiaNvidia617
            local frag_component=""
            case "$bad_epoll_release" in
                24.04) frag_component=ubuntuNoble ;;
                26.04) frag_component=ubuntuResolute ;;
            esac
            if [[ -n "$frag_component" ]] && \
                frag_grace=$(minimum_version_grace "$frag_component" "$frag_entry"); then
                fragnesia_status=pass
            else
                frag_grace=null
            fi
        fi
    fi
    jan_fixed=$(minimum_version "${jan_key}.fixed")
    jan_fix_status=$(minimum_version "${jan_key}.status")
    qemu_cve=$(minimum_version "${qemu_key}.cve")
    qemu_fixed=$(minimum_version "${qemu_key}.fixed")
    qemu_fix_status=$(minimum_version "${qemu_key}.status")
    vmscape_cve=$(minimum_version "${vmscape_key}.cve")
    vmscape_fixed=$(minimum_version "${vmscape_key}.fixed")
    vmscape_fix_status=$(minimum_version "${vmscape_key}.status")
    pwnescape_json=$(printf '%s\n' "$host_facts" | \
        python3 "${AUDIT_COMMON_DIR}/pwnescape.py" 2>/dev/null) || pwnescape_json=""
    [[ -n "$pwnescape_json" ]] || pwnescape_json='{"status":"unknown","reason":"PwnEscape grader unavailable","exploitTested":false}'
    sctp_sendall_json=$(printf '%s\n' "$host_facts" | \
        python3 "${AUDIT_COMMON_DIR}/sctp_sendall.py" 2>/dev/null) || sctp_sendall_json=""
    [[ -n "$sctp_sendall_json" ]] || sctp_sendall_json='{"status":"unknown","reason":"SCTP SCTP_SENDALL grader unavailable","exploitTested":false}'
    kvm_svm_json=$(printf '%s\n' "$host_facts" | \
        python3 "${AUDIT_COMMON_DIR}/kvm_svm.py" 2>/dev/null) || kvm_svm_json=""
    [[ -n "$kvm_svm_json" ]] || kvm_svm_json='{"status":"unknown","reason":"AMD KVM grader unavailable","exploitTested":false}'

    # ubuntuNobleFixStatus carries the Ubuntu tracker state for the fix itself.
    # Januscape reads "pending" today: Canonical tracks the fix as 6.8.0-137.137
    # for Noble but has not released it. The version is reported as
    # ubuntuNobleKernelFix (a tracked fix), not as a "Minimum" (a released
    # minimum), and the pair replaces the retired "no fix available" claim.
    cat <<EOF
    "badEpoll": ${bad_epoll_json},
    "pwnescape": ${pwnescape_json},
    "sctpSendall": ${sctp_sendall_json},
    "kvmSvm": ${kvm_svm_json},
    "fragnesia": {
      "cve": "${frag_cve}",
      "relatedCves": ${frag_related},
      "status": "${fragnesia_status}",
      "gracePeriod": ${frag_grace},
      "ubuntuNoblePackageMinimum": "${frag_fixed}",
      "ubuntuNoblePackageMinimumAbi": "${frag_abi}",
      "ubuntuNobleFixStatus": "${frag_fix_status}",
      "comparedAbiFloor": "${fragnesia_compared_abi}"
      ,"kernelEvidence": ${frag_record:-null}
    },
    "ubuntuNobleKernelMinimum": {
      "status": "${ubuntu_kernel_status}",
      "runningKernelAbi": "${ubuntu_kernel_abi}",
      "ubuntuNoblePackageMinimum": "${ubuntu_kernel_fixed}",
      "ubuntuNoblePackageMinimumAbi": "${ubuntu_kernel_abi_min}",
      "ubuntuNobleFixStatus": "${ubuntu_kernel_fix_status}",
      "comparedAbiFloor": "${ubuntu_kernel_floor}"
    },
    "januscape": {
      "cve": "${jan_cve}",
      "cpuVirtualizationExposed": ${januscape_cpu},
      "kvmDeviceExposed": ${januscape_kvm},
      "module": "${januscape_module}",
      "nestedEnabled": "${januscape_nested}",
      "exposed": ${januscape_exposed},
      "status": "${januscape_status}",
      "ubuntuNobleKernelFix": "${jan_fixed}",
      "ubuntuNobleFixStatus": "${jan_fix_status}"
    },
    "qemuCve20243446": {
      "cve": "${qemu_cve}",
      "status": "${qemu_status}",
      "ubuntuNobleMinimum": "${qemu_fixed}",
      "ubuntuNobleFixStatus": "${qemu_fix_status}"
    },
    "vmscape": {
      "cve": "${vmscape_cve}",
      "status": "${vmscape_status}",
      "ubuntuNobleKernelMinimum": "${vmscape_fixed}",
      "ubuntuNobleFixStatus": "${vmscape_fix_status}"
    },
EOF
}

# version_meets_minimum - grade an observed version against a minimum, and refuse to
# grade at all when either side is unknown.
#
# version_ge() strips non-numeric text before comparing, so an "unknown" minimum
# collapses to 0.0.0 and every observed version compares greater. A collector
# that fed an unresolved minimum straight into version_ge would therefore report a
# host as meeting a recommendation nobody could read. Callers use this wrapper
# for every minimum that comes from the generated table: a minimum with no digits,
# or a missing observed version, returns non-zero and leaves the caller's
# not-verified default in place.
version_meets_minimum() {
    local observed="${1:-unknown}"
    local minimum="${2:-unknown}"
    [[ -n "$observed" && "$observed" != "unknown" ]] || return 1
    [[ "$minimum" != "unknown" && "$minimum" =~ [0-9] ]] || return 1
    version_ge "$observed" "$minimum"
}

# Keys read out of the virtio-net check's --summary object, in the order
# virtio_net_check_facts assigns them. Append only: the index of every existing
# key is the contract between this list and the case statement below.
#
# The virtioNetWorstObserved* group and virtioNetObservedJson carry per-host
# facts past the cluster rollup. Without them a fleet where one node is proven
# below the minimum and another is unresolved reports the rollup's "unknown",
# which grades as a warning, instead of "fail", which grades as critical: a
# machine proven vulnerable would be softened because a different machine was
# unreadable.
VIRTIO_NET_SUMMARY_KEYS="virtioNet virtioNetLine virtioNetMode virtioNetSource virtioNetReason dpuIsolationJson state virtioNetWorstObserved virtioNetWorstObservedLine virtioNetWorstObservedMode virtioNetWorstObservedHost virtioNetObservedJson snap4Json"

# virtio_net_check_facts - resolve the BlueField VIRTIO-Net controller state.
#
# Sets, for security_version_audit.py:
#   VIRTIO_NET_VERSION        --virtio-net         (a version, "not-installed", or "unknown")
#   VIRTIO_NET_LINE           --virtio-net-line    (release train; empty when unnamed)
#   VIRTIO_NET_MODE           --virtio-net-mode    (dpu / nic / absent)
#   VIRTIO_NET_SOURCE         --virtio-net-source  (how the version was read)
#   VIRTIO_NET_REASON         --virtio-net-reason  (why it was not read)
#   VIRTIO_NET_ISOLATION_JSON --dpu-isolation-json (the RShim posture evidence)
#   SNAP4_JSON                --snap4-json         (the SNAP-4 container rollup,
#                                                   read on the same DPU path)
# plus VIRTIO_NET_STATE for the operator log.
#
# The check self-dispatches per node, because a DPU is per node and a head-node
# answer would be a false negative. It is run in --summary mode here because the
# audit runs the collectors before run_checks.py, so the full per-host evidence
# the check writes into check_data is not available yet.
#
# Every failure path yields "unknown" with empty evidence. A missing check, a
# missing python3, a non-zero exit, and unparseable output all mean the same
# thing: the controller version was not observed. Reporting "not-installed"
# there would grade a BlueField-3 in DPU mode as not applicable, which is the
# false pass this check exists to prevent. Empty isolation evidence likewise
# grades as unknown rather than as a clean host.
virtio_net_check_facts() {
    VIRTIO_NET_VERSION="unknown"
    VIRTIO_NET_LINE=""
    VIRTIO_NET_MODE=""
    VIRTIO_NET_SOURCE=""
    VIRTIO_NET_REASON="the virtio-net check did not run"
    VIRTIO_NET_ISOLATION_JSON=""
    VIRTIO_NET_STATE="incomplete"
    VIRTIO_NET_WORST=""
    VIRTIO_NET_WORST_LINE=""
    VIRTIO_NET_WORST_MODE=""
    VIRTIO_NET_WORST_HOST=""
    VIRTIO_NET_OBSERVED_JSON=""
    SNAP4_JSON=""

    local check="${WORKLOAD_DIR:-$AUDIT_COMMON_DIR}/checks/fabric/virtio-net-check.py"
    [[ -f "$check" ]] || check="${AUDIT_COMMON_DIR}/checks/fabric/virtio-net-check.py"
    if [[ ! -f "$check" ]] || ! command -v python3 >/dev/null 2>&1; then
        VIRTIO_NET_REASON="virtio-net-check.py or python3 is unavailable"
        return 0
    fi

    # Relay the check's warnings the way run_checks.py relays every audit
    # check's: verbatim on stderr, with a non-zero exit treated as "no data"
    # rather than as a failed run. Command substitution captures fd 1 only, so
    # the check's stderr reaches the operator without any chance of corrupting
    # the JSON being parsed from stdout.
    #
    # Not 2>/dev/null. The fan-out degradation notice, which says the check
    # could not reach part of the fleet, exists only on stderr. The text
    # survives in virtioNetReason in the values file either way, but an
    # operator watching a live run would otherwise see nothing at all.
    local payload=""
    payload=$(python3 "$check" --summary) || payload=""
    [[ -n "$payload" ]] || return 0

    # One line per key, newlines flattened, so a JSON blob survives the read.
    local parsed=""
    parsed=$(printf '%s' "$payload" | python3 -c '
import json, sys
try:
    data = json.load(sys.stdin)
except (ValueError, TypeError):
    raise SystemExit(1)
if not isinstance(data, dict):
    raise SystemExit(1)
for key in sys.argv[1:]:
    value = data.get(key)
    print("" if value is None else str(value).replace("\n", " "))
' $VIRTIO_NET_SUMMARY_KEYS 2>/dev/null) || return 0

    local index=0 line
    while IFS= read -r line; do
        case "$index" in
            0) [[ -n "$line" ]] && VIRTIO_NET_VERSION="$line" ;;
            1) VIRTIO_NET_LINE="$line" ;;
            2) VIRTIO_NET_MODE="$line" ;;
            3) VIRTIO_NET_SOURCE="$line" ;;
            4) VIRTIO_NET_REASON="$line" ;;
            5) VIRTIO_NET_ISOLATION_JSON="$line" ;;
            6) [[ -n "$line" ]] && VIRTIO_NET_STATE="$line" ;;
            7) VIRTIO_NET_WORST="$line" ;;
            8) VIRTIO_NET_WORST_LINE="$line" ;;
            9) VIRTIO_NET_WORST_MODE="$line" ;;
            10) VIRTIO_NET_WORST_HOST="$line" ;;
            11) VIRTIO_NET_OBSERVED_JSON="$line" ;;
            12) SNAP4_JSON="$line" ;;
        esac
        index=$((index + 1))
    done <<< "$parsed"
    return 0
}

# dcgm_versions_from_tag - split a dcgm-exporter image tag into its two versions.
#
# NVIDIA tags dcgm-exporter as <dcgm-version>-<exporter-version>-<os>, for
# example 4.4.2-4.7.1-ubuntu22.04, which is DCGM 4.4.2 and exporter 4.7.1.
# Position is the entire contract. Published tags exist in both orderings by
# magnitude (4.2.3-4.1.3 has DCGM ahead of the exporter, 4.4.0-4.5.0 has it
# behind), so the two fields must never be sorted, compared, or inferred from
# each other, only read in order.
#
# Prints "<dcgm> <exporter>". A tag that does not match the grammar prints
# "unknown unknown", never a partial read: both components are 4.x and grading
# one against the other's minimum would look entirely plausible while being wrong.
dcgm_versions_from_tag() {
    local tag="${1:-}"
    tag="${tag##*/}"    # drop any registry / repository prefix
    tag="${tag##*:}"    # keep the tag when a full image reference was passed
    tag="${tag%%@*}"    # drop a digest suffix
    # The trailing OS segment is required, so a truncated or reordered tag fails
    # the match instead of producing one confident field.
    if [[ "$tag" =~ ^([0-9]+\.[0-9]+\.[0-9]+)-([0-9]+\.[0-9]+\.[0-9]+)-[A-Za-z] ]]; then
        printf '%s %s\n' "${BASH_REMATCH[1]}" "${BASH_REMATCH[2]}"
        return 0
    fi
    printf 'unknown unknown\n'
}

# dcgm_exporter_from_kubectl reads the dcgm-exporter image from the Kubernetes API.
#
# Usage: dcgm_exporter_from_kubectl cluster|slurm
#
# The exporter version exists only in its container image tag, so this is the
# one place the audit reads that tag from a live pod list. The k8s harness and
# the Slurm harness both call it. It makes one read-only `kubectl get pods`
# call with a bounded request timeout and sets four globals:
# DCGM_EXPORTER_IMAGE, DCGM_EXPORTER_PRESENT, DCGM_EXPORTER_VERSION_SOURCE, and
# DCGM_EXPORTER_VERSION_REASON.
#
# "cluster" scope is the k8s harness, where the kubectl context is the audited
# cluster. A complete pod list with no exporter therefore proves absence.
#
# "slurm" scope is the fallback for Slurm on Kubernetes (Slinky, SUNK,
# Soperator), where the exporter runs as a pod beside the Slurm workers. The
# audit host can have a kubectl context for some other cluster, so the image is
# accepted only when one pod name, pod hostname, or Kubernetes node name in the
# list is also a Slurm node name from sinfo. This scope never claims absence,
# because the exporter can also run outside Kubernetes. Each path that cannot
# read a version keeps the exporter unknown and records the reason, so the
# fallback cannot change an unknown grade into a false pass or a false fail.
dcgm_exporter_from_kubectl() {
    local scope="${1:-cluster}"
    local pods_json matched request_timeout=60s
    local -a slurm_nodes=()
    DCGM_EXPORTER_IMAGE=""
    DCGM_EXPORTER_PRESENT="unknown"
    DCGM_EXPORTER_VERSION_SOURCE=""
    DCGM_EXPORTER_VERSION_REASON=""
    if ! command -v kubectl >/dev/null 2>&1; then
        DCGM_EXPORTER_VERSION_REASON="kubectl is not installed on the audit host"
        return 0
    fi
    if ! command -v jq >/dev/null 2>&1; then
        DCGM_EXPORTER_VERSION_REASON="jq is not installed on the audit host"
        return 0
    fi
    # A fallback must not stall a Slurm audit, so it waits less than the
    # k8s harness, where this list is primary evidence.
    [[ "$scope" == "slurm" ]] && request_timeout=20s
    if ! pods_json=$(kubectl get pods --all-namespaces -o json \
            --request-timeout="$request_timeout" 2>/dev/null) || [[ -z "$pods_json" ]]; then
        DCGM_EXPORTER_VERSION_REASON="kubectl could not list pods because it has no context, no access, or timed out"
        return 0
    fi
    if [[ "$scope" == "slurm" ]]; then
        mapfile -t slurm_nodes < <(sinfo -h -N -o '%N' 2>/dev/null | sort -u)
        matched=""
        if [[ ${#slurm_nodes[@]} -gt 0 ]]; then
            matched=$(jq -r --args '$ARGS.positional as $nodes
                | [.items[]? | (.metadata.name, .spec.hostname, .spec.nodeName)
                   | strings | select(IN($nodes[]))] | first // ""' \
                "${slurm_nodes[@]}" <<< "$pods_json" 2>/dev/null || true)
        fi
        if [[ -z "$matched" ]]; then
            DCGM_EXPORTER_VERSION_REASON="the kubectl context has no pod or node that matches a Slurm node name, so it is not proven to be this cluster"
            return 0
        fi
    fi
    DCGM_EXPORTER_IMAGE=$(jq -r '
        [.items[]?.spec.containers[]?
         | select(((.name // "") + " " + (.image // ""))
                  | test("dcgm-exporter"; "i"))
         | .image] | first // ""' <<< "$pods_json" 2>/dev/null || true)
    if [[ -n "$DCGM_EXPORTER_IMAGE" ]]; then
        DCGM_EXPORTER_PRESENT=true
        DCGM_EXPORTER_VERSION_SOURCE="kubectl_image_tag"
    elif [[ "$scope" == "cluster" ]]; then
        DCGM_EXPORTER_PRESENT=false
        DCGM_EXPORTER_VERSION_SOURCE="kubectl_pod_list"
    else
        DCGM_EXPORTER_VERSION_REASON="kubectl listed no dcgm-exporter pod, and a Slurm fallback does not claim absence"
    fi
    return 0
}

# slurm_k8s_worker_dcgm reads DCGM and NVSentinel evidence for one Slurm worker
# from the Kubernetes API on Slurm on Kubernetes (Slinky, SUNK, Soperator).
#
# Usage: slurm_k8s_worker_dcgm <worker hostname>
#
# There DCGM runs in its own pod (GPU Operator nvidia-dcgm, or the host engine
# embedded in dcgm-exporter), so the slurmd container has no dcgmi. The worker
# is the pod whose name or hostname is the worker hostname, or the node with
# that name; that proves the context is this cluster. Sets K8S_DCGM_POD ("<ns>/<pod>" of a Running DCGM
# pod on the worker's node), K8S_DCGM_EXEC (true when dcgmi runs in that pod),
# K8S_NVSENTINEL (true, false, or unknown) and K8S_DCGM_REASON.
#
# NVSentinel is true when its gpu-health-monitor runs on the worker's node and
# fault-quarantine runs without --dry-run=true. Quarantine cordons the node,
# and the Slurm operator marks a cordoned node DRAIN.
slurm_k8s_worker_dcgm() {
    local worker="$1" pods_json node
    K8S_DCGM_POD="" K8S_DCGM_EXEC=false K8S_NVSENTINEL=unknown K8S_DCGM_REASON=""
    if ! command -v kubectl >/dev/null 2>&1 || ! command -v jq >/dev/null 2>&1; then
        K8S_DCGM_REASON="kubectl or jq is not installed on the audit host"
        return 0
    fi
    if ! pods_json=$(kubectl get pods --all-namespaces -o json --request-timeout=20s 2>/dev/null) \
            || [[ -z "$pods_json" ]]; then
        K8S_DCGM_REASON="kubectl could not list pods because it has no context, no access, or timed out"
        return 0
    fi
    # Host-networked slurmd reports the node name, so a node name match counts too.
    node=$(jq -r --arg w "$worker" '([.items[]? | select(.metadata.name == $w or .spec.hostname == $w)
        | .spec.nodeName // empty] | first) // ([.items[]? | select(.spec.nodeName == $w)] | first
        | .spec.nodeName) // ""' <<< "$pods_json" 2>/dev/null || true)
    if [[ -z "$node" ]]; then
        K8S_DCGM_REASON="the kubectl context has no pod for Slurm worker ${worker}, so it is not proven to be this cluster"
        return 0
    fi
    # Prefer a standalone host engine pod: it ships dcgmi, distroless exporters do not.
    K8S_DCGM_POD=$(jq -r --arg n "$node" '[.items[]? | select(.spec.nodeName == $n and .status.phase == "Running")
        | select(.metadata.name | test("(^|-)dcgm(-exporter)?-"; "i") and (test("health-monitor") | not))
        | {k: (if (.metadata.name | test("exporter"; "i")) then 1 else 0 end),
           p: "\(.metadata.namespace)/\(.metadata.name)"}] | sort_by(.k) | (first // {}).p // ""' \
        <<< "$pods_json" 2>/dev/null || true)
    K8S_NVSENTINEL=$(jq -r --arg n "$node" '
        def named($x): (.metadata.labels["app.kubernetes.io/name"] // .metadata.name) | startswith($x);
        [.items[]? | select(.status.phase == "Running")] as $p
        | ([$p[] | select(.spec.nodeName == $n and named("gpu-health-monitor"))] | length > 0)
          and ([$p[] | select(named("fault-quarantine"))
                | select([.spec.containers[]?.args[]?] | index("--dry-run=true") | not)] | length > 0)' \
        <<< "$pods_json" 2>/dev/null || echo unknown)
    if [[ -n "$K8S_DCGM_POD" ]] && timeout 30 kubectl exec -n "${K8S_DCGM_POD%%/*}" "${K8S_DCGM_POD#*/}" \
            --request-timeout=20s -- dcgmi --version >/dev/null 2>&1; then
        K8S_DCGM_EXEC=true
    fi
    return 0
}

# k8s_dcgmi runs dcgmi in the DCGM pod that slurm_k8s_worker_dcgm found.
k8s_dcgmi() {
    timeout "${K8S_DCGMI_TIMEOUT:-60}" kubectl exec -n "${K8S_DCGM_POD%%/*}" "${K8S_DCGM_POD#*/}" -- dcgmi "$@"
}

# dcgm_version_from_check - the DCGM version the host check already collected.
#
# host-check.sh owns the `dcgmi --version` parse and emits WORKER_DCGM_VERSION
# as its first non-blank line ("dcgmi  version: 4.6.0"), or "not-found" when
# dcgmi is absent. This reads that one value; it does not add a second dcgmi
# call or a second parser.
dcgm_version_from_check() {
    local raw
    raw=$(printf '%s\n' "${1:-}" | grep '^WORKER_DCGM_VERSION=' | head -1 | cut -d= -f2- || true)
    if [[ "$raw" == "not-found" ]]; then
        printf 'not-installed\n'
    elif [[ "$raw" =~ ([0-9]+\.[0-9]+(\.[0-9]+)?) ]]; then
        printf '%s\n' "${BASH_REMATCH[1]}"
    else
        printf 'unknown\n'
    fi
}

# Print the containerd release that the kubelet reports for one node. $1 is
# the `kubectl get nodes -o json` document and $2 is the node name. A node
# that runs a different runtime, for example CRI-O, prints nothing.
kubelet_containerd_version() {
    jq -r --arg node "${2:-}" '.items[]? | select(.metadata.name == $node)
        | (.status.nodeInfo.containerRuntimeVersion // "")
        | select(startswith("containerd://")) | ltrimstr("containerd://")' \
        <<< "${1:-}" 2>/dev/null | head -1 || true
}

# Select the containerd version to grade. $1 is the host read and $2 is the
# kubelet report. The host read finds no binary when a distribution keeps
# containerd outside PATH, as K3s and RKE2 do, although that containerd runs
# every pod. In that case the kubelet report is the evidence.
resolve_containerd_version() {
    local host="${1:-unknown}" kubelet="${2:-}"
    case "$host" in
        unknown|not-installed) printf '%s\n' "${kubelet:-$host}" ;;
        *) printf '%s\n' "$host" ;;
    esac
}

build_security_version_audit() {
    # $1 is raw host-check KEY=VALUE output. Remaining arguments are versions
    # collected from the worker container and GPU checks.
    local check_output="${1:-}"
    local driver="${2:-unknown}"
    local nct="${3:-unknown}"
    local runc="${4:-unknown}"
    local docker="${5:-unknown}"
    local gpu_vendor="${6:-nvidia}"
    local cuda="${7:-}"
    local harness="${8:-${CLUSTERMAX_AUDIT_HARNESS:-}}"
    local containerd="${9:-unknown}"
    local policy="${WORKLOAD_DIR}/security_version_audit.py"
    if [[ -z "$cuda" ]]; then
        cuda=$(printf '%s\n' "$check_output" | grep '^WORKER_NVCC_VERSION=' | head -1 | cut -d= -f2- || true)
    fi
    cuda="${cuda:-unknown}"
    local -a args=(--driver "$driver" --nct "$nct" --runc "$runc" --containerd "$containerd" --docker "$docker" --cuda "$cuda" --gpu-vendor "$gpu_vendor")
    local line dev fw vendor
    local amd_model amd_evidence
    amd_model=$(printf '%s\n' "$check_output" | sed -n 's/^WORKER_AMD_GPU_MODEL=//p' | head -1)
    amd_evidence=$(printf '%s\n' "$check_output" | sed -n 's/^WORKER_AMD_DRIVER_EVIDENCE=//p' | head -1)
    # Never pair a model from one worker with a package from another.
    local amd_key amd_count
    for amd_key in WORKER_HOSTNAME WORKER_AMD_GPU_MODEL WORKER_AMD_DRIVER_EVIDENCE; do
        amd_count=$(printf '%s\n' "$check_output" | grep -c "^${amd_key}=" || true)
        if [[ "$amd_count" -gt 1 ]]; then
            amd_evidence='{"collectionError":"Multiple host records require per-host grading"}'
            break
        fi
    done
    [[ -n "$amd_evidence" ]] || amd_evidence='{}'
    args+=(--amd-model "${amd_model:-unknown}" --amd-driver-evidence "$amd_evidence")

    # BlueField VIRTIO-Net controller (NVIDIA a_id 5815, CVE-2026-65094). The
    # version lives on the DPU ARM side, so it comes from the fabric check
    # rather than from the host-check KEY=VALUE stream. The check reports
    # "unknown" for every state it could not resolve and "not-installed" only
    # for a completed scan that found no applicable DPU, so a check that cannot
    # run never reaches the evaluator as a pass.
    # DCGM and dcgm-exporter (NVIDIA a_id 5857, CVE-2026-47483). The DCGM
    # version comes from the host check's existing dcgmi parse. The exporter
    # version exists only in its container image tag, which is a Kubernetes
    # deployment detail, so the k8s collector supplies DCGM_EXPORTER_IMAGE and
    # DCGM_EXPORTER_PRESENT. The standalone collector also supplies
    # DCGM_EXPORTER_PRESENT, from its socket, systemd, and process scan, because
    # that one host is the whole fleet and the scan can therefore be complete.
    # The Slurm collectors read the tag through dcgm_exporter_from_kubectl when
    # the audit host has a kubectl context for the same Slurm-on-Kubernetes
    # cluster. Otherwise Slurm reports unknown with the reason, because its
    # port 9400 scan carries no version. "not-installed" is claimed only when
    # a scan positively found none.
    local dcgm dcgm_exporter tag_dcgm tag_exporter
    dcgm=$(dcgm_version_from_check "$check_output")
    dcgm_exporter="unknown"
    if [[ -n "${DCGM_EXPORTER_IMAGE:-}" ]]; then
        read -r tag_dcgm tag_exporter <<< "$(dcgm_versions_from_tag "$DCGM_EXPORTER_IMAGE")"
        dcgm_exporter="$tag_exporter"
        # The image tag also carries the DCGM version the exporter ships, which
        # is the only source on a k8s node with no dcgmi.
        #
        # "not-installed" defers to the tag as well as "unknown". The exporter
        # image being on this node is positive proof that DCGM is deployed here
        # as a container, so a host-level "no dcgmi binary" is not evidence of
        # absence. On a GPU Operator cluster, the common Kubernetes shape, the
        # host never has dcgmi, so gating on "unknown" alone meant the fallback
        # never fired on exactly the hosts it was written for: a node running
        # DCGM below the minimum graded not_applicable, saying DCGM was not
        # installed, while the tag proved otherwise.
        #
        # A real version read from the running host engine still wins, and a
        # malformed tag leaves "unknown" rather than restoring "not-installed",
        # because a deployed controller with an unreadable version is a warning
        # and not a clean host.
        case "$dcgm" in
            unknown|not-installed) dcgm="$tag_dcgm" ;;
        esac
    elif [[ "${DCGM_EXPORTER_PRESENT:-unknown}" == "false" ]]; then
        dcgm_exporter="not-installed"
    fi
    args+=(--dcgm "$dcgm" --dcgm-exporter "$dcgm_exporter")
    # The full k8s collector reads the tag through monitoring-k8s.sh and sets
    # no source, so an image without a source is still a kubectl image tag.
    local exporter_source="${DCGM_EXPORTER_VERSION_SOURCE:-}"
    [[ -z "$exporter_source" && -n "${DCGM_EXPORTER_IMAGE:-}" ]] \
        && exporter_source="kubectl_image_tag"
    [[ -n "$exporter_source" ]] && args+=(--dcgm-exporter-source "$exporter_source")
    [[ -n "${DCGM_EXPORTER_VERSION_REASON:-}" ]] \
        && args+=(--dcgm-exporter-reason "${DCGM_EXPORTER_VERSION_REASON}")

    # "per-host" grades one host of a fleet for security_fleet.py, which keeps
    # the cluster-wide VIRTIO-Net rollup from the sampled run, so the
    # fabric-wide virtio-net check is not repeated for every host.
    if [[ "$harness" == "standalone" || "$harness" == "per-host" ]]; then
        VIRTIO_NET_VERSION="not-installed"
        VIRTIO_NET_LINE=""
        VIRTIO_NET_MODE="absent"
        VIRTIO_NET_SOURCE="harness-policy"
        VIRTIO_NET_REASON="scale-out checks do not apply to standalone"
        VIRTIO_NET_STATE="complete"
        VIRTIO_NET_WORST=""
        VIRTIO_NET_WORST_LINE=""
        VIRTIO_NET_WORST_MODE=""
        VIRTIO_NET_WORST_HOST=""
        VIRTIO_NET_OBSERVED_JSON=""
        VIRTIO_NET_ISOLATION_JSON=""
        SNAP4_JSON='{"state":"not_applicable","reason":"scale-out checks do not apply to standalone","observed":[]}'
    else
        virtio_net_check_facts
    fi
    args+=(--virtio-net "$VIRTIO_NET_VERSION")
    [[ -n "$VIRTIO_NET_LINE" ]] && args+=(--virtio-net-line "$VIRTIO_NET_LINE")
    [[ -n "$VIRTIO_NET_MODE" ]] && args+=(--virtio-net-mode "$VIRTIO_NET_MODE")
    [[ -n "$VIRTIO_NET_SOURCE" ]] && args+=(--virtio-net-source "$VIRTIO_NET_SOURCE")
    [[ -n "$VIRTIO_NET_REASON" ]] && args+=(--virtio-net-reason "$VIRTIO_NET_REASON")
    [[ -n "$VIRTIO_NET_STATE" ]] && args+=(--virtio-net-state "$VIRTIO_NET_STATE")
    # Per-host facts that must survive the cluster rollup. Each value is a
    # single quoted array element, so an embedded JSON array, spaces, brackets,
    # or quotes cannot split the argument list; this is the same handling
    # dpu-isolation-json already uses. Empty values are omitted so the
    # evaluator falls back to the rollup, which is the pre-existing behavior.
    [[ -n "$VIRTIO_NET_WORST" ]] && args+=(--virtio-net-worst "$VIRTIO_NET_WORST")
    [[ -n "$VIRTIO_NET_WORST_LINE" ]] \
        && args+=(--virtio-net-worst-line "$VIRTIO_NET_WORST_LINE")
    [[ -n "$VIRTIO_NET_WORST_MODE" ]] \
        && args+=(--virtio-net-worst-mode "$VIRTIO_NET_WORST_MODE")
    [[ -n "$VIRTIO_NET_WORST_HOST" ]] \
        && args+=(--virtio-net-worst-host "$VIRTIO_NET_WORST_HOST")
    [[ -n "$VIRTIO_NET_OBSERVED_JSON" ]] \
        && args+=(--virtio-net-observed-json "$VIRTIO_NET_OBSERVED_JSON")
    [[ -n "$VIRTIO_NET_ISOLATION_JSON" ]] \
        && args+=(--dpu-isolation-json "$VIRTIO_NET_ISOLATION_JSON")
    [[ -n "$SNAP4_JSON" ]] && args+=(--snap4-json "$SNAP4_JSON")

    if [[ ! -f "$policy" ]] || ! command -v python3 >/dev/null 2>&1; then
        printf '%s\n' '{"amdDriver":{"status":"unknown"},"nvidiaDriver":{"status":"unknown"},"nvidiaContainerToolkit":{"status":"unknown"},"cudaToolkit":{"status":"unknown"},"docker":{"status":"unknown"},"runc":{"status":"unknown"},"containerd":{"status":"unknown"},"connectxFirmware":{"status":"unknown"},"dcgm":{"status":"unknown"},"dcgmExporter":{"status":"unknown"},"virtioNetBluefield":{"status":"unknown"},"dpuHostIsolation":{"status":"unknown"},"snap4Container":{"status":"unknown"}}'
        return 0
    fi

    # host-check.sh reports "true" only when it actually read a bus (the RDMA
    # sysfs tree, or a PCI listing that names no NVIDIA device) and "false" when
    # it could not, and the key is absent from a check that never ran. Only the
    # positive claim may reach the evaluator, because a complete inventory with
    # no NVIDIA device grades not_applicable, which reads as a pass. Every other
    # value leaves the flag off, and the evaluator reports unknown.
    if grep -q '^WORKER_SECURITY_NIC_INVENTORY_COMPLETE=true$' <<< "$check_output"; then
        args+=(--connectx-inventory-complete)
    fi

    # The NVIDIA driver minimum only applies where an NVIDIA GPU exists, and
    # absence graded not_applicable reads as a pass. Set the flag only when
    # every named host record completed a PCI scan and reported no NVIDIA
    # device. A record that omits those keys is not an absence claim. A stream
    # with no host name still needs one completed absence pair and no contrary
    # line. A mixed fleet, an unread bus, or a missing key leaves the flag off,
    # and the evaluator keeps reporting unknown so the provider is asked to
    # attest.
    local gpu_hosts gpu_complete gpu_absent
    gpu_hosts=$(printf '%s\n' "$check_output" | grep -c '^WORKER_HOSTNAME=' || true)
    gpu_complete=$(printf '%s\n' "$check_output" | grep -c '^WORKER_SECURITY_GPU_INVENTORY_COMPLETE=true$' || true)
    gpu_absent=$(printf '%s\n' "$check_output" | grep -c '^WORKER_SECURITY_NVIDIA_GPU_PRESENT=false$' || true)
    if [[ "$gpu_complete" -ge 1 && "$gpu_complete" -eq "$gpu_absent" ]] \
        && { [[ "$gpu_hosts" -eq 0 ]] || [[ "$gpu_hosts" -eq "$gpu_complete" ]]; } \
        && ! grep -q '^WORKER_SECURITY_GPU_INVENTORY_COMPLETE=false$' <<< "$check_output" \
        && ! grep -q '^WORKER_SECURITY_NVIDIA_GPU_PRESENT=true$' <<< "$check_output" \
        && ! grep -q '^WORKER_SECURITY_NVIDIA_GPU_PRESENT=unknown$' <<< "$check_output"; then
        args+=(--nvidia-gpu-absent)
    fi

    while IFS= read -r line; do
        [[ "$line" =~ ^WORKER_SECURITY_NIC_FW_VER_([^=]+)=(.*)$ ]] || continue
        dev="${BASH_REMATCH[1]}"
        fw="${BASH_REMATCH[2]}"
        vendor=$(printf '%s\n' "$check_output" \
            | grep "^WORKER_SECURITY_NIC_PCI_VENDOR_${dev}=" \
            | head -1 | cut -d= -f2- || true)
        if [[ "$vendor" == "0x15b3" ]]; then
            args+=(--connectx-firmware "${dev}=${fw}")
        elif [[ -z "$vendor" || "$vendor" == "unknown" ]]; then
            # A completed device scan is only not-applicable when every
            # observed device is positively identified as non-NVIDIA.
            args+=(--connectx-firmware "${dev}=unknown")
        fi
    done <<< "$check_output"

    python3 "$policy" "${args[@]}" 2>/dev/null \
        || printf '%s\n' '{"amdDriver":{"status":"unknown"},"nvidiaDriver":{"status":"unknown"},"nvidiaContainerToolkit":{"status":"unknown"},"cudaToolkit":{"status":"unknown"},"docker":{"status":"unknown"},"runc":{"status":"unknown"},"containerd":{"status":"unknown"},"connectxFirmware":{"status":"unknown"},"dcgm":{"status":"unknown"},"dcgmExporter":{"status":"unknown"},"virtioNetBluefield":{"status":"unknown"},"dpuHostIsolation":{"status":"unknown"},"snap4Container":{"status":"unknown"}}'
}

# Some Slurm/Pyxis integrations return a zero srun status after the task plugin
# reports that Enroot could not import or start the container. Treat those
# semantic errors as check failures so the audit does not publish a false pass.
pyxis_check_failure_lines() {
    local output="${1:-}"
    grep -Ei \
        "pyxis: (container start failed|couldn.t start container|failed to import docker image)|enroot-[^:]*:.*(failed|permission denied|operation not permitted)" \
        <<< "$output"
}

pyxis_check_output_has_failure() {
    local output="${1:-}"
    if pyxis_check_failure_lines "$output" >/dev/null; then
        printf 'true\n'
    else
        printf 'false\n'
    fi
}

# The GPU worker container test starts only when srun exposes the Pyxis
# options and a GPU partition is known. Without a partition the test never
# starts, and pyxisRuntimeWorks remains the default false.
pyxis_worker_test_should_run() {
    local cli_available="${1:-}"
    local gpu_partition="${2:-}"
    [[ "$cli_available" == "true" && -n "$gpu_partition" ]]
}

select_pyxis_check_image() {
    if [[ -n "${CLUSTERMAX_PYXIS_CHECK_IMAGE:-}" ]]; then
        printf '%s\n' "$CLUSTERMAX_PYXIS_CHECK_IMAGE"
    elif [[ "${AMD_GPUS_PRESENT:-false}" == "true" && -n "${CLUSTERMAX_CONTAINER_ROCM_PYTORCH:-}" ]]; then
        printf '%s\n' "$CLUSTERMAX_CONTAINER_ROCM_PYTORCH"
    elif [[ -n "${CLUSTERMAX_CONTAINER_NGC_PYTORCH:-}" ]]; then
        printf '%s\n' "$CLUSTERMAX_CONTAINER_NGC_PYTORCH"
    else
        printf '%s\n' "nvcr.io/nvidia/pytorch:26.04-py3"
    fi
}

amd_gpu_check_present() {
    local gpu_count="${1:-0}"
    local gpu_model="${2:-}"

    if [[ "$gpu_count" =~ ^[1-9][0-9]*$ ]]; then
        return 0
    fi
    [[ -n "$gpu_model" && "$gpu_model" != "unknown" ]]
}

rocm_counter_access_state() {
    local kfd_access="${1:-unknown}"
    local render_access="${2:-unknown}"

    if [[ "$kfd_access" == "allowed" && "$render_access" == "allowed" ]]; then
        printf '%s\n' "allowed"
    elif [[ "$kfd_access" == "denied" || "$kfd_access" == "absent" \
        || "$render_access" == "denied" || "$render_access" == "absent" ]]; then
        printf '%s\n' "denied"
    else
        printf '%s\n' "untested"
    fi
}

# List NCCL libraries installed on the host while excluding Enroot/Pyxis
# container data. A failed image import can leave a partial libnccl.so below an
# enroot-data tree; reporting that file as host NCCL makes the audit depend on
# which containers a previous job happened to attempt.
find_host_nccl_candidates() {
    local roots=("$@")
    (( ${#roots[@]} > 0 )) || roots=(/usr /opt /lib /lib64)
    find "${roots[@]}" \
        \( -path '*/enroot-data' -o -path '*/enroot-data/*' \
           -o -path '*/enroot-cache' -o -path '*/enroot-cache/*' \) -prune \
        -o -name 'libnccl.so*' -print 2>/dev/null
}

# Convert a Kubernetes resource.Quantity string to a plain number. Kubernetes
# canonicalizes large extended-resource counts with SI suffixes (for example,
# 1000 shared RDMA devices becomes "1k"), which jq's tonumber rejects.
k8s_quantity_to_number() {
    local quantity="${1:-0}"
    if [[ ! "$quantity" =~ ^([+-]?[0-9]+([.][0-9]+)?)([numkKMGTPE]|[KMGTPE]i|[eE][+-]?[0-9]+)?$ ]]; then
        echo "invalid Kubernetes quantity: $quantity" >&2
        return 1
    fi

    local number="${BASH_REMATCH[1]}"
    local suffix="${BASH_REMATCH[3]}"
    awk -v number="$number" -v suffix="$suffix" 'BEGIN {
        multiplier[""] = 1
        multiplier["n"] = 1e-9
        multiplier["u"] = 1e-6
        multiplier["m"] = 1e-3
        multiplier["k"] = 1e3
        multiplier["K"] = 1e3
        multiplier["M"] = 1e6
        multiplier["G"] = 1e9
        multiplier["T"] = 1e12
        multiplier["P"] = 1e15
        multiplier["E"] = 1e18
        multiplier["Ki"] = 1024
        multiplier["Mi"] = 1024 ^ 2
        multiplier["Gi"] = 1024 ^ 3
        multiplier["Ti"] = 1024 ^ 4
        multiplier["Pi"] = 1024 ^ 5
        multiplier["Ei"] = 1024 ^ 6
        if (suffix ~ /^[eE][+-]?[0-9]+$/) {
            value = number * (10 ^ (substr(suffix, 2) + 0))
        } else {
            value = number * multiplier[suffix]
        }
        printf "%.15g\n", value
    }'
}

# Render a Kubernetes memory quantity for operators. Keep the binary conversion
# used by Ki/Mi/Gi inputs, but cap the display at the familiar GB label so a
# multi-terabyte node reads as (for example) 2657.6 GB instead of raw Ki.
format_k8s_memory() {
    local quantity="${1:-N/A}"
    local bytes
    if ! bytes=$(k8s_quantity_to_number "$quantity" 2>/dev/null); then
        printf '%s\n' "$quantity"
        return 0
    fi
    awk -v bytes="$bytes" 'BEGIN {
        if (bytes >= 1024 ^ 3) {
            value = bytes / (1024 ^ 3); unit = "GB"
        } else if (bytes >= 1024 ^ 2) {
            value = bytes / (1024 ^ 2); unit = "MB"
        } else if (bytes >= 1024) {
            value = bytes / 1024; unit = "KB"
        } else {
            value = bytes; unit = "B"
        }
        rendered = sprintf("%.1f", value)
        sub(/[.]0$/, "", rendered)
        print rendered " " unit
    }'
}

sum_k8s_quantities() {
    local total=0 quantity number
    while IFS= read -r quantity; do
        [[ -z "$quantity" ]] && continue
        number=$(k8s_quantity_to_number "$quantity") || return 1
        total=$(awk -v total="$total" -v number="$number" 'BEGIN { printf "%.15g", total + number }')
    done
    printf '%s\n' "$total"
}

classify_nic_fabric() {
    local ll="$1" rate_raw="$2" vendor="$3" roce_flag="$4"
    local gb gen
    gb=$(echo "$rate_raw" | grep -oE '^[0-9]+' | head -1)
    [[ -z "$gb" ]] && gb=0
    gen=$(echo "$rate_raw" | grep -oE '\b(SDR|DDR|QDR|FDR|EDR|HDR|NDR|XDR)\b' | head -1)

    # AWS EFA. PCI vendor 0x1d0f is Amazon. EFA does not advertise an
    # IB/Ethernet generation in the same sysfs schema, so rely on rate alone.
    if [[ "$vendor" == "0x1d0f" ]]; then
        if [[ "$gb" -gt 0 ]]; then
            echo "EFA ${gb}G"
        else
            echo "EFA"
        fi
        return
    fi

    if [[ "$ll" == "InfiniBand" ]]; then
        if [[ -n "$gen" && "$gb" -gt 0 ]]; then
            # HDR100 = 2X HDR cable run at 100 Gb/s. Distinct from full HDR 200G.
            if [[ "$gen" == "HDR" && "$gb" -lt 200 ]]; then
                echo "HDR100 ${gb}G IB"
            else
                echo "${gen} ${gb}G IB"
            fi
        elif [[ "$gb" -gt 0 ]]; then
            echo "InfiniBand ${gb}G"
        else
            echo "InfiniBand (rate unknown)"
        fi
        return
    fi

    if [[ "$ll" == "Ethernet" ]]; then
        local suffix=""
        [[ "$roce_flag" == "true" ]] && suffix=" RoCEv2"
        if [[ "$gb" -gt 0 ]]; then
            echo "${gb}GbE${suffix}"
        else
            echo "Ethernet (rate unknown)${suffix}"
        fi
        return
    fi

    echo "other (link_layer=${ll:-unknown}, rate=${rate_raw:-unknown})"
}

add_netutil_status() {
    local key="$1"
    local label="$2"
    local path_var="WORKER_NETUTIL_${key}_PATH"
    local status_var="WORKER_NETUTIL_${key}_STATUS"
    local path="${!path_var:-}"
    local status="${!status_var:-untested}"
    local installed="false"
    if [[ -n "$path" ]]; then
        installed="true"
        case "$status" in
            pass) print_info "${label}: ${path}" ;;
            timeout) print_warn "${label}: ${path} (timed out)" ;;
            fail) print_warn "${label}: ${path} (command failed)" ;;
            *) print_warn "${label}: ${path} (${status})" ;;
        esac
    else
        print_warn "${label}: not found"
    fi
    NETUTILS_JSON_ENTRIES+=("\"${label}\": {\"installed\": ${installed}, \"path\": \"${path:-none}\", \"status\": \"${status}\"}")
}

audit_ufm_secured_profile() {
    local rdma_type="${1:-none}"
    local applicable="false"
    local verification_status="not_applicable"
    local -a required_controls=(
        "Full MAD key protection with randomized seeds: MKEY, VSKEY, PMKEY, CCKEY, Class C key (N2N), AM and job keys, SMKEY, and SAKEY"
        "GUID-based access control using the allowed_guid_list feature"
        "Service-level authentication via service_key (e.g., for AM services)"
        "Enhanced SA trust model applied to all commands"
        "MAD rate limiting (MAD Limiter) to protect against abuse and congestion"
        "DoS/DDoS protection: automatically identifies and limits excessive packet rates from individual nodes to protect the management node"
        "Source-based rate limiting: monitors and controls traffic based on the source LID address of each node"
    )

    print_section 'UFM "Secured Bare Metal Cloud" Profile'
    case "$rdma_type" in
        infiniband)
            applicable="true"
            verification_status="provider_attestation_required"
            print_info 'Provider-side control: the complete UFM profile cannot be tested with tenant credentials.'
            print_detail "For a shared fabric, request the provider's security verification report:"
            for control in "${required_controls[@]}"; do
                print_detail "  - ${control}"
            done
            ;;
        roce|efa|none)
            print_info "Not applicable: native InfiniBand was not detected."
            ;;
        *)
            applicable="null"
            verification_status="unknown"
            print_warn "Applicability unknown: ${rdma_type} does not distinguish InfiniBand from other RDMA fabrics."
            print_detail "Confirm the fabric type with the provider; native InfiniBand requires the secured profile review."
            ;;
    esac

    UFM_SECURED_PROFILE_JSON=$(printf '%s\n' "${required_controls[@]}" | jq -R . | jq -s \
        --argjson applicable "$applicable" \
        --arg status "$verification_status" \
        '{
            applicable: $applicable,
            status: $status,
            verificationScope: "provider-fabric",
            profile: "Secured Bare Metal Cloud",
            verification: "Confirm in UFM and review the Continuous Security Verification report",
            requiredControls: .
        }')
}

summarize_gpu_nodes() {
    local nodes_json="${1:-[]}"
    jq -c '
        [.[] | select((.gpus // 0) > 0)] as $gpu_nodes
        | {
            nodeCount: ($gpu_nodes | length),
            totalGpus: ($gpu_nodes | map(.gpus) | add // 0),
            perNode: (
                $gpu_nodes
                | map(.gpus)
                | unique
                | if length == 1 then .[0] else 0 end
            ),
            totalCpus: ($gpu_nodes | map(.cpus) | add // 0),
            totalMemoryGB: (
                ($gpu_nodes | map(.memory) | add // 0) / 1024
                | floor
            )
        }
    ' <<< "$nodes_json"
}

# Count Slurm node states from `scontrol show nodes` state strings. Compare
# complete state tokens so POWERED_DOWN does not count as a DOWN base state.
count_slurm_node_states() {
    local nodes_json="${1:-[]}"
    jq -c '
        def tokens: (.state // "") | ascii_upcase | split("+");
        def base: (tokens | first) // "";
        def has_drain: (tokens | any(. == "DRAIN" or . == "DRAINED" or . == "DRAINING"));
        def is_down: (base == "DOWN" or base == "DOWN*" or has_drain);
        {
            total: length,
            idle: ([.[] | select((base | startswith("IDLE")) and (is_down | not))] | length),
            allocated: ([.[] | select((base | startswith("ALLOC")) and (is_down | not))] | length),
            downDrained: ([.[] | select(is_down)] | length),
            poweredDown: ([.[] | select(tokens | any(. == "POWERED_DOWN" or . == "POWERING_DOWN" or . == "POWER_DOWN"))] | length)
        }
    ' <<< "$nodes_json"
}

# Count states from `sinfo` or `snodes` table rows. Slurm appends one suffix
# character to the state word, including `~` for a powered-down idle node.
count_snodes_states() {
    local snodes_out="${1:-}"
    awk '
        NR == 1 { next }
        NF < 5 { next }
        {
            count = $4 + 0
            state = tolower($5)
            sub(/[~#%*$@!+]$/, "", state)
            total += count
            if (state == "down" || state == "drain" || state == "drng" \
                || state == "drained" || state == "draining") {
                down += count
            } else if (state == "idle") {
                idle += count
            } else if (state == "alloc" || state == "allocated") {
                alloc += count
            }
        }
        END {
            printf "{\"total\":%d,\"idle\":%d,\"allocated\":%d,\"downDrained\":%d}\n", \
                total + 0, idle + 0, alloc + 0, down + 0
        }
    ' <<< "$snodes_out"
}

scontrol_node_inventory() {
    # Preserve partition membership from each one-line node record.
    awk '
        {
            delete fields
            for (i = 1; i <= NF; i++) {
                equal = index($i, "=")
                if (equal > 0) fields[substr($i, 1, equal - 1)] = substr($i, equal + 1)
            }
            if (fields["NodeName"] == "") next
            gpu = 0
            count = split(fields["Gres"], gres, ",")
            for (i = 1; i <= count; i++) {
                if (match(gres[i], /^gpu(:[A-Za-z0-9_.-]+)?:[0-9]+/)) {
                    value = substr(gres[i], RSTART, RLENGTH)
                    sub(/^.*:/, "", value)
                    gpu += value
                }
            }
            partition = fields["Partitions"]
            if (partition == "(null)") partition = ""
            printf "%s|%s|%d|%d|%d|%s\n", fields["NodeName"], fields["State"],
                fields["CPUTot"], fields["RealMemory"], gpu, partition
        }
    ' <<< "${1:-}" | jq -Rn '[inputs | split("|") |
        {name: .[0], state: .[1], cpus: (.[2] | tonumber),
         memory: (.[3] | tonumber), gpus: (.[4] | tonumber), partition: .[5]}]'
}

snodes_inventory() {
    # This table does not carry GRES counts. Keep unknown distinct from zero.
    local hostlist state partition hosts host
    awk 'NR > 1 && NF >= 6 {
        partition = $1
        sub(/\*$/, "", partition)
        printf "%s|%s|%s\n", $6, $5, partition
    }' <<< "${1:-}" | while IFS='|' read -r hostlist state partition; do
        [[ "$hostlist" == "(null)" || "$hostlist" == "n/a" ]] && continue
        hosts="$hostlist"
        if [[ "$hostlist" == *"["* || "$hostlist" == *","* ]]; then
            # Hostlist expansion is local to the Slurm client, even when
            # controller inventory queries are unavailable.
            hosts=$(scontrol show hostnames "$hostlist" 2>/dev/null) || hosts=""
        fi
        while IFS= read -r host; do
            [[ -n "$host" ]] && printf '%s|%s|%s\n' "$host" "$state" "$partition"
        done <<< "$hosts"
    done | jq -Rn '[inputs | split("|") |
        {name: .[0], state: .[1], partition: .[2], cpus: 0, memory: 0, gpus: null}]'
}

# Select two usable compute nodes for the worker-to-worker SSH probe. Prefer
# GPU nodes when the inventory identifies at least two of them. Put the worker
# that supplied the host check first when it is present in the candidate set.
select_worker_ssh_nodes() {
    local nodes_json="${1:-[]}"
    local preferred_source="${2:-}"
    # null means a standalone invocation; [] means allocation scope is unknown
    # or empty, so no worker may be selected.
    local allocated_nodes_json="${3:-null}"
    local gpu_partition="${4:-}"
    jq -r --arg preferred "$preferred_source" --argjson allocated "$allocated_nodes_json" \
        --arg partition "$gpu_partition" '
        def usable:
            ((.state // "") | test("[*~#$!%@^]")) as $flagged
            | ($flagged | not)
            and (
            ((.state // "") | ascii_upcase | split("+")) as $tokens
            | ($tokens | any(. == "IDLE" or . == "MIXED" or . == "MIX" or . == "ALLOCATED" or . == "ALLOC"))
            and (($tokens | any(
                . == "DRAIN" or . == "DRAINED" or . == "DRAINING" or . == "DRNG"
                or . == "NO_RESPOND" or . == "NOT_RESPONDING"
                or . == "POWERED_DOWN" or . == "POWERING_DOWN" or . == "POWER_DOWN"
            )) | not));
        (if $allocated == null and $partition != "" and $partition != "none"
         then [.[] | select(((.partition // "") | split(",") | index($partition)) != null)]
         else . end)
        | [.[] | select(usable)
             | select($allocated == null or (.name as $name | $allocated | index($name) != null))] as $usable
        | [$usable[] | select((.gpus // 0) > 0)] as $gpu
        | (if ($gpu | length) >= 2 then $gpu else $usable end) as $pool
        | (if $allocated == null
           then [$pool[] | select(((.state // "") | ascii_upcase | split("+")[0]) == "IDLE")]
           else $pool end) as $sources
        | ($sources | map(.name) | unique) as $source_names
        | (if ($source_names | index($preferred)) != null then $preferred
           else $source_names[0] end) as $source
        | if $source == null then empty
          else $source, ([$pool[].name | select(. != $source)] | unique | .[0] // empty)
          end
    ' <<< "$nodes_json"
}

select_gpu_partition() {
    local sinfo_rows="${1:-}"
    awk -F'|' '
        function has_gpu(gres) {
            return gres ~ /(^|[,[:space:]])gpu(:[A-Za-z0-9_.-]+)?:[0-9]+/
        }
        function has_gpu_name(partition) {
            return partition ~ /(^|[-_])(gpu|b[0-9][0-9][0-9]|gb[0-9][0-9][0-9]|h[0-9][0-9][0-9]|a[0-9][0-9][0-9]?|mi[0-9][0-9][0-9][A-Za-z]*)([-_]|$)/
        }
        {
            partition = $1
            sub(/^[[:space:]]+/, "", partition)
            sub(/[[:space:]]+$/, "", partition)
            sub(/\*$/, "", partition)
            node = $2
            sub(/^[[:space:]]+/, "", node)
            sub(/[[:space:]]+$/, "", node)
            if (partition == "" || node == "") {
                next
            }
            key = partition SUBSEP node
            if (seen[key]++) {
                next
            }
            node_count[partition]++
            if (has_gpu($3)) {
                gpu_count[partition]++
            }
        }
        END {
            for (partition in node_count) {
                if (gpu_count[partition] == 0) {
                    continue
                }
                gpu_only_rank = gpu_count[partition] == node_count[partition] ? 0 : 1
                name_rank = has_gpu_name(tolower(partition)) ? 0 : 1
                printf "%d|%d|%s\n", gpu_only_rank, name_rank, partition
            }
        }
    ' <<< "$sinfo_rows" \
        | sort -t'|' -k1,1n -k2,2n -k3,3 \
        | head -1 \
        | cut -d'|' -f3-
}

# Preserve three states in security JSON. Missing check evidence must never be
# serialized as a negative finding because that would turn an unverified host
# boundary into a false pass.
json_bool_or_unknown() {
    case "${1:-}" in
        true|false) printf '%s' "$1" ;;
        *) printf '"unknown"' ;;
    esac
}

# Query and user-interface ports of multi-tenant metrics backends, with the
# product behind each one. A query answered on one of these ports can carry
# another tenant's series, so the security audit checks them.
CMAX_MONITORING_QUERY_PORTS="3000:grafana 8428:victoriametrics 8481:vmselect 9009:mimir 9090:prometheus 10902:thanos"
# Per-node exporter ports. Platform evidence only: an exporter publishes its own
# host's metrics, so it answers no tenancy question and is never checked.
CMAX_MONITORING_EXPORTER_PORTS="9100:node-exporter 9400:dcgm-exporter"
# Process comm names that identify a backend, for a containerized or tarball
# install with no systemd unit and no socket visible to an unprivileged `ss`.
CMAX_MONITORING_PROCESSES="prometheus:prometheus grafana:grafana grafana-server:grafana thanos:thanos victoria-metrics:victoriametrics vmselect:vmselect mimir:mimir cortex:cortex"

# _cmax_list_add LIST ITEM - print LIST with ITEM appended when it is absent.
_cmax_list_add() {
    local list="${1:-}" item="${2:-}"
    if [[ -z "$item" ]]; then printf '%s' "$list"; return 0; fi
    case " $list " in
        *" $item "*) printf '%s' "$list"; return 0 ;;
    esac
    printf '%s' "${list:+$list }$item"
}

# _cmax_json_array_body LIST - print a space-separated list as JSON array items.
_cmax_json_array_body() {
    local out="" item
    for item in ${1:-}; do
        out="${out:+$out, }\"$item\""
    done
    printf '%s' "$out"
}

# collect_monitoring_evidence LISTEN_ADDRESSES - record monitoring endpoints and
# platform names in MONITORING_ENDPOINTS / MONITORING_PLATFORMS.
#
# A boolean ("prometheus": true) tells the reader a backend exists but gives the
# security audit nothing to check. The address and the product name make the
# observability-isolation check work with no operator configuration, and they
# keep "Grafana is running but did not answer" distinguishable from
# "no Grafana here". Input is one listen address per line, as `ss -tln` or
# `netstat -tln` reports it in its Local Address:Port column.
collect_monitoring_evidence() {
    local listening="${1:-}"
    local endpoint_list="" platform_list="" entry port product line token host name

    # Each line may be a bare `addr:port` (the column the collectors extract) or
    # a complete `ss` / `netstat` row, so every token on the line is considered.
    while IFS= read -r line; do
        [[ -z "$line" ]] && continue
        for token in $line; do
            for entry in $CMAX_MONITORING_QUERY_PORTS; do
                port="${entry%%:*}"
                product="${entry##*:}"
                [[ "$token" == *":$port" ]] || continue
                host="${token%:*}"
                case "$host" in
                    ""|"*"|"0.0.0.0"|"::"|"[::]") host="127.0.0.1" ;;
                esac
                endpoint_list="$(_cmax_list_add "$endpoint_list" "${host}:${port}")"
                platform_list="$(_cmax_list_add "$platform_list" "$product")"
            done
            for entry in $CMAX_MONITORING_EXPORTER_PORTS; do
                port="${entry%%:*}"
                if [[ "$token" == *":$port" ]]; then
                    platform_list="$(_cmax_list_add "$platform_list" "${entry##*:}")"
                fi
            done
        done
    done <<< "$listening"

    # `pgrep -x` anchors the whole process name, so a bare name misses the build
    # suffix that the real binaries carry: VictoriaMetrics ships
    # victoria-metrics-prod and vmselect-prod. The optional group accepts a build
    # tag or a version and nothing else, which matches the Python rule in
    # cmax/obs_discovery.py and still rejects prometheus-node-exporter.
    #
    # `pgrep -x` matches the kernel comm, which is capped at 15 characters, so a
    # longer name arrives truncated and the pattern above can never see it:
    # victoria-metrics-prod reads as victoria-metric. For a name of 15 or more
    # characters the truncation is therefore tried as well.
    for entry in $CMAX_MONITORING_PROCESSES; do
        name="${entry%%:*}"
        if pgrep -x "${name}([-_.]?(prod|[0-9][0-9._-]*))?" >/dev/null 2>&1; then
            platform_list="$(_cmax_list_add "$platform_list" "${entry##*:}")"
        elif (( ${#name} >= 15 )) && pgrep -x "${name:0:15}" >/dev/null 2>&1; then
            platform_list="$(_cmax_list_add "$platform_list" "${entry##*:}")"
        fi
    done

    MONITORING_ENDPOINTS="$(_cmax_json_array_body "$endpoint_list")"
    MONITORING_PLATFORMS="$(_cmax_json_array_body "$platform_list")"
    if [[ -n "$endpoint_list" ]]; then
        print_detail "monitoring query endpoints: ${endpoint_list}"
    fi
    if [[ -n "$platform_list" ]]; then
        print_detail "monitoring platforms: ${platform_list}"
    fi
    return 0
}

# Worker loopback listeners are not reachable from the controller. Wildcard
# listeners use the checked worker address, never the controller loopback.
worker_monitoring_addresses() {
    local listening="${1:-}" worker="${2:-}" address host port plain_host
    while IFS= read -r address; do
        host="${address%:*}"
        port="${address##*:}"
        plain_host="${host#[}"
        plain_host="${plain_host%]}"
        [[ "$port" =~ ^[0-9]+$ && "$plain_host" =~ ^[[:alnum:]._:%*-]+$ ]] || continue
        case "$host" in
            127.*|::1|\[::1\]) continue ;;
            "*"|"0.0.0.0"|"::"|"[::]")
                [[ -n "$worker" && "$worker" != "unknown" ]] || continue
                host="$worker"
                ;;
        esac
        printf '%s:%s\n' "$host" "$port"
    done <<< "${listening//|/$'\n'}"
}

gpu_error_scan_script() {
    cat <<'EOF'
journal_err=$(mktemp) || journal_err=/dev/null
logs=$(journalctl --no-pager --since "7 days ago" _TRANSPORT=kernel 2>"$journal_err"); rc=$?
warnings=$(cat "$journal_err" 2>/dev/null); [[ "$journal_err" == /dev/null ]] || rm -f "$journal_err"
if [[ $rc -eq 0 ]] && ! grep -qiE 'not seeing messages|permission denied|inaccessible system journals|failed to open|no journal files' <<< "$warnings"; then
    source=journalctl
elif logs=$(dmesg -T 2>/dev/null) && [[ -n "$logs" ]]; then
    source=dmesg
else
    source=unavailable; logs=
fi
xids=$(grep -iE 'NVRM:.*Xid' <<< "$logs" || true)
xid_count=$(grep -c . <<< "$xids" || true)
last_xid=$(tail -1 <<< "$xids" | grep -oE 'Xid \(PCI:[^)]*\): [0-9]+' | grep -oE '[0-9]+$' || true)
amd_count=$(grep -ciE 'amdgpu:.*(error|fault|fail)' <<< "$logs" || true)
printf 'GPU_ERROR\t%s\t%s\t%s\t%s\t%s\n' "$(hostname)" "$source" "${xid_count:-0}" "${last_xid:-none}" "${amd_count:-0}"
EOF
}

aggregate_gpu_error_history() {
    local rows="$1" checked
    checked=$(awk -F '\t' '$1 == "GPU_ERROR" && $3 != "unavailable" {n++} END {print n+0}' <<< "$rows")
    (( checked > 0 )) || return 1
    GPU_ERROR_NODES_CHECKED=$checked
    DMESG_XIDS_COUNT=$(awk -F '\t' '$1 == "GPU_ERROR" && $4 ~ /^[0-9]+$/ {n += $4} END {print n+0}' <<< "$rows")
    DMESG_XID_LAST=$(awk -F '\t' '$1 == "GPU_ERROR" && $5 ~ /^[0-9]+$/ {last=$5} END {print last ? last : "none"}' <<< "$rows")
    DMESG_AMDGPU_ERRORS_COUNT=$(awk -F '\t' '$1 == "GPU_ERROR" && $6 ~ /^[0-9]+$/ {n += $6} END {print n+0}' <<< "$rows")
}

# build_audit_json - emit the raw audit JSON consumed by merge_audit.py.
# Identical across slurm/standalone except the cluster type, so the per-harness
# collector sets AUDIT_TYPE before calling. (k8s has its own JSON shape.)
build_audit_json() {
    local prometheus_json dcgm_exporter_json node_exporter_json grafana_json
    local ib_sm_key_json ssh_to_compute_json grafana_head_json grafana_worker_json
    local januscape_exposed_json
    local nvlink_topology_coverage_complete=false
    local security_advisory_json
    local security_version_audit_json="${SECURITY_VERSION_AUDIT_JSON:-}"
    januscape_exposed_json=$(json_bool_or_unknown "${WORKER_JANUSCAPE_EXPOSED:-}")
    grade_ubuntu_kernel_cves "${WORKER_OS_ID:-unknown}" \
        "${WORKER_OS_VERSION_ID:-unknown}" "${WORKER_GUEST_KERNEL_RUNNING:-unknown}"
    if [[ "${AUDIT_TYPE:-}" == "standalone" \
            && "${WORKER_NVLINK_TOPOLOGY_CHECKED:-false}" == "true" ]]; then
        nvlink_topology_coverage_complete=true
    fi
    prometheus_json=$(json_bool_or_unknown "${PROMETHEUS_DETECTED:-}")
    dcgm_exporter_json=$(json_bool_or_unknown "${DCGM_EXPORTER_DETECTED:-}")
    node_exporter_json=$(json_bool_or_unknown "${NODE_EXPORTER_DETECTED:-}")
    grafana_json=$(json_bool_or_unknown "${GRAFANA_DETECTED:-}")
    ib_sm_key_json=$(json_bool_or_unknown "${IB_SM_KEY_CONFIGURED:-}")
    ssh_to_compute_json=$(json_bool_or_unknown "${SSH_TO_COMPUTE:-}")
    grafana_head_json=$(json_bool_or_unknown "${GRAFANA_HEAD_NODE_DETECTED:-}")
    grafana_worker_json=$(json_bool_or_unknown "${GRAFANA_WORKER_NODE_DETECTED:-}")
    [[ -n "$security_version_audit_json" ]] || security_version_audit_json="{}"
    # gpus.driverVersion is vendor-neutral; AMD hosts have no NVIDIA reading.
    local gpu_driver_json="${DRIVER_VERSION:-unknown}"
    if [[ "$gpu_driver_json" == unknown && "${AMD_GPUS_PRESENT:-false}" == true \
        && -n "${WORKER_AMD_DRIVER_VERSION:-}" ]]; then
        gpu_driver_json="$WORKER_AMD_DRIVER_VERSION"
    fi
    security_advisory_json=$(build_security_advisory_json \
        --host-facts "${WORKER_CHECK_OUTPUT:-}" \
        --bad-epoll-os "${WORKER_OS_ID:-unknown}" \
        --bad-epoll-release "${WORKER_OS_VERSION_ID:-unknown}" \
        --bad-epoll-running "${WORKER_GUEST_KERNEL_RUNNING:-unknown}" \
        --bad-epoll-signature "${WORKER_BAD_EPOLL_SIGNATURE:-unknown}" \
        --bad-epoll-package "${WORKER_BAD_EPOLL_PACKAGE:-unknown}" \
        --bad-epoll-livepatch "${WORKER_BAD_EPOLL_LIVEPATCH:-unknown}" \
        --fragnesia-status "${WORKER_FRAGNESIA_STATUS:-unknown}" \
        --fragnesia-compared-abi "${WORKER_FRAGNESIA_ABI_FLOOR:-unknown}" \
        --ubuntu-kernel-status "${WORKER_UBUNTU_KERNEL_MINIMUM_STATUS:-unknown}" \
        --ubuntu-kernel-abi "${WORKER_UBUNTU_KERNEL_ABI:-unknown}" \
        --ubuntu-kernel-floor "${WORKER_UBUNTU_KERNEL_ABI_FLOOR:-unknown}" \
        --januscape-cpu-exposed "${WORKER_NESTED_CPU_EXPOSED:-false}" \
        --januscape-kvm-exposed "${WORKER_KVM_DEVICE:-false}" \
        --januscape-module "${WORKER_NESTED_MODULE:-none}" \
        --januscape-nested-enabled "${WORKER_NESTED_ENABLED:-unknown}" \
        --januscape-exposed "$januscape_exposed_json" \
        --januscape-status "${WORKER_JANUSCAPE_STATUS:-unknown}" \
        --qemu-status "${WORKER_QEMU_CVE_2024_3446_STATUS:-unknown}" \
        --vmscape-status "${WORKER_VMSCAPE_STATUS:-unknown}")
    cat <<EOF
{
  "audit": {
    "version": "2.1",
    "type": "${AUDIT_TYPE}",
    "timestamp": "${AUDIT_TIMESTAMP}",
    "clusterName": "${AUDIT_CLUSTER_NAME}",
    "hostname": "$(hostname)"
  },
  "serverLocation": {
    "externalIp": "${GEO_IP}",
    "city": "${GEO_CITY}",
    "region": "${GEO_REGION}",
    "country": "${GEO_COUNTRY}",
    "org": "${GEO_ORG}",
    "coordinates": "${GEO_LOC}",
    "checkScope": "${GEO_CHECK_SCOPE:-unknown}"
  },
  "slurm": {
    "version": "${SLURM_VERSION_NUM}",
    "controlMachine": "${CONTROL_MACHINE}",
    "slurmUser": "${SLURM_USER}",
    "services": {
      "slurmctld": ${SLURMCTLD_RUNNING},
      "slurmd": ${SLURMD_RUNNING},
      "slurmdCheckScope": "${SLURMD_CHECK_SCOPE:-unknown}",
      "slurmdbd": ${SLURMDBD_RUNNING}
    },
    "accounting": {
      "storageType": "${ACCOUNTING_STORAGE:-none}",
      "sacctAvailable": ${SACCT_AVAILABLE}
    }
  },
  "nodes": {
    "total": ${TOTAL_NODES},
    "idle": ${IDLE_NODES},
    "allocated": ${ALLOCATED_NODES},
    "down": ${DOWN_NODES},
    "totalCpus": ${TOTAL_CPUS},
    "totalMemoryGB": ${TOTAL_MEMORY_GB}
  },
  "partitions": {
    "default": "${DEFAULT_PARTITION}",
    "gpuPartition": "${GPU_PARTITION:-none}",
    "list": ${PARTITIONS_JSON}
  },
  "gpus": {
    "total": ${TOTAL_GPUS},
    "nodeCount": ${GPU_NODE_COUNT:-0},
    "perNode": ${GPUS_PER_NODE:-0},
    "totalCpus": ${GPU_TOTAL_CPUS:-0},
    "totalMemoryGB": ${GPU_TOTAL_MEMORY_GB:-0},
    "model": "${GPU_MODEL}",
    "memoryMB": "${GPU_MEMORY:-0}",
    "driverVersion": "${gpu_driver_json}",
    "pciDeviceCount": "${WORKER_GPU_PCI_COUNT:-unknown}",
    "cudaVersion": "${CUDA_VERSION}",
    "gpuDirectRdma": ${GPUDIRECT_RDMA},
    "gpuDirectRdmaPath": {
      "dmaBuf": ${WORKER_NVIDIA_DMABUF:-false},
      "nvidiaOpen": ${WORKER_NVIDIA_OPEN:-false},
      "nvidiaPeermemLegacy": ${WORKER_PEERMEM_LEGACY:-false}
    },
    "pcieAcs": {
      "scoped": ${ACS_SCOPED:-false},
      "supported": ${ACS_SUPPORTED:-false},
      "bridges": ${ACS_BRIDGES:-0},
      "enabledCount": ${ACS_ENABLED_COUNT:-0},
      "totalBridges": ${ACS_TOTAL_BRIDGES:-0},
      "enabled": "${ACS_ENABLED:-unknown}",
      "method": "${ACS_METHOD:-config}",
      "functionalPair": "${ACS_FUNCTIONAL_PAIR:-none}",
      "functionalSyndrome": "${ACS_FUNCTIONAL_SYNDROME:-}"
    },
    "gdrcopy": {
      "installed": ${GDRCOPY_INSTALLED},
      "libraryPath": "${GDRCOPY_LIB_PATH:-not-found}",
      "gdrdrvLoaded": ${GDRCOPY_GDRDRV_LOADED}
    },
    "amd": {
      "present": ${AMD_GPUS_PRESENT},
      "model": "${WORKER_AMD_GPU_MODEL:-none}",
      "driverVersion": "${WORKER_AMD_DRIVER_VERSION:-unknown}",
      "rocmVersion": "${WORKER_ROCM_VERSION:-unknown}",
      "rocmSmi": ${ROCM_SMI_AVAILABLE},
      "amdSmi": ${AMD_SMI_AVAILABLE},
      "amdPeermem": ${AMD_PEERMEM_LOADED},
      "rocmContainerToolkit": ${ROCM_CONTAINER_TOOLKIT},
      "rdc": {
        "installed": ${RDC_INSTALLED},
        "path": "${WORKER_RDC_PATH:-none}",
        "version": "${WORKER_RDC_VERSION:-unknown}",
        "smokeTest": "${WORKER_RDC_SMOKE:-untested}"
      },
      "rocmBandwidthTest": {
        "installed": ${ROCM_BANDWIDTH_TEST_INSTALLED},
        "path": "${WORKER_ROCM_BANDWIDTH_TEST_PATH:-none}"
      },
      "rocprof": {
        "installed": ${ROCPROF_INSTALLED:-false},
        "path": "${WORKER_ROCPROF_PATH:-none}",
        "version": "${WORKER_ROCPROF_VERSION:-unknown}",
        "hardwareCounterAccess": "${ROCM_COUNTER_ACCESS:-untested}",
        "kfdAccess": "${WORKER_ROCM_KFD_ACCESS:-unknown}",
        "renderNodeAccess": "${WORKER_ROCM_RENDER_ACCESS:-unknown}",
        "profilingGroups": "${WORKER_ROCM_PROFILING_GROUPS:-none}"
      },
      "rvs": {
        "installed": ${RVS_INSTALLED:-false},
        "path": "${WORKER_RVS_PATH:-none}",
        "version": "${WORKER_RVS_VERSION:-unknown}",
        "confDir": "${WORKER_RVS_CONF_DIR:-none}"
      },
      "transferBench": {
        "installed": ${TRANSFERBENCH_INSTALLED:-false},
        "path": "${WORKER_TRANSFERBENCH_PATH:-none}"
      }
    },
    "thermals": {
      "idleTempMax": "${GPU_IDLE_TEMP_MAX}",
      "idlePowerMax": "${GPU_IDLE_POWER_MAX}",
      "busyCount": "${WORKER_GPU_BUSY_COUNT:-unknown}"
    },
    "dmesgErrors": {
      "xidsCount": "${DMESG_XIDS_COUNT}",
      "lastXid": "${DMESG_XID_LAST}",
      "amdgpuErrorsCount": "${DMESG_AMDGPU_ERRORS_COUNT}",
      "nodesChecked": ${GPU_ERROR_NODES_CHECKED:-0},
      "nodesTotal": ${GPU_ERROR_NODES_TOTAL:-1}
    }
  },
  "software": {
    "ncu": {
      "installed": ${NCU_INSTALLED},
      "path": "${NCU_PATH:-none}",
      "version": "${NCU_VERSION}",
      "profilingEnabled": $(json_bool_or_unknown "${NCU_PROFILING_ENABLED:-}"),
      "hardwareCounterAccess": "${NCU_COUNTER_ACCESS}"
    },
    "cudaVisibleDevices": "${WORKER_CUDA_VISIBLE_DEVICES:-unknown}",
    "nvidiaVisibleDevices": "${WORKER_NVIDIA_VISIBLE_DEVICES:-unknown}",
    "perf": {
      "installed": ${PERF_INSTALLED},
      "perfEventParanoid": "${PERF_EVENT_PARANOID}",
      "kptrRestrict": "${PERF_KPTR_RESTRICT}",
      "statAccess": "${PERF_STAT_ACCESS}",
      "topAccess": "${PERF_TOP_ACCESS}"
    },
    "ubuntuMirror": {
      "status": "${WORKER_APT_MIRROR:-unknown}",
      "archiveHosts": "${WORKER_APT_ARCHIVE_HOSTS:-}"
    },
    "workerCheckOk": ${WORKER_CHECK_OK},
    "workerNode": "${WORKER_HOSTNAME}",
    "ncclVersion": "${NCCL_VERSION}",
    "ncclPath": "${NCCL_PATH}",
    "hpcxInPath": ${HPCX_IN_PATH},
    "nvccInPath": ${NVCC_IN_PATH},
    "cudaVersion": "${NVCC_VERSION}",
    "cuda": {
      "nvccPath": "${NVCC_PATH:-none}",
      "cudaHome": "${CUDA_HOME_VAL:-none}",
      "cudaHomeSource": "${CUDA_HOME_SOURCE:-unknown}",
      "cudaHomeExists": ${CUDA_HOME_EXISTS:-false}
    },
    "nccl": {
      "installed": ${NCCL_INSTALLED},
      "version": "${NCCL_VERSION}",
      "path": "${NCCL_PATH}"
    },
    "mpi": {
      "installed": ${MPI_INSTALLED},
      "path": "${MPIRUN_PATH:-none}",
      "srunPmixAvailable": ${SRUN_MPI_PMIX}
    },
    "hpcx": {
      "installed": $([ -n "$HPCX_OPT_PATH" ] && echo "true" || echo "${HPCX_IN_PATH}"),
      "inPath": ${HPCX_IN_PATH},
      "path": "${HPCX_PATH:-none}"
    },
    "nvhpc": {
      "status": "${NVHPC_STATUS:-unknown}",
      "installed": ${NVHPC_INSTALLED:-false},
      "version": "${NVHPC_VERSION:-unknown}",
      "minimum": "${NVHPC_MINIMUM:-unknown}",
      "current": "${NVHPC_CURRENT:-unknown}",
      "path": "${WORKER_NVHPC_PATH:-none}",
      "onHead": ${NVHPC_ON_HEAD:-false},
      "onWorkers": ${NVHPC_ON_WORKERS:-false},
      "compilers": {
        "nvc": "${WORKER_NVHPC_NVC_VERSION:-not-found}",
        "nvcxx": "${WORKER_NVHPC_NVCXX_VERSION:-not-found}",
        "nvfortran": "${WORKER_NVHPC_NVFORTRAN_VERSION:-not-found}",
        "complete": ${WORKER_NVHPC_COMPILERS_OK:-false}
      },
      "components": {
        "complete": ${WORKER_NVHPC_COMPONENTS_OK:-false},
        "missing": "${NVHPC_COMPONENTS_MISSING:-not-checked}"
      }
    },
    "lmod": {
      "installed": ${LMOD_INSTALLED},
      "version": "${LMOD_VERSION:-none}"
    }
  },
  "lmod": {
    "installed": ${LMOD_INSTALLED},
    "hasCudaModule": ${HAS_CUDA_MODULE},
    "hasHpcxModule": ${HAS_HPCX_MODULE},
    "hasNcclModule": ${HAS_NCCL_MODULE}
  },
  "containers": {
    "runtimeScope": "${CONTAINER_RUNTIME_SCOPE:-${WORKER_CONTAINER_RUNTIME_SCOPE:-unknown}}",
    "pyxis": ${PYXIS_INSTALLED},
    "pyxisRuntimeWorks": ${PYXIS_RUNTIME_WORKS:-false},
    "pyxisCliAvailable": $( [[ "${PYXIS_CLI_AVAILABLE:-}" =~ ^(true|false)$ ]] && echo "$PYXIS_CLI_AVAILABLE" || echo null ),
    "pyxisRuntimeAttempted": $( [[ "${PYXIS_RUNTIME_ATTEMPTED:-}" == "true" ]] && echo true || echo false ),
    "pyxisRuntimeError": "${PYXIS_RUNTIME_ERROR:-}",
    "pyxisVersion": "${PYXIS_VERSION:-unknown}",
    "enroot": ${ENROOT_INSTALLED},
    "enrootVersion": "${ENROOT_VERSION}",
    "enrootImportWorks": ${ENROOT_IMPORT_WORKS},
    "docker": ${DOCKER_INSTALLED},
    "dockerVersion": "${DOCKER_VERSION}",
    "dockerRecommendedMin": "${DOCKER_RECOMMENDED_MIN}",
    "dockerVersionOk": ${DOCKER_VERSION_OK},
    "dockerOnWorkers": ${DOCKER_ON_WORKERS},
    "dockerUsable": "${DOCKER_USABLE:-not_applicable}",
    "workerCheckOk": ${CONTAINER_WORKER_CHECK_OK:-false},
    "workerNode": "${CONTAINER_WORKER_NODE:-unknown}",
    "nvidiaContainerToolkit": ${NVIDIA_CONTAINER_TOOLKIT},
    "nvidiaContainerToolkitVersion": "${NVIDIA_CT_VERSION}",
    "nvidiaContainerToolkitRecommendedMin": "${NVIDIA_CT_RECOMMENDED_MIN}",
    "nvidiaContainerToolkitVersionOk": ${NVIDIA_CT_VERSION_OK},
    "nvidiaContainerToolkitOnHead": ${NVIDIA_CT_ON_HEAD:-false},
    "nvidiaContainerToolkitOnWorkers": ${NVIDIA_CT_ON_WORKERS:-false},
    "dockerNvidiaRuntimeConfigured": ${DOCKER_NVIDIA_RUNTIME_CONFIGURED:-false},
    "runc": ${RUNC_INSTALLED:-false},
    "runcVersion": "${RUNC_VERSION:-unknown}",
    "singularity": ${SINGULARITY_INSTALLED},
    "singularityVersion": "${SINGULARITY_VERSION:-unknown}",
    "singularityUsable": "${SINGULARITY_USABLE:-not_applicable}",
    "singularityOnHead": ${SINGULARITY_ON_HEAD:-false},
    "singularityOnWorkers": ${SINGULARITY_ON_WORKERS:-false}
  },
  "securityVersions": ${security_version_audit_json},
  "networking": {
    "rdmaType": "${RDMA_TYPE}",
    "infinibandInstalled": ${IB_INSTALLED},
    "mofedVersion": "${MOFED_VERSION}",
    "rdmaDevices": "${MLNX_DEVICES:-none}",
    "hcaNamingValid": ${HCA_NAMING_VALID},
    "hcaDevices": ${HCA_DEVICES_JSON},
    "ibPkeysConfigured": ${IB_PKEYS_CONFIGURED},
    "ibPkeyCount": ${IB_PKEY_COUNT},
    "ibTenantIsolation": "${IB_TENANT_ISOLATION}",
    "ibTenantIsolationDetail": "${IB_TENANT_ISOLATION_DETAIL:-unknown}",
    "sharpAvailable": ${SHARP_AVAILABLE},
    "roceMode": ${ROCE_MODE},
    "topologyConfigured": $([ -n "$TOPOLOGY_CONF" ] && [ "$TOPOLOGY_CONF" != "(null)" ] && echo "true" || echo "false"),
    "topologyAware": $([ -n "$TOPOLOGY_CONF" ] && [ "$TOPOLOGY_CONF" != "(null)" ] && echo "true" || echo "false"),
    "topologyPlugin": "${TOPOLOGY_CONF:-none}",
    "topologyMechanisms": $([ -n "$TOPOLOGY_CONF" ] && [ "$TOPOLOGY_CONF" != "(null)" ] && printf '["slurm-%s"]' "${TOPOLOGY_CONF}" || echo "[]"),
    "ncclAutoConfig": $([ "$NCCL_CONF_OVERRIDES" = "false" ] && echo "true" || echo "false"),
    "ncclIbGidIndex": "${NCCL_GID_INDEX_VALUE}",
    "nicFabric": {
      "perDevice": ${NIC_FABRIC_JSON},
      "summary": "${NIC_FABRIC_SUMMARY:-none}",
      "computeFabricClass": "${COMPUTE_FABRIC_CLASS}",
      "computeFabricCount": ${COMPUTE_FABRIC_COUNT},
      "computeFabricGbps": ${COMPUTE_FABRIC_GBPS},
      "hasInfiniband": ${NIC_HAS_INFINIBAND},
      "hasRoce": ${NIC_HAS_ROCE},
      "hasEfa": ${NIC_HAS_EFA},
      "hasOther": ${NIC_HAS_OTHER},
      "efaDevices": "${WORKER_EFA_DEVICES:-none}",
      "efaLibfabric": ${WORKER_EFA_LIBFABRIC:-false}
    },
    "utilities": ${NETWORK_UTILITIES_JSON}
  },
  "security": {
    "ibSmKeyConfigured": ${ib_sm_key_json},
    "ibSmKeyStatus": "${IB_SM_KEY_STATUS:-unknown}",
    "ibSmKeyCheckScope": "${IB_SM_KEY_CHECK_SCOPE:-unknown}",
    "ibControlPlane": {
      "saqueryStatus": "${WORKER_SAQUERY_STATUS:-not-checked}",
      "saqueryAccess": "${WORKER_SAQUERY_ACCESS:-unverified}",
      "saNodeRecords": ${WORKER_SAQUERY_NODE_RECORDS:-0},
      "sminfoStatus": "${WORKER_SMINFO_STATUS:-not-checked}",
      "smLid": "${WORKER_SM_LID:-unknown}",
      "opensmOnCheckedWorker": $(json_bool_or_unknown "${WORKER_OPENSM_RUNNING:-unknown}")
    },
    "ibPkeyCount": ${IB_PKEY_COUNT},
    "sharpAmKeyConfigured": ${SHARP_AM_KEY_CONFIGURED},
    "slurmGpuDeviceIsolation": {
      "status": "${SLURM_GPU_DEVICE_ISOLATION_STATUS:-not_applicable}",
      "constrainDevices": "${SLURM_CONSTRAIN_DEVICES:-unknown}",
      "taskPlugin": "${TASK_PLUGIN:-unknown}"
    },
    "ufmSecuredBareMetalCloud": ${UFM_SECURED_PROFILE_JSON},
    "virtualization": {
      "type": "${WORKER_VIRT_TYPE:-unknown}",
      "guest": $(json_bool_or_unknown "${WORKER_VIRT_GUEST:-unknown}"),
      "qemuMachine": "${WORKER_QEMU_MACHINE:-unknown}",
      "virtioSerialExposed": ${WORKER_VIRTIO_SERIAL:-false}
    },
    "guestKernel": {
      "running": "${WORKER_GUEST_KERNEL_RUNNING:-unknown}",
      "newestInstalled": "${WORKER_GUEST_KERNEL_NEWEST_INSTALLED:-unknown}",
      "newerInstalled": ${WORKER_GUEST_KERNEL_NEWER_INSTALLED:-false},
      "rebootRequired": ${WORKER_GUEST_REBOOT_REQUIRED:-false},
      "ubuntuCveStatus": "${UBUNTU_KERNEL_CVE_STATUS:-unknown}",
      "ubuntuVulnerableCves": ${UBUNTU_KERNEL_VULNERABLE_CVES_JSON:-[]},
      "ubuntuCveGracePeriods": ${UBUNTU_KERNEL_CVE_GRACE_PERIODS_JSON:-[]},
      "ubuntuUnfixedCves": ${UBUNTU_KERNEL_UNFIXED_CVES_JSON:-[]}
    },
${security_advisory_json}
    "nvidiaMay2026": {
      "driverVersion": "${DRIVER_VERSION:-unknown}",
      "patched": "${WORKER_NVIDIA_MAY_2026_PATCHED:-unknown}",
      "nvlinkExposed": $(json_bool_or_unknown "${WORKER_NVLINK_EXPOSED:-unknown}")
    },
    "nvlinkBoundary": {
      "nvlinkExposed": $(json_bool_or_unknown "${WORKER_NVLINK_EXPOSED:-unknown}"),
      "topologyChecked": $(json_bool_or_unknown "${WORKER_NVLINK_TOPOLOGY_CHECKED:-false}"),
      "topologyCoverageComplete": ${nvlink_topology_coverage_complete},
      "nvidiaGpuPresent": $(json_bool_or_unknown "${WORKER_SECURITY_NVIDIA_GPU_PRESENT:-unknown}"),
      "targetIsVm": $(json_bool_or_unknown "${WORKER_VIRT_GUEST:-unknown}"),
      "allHostGpusVisible": $(json_bool_or_unknown "${WORKER_NVLINK_ALL_HOST_GPUS_VISIBLE:-unknown}"),
      "hostGpuCount": "${WORKER_NVLINK_HOST_GPU_COUNT:-unknown}",
      "visibleGpuCount": "${WORKER_NVLINK_VISIBLE_GPU_COUNT:-unknown}",
      "domainExclusive": $(json_bool_or_unknown "${CLUSTERMAX_NVLINK_DOMAIN_EXCLUSIVE_ATTESTED:-unknown}"),
      "domainExclusivitySource": "operator-attestation"
    },
    "pciePassthrough": {
      "guestIommuGroupCount": ${WORKER_IOMMU_GROUPS:-0},
      "hostVerificationRequired": true
    },
    "bmcIpmi": {
      "ipmitoolInstalled": ${IPMITOOL_INSTALLED},
      "ipmitoolPath": "${WORKER_IPMITOOL_PATH:-none}",
      "userAccess": "${IPMI_USER_ACCESS}",
      "sudoAccess": "${IPMI_SUDO_ACCESS}",
      "exposed": ${IPMI_EXPOSED}
    }
  },
  "healthChecks": {
    "programConfigured": ${HEALTH_CHECK_CONFIGURED},
    "program": "${HEALTH_CHECK_PROGRAM:-none}",
    "interval": "${HEALTH_CHECK_INTERVAL:-0}",
    "dcgmInstalled": ${DCGM_INSTALLED},
    "dcgmEvidence": "${DCGM_EVIDENCE:-none}",
    "dcgmSlurm": ${DCGM_SLURM},
    "dcgmSlurmEvidence": "${DCGM_SLURM_EVIDENCE:-none}",
    "dcgmHealthWatchesEnabled": ${DCGM_HEALTH_WATCHES_ENABLED},
    "dcgmDiagnostics": {
      "diagR1": "${DCGM_DIAG_R1}",
      "diagR2": "${DCGM_DIAG_R2}"
    },
    "nhcInstalled": ${NHC_INSTALLED},
    "nhcPath": "${NHC_PATH:-none}",
    "nhcCheckScope": "${NHC_CHECK_SCOPE:-unknown}",
    "prologRuntimeSec": "${PROLOG_RUNTIME_SEC}",
    "prologFast": "${PROLOG_FAST}",
    "monitoringStack": {
      "prometheus": ${prometheus_json},
      "dcgmExporter": ${dcgm_exporter_json},
      "nodeExporter": ${node_exporter_json},
      "grafana": ${grafana_json},
      "grafanaHeadNode": ${grafana_head_json},
      "grafanaWorkerNode": ${grafana_worker_json},
      "exporterCheckScope": "${MONITORING_EXPORTER_CHECK_SCOPE:-unknown}",
      "endpoints": [${MONITORING_ENDPOINTS:-}],
      "platforms": [${MONITORING_PLATFORMS:-}]
    },
    "autoRemediation": {
      "configured": ${AUTO_REMEDIATION_CONFIGURED},
      "resumeProgram": "${RESUME_PROGRAM:-none}",
      "returnToService": "${RETURN_TO_SERVICE:-0}",
      "unkillableStepProgram": "${UNKILLABLE_STEP:-none}"
    }
  },
  "access": {
    "sudoAvailable": ${SUDO_AVAILABLE},
    "passwordlessSsh": "${PASSWORDLESS_SSH}",
    "sshToComputeNodes": ${ssh_to_compute_json},
    "firstComputeNode": "${FIRST_COMPUTE_NODE}",
    "sshSourceNode": "${SSH_SOURCE_NODE:-none}",
    "sshTargetNode": "${SSH_TARGET_NODE:-none}",
    "sshCheckScope": "${SSH_CHECK_SCOPE:-unverified}",
    "slurmCommandsOk": ${SLURM_CMDS_OK},
    "essentialTools": ${ESSENTIAL_TOOLS_JSON},
    "userManagement": {
      "useradd": ${USERADD_AVAILABLE},
      "groupadd": ${GROUPADD_AVAILABLE}
    },
    "externalIdp": {
      "detected": ${IDP_DETECTED},
      "type": "${IDP_TYPE}"
    }
  },
  "resourceLimits": {
    "configRead": ${SLURM_CONFIG_READ:-false},
    "defCpusPerTask": "${DEF_CPUS_PER_TASK:-1}",
    "defMemPerCpu": ${DEF_MEM_PER_CPU:-0},
    "defMemPerGpu": ${DEF_MEM_PER_GPU:-0},
    "defMemPerNode": ${DEF_MEM_PER_NODE:-0},
    "maxMemPerCpu": ${MAX_MEM_PER_CPU:-0},
    "maxMemPerNode": ${MAX_MEM_PER_NODE:-0},
    "taskPlugin": "${TASK_PLUGIN}",
    "proctrackType": "${PROCTRACK_TYPE}",
    "cpuFreqDef": "${CPU_FREQ_DEF:-none}",
    "cpuFreqGovernors": "${CPU_FREQ_GOV:-none}"
  },
  "computeNodeOs": {
    "id": "${WORKER_OS_ID_VAL}",
    "versionId": "${WORKER_OS_VERSION_VAL}",
    "prettyName": "${WORKER_OS_PRETTY_VAL}",
    "kernel": "${WORKER_KERNEL_VAL}",
    "architecture": "${WORKER_ARCH_VAL}"
  },
  "computeNodeCpu": {
    "model": "${WORKER_CPU_MODEL:-unknown}",
    "sockets": "${WORKER_CPU_SOCKETS:-unknown}",
    "coresPerSocket": "${WORKER_CPU_CORES_PER_SOCKET:-unknown}",
    "threads": "${WORKER_CPU_THREADS:-unknown}",
    "threadsPerCore": "${WORKER_CPU_THREADS_PER_CORE:-unknown}",
    "baseMhz": "${WORKER_CPU_BASE_MHZ:-unknown}",
    "maxMhz": "${WORKER_CPU_MAX_MHZ:-unknown}",
    "curMhz": "${WORKER_CPU_CUR_MHZ:-unknown}",
    "governors": "${WORKER_CPU_GOVERNOR:-unknown}",
    "raplPackages": "${WORKER_CPU_RAPL_PACKAGES:-unknown}",
    "packagePowerLimitW": "${WORKER_CPU_PACKAGE_POWER_LIMIT_W:-unknown}",
    "source": "host-check"
  },
  "computeNodeMemory": {
    "populatedDimms": "${WORKER_MEM_DIMMS:-unknown}",
    "dimmSizesGB": "${WORKER_MEM_DIMM_SIZES_GB:-unknown}",
    "types": "${WORKER_MEM_TYPES:-unknown}",
    "ratedSpeedMts": "${WORKER_MEM_RATED_SPEED_MTS:-unknown}",
    "configuredSpeedMts": "${WORKER_MEM_CONFIGURED_SPEED_MTS:-unknown}",
    "effectiveBandwidthPerSocketGBs": "${WORKER_MEM_BW_PER_SOCKET_GBS:-unknown}",
    "effectiveBandwidthPerCoreGBs": "${WORKER_MEM_BW_PER_CORE_GBS:-unknown}",
    "source": "${WORKER_MEM_SOURCE:-unknown}"
  },
  "driveConfig": {
    "headNode": {
      "hostname": "$(hostname)",
      "bootDevice": {
        "device": "${HEAD_BOOT_DEV}",
        "fstype": "${HEAD_BOOT_FSTYPE}",
        "size": "${HEAD_BOOT_SIZE}"
      },
      "blockDevices": ${HEAD_BLKDEV_JSON:-[]},
      "localNvme": {
        "count": ${HEAD_NVME_COUNT:-0},
        "totalCapacityGB": ${HEAD_NVME_TOTAL_GB:-0},
        "devices": ${HEAD_NVME_DEVS_JSON:-[]}
      },
      "sharedMounts": ${HEAD_SHARED_MOUNTS_JSON:-[]}
    },
    "workerNode": {
      "hostname": "${WORKER_HOSTNAME}",
      "checkSucceeded": ${WORKER_CHECK_OK},
      "bootDevice": {
        "device": "${WORKER_BOOT_DEVICE}",
        "fstype": "${WORKER_BOOT_FSTYPE}",
        "size": "${WORKER_BOOT_SIZE}"
      },
      "blockDevices": ${WORKER_BLKDEV_JSON:-[]},
      "localNvme": {
        "count": ${WORKER_NVME_COUNT:-0},
        "totalCapacityGB": ${WORKER_NVME_TOTAL_GB:-0},
        "devices": ${WORKER_NVME_DEVS_JSON:-[]}
      },
      "sharedMounts": ${WORKER_SHARED_MOUNTS_JSON:-[]},
      "mountNamespace": ${WORKER_MOUNTS_JSON:-null}
    }
  }
}
EOF
}

# kv_lines_to_json - convert KEY=VALUE lines on stdin into a JSON object.
# Used to fold raw WORKER_* check output into audit_data (e.g. the k8s host check).
kv_lines_to_json() {
    jq -Rn '[inputs | capture("^(?<key>[^=]+)=(?<value>.*)$")?] | from_entries'
}

# slurm_job_gpus_per_node [NODE] - print how many GPUs a job step should request.
# A step sees only the GPUs it requests, so a check that requests one GPU on a
# node the job holds whole cannot see NVLink between the others. Inside an
# allocation this prints the job's GPUs on NODE, or the smallest per-node count
# without NODE. Outside an allocation, or when the count is unknown, it prints 1.
slurm_job_gpus_per_node() {
    local node="${1:-}" line nodes count min=""
    if [[ -z "${SLURM_JOB_ID:-}" ]]; then
        echo 1
        return 0
    fi
    while IFS= read -r line; do
        [[ "$line" =~ ^[[:space:]]*Nodes=([^[:space:]]+) ]] || continue
        nodes="${BASH_REMATCH[1]}"
        count=$(grep -oE 'GRES=[^[:space:]]+' <<< "$line" | awk '{
            n = split(substr($0, 6), parts, ",")
            for (i = 1; i <= n; i++) {
                if (parts[i] !~ /^gpu(:[A-Za-z0-9_.-]+)?:[0-9]+/) continue
                sub(/\(.*/, "", parts[i]); k = split(parts[i], f, ":"); total += f[k]
            }
        } END { print total + 0 }')
        [[ "$count" =~ ^[0-9]+$ ]] || count=0
        if [[ -n "$node" ]]; then
            if scontrol show hostnames "$nodes" 2>/dev/null | grep -qxF "$node"; then
                (( count > 0 )) && echo "$count" || echo 1
                return 0
            fi
            continue
        fi
        (( count > 0 )) || { echo 1; return 0; }
        [[ -z "$min" ]] || (( count < min )) && min="$count"
    done < <(scontrol show job -d "$SLURM_JOB_ID" 2>/dev/null)
    echo "${min:-1}"
}
