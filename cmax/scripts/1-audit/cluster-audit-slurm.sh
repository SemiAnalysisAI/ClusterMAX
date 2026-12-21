#!/bin/bash
# SLURM Cluster Audit Script — audits SLURM config, GPU, fabric, storage, and containers.

set -o pipefail

WORKLOAD_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=/dev/null
. "$WORKLOAD_DIR/audit-common.sh"
# shellcheck source=/dev/null
. "$WORKLOAD_DIR/security-fleet.sh"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m'

CUSTOM_NAME=""
OUTPUT_DIR=""
JSON_ONLY="false"

while [[ $# -gt 0 ]]; do
    case $1 in
        --name)
            CUSTOM_NAME="$2"
            shift 2
            ;;
        --output-dir)
            OUTPUT_DIR="$2"
            shift 2
            ;;
        --json-only)
            JSON_ONLY="true"
            shift
            ;;
        --help)
            cat <<'EOF'
Usage: ./cluster-audit-slurm.sh [options]

Options:
  --name <name>      Custom cluster name for output file
  --output-dir <dir> Directory for JSON output (default: ./audit-results)
  --json-only        Output JSON to stdout only, no file
  --help             Show this help message
EOF
            exit 0
            ;;
        *)
            echo "Unknown option: $1"
            exit 1
            ;;
    esac
done

if ! command -v jq &> /dev/null; then
    echo "Error: jq is required but not installed."
    echo "Install with: sudo apt install jq"
    exit 1
fi

# sinfo/scontrol may be group-restricted; proceed when srun is available and degrade gracefully.
SINFO_OK="false"
SCONTROL_OK="false"
if command -v sinfo &>/dev/null && sinfo --version &>/dev/null 2>&1; then
    SINFO_OK="true"
elif command -v srun &>/dev/null; then
    echo "Warning: sinfo/scontrol not accessible (permission restricted). Falling back to slurm.conf + srun."
else
    echo "Error: No SLURM commands accessible. Run this on a SLURM login node."
    exit 1
fi
# Use --version (valid on SLURM 25.x where `scontrol show version` is invalid).
if command -v scontrol &>/dev/null && scontrol --version &>/dev/null 2>&1; then
    SCONTROL_OK="true"
fi

SLURM_CONF_FILE="${SLURM_CONF:-/etc/slurm/slurm.conf}"

# Print ConstrainDevices from scontrol output or cgroup.conf (yes, no, or unknown).
slurm_constrain_devices() {
    local value file
    value=$(awk '$1 == "ConstrainDevices" && $2 == "=" { print tolower($3); exit }' \
        <<< "${SLURM_CONFIG_FULL:-}")
    if [[ -z "$value" ]]; then
        file="$(dirname "${SLURM_CONF_FILE:-/etc/slurm/slurm.conf}")/cgroup.conf"
        if [[ -r "$file" ]]; then
            value=$(awk -F= 'tolower($1) ~ /^[[:space:]]*constraindevices[[:space:]]*$/ {
                v = tolower($2); sub(/#.*/, "", v); gsub(/[[:space:]]/, "", v); print v; exit
            }' "$file")
            if [[ -z "$value" ]]; then
                value="no"
            fi
        fi
    fi
    case "$value" in
        yes|no) echo "$value" ;;
        *) echo "unknown" ;;
    esac
}

# Print pass/fail/unknown for GPU device isolation (requires task/cgroup + ConstrainDevices=yes).
slurm_gpu_device_isolation_status() {
    local task_plugin="${1:-}" constrain_devices="${2:-unknown}"
    case "$task_plugin" in
        ""|"(null)"|unknown) task_plugin="" ;;
    esac
    if [[ "$constrain_devices" == "no" ]]; then
        echo "fail"
    elif [[ -n "$task_plugin" && "$task_plugin" != *task/cgroup* ]]; then
        echo "fail"
    elif [[ -n "$task_plugin" && "$constrain_devices" == "yes" ]]; then
        echo "pass"
    else
        echo "unknown"
    fi
}

# Print true/false/unknown: slurmdbd stores per-job GPU usage (gres/gpuutil).
slurm_gpu_usage_accounting() {
    local autodetect="${1:-unknown}" storage tres gather
    [[ -n "${SLURM_CONFIG_FULL:-}" ]] || { echo "unknown"; return; }
    storage=$(awk '$1 == "AccountingStorageType" { print $3; exit }' <<< "$SLURM_CONFIG_FULL")
    tres=",$(awk '$1 == "AccountingStorageTRES" { print $3; exit }' <<< "$SLURM_CONFIG_FULL"),"
    gather=$(awk '$1 == "JobAcctGatherType" { print $3; exit }' <<< "$SLURM_CONFIG_FULL")
    if [[ "$storage" != *slurmdbd* || ( "$tres" != *,gres/gpu,* && "$tres" != *,gres/gpuutil,* ) \
            || -z "$gather" || "$gather" == "(null)" || "$gather" == */none ]]; then
        echo "false"
        return
    fi
    case "$autodetect" in
        nvml|rsmi|full) echo "true" ;;
        unknown|node-specific) echo "unknown" ;;
        *) echo "false" ;;
    esac
}

# Print pass/fail/unknown from the hpc_job label and GPU usage accounting (true/false/unknown).
slurm_gpu_job_attribution_status() {
    if [[ "${1:-}" == "true" || "${2:-}" == "true" ]]; then
        echo "pass"
    elif [[ "${1:-}" == "false" && "${2:-}" == "false" ]]; then
        echo "fail"
    else
        echo "unknown"
    fi
}

# Share an existing allocation with --overlap so nested srun steps do not block.
AUDIT_SRUN_FLAGS=()
if [[ -n "${SLURM_JOB_ID:-}" ]]; then
    AUDIT_SRUN_FLAGS=(--jobid="$SLURM_JOB_ID" --overlap)
fi

if [[ "$SCONTROL_OK" == "true" ]]; then
    SLURM_CONFIG_FULL=$(scontrol show config 2>/dev/null || echo "")
else
    # Normalize KEY=VALUE to KEY = VALUE to match `scontrol show config` output.
    SLURM_CONFIG_FULL=$(grep -v '^\s*#\|^\s*$' "${SLURM_CONF_FILE}" 2>/dev/null \
        | sed 's/[[:space:]]*=[[:space:]]*/  =  /g' || echo "")
fi

AUDIT_TIMESTAMP=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
AUDIT_TIMESTAMP_FILE=$(date +"%Y%m%d-%H%M%S")

# SECTION 1: SLURM Version & Cluster Identity
print_header "1. SLURM VERSION & CLUSTER IDENTITY"

SLURM_VERSION=$(sinfo --version 2>/dev/null | head -1 || srun --version 2>/dev/null | head -1 || echo "unknown")
SLURM_VERSION_NUM=$(echo "$SLURM_VERSION" | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1 || echo "0.0.0")

print_section "SLURM Version"
print_info "Version: ${SLURM_VERSION}"

CLUSTER_NAME=$(echo "$SLURM_CONFIG_FULL" | grep "^ClusterName" | awk '{print $3}' || echo "unknown")
CONTROL_MACHINE=$(echo "$SLURM_CONFIG_FULL" | grep "^SlurmctldHost" | awk '{print $3}' | head -1 || echo "unknown")
SLURM_USER=$(echo "$SLURM_CONFIG_FULL" | grep "^SlurmUser" | awk '{print $3}' || echo "slurm")

print_section "Cluster Identity"
print_info "Cluster Name: ${CLUSTER_NAME}"
print_info "Control Machine: ${CONTROL_MACHINE}"
if [[ -z "${SLURM_JOB_ID:-}" ]]; then
    print_warn "SLURM_JOB_ID is not set: worker fan-out checks will report unknown"
    print_detail "Run the audit inside an allocation, for example: salloc -N2 --gres=gpu:1 cmax audit"
fi
print_info "SLURM User: ${SLURM_USER}"
print_info "Hostname: $(hostname)"

# Check SLURM daemons locally first, then via scontrol/sacctmgr for remote controllers.
print_section "SLURM Services"
SLURMCTLD_RUNNING=$(pgrep -x slurmctld &>/dev/null && echo "true" || echo "false")
SLURMD_RUNNING="false"
SLURMD_CHECK_SCOPE="unverified"
SLURMDBD_RUNNING=$(pgrep -x slurmdbd &>/dev/null && echo "true" || echo "false")

if [[ "$SLURMCTLD_RUNNING" == "true" ]]; then
    print_info "slurmctld: Running (local process)"
elif [[ "$SCONTROL_OK" == "true" ]] && _ctld_ping=$(scontrol ping 2>/dev/null) && grep -q 'UP' <<< "$_ctld_ping"; then
    SLURMCTLD_RUNNING="true"
    CTLD_HOST=$(grep -m1 'UP' <<< "$_ctld_ping" | sed -E 's/.* at ([^ ]+) .*/\1/')
    print_info "slurmctld: Running (reachable via scontrol ping${CTLD_HOST:+ at ${CTLD_HOST}}; controller on a separate node/pod)"
else
    print_warn "slurmctld: Not running here and not reachable via scontrol ping"
fi

print_detail "slurmd: check deferred until the compute-node check"

DBD_CONFIGURED=$(echo "$SLURM_CONFIG_FULL" | grep -i "AccountingStorageType" | grep -qi "slurmdbd" && echo "true" || echo "false")
if [[ "$SLURMDBD_RUNNING" == "true" ]]; then
    print_info "slurmdbd: Running (local process)"
elif command -v sacctmgr &>/dev/null && sacctmgr ping 2>/dev/null | grep -q 'UP'; then
    SLURMDBD_RUNNING="true"
    print_info "slurmdbd: Running (reachable via sacctmgr ping; on a separate node/pod)"
elif [[ "$DBD_CONFIGURED" == "true" ]] && command -v sacctmgr &>/dev/null && sacctmgr -n show cluster &>/dev/null; then
    SLURMDBD_RUNNING="true"
    print_info "slurmdbd: Running (accounting reachable via sacctmgr; on a separate node/pod)"
elif [[ "$DBD_CONFIGURED" == "true" ]]; then
    print_warn "slurmdbd: Configured (accounting_storage/slurmdbd) but not reachable"
else
    print_detail "slurmdbd: Not configured (no accounting_storage/slurmdbd)"
fi

print_section "Server Location"
GEO_REGION=""
GEO_CITY=""
GEO_COUNTRY=""
GEO_IP=""
GEO_ORG=""
GEO_LOC=""
GEO_CHECK_SCOPE="unverified"
print_detail "Location check deferred until the compute-node check"

# SECTION 2: Node Inventory
print_header "2. NODE INVENTORY"

NODES_JSON="[]"
TOTAL_NODES=0; IDLE_NODES=0; ALLOCATED_NODES=0; DOWN_NODES=0; TOTAL_CPUS=0; TOTAL_MEMORY_GB=0
POWERED_DOWN_NODES=0
GPU_NODE_COUNT=0; GPUS_PER_NODE=0; GPU_TOTAL_CPUS=0; GPU_TOTAL_MEMORY_GB=0
GPU_INVENTORY_TOTAL=0

if [[ "$SCONTROL_OK" == "true" ]]; then
    NODES_JSON=$(scontrol_node_inventory "$(scontrol show nodes -o 2>/dev/null)")
    NODE_STATE_SUMMARY=$(count_slurm_node_states "$NODES_JSON" 2>/dev/null || echo "{}")
    read -r TOTAL_NODES IDLE_NODES ALLOCATED_NODES DOWN_NODES POWERED_DOWN_NODES < <(
        jq -r '[.total // 0, .idle // 0, .allocated // 0, .downDrained // 0, .poweredDown // 0] | @tsv' <<< "$NODE_STATE_SUMMARY"
    )
    read -r TOTAL_CPUS TOTAL_MEMORY_GB < <(
        jq -r '[([.[].cpus] | add // 0), (([.[].memory] | add // 0) / 1024 | floor)] | @tsv' <<< "$NODES_JSON"
    )
    GPU_NODE_SUMMARY=$(summarize_gpu_nodes "$NODES_JSON" 2>/dev/null || echo "{}")
    read -r GPU_NODE_COUNT GPUS_PER_NODE GPU_INVENTORY_TOTAL GPU_TOTAL_CPUS GPU_TOTAL_MEMORY_GB < <(
        jq -r '[.nodeCount // 0, .perNode // 0, .totalGpus // 0, .totalCpus // 0, .totalMemoryGB // 0] | @tsv' <<< "$GPU_NODE_SUMMARY"
    )
else
    SNODES_OUT=$(sudo -n /usr/local/bin/snodes 2>/dev/null || echo "")
    if [[ -n "$SNODES_OUT" ]]; then
        SNODES_SUMMARY=$(count_snodes_states "$SNODES_OUT" 2>/dev/null || echo "{}")
        read -r TOTAL_NODES IDLE_NODES ALLOCATED_NODES DOWN_NODES < <(
            jq -r '[.total // 0, .idle // 0, .allocated // 0, .downDrained // 0] | @tsv' <<< "$SNODES_SUMMARY"
        )
        NODES_JSON=$(snodes_inventory "$SNODES_OUT" 2>/dev/null || echo "[]")
    fi
fi

print_section "Node Summary"
print_info "Total Nodes: ${TOTAL_NODES}"
print_info "Idle: ${IDLE_NODES}"
print_info "Allocated: ${ALLOCATED_NODES}"
[[ "$DOWN_NODES" -gt 0 ]] && print_warn "Down/Drained: ${DOWN_NODES}" || print_info "Down/Drained: ${DOWN_NODES}"
[[ "$POWERED_DOWN_NODES" -gt 0 ]] && print_info "Powered Down (cloud power save): ${POWERED_DOWN_NODES}"
[[ "$TOTAL_CPUS" -gt 0 ]] && print_info "Total CPUs: ${TOTAL_CPUS}"
[[ "$TOTAL_MEMORY_GB" -gt 0 ]] && print_info "Total Memory: ${TOTAL_MEMORY_GB} GB"
if [[ "$GPU_NODE_COUNT" -gt 0 && "$GPU_NODE_COUNT" -ne "$TOTAL_NODES" ]]; then
    print_info "GPU Nodes: ${GPU_NODE_COUNT}"
fi

# Partition information
print_section "Partitions"
PARTITIONS_JSON="[]"
DEFAULT_PARTITION="none"

if [[ "$SCONTROL_OK" == "true" ]]; then
    PARTITIONS_JSON=$(scontrol show partition -o 2>/dev/null | while read -r line; do
        part_name=$(echo "$line" | grep -oP 'PartitionName=\K[^ ]+')
        state=$(echo "$line" | grep -oP 'State=\K[^ ]+')
        nodes=$(echo "$line" | grep -oP 'TotalNodes=\K[0-9]+')
        default=$(echo "$line" | grep -oP 'Default=\K[^ ]+')
        max_time=$(echo "$line" | grep -oP 'MaxTime=\K[^ ]+')
        echo "{\"name\":\"$part_name\",\"state\":\"$state\",\"nodes\":$nodes,\"default\":\"$default\",\"maxTime\":\"$max_time\"}"
    done | jq -s '.')
    echo "$PARTITIONS_JSON" | jq -r '.[] | "\(.name)|\(.state)|\(.nodes)|\(.default)|\(.maxTime)"' | while IFS='|' read -r name state nodes default max_time; do
        [[ "$default" == "YES" ]] && print_info "${name} (DEFAULT): ${nodes} nodes, max ${max_time}" || print_info "${name}: ${nodes} nodes, max ${max_time}"
    done
    DEFAULT_PARTITION=$(echo "$PARTITIONS_JSON" | jq -r '.[] | select(.default=="YES") | .name' | head -1)
    DEFAULT_PARTITION=${DEFAULT_PARTITION:-"none"}
else
    # Parse PartitionName lines from slurm.conf
    while IFS= read -r pline; do
        part=$(echo "$pline" | grep -oP 'PartitionName=\K\S+')
        [[ -z "$part" ]] && continue
        def=$(echo "$pline" | grep -oP 'Default=\K\S+' || echo "NO")
        maxtime=$(echo "$pline" | grep -oP 'MaxTime=\K\S+' || echo "INFINITE")
        print_info "${part}: maxTime=${maxtime} default=${def}"
        PARTITIONS_JSON=$(echo "$PARTITIONS_JSON" | jq ". + [{\"name\":\"$part\",\"state\":\"UP\",\"nodes\":0,\"default\":\"$def\",\"maxTime\":\"$maxtime\"}]")
        [[ "$def" == "YES" ]] && DEFAULT_PARTITION="$part"
    done < <(grep "^PartitionName=" "$SLURM_CONF_FILE" 2>/dev/null || \
             grep -r "^PartitionName=" /etc/slurm/ 2>/dev/null)
    if [[ -n "$SNODES_OUT" ]]; then
        tail -n +2 <<< "$SNODES_OUT" | awk '{print $1}' | sort -u | while read -r p; do
            print_detail "  snodes partition: ${p}"
        done
    fi
fi

# Pick a partition whose nodes all advertise GPU GRES so no-GRES checks do not land on CPU nodes.
GPU_PARTITION="${CLUSTERMAX_GPU_PARTITION:-${GPU_PARTITION:-}}"
GPU_PARTITION_SOURCE="override"
SINFO_NODE_PARTITION_ROWS=""
if [[ -z "$GPU_PARTITION" && "$SINFO_OK" == "true" ]]; then
    SINFO_NODE_PARTITION_ROWS=$(sinfo -N -o "%P|%N|%G" --noheader 2>/dev/null || echo "")
    GPU_PARTITION=$(select_gpu_partition "$SINFO_NODE_PARTITION_ROWS")
    GPU_PARTITION_SOURCE="sinfo"
fi
if [[ -z "$GPU_PARTITION" && -n "${SLURM_JOB_PARTITION:-}" ]]; then
    GPU_PARTITION="$SLURM_JOB_PARTITION"
    GPU_PARTITION_SOURCE="allocation"
fi
if [[ -z "$GPU_PARTITION" ]]; then
    SNODES_OUT="${SNODES_OUT:-$(sudo -n /usr/local/bin/snodes 2>/dev/null || echo "")}"
    GPU_PARTITION=$(tail -n +2 <<< "$SNODES_OUT" | awk '{print $1}' | grep -i "gpu\|b3\|gb3\|group" | sed 's/\*//' | head -1 || echo "")
    GPU_PARTITION_SOURCE="snodes"
fi
if [[ -n "$GPU_PARTITION" ]]; then
    print_info "GPU Partition (${GPU_PARTITION_SOURCE}): ${GPU_PARTITION}"
else
    print_warn "GPU Partition: none detected"
fi

# Only add -p outside an existing allocation (nested steps already inherit it).
GPU_SRUN_SCOPE_ARGS=()
if [[ -z "${SLURM_JOB_ID:-}" && -n "$GPU_PARTITION" ]]; then
    GPU_SRUN_SCOPE_ARGS=(-p "$GPU_PARTITION")
fi

# SECTION 2.5: Worker Node Check (via srun)
print_header "2.5. WORKER NODE CHECK"

WORKER_CHECK_OK="false"
WORKER_HOSTNAME="none"

WORKER_GPU_MODEL="unknown"
WORKER_DRIVER_VERSION="unknown"
WORKER_CUDA_VERSION="unknown"
WORKER_GPU_MEMORY="0"
WORKER_GPU_COUNT="0"
WORKER_PEERMEM="false"
WORKER_PEERMEM_LEGACY="false"
WORKER_NVIDIA_OPEN="false"
WORKER_NVIDIA_DMABUF="false"
WORKER_AMD_PEERMEM_LEGACY="unknown"
WORKER_AMD_DMABUF="unknown"
WORKER_GDRCOPY_LIB="not-found"
WORKER_GDRCOPY_GDRDRV="false"
WORKER_GDRCOPY_DEV="false"
WORKER_ACS_CHECK_OK="false"
WORKER_ACS_SUPPORTED="false"
WORKER_ACS_BRIDGES="0"
WORKER_ACS_ENABLED_COUNT="0"
WORKER_ACS_ENABLED="unknown"
WORKER_ACS_TOTAL_BRIDGES="0"
WORKER_ACS_SCOPED="false"
WORKER_AMD_GPU_MODEL=""
WORKER_AMD_DRIVER_VERSION=""
WORKER_AMD_GPU_COUNT="0"
WORKER_ROCM_SMI_PATH=""
WORKER_AMD_SMI_PATH=""
WORKER_AMD_SMI_VERSION=""
WORKER_ROCM_VERSION=""
WORKER_ROCM_CT_PATH=""
WORKER_GPU_IDLE_TEMP_MAX="unknown"
WORKER_GPU_IDLE_POWER_MAX="unknown"
WORKER_DMESG_XIDS_COUNT="unknown"
WORKER_DMESG_XID_LAST="unknown"
WORKER_DMESG_AMDGPU_ERRORS_COUNT="unknown"
WORKER_NCCL_GID_INDEX="unset"
WORKER_NCU_PATH=""
WORKER_NCU_VERSION="unknown"
WORKER_NCU_COUNTER_ACCESS="unknown"
WORKER_PERF_PATH=""
WORKER_PERF_EVENT_PARANOID="unknown"
WORKER_KPTR_RESTRICT="unknown"
WORKER_PERF_STAT_ACCESS="unknown"
WORKER_PERF_TOP_ACCESS="unknown"
WORKER_NVCC_PATH=""
WORKER_NVCC_VERSION="unknown"
WORKER_CUDA_HOME="none"
WORKER_CUDA_HOME_SOURCE="unverified"
WORKER_CUDA_HOME_EXISTS="false"
WORKER_MPIRUN_PATH=""
WORKER_MPIRUN_VERSION="unknown"
WORKER_HPCX_DETECTED="false"
WORKER_NCCL_LIB=""
WORKER_NCCL_VERSION="unknown"
WORKER_NCCL_CONF_OVERRIDES="false"
WORKER_DCGM_ACTIVE="false"
WORKER_DCGM_VERSION="unknown"
WORKER_DCGM_HEALTH_OK="false"
WORKER_HEALTH_PROGRAM_DCGM="false"
WORKER_HEALTH_PROGRAM_DCGM_EVIDENCE="none"
WORKER_NHC_INSTALLED="false"
WORKER_NHC_PATH="none"
WORKER_NHC_CONF_CHECKS="0"
WORKER_SLURMD_RUNNING="false"
WORKER_GEO_CHECK_STATUS="unavailable"
WORKER_GEO_IP=""
WORKER_GEO_CITY=""
WORKER_GEO_REGION=""
WORKER_GEO_COUNTRY=""
WORKER_GEO_ORG=""
WORKER_GEO_LOC=""
WORKER_MONITORING_CHECK_OK="false"
WORKER_DCGM_EXPORTER_DETECTED="false"
WORKER_DCGM_HPC_JOB_LABEL="unknown"
WORKER_GRES_AUTODETECT="unknown"
WORKER_NODE_EXPORTER_DETECTED="false"
WORKER_GRAFANA_DETECTED="false"
WORKER_IB_DEVICES=""
WORKER_IBHOSTS_COUNT="0"
WORKER_IBHOSTS_SAMPLE=""
WORKER_SAQUERY_STATUS="not-checked"
WORKER_SAQUERY_NODE_RECORDS="0"
WORKER_SMINFO_STATUS="not-checked"
WORKER_SM_LID="unknown"
WORKER_OPENSM_RUNNING="unknown"
WORKER_IB_SM_KEY_CONFIGURED="unknown"
WORKER_IB_SM_KEY_STATUS="unverified"
WORKER_IB_SM_KEY_CHECK_SCOPE="worker-unavailable"
# Storage / drive config (collected by check, parsed after)
WORKER_BOOT_DEVICE="unknown"
WORKER_BOOT_FSTYPE="unknown"
WORKER_BOOT_SIZE="unknown"
WORKER_NVME_DEVICES=""
WORKER_NVME_COUNT="0"
WORKER_NVME_TOTAL_GB="0"
WORKER_MOUNTS_JSON="null"

if [[ -n "$GPU_PARTITION" ]]; then
    print_section "Compute Node Check (partition ${GPU_PARTITION})"
    print_detail "Running single srun job to gather GPU, IB, and software facts..."

    # Keep five minutes for the other checks when level 2 can use fifteen.
    WORKER_CHECK_TIME=5:00
    if [[ "${AUDIT_DCGM_DIAG_R2:-false}" == "true" || "${AUDIT_DCGM_DIAG_R2:-0}" == "1" ]]; then
        WORKER_CHECK_TIME=20:00
    fi

    # Deliver host-check.sh over srun stdin (no shared $HOME required) and request
    # GPU GRES so mixed partitions schedule onto a GPU node with NVLink visible.
    WORKER_CHECK_ERR=$(mktemp)
    WORKER_CHECK_OUTPUT=$(srun "${AUDIT_SRUN_FLAGS[@]}" \
        "${GPU_SRUN_SCOPE_ARGS[@]}" \
        -N1 --ntasks=1 \
        --gres=gpu:"$(slurm_job_gpus_per_node)" \
        --time="$WORKER_CHECK_TIME" \
        /usr/bin/env CLUSTERMAX_NVIDIA_BRANCH_FLOORS="$(nvidia_driver_floors)" \
        bash -s < "$WORKLOAD_DIR/host-check.sh" 2>"$WORKER_CHECK_ERR" || echo "SRUN_FAILED")
    WORKER_CHECK_ERR_TEXT=""
    if [[ -s "$WORKER_CHECK_ERR" ]]; then
        WORKER_CHECK_ERR_TEXT=$(tr '\r\n' '  ' < "$WORKER_CHECK_ERR" | sed 's/[[:space:]][[:space:]]*/ /g; s/^ //; s/ $//' | cut -c1-500)
    fi
    rm -f "$WORKER_CHECK_ERR"
    if [[ -z "$WORKER_CHECK_OUTPUT" || ! "$WORKER_CHECK_OUTPUT" =~ WORKER_HOSTNAME ]]; then
        WORKER_CHECK_OUTPUT="SRUN_FAILED"
    fi

    if [[ "$WORKER_CHECK_OUTPUT" == "SRUN_FAILED" || -z "$WORKER_CHECK_OUTPUT" ]]; then
        print_warn "srun check failed (no idle nodes, partition inaccessible, or timeout)"
        [[ -n "$WORKER_CHECK_ERR_TEXT" ]] && print_detail "srun stderr: ${WORKER_CHECK_ERR_TEXT}"
        print_detail "GPU, IB, and DCGM checks will fall back to head-node values (may be inaccurate)"
    else
        WORKER_CHECK_OK="true"
        # Parse all KEY=VALUE lines from check output
        while IFS='=' read -r key val; do
            [[ -z "$key" || "$key" =~ ^# ]] && continue
            # Only accept lines that look like our check variables
            if [[ "$key" =~ ^WORKER_[A-Za-z0-9_]*$ ]]; then
                printf -v "$key" '%s' "$val"
            fi
        done < <(echo "$WORKER_CHECK_OUTPUT" | grep '^WORKER_')

        print_info "Worker check: SUCCESS (node: ${WORKER_HOSTNAME})"
        print_info "GPU model: ${WORKER_GPU_MODEL}"
        print_info "Driver: ${WORKER_DRIVER_VERSION} / CUDA cap: ${WORKER_CUDA_VERSION}"
        print_info "IB devices: ${WORKER_IB_DEVICES:-none}"
        print_info "DCGM active: ${WORKER_DCGM_ACTIVE}"
        print_info "NVMe drives: ${WORKER_NVME_COUNT} (${WORKER_NVME_TOTAL_GB} GB)"
        print_info "Boot device: ${WORKER_BOOT_DEVICE} (${WORKER_BOOT_FSTYPE})"
    fi
else
    print_warn "No GPU partition detected - skipping worker node check"
    print_detail "Set CLUSTERMAX_GPU_PARTITION or ensure GPU nodes advertise GRES"
fi

# The compute node is the only valid vantage point for slurmd. A login-node
# process scan can report a false negative because login nodes usually do not
# run the worker daemon.
if [[ "$WORKER_CHECK_OK" == "true" ]]; then
    # A completed worker step proves that slurmd accepted and launched work on
    # the node. The task PID namespace can still hide the daemon from pgrep.
    SLURMD_RUNNING="true"
    SLURMD_CHECK_SCOPE="worker"
    if [[ "$WORKER_SLURMD_RUNNING" == "true" ]]; then
        print_info "slurmd: Running on compute node ${WORKER_HOSTNAME}"
    else
        print_detail "slurmd: The worker step succeeded, but the task PID namespace hid the daemon process"
    fi
else
    print_warn "slurmd: Unverified because the compute-node check did not run"
fi

# Geolocation must describe the compute node's egress path. A query from the
# login node can report a different region, external address, or organization.
if [[ "$WORKER_CHECK_OK" == "true" && "$WORKER_GEO_CHECK_STATUS" == "success" ]]; then
    GEO_IP="$WORKER_GEO_IP"
    GEO_CITY="$WORKER_GEO_CITY"
    GEO_REGION="$WORKER_GEO_REGION"
    GEO_COUNTRY="$WORKER_GEO_COUNTRY"
    GEO_ORG="$WORKER_GEO_ORG"
    GEO_LOC="$WORKER_GEO_LOC"
    GEO_CHECK_SCOPE="worker"
    print_info "External IP: ${GEO_IP} (compute node ${WORKER_HOSTNAME})"
    print_info "Location: ${GEO_CITY}, ${GEO_REGION}, ${GEO_COUNTRY}"
    print_info "ISP/Org: ${GEO_ORG}"
    [[ -n "$GEO_LOC" ]] && print_detail "Coordinates: ${GEO_LOC}"
else
    print_warn "Could not determine the compute-node location (status: ${WORKER_GEO_CHECK_STATUS})"
fi

# Build worker drive config JSON from parsed check variables.
# WORKER_BLKDEV_* and WORKER_SHAREDMNT_*/WORKER_MNTDF_* are dynamic keys
# that were set by printf -v in the parsing loop above.
WORKER_BLKDEV_JSON="["
WORKER_BLKDEV_FIRST="true"
while IFS='=' read -r key val; do
    [[ "$key" =~ ^WORKER_BLKDEV_ ]] || continue
    devname="${key#WORKER_BLKDEV_}"
    IFS='|' read -r btype bsize bmp bfs btran <<< "$val"
    # Classify
    classification="other"
    case "$devname" in
        nvme*) classification="local-nvme" ;;
        sd*)   classification="local-sata" ;;
        vd*|xvd*) classification="virtual-disk" ;;
    esac
    [[ "$bmp" == "/" || "$bmp" == "/boot" || "$bmp" == "/boot/efi" ]] && classification="boot"
    # Transport fallback
    transport="${btran}"
    [[ -z "$transport" ]] && case "$devname" in nvme*) transport="nvme";; sd*) transport="sata";; vd*) transport="virtio";; *) transport="unknown";; esac
    size_human=""
    if command -v numfmt &>/dev/null && [[ -n "$bsize" && "$bsize" != "0" ]]; then
        size_human=$(numfmt --to=iec --suffix=B "$bsize" 2>/dev/null || echo "${bsize}")
    else
        size_human="${bsize}"
    fi
    [[ "$WORKER_BLKDEV_FIRST" == "true" ]] && WORKER_BLKDEV_FIRST="false" || WORKER_BLKDEV_JSON+=","
    WORKER_BLKDEV_JSON+="{\"name\":\"${devname}\",\"type\":\"${btype}\",\"size\":\"${size_human}\",\"sizeBytes\":${bsize:-0},\"transport\":\"${transport}\",\"mountpoint\":\"${bmp}\",\"fstype\":\"${bfs}\",\"classification\":\"${classification}\"}"
done < <(echo "$WORKER_CHECK_OUTPUT" | grep '^WORKER_BLKDEV_' 2>/dev/null || true)
WORKER_BLKDEV_JSON+="]"

# Worker shared mounts JSON
WORKER_SHARED_MOUNTS_JSON="["
WORKER_SMNT_FIRST="true"
while IFS='=' read -r key val; do
    [[ "$key" =~ ^WORKER_SHAREDMNT_ ]] || continue
    safe_target="${key#WORKER_SHAREDMNT_}"
    IFS='|' read -r target src fstype opts <<< "$val"
    # Look for matching df data
    df_size="" df_used="" df_avail=""
    df_key="WORKER_MNTDF_${safe_target}"
    df_val=""
    if [[ "$df_key" =~ ^WORKER_[A-Za-z0-9_]*$ ]]; then
        df_val="${!df_key:-}"
    fi
    if [[ -n "$df_val" ]]; then
        IFS='|' read -r _dfs df_size df_used df_avail <<< "$df_val"
    fi
    [[ "$WORKER_SMNT_FIRST" == "true" ]] && WORKER_SMNT_FIRST="false" || WORKER_SHARED_MOUNTS_JSON+=","
    WORKER_SHARED_MOUNTS_JSON+="{\"mountpoint\":\"${target}\",\"fstype\":\"${fstype}\",\"source\":\"${src}\",\"size\":\"${df_size}\",\"used\":\"${df_used}\",\"available\":\"${df_avail}\",\"options\":\"${opts}\"}"
done < <(echo "$WORKER_CHECK_OUTPUT" | grep '^WORKER_SHAREDMNT_' 2>/dev/null || true)
# Also add any MNTDF entries that were not captured by findmnt (well-known paths)
while IFS='=' read -r key val; do
    [[ "$key" =~ ^WORKER_MNTDF_ ]] || continue
    safe_target="${key#WORKER_MNTDF_}"
    # Skip if already captured via SHAREDMNT
    echo "$WORKER_CHECK_OUTPUT" | grep -q "^WORKER_SHAREDMNT_${safe_target}=" 2>/dev/null && continue
    target=$(echo "$safe_target" | sed 's/^_*/\//;s/_/\//g')
    IFS='|' read -r fstype df_size df_used df_avail <<< "$val"
    # Only include if it looks like a shared filesystem
    case "$fstype" in
        nfs|nfs4|lustre|gpfs|wekafs|cephfs|glusterfs|beegfs|panfs|fuse.weka|fuse.lustre|fuse.ceph) ;;
        *) continue ;;
    esac
    [[ "$WORKER_SMNT_FIRST" == "true" ]] && WORKER_SMNT_FIRST="false" || WORKER_SHARED_MOUNTS_JSON+=","
    WORKER_SHARED_MOUNTS_JSON+="{\"mountpoint\":\"${target}\",\"fstype\":\"${fstype}\",\"source\":\"\",\"size\":\"${df_size}\",\"used\":\"${df_used}\",\"available\":\"${df_avail}\",\"options\":\"\"}"
done < <(echo "$WORKER_CHECK_OUTPUT" | grep '^WORKER_MNTDF_' 2>/dev/null || true)
WORKER_SHARED_MOUNTS_JSON+="]"

if ! jq -e '.filesystems | type == "array"' >/dev/null 2>&1 <<< "$WORKER_MOUNTS_JSON"; then
    WORKER_MOUNTS_JSON="null"
fi

# Worker NVMe devices JSON array
WORKER_NVME_DEVS_JSON="["
if [[ -n "$WORKER_NVME_DEVICES" ]]; then
    NVME_FIRST="true"
    IFS=',' read -ra NVME_ARR <<< "$WORKER_NVME_DEVICES"
    for d in "${NVME_ARR[@]}"; do
        [[ -z "$d" ]] && continue
        [[ "$NVME_FIRST" == "true" ]] && NVME_FIRST="false" || WORKER_NVME_DEVS_JSON+=","
        WORKER_NVME_DEVS_JSON+="\"${d}\""
    done
fi
WORKER_NVME_DEVS_JSON+="]"

# SECTION 3: GPU Configuration
print_header "3. GPU CONFIGURATION"

# Compute node OS / image. The "image management" criterion covers offering
# Ubuntu, RHEL, Rocky, etc.; this records what's actually on the worker.
print_section "Compute Node OS / Image"
WORKER_OS_ID_VAL="${WORKER_OS_ID:-unknown}"
WORKER_OS_VERSION_VAL="${WORKER_OS_VERSION_ID:-unknown}"
WORKER_OS_PRETTY_VAL="${WORKER_OS_PRETTY_NAME:-unknown}"
WORKER_KERNEL_VAL="${WORKER_KERNEL:-unknown}"
WORKER_ARCH_VAL="${WORKER_ARCH:-unknown}"
if [[ "$WORKER_CHECK_OK" == "true" ]]; then
    print_info "OS: ${WORKER_OS_PRETTY_VAL}"
    print_detail "ID=${WORKER_OS_ID_VAL}, Version=${WORKER_OS_VERSION_VAL}, Kernel=${WORKER_KERNEL_VAL}, Architecture=${WORKER_ARCH_VAL}"
    case "$WORKER_OS_ID_VAL" in
        ubuntu|debian|rhel|rocky|almalinux|centos|sles|opensuse-leap|opensuse-tumbleweed|amzn|ol)
            print_info "OS family supported (mainstream Linux distribution)"
            ;;
        unknown)
            print_warn "OS family unrecognized (could not parse /etc/os-release)"
            ;;
        *)
            print_warn "OS family ${WORKER_OS_ID_VAL} is non-standard - check provider image catalog"
            ;;
    esac
else
    # Head-node fallback
    if [[ -f /etc/os-release ]]; then
        # shellcheck disable=SC1091
        . /etc/os-release
        WORKER_OS_ID_VAL="${ID:-unknown}"
        WORKER_OS_VERSION_VAL="${VERSION_ID:-unknown}"
        WORKER_OS_PRETTY_VAL="${PRETTY_NAME:-unknown}"
        WORKER_KERNEL_VAL="$(uname -r 2>/dev/null || echo unknown)"
    fi
    print_warn "Compute node OS unknown (worker check unavailable; reporting head node OS)"
    print_detail "OS: ${WORKER_OS_PRETTY_VAL}, Kernel: ${WORKER_KERNEL_VAL}, Compute architecture: unknown"
fi

# Compute node CPU inventory (check-collected). Surfaces OEM-configurable
# facts: the RAPL package power limit (cTDP) and the frequency ceiling.
if [[ "$WORKER_CHECK_OK" == "true" ]]; then
    print_section "Compute Node CPU"
    print_info "CPU: ${WORKER_CPU_MODEL:-unknown}"
    print_detail "Sockets=${WORKER_CPU_SOCKETS:-unknown}, Cores/socket=${WORKER_CPU_CORES_PER_SOCKET:-unknown}, Threads=${WORKER_CPU_THREADS:-unknown} (${WORKER_CPU_THREADS_PER_CORE:-unknown} per core)"
    print_detail "Clocks MHz: base=${WORKER_CPU_BASE_MHZ:-unknown}, max=${WORKER_CPU_MAX_MHZ:-unknown}, current=${WORKER_CPU_CUR_MHZ:-unknown}; governors=${WORKER_CPU_GOVERNOR:-unknown}"
    print_detail "RAPL package power limit W=${WORKER_CPU_PACKAGE_POWER_LIMIT_W:-unknown} (packages=${WORKER_CPU_RAPL_PACKAGES:-unknown})"
    print_detail "Memory: DIMMs=${WORKER_MEM_DIMMS:-unknown} x ${WORKER_MEM_DIMM_SIZES_GB:-unknown}GB ${WORKER_MEM_TYPES:-unknown}, MT/s rated=${WORKER_MEM_RATED_SPEED_MTS:-unknown} configured=${WORKER_MEM_CONFIGURED_SPEED_MTS:-unknown} (${WORKER_MEM_SOURCE:-unknown})"
    print_detail "Memory BW GB/s: per socket=${WORKER_MEM_BW_PER_SOCKET_GBS:-unknown}, per logical core=${WORKER_MEM_BW_PER_CORE_GBS:-unknown}"
fi

# GPU totals from SLURM GRES (GRES-bearing subset only; default 8 GPUs/node).
TOTAL_GPUS="$GPU_INVENTORY_TOTAL"
DEFAULT_GPUS_PER_NODE="${CLUSTERMAX_GPUS_PER_NODE:-8}"
if [[ "$TOTAL_GPUS" -eq 0 && "$SINFO_OK" == "true" ]]; then
    # Dedupe sinfo -N rows across partitions and stop before socket-affinity suffixes.
    SINFO_GPU_ROWS=$(sinfo -N -o "%N %G" --noheader 2>/dev/null | awk '!seen[$1]++')
    TOTAL_GPUS=$(echo "$SINFO_GPU_ROWS" | grep -oP 'gpu(?::[A-Za-z0-9_.-]+)?:\K[0-9]+' | paste -sd+ | bc 2>/dev/null || echo "0")
    if [[ "$GPU_NODE_COUNT" -eq 0 ]]; then
        GPU_NODE_COUNT=$(echo "$SINFO_GPU_ROWS" | grep -cP 'gpu(?::[A-Za-z0-9_.-]+)?:[0-9]+' || true)
    fi
elif [[ "$TOTAL_GPUS" -eq 0 ]]; then
    TOTAL_GPUS=$(grep -h "^Name=gpu" /etc/slurm/gres.conf /etc/slurm/*.conf 2>/dev/null | grep -oP 'Count=\K[0-9]+' | paste -sd+ | bc 2>/dev/null || echo "0")
fi
[[ -z "$TOTAL_GPUS" ]] && TOTAL_GPUS=0
if [[ "$GPUS_PER_NODE" -eq 0 && "$TOTAL_GPUS" -gt 0 && "$GPU_NODE_COUNT" -gt 0 ]]; then
    GPUS_PER_NODE=$(( TOTAL_GPUS / GPU_NODE_COUNT ))
fi

# Use worker check values (authoritative); fall back to head-node nvidia-smi only if check unavailable
GPU_MODEL="unknown"
DRIVER_VERSION="unknown"
SECURITY_DRIVER_VERSION="unknown"
CUDA_VERSION="unknown"
GPU_MEMORY="0"

if [[ "$WORKER_CHECK_OK" == "true" ]]; then
    GPU_MODEL="$WORKER_GPU_MODEL"
    DRIVER_VERSION="$WORKER_DRIVER_VERSION"
    SECURITY_DRIVER_VERSION="$WORKER_DRIVER_VERSION"
    CUDA_VERSION="$WORKER_CUDA_VERSION"
    GPU_MEMORY="$WORKER_GPU_MEMORY"
    # The check may expose all devices if it ran without a GPU allocation;
    # otherwise it sees only the GPUs its step requested.
    if [[ "$TOTAL_GPUS" -eq 0 && -n "$WORKER_GPU_COUNT" && "$WORKER_GPU_COUNT" -gt 1 ]]; then
        ESTIMATED_GPU_NODES="$TOTAL_NODES"
        [[ "$GPU_NODE_COUNT" -gt 0 ]] && ESTIMATED_GPU_NODES="$GPU_NODE_COUNT"
        GPUS_PER_NODE="$WORKER_GPU_COUNT"
        TOTAL_GPUS=$(( WORKER_GPU_COUNT * ESTIMATED_GPU_NODES ))
        print_detail "(GPU count estimated from check: ${WORKER_GPU_COUNT}/node × ${ESTIMATED_GPU_NODES} nodes)"
    elif [[ "$TOTAL_GPUS" -eq 0 && -n "$WORKER_GPU_COUNT" && "$WORKER_GPU_COUNT" -gt 0 ]]; then
        ESTIMATED_GPU_NODES="$TOTAL_NODES"
        [[ "$GPU_NODE_COUNT" -gt 0 ]] && ESTIMATED_GPU_NODES="$GPU_NODE_COUNT"
        GPUS_PER_NODE="$DEFAULT_GPUS_PER_NODE"
        TOTAL_GPUS=$(( DEFAULT_GPUS_PER_NODE * ESTIMATED_GPU_NODES ))
        print_detail "(GPU count defaulted: ${DEFAULT_GPUS_PER_NODE}/node × ${ESTIMATED_GPU_NODES} nodes; single-GPU check has constrained visibility)"
    fi
    GPU_INVENTORY_SOURCE="${WORKER_HOSTNAME}"
    print_section "GPU Inventory (${GPU_INVENTORY_SOURCE})"
else
    # Head-node fallback - warn that this may not reflect compute nodes
    GPU_INVENTORY_SOURCE="head node fallback"
    print_section "GPU Inventory (${GPU_INVENTORY_SOURCE})"
    if command -v nvidia-smi &> /dev/null; then
        GPU_MODEL=$(nvidia-smi --query-gpu=name --format=csv,noheader 2>/dev/null | head -1 | tr ' ' '-' || echo "unknown")
        DRIVER_VERSION=$(nvidia-smi --query-gpu=driver_version --format=csv,noheader 2>/dev/null | head -1 || echo "unknown")
        CUDA_VERSION=$(nvidia-smi 2>/dev/null | grep -oP 'CUDA Version: \K[0-9.]+' || echo "unknown")
        GPU_MEMORY=$(nvidia-smi --query-gpu=memory.total --format=csv,noheader,nounits 2>/dev/null | head -1 || echo "0")
        print_warn "nvidia-smi ran on HEAD NODE - values may not reflect compute nodes"
    else
        print_warn "nvidia-smi: Not available on head node and worker check failed"
    fi
fi

if [[ "$TOTAL_GPUS" -gt 0 ]]; then
    print_info "Total GPUs (SLURM GRES): ${TOTAL_GPUS}"
    print_info "Model: ${GPU_MODEL}"
    print_info "Memory: ${GPU_MEMORY:-unknown} MB"
    print_info "Driver: ${DRIVER_VERSION}"
    print_info "CUDA cap: ${CUDA_VERSION}"
else
    print_warn "No GPUs detected in SLURM GRES configuration"
fi

# GPUDirect RDMA: only dma_buf passes; legacy nvidia_peermem alone fails.
print_section "GPUDirect RDMA"
if [[ "$WORKER_CHECK_OK" == "true" ]]; then
    if [[ "$WORKER_NVIDIA_DMABUF" == "true" || "$WORKER_NVIDIA_OPEN" == "true" ]]; then
        if [[ "$WORKER_NVIDIA_DMABUF" == "true" ]]; then
            print_info "GPUDirect RDMA: dma_buf path detected (nvidia driver exports dma_buf, recommended)"
        else
            print_info "GPUDirect RDMA: nvidia-open kernel module detected (dma_buf path expected)"
        fi
        if [[ "$WORKER_PEERMEM_LEGACY" == "true" ]]; then
            print_detail "nvidia_peermem also loaded but not required - dma_buf supersedes it"
        fi
        GPUDIRECT_RDMA="true"
    elif [[ "$WORKER_PEERMEM_LEGACY" == "true" ]]; then
        print_error "GPUDirect RDMA: only nvidia_peermem detected (legacy path)"
        print_detail "nvidia_peermem is deprecated by NVIDIA. The dma_buf path (nvidia-open kernel module, upstream Linux) is the recommended replacement."
        print_detail "RDMA may still function via the legacy module today, but this cluster is behind the recommended config."
        print_detail "Fix: install nvidia-open driver (driver 565+); dma_buf is built-in."
        GPUDIRECT_RDMA="false"
    else
        print_error "GPUDirect RDMA: not enabled on compute node (totally missing)"
        print_detail "Neither dma_buf (nvidia-open) nor nvidia_peermem detected."
        print_detail "Fix: install nvidia-open driver (driver 565+); dma_buf is built-in."
        GPUDIRECT_RDMA="false"
    fi
else
    # Head-node fallback. The login node usually has no GPU, so this is
    # a weak signal at best. Same grading rules apply.
    NVIDIA_PEERMEM=$(lsmod 2>/dev/null | grep -c '^nvidia_peermem ' | tr -d '[:space:]' || echo "0")
    HEAD_NVIDIA_OPEN="false"
    if [[ -r /proc/driver/nvidia/version ]] && \
            grep -qi "open kernel" /proc/driver/nvidia/version 2>/dev/null; then
        HEAD_NVIDIA_OPEN="true"
    fi
    if [[ "$HEAD_NVIDIA_OPEN" == "true" ]]; then
        print_warn "GPUDirect RDMA: nvidia-open driver on HEAD NODE (unconfirmed on compute, dma_buf path expected)"
        GPUDIRECT_RDMA="true"
    elif [[ "$NVIDIA_PEERMEM" -gt 0 ]]; then
        print_error "GPUDirect RDMA: only nvidia_peermem on HEAD NODE - legacy path, deprecated"
        print_detail "nvidia_peermem is deprecated. Install nvidia-open (565+) for the recommended dma_buf path."
        GPUDIRECT_RDMA="false"
    else
        print_warn "GPUDirect RDMA: no dma_buf or nvidia_peermem on head node (worker check unavailable)"
        GPUDIRECT_RDMA="false"
    fi
fi

# PCIe ACS (path-scoped to GPU<->backend-NIC shared switches).
print_section "PCIe ACS"
ACS_ENABLED="unknown"
ACS_SUPPORTED="${WORKER_ACS_SUPPORTED:-false}"
ACS_BRIDGES="${WORKER_ACS_BRIDGES:-0}"
ACS_ENABLED_COUNT="${WORKER_ACS_ENABLED_COUNT:-0}"
ACS_TOTAL_BRIDGES="${WORKER_ACS_TOTAL_BRIDGES:-0}"
ACS_SCOPED="${WORKER_ACS_SCOPED:-false}"
ACS_METHOD="${WORKER_ACS_METHOD:-config}"
ACS_FUNCTIONAL_PAIR="${WORKER_ACS_FUNCTIONAL_PAIR:-none}"
ACS_FUNCTIONAL_SYNDROME="${WORKER_ACS_FUNCTIONAL_SYNDROME:-}"
if [[ "${WORKER_ACS_METHOD:-config}" == "functional" ]]; then
    # No-root GDR self-test decided this (host-check.sh). It exercises the PIX
    # pair directly, so it is authoritative even when lspci -vvv was unreadable.
    ACS_SCOPED="true"; ACS_SUPPORTED="true"
    if [[ "${WORKER_ACS_ENABLED:-unknown}" == "true" ]]; then
        print_error "PCIe ACS: ENABLED (functional) - GPUDirect RDMA self-test on PIX pair ${ACS_FUNCTIONAL_PAIR} faulted (syndrome ${ACS_FUNCTIONAL_SYNDROME:-?}) while host-memory RDMA on the same NIC passed"
        print_detail "Same-switch GPU<->NIC peer DMA is blocked - the signature of ACS P2P redirect breaking GPUDirect RDMA. NCCL/RCCL collectives run slow or hang."
        print_detail "Fix: disable ACS for the GPU<->NIC PCIe switches in BIOS (often tied to VT-d / IOMMU), or per-reboot with setpci. See https://www.clustermax.ai/slurm"
        ACS_ENABLED="true"
    elif [[ "${WORKER_ACS_ENABLED:-unknown}" == "false" ]]; then
        print_info "PCIe ACS: functional GPUDirect RDMA self-test on PIX pair ${ACS_FUNCTIONAL_PAIR} passed (good - GPUDirect RDMA unobstructed)"
        ACS_ENABLED="false"
    else
        ACS_ENABLED="unknown"
    fi
elif [[ "$WORKER_CHECK_OK" == "true" && "${WORKER_ACS_CHECK_OK:-false}" == "true" ]]; then
    if [[ "${WORKER_ACS_VIRTUALIZED:-false}" == "true" && "${WORKER_ACS_SCOPED:-false}" != "true" ]]; then
        # Virtualized / passthrough node: the guest sees each GPU and NIC behind
        # its own emulated bridge, so it cannot resolve or change the real PCIe
        # switch ACS state, which lives on the hypervisor. This is not a tenant
        # finding. GPUDirect RDMA correctness is confirmed functionally instead
        # (the GPUDirect RDMA check above and any NCCL/perftest GDR result).
        print_info "PCIe ACS: not applicable on this virtualized node - the GPU<->NIC PCIe switches and their ACS state are on the hypervisor, not visible or changeable from the guest"
        print_detail "The ${WORKER_ACS_TOTAL_BRIDGES} ACS-capable bridge(s) the guest sees are emulated; guest ACS does not gate GPUDirect RDMA here."
        print_detail "Confirm GPUDirect RDMA functionally: the GPUDirect RDMA check above, plus a GPU-to-NIC RDMA test (ib_write_bw --use_cuda) or NCCL busbw."
        ACS_ENABLED="unknown"
    elif [[ "${WORKER_ACS_SCOPED:-false}" != "true" ]]; then
        print_warn "PCIe ACS: topology not resolved - could not map GPU<->backend-NIC switches"
        print_detail "Found ${WORKER_ACS_TOTAL_BRIDGES} ACS-capable bridge(s) host-wide, but we only flag switches on the GPU<->NIC path and could not resolve it from sysfs."
        print_detail "Check manually which switch the GPU and its backend NIC share, then: sudo lspci -vvv -s <bridge> | grep ACSCtl"
        ACS_ENABLED="unknown"
    elif [[ "${WORKER_ACS_SUPPORTED:-false}" != "true" ]]; then
        # supported=false can mean "no ACS-capable switch on the path" (good) OR
        # "path switches exist but could not be read" (host-check reports
        # enabled=unknown). Only the former is a pass; the latter is inconclusive.
        if [[ "${WORKER_ACS_ENABLED:-unknown}" == "unknown" ]]; then
            print_warn "PCIe ACS: GPU<->NIC path switch(es) present but unread (lspci) - inconclusive"
            ACS_ENABLED="unknown"
        else
            print_info "PCIe ACS: no ACS-capable switch on the GPU<->NIC path (nothing to disable)"
            ACS_ENABLED="false"
        fi
    elif [[ "${WORKER_ACS_ENABLED:-unknown}" == "true" ]]; then
        print_error "PCIe ACS: ENABLED on ${WORKER_ACS_ENABLED_COUNT}/${WORKER_ACS_BRIDGES} GPU<->NIC path switch(es) - GPUDirect RDMA degraded"
        print_detail "ACS on a switch shared by the GPU and its backend NIC routes P2P traffic through the CPU root complex, so NCCL/RCCL collectives run slow or hang."
        print_detail "This is the ClusterMAX footgun: ACS must be OFF on the GPU<->NIC PCIe switches for GPUDirect RDMA to work (you do NOT need to disable ACS on every switch)."
        print_detail "Fix: disable ACS for those switches in BIOS (often tied to VT-d / IOMMU / IO virtualization), or per-reboot with setpci. See https://www.clustermax.ai/slurm"
        print_detail "Verify: sudo lspci -vvv | grep ACSCtl  (a trailing '+' such as SrcValid+ means that bit is enabled)"
        ACS_ENABLED="true"
    elif [[ "${WORKER_ACS_ENABLED:-unknown}" == "false" ]]; then
        print_info "PCIe ACS: disabled on all ${WORKER_ACS_BRIDGES} GPU<->NIC path switch(es) (good - GPUDirect RDMA unobstructed)"
        ACS_ENABLED="false"
    else
        print_warn "PCIe ACS: UNKNOWN (ACSCtl not readable on path switches; rerun audit with root for lspci -vvv)"
        ACS_ENABLED="unknown"
    fi
else
    print_warn "PCIe ACS: UNTESTED (worker check unavailable or lspci -vvv not readable without root)"
    print_detail "Check manually: sudo lspci -vvv | grep ACSCtl  (any trailing '+' means ACS is enabled on that bridge; only the GPU<->NIC path switches matter)"
    ACS_ENABLED="unknown"
fi

# GDRCopy: userspace GPU memory mapping for low-overhead CPU-driven copies.
# https://github.com/nvidia/gdrcopy
print_section "GDRCopy"
GDRCOPY_INSTALLED="false"
GDRCOPY_GDRDRV_LOADED="false"
GDRCOPY_LIB_PATH=""
if [[ "$WORKER_CHECK_OK" == "true" ]]; then
    GDRCOPY_LIB_PATH="$WORKER_GDRCOPY_LIB"
    GDRCOPY_GDRDRV_LOADED="$WORKER_GDRCOPY_GDRDRV"
    if [[ "$GDRCOPY_LIB_PATH" != "not-found" ]]; then
        GDRCOPY_INSTALLED="true"
        print_info "libgdrapi: ${GDRCOPY_LIB_PATH} (compute node ${WORKER_HOSTNAME})"
    else
        print_warn "libgdrapi: not found on compute node"
        print_detail "Install: https://github.com/NVIDIA/gdrcopy"
    fi
    if [[ "$GDRCOPY_GDRDRV_LOADED" == "true" ]]; then
        print_info "gdrdrv kernel module: loaded"
    else
        print_warn "gdrdrv kernel module: NOT loaded"
        print_detail "Load with: modprobe gdrdrv  (or build/install gdrcopy first)"
    fi
    [[ "$WORKER_GDRCOPY_DEV" == "true" ]] && print_info "/dev/gdrdrv: present" || print_detail "/dev/gdrdrv: missing (gdrdrv not loaded or no permissions)"
else
    print_warn "GDRCopy: UNTESTED (worker check unavailable)"
fi

# AMD GPU stack: only meaningful when MI300/MI325/MI355 are present.
# Many fields are empty on NVIDIA-only clusters; we still record so JSON
# consumers can see "AMD checked, none present".
print_section "AMD GPU Stack"
AMD_GPUS_PRESENT="false"
ROCM_SMI_AVAILABLE="false"
AMD_SMI_AVAILABLE="false"
AMD_PEERMEM_LOADED="false"
ROCM_CONTAINER_TOOLKIT="false"
RDC_INSTALLED="false"
ROCM_BANDWIDTH_TEST_INSTALLED="false"
ROCPROF_INSTALLED="false"
ROCM_COUNTER_ACCESS="untested"
RVS_INSTALLED="false"
TRANSFERBENCH_INSTALLED="false"
if [[ "$WORKER_CHECK_OK" == "true" ]]; then
    if amd_gpu_check_present "$WORKER_AMD_GPU_COUNT" "$WORKER_AMD_GPU_MODEL"; then
        AMD_GPUS_PRESENT="true"
        print_info "AMD GPU: ${WORKER_AMD_GPU_MODEL:-unknown} × ${WORKER_AMD_GPU_COUNT:-?}"
        print_info "AMD driver: ${WORKER_AMD_DRIVER_VERSION}"
    fi
    if [[ -n "$WORKER_ROCM_SMI_PATH" ]]; then
        ROCM_SMI_AVAILABLE="true"
        print_info "rocm-smi: ${WORKER_ROCM_SMI_PATH}"
    else
        print_detail "rocm-smi: not installed (NVIDIA-only cluster?)"
    fi
    if [[ -n "$WORKER_AMD_SMI_PATH" ]]; then
        AMD_SMI_AVAILABLE="true"
        print_info "amd-smi: ${WORKER_AMD_SMI_PATH} (${WORKER_AMD_SMI_VERSION:-?})"
    fi
    if [[ -n "$WORKER_ROCM_VERSION" ]]; then
        print_info "ROCm: ${WORKER_ROCM_VERSION}"
    fi
    # AMD GPUDirect RDMA: only dma_buf passes; legacy amd_peermem alone fails.
    if [[ "$AMD_GPUS_PRESENT" == "true" ]]; then
        if [[ "${WORKER_AMD_DMABUF:-unknown}" == "true" ]]; then
            AMD_PEERMEM_LOADED="true"
            print_info "AMD GPUDirect RDMA: dma_buf path detected via amdgpu (recommended)"
            if [[ "${WORKER_AMD_PEERMEM_LEGACY:-unknown}" == "true" ]]; then
                print_detail "amd_peermem also loaded but not required - dma_buf supersedes it"
            fi
        elif [[ "${WORKER_AMD_PEERMEM_LEGACY:-unknown}" == "true" ]]; then
            AMD_PEERMEM_LOADED="false"
            print_error "AMD GPUDirect RDMA: only amd_peermem detected (legacy path)"
            print_detail "amd_peermem is deprecated. ROCm 6+ uses dma_buf via the in-tree amdgpu driver, which is the recommended path."
            print_detail "RDMA may still function via the legacy module today, but this cluster is behind the recommended config."
        else
            AMD_PEERMEM_LOADED="false"
            print_error "AMD GPUDirect RDMA: not enabled (totally missing)"
            print_detail "Neither dma_buf via amdgpu nor amd_peermem detected. Recommended fix: ROCm 6+ ships dma_buf support in the in-tree amdgpu driver."
        fi
    else
        AMD_PEERMEM_LOADED="false"
        print_detail "AMD GPUDirect RDMA: skipped (no AMD GPUs)"
    fi
    if [[ -n "$WORKER_ROCM_CT_PATH" ]]; then
        ROCM_CONTAINER_TOOLKIT="true"
        print_info "ROCm container toolkit: ${WORKER_ROCM_CT_PATH}"
    elif [[ "$AMD_GPUS_PRESENT" == "true" ]]; then
        print_warn "ROCm container toolkit: not detected (needed for containerized AMD workloads)"
    fi
    if [[ -n "${WORKER_RDC_PATH:-}" ]]; then
        RDC_INSTALLED="true"
        print_info "RDC: ${WORKER_RDC_PATH} (${WORKER_RDC_VERSION:-unknown})"
        case "${WORKER_RDC_SMOKE:-unknown}" in
            pass) print_info "RDC smoke test: PASS" ;;
            fail) print_warn "RDC smoke test: FAILED" ;;
            *) print_detail "RDC smoke test: ${WORKER_RDC_SMOKE:-unknown}" ;;
        esac
    elif [[ "$AMD_GPUS_PRESENT" == "true" ]]; then
        print_warn "RDC: not detected (AMD monitoring/diagnostics unavailable)"
    fi
    if [[ -n "${WORKER_ROCM_BANDWIDTH_TEST_PATH:-}" ]]; then
        ROCM_BANDWIDTH_TEST_INSTALLED="true"
        print_info "rocm-bandwidth-test: ${WORKER_ROCM_BANDWIDTH_TEST_PATH}"
    elif [[ "$AMD_GPUS_PRESENT" == "true" ]]; then
        print_warn "rocm-bandwidth-test: not detected"
    fi
    # rocprofv3 is the ncu equivalent on ROCm. rocprof-compute (formerly
    # omniperf) is the guided-analysis layer above it.
    if [[ -n "${WORKER_ROCPROF_PATH:-}" ]]; then
        ROCPROF_INSTALLED="true"
        print_info "ROCm profiler: ${WORKER_ROCPROF_PATH} (${WORKER_ROCPROF_VERSION:-unknown})"
    elif [[ "$AMD_GPUS_PRESENT" == "true" ]]; then
        print_warn "ROCm profiler: not detected (rocprofv3 is the ncu equivalent)"
    fi
    # ROCm has no NVreg_RestrictProfilingToAdminUsers equivalent. Counter access
    # is allowed when the user can open /dev/kfd and a /dev/dri render node,
    # which usually comes from render/video group membership.
    if [[ "$AMD_GPUS_PRESENT" == "true" ]]; then
        ROCM_COUNTER_ACCESS="$(rocm_counter_access_state \
            "${WORKER_ROCM_KFD_ACCESS:-unknown}" \
            "${WORKER_ROCM_RENDER_ACCESS:-unknown}")"
        if [[ "$ROCM_COUNTER_ACCESS" == "allowed" ]]; then
            print_info "ROCm counter access: allowed (groups: ${WORKER_ROCM_PROFILING_GROUPS:-none})"
        elif [[ "$ROCM_COUNTER_ACCESS" == "denied" ]]; then
            print_warn "ROCm counter access: denied (kfd=${WORKER_ROCM_KFD_ACCESS:-unknown}, render=${WORKER_ROCM_RENDER_ACCESS:-unknown})"
            print_detail "Add the tenant user to the render and video groups, or expose /dev/kfd and /dev/dri to the job."
        else
            print_detail "ROCm counter access: untested (kfd=${WORKER_ROCM_KFD_ACCESS:-unknown}, render=${WORKER_ROCM_RENDER_ACCESS:-unknown})"
        fi
    fi
    # ROCm Validation Suite is the active-diagnostic equivalent of dcgmi diag.
    if [[ -n "${WORKER_RVS_PATH:-}" ]]; then
        RVS_INSTALLED="true"
        print_info "ROCm Validation Suite: ${WORKER_RVS_PATH} (${WORKER_RVS_VERSION:-unknown}), configs: ${WORKER_RVS_CONF_DIR:-none}"
    elif [[ "$AMD_GPUS_PRESENT" == "true" ]]; then
        print_warn "ROCm Validation Suite: not detected (rvs is the dcgmi diag equivalent)"
    fi
    if [[ -n "${WORKER_TRANSFERBENCH_PATH:-}" ]]; then
        TRANSFERBENCH_INSTALLED="true"
        print_info "TransferBench: ${WORKER_TRANSFERBENCH_PATH}"
    elif [[ "$AMD_GPUS_PRESENT" == "true" ]]; then
        print_detail "TransferBench: not detected (optional XGMI bandwidth harness)"
    fi
else
    print_warn "AMD stack: UNTESTED (worker check unavailable)"
fi

# Per-GPU-class idle power ceiling (watts) above normal static draw.
gpu_idle_power_ceiling() {
    # $1 = GPU model string (spaces already converted to dashes, any case).
    local m
    m=$(printf '%s' "${1:-}" | tr '[:lower:]' '[:upper:]')
    case "$m" in
        *GB300*|*GB200*) echo 300 ;;   # Grace-Blackwell superchip
        *B300*|*B200*)   echo 250 ;;   # Blackwell SXM
        *H100*|*H200*|*H800*) echo 150 ;;  # Hopper
        *) echo 150 ;;                 # conservative default for unknown parts
    esac
}

# GPU idle thermals/power: a 1-sample read with no workload.
# Hot/idle = wrong fan curve, stuck clocks, or a noisy neighbor.
print_section "GPU Idle Thermal and Power"
GPU_IDLE_TEMP_MAX="${WORKER_GPU_IDLE_TEMP_MAX:-unknown}"
GPU_IDLE_POWER_MAX="${WORKER_GPU_IDLE_POWER_MAX:-unknown}"
if [[ "$WORKER_CHECK_OK" == "true" && "$GPU_IDLE_TEMP_MAX" != "unknown" ]]; then
    print_info "Hottest GPU at idle: ${GPU_IDLE_TEMP_MAX} °C"
    print_info "Highest GPU power at idle: ${GPU_IDLE_POWER_MAX} W"
    # Soft thresholds: H100/H200 typically idle 30-45 °C, 50-90 W; B200/B300 a bit higher.
    if [[ "$GPU_IDLE_TEMP_MAX" =~ ^[0-9]+$ ]]; then
        if (( GPU_IDLE_TEMP_MAX > 60 )); then
            print_warn "Idle temperature > 60 °C - check airflow / fan curves / noisy neighbor"
        fi
    fi
    # Strip decimal for comparison
    POWER_INT=${GPU_IDLE_POWER_MAX%%.*}
    if [[ "$POWER_INT" =~ ^[0-9]+$ ]]; then
        IDLE_POWER_CEIL=$(gpu_idle_power_ceiling "$GPU_MODEL")
        if (( POWER_INT > IDLE_POWER_CEIL )); then
            print_warn "Idle power > ${IDLE_POWER_CEIL} W for ${GPU_MODEL} - GPUs may be running a workload or stuck at high clocks"
        fi
    fi
else
    print_detail "Idle thermal/power: not collected (no GPU sampler available)"
fi

# Read seven days of retained kernel history on every node in the allocation.
# Without an allocation, keep the representative worker dmesg result.
print_section "GPU kernel error history"
DMESG_XIDS_COUNT="${WORKER_DMESG_XIDS_COUNT:-unknown}"
DMESG_XID_LAST="${WORKER_DMESG_XID_LAST:-unknown}"
DMESG_AMDGPU_ERRORS_COUNT="${WORKER_DMESG_AMDGPU_ERRORS_COUNT:-unknown}"
GPU_ERROR_NODES_TOTAL="${SLURM_NNODES:-${GPU_NODE_COUNT:-1}}"
[[ "$GPU_ERROR_NODES_TOTAL" =~ ^[1-9][0-9]*$ ]] || GPU_ERROR_NODES_TOTAL=1
GPU_ERROR_NODES_CHECKED=0
[[ "$DMESG_XIDS_COUNT" =~ ^[0-9]+$ ]] && GPU_ERROR_NODES_CHECKED=1
if [[ -n "${SLURM_JOB_ID:-}" ]]; then
    GPU_ERROR_OUTPUT=$(srun "${AUDIT_SRUN_FLAGS[@]}" -N"$GPU_ERROR_NODES_TOTAL" \
        --ntasks="$GPU_ERROR_NODES_TOTAL" --ntasks-per-node=1 --time=2:00 \
        bash -c "$(gpu_error_scan_script)" 2>/dev/null || true)
    aggregate_gpu_error_history "$GPU_ERROR_OUTPUT" || true
fi
if (( GPU_ERROR_NODES_CHECKED > 0 )); then
    case "$DMESG_XIDS_COUNT" in
        unavailable) print_detail "Xid scan: dmesg unavailable (CAP_SYSLOG required for non-root)" ;;
        0)           print_info "Xids: 0 (${GPU_ERROR_NODES_CHECKED}/${GPU_ERROR_NODES_TOTAL} node(s) checked)" ;;
        *[0-9]*)
            if (( DMESG_XIDS_COUNT > 0 )); then
                print_warn "Xids: ${DMESG_XIDS_COUNT} across ${GPU_ERROR_NODES_CHECKED}/${GPU_ERROR_NODES_TOTAL} node(s) (last=Xid ${DMESG_XID_LAST:-?})"
            fi
            ;;
    esac
    case "$DMESG_AMDGPU_ERRORS_COUNT" in
        unavailable|"") ;;
        0)              [[ "$AMD_GPUS_PRESENT" == "true" ]] && print_info "amdgpu errors in dmesg: 0" ;;
        *[0-9]*)
            if (( DMESG_AMDGPU_ERRORS_COUNT > 0 )); then
                print_warn "amdgpu error/fault/fail entries in dmesg: ${DMESG_AMDGPU_ERRORS_COUNT}"
            fi
            ;;
    esac
else
    print_warn "GPU kernel error history: UNTESTED (no readable node history)"
fi

# Check GRES configuration
print_section "GRES Configuration"
GRES_CONF=$(echo "$SLURM_CONFIG_FULL" | grep "^GresTypes" | awk '{print $3}')
if [[ -n "$GRES_CONF" ]]; then
    print_info "GresTypes: ${GRES_CONF}"
else
    print_warn "GresTypes: Not configured"
fi

# NCU (NVIDIA Nsight Compute) - checked on compute node
print_section "Nsight Compute"
NCU_INSTALLED="false"
NCU_VERSION="unknown"
NCU_PATH=""

if [[ "$WORKER_CHECK_OK" == "true" ]]; then
    NCU_PATH="$WORKER_NCU_PATH"
    NCU_VERSION="$WORKER_NCU_VERSION"
    if [[ -n "$NCU_PATH" && "$NCU_VERSION" != "not-found" ]]; then
        NCU_INSTALLED="true"
        print_info "ncu: ${NCU_PATH} (on compute node ${WORKER_HOSTNAME})"
        print_info "Version: ${NCU_VERSION}"
        NCU_YEAR=$(echo "$NCU_VERSION" | cut -d. -f1)
        NCU_MINOR=$(echo "$NCU_VERSION" | cut -d. -f2)
        if [[ "$NCU_YEAR" =~ ^[0-9]+$ && "$NCU_YEAR" -ge 2024 ]]; then
            if [[ "$NCU_YEAR" -gt 2024 || "${NCU_MINOR:-0}" -ge 3 ]]; then
                print_info "Version meets B300 requirement (>= 2024.3)"
            else
                print_warn "Version ${NCU_VERSION} may be too old for B300 (need >= 2024.3)"
            fi
        else
            print_warn "Cannot parse version to verify B300 requirement (>= 2024.3)"
        fi
    else
        print_warn "ncu: Not found in PATH on compute node"
        print_detail "B300 requires ncu >= 2024.3 (CUDA 12.6+). Install CUDA toolkit or Nsight Compute."
    fi
else
    # Head-node fallback
    NCU_PATH=$(which ncu 2>/dev/null || echo "")
    if [[ -n "$NCU_PATH" ]]; then
        NCU_INSTALLED="true"
        NCU_VERSION=$(ncu --version 2>/dev/null | grep -oiP 'version\s+\K[0-9.]+' | head -1 || echo "unknown")
        print_warn "ncu: ${NCU_PATH} (HEAD NODE FALLBACK - unconfirmed on compute)"
        print_info "Version: ${NCU_VERSION}"
    else
        print_warn "ncu: Not found on head node (worker check unavailable - cannot confirm on compute)"
    fi
fi

# NCU Profiling Permissions
# Without this, every user gets: ==ERROR== ERR_NVGPUCTRPERM: Permission denied
# Ref: https://gist.github.com/msaroufim/9e56ce5d42a5e9ccd5e938c83181ea47
print_section "GPU Profiling Permissions"
NCU_PROFILING_ENABLED="unknown"
NCU_PROFILING_CONF_FOUND="false"

# Worker-side driver profiling config (live counter test below is authoritative).
if [[ "$WORKER_CHECK_OK" == "true" ]]; then
    NCU_PROFILING_ENABLED="${WORKER_NCU_PROFILING_ENABLED:-unknown}"
    if [[ "$NCU_PROFILING_ENABLED" == "true" ]]; then
        NCU_PROFILING_CONF_FOUND="true"
        print_info "NCU profiling: Unrestricted on compute node ${WORKER_HOSTNAME} (source: ${WORKER_NCU_PROFILING_SOURCE:-unknown})"
    elif [[ "$NCU_PROFILING_ENABLED" == "false" ]]; then
        print_error "NCU profiling: RESTRICTED on compute node ${WORKER_HOSTNAME} (NVreg_RestrictProfilingToAdminUsers not set to 0)"
        print_detail "Users will get: ==ERROR== ERR_NVGPUCTRPERM: Permission denied"
        print_detail "Fix (run once per compute node, then reboot):"
        print_detail "  echo 'options nvidia NVreg_RestrictProfilingToAdminUsers=0' | sudo tee /etc/modprobe.d/nvprof.conf"
        print_detail "  sudo reboot"
        print_detail "Docker users also need: --cap-add SYS_ADMIN or --privileged"
    else
        print_warn "NCU profiling: unknown on compute node ${WORKER_HOSTNAME} (driver configuration was unreadable)"
    fi
else
    # No head-node fallback: the NVreg config lives on the GPU node, and a failed
    # worker check aborts publishing (validate_audit.py) anyway.
    print_warn "NCU profiling: skipped (worker check unavailable; not checking head node)"
fi

# Live NCU hardware counter test on compute node.
print_section "GPU Hardware Counter Access"
NCU_COUNTER_ACCESS="unknown"

if [[ "$WORKER_CHECK_OK" == "true" ]]; then
    NCU_COUNTER_ACCESS="$WORKER_NCU_COUNTER_ACCESS"
    case "$NCU_COUNTER_ACCESS" in
        granted)
            print_info "Hardware counters: ACCESSIBLE (live ncu profiling succeeded on ${WORKER_HOSTNAME})"
            ;;
        denied)
            print_error "Hardware counters: DENIED (ERR_NVGPUCTRPERM on ${WORKER_HOSTNAME})"
            print_detail "ncu is installed but cannot access GPU performance counters."
            print_detail "This means profiling tools (ncu, nsys with GPU metrics) will fail at runtime."
            print_detail "Verify NVreg_RestrictProfilingToAdminUsers=0 is set AND the driver was reloaded."
            print_detail "Docker/container users also need: --cap-add SYS_ADMIN or --privileged"
            ;;
        timeout)
            print_error "Hardware counters: TIMED OUT on ${WORKER_HOSTNAME}"
            print_detail "The live ncu check exceeded AUDIT_NCU_COUNTER_TIMEOUT_S (default: 60 seconds)."
            print_detail "This can indicate a profiling-permission or driver interaction that leaves ncu attached."
            ;;
        error)
            print_error "Hardware counters: live ncu check failed on ${WORKER_HOSTNAME}"
            print_detail "ncu returned a non-zero status without the expected permission-denied signature."
            ;;
        compile-failed)
            print_warn "Hardware counters: UNTESTED (nvcc failed to compile test kernel)"
            print_detail "Could not compile trivial CUDA kernel for live ncu test."
            ;;
        no-nvcc)
            print_warn "Hardware counters: UNTESTED (nvcc not available to compile test kernel)"
            print_detail "Install CUDA toolkit on compute nodes to enable live counter test."
            ;;
        no-ncu)
            print_warn "Hardware counters: UNTESTED (ncu not installed)"
            ;;
        *)
            print_warn "Hardware counters: UNKNOWN (unexpected check result: ${NCU_COUNTER_ACCESS})"
            ;;
    esac
else
    print_warn "Hardware counters: UNTESTED (worker check unavailable)"
fi

# perf access (Linux performance counters)
print_section "Linux perf Access"
PERF_INSTALLED="false"
PERF_EVENT_PARANOID="unknown"
PERF_KPTR_RESTRICT="unknown"
PERF_STAT_ACCESS="unknown"
PERF_TOP_ACCESS="unknown"

if [[ "$WORKER_CHECK_OK" == "true" ]]; then
    if [[ -n "$WORKER_PERF_PATH" ]]; then
        PERF_INSTALLED="true"
        PERF_EVENT_PARANOID="$WORKER_PERF_EVENT_PARANOID"
        PERF_KPTR_RESTRICT="$WORKER_KPTR_RESTRICT"
        PERF_STAT_ACCESS="$WORKER_PERF_STAT_ACCESS"
        PERF_TOP_ACCESS="$WORKER_PERF_TOP_ACCESS"

        print_info "perf: ${WORKER_PERF_PATH} (on compute node ${WORKER_HOSTNAME})"

        # Report perf_event_paranoid
        case "$PERF_EVENT_PARANOID" in
            -1) print_info "perf_event_paranoid = -1 (no restrictions - full profiling)" ;;
            0)  print_info "perf_event_paranoid = 0 (allow raw tracepoint access for non-root)" ;;
            1)  print_warn "perf_event_paranoid = 1 (user-space per-process only, no kernel profiling)" ;;
            2)  print_warn "perf_event_paranoid = 2 (restrictive - per-process counters only)" ;;
            3|4) print_error "perf_event_paranoid = ${PERF_EVENT_PARANOID} (perf_event_open denied for non-root)"
                print_detail "Fix: sudo sysctl -w kernel.perf_event_paranoid=-1"
                print_detail "Persistent: echo 'kernel.perf_event_paranoid = -1' | sudo tee /etc/sysctl.d/99-perf.conf" ;;
            *)  print_warn "perf_event_paranoid = ${PERF_EVENT_PARANOID} (could not parse)" ;;
        esac

        # Report kptr_restrict
        case "$PERF_KPTR_RESTRICT" in
            0) print_info "kptr_restrict = 0 (kernel symbols visible)" ;;
            1) print_warn "kptr_restrict = 1 (kernel symbols hidden - perf top shows [unknown] for kernel functions)"
               print_detail "Fix: sudo sysctl -w kernel.kptr_restrict=0"
               print_detail "Also install: linux-tools-\$(uname -r) and linux-image-\$(uname -r)-dbgsym" ;;
            2) print_error "kptr_restrict = 2 (kernel symbols always hidden)"
               print_detail "Fix: sudo sysctl -w kernel.kptr_restrict=0" ;;
        esac

        # Report live test results
        case "$PERF_STAT_ACCESS" in
            granted) print_info "perf stat: PASS (live test succeeded)" ;;
            partial) print_warn "perf stat: PARTIAL (some counters not supported or not counted)" ;;
            denied)  print_error "perf stat: DENIED"
                     print_detail "Container users need: --privileged or CAP_SYS_ADMIN / CAP_PERFMON (Linux 5.8+)" ;;
        esac
        case "$PERF_TOP_ACCESS" in
            granted) print_info "perf top: PASS (live test succeeded)" ;;
            warning) print_warn "perf top: WARNING (partial access - check perf_event_paranoid)" ;;
            denied)  print_error "perf top: DENIED"
                     print_detail "Need perf_event_paranoid ≤ 1, or CAP_SYS_ADMIN / CAP_PERFMON in containers" ;;
        esac
    else
        print_warn "perf: Not found in PATH on compute node"
        print_detail "Install: apt install linux-tools-\$(uname -r) OR yum install perf"
    fi
else
    print_warn "perf access: UNTESTED (worker check unavailable)"
fi

# SECTION 4: NVIDIA HPC SDK & Software Stack
print_header "4. NVIDIA HPC SDK & SOFTWARE STACK"

# NVCC / CUDA - use worker check (compute node is authoritative)
print_section "CUDA Toolkit (compute node)"
NVCC_PATH=""
NVCC_IN_PATH="false"
NVCC_VERSION="unknown"

if [[ "$WORKER_CHECK_OK" == "true" ]]; then
    NVCC_PATH="$WORKER_NVCC_PATH"
    NVCC_VERSION="$WORKER_NVCC_VERSION"
    if [[ -n "$NVCC_PATH" && "$NVCC_VERSION" != "not-found" ]]; then
        NVCC_IN_PATH="true"
        print_info "nvcc: ${NVCC_PATH} (in PATH on compute node ${WORKER_HOSTNAME}, no sourcing needed)"
        print_info "CUDA Toolkit Version: ${NVCC_VERSION}"
        NVCC_MAJOR=$(echo "$NVCC_VERSION" | cut -d. -f1)
        NVCC_MINOR=$(echo "$NVCC_VERSION" | cut -d. -f2)
        if [[ "$NVCC_MAJOR" =~ ^[0-9]+$ && "$NVCC_MAJOR" -ge 12 ]]; then
            if [[ "$NVCC_MAJOR" -gt 12 || "${NVCC_MINOR:-0}" -ge 8 ]]; then
                print_info "CUDA version meets B300 requirement (>= 12.8)"
            else
                print_warn "CUDA ${NVCC_VERSION} is below B300 minimum (need >= 12.8)"
            fi
        fi
    else
        print_warn "nvcc: Not found in PATH on compute node (users need to load a module or set PATH)"
        # Fall back to head-node check to at least see if it's installed somewhere
        NVCC_HEAD=$(which nvcc 2>/dev/null || echo "")
        [[ -n "$NVCC_HEAD" ]] && print_detail "  (nvcc is in PATH on head node: ${NVCC_HEAD} - may need explicit PATH setup on compute)"
    fi
    # Driver vs toolkit compat check
    if [[ "$CUDA_VERSION" != "unknown" && "$NVCC_VERSION" != "unknown" && "$NVCC_VERSION" != "not-found" ]]; then
        print_info "Driver CUDA cap: ${CUDA_VERSION} / Toolkit: ${NVCC_VERSION}"
        DRV_MAJOR=$(echo "$CUDA_VERSION" | cut -d. -f1)
        TK_MAJOR=$(echo "$NVCC_VERSION" | cut -d. -f1)
        if [[ "$TK_MAJOR" =~ ^[0-9]+$ && "$DRV_MAJOR" =~ ^[0-9]+$ && "$TK_MAJOR" -gt "$DRV_MAJOR" ]]; then
            print_warn "Toolkit (${NVCC_VERSION}) newer than driver CUDA cap (${CUDA_VERSION}) - may cause issues"
        fi
    fi
else
    print_warn "Worker check unavailable - checking nvcc on HEAD NODE (may not reflect compute)"
    NVCC_PATH=$(which nvcc 2>/dev/null || echo "")
    if [[ -n "$NVCC_PATH" ]]; then
        NVCC_IN_PATH="true"
        NVCC_VERSION=$(nvcc --version 2>/dev/null | grep -oP 'release \K[0-9.]+(, V\K[0-9.]+)?' || echo "unknown")
        print_warn "nvcc: ${NVCC_PATH} (head node only)"
        print_info "Version: ${NVCC_VERSION}"
    else
        print_warn "nvcc: Not found on head node"
    fi
fi

CUDA_HOME_VAL="none"
CUDA_HOME_SOURCE="unverified"
CUDA_HOME_EXISTS="false"
if [[ "$WORKER_CHECK_OK" == "true" ]]; then
    CUDA_HOME_VAL="${WORKER_CUDA_HOME:-none}"
    CUDA_HOME_SOURCE="${WORKER_CUDA_HOME_SOURCE:-unverified}"
    CUDA_HOME_EXISTS="${WORKER_CUDA_HOME_EXISTS:-false}"
    if [[ "$CUDA_HOME_VAL" != "none" ]]; then
        print_info "CUDA home: ${CUDA_HOME_VAL} (compute node ${WORKER_HOSTNAME}; source=${CUDA_HOME_SOURCE})"
        [[ "$CUDA_HOME_EXISTS" == "true" ]] || print_warn "CUDA home does not name a directory on the checked compute node"
    else
        print_detail "CUDA home was not set and /usr/local/cuda was not found on compute node ${WORKER_HOSTNAME}"
    fi
else
    print_warn "CUDA home is unverified because the compute-node check did not run"
fi

# NVIDIA HPC SDK - from worker check (/opt is typically node-local, so the head
# node's /opt does not reflect the compute image).
print_section "NVIDIA HPC SDK (compute node)"
NVHPC_INSTALLED="false"
NVHPC_STATUS="unknown"
NVHPC_VERSION="unknown"
NVHPC_MINIMUM=$(minimum_version components.nvhpc.minimum)
NVHPC_CURRENT=$(minimum_version components.nvhpc.current)
NVHPC_COMPONENTS_MISSING="not-checked"
if [[ "$WORKER_CHECK_OK" == "true" ]]; then
    NVHPC_INSTALLED="${WORKER_NVHPC_INSTALLED:-false}"
    NVHPC_VERSION="${WORKER_NVHPC_VERSION:-unknown}"
    NVHPC_COMPONENTS_MISSING="${WORKER_NVHPC_COMPONENTS_MISSING:-not-checked}"
    if [[ "$NVHPC_INSTALLED" == "true" ]]; then
        print_info "HPC SDK ${NVHPC_VERSION} found on ${WORKER_HOSTNAME}: ${WORKER_NVHPC_PATH:-/opt/nvidia/hpc_sdk}"
        print_detail "Supported release window: ${NVHPC_MINIMUM} through ${NVHPC_CURRENT}"
        print_detail "Compilers: nvc=${WORKER_NVHPC_NVC_VERSION:-not-found}, nvc++=${WORKER_NVHPC_NVCXX_VERSION:-not-found}, nvfortran=${WORKER_NVHPC_NVFORTRAN_VERSION:-not-found}"
        if [[ "${WORKER_NVHPC_COMPILERS_OK:-false}" != true ]]; then
            NVHPC_STATUS="fail"
            print_error "HPC SDK compiler drivers are missing or do not match release ${NVHPC_VERSION}"
        elif [[ "${WORKER_NVHPC_COMPONENTS_OK:-false}" != true ]]; then
            NVHPC_STATUS="fail"
            print_error "HPC SDK ${NVHPC_VERSION} is incomplete: missing ${NVHPC_COMPONENTS_MISSING}"
        elif [[ "$NVHPC_MINIMUM" == unknown || "$NVHPC_CURRENT" == unknown \
                || "$NVHPC_VERSION" == unknown ]]; then
            print_warn "HPC SDK release could not be graded"
        elif ! version_ge "$NVHPC_VERSION" "$NVHPC_MINIMUM"; then
            NVHPC_STATUS="fail"
            print_error "HPC SDK ${NVHPC_VERSION} is older than supported minimum ${NVHPC_MINIMUM} (current ${NVHPC_CURRENT})"
        elif ! version_ge "$NVHPC_CURRENT" "$NVHPC_VERSION"; then
            NVHPC_STATUS="fail"
            print_error "HPC SDK ${NVHPC_VERSION} is newer than the validated current release ${NVHPC_CURRENT}"
        else
            NVHPC_STATUS="pass"
            print_info "HPC SDK compiler and component manifest is complete"
        fi
    else
        NVHPC_STATUS="fail"
        print_warn "NVIDIA HPC SDK: Not found on compute node ${WORKER_HOSTNAME}"
        print_detail "Install a supported SDK release with nvc, nvc++, nvfortran, communication libraries, math libraries, and profiling tools"
    fi
else
    # No head-node fallback: /opt is node-local, so the head node is not
    # representative, and a failed worker check aborts publishing anyway.
    print_warn "NVIDIA HPC SDK: skipped (worker check unavailable; not checking head node)"
fi

# Head-vs-worker consistency (worker check stays authoritative).
NVHPC_ON_WORKERS="${WORKER_NVHPC_INSTALLED:-false}"
NVHPC_ON_HEAD="false"
if [[ -d "/opt/nvidia/hpc_sdk" ]] || find /opt -maxdepth 4 -type d -name "hpc_sdk" 2>/dev/null | grep -q .; then
    NVHPC_ON_HEAD="true"
fi
if [[ "$WORKER_CHECK_OK" == "true" && "$NVHPC_ON_HEAD" != "$NVHPC_ON_WORKERS" ]]; then
    print_warn "NVIDIA HPC SDK: present on only one node class (head=${NVHPC_ON_HEAD}, workers=${NVHPC_ON_WORKERS})"
fi

# NCCL - use worker check (libnccl.so must be visible on compute nodes)
print_section "NCCL (compute node)"
NCCL_VERSION="unknown"
NCCL_INSTALLED="false"
NCCL_PATH="none"

if [[ "$WORKER_CHECK_OK" == "true" ]]; then
    if [[ -n "$WORKER_NCCL_LIB" && "$WORKER_NCCL_VERSION" != "not-found" ]]; then
        NCCL_INSTALLED="true"
        NCCL_PATH="$WORKER_NCCL_LIB"
        NCCL_VERSION="$WORKER_NCCL_VERSION"
        print_info "NCCL: Found at ${NCCL_LIB:-$NCCL_PATH} (on compute node ${WORKER_HOSTNAME})"
        print_info "Version: ${NCCL_VERSION}"
        NCCL_MAJOR=$(echo "$NCCL_VERSION" | cut -d. -f1)
        NCCL_MINOR=$(echo "$NCCL_VERSION" | cut -d. -f2)
        NCCL_PATCH=$(echo "$NCCL_VERSION" | cut -d. -f3)
        if [[ "$NCCL_VERSION" != "installed" && "$NCCL_MAJOR" =~ ^[0-9]+$ ]]; then
            if [[ "$NCCL_MAJOR" -gt 2 ]] || \
               [[ "$NCCL_MAJOR" -eq 2 && "$NCCL_MINOR" -gt 21 ]] || \
               [[ "$NCCL_MAJOR" -eq 2 && "$NCCL_MINOR" -eq 21 && "${NCCL_PATCH:-0}" -ge 5 ]]; then
                print_info "Version meets minimum requirement (>= 2.21.5)"
            else
                print_warn "NCCL ${NCCL_VERSION} is below minimum 2.21.5 - upgrade recommended (latest: 2.25.x)"
            fi
        fi
    else
        print_warn "NCCL: Not found on compute node"
    fi
else
    print_warn "Worker check unavailable - searching for NCCL on HEAD NODE (may not reflect compute)"
    _nccl_hits=$(find_host_nccl_candidates || true)
    NCCL_LIB=$(printf '%s\n' "$_nccl_hits" | grep -v "\.so\." | head -1 || true)
    [[ -z "$NCCL_LIB" ]] && NCCL_LIB=$(printf '%s\n' "$_nccl_hits" | head -1 || true)
    if [[ -n "$NCCL_LIB" ]]; then
        NCCL_INSTALLED="true"
        NCCL_PATH="$NCCL_LIB"
        NCCL_VERSION=$(strings "$NCCL_LIB" 2>/dev/null | grep -oP 'NCCL version \K[0-9.]+' | head -1 || echo "installed")
        print_warn "NCCL: ${NCCL_LIB} (head node only - ${NCCL_VERSION})"
    else
        print_warn "NCCL: Not found on head node"
    fi
fi

# Check NCCL config - check both head node and worker (via check)
NCCL_CONF="/etc/nccl.conf"
print_section "NCCL Config File"
NCCL_CONF_OVERRIDES="false"
if [[ "$WORKER_CHECK_OK" == "true" ]]; then
    if [[ "$WORKER_NCCL_CONF_OVERRIDES" == "true" ]]; then
        NCCL_CONF_OVERRIDES="true"
        print_error "NCCL_MIN_NCHANNELS / NCCL_PROTO / NCCL_ALGO found in /etc/nccl.conf on compute node"
        print_detail "These override NCCL's auto-tuning and degrade performance - remove them"
    else
        print_info "/etc/nccl.conf on compute node: No performance-degrading overrides (PASS)"
    fi
else
    # Head-node fallback
    if [[ -f "$NCCL_CONF" ]]; then
        if grep -qE "NCCL_MIN_NCHANNELS|NCCL_PROTO|NCCL_ALGO" "$NCCL_CONF" 2>/dev/null; then
            NCCL_CONF_OVERRIDES="true"
            print_error "NCCL auto-tuning overrides found in ${NCCL_CONF} (head node)"
        else
            print_info "${NCCL_CONF} exists, no overrides (head node check only)"
        fi
        if grep -q "NCCL_IB_GID_INDEX" "$NCCL_CONF" 2>/dev/null; then
            print_info "RoCEv2 GID index configured in nccl.conf"
        fi
    else
        print_info "/etc/nccl.conf: Not present on head node (using NCCL defaults)"
    fi
fi

# MPI / HPC-X - use worker check (mpirun must work on compute nodes)
print_section "MPI & HPC-X (compute node)"
MPIRUN_PATH=""
MPI_INSTALLED="false"
HPCX_IN_PATH="false"
HPCX_PATH=""

if [[ "$WORKER_CHECK_OK" == "true" ]]; then
    MPIRUN_PATH="$WORKER_MPIRUN_PATH"
    HPCX_IN_PATH="$WORKER_HPCX_DETECTED"
    if [[ -n "$MPIRUN_PATH" && "$WORKER_MPIRUN_VERSION" != "not-found" ]]; then
        MPI_INSTALLED="true"
        print_info "mpirun: ${MPIRUN_PATH} (in PATH on compute node ${WORKER_HOSTNAME}, no sourcing needed)"
        print_detail "${WORKER_MPIRUN_VERSION}"
        if [[ "$HPCX_IN_PATH" == "true" ]]; then
            print_info "HPC-X: Detected in mpirun on compute node"
        else
            print_warn "mpirun found but is NOT HPC-X (may be generic OpenMPI)"
            print_detail "HPC-X is required for optimal NCCL + IB performance on B300"
        fi
    else
        print_warn "mpirun: Not found in PATH on compute node"
        # Check head node as fallback indicator
        MPIRUN_HEAD=$(which mpirun 2>/dev/null || echo "")
        [[ -n "$MPIRUN_HEAD" ]] && print_detail "  (mpirun is on head node: ${MPIRUN_HEAD} - PATH may not propagate to compute)"
    fi
else
    print_warn "Worker check unavailable - checking mpirun on HEAD NODE"
    MPIRUN_PATH=$(which mpirun 2>/dev/null || echo "")
    if [[ -n "$MPIRUN_PATH" ]]; then
        MPI_INSTALLED="true"
        MPI_VERSION=$(mpirun --version 2>/dev/null | head -1 || echo "unknown")
        print_warn "mpirun: ${MPIRUN_PATH} (head node only - ${MPI_VERSION})"
        if mpirun --version 2>/dev/null | grep -qi "hpcx\|hpc-x" || ompi_info --version 2>/dev/null | grep -qi "hpcx\|hpc.x"; then
            HPCX_IN_PATH="true"
            print_info "HPC-X: Detected on head node"
        else
            print_warn "mpirun on head node is not HPC-X"
        fi
    else
        print_warn "mpirun: Not found on head node"
    fi
fi

# HPC-X install tree under /opt - from worker check (/opt is typically
# node-local; the in-PATH signal is already worker-checked via HPCX_IN_PATH).
if [[ "$WORKER_CHECK_OK" == "true" ]]; then
    HPCX_OPT_PATH="${WORKER_HPCX_OPT_PATH:-}"
else
    # No head-node fallback: /opt is node-local; a failed worker check aborts
    # publishing anyway.
    HPCX_OPT_PATH=""
fi
if [[ -n "$HPCX_OPT_PATH" ]]; then
    HPCX_PATH="$HPCX_OPT_PATH"
    if [[ "$HPCX_IN_PATH" == "false" || "$HPCX_IN_PATH" == "" ]]; then
        # HPC-X off default PATH is normal; users load it or launch with srun --mpi=pmix.
        print_info "HPC-X installed at ${HPCX_PATH} (not on the default PATH on compute nodes)"
        print_detail "Load it when needed: source ${HPCX_OPT_PATH}/hpcx-init.sh  (or 'module load hpcx' where a module exists)"
        print_detail "For process launch, srun --mpi=pmix is the recommended path on this cluster; see the srun MPI plugins check below"
    else
        print_info "HPC-X installation directory: ${HPCX_PATH}"
    fi
elif [[ "$HPCX_IN_PATH" == "false" || "$HPCX_IN_PATH" == "" ]]; then
    print_warn "HPC-X: Not found in /opt and not detected in PATH on compute nodes"
fi

# srun --mpi=list / PMIx integration
print_section "srun MPI Plugins"
SRUN_MPI_LIST=""
# null = unknown: srun missing or --mpi=list failed, so no pmix verdict.
SRUN_MPI_PMIX="null"
SRUN_MPI_RC=1
if command -v srun >/dev/null 2>&1; then
    SRUN_MPI_LIST=$(srun --mpi=list 2>&1) && SRUN_MPI_RC=0
    SRUN_MPI_LIST=$(printf '%s\n' "$SRUN_MPI_LIST" | tr -d '\r' | head -50)
fi
if [[ "$SRUN_MPI_RC" -eq 0 && -n "$SRUN_MPI_LIST" ]]; then
    SRUN_MPI_PMIX="false"
    print_detail "srun --mpi=list output:"
    while IFS= read -r line; do
        [[ -z "$line" ]] && continue
        print_detail "  ${line}"
    done <<< "$SRUN_MPI_LIST"
    if echo "$SRUN_MPI_LIST" | grep -qi "pmix"; then
        SRUN_MPI_PMIX="true"
        print_info "srun --mpi=list: pmix plugin available (users can: srun --mpi=pmix)"
    else
        print_error "srun --mpi=list: pmix plugin NOT available"
        print_detail "Install slurm-pmix or build SLURM with PMIx support, then restart slurmd"
    fi
else
    print_warn "srun --mpi=list: unavailable or failed; pmix support not verified"
    if [[ -n "$SRUN_MPI_LIST" ]]; then print_detail "  $(head -1 <<< "$SRUN_MPI_LIST")"; fi
fi

# SECTION 5: Module System (Lmod)
print_header "5. MODULE SYSTEM"

print_section "Lmod"
MODULE_CMD=$(which module 2>/dev/null || type -t module 2>/dev/null || echo "")
LMOD_INSTALLED="false"
HAS_CUDA_MODULE="false"
HAS_HPCX_MODULE="false"
HAS_NCCL_MODULE="false"

if [[ -n "$MODULE_CMD" ]] || type module &>/dev/null 2>&1; then
    LMOD_INSTALLED="true"
    print_info "module command: Available (works without sourcing any profile)"

    LMOD_VERSION=$(module --version 2>&1 | grep -oP 'Version \K[0-9.]+' || echo "unknown")
    print_info "Lmod Version: ${LMOD_VERSION}"

    MODULE_AVAIL_FULL=$(module avail 2>&1 || true)
    print_detail "Sample of available modules (module avail | head -30):"
    MODULE_AVAIL_OUT=$(head -30 <<< "$MODULE_AVAIL_FULL")
    [[ -z "$MODULE_AVAIL_OUT" ]] && MODULE_AVAIL_OUT="  (unable to list modules)"
    while IFS= read -r modline; do
        print_detail "  ${modline}"
    done <<< "$MODULE_AVAIL_OUT"

    MODULE_COUNT=$(grep -c "/" <<< "$MODULE_AVAIL_FULL" || true)
    MODULE_COUNT="${MODULE_COUNT:-0}"
    print_info "Available modules: ~${MODULE_COUNT}"

    if grep -qi "cuda" <<< "$MODULE_AVAIL_FULL"; then
        HAS_CUDA_MODULE="true"
        print_info "CUDA module: Available"
    else
        print_warn "CUDA module: Not found - users will need manual PATH setup"
    fi

    if grep -qi "hpcx\|hpc-x\|hpc_x" <<< "$MODULE_AVAIL_FULL"; then
        HAS_HPCX_MODULE="true"
        print_info "HPC-X module: Available"
    else
        print_warn "HPC-X module: Not found"
    fi

    if grep -qi "nccl" <<< "$MODULE_AVAIL_FULL"; then
        HAS_NCCL_MODULE="true"
        print_info "NCCL module: Available"
    else
        print_warn "NCCL module: Not found"
    fi

    if grep -qi "python" <<< "$MODULE_AVAIL_FULL"; then
        print_info "Python modules: Available"
    else
        print_warn "Python modules: Not found"
    fi
else
    print_warn "Lmod: Not installed or not configured"
    print_detail "Install from: https://github.com/TACC/Lmod"
fi

print_section "Module Shell Availability"
MODULE_NO_LOGIN=$(bash --norc --noprofile -c 'module avail 2>&1 | head -5' 2>/dev/null | head -5 || echo "")
if [[ -n "$MODULE_NO_LOGIN" && ! "$MODULE_NO_LOGIN" =~ "command not found" ]]; then
    print_info "module works in non-login shells (accessible by default)"
else
    print_warn "module may require login shell or profile sourcing"
    print_detail "Test: bash --norc --noprofile -c 'module avail'"
fi

# SECTION 6: Container Support
print_header "6. CONTAINER SUPPORT"

pyxis_cli_is_available() {
    local help_output=""
    help_output=$(srun --help 2>&1) || return 1
    grep -q -- '--container-image' <<< "$help_output"
}

detect_pyxis_version() {
    local version=""
    if command -v dpkg-query >/dev/null 2>&1; then
        version=$(dpkg-query -W -f='${Version}' nvslurm-plugin-pyxis 2>/dev/null) \
            || version=""
    fi
    if [[ -z "$version" ]] && command -v rpm >/dev/null 2>&1; then
        version=$(rpm -q --qf '%{VERSION}-%{RELEASE}' nvslurm-plugin-pyxis 2>/dev/null) \
            || version=""
    fi
    printf '%s\n' "${version:-unknown}"
}

# Pyxis is a Slurm SPANK plugin, so its command-line interface appears directly
# in srun. This check avoids a container image pull and a queued GPU allocation.
print_section "Pyxis"
PYXIS_INSTALLED="false"
PYXIS_RUNTIME_WORKS="false"
PYXIS_CLI_AVAILABLE="false"
PYXIS_RUNTIME_ATTEMPTED="false"
PYXIS_RUNTIME_ERROR=""
PYXIS_VERSION=$(detect_pyxis_version)
PYXIS_INSTALL_DOCS="https://github.com/NVIDIA/pyxis#installation"
if [[ "$PYXIS_VERSION" != "unknown" ]]; then
    PYXIS_INSTALLED="true"
    print_info "Pyxis version: ${PYXIS_VERSION}"
fi
if pyxis_cli_is_available; then
    PYXIS_CLI_AVAILABLE="true"
    PYXIS_INSTALLED="true"
    # An accepted flag is not proof that the runtime works. The worker
    # runtime test below decides PYXIS_RUNTIME_WORKS.
    print_info "Pyxis CLI: available through srun --container-image"
    if [[ "$PYXIS_VERSION" == "unknown" ]]; then
        print_detail "Package version metadata is unavailable; Pyxis can be a source installation"
    fi
else
    print_warn "Pyxis CLI: srun does not expose the Pyxis container options"
    if [[ "$PYXIS_VERSION" == "unknown" ]]; then
        print_warn "Pyxis version: package metadata not found"
    fi
    print_detail "Installation: ${PYXIS_INSTALL_DOCS}"
fi
CONTAINER_CONFIG=$(echo "$SLURM_CONFIG_FULL" | grep -i "container" || echo "")
[[ -n "$CONTAINER_CONFIG" ]] && print_detail "Container config found on control plane"

# All host-runtime checks below execute in one GPU worker allocation.  Keeping
# the check in a shared script also lets the K8s collector run the same checks
# against a Kubernetes worker host.
CONTAINER_WORKER_CHECK_OK="false"
CONTAINER_WORKER_NODE="none"
DOCKER_INSTALLED="false"
DOCKER_ON_WORKERS="false"
DOCKER_VERSION="unknown"
DOCKER_VERSION_OK="false"
NVIDIA_CONTAINER_TOOLKIT="false"
NVIDIA_CT_VERSION="unknown"
NVIDIA_CT_VERSION_OK="false"
# Operational minimums come from the generated version table.
DOCKER_RECOMMENDED_MIN=$(minimum_version components.docker.minimum)
NVIDIA_CT_RECOMMENDED_MIN=$(minimum_version components.nvidiaContainerToolkit.minimum)
if [[ "$DOCKER_RECOMMENDED_MIN" == "unknown" || "$NVIDIA_CT_RECOMMENDED_MIN" == "unknown" ]]; then
    print_warn "Container version recommendations unavailable: the minimum version table could not be read"
    print_detail "Docker: ${DOCKER_RECOMMENDED_MIN}, NVIDIA Container Toolkit: ${NVIDIA_CT_RECOMMENDED_MIN}"
    print_detail "Versions stay not-verified (false) rather than being graded against a guessed minimum"
fi
DOCKER_NVIDIA_RUNTIME_CONFIGURED="false"
RUNC_INSTALLED="false"
RUNC_VERSION="unknown"
SECURITY_DOCKER_VERSION="unknown"
SECURITY_NCT_VERSION="unknown"
SECURITY_RUNC_VERSION="unknown"
SECURITY_CONTAINERD_VERSION="unknown"
ENROOT_INSTALLED="false"
ENROOT_VERSION="unknown"
ENROOT_IMPORT_WORKS="false"
SINGULARITY_INSTALLED="false"
SINGULARITY_VERSION="unknown"

# Forward CLUSTERMAX_STEP_TMPDIR explicitly (needed when worker /tmp is overlayfs).
AUDIT_STEP_TMPDIR_EXPORT_ARGS=()
if [[ -n "${CLUSTERMAX_STEP_TMPDIR:-}" ]]; then
    AUDIT_STEP_TMPDIR_EXPORT_ARGS=(--export="ALL,CLUSTERMAX_STEP_TMPDIR=${CLUSTERMAX_STEP_TMPDIR},TMPDIR=${CLUSTERMAX_STEP_TMPDIR}")
fi

if [[ -n "$GPU_PARTITION" && -f "$WORKLOAD_DIR/container-check.sh" ]]; then
    print_section "Container Runtime on Compute Node"
    # Delivered over srun stdin (no shared $HOME required); see the host-check
    # note above and the matching K8s audit pattern.
    CONTAINER_CHECK_ERR=$(mktemp)
    CONTAINER_CHECK_OUTPUT=$(srun "${AUDIT_SRUN_FLAGS[@]}" "${GPU_SRUN_SCOPE_ARGS[@]}" \
        "${AUDIT_STEP_TMPDIR_EXPORT_ARGS[@]}" \
        -N1 --ntasks=1 --gres=gpu:1 --time=2:00 \
        bash -s < "$WORKLOAD_DIR/container-check.sh" 2>"$CONTAINER_CHECK_ERR" || echo "SRUN_FAILED")
    CONTAINER_CHECK_ERR_TEXT=""
    if [[ -s "$CONTAINER_CHECK_ERR" ]]; then
        CONTAINER_CHECK_ERR_TEXT=$(tr '\r\n' '  ' < "$CONTAINER_CHECK_ERR" | sed 's/[[:space:]][[:space:]]*/ /g; s/^ //; s/ $//' | cut -c1-500)
    fi
    rm -f "$CONTAINER_CHECK_ERR"

    if [[ "$CONTAINER_CHECK_OUTPUT" != "SRUN_FAILED" ]] && \
            grep -q '^WORKER_CONTAINER_HOSTNAME=' <<< "$CONTAINER_CHECK_OUTPUT"; then
        CONTAINER_WORKER_CHECK_OK="true"
        while IFS='=' read -r key val; do
            case "$key" in
                WORKER_CONTAINER_HOSTNAME|WORKER_CONTAINER_RUNTIME_SCOPE|WORKER_CONTAINER_DOCKER_INSTALLED|WORKER_CONTAINER_DOCKER_PATH|WORKER_CONTAINER_DOCKER_VERSION|WORKER_CONTAINER_DOCKER_SERVER_VERSION|WORKER_CONTAINER_DOCKER_USABLE|WORKER_CONTAINER_DOCKER_ACCESSIBLE|WORKER_CONTAINER_NVIDIA_RUNTIME_CONFIGURED|WORKER_CONTAINER_NVIDIA_TOOLKIT_INSTALLED|WORKER_CONTAINER_NVIDIA_TOOLKIT_PATH|WORKER_CONTAINER_NVIDIA_TOOLKIT_VERSION|WORKER_CONTAINER_RUNC_INSTALLED|WORKER_CONTAINER_RUNC_PATH|WORKER_CONTAINER_RUNC_VERSION|WORKER_CONTAINER_SECURITY_DOCKER_VERSION|WORKER_CONTAINER_SECURITY_NCT_VERSION|WORKER_CONTAINER_SECURITY_RUNC_VERSION|WORKER_CONTAINER_SECURITY_CONTAINERD_VERSION|WORKER_CONTAINER_ENROOT_INSTALLED|WORKER_CONTAINER_ENROOT_PATH|WORKER_CONTAINER_ENROOT_VERSION|WORKER_CONTAINER_ENROOT_IMPORT|WORKER_CONTAINER_SINGULARITY_INSTALLED|WORKER_CONTAINER_SINGULARITY_PATH|WORKER_CONTAINER_SINGULARITY_VERSION|WORKER_CONTAINER_SINGULARITY_USABLE)
                    printf -v "$key" '%s' "$val"
                    ;;
            esac
        done < <(grep '^WORKER_CONTAINER_' <<< "$CONTAINER_CHECK_OUTPUT")

        CONTAINER_WORKER_NODE="${WORKER_CONTAINER_HOSTNAME}"
        DOCKER_INSTALLED="${WORKER_CONTAINER_DOCKER_INSTALLED:-false}"
        DOCKER_ON_WORKERS="${WORKER_CONTAINER_DOCKER_ACCESSIBLE:-false}"
        DOCKER_VERSION="${WORKER_CONTAINER_DOCKER_VERSION:-unknown}"
        NVIDIA_CONTAINER_TOOLKIT="${WORKER_CONTAINER_NVIDIA_TOOLKIT_INSTALLED:-false}"
        NVIDIA_CT_VERSION="${WORKER_CONTAINER_NVIDIA_TOOLKIT_VERSION:-unknown}"
        DOCKER_NVIDIA_RUNTIME_CONFIGURED="${WORKER_CONTAINER_NVIDIA_RUNTIME_CONFIGURED:-false}"
        RUNC_INSTALLED="${WORKER_CONTAINER_RUNC_INSTALLED:-false}"
        RUNC_VERSION="${WORKER_CONTAINER_RUNC_VERSION:-unknown}"
        SECURITY_DOCKER_VERSION="${WORKER_CONTAINER_SECURITY_DOCKER_VERSION:-unknown}"
        SECURITY_NCT_VERSION="${WORKER_CONTAINER_SECURITY_NCT_VERSION:-unknown}"
        SECURITY_RUNC_VERSION="${WORKER_CONTAINER_SECURITY_RUNC_VERSION:-unknown}"
        SECURITY_CONTAINERD_VERSION="${WORKER_CONTAINER_SECURITY_CONTAINERD_VERSION:-unknown}"
        ENROOT_INSTALLED="${WORKER_CONTAINER_ENROOT_INSTALLED:-false}"
        ENROOT_VERSION="${WORKER_CONTAINER_ENROOT_VERSION:-unknown}"
        SINGULARITY_INSTALLED="${WORKER_CONTAINER_SINGULARITY_INSTALLED:-false}"
        SINGULARITY_VERSION="${WORKER_CONTAINER_SINGULARITY_VERSION:-unknown}"
        DOCKER_USABLE="${WORKER_CONTAINER_DOCKER_USABLE:-unknown}"
        SINGULARITY_USABLE="${WORKER_CONTAINER_SINGULARITY_USABLE:-unknown}"
        # version_meets_minimum, not version_ge: an unresolved minimum must leave
        # these false (not verified) instead of passing every version.
        version_meets_minimum "$DOCKER_VERSION" "$DOCKER_RECOMMENDED_MIN" && DOCKER_VERSION_OK="true"
        version_meets_minimum "$NVIDIA_CT_VERSION" "$NVIDIA_CT_RECOMMENDED_MIN" && NVIDIA_CT_VERSION_OK="true"
        # Recommended enroot minimum is 3.4.0 (matches the standalone collector's gate).
        [[ "${WORKER_CONTAINER_ENROOT_IMPORT:-}" == "pass" ]] && ENROOT_IMPORT_WORKS="true"

        print_info "Worker container check: ${CONTAINER_WORKER_NODE}"
        if [[ "$DOCKER_ON_WORKERS" == "true" ]]; then
            print_info "Docker: ${DOCKER_VERSION} (available to the audit user)"
        elif [[ "$DOCKER_INSTALLED" == "true" ]]; then
            print_warn "Docker: installed but the audit user cannot query the worker daemon"
        else
            print_warn "Docker: not installed on worker"
        fi
        [[ "$DOCKER_USABLE" == daemon-down ]] && print_error "Docker: installed but its daemon does not answer"
        [[ "$DOCKER_USABLE" == no-gpu-runtime ]] && print_error "Docker: no NVIDIA container runtime or CDI spec is configured"
        [[ "$DOCKER_USABLE" == no-amd-runtime ]] && print_warn "Docker: no AMD container runtime or CDI spec is configured"
        [[ "$SINGULARITY_USABLE" == broken ]] && print_error "Singularity/Apptainer: installed but does not run"
        [[ "$NVIDIA_CONTAINER_TOOLKIT" == "true" ]] && print_info "NVIDIA Container Toolkit: ${NVIDIA_CT_VERSION}" || print_warn "NVIDIA Container Toolkit: not found on worker"
        [[ "$ENROOT_INSTALLED" == "true" ]] && print_info "Enroot: ${ENROOT_VERSION}; import=${WORKER_CONTAINER_ENROOT_IMPORT}" || print_warn "Enroot: not found on worker"
        [[ "$SINGULARITY_INSTALLED" == "true" ]] && print_info "Singularity/Apptainer: ${SINGULARITY_VERSION}" || print_warn "Singularity/Apptainer: not found on worker"
    else
        print_warn "Worker container check could not run (no idle GPU node, inaccessible partition, or timeout) - Docker / NVIDIA runtime unverified from this vantage; not evidence of absence, provider attestation required"
        [[ -n "${CONTAINER_CHECK_ERR_TEXT:-}" ]] && print_detail "srun stderr: ${CONTAINER_CHECK_ERR_TEXT}"
    fi
else
    print_warn "Worker container check skipped (no GPU partition or check script unavailable) - Docker / NVIDIA runtime unverified from this vantage; not evidence of absence"
fi

# Run an NGC image (not a Docker Hub library image, which can 401 on manifests)
# on a GPU worker to verify Pyxis and Enroot end-to-end.
if pyxis_worker_test_should_run "$PYXIS_CLI_AVAILABLE" "$GPU_PARTITION"; then
    PYXIS_RUNTIME_ATTEMPTED="true"
    print_section "Pyxis Container Runtime"
    PYXIS_CHECK_IMAGE="$(select_pyxis_check_image)"
    PYXIS_CHECK_TIMEOUT_S="${CLUSTERMAX_PYXIS_CHECK_TIMEOUT_S:-600}"
    PYXIS_CHECK_JOB_NAME="cmax-audit-pyxis-${AUDIT_TIMESTAMP_FILE}-$$"
    print_detail "Importing ${PYXIS_CHECK_IMAGE} and starting it on a GPU worker..."
    if [[ -n "${CLUSTERMAX_STEP_TMPDIR:-}" ]]; then
        print_detail "Check TMPDIR: ${CLUSTERMAX_STEP_TMPDIR} (CLUSTERMAX_STEP_TMPDIR)"
    fi
    _pyxis_cmd=(srun "${AUDIT_SRUN_FLAGS[@]}" "${GPU_SRUN_SCOPE_ARGS[@]}" "${AUDIT_STEP_TMPDIR_EXPORT_ARGS[@]}"
        --job-name="$PYXIS_CHECK_JOB_NAME" -N1 --ntasks=1 --gres=gpu:1 --time=10:00
        --container-image="$PYXIS_CHECK_IMAGE"
        --no-container-mount-home --container-remap-root --no-container-entrypoint /bin/true)
    if command -v timeout >/dev/null 2>&1; then
        _pyxis_cmd=(timeout --signal=TERM --kill-after=30s "$PYXIS_CHECK_TIMEOUT_S" "${_pyxis_cmd[@]}")
    fi
    if PYXIS_CHECK_OUTPUT=$("${_pyxis_cmd[@]}" 2>&1); then
        PYXIS_CHECK_RC=0
    else
        PYXIS_CHECK_RC=$?
    fi
    # A timed-out top-level srun can leave its allocation running after the
    # client exits. Clean only this uniquely named check. Inside an existing
    # allocation, never cancel the parent job.
    if [[ "$PYXIS_CHECK_RC" -ne 0 && -z "${SLURM_JOB_ID:-}" ]] \
        && command -v squeue >/dev/null 2>&1 && command -v scancel >/dev/null 2>&1; then
        PYXIS_CHECK_USER="${USER:-$(id -un)}"
        PYXIS_ORPHANED_JOB_IDS=$(squeue --user="$PYXIS_CHECK_USER" \
            --name="$PYXIS_CHECK_JOB_NAME" --noheader --format='%i' 2>/dev/null || true)
        for leftover_job_id in $PYXIS_ORPHANED_JOB_IDS; do
            [[ "$leftover_job_id" =~ ^[0-9]+$ ]] || continue
            scancel "$leftover_job_id" 2>/dev/null || true
            print_detail "Cancelled orphaned Pyxis check job ${leftover_job_id}"
        done
    fi
    PYXIS_CHECK_SEMANTIC_FAILURE=$(pyxis_check_output_has_failure "$PYXIS_CHECK_OUTPUT")
    if [[ "$PYXIS_CHECK_RC" -eq 0 && "$PYXIS_CHECK_SEMANTIC_FAILURE" == "false" ]]; then
        PYXIS_INSTALLED="true"
        PYXIS_RUNTIME_WORKS="true"
        print_info "Pyxis: container executed successfully on a GPU worker"
    else
        [[ "$PYXIS_CLI_AVAILABLE" == "true" ]] && PYXIS_INSTALLED="true"
        print_warn "Pyxis: worker container test failed"
        if [[ "$PYXIS_CHECK_SEMANTIC_FAILURE" == "true" ]]; then
            PYXIS_CHECK_DETAIL=$(pyxis_check_failure_lines "$PYXIS_CHECK_OUTPUT" | head -3)
        else
            PYXIS_CHECK_DETAIL=$(head -3 <<< "$PYXIS_CHECK_OUTPUT")
        fi
        print_detail "Output: $(tr '\n' ' ' <<< "$PYXIS_CHECK_DETAIL")"
        # A JSON-safe copy for the report: one line, no quotes or backslashes.
        PYXIS_RUNTIME_ERROR=$(tr '\n' ' ' <<< "$PYXIS_CHECK_DETAIL" | tr -d '"\\' \
            | tr -cd '[:print:]' | cut -c1-300)
    fi
else
    print_warn "Pyxis: container flags unavailable or no GPU partition for worker test"
fi

# Head-vs-worker consistency for container runtimes (worker check stays authoritative).
if [[ "$CONTAINER_WORKER_CHECK_OK" == "true" ]]; then
    # Mirror container-check.sh's NVIDIA Container Toolkit detection to avoid false mismatches.
    NVIDIA_CT_ON_WORKERS="${WORKER_CONTAINER_NVIDIA_TOOLKIT_INSTALLED:-false}"
    NVIDIA_CT_ON_HEAD="false"
    NCT_HEAD_NVIDIA_RUNTIME_CONFIGURED="false"
    NCT_HEAD_PATH=$(command -v nvidia-container-toolkit 2>/dev/null \
        || command -v nvidia-ctk 2>/dev/null \
        || command -v nvidia-container-runtime 2>/dev/null || true)
    NCT_HEAD_VERSION=""
    if [[ -z "$NCT_HEAD_PATH" ]] && command -v dpkg-query >/dev/null 2>&1; then
        NCT_HEAD_VERSION=$(dpkg-query -W -f='${Version}' nvidia-container-toolkit 2>/dev/null || true)
    fi
    if [[ -z "$NCT_HEAD_PATH" && -z "$NCT_HEAD_VERSION" ]] && command -v rpm >/dev/null 2>&1; then
        NCT_HEAD_VERSION=$(rpm -q --qf '%{VERSION}-%{RELEASE}' nvidia-container-toolkit 2>/dev/null || true)
    fi
    if command -v docker >/dev/null 2>&1; then
        NCT_HEAD_DOCKER_RUNTIMES=$(docker info --format '{{json .Runtimes}}' 2>/dev/null || true)
        if grep -qi nvidia <<< "$NCT_HEAD_DOCKER_RUNTIMES"; then
            NCT_HEAD_NVIDIA_RUNTIME_CONFIGURED="true"
        fi
    fi
    if [[ -n "$NCT_HEAD_PATH" || -n "$NCT_HEAD_VERSION" \
        || "$NCT_HEAD_NVIDIA_RUNTIME_CONFIGURED" == "true" ]]; then
        NVIDIA_CT_ON_HEAD="true"
    fi
    if [[ "$NVIDIA_CT_ON_HEAD" != "$NVIDIA_CT_ON_WORKERS" ]]; then
        print_warn "NVIDIA Container Toolkit: present on only one node class (head=${NVIDIA_CT_ON_HEAD}, workers=${NVIDIA_CT_ON_WORKERS})"
    fi

    # Singularity / Apptainer
    SINGULARITY_ON_WORKERS="${WORKER_CONTAINER_SINGULARITY_INSTALLED:-false}"
    SINGULARITY_ON_HEAD="false"
    if command -v singularity >/dev/null 2>&1 || command -v apptainer >/dev/null 2>&1; then
        SINGULARITY_ON_HEAD="true"
    fi
    if [[ "$SINGULARITY_ON_HEAD" != "$SINGULARITY_ON_WORKERS" ]]; then
        print_warn "Singularity/Apptainer: present on only one node class (head=${SINGULARITY_ON_HEAD}, workers=${SINGULARITY_ON_WORKERS})"
    fi
fi

# SECTION 7: Networking & InfiniBand
print_header "7. NETWORKING & INFINIBAND"
print_detail "NOTE: IB device checks use WORKER NODE data from check (compute node HCAs, not head node management NIC)"

# IB device data comes from worker check; head-node ibstat/ibhosts are only fallback
IB_INSTALLED="false"
RDMA_TYPE="none"
HCA_DEVICES_LIST=()
HCA_DEVICES_JSON="[]"
MLNX_DEVICES="none"

# MOFED version - from worker check. The login node often has only a management
# NIC and no MOFED, so a head-node check misreports clusters whose workers have it.
print_section "MOFED (compute node)"
MOFED_VERSION="none"
if [[ "$WORKER_CHECK_OK" == "true" ]]; then
    MOFED_VERSION="${WORKER_MOFED_VERSION:-none}"
    MOFED_FLAVOR="${WORKER_MOFED_FLAVOR:-none}"
    MLX5_DRIVER_VERSION="${WORKER_MLX5_DRIVER_VERSION:-unknown}"
    case "$MOFED_VERSION" in
        none)    print_warn "MOFED: Not detected on compute node ${WORKER_HOSTNAME} (ofed_info / /etc/mlnx-release absent, no MLNX rdma-core)" ;;
        unknown) print_warn "MOFED: present on compute node ${WORKER_HOSTNAME} but version could not be parsed" ;;
        DOCA-OFED*)
                 print_info "Mellanox fabric stack: ${MOFED_VERSION} (compute node ${WORKER_HOSTNAME})"
                 print_detail "DOCA-OFED replaces classic MLNX_OFED; ofed_info and /etc/mlnx-release are absent by design" ;;
        *)       print_info "MOFED Version: ${MOFED_VERSION} (compute node ${WORKER_HOSTNAME})" ;;
    esac
    [[ "$MLX5_DRIVER_VERSION" != unknown ]] && print_detail "mlx5_core driver: ${MLX5_DRIVER_VERSION}"
else
    # No head-node fallback: the login node is often management-only (no MOFED),
    # and a failed worker check aborts publishing anyway.
    print_warn "MOFED: skipped (worker check unavailable; not checking head node)"
fi

# InfiniBand devices - use worker check (compute nodes have HPC fabric HCAs)
print_section "InfiniBand Devices (compute node)"
if [[ "$WORKER_CHECK_OK" == "true" ]]; then
    if [[ -n "$WORKER_IB_DEVICES" ]]; then
        IB_INSTALLED="true"
        RDMA_TYPE="infiniband"
        MLNX_DEVICES="$WORKER_IB_DEVICES"
        IFS=',' read -ra HCA_DEVICES_LIST <<< "$WORKER_IB_DEVICES"
        HCA_DEVICES_JSON=$(printf '%s\n' "${HCA_DEVICES_LIST[@]}" | jq -R . | jq -s .)
        print_info "IB devices on ${WORKER_HOSTNAME}: ${WORKER_IB_DEVICES}"
        # Print per-device rate and state from check variables
        for dev in "${HCA_DEVICES_LIST[@]}"; do
            rate_var="WORKER_IB_RATE_${dev}"
            state_var="WORKER_IB_STATE_${dev}"
            print_detail "  ${dev}: rate=${!rate_var:-unknown} Gb/s, state=${!state_var:-unknown}"
        done
    else
        print_warn "No IB devices found on compute node ${WORKER_HOSTNAME}"
    fi
else
    print_warn "Worker check unavailable - falling back to HEAD NODE ibstat"
    print_detail "HEAD NODE HCAs may be management NICs, not the HPC fabric used by GPU jobs"
    if command -v ibstat &>/dev/null; then
        IB_DEV_RAW=$(ibstat -l 2>/dev/null | grep -v bond || echo "")
        if [[ -n "$IB_DEV_RAW" ]]; then
            IB_INSTALLED="true"
            RDMA_TYPE="infiniband"
            while IFS= read -r dev; do
                [[ -z "$dev" ]] && continue
                HCA_DEVICES_LIST+=("$dev")
            done <<< "$IB_DEV_RAW"
            MLNX_DEVICES=$(IFS=','; echo "${HCA_DEVICES_LIST[*]}")
            HCA_DEVICES_JSON=$(printf '%s\n' "${HCA_DEVICES_LIST[@]}" | jq -R . | jq -s .)
            print_warn "HEAD NODE IB devices: ${MLNX_DEVICES}"
        else
            print_warn "No IB devices on head node (and worker check unavailable)"
        fi
    else
        print_warn "ibstat not available on head node; install infiniband-diags"
    fi
fi

# HCA Naming Validation - mlx5_N standard required for NCCL auto-detection
print_section "HCA Naming"
HCA_NAMING_VALID="false"
HCA_NON_STANDARD=()

if [[ ${#HCA_DEVICES_LIST[@]} -gt 0 ]]; then
    HCA_ROCE_RAILS=()
    for dev in "${HCA_DEVICES_LIST[@]}"; do
        if [[ "$dev" =~ ^mlx5_[0-9]+$ ]]; then
            : # standard mlx5_N - NCCL auto-detects
        elif [[ "$dev" =~ ^roce_p[0-9]+_rail[0-9]+$ ]]; then
            HCA_ROCE_RAILS+=("$dev")  # B300 RoCE rail naming - valid but needs NCCL_IB_HCA
        else
            HCA_NON_STANDARD+=("$dev")
        fi
    done
    if [[ ${#HCA_NON_STANDARD[@]} -eq 0 ]]; then
        HCA_NAMING_VALID="true"
        if [[ ${#HCA_ROCE_RAILS[@]} -gt 0 ]]; then
            print_info "HCA naming: ${#HCA_ROCE_RAILS[@]} B300 RoCE rails (roce_pN_railN) + mlx5_N devices"
            print_detail "B300 RoCE rails require explicit: NCCL_IB_HCA=^mlx5 (or list rails explicitly)"
            print_detail "NCCL will NOT auto-detect roce_p* devices without NCCL_IB_HCA set"
        else
            print_info "HCA naming: All ${#HCA_DEVICES_LIST[@]} devices use standard mlx5_N naming"
            print_detail "NCCL will auto-detect these devices without NCCL_IB_HCA override"
        fi
    else
        print_error "HCA naming: Non-standard device names: ${HCA_NON_STANDARD[*]}"
        print_detail "Names like ibp*, rdmap*, or mlx4_* prevent NCCL IB auto-detection"
        print_detail "Fix: rename devices to mlx5_N, OR set NCCL_IB_HCA=<device_list> explicitly"
    fi
else
    print_warn "No IB devices available to validate naming"
fi

# IB PKey Check - use worker check data
print_section "IB Partition Keys"
IB_PKEYS_CONFIGURED="false"
IB_PKEY_COUNT=0
ROCE_MODE="false"

if [[ "$WORKER_CHECK_OK" == "true" && ${#HCA_DEVICES_LIST[@]} -gt 0 ]]; then
    for dev in "${HCA_DEVICES_LIST[@]}"; do
        pkey_var="WORKER_PKEYS_${dev}"
        pkey_val="${!pkey_var:-}"
        print_detail "PKeys for ${dev}: ${pkey_val:-none}"
        if [[ -n "$pkey_val" ]]; then
            IFS=',' read -ra pkeys <<< "$pkey_val"
            for pk in "${pkeys[@]}"; do
                if [[ "$pk" =~ ^0xffff$|^0x8001$ ]]; then
                    IB_PKEYS_CONFIGURED="true"
                    print_detail "  ${pk} (default partition - PASS)"
                elif [[ "$pk" =~ ^0x[78a][0-9a-fA-F]{3}$ ]]; then
                    IB_PKEYS_CONFIGURED="true"
                    IB_PKEY_COUNT=$((IB_PKEY_COUNT + 1))
                    print_detail "  ${pk} (custom tenant partition key)"
                else
                    print_detail "  ${pk}"
                fi
            done
        else
            print_error "  ${dev}: No valid PKeys found - tenant isolation not configured"
        fi
    done
    [[ "$IB_PKEYS_CONFIGURED" == "true" ]] && print_info "IB PKeys: Configured" || print_warn "IB PKeys: No valid partition keys found"
elif [[ ${#HCA_DEVICES_LIST[@]} -gt 0 ]]; then
    # Head-node fallback: read sysfs directly
    print_warn "Reading PKeys from head node sysfs (may be management fabric, not HPC fabric)"
    for dev in "${HCA_DEVICES_LIST[@]}"; do
        PKEY_DIR="/sys/class/infiniband/${dev}/ports/1/pkeys"
        if [[ -d "$PKEY_DIR" ]]; then
            print_detail "PKeys for ${dev}:"
            # Slots 0 through 15, by index. A 16-name glob cap does not
            # select those slots, because directory order is lexicographic.
            for ((idx=0; idx<=15; idx++)); do
                pf="${PKEY_DIR}/${idx}"
                [[ -e "$pf" ]] || continue
                pv=$(timeout 1s cat "$pf" 2>/dev/null | tr -d '[:space:]' || echo "")
                [[ "$pv" == "0x0000" ]] && continue
                if [[ "$pv" =~ ^0xffff$|^0x8001$ ]]; then
                    IB_PKEYS_CONFIGURED="true"
                    print_detail "  ${idx}: ${pv} (default partition)"
                elif [[ -n "$pv" ]]; then
                    IB_PKEYS_CONFIGURED="true"
                    IB_PKEY_COUNT=$((IB_PKEY_COUNT + 1))
                    print_detail "  ${idx}: ${pv}"
                fi
            done
        fi
    done
fi

# RoCE vs IB Detection - use worker check data
print_section "RoCE vs InfiniBand Detection"
if [[ "$WORKER_CHECK_OK" == "true" && ${#HCA_DEVICES_LIST[@]} -gt 0 ]]; then
    for dev in "${HCA_DEVICES_LIST[@]}"; do
        roce_var="WORKER_ROCE_${dev}"
        if [[ "${!roce_var:-false}" == "true" ]]; then
            ROCE_MODE="true"
            RDMA_TYPE="roce"
            print_warn "${dev}: RoCE v2 GID types detected (this is RoCE, not native IB)"
            print_detail "Ensure NCCL_IB_GID_INDEX is set correctly for RoCEv2"
        else
            print_info "${dev}: Native InfiniBand (not RoCE)"
        fi
    done
elif [[ ${#HCA_DEVICES_LIST[@]} -gt 0 ]]; then
    # Head-node fallback
    for dev in "${HCA_DEVICES_LIST[@]}"; do
        GID_DIR="/sys/class/infiniband/${dev}/ports/1/gid_attrs/types"
        if [[ -d "$GID_DIR" ]] && grep -rl "RoCE v2\|roce_v2\|RoCEv2" "$GID_DIR" 2>/dev/null | grep -q .; then
            ROCE_MODE="true"
            RDMA_TYPE="roce"
            print_warn "${dev}: RoCE v2 detected on head node"
        else
            print_info "${dev}: Not RoCE (head node sysfs)"
        fi
    done
else
    print_detail "No IB devices to check for RoCE"
fi

# NIC Fabric Classification (InfiniBand, Ethernet/RoCEv2, AWS EFA, or other).
print_section "NIC Fabric Classification"

# classify_nic_fabric link_layer rate_raw vendor_id roce_flag -> fabric class
NIC_FABRIC_JSON_ITEMS=()
declare -A NIC_FABRIC_COUNTS=()
NIC_HAS_INFINIBAND="false"
NIC_HAS_ROCE="false"
NIC_HAS_EFA="false"
NIC_HAS_OTHER="false"

if [[ ${#HCA_DEVICES_LIST[@]} -gt 0 ]]; then
    for dev in "${HCA_DEVICES_LIST[@]}"; do
        if [[ "$WORKER_CHECK_OK" == "true" ]]; then
            ll_var="WORKER_IB_LINK_LAYER_${dev}"
            rate_var="WORKER_IB_RATE_${dev}"
            vendor_var="WORKER_IB_PCI_VENDOR_${dev}"
            roce_var="WORKER_ROCE_${dev}"
            ll="${!ll_var:-unknown}"
            rate_raw="${!rate_var:-unknown}"
            vendor="${!vendor_var:-unknown}"
            roce_flag="${!roce_var:-false}"
        else
            ll=$(cat "/sys/class/infiniband/${dev}/ports/1/link_layer" 2>/dev/null || echo unknown)
            rate_raw=$(cat "/sys/class/infiniband/${dev}/ports/1/rate" 2>/dev/null || echo unknown)
            vendor=$(cat "/sys/class/infiniband/${dev}/device/vendor" 2>/dev/null || echo unknown)
            roce_flag="false"
            if [[ -d "/sys/class/infiniband/${dev}/ports/1/gid_attrs/types" ]] && \
               grep -rl "RoCE v2\|roce_v2\|RoCEv2" "/sys/class/infiniband/${dev}/ports/1/gid_attrs/types" 2>/dev/null | grep -q .; then
                roce_flag="true"
            fi
        fi

        fabric_class=$(classify_nic_fabric "$ll" "$rate_raw" "$vendor" "$roce_flag")
        gb_only=$(echo "$rate_raw" | grep -oE '^[0-9]+' | head -1)
        [[ -z "$gb_only" ]] && gb_only=0

        # Per-device line with everything an operator needs to verify cabling.
        if [[ "$vendor" == "0x1d0f" ]]; then
            print_info "  ${dev}: ${fabric_class} (vendor=AWS, rate='${rate_raw}')"
            NIC_HAS_EFA="true"
        elif [[ "$ll" == "InfiniBand" ]]; then
            print_info "  ${dev}: ${fabric_class} (link_layer=InfiniBand, rate='${rate_raw}')"
            NIC_HAS_INFINIBAND="true"
        elif [[ "$ll" == "Ethernet" ]]; then
            if [[ "$roce_flag" == "true" ]]; then
                print_info "  ${dev}: ${fabric_class} (link_layer=Ethernet, RoCEv2 GIDs present, rate='${rate_raw}')"
                NIC_HAS_ROCE="true"
            else
                print_info "  ${dev}: ${fabric_class} (link_layer=Ethernet, no RoCE GIDs, rate='${rate_raw}')"
            fi
        else
            print_warn "  ${dev}: ${fabric_class}"
            NIC_HAS_OTHER="true"
        fi

        NIC_FABRIC_COUNTS["$fabric_class"]=$(( ${NIC_FABRIC_COUNTS["$fabric_class"]:-0} + 1 ))

        NIC_FABRIC_JSON_ITEMS+=("$(jq -n \
            --arg device "$dev" \
            --arg linkLayer "$ll" \
            --arg rateRaw "$rate_raw" \
            --argjson rateGbps "${gb_only:-0}" \
            --arg vendorId "$vendor" \
            --arg fabricClass "$fabric_class" \
            --argjson roce "$([ "$roce_flag" = true ] && echo true || echo false)" \
            '{device:$device, linkLayer:$linkLayer, rateRaw:$rateRaw, rateGbps:$rateGbps, pciVendorId:$vendorId, fabricClass:$fabricClass, roceV2:$roce}')")
    done
else
    print_detail "No NICs to classify"
fi

# Roll-up: which fabric classes are present and how many of each.
NIC_FABRIC_SUMMARY=""
if [[ ${#NIC_FABRIC_COUNTS[@]} -gt 0 ]]; then
    print_detail ""
    print_detail "Fabric class roll-up:"
    for class in "${!NIC_FABRIC_COUNTS[@]}"; do
        cnt="${NIC_FABRIC_COUNTS[$class]}"
        print_detail "  ${cnt} x ${class}"
        if [[ -z "$NIC_FABRIC_SUMMARY" ]]; then
            NIC_FABRIC_SUMMARY="${cnt} x ${class}"
        else
            NIC_FABRIC_SUMMARY="${NIC_FABRIC_SUMMARY}, ${cnt} x ${class}"
        fi
    done
fi

# Pick the highest-rate non-EFA InfiniBand or RoCE class as the likely
# compute fabric (EFA is its own thing). Useful for the JSON roll-up.
COMPUTE_FABRIC_CLASS="unknown"
COMPUTE_FABRIC_COUNT=0
COMPUTE_FABRIC_GBPS=0
for class in "${!NIC_FABRIC_COUNTS[@]}"; do
    cnt="${NIC_FABRIC_COUNTS[$class]}"
    gb=$(echo "$class" | grep -oE '[0-9]+' | head -1)
    [[ -z "$gb" ]] && gb=0
    if [[ "$gb" -gt "$COMPUTE_FABRIC_GBPS" ]]; then
        COMPUTE_FABRIC_GBPS="$gb"
        COMPUTE_FABRIC_CLASS="$class"
        COMPUTE_FABRIC_COUNT="$cnt"
    fi
done
if [[ "$COMPUTE_FABRIC_CLASS" != "unknown" ]]; then
    print_info "Compute fabric (highest-rate class): ${COMPUTE_FABRIC_COUNT} x ${COMPUTE_FABRIC_CLASS}"
fi

# AWS EFA standalone detection: surface even when no IB sysfs entries present.
if [[ "$WORKER_CHECK_OK" == "true" && -n "${WORKER_EFA_DEVICES:-}" ]]; then
    NIC_HAS_EFA="true"
    print_info "AWS EFA devices: ${WORKER_EFA_DEVICES}"
elif [[ "${WORKER_EFA_LIBFABRIC:-false}" == "true" ]]; then
    print_detail "libfabric efa provider available (EFA tooling installed)"
fi

# The worker ran and holds no IB, RoCE or EFA NIC: no RDMA compute fabric.
if [[ "$WORKER_CHECK_OK" == "true" && ${#HCA_DEVICES_LIST[@]} -eq 0 && "$NIC_HAS_EFA" == "false" ]]; then
    COMPUTE_FABRIC_CLASS="none"
fi

# Update RDMA_TYPE if EFA is the only fabric present.
if [[ "$NIC_HAS_EFA" == "true" && "$NIC_HAS_INFINIBAND" == "false" && "$NIC_HAS_ROCE" == "false" ]]; then
    RDMA_TYPE="efa"
fi

# Build NIC fabric JSON array (empty if no devices).
if [[ ${#NIC_FABRIC_JSON_ITEMS[@]} -gt 0 ]]; then
    NIC_FABRIC_JSON=$(printf '%s\n' "${NIC_FABRIC_JSON_ITEMS[@]}" | jq -s .)
else
    NIC_FABRIC_JSON="[]"
fi

print_section "RDMA / HCA Diagnostic Utilities"
NETUTILS_JSON_ENTRIES=()
add_netutil_status IBDEV2NETDEV ibdev2netdev
add_netutil_status IBV_DEVICES ibv_devices
add_netutil_status RDMA_LINK_SHOW rdmaLinkShow
add_netutil_status RDMA_DEV_SHOW rdmaDevShow
add_netutil_status IBSTAT ibstat
add_netutil_status IBSTATUS ibstatus
add_netutil_status LSPCI lspci
NETWORK_UTILITIES_JSON="{$(IFS=,; echo "${NETUTILS_JSON_ENTRIES[*]}")}"

# NCCL_IB_GID_INDEX value validation: RoCEv2 needs index 3 (Ethernet-typed GID).
# We already detect "is anything in /etc/nccl.conf" at line ~1457. Here we
# inspect the actual value and flag it against ROCE_MODE.
NCCL_GID_INDEX_VALUE="${WORKER_NCCL_GID_INDEX:-unset}"
if [[ "$ROCE_MODE" == "true" ]]; then
    if [[ "$NCCL_GID_INDEX_VALUE" == "3" ]]; then
        print_info "NCCL_IB_GID_INDEX=3 in /etc/nccl.conf (correct for RoCEv2)"
    elif [[ "$NCCL_GID_INDEX_VALUE" == "unset" || -z "$NCCL_GID_INDEX_VALUE" ]]; then
        print_error "NCCL_IB_GID_INDEX not set in /etc/nccl.conf (RoCEv2 needs =3)"
    else
        print_error "NCCL_IB_GID_INDEX=${NCCL_GID_INDEX_VALUE} - RoCEv2 expects 3"
    fi
elif [[ "$NCCL_GID_INDEX_VALUE" != "unset" && -n "$NCCL_GID_INDEX_VALUE" ]]; then
    print_detail "NCCL_IB_GID_INDEX=${NCCL_GID_INDEX_VALUE} (only meaningful for RoCEv2)"
fi

# IB Tenant Isolation - use worker check ibhosts data
print_section "IB Tenant Isolation"
ib_tenant_isolation_verdict
if [[ "$WORKER_CHECK_OK" == "true" ]]; then
    if [[ "${WORKER_IBHOSTS_COUNT:-0}" -gt 0 ]]; then
        print_info "ibhosts on compute node: ${WORKER_IBHOSTS_COUNT} hosts visible on fabric"
        print_detail "Verify ALL of these are your tenant's nodes (none should be external):"
        IFS='|' read -ra IBHOSTS_LINES <<< "$WORKER_IBHOSTS_SAMPLE"
        for line in "${IBHOSTS_LINES[@]}"; do
            [[ -n "$line" ]] && print_detail "  ${line}"
        done
    else
        print_warn "ibhosts returned 0 results on compute node (ibhosts not installed or fabric unreachable)"
    fi
else
    IBHOSTS_FULL=$(ibhosts 2>/dev/null || echo "")
    if [[ -n "$IBHOSTS_FULL" ]]; then
        IBHOSTS_COUNT=$(wc -l <<< "$IBHOSTS_FULL" | tr -d ' ')
        print_warn "ibhosts on HEAD NODE: ${IBHOSTS_COUNT} hosts (may be management fabric, not HPC)"
        head -5 <<< "$IBHOSTS_FULL" | while IFS= read -r line; do print_detail "  ${line}"; done
    else
        print_warn "ibhosts not available; cannot verify tenant isolation"
    fi
fi
case "$IB_TENANT_ISOLATION" in
    pass) print_info "IB tenant isolation: PKey partitioned (${IB_TENANT_ISOLATION_DETAIL})" ;;
    fail) print_error "IB tenant isolation: only the default PKey (${IB_TENANT_ISOLATION_DETAIL})" ;;
    not_applicable) print_detail "IB tenant isolation: ${IB_TENANT_ISOLATION_DETAIL}" ;;
    *) print_warn "IB tenant isolation: unverified (${IB_TENANT_ISOLATION_DETAIL})" ;;
esac

SAQUERY_OUT="${WORKER_SAQUERY_NODE_RECORDS:-0}"
case "${WORKER_SAQUERY_STATUS:-not-checked}" in
    pass)
        print_info "saquery on compute node: ${SAQUERY_OUT} node records visible via SM"
        print_detail "Verify this count matches your allocated nodes (no external tenants visible)"
        ;;
    timeout) print_warn "saquery timed out on compute node ${WORKER_HOSTNAME}" ;;
    fail) print_warn "saquery could not query the SM from compute node ${WORKER_HOSTNAME}" ;;
    *) print_detail "saquery was not available on the checked compute node" ;;
esac

# SMKey / SAKey / OpenSM check
print_section "Subnet Manager & SM Key"
IB_SM_KEY_CONFIGURED="${WORKER_IB_SM_KEY_CONFIGURED:-unknown}"
IB_SM_KEY_STATUS="${WORKER_IB_SM_KEY_STATUS:-unverified}"
IB_SM_KEY_CHECK_SCOPE="${WORKER_IB_SM_KEY_CHECK_SCOPE:-worker-unavailable}"
case "${WORKER_SMINFO_STATUS:-not-checked}" in
    pass)
        print_info "SM query from compute node succeeded (SM LID: ${WORKER_SM_LID:-unknown})"
        ;;
    timeout|fail)
        print_warn "SM query from the compute node did not succeed (status: ${WORKER_SMINFO_STATUS})"
        ;;
    *)
        print_detail "SM query was not available on the checked compute node (status: ${WORKER_SMINFO_STATUS:-not-checked})"
        ;;
esac
if [[ "$IB_SM_KEY_STATUS" == "configured" ]]; then
    print_info "OpenSM SM key: Non-zero on the local subnet manager"
elif [[ "$IB_SM_KEY_STATUS" == "unsecured" ]]; then
    print_warn "OpenSM SM key: Zero or unset on the local subnet manager"
else
    print_detail "OpenSM SM key: ${IB_SM_KEY_STATUS}; scope=${IB_SM_KEY_CHECK_SCOPE}"
fi

# SHARP check - from worker check. sharp_hello, the SHARP tree, and the AM-key
# config are compute/fabric-node properties; the login node may lack them.
print_section "SHARP"
SHARP_AVAILABLE="false"
SHARP_AM_KEY_CONFIGURED="false"

if [[ "$WORKER_CHECK_OK" == "true" ]]; then
    if [[ -n "${WORKER_SHARP_HELLO_PATH:-}" ]]; then
        SHARP_AVAILABLE="true"
        print_info "sharp_hello: Found at ${WORKER_SHARP_HELLO_PATH} (compute node ${WORKER_HOSTNAME})"
    elif [[ "${WORKER_SHARP_ENV:-false}" == "true" ]]; then
        SHARP_AVAILABLE="true"
        print_info "SHARP env vars set on compute node ${WORKER_HOSTNAME}"
    else
        print_warn "SHARP: Not detected on compute node ${WORKER_HOSTNAME} (sharp_hello not found, no SHARP env vars)"
        print_detail "SHARP enables in-network compute reductions - confirm with provider if available"
    fi
    if [[ "${WORKER_SHARP_AM_KEY_CONFIGURED:-false}" == "true" ]]; then
        SHARP_AM_KEY_CONFIGURED="true"
        print_info "SHARP AM Key: Configured (${WORKER_SHARP_CONF:-unknown})"
    elif [[ -n "${WORKER_SHARP_CONF:-}" ]]; then
        print_warn "SHARP AM Key: Not configured in ${WORKER_SHARP_CONF}"
    fi
else
    # No head-node fallback: SHARP tooling/config lives on compute/fabric nodes,
    # and a failed worker check aborts publishing anyway.
    print_warn "SHARP: skipped (worker check unavailable; not checking head node)"
fi

audit_ufm_secured_profile "$RDMA_TYPE"

# Topology configuration (enhanced for B300)
print_section "SLURM Topology"
TOPOLOGY_CONF=$(echo "$SLURM_CONFIG_FULL" | grep "TopologyPlugin" | awk '{print $3}')
if [[ -n "$TOPOLOGY_CONF" && "$TOPOLOGY_CONF" != "(null)" ]]; then
    print_info "TopologyPlugin: ${TOPOLOGY_CONF}"

    # topology/tree and topology/block are both optimized for B300 NVSwitch.
    # Slurm 25.05+ topology.yaml can define multiple topologies (tree and/or block)
    # selected per-partition; the active plugin still reports via TopologyPlugin.
    if [[ "$TOPOLOGY_CONF" == "topology/tree" ]]; then
        print_info "Topology plugin is tree - optimal for B300 NVSwitch topology"
    elif [[ "$TOPOLOGY_CONF" == "topology/block" ]]; then
        print_info "Topology plugin is block - optimal for B300 NVSwitch topology"
    elif [[ "$TOPOLOGY_CONF" == "topology/none" || "$TOPOLOGY_CONF" == "topology/linear" || "$TOPOLOGY_CONF" == "topology/flat" ]]; then
        print_warn "TopologyPlugin=${TOPOLOGY_CONF}: NCCL routing will not be optimized"
        print_detail "B300 nodes with NVSwitch require topology/tree or topology/block for correct routing"
        print_detail "Set TopologyPlugin=topology/tree (or topology/block) and configure topology.conf or topology.yaml"
    fi

    # Resolve candidate Slurm config directories. topology.{conf,yaml} must live in
    # the same directory as slurm.conf, so derive that dir first, then fall back to
    # the common locations used across distros / packaging.
    TOPO_SEARCH_DIRS=()
    if [[ -n "${SLURM_CONF_FILE:-}" && "$SLURM_CONF_FILE" != "/dev/null" && -f "$SLURM_CONF_FILE" ]]; then
        TOPO_SEARCH_DIRS+=("$(dirname "$SLURM_CONF_FILE")")
    fi
    if [[ -n "${SLURM_CONF:-}" && -f "${SLURM_CONF}" ]]; then
        TOPO_SEARCH_DIRS+=("$(dirname "${SLURM_CONF}")")
    fi
    TOPO_SEARCH_DIRS+=(/etc/slurm /etc/slurm-llnl /usr/local/etc/slurm /etc/slurm/conf)

    # Locate the active topology file. topology.yaml takes precedence over
    # topology.conf (per Slurm: if topology.yaml exists, topology.conf is ignored).
    TOPO_FILE=""
    TOPO_FILE_KIND=""
    _topo_seen_dirs=""
    for d in "${TOPO_SEARCH_DIRS[@]}"; do
        [[ -z "$d" ]] && continue
        case "$_topo_seen_dirs" in *"|$d|"*) continue ;; esac
        _topo_seen_dirs="${_topo_seen_dirs}|$d|"
        if [[ -f "$d/topology.yaml" ]]; then
            TOPO_FILE="$d/topology.yaml"; TOPO_FILE_KIND="yaml"; break
        elif [[ -f "$d/topology.conf" && -z "$TOPO_FILE" ]]; then
            TOPO_FILE="$d/topology.conf"; TOPO_FILE_KIND="conf"
            # keep scanning: a later dir may have topology.yaml (higher precedence)
        fi
    done

    # Prefer live data from scontrol; fall back to the located topology file.
    TOPO_OUTPUT=""
    TOPO_SOURCE=""
    if [[ "$SCONTROL_OK" == "true" ]] && _topo_live=$(scontrol show topo 2>/dev/null); then
        TOPO_OUTPUT="$_topo_live"
        TOPO_SOURCE="scontrol show topology"
    elif [[ -n "$TOPO_FILE" ]]; then
        TOPO_OUTPUT=$(cat "$TOPO_FILE" 2>/dev/null || echo "")
        TOPO_SOURCE="$TOPO_FILE"
    fi

    if [[ -n "$TOPO_FILE" ]]; then
        print_info "Topology definition file: ${TOPO_FILE} (${TOPO_FILE_KIND})"
    else
        print_warn "No topology.conf or topology.yaml found in: ${TOPO_SEARCH_DIRS[*]}"
    fi

    if [[ -n "$TOPO_OUTPUT" ]]; then
        [[ -n "$TOPO_SOURCE" ]] && print_detail "Topology source: ${TOPO_SOURCE}"
        # Count switches/blocks across topology.conf, scontrol, and topology.yaml.
        _topo_count() { local n; n=$(printf '%s\n' "$1" | grep -cE "$2"); printf '%s' "${n:-0}"; }
        TOPO_SWITCHES=$(_topo_count "$TOPO_OUTPUT" "SwitchName")
        TOPO_BLOCKS=$(_topo_count "$TOPO_OUTPUT" "BlockName")
        TOPO_YAML_SWITCHES=$(_topo_count "$TOPO_OUTPUT" "^[[:space:]]*-[[:space:]]+switch:")
        TOPO_YAML_BLOCKS=$(_topo_count "$TOPO_OUTPUT" "^[[:space:]]*-[[:space:]]+block:")
        TOPO_UNITS=$(( TOPO_SWITCHES + TOPO_BLOCKS + TOPO_YAML_SWITCHES + TOPO_YAML_BLOCKS ))
        print_info "Configured topology units (switches/blocks): ${TOPO_UNITS}"
        if [[ "$TOPO_UNITS" -lt 1 ]]; then
            print_warn "No switches or blocks in topology - a multi-node cluster should define at least 1 switch/block"
        fi

        # Show topology entries (conf SwitchName / BlockName lines + yaml topology:/switch:/block: list items)
        echo "$TOPO_OUTPUT" | grep -E "SwitchName|BlockName|^[[:space:]]*-[[:space:]]+topology:|^[[:space:]]*-[[:space:]]+switch:|^[[:space:]]*-[[:space:]]+block:" | while IFS= read -r tline; do
            print_detail "  ${tline}"
        done

        # Verify GPU nodes appear in topology (handles SLURM bracket range notation)
        if [[ -n "$GPU_PARTITION" && "$GPU_PARTITION" != "none" ]]; then
            # Expand all Nodes= entries from topology.conf into a flat list of node names
            # Handles patterns like: aic-gb3a-[310001-310025] or node[01-04],node05
            _expand_slurm_range() {
                local spec="$1"
                local prefix="" suffix="" range_part=""
                if [[ "$spec" =~ ^([^[]*)\[([0-9]+-[0-9]+)\](.*)$ ]]; then
                    prefix="${BASH_REMATCH[1]}"
                    range_part="${BASH_REMATCH[2]}"
                    suffix="${BASH_REMATCH[3]}"
                    local lo="${range_part%%-*}" hi="${range_part##*-}"
                    local width=${#lo}
                    for ((n=10#$lo; n<=10#$hi; n++)); do
                        printf '%s%0*d%s\n' "$prefix" "$width" "$n" "$suffix"
                    done
                else
                    echo "$spec"
                fi
            }

            # Build expanded node list from topology. Handles both:
            #   conf/scontrol:  Nodes=node[01-04],node05
            #   topology.yaml:  nodes: node[01-04]
            TOPO_EXPANDED=""
            while IFS= read -r tline; do
                # Extract the node spec after 'Nodes=' (conf) or 'nodes:' (yaml)
                node_specs=$(echo "$tline" | grep -oiP '(?<=Nodes=)\S+' || echo "")
                if [[ -z "$node_specs" ]]; then
                    node_specs=$(echo "$tline" | grep -oiP '(?<=nodes:)\s*\S+' | tr -d ' ' || echo "")
                fi
                [[ -z "$node_specs" ]] && continue
                IFS=',' read -ra specs <<< "$node_specs"
                for spec in "${specs[@]}"; do
                    TOPO_EXPANDED+=$'\n'"$(_expand_slurm_range "$spec")"
                done
            done <<< "$(echo "$TOPO_OUTPUT" | grep -iE 'Nodes=|nodes:')"

            GPU_NODES=$(sudo -n /usr/local/bin/snodes 2>/dev/null | grep "$GPU_PARTITION" | awk '{print $NF}' | tr ',' '\n' | sort -u || echo "")
            TOPO_MISSING=()
            while IFS= read -r gnode; do
                [[ -z "$gnode" ]] && continue
                # Check literal match OR presence in the expanded topology node list
                if ! echo "$TOPO_OUTPUT" | grep -qF "$gnode" && \
                   ! echo "$TOPO_EXPANDED" | grep -qxF "$gnode"; then
                    TOPO_MISSING+=("$gnode")
                fi
            done <<< "$GPU_NODES"
            if [[ ${#TOPO_MISSING[@]} -gt 0 ]]; then
                print_warn "GPU nodes not in topology: ${TOPO_MISSING[*]}"
            else
                [[ -n "$GPU_NODES" ]] && print_info "All GPU partition nodes appear in topology"
            fi
        fi
    fi  # end TOPO_OUTPUT
else
    print_warn "TopologyPlugin: Not configured (NCCL routing will not be optimized)"
    print_detail "B300 with NVSwitch: set TopologyPlugin=topology/tree (or topology/block) and define topology.conf or topology.yaml"
    print_detail "Verify the live topology with: scontrol show topology"
fi

# SECTION 8: Storage & Filesystem (Head Node Drive Config)
print_header "8. STORAGE & FILESYSTEM"

print_section "Boot Drive (head node)"
HEAD_BOOT_DEV=""
HEAD_BOOT_FSTYPE=""
HEAD_BOOT_SIZE=""

_root_df=$(df -PTh / 2>/dev/null | tail -1)
read -r _df_dev _df_fstype _df_size _ <<< "$_root_df"
if command -v findmnt &>/dev/null; then
    HEAD_BOOT_DEV=$(findmnt -n -o SOURCE / 2>/dev/null || echo "unknown")
    HEAD_BOOT_FSTYPE=$(findmnt -n -o FSTYPE / 2>/dev/null || echo "unknown")
else
    HEAD_BOOT_DEV="$_df_dev"
    HEAD_BOOT_FSTYPE="$_df_fstype"
fi
HEAD_BOOT_SIZE="$_df_size"
HEAD_BOOT_DEV="${HEAD_BOOT_DEV:-unknown}"
HEAD_BOOT_FSTYPE="${HEAD_BOOT_FSTYPE:-unknown}"
HEAD_BOOT_SIZE="${HEAD_BOOT_SIZE:-unknown}"
print_info "Device: ${HEAD_BOOT_DEV}"
print_info "Filesystem: ${HEAD_BOOT_FSTYPE}"
print_info "Size: ${HEAD_BOOT_SIZE}"

print_section "Block Devices (head node)"
HEAD_BLKDEV_JSON="["
HEAD_BLKDEV_FIRST="true"
HEAD_NVME_COUNT=0
HEAD_NVME_TOTAL_GB=0
HEAD_NVME_DEVS_JSON="["
HEAD_NVME_FIRST="true"

if command -v lsblk &>/dev/null; then
    while IFS= read -r line; do
        [[ -z "$line" ]] && continue
        NAME="" TYPE="" SIZE="" MOUNTPOINT="" FSTYPE="" TRAN=""
        eval "$line" 2>/dev/null || continue
        [[ -z "$NAME" ]] && continue

        transport="${TRAN}"
        [[ -z "$transport" ]] && case "$NAME" in nvme*) transport="nvme";; sd*) transport="sata";; vd*) transport="virtio";; *) transport="unknown";; esac
        classification="other"
        case "$NAME" in nvme*) classification="local-nvme";; sd*) classification="local-sata";; vd*|xvd*) classification="virtual-disk";; esac
        [[ "$MOUNTPOINT" == "/" || "$MOUNTPOINT" == "/boot" || "$MOUNTPOINT" == "/boot/efi" ]] && classification="boot"
        size_human=""
        if command -v numfmt &>/dev/null && [[ -n "$SIZE" && "$SIZE" != "0" ]]; then
            size_human=$(numfmt --to=iec --suffix=B "$SIZE" 2>/dev/null || echo "$SIZE")
        else
            size_human="${SIZE}"
        fi

        print_info "${NAME}: ${TYPE}, ${size_human}, ${transport}, ${classification}"
        [[ -n "$MOUNTPOINT" ]] && print_detail "Mounted at: ${MOUNTPOINT} (${FSTYPE})"

        [[ "$HEAD_BLKDEV_FIRST" == "true" ]] && HEAD_BLKDEV_FIRST="false" || HEAD_BLKDEV_JSON+=","
        HEAD_BLKDEV_JSON+="{\"name\":\"${NAME}\",\"type\":\"${TYPE}\",\"size\":\"${size_human}\",\"sizeBytes\":${SIZE:-0},\"transport\":\"${transport}\",\"mountpoint\":\"${MOUNTPOINT}\",\"fstype\":\"${FSTYPE}\",\"classification\":\"${classification}\"}"

        if [[ "$NAME" == nvme* ]]; then
            HEAD_NVME_COUNT=$(( HEAD_NVME_COUNT + 1 ))
            HEAD_NVME_TOTAL_GB=$(( HEAD_NVME_TOTAL_GB + ${SIZE:-0} / 1073741824 ))
            [[ "$HEAD_NVME_FIRST" == "true" ]] && HEAD_NVME_FIRST="false" || HEAD_NVME_DEVS_JSON+=","
            HEAD_NVME_DEVS_JSON+="\"${NAME}\""
        fi
    done < <(lsblk -d -b -o NAME,TYPE,SIZE,MOUNTPOINT,FSTYPE,TRAN -P -n 2>/dev/null)
else
    print_warn "lsblk not available on head node"
fi
HEAD_BLKDEV_JSON+="]"
HEAD_NVME_DEVS_JSON+="]"

print_section "NVMe Drives (head node)"
if [[ $HEAD_NVME_COUNT -gt 0 ]]; then
    print_info "${HEAD_NVME_COUNT} NVMe device(s), ${HEAD_NVME_TOTAL_GB} GB total"
else
    print_info "No NVMe devices on head node"
fi

print_section "Shared Filesystems (head node)"
SHARED_FS=()
HEAD_SHARED_MOUNTS_JSON="["
HEAD_SMNT_FIRST="true"

if command -v findmnt &>/dev/null; then
    while read -r target source fstype opts; do
        [[ -z "$target" ]] && continue
        SHARED_FS+=("${target}:${fstype}")
        read -r _ df_size df_used df_avail _ < <(df -Ph "$target" 2>/dev/null | tail -1)
        print_info "${target}: ${fstype} (${df_size})"
        print_detail "Source: ${source}"
        [[ "$HEAD_SMNT_FIRST" == "true" ]] && HEAD_SMNT_FIRST="false" || HEAD_SHARED_MOUNTS_JSON+=","
        HEAD_SHARED_MOUNTS_JSON+="{\"mountpoint\":\"${target}\",\"fstype\":\"${fstype}\",\"source\":\"${source}\",\"size\":\"${df_size}\",\"used\":\"${df_used}\",\"available\":\"${df_avail}\",\"options\":\"${opts}\"}"
    done < <(findmnt -t nfs,nfs4,lustre,gpfs,ceph,glusterfs,fuse.weka,fuse.lustre,fuse.ceph,fuse.beegfs,beegfs,wekafs,panfs \
        -n -o TARGET,SOURCE,FSTYPE,OPTIONS 2>/dev/null || true)
fi

declare -A HEAD_SEEN_MOUNTS=()
for entry in "${SHARED_FS[@]}"; do
    mnt="${entry%%:*}"
    HEAD_SEEN_MOUNTS["$mnt"]=1
done

for mnt in /home /scratch /data /shared /work /projects /lustre /gpfs /weka /beegfs; do
    [[ -n "${HEAD_SEEN_MOUNTS[$mnt]:-}" ]] && continue
    if [[ -d "$mnt" ]] && mountpoint -q "$mnt" 2>/dev/null; then
        read -r source_dev fstype df_size df_used df_avail _ < <(df -PTh "$mnt" 2>/dev/null | tail -1)
        case "$fstype" in
            nfs|nfs4|lustre|gpfs|wekafs|cephfs|glusterfs|beegfs|panfs|fuse.weka|fuse.lustre|fuse.ceph)
                opts=""
                command -v findmnt &>/dev/null && opts=$(findmnt -n -o OPTIONS "$mnt" 2>/dev/null || echo "")
                print_info "${mnt}: ${fstype} (${df_size})"
                SHARED_FS+=("${mnt}:${fstype}")
                [[ "$HEAD_SMNT_FIRST" == "true" ]] && HEAD_SMNT_FIRST="false" || HEAD_SHARED_MOUNTS_JSON+=","
                HEAD_SHARED_MOUNTS_JSON+="{\"mountpoint\":\"${mnt}\",\"fstype\":\"${fstype}\",\"source\":\"${source_dev}\",\"size\":\"${df_size}\",\"used\":\"${df_used}\",\"available\":\"${df_avail}\",\"options\":\"${opts}\"}"
                ;;
        esac
    fi
done
HEAD_SHARED_MOUNTS_JSON+="]"

if [[ ${#SHARED_FS[@]} -eq 0 ]]; then
    print_warn "No shared filesystems detected at common mount points"
fi

print_section "Worker Mount Namespace"
if [[ "$WORKER_MOUNTS_JSON" != "null" ]]; then
    print_info "Captured $(jq '.filesystems | length' <<< "$WORKER_MOUNTS_JSON") worker mounts"
    jq -r '.filesystems[] | "\(.source) -> \(.target) (\(.fstype); \(.options))"' \
        <<< "$WORKER_MOUNTS_JSON" | while IFS= read -r mount; do
            print_detail "$mount"
        done
else
    print_warn "Worker mount namespace was not captured"
fi

print_section "Home Directory"
HOME_DIR="$HOME"
if [[ -d "$HOME_DIR" ]]; then
    HOME_FS_TYPE=$(df -T "$HOME_DIR" 2>/dev/null | tail -1 | awk '{print $2}')
    HOME_QUOTA=$(quota -s 2>/dev/null | tail -1 | awk '{print $2}' || echo "unknown")
    print_info "Home: ${HOME_DIR}"
    print_info "Filesystem: ${HOME_FS_TYPE}"
    [[ "$HOME_QUOTA" != "unknown" ]] && print_info "Quota: ${HOME_QUOTA}"
else
    print_warn "Home directory not accessible"
fi

# SECTION 9: Health Checks & Monitoring
print_header "9. HEALTH CHECKS & MONITORING"

# SLURM Health Check
print_section "SLURM Health Check"
HEALTH_CHECK_PROGRAM=$(echo "$SLURM_CONFIG_FULL" | grep "HealthCheckProgram" | awk '{print $3}')
HEALTH_CHECK_INTERVAL=$(echo "$SLURM_CONFIG_FULL" | grep "HealthCheckInterval" | awk '{print $3}')
HEALTH_CHECK_CONFIGURED="false"

if [[ -n "$HEALTH_CHECK_PROGRAM" && "$HEALTH_CHECK_PROGRAM" != "(null)" ]]; then
    print_info "HealthCheckProgram: ${HEALTH_CHECK_PROGRAM}"
    print_info "HealthCheckInterval: ${HEALTH_CHECK_INTERVAL:-not set}"
    HEALTH_CHECK_CONFIGURED="true"
else
    print_warn "HealthCheckProgram: Not configured"
    HEALTH_CHECK_CONFIGURED="false"
fi

# DCGM Integration with SLURM
# DCGM runs on compute nodes (alongside GPUs), not the head node.
# Primary source: worker check. Head node is fallback for dcgmi binary check only.
print_section "DCGM (compute node)"
DCGM_INSTALLED="false"
DCGM_SLURM="false"
DCGM_HEALTH_WATCHES_ENABLED="false"
DCGM_DIAG_R1="${WORKER_DCGM_DIAG_R1:-untested}"
DCGM_DIAG_R2="${WORKER_DCGM_DIAG_R2:-untested}"

DCGM_EVIDENCE="none"
K8S_NVSENTINEL="unknown"
if [[ "$WORKER_CHECK_OK" == "true" ]]; then
    # On Slurm on Kubernetes, DCGM and NVSentinel run in pods beside slurmd.
    slurm_k8s_worker_dcgm "$WORKER_HOSTNAME"
    if [[ "$WORKER_DCGM_VERSION" != "not-found" && -n "$WORKER_DCGM_VERSION" ]]; then
        DCGM_INSTALLED="true"
        DCGM_EVIDENCE="dcgmi on ${WORKER_HOSTNAME}"
        print_info "dcgmi: Available on compute node ${WORKER_HOSTNAME}"
        print_detail "Version: ${WORKER_DCGM_VERSION}"
    elif [[ -n "$K8S_DCGM_POD" ]]; then
        DCGM_INSTALLED="true"
        DCGM_EVIDENCE="Kubernetes pod ${K8S_DCGM_POD}"
        print_info "DCGM: Runs in Kubernetes pod ${K8S_DCGM_POD} on the node of ${WORKER_HOSTNAME}"
        if [[ "${CLUSTERMAX_AUDIT_SCOPE:-full}" == "security" ]]; then
            WORKER_DCGM_HEALTH_QUERY="skipped" DCGM_DIAG_R1="skipped" DCGM_DIAG_R2="skipped"
        elif [[ "$K8S_DCGM_EXEC" == "true" ]]; then
            # host-check.sh owns the watch parser; run it through kubectl exec.
            eval "$(sed -n '/^dcgm_watch_state() {/,/^}/p' "$WORKLOAD_DIR/host-check.sh")"
            K8S_DCGMI_TIMEOUT=30 dcgm_watch_state k8s_dcgmi
            WORKER_DCGM_HEALTH_QUERY="$DCGM_WATCH_QUERY" WORKER_DCGM_HEALTH_GROUPS="$DCGM_WATCH_GROUPS"
            WORKER_DCGM_HEALTH_GPUS="$DCGM_WATCH_GPUS"
            [[ "$DCGM_WATCH_QUERY" == active-watches ]] && WORKER_DCGM_HEALTH_OK="true"
            k8s_dcgmi diag -r 1 >/dev/null 2>&1
            case $? in 0) DCGM_DIAG_R1="pass" ;; 124) DCGM_DIAG_R1="timeout" ;; *) DCGM_DIAG_R1="fail" ;; esac
            DCGM_DIAG_R2="skipped"
        else
            # A distroless exporter has no dcgmi, so watches and diag are unread.
            WORKER_DCGM_HEALTH_QUERY="unknown" DCGM_DIAG_R1="unknown" DCGM_DIAG_R2="unknown"
            print_detail "dcgmi cannot run in ${K8S_DCGM_POD}; health watches and diag are unknown"
        fi
    else
        print_error "DCGM: dcgmi not found on compute node ${WORKER_HOSTNAME}"
        print_detail "Install: sudo apt install datacenter-gpu-manager"
        print_detail "Kubernetes: ${K8S_DCGM_REASON:-no Running DCGM pod on the node of ${WORKER_HOSTNAME}}"
    fi

    if [[ "$WORKER_DCGM_ACTIVE" == "true" ]]; then
        print_info "DCGM service: Active on compute node (dcgm systemd or nv-hostengine running)"
        DCGM_INSTALLED="true"
    elif [[ -z "$K8S_DCGM_POD" ]]; then
        [[ "$DCGM_INSTALLED" == "true" ]] && print_warn "DCGM binary found but service NOT active on compute node" \
            || print_error "DCGM service: Not running on compute node"
        print_detail "Start with: sudo systemctl enable --now dcgm"
    fi

    if [[ "$WORKER_DCGM_HEALTH_OK" == "true" ]]; then
        DCGM_HEALTH_WATCHES_ENABLED="true"
        print_info "DCGM health watches: Active on compute node (groups ${WORKER_DCGM_HEALTH_GROUPS:-?} cover ${WORKER_DCGM_HEALTH_GPUS:-all} GPUs)"
    elif [[ "${WORKER_DCGM_HEALTH_QUERY:-}" == "unknown" || "${WORKER_DCGM_HEALTH_QUERY:-}" == "skipped" ]]; then
        DCGM_HEALTH_WATCHES_ENABLED="null"
    elif [[ "${WORKER_DCGM_HEALTH_QUERY:-}" == "failed" ]]; then
        print_warn "DCGM health watches: Could not read watch status on compute node (dcgmi group -l or health -f failed)"
        print_detail "Check the DCGM host engine and GPU groups: dcgmi group -l && dcgmi health -g <group> -f"
    else
        print_warn "DCGM health watches: Not enabled on every GPU (watched GPUs ${WORKER_DCGM_HEALTH_GPUS:-0/?}, groups ${WORKER_DCGM_HEALTH_GROUPS:-none})"
        print_detail "Enable watches on a group holding every GPU: dcgmi health -g <group> -s <flags> (see dcgmi health --help)"
    fi
    case "$DCGM_DIAG_R1" in
        pass) print_info "DCGM diag -r 1: PASS" ;;
        timeout) print_warn "DCGM diag -r 1: TIMED OUT" ;;
        fail) print_error "DCGM diag -r 1: FAILED" ;;
        *) print_warn "DCGM diag -r 1: ${DCGM_DIAG_R1}" ;;
    esac
    case "$DCGM_DIAG_R2" in
        pass) print_info "DCGM diag -r 2: PASS" ;;
        timeout) print_warn "DCGM diag -r 2: TIMED OUT" ;;
        fail) print_error "DCGM diag -r 2: FAILED" ;;
        skipped) print_detail "DCGM diag -r 2: skipped (set AUDIT_DCGM_DIAG_R2=true to run)" ;;
        *) print_warn "DCGM diag -r 2: ${DCGM_DIAG_R2}" ;;
    esac
else
    # Head-node fallback - DCGM typically not on head node, but check anyway
    print_warn "Worker check unavailable - checking dcgmi on HEAD NODE (likely not meaningful)"
    if command -v dcgmi &>/dev/null; then
        DCGM_INSTALLED="true"
        print_warn "dcgmi found on head node - confirm it is also running on compute nodes"
        DCGM_SERVICE_ACTIVE=$(systemctl is-active dcgm 2>/dev/null || echo "")
        NV_HOSTENGINE_RUNNING=$(pgrep nv-hostengine &>/dev/null && echo "true" || echo "false")
        [[ "$DCGM_SERVICE_ACTIVE" == "active" || "$NV_HOSTENGINE_RUNNING" == "true" ]] \
            && print_info "DCGM service: Active on head node" \
            || print_warn "DCGM service: Not active on head node"
    else
        print_warn "DCGM: dcgmi not found on head node"
    fi
fi

# GPU health failures must drain the Slurm node: a DCGM HealthCheckProgram, or
# NVSentinel on Slurm on Kubernetes.
DCGM_SLURM_EVIDENCE="none"
if [[ "$HEALTH_CHECK_CONFIGURED" == "true" ]] && echo "$HEALTH_CHECK_PROGRAM" | grep -qi "dcgm"; then
    DCGM_SLURM="true"
    DCGM_SLURM_EVIDENCE="HealthCheckProgram ${HEALTH_CHECK_PROGRAM}"
    print_info "DCGM integrated with SLURM HealthCheckProgram: ${HEALTH_CHECK_PROGRAM}"
elif [[ "$HEALTH_CHECK_CONFIGURED" == "true" && "${WORKER_HEALTH_PROGRAM_DCGM:-false}" == "true" ]]; then
    DCGM_SLURM="true"
    DCGM_SLURM_EVIDENCE="HealthCheckProgram plugin ${WORKER_HEALTH_PROGRAM_DCGM_EVIDENCE}"
    print_info "DCGM integrated with SLURM HealthCheckProgram plugin: ${WORKER_HEALTH_PROGRAM_DCGM_EVIDENCE}"
elif [[ "$K8S_NVSENTINEL" == "true" ]]; then
    DCGM_SLURM="true"
    DCGM_SLURM_EVIDENCE="NVSentinel"
    print_info "DCGM health drains the node through NVSentinel (gpu-health-monitor on the worker node, fault-quarantine live)"
elif [[ "$HEALTH_CHECK_CONFIGURED" == "true" ]]; then
    print_warn "HealthCheckProgram is set but is NOT dcgm-based: ${HEALTH_CHECK_PROGRAM}"
    print_detail "For GPU health: set HealthCheckProgram=/usr/bin/dcgm-health-check in slurm.conf"
    print_detail "On Slurm on Kubernetes, NVSentinel with fault-quarantine also meets this check"
else
    print_error "HealthCheckProgram not set - DCGM health checks not integrated with SLURM"
    print_detail "Unhealthy GPUs will NOT be automatically drained from the cluster"
    print_detail "Set in slurm.conf: HealthCheckProgram=/usr/bin/dcgm-health-check"
    print_detail "              and: HealthCheckInterval=30"
    print_detail "On Slurm on Kubernetes, NVSentinel with fault-quarantine also meets this check"
fi

# Prolog/Epilog
print_section "Prolog/Epilog"
PROLOG=$(echo "$SLURM_CONFIG_FULL" | awk '$1 ~ /^Prolog(\[[0-9]+\])?$/ {print $3; exit}')
EPILOG=$(echo "$SLURM_CONFIG_FULL" | awk '$1 ~ /^Epilog(\[[0-9]+\])?$/ {print $3; exit}')
TASK_PROLOG=$(echo "$SLURM_CONFIG_FULL" | grep "TaskProlog" | awk '{print $3}')

[[ -n "$PROLOG" && "$PROLOG" != "(null)" ]] && print_info "Prolog: ${PROLOG}" || print_detail "Prolog: Not configured"
[[ -n "$EPILOG" && "$EPILOG" != "(null)" ]] && print_info "Epilog: ${EPILOG}" || print_detail "Epilog: Not configured"
[[ -n "$TASK_PROLOG" && "$TASK_PROLOG" != "(null)" ]] && print_info "TaskProlog: ${TASK_PROLOG}"

# Measure prolog runtime via a GPU-constrained `srun ... true` (target: <30s).
PROLOG_RUNTIME_SEC="unmeasured"
PROLOG_FAST="unknown"
if [[ -n "$GPU_PARTITION" && "$WORKER_CHECK_OK" == "true" ]]; then
    print_section "Prolog Runtime"
    PROLOG_GRES_COUNT="$DEFAULT_GPUS_PER_NODE"
    if [[ "$GPUS_PER_NODE" -gt 0 ]]; then
        PROLOG_GRES_COUNT="$GPUS_PER_NODE"
    fi
    print_detail "Timing GPU-node prolog with --gres=gpu:${PROLOG_GRES_COUNT}"
    # The task echoes the job start time so queue wait is not counted as prolog.
    PROLOG_CMD=(bash -c 'echo "${SLURM_JOB_START_TIME:-}"')
    prolog_exclude_queue_wait() {
        local start="${PROLOG_START##*$'\n'}"
        if [[ ${#AUDIT_SRUN_FLAGS[@]} -eq 0 && "$start" =~ ^[0-9]+$ ]] \
            && (( start >= PROLOG_T0 && start <= PROLOG_T1 )); then
            PROLOG_T0="$start"
        fi
    }
    PROLOG_CHECK_ERR=$(mktemp)
    PROLOG_T0=$(date +%s)
    if PROLOG_START=$(srun "${AUDIT_SRUN_FLAGS[@]}" "${GPU_SRUN_SCOPE_ARGS[@]}" \
        -N1 --gres="gpu:${PROLOG_GRES_COUNT}" --time=1:00 "${PROLOG_CMD[@]}" 2>"$PROLOG_CHECK_ERR"); then
        PROLOG_T1=$(date +%s)
        prolog_exclude_queue_wait
        PROLOG_RUNTIME_SEC=$((PROLOG_T1 - PROLOG_T0))
        if (( PROLOG_RUNTIME_SEC < 30 )); then
            PROLOG_FAST="true"
            print_info "Prolog runtime: ${PROLOG_RUNTIME_SEC}s (under 30s threshold)"
        else
            PROLOG_FAST="false"
            print_warn "Prolog runtime: ${PROLOG_RUNTIME_SEC}s (over 30s threshold - prolog/epilog scripts are heavy)"
        fi
    else
        # Keep the fallback GPU-constrained so a mixed partition cannot place
        # the timing check on a CPU-only node.
        PROLOG_T0=$(date +%s)
        if PROLOG_START=$(srun "${AUDIT_SRUN_FLAGS[@]}" "${GPU_SRUN_SCOPE_ARGS[@]}" \
            -N1 --gres=gpu:1 --time=1:00 "${PROLOG_CMD[@]}" 2>"$PROLOG_CHECK_ERR"); then
            PROLOG_T1=$(date +%s)
            prolog_exclude_queue_wait
            PROLOG_RUNTIME_SEC=$((PROLOG_T1 - PROLOG_T0))
            if (( PROLOG_RUNTIME_SEC < 30 )); then
                PROLOG_FAST="true"
                print_warn "Prolog runtime (1-GPU fallback): ${PROLOG_RUNTIME_SEC}s (under 30s; full-node request failed)"
            else
                PROLOG_FAST="false"
                print_warn "Prolog runtime (1-GPU fallback): ${PROLOG_RUNTIME_SEC}s (over 30s)"
            fi
        else
            PROLOG_CHECK_ERR_TEXT=""
            if [[ -s "$PROLOG_CHECK_ERR" ]]; then
                PROLOG_CHECK_ERR_TEXT=$(tr '\r\n' '  ' < "$PROLOG_CHECK_ERR" | sed 's/[[:space:]][[:space:]]*/ /g; s/^ //; s/ $//' | cut -c1-500)
            fi
            print_warn "Prolog timing: srun check failed"
            [[ -n "$PROLOG_CHECK_ERR_TEXT" ]] && print_detail "srun stderr: ${PROLOG_CHECK_ERR_TEXT}"
        fi
    fi
    rm -f "$PROLOG_CHECK_ERR"
fi

# NHC (Node Health Check) — supplemental health checks beyond DCGM.
# https://github.com/mej/nhc
print_section "Node Health Check (NHC)"
NHC_INSTALLED="false"
NHC_PATH=""
NHC_CONF_LINES="0"
NHC_CHECK_SCOPE="unverified"
if [[ "$WORKER_CHECK_OK" == "true" ]]; then
    NHC_INSTALLED="$WORKER_NHC_INSTALLED"
    NHC_PATH="$WORKER_NHC_PATH"
    NHC_CONF_LINES="${WORKER_NHC_CONF_CHECKS:-0}"
    NHC_CHECK_SCOPE="worker"
    if [[ "$NHC_INSTALLED" == "true" ]]; then
        print_info "nhc binary: ${NHC_PATH} (compute node ${WORKER_HOSTNAME})"
    else
        print_detail "nhc not installed on compute node ${WORKER_HOSTNAME} (https://github.com/mej/nhc)"
    fi
elif command -v nhc &>/dev/null; then
    NHC_INSTALLED="true"
    NHC_PATH=$(which nhc)
    NHC_CHECK_SCOPE="head-fallback"
    print_info "nhc binary: ${NHC_PATH} (head-node fallback; compute node unverified)"
elif [[ -x /usr/sbin/nhc || -x /usr/local/sbin/nhc ]]; then
    NHC_INSTALLED="true"
    NHC_PATH=$(ls /usr/sbin/nhc /usr/local/sbin/nhc 2>/dev/null | head -1)
    NHC_CHECK_SCOPE="head-fallback"
    print_info "nhc binary: ${NHC_PATH} (head-node fallback; compute node unverified)"
else
    print_detail "nhc unverified because the compute-node check did not run"
fi
if [[ "$NHC_CHECK_SCOPE" == "worker" ]]; then
    [[ "$NHC_CONF_LINES" -gt 0 ]] && print_info "/etc/nhc/nhc.conf: ${NHC_CONF_LINES} active checks (compute node ${WORKER_HOSTNAME})"
elif [[ -f /etc/nhc/nhc.conf ]]; then
    NHC_CONF_LINES=$(grep -cv -E '^\s*(#|$)' /etc/nhc/nhc.conf 2>/dev/null || true)
    NHC_CONF_LINES="${NHC_CONF_LINES:-0}"
    [[ "$NHC_CONF_LINES" -gt 0 ]] && print_info "/etc/nhc/nhc.conf: ${NHC_CONF_LINES} active checks (head-node fallback)"
fi

# Monitoring stack detection: backend absence stays unknown. Exporter absence
# requires a successful worker-host socket scan.
print_section "Monitoring Stack"
PROMETHEUS_DETECTED="unknown"
DCGM_EXPORTER_DETECTED="unknown"
NODE_EXPORTER_DETECTED="unknown"
GRAFANA_DETECTED="unknown"
GRAFANA_HEAD_NODE_DETECTED="false"
GRAFANA_WORKER_NODE_DETECTED="unknown"
MONITORING_EXPORTER_CHECK_SCOPE="unknown"
SLURM_EXPORTER_DETECTED="false"
# Endpoint and platform evidence. A boolean says a backend exists; the security
# audit's observability-isolation check needs the address to check it, and the
# product name to report what answered. Both stay in audit.values.json.
MONITORING_ENDPOINTS=""
MONITORING_PLATFORMS=""

# ss is faster + sandbox-safe than netstat
if command -v ss &>/dev/null; then
    LISTENING=$(ss -tlnp 2>/dev/null | awk 'NR>1 {print $4}')
else
    LISTENING=$(netstat -tlnp 2>/dev/null | awk 'NR>2 {print $4}')
fi
echo "$LISTENING" | grep -qE ':9090(\s|$)'  && PROMETHEUS_DETECTED="true"
echo "$LISTENING" | grep -qE ':3000(\s|$)'  && GRAFANA_DETECTED="true"
echo "$LISTENING" | grep -qE ':8080(\s|$)'  && SLURM_EXPORTER_DETECTED="maybe"

if systemctl is-active prometheus &>/dev/null; then PROMETHEUS_DETECTED="true"; fi
if systemctl is-active grafana-server &>/dev/null; then GRAFANA_DETECTED="true"; fi
# Containerized and tarball Grafana installs can run without a systemd unit,
# and unprivileged `ss -p` may hide process details. The executable comm name
# remains visible through procfs.
if pgrep -x grafana &>/dev/null || pgrep -x grafana-server &>/dev/null; then GRAFANA_DETECTED="true"; fi
[[ "$GRAFANA_DETECTED" == "true" ]] && GRAFANA_HEAD_NODE_DETECTED="true"

if [[ "$WORKER_CHECK_OK" == "true" && "$WORKER_MONITORING_CHECK_OK" == "true" ]]; then
    case "${WORKER_CONTAINER_RUNTIME_SCOPE:-unknown}" in
        host) MONITORING_EXPORTER_CHECK_SCOPE="worker-host" ;;
        nested-container) MONITORING_EXPORTER_CHECK_SCOPE="worker-container" ;;
        *) MONITORING_EXPORTER_CHECK_SCOPE="worker-unknown" ;;
    esac
fi

[[ "$WORKER_DCGM_EXPORTER_DETECTED" == "true" ]] && DCGM_EXPORTER_DETECTED="true"
[[ "$WORKER_NODE_EXPORTER_DETECTED" == "true" ]] && NODE_EXPORTER_DETECTED="true"
[[ "$WORKER_GRAFANA_DETECTED" == "true" ]] && GRAFANA_WORKER_NODE_DETECTED="true"
if [[ "$MONITORING_EXPORTER_CHECK_SCOPE" == "worker-host" ]]; then
    DCGM_EXPORTER_DETECTED="$WORKER_DCGM_EXPORTER_DETECTED"
    NODE_EXPORTER_DETECTED="$WORKER_NODE_EXPORTER_DETECTED"
    GRAFANA_WORKER_NODE_DETECTED="$WORKER_GRAFANA_DETECTED"
fi
[[ "$GRAFANA_WORKER_NODE_DETECTED" == "true" ]] && GRAFANA_DETECTED="true"

# Record every metrics/dashboard query endpoint that listens here, plus the
# product behind it. Exporter ports are platform evidence only: an exporter
# serves its own host's metrics and answers no tenancy question.
collect_monitoring_evidence "${LISTENING}"$'\n'"$(worker_monitoring_addresses "${WORKER_MONITORING_LISTENING:-}" "${WORKER_HOSTNAME:-}")"

# On Slurm on Kubernetes, query the GPU Operator dcgm-exporter Service (after worker
# scope resolution so a host socket scan does not overwrite positive service evidence).
DCGM_EXPORTER_EVIDENCE="on compute node ${WORKER_HOSTNAME}"
if [[ "$DCGM_EXPORTER_DETECTED" != "true" ]] && command -v curl &>/dev/null; then
    DCGM_EXPORTER_URL="${CLUSTERMAX_DCGM_EXPORTER_URL:-}"
    if [[ -z "$DCGM_EXPORTER_URL" ]] \
        && grep -qE '^search[[:space:]].*\.svc\.' "${CLUSTERMAX_RESOLV_CONF:-/etc/resolv.conf}" 2>/dev/null; then
        DCGM_EXPORTER_URL="http://nvidia-dcgm-exporter.gpu-operator.svc:9400/metrics"
    fi
    if [[ -n "$DCGM_EXPORTER_URL" ]] \
        && DCGM_EXPORTER_METRICS=$(curl -fsS --max-time 5 "$DCGM_EXPORTER_URL" 2>/dev/null) \
        && grep -q '^DCGM_FI_' <<<"$DCGM_EXPORTER_METRICS"; then
        DCGM_EXPORTER_DETECTED="true"
        DCGM_EXPORTER_EVIDENCE="via DCGM metrics at $DCGM_EXPORTER_URL"
        if [[ "$MONITORING_PLATFORMS" != *'"dcgm-exporter"'* ]]; then
            MONITORING_PLATFORMS="${MONITORING_PLATFORMS:+${MONITORING_PLATFORMS},}\"dcgm-exporter\""
        fi
    fi
fi

# Report exactly one status for each monitoring component.
if [[ "$PROMETHEUS_DETECTED" == "true" ]]; then
    print_info "Prometheus: detected in a tenant-visible node environment"
else
    print_detail "Prometheus: not visible from tenant nodes; provider verification required"
fi
case "$DCGM_EXPORTER_DETECTED" in
    true) print_info "dcgm-exporter: detected ${DCGM_EXPORTER_EVIDENCE}" ;;
    false) print_detail "dcgm-exporter: not detected on compute node ${WORKER_HOSTNAME}" ;;
    *) print_detail "dcgm-exporter: worker deployment unverified from this tenant scope" ;;
esac
case "$NODE_EXPORTER_DETECTED" in
    true) print_info "node-exporter: detected on compute node ${WORKER_HOSTNAME}" ;;
    false) print_detail "node-exporter: not detected on compute node ${WORKER_HOSTNAME}" ;;
    *) print_detail "node-exporter: worker deployment unverified from this tenant scope" ;;
esac
if [[ "$GRAFANA_DETECTED" == "true" ]]; then
    print_info "Grafana: detected in a tenant-visible node environment"
else
    print_detail "Grafana: not visible from tenant nodes; provider verification required"
fi
print_detail "Grafana placement: head=${GRAFANA_HEAD_NODE_DETECTED}, worker=${GRAFANA_WORKER_NODE_DETECTED}"
if [[ "$SLURM_EXPORTER_DETECTED" == "maybe" ]]; then
    print_detail "Something on :8080 (could be slurm-exporter or other)"
fi

# Auto-remediation: SLURM ResumeProgram, ReturnToService, UnkillableStepProgram.
# These wire automatic recovery when nodes go DOWN/DRAIN due to health checks.
print_section "Auto-Remediation"
RESUME_PROGRAM=$(echo "$SLURM_CONFIG_FULL" | grep "^ResumeProgram" | awk '{print $3}')
RETURN_TO_SERVICE=$(echo "$SLURM_CONFIG_FULL" | grep "^ReturnToService" | awk '{print $3}')
UNKILLABLE_STEP=$(echo "$SLURM_CONFIG_FULL" | grep "^UnkillableStepProgram" | awk '{print $3}')
SUSPEND_PROGRAM=$(echo "$SLURM_CONFIG_FULL" | grep "^SuspendProgram" | awk '{print $3}')
AUTO_REMEDIATION_CONFIGURED="false"

if [[ -n "$RESUME_PROGRAM" && "$RESUME_PROGRAM" != "(null)" ]]; then
    print_info "ResumeProgram: ${RESUME_PROGRAM} (auto-resume on node failure)"
    AUTO_REMEDIATION_CONFIGURED="true"
else
    print_warn "ResumeProgram: not configured (no automatic node recovery on failure)"
fi
case "${RETURN_TO_SERVICE:-0}" in
    0)  print_warn "ReturnToService=0 (down nodes do NOT auto-return; manual scontrol update required)" ;;
    1)  print_info "ReturnToService=1 (down nodes auto-return when slurmd reports them up)" ;;
    2)  print_info "ReturnToService=2 (down nodes auto-return on slurmctld restart or first heartbeat)"; AUTO_REMEDIATION_CONFIGURED="true" ;;
    *)  print_detail "ReturnToService=${RETURN_TO_SERVICE} (uncommon value)" ;;
esac
[[ -n "$UNKILLABLE_STEP" && "$UNKILLABLE_STEP" != "(null)" ]] && \
    print_info "UnkillableStepProgram: ${UNKILLABLE_STEP}" || \
    print_detail "UnkillableStepProgram: not configured (stuck steps remain stuck)"
[[ -n "$SUSPEND_PROGRAM" && "$SUSPEND_PROGRAM" != "(null)" ]] && print_info "SuspendProgram: ${SUSPEND_PROGRAM}"

# SECTION 10: Access & Authentication
print_header "10. ACCESS & AUTHENTICATION"

print_section "SSH Configuration"
print_detail "Passwordless SSH is determined by the live worker-to-worker probe"

print_section "Worker-to-Worker SSH"
PASSWORDLESS_SSH="unknown"
SSH_TO_COMPUTE="unknown"
FIRST_COMPUTE_NODE=""
SSH_SOURCE_NODE=""
SSH_TARGET_NODE=""
SSH_CHECK_SCOPE="unverified"
SSH_ALLOCATED_NODES_JSON=null
if [[ -n "${SLURM_JOB_ID:-}" ]]; then
    SSH_ALLOCATION_NODELIST="${SLURM_JOB_NODELIST:-${SLURM_NODELIST:-}}"
    if [[ -z "$SSH_ALLOCATION_NODELIST" ]]; then
        SSH_ALLOCATION_NODELIST=$(squeue -h -j "$SLURM_JOB_ID" -o '%N' 2>/dev/null) || SSH_ALLOCATION_NODELIST=""
    fi
    SSH_ALLOCATION_HOSTS=""
    if [[ -n "$SSH_ALLOCATION_NODELIST" ]]; then
        SSH_ALLOCATION_HOSTS=$(scontrol show hostnames "$SSH_ALLOCATION_NODELIST" 2>/dev/null) || SSH_ALLOCATION_HOSTS=""
    fi
    SSH_ALLOCATED_NODES_JSON=$(printf '%s\n' "$SSH_ALLOCATION_HOSTS" | jq -Rsc 'split("\n") | map(select(length > 0))')
fi
mapfile -t SSH_NODES < <(select_worker_ssh_nodes "$NODES_JSON" "${SLURMD_NODENAME:-${WORKER_HOSTNAME:-}}" "$SSH_ALLOCATED_NODES_JSON" "${GPU_PARTITION:-}")
if [[ "${#SSH_NODES[@]}" -ge 2 ]]; then
    SSH_SOURCE_NODE="${SSH_NODES[0]}"
    SSH_TARGET_NODE="${SSH_NODES[1]}"
    FIRST_COMPUTE_NODE="$SSH_TARGET_NODE"
    SSH_GRES_ARGS=(--gres=none)
    if [[ -z "${SLURM_JOB_ID:-}" ]] \
        && jq -e --arg node "$SSH_SOURCE_NODE" --arg partition "${GPU_PARTITION:-}" '
            any(.[]; .name == $node and (
                (.gpus // 0) > 0 or (
                    .gpus == null and $partition != "" and $partition != "none"
                    and ((.partition // "") | split(",") | index($partition)) != null
                )
            ))' <<< "$NODES_JSON" >/dev/null; then
        SSH_GRES_ARGS=(--gres=gpu:1)
    fi
    print_detail "Testing SSH from ${SSH_SOURCE_NODE} to ${SSH_TARGET_NODE}"
    SSH_CHECK_ERR=$(mktemp)
    SSH_RESULT=$(srun "${AUDIT_SRUN_FLAGS[@]}" "${GPU_SRUN_SCOPE_ARGS[@]}" \
        --input=all --immediate=10 -w "$SSH_SOURCE_NODE" -N1 --ntasks=1 "${SSH_GRES_ARGS[@]}" --time=1:00 \
        bash -s -- "$SSH_TARGET_NODE" 2>"$SSH_CHECK_ERR" <<'WORKER_SSH'
target="$1"
if ssh -o ConnectTimeout=5 -o StrictHostKeyChecking=no -o BatchMode=yes \
    "$target" hostname >/dev/null 2>&1; then
    echo CMAX_SSH_STATUS=true
else
    echo CMAX_SSH_STATUS=false
fi
WORKER_SSH
    ) || SSH_RESULT=""
    SSH_CHECK_ERR_TEXT=""
    if [[ -s "$SSH_CHECK_ERR" ]]; then
        SSH_CHECK_ERR_TEXT=$(tr '\r\n' '  ' < "$SSH_CHECK_ERR" | sed 's/[[:space:]][[:space:]]*/ /g; s/^ //; s/ $//' | cut -c1-500)
    fi
    rm -f "$SSH_CHECK_ERR"
    if [[ "$SSH_RESULT" == *"CMAX_SSH_STATUS=true"* ]]; then
        SSH_CHECK_SCOPE="worker-to-worker"
        SSH_TO_COMPUTE="true"
        PASSWORDLESS_SSH="enabled"
        print_info "SSH from ${SSH_SOURCE_NODE} to ${SSH_TARGET_NODE}: SUCCESS"
    elif [[ "$SSH_RESULT" == *"CMAX_SSH_STATUS=false"* ]]; then
        SSH_CHECK_SCOPE="worker-to-worker"
        SSH_TO_COMPUTE="false"
        PASSWORDLESS_SSH="disabled"
        print_error "SSH from ${SSH_SOURCE_NODE} to ${SSH_TARGET_NODE}: FAILED"
        print_detail "Passwordless SSH between nodes is required for MPI and NCCL jobs"
    else
        print_warn "SSH test did not run on the source worker; connectivity remains unknown"
        [[ -n "$SSH_CHECK_ERR_TEXT" ]] && print_detail "srun stderr: ${SSH_CHECK_ERR_TEXT}"
    fi
else
    print_warn "SSH test: Two usable compute nodes were not available"
fi

print_section "Accounting"
ACCOUNTING_STORAGE=$(echo "$SLURM_CONFIG_FULL" | grep "AccountingStorageType" | awk '{print $3}')
SACCT_AVAILABLE="false"
if [[ -n "$ACCOUNTING_STORAGE" && "$ACCOUNTING_STORAGE" != "(null)" ]]; then
    print_info "AccountingStorage: ${ACCOUNTING_STORAGE}"

    if sacct --version &>/dev/null; then
        print_info "sacct: Functional"
        SACCT_AVAILABLE="true"
    else
        print_warn "sacct: Not working"
    fi
else
    print_warn "Accounting: Not configured"
fi

# Per-job GPU attribution
GPU_JOB_ATTRIBUTION_STATUS="not_applicable"
GPU_JOB_ATTRIBUTION_METHOD="none"
GPU_METRICS_JOB_LABEL="unknown"
if [[ -n "$GPU_PARTITION" && "$GPU_PARTITION" != "none" ]]; then
    print_section "Per-job GPU attribution"
    GPU_METRICS_JOB_LABEL="${WORKER_DCGM_HPC_JOB_LABEL:-unknown}"
    # No DCGM exporter on the worker host means no job labels; AMD nodes use other exporters.
    if [[ "$GPU_METRICS_JOB_LABEL" == "unknown" && "${DCGM_EXPORTER_DETECTED:-}" == "false" \
            && "${AMD_GPUS_PRESENT:-false}" != "true" ]]; then
        GPU_METRICS_JOB_LABEL="false"
    fi
    GPU_USAGE_ACCOUNTING=$(slurm_gpu_usage_accounting "${WORKER_GRES_AUTODETECT:-unknown}")
    GPU_JOB_ATTRIBUTION_STATUS=$(slurm_gpu_job_attribution_status "$GPU_METRICS_JOB_LABEL" "$GPU_USAGE_ACCOUNTING")
    [[ "$GPU_USAGE_ACCOUNTING" == "true" ]] && GPU_JOB_ATTRIBUTION_METHOD="slurm-gpu-tres"
    [[ "$GPU_METRICS_JOB_LABEL" == "true" ]] && GPU_JOB_ATTRIBUTION_METHOD="dcgm-hpc-job"
    GPU_JOB_ATTRIBUTION_EVIDENCE="hpc_job label=${GPU_METRICS_JOB_LABEL}, gres/gpuutil accounting=${GPU_USAGE_ACCOUNTING}, gres.conf AutoDetect=${WORKER_GRES_AUTODETECT:-unknown}"
    case "$GPU_JOB_ATTRIBUTION_STATUS" in
        pass) print_info "Per-job GPU attribution: ${GPU_JOB_ATTRIBUTION_METHOD}" ;;
        fail) print_warn "Per-job GPU attribution: none (${GPU_JOB_ATTRIBUTION_EVIDENCE})" ;;
        *) print_warn "Per-job GPU attribution: Not verified (${GPU_JOB_ATTRIBUTION_EVIDENCE})" ;;
    esac
fi

print_section "Essential Tools (head node)"
# Universal tools any GPU cluster head node should have.
ESSENTIAL_TOOLS=("python3" "git" "curl" "wget" "vim" "nano" "jq" "ssh" "rsync" "lspci" "ip" "numactl" "tmux" "screen")
# Package manager is distro-conditional. apt warns falsely on RHEL family
# (and vice versa), so detect via /etc/os-release and only check the
# manager that actually belongs on this distro.
HEAD_OS_ID="unknown"
if [[ -f /etc/os-release ]]; then
    # shellcheck disable=SC1091
    HEAD_OS_ID=$(. /etc/os-release && echo "${ID:-unknown}")
fi
case "$HEAD_OS_ID" in
    ubuntu|debian) ESSENTIAL_TOOLS+=("apt") ;;
    rhel|rocky|almalinux|centos|amzn|ol) ESSENTIAL_TOOLS+=("dnf") ;;
    sles|opensuse-leap|opensuse-tumbleweed) ESSENTIAL_TOOLS+=("zypper") ;;
esac
TOOLS_JSON_ENTRIES=()
for tool in "${ESSENTIAL_TOOLS[@]}"; do
    if command -v "$tool" &> /dev/null; then
        TOOLS_JSON_ENTRIES+=("\"$tool\": true")
        print_info "${tool}: Available"
    else
        TOOLS_JSON_ENTRIES+=("\"$tool\": false")
        print_warn "${tool}: Not found"
    fi
done
ESSENTIAL_TOOLS_JSON="{$(IFS=,; echo "${TOOLS_JSON_ENTRIES[*]}")}"

# merge_security_fleet prints the BMC and IPMI lines for each GPU node.
build_host_bmc_ipmi slurm

print_section "Sudo Access"
SUDO_AVAILABLE="false"
if sudo -n true 2>/dev/null; then
    print_info "sudo: Available (passwordless)"
    SUDO_AVAILABLE="true"
else
    print_warn "sudo: Not available or requires password"
fi

# Standard SLURM commands available (AUDIT-CRITERIA: sinfo, squeue, scontrol, salloc, sbatch, srun)
print_section "Standard SLURM Commands"
SLURM_CMDS_OK="true"
declare -A SLURM_CMD_AVAIL=()
for cmd in sinfo squeue scontrol salloc sbatch srun sacct; do
    if command -v "$cmd" &>/dev/null; then
        SLURM_CMD_AVAIL[$cmd]="true"
        print_info "${cmd}: $(command -v "$cmd")"
    else
        SLURM_CMD_AVAIL[$cmd]="false"
        SLURM_CMDS_OK="false"
        print_error "${cmd}: NOT FOUND"
    fi
done

# User management tools (AUDIT-CRITERIA: easy to add new users and groups via CLI).
# Presence on the head node + SUDO_AVAILABLE means a cluster admin can provision users.
print_section "User Management Tools"
USERADD_AVAILABLE="false"
GROUPADD_AVAILABLE="false"
command -v useradd  &>/dev/null && USERADD_AVAILABLE="true"
command -v groupadd &>/dev/null && GROUPADD_AVAILABLE="true"
[[ "$USERADD_AVAILABLE"  == "true" ]] && print_info "useradd: $(command -v useradd)"   || print_warn "useradd: not found"
[[ "$GROUPADD_AVAILABLE" == "true" ]] && print_info "groupadd: $(command -v groupadd)" || print_warn "groupadd: not found"

print_section "External IDP / SSO Integration"
IDP_DETECTED="false"
IDP_TYPE="none"
if systemctl is-active sssd &>/dev/null || pgrep sssd &>/dev/null; then
    IDP_DETECTED="true"
    IDP_TYPE="sssd"
    print_info "SSSD: active (likely backed by LDAP/AD/IPA — check /etc/sssd/sssd.conf)"
fi
if [[ -d /etc/sssd ]]; then
    IDP_PROVIDER=$(grep -hE '^id_provider' /etc/sssd/sssd.conf /etc/sssd/conf.d/*.conf 2>/dev/null | head -1 | awk -F= '{print $2}' | tr -d ' ')
    [[ -n "$IDP_PROVIDER" ]] && print_detail "SSSD id_provider: ${IDP_PROVIDER}"
fi
_pam_matches=$(grep -rhE 'pam_oauth2|pam_okta|pam_oidc|pam_google_auth|pam_ldap' /etc/pam.d/ 2>/dev/null || true)
if [[ -n "$_pam_matches" ]]; then
    IDP_DETECTED="true"
    [[ "$IDP_TYPE" == "none" ]] && IDP_TYPE="pam"
    PAM_MODS=$(awk '$3 != "" {print $3}' <<< "$_pam_matches" | sort -u | paste -sd, -)
    print_info "PAM IDP modules: ${PAM_MODS}"
fi
[[ "$IDP_DETECTED" == "false" ]] && print_warn "No external IDP integration detected (local /etc/passwd auth only)"

# SECTION 11: SLURM Default Resource Limits
print_header "11. SLURM DEFAULT RESOURCE LIMITS"

print_section "CPU & Memory Defaults"
# SLURM_CONFIG_FULL already built at startup from scontrol or slurm.conf fallback

DEF_CPUS_PER_TASK=$(echo "$SLURM_CONFIG_FULL" | grep "DefCPUsPerTask\|DefaultCPUsPerTask" | awk '{print $3}' | head -1 || echo "")
DEF_MEM_PER_CPU=$(echo "$SLURM_CONFIG_FULL" | grep "DefMemPerCPU\b\|DefMemPerCpu\b" | awk '{print $3}' | head -1 || echo "0")
DEF_MEM_PER_GPU=$(echo "$SLURM_CONFIG_FULL" | grep "DefMemPerGPU\b\|DefMemPerGpu\b" | awk '{print $3}' | head -1 || echo "0")
DEF_MEM_PER_NODE=$(echo "$SLURM_CONFIG_FULL" | grep "DefMemPerNode\b" | awk '{print $3}' | head -1 || echo "0")
MAX_MEM_PER_CPU=$(echo "$SLURM_CONFIG_FULL" | grep "MaxMemPerCPU\b\|MaxMemPerCpu\b" | awk '{print $3}' | head -1 || echo "0")
MAX_MEM_PER_NODE=$(echo "$SLURM_CONFIG_FULL" | grep "MaxMemPerNode\b" | awk '{print $3}' | head -1 || echo "0")

# Coerce SLURM memory sentinels (UNLIMITED, (null), empty) to 0 for valid JSON
for _mem_var in DEF_MEM_PER_CPU DEF_MEM_PER_GPU DEF_MEM_PER_NODE MAX_MEM_PER_CPU MAX_MEM_PER_NODE; do
    if ! [[ "${!_mem_var}" =~ ^[0-9]+$ ]]; then
        eval "${_mem_var}=0"
    fi
done
unset _mem_var
SLURM_CONFIG_READ=false
[[ -n "$SLURM_CONFIG_FULL" ]] && SLURM_CONFIG_READ=true
CPU_FREQ_DEF=$(echo "$SLURM_CONFIG_FULL" | grep "CpuFreqDef\b" | awk '{print $3}' | head -1 || echo "")
CPU_FREQ_GOV=$(echo "$SLURM_CONFIG_FULL" | grep "CpuFreqGovernors\b" | awk '{print $3}' | head -1 || echo "")
TASK_PLUGIN=$(echo "$SLURM_CONFIG_FULL" | grep "^TaskPlugin\b" | awk '{print $3}' | head -1 || echo "")
PROCTRACK_TYPE=$(echo "$SLURM_CONFIG_FULL" | grep "^ProctrackType\b" | awk '{print $3}' | head -1 || echo "")
SLURM_CONSTRAIN_DEVICES=$(slurm_constrain_devices)

# DefCPUsPerTask
if [[ -n "$DEF_CPUS_PER_TASK" && "$DEF_CPUS_PER_TASK" != "(null)" ]]; then
    print_info "DefCPUsPerTask: ${DEF_CPUS_PER_TASK}"
    if [[ "$DEF_CPUS_PER_TASK" == "1" ]]; then
        print_warn "DefCPUsPerTask=1 may restrict multi-threaded jobs (users must specify --cpus-per-task)"
    fi
else
    print_info "DefCPUsPerTask: Not set (defaults to 1 - users must specify --cpus-per-task for multi-threaded)"
    DEF_CPUS_PER_TASK="1"
fi

# DefMemPerCPU
if [[ -n "$DEF_MEM_PER_CPU" && "$DEF_MEM_PER_CPU" != "0" && "$DEF_MEM_PER_CPU" != "(null)" ]]; then
    print_info "DefMemPerCPU: ${DEF_MEM_PER_CPU} MB"
    if [[ "$DEF_MEM_PER_CPU" -lt 2048 ]]; then
        print_warn "DefMemPerCPU=${DEF_MEM_PER_CPU} MB is very low - B300 nodes (2TB RAM, 192 CPUs) should have >= 4096 MB/CPU"
    elif [[ "$DEF_MEM_PER_CPU" -lt 4096 ]]; then
        print_warn "DefMemPerCPU=${DEF_MEM_PER_CPU} MB - recommend >= 4096 MB for B300 nodes"
    else
        print_info "DefMemPerCPU=${DEF_MEM_PER_CPU} MB - adequate for B300 nodes"
    fi
else
    print_detail "DefMemPerCPU: Not set (${DEF_MEM_PER_CPU:-0})"
fi

if [[ -n "$DEF_MEM_PER_NODE" && "$DEF_MEM_PER_NODE" != "0" && "$DEF_MEM_PER_NODE" != "(null)" ]]; then
    print_info "DefMemPerNode: ${DEF_MEM_PER_NODE} MB"
fi

# DefMemPerGPU - SLURM 23+ default memory per GPU. UNLIMITED (0 / unset) is
# preferred; setting it to a small value forces users to override at submission.
if [[ -n "$DEF_MEM_PER_GPU" && "$DEF_MEM_PER_GPU" != "0" && "$DEF_MEM_PER_GPU" != "(null)" ]]; then
    print_info "DefMemPerGPU: ${DEF_MEM_PER_GPU} MB"
    if [[ "$DEF_MEM_PER_GPU" =~ ^[0-9]+$ && "$DEF_MEM_PER_GPU" -lt 16384 ]]; then
        print_warn "DefMemPerGPU=${DEF_MEM_PER_GPU} MB is restrictive - large-memory GPUs (H100/H200/B200/B300) need >= 65536 MB"
    fi
else
    print_info "DefMemPerGPU: Not set (unlimited) - good"
fi

# MaxMemPerNode - SLURM cluster-wide cap on per-node memory. Also expected
# UNLIMITED on a GPU cluster so jobs can claim the full node RAM.
if [[ -n "$MAX_MEM_PER_NODE" && "$MAX_MEM_PER_NODE" != "0" && "$MAX_MEM_PER_NODE" != "(null)" ]]; then
    print_warn "MaxMemPerNode: ${MAX_MEM_PER_NODE} MB (set; UNLIMITED is recommended on GPU clusters)"
else
    print_info "MaxMemPerNode: 0 (unlimited) - good"
fi

# MaxMemPerCPU
if [[ -n "$MAX_MEM_PER_CPU" && "$MAX_MEM_PER_CPU" != "0" && "$MAX_MEM_PER_CPU" != "(null)" ]]; then
    print_info "MaxMemPerCPU: ${MAX_MEM_PER_CPU} MB"
    if [[ "$MAX_MEM_PER_CPU" -lt 16384 ]]; then
        print_warn "MaxMemPerCPU=${MAX_MEM_PER_CPU} MB is restrictive - should be 0 (unlimited) or very high for B300 nodes"
    fi
else
    print_info "MaxMemPerCPU: 0 (unlimited) - good"
fi

# CPU Frequency
print_section "CPU Frequency Scaling"
if [[ -n "$CPU_FREQ_DEF" && "$CPU_FREQ_DEF" != "(null)" ]]; then
    print_info "CpuFreqDef: ${CPU_FREQ_DEF}"
else
    print_detail "CpuFreqDef: Not set"
fi
if [[ -n "$CPU_FREQ_GOV" && "$CPU_FREQ_GOV" != "(null)" ]]; then
    print_info "CpuFreqGovernors: ${CPU_FREQ_GOV}"
else
    print_detail "CpuFreqGovernors: Not set (all governors allowed)"
fi

# TaskPlugin & ProctrackType
print_section "Process Management"
if [[ -n "$TASK_PLUGIN" && "$TASK_PLUGIN" != "(null)" ]]; then
    print_info "TaskPlugin: ${TASK_PLUGIN}"
    if echo "$TASK_PLUGIN" | grep -q "cgroup"; then
        print_info "cgroup-based task management: Configured"
    else
        print_warn "TaskPlugin does not include task/cgroup - job isolation may be limited"
    fi
else
    print_warn "TaskPlugin: Not set"
    TASK_PLUGIN="unknown"
fi

if [[ -n "$PROCTRACK_TYPE" && "$PROCTRACK_TYPE" != "(null)" ]]; then
    print_info "ProctrackType: ${PROCTRACK_TYPE}"
    if [[ "$PROCTRACK_TYPE" == "proctrack/cgroup" ]]; then
        print_info "cgroup process tracking: Configured (recommended)"
    else
        print_warn "ProctrackType=${PROCTRACK_TYPE} - proctrack/cgroup is recommended"
    fi
else
    print_warn "ProctrackType: Not set"
    PROCTRACK_TYPE="unknown"
fi

# GPU device isolation between jobs
SLURM_GPU_DEVICE_ISOLATION_STATUS="not_applicable"
if [[ -n "$GPU_PARTITION" && "$GPU_PARTITION" != "none" ]]; then
    SLURM_GPU_DEVICE_ISOLATION_STATUS=$(slurm_gpu_device_isolation_status "$TASK_PLUGIN" "$SLURM_CONSTRAIN_DEVICES")
    case "$SLURM_GPU_DEVICE_ISOLATION_STATUS" in
        pass)
            print_info "GPU device isolation: Enforced (task/cgroup with ConstrainDevices=yes)"
            ;;
        fail)
            print_error "GPU device isolation: Not enforced (TaskPlugin=${TASK_PLUGIN}, ConstrainDevices=${SLURM_CONSTRAIN_DEVICES})"
            print_detail "A job can open GPUs that Slurm allocated to another job on the same node"
            print_detail "Set TaskPlugin to include task/cgroup in slurm.conf and ConstrainDevices=yes in cgroup.conf"
            ;;
        *)
            print_warn "GPU device isolation: Not verified (TaskPlugin=${TASK_PLUGIN}, ConstrainDevices=${SLURM_CONSTRAIN_DEVICES})"
            ;;
    esac
fi

# GPU Partition-specific limits
print_section "GPU Partition Resource Limits"
if [[ -n "$GPU_PARTITION" && "$GPU_PARTITION" != "none" ]]; then
    GPU_PART_INFO=""
    if [[ "$SCONTROL_OK" == "true" ]]; then
        GPU_PART_INFO=$(scontrol show partition "$GPU_PARTITION" 2>/dev/null || echo "")
    else
        # Parse from slurm.conf partition line
        GPU_PART_LINE=$(grep -h "^PartitionName=${GPU_PARTITION}" /etc/slurm/slurm.conf /etc/slurm/*.conf 2>/dev/null | head -1 || echo "")
        [[ -n "$GPU_PART_LINE" ]] && GPU_PART_INFO="$GPU_PART_LINE"
    fi
    if [[ -n "$GPU_PART_INFO" ]]; then
        print_info "Partition: ${GPU_PARTITION}"
        PART_DEF_MEM=$(echo "$GPU_PART_INFO" | grep -oP 'DefMemPerNode=\K[^ ]+' | head -1 || echo "")
        PART_MAX_TIME=$(echo "$GPU_PART_INFO" | grep -oP 'MaxTime=\K[^ ]+' | head -1 || echo "")
        PART_MAX_CPUS=$(echo "$GPU_PART_INFO" | grep -oP 'MaxCPUsPerNode=\K[^ ]+' | head -1 || echo "")
        PART_STATE=$(echo "$GPU_PART_INFO" | grep -oP 'State=\K[^ ]+' | head -1 || echo "")
        [[ -n "$PART_STATE" ]] && print_info "  State: ${PART_STATE}"
        [[ -n "$PART_DEF_MEM" ]] && print_info "  DefMemPerNode: ${PART_DEF_MEM} MB" || print_detail "  DefMemPerNode: Not set (using cluster default)"
        [[ -n "$PART_MAX_TIME" ]] && print_info "  MaxTime: ${PART_MAX_TIME}"
        [[ -n "$PART_MAX_CPUS" ]] && print_info "  MaxCPUsPerNode: ${PART_MAX_CPUS}" || print_detail "  MaxCPUsPerNode: Unlimited"
    fi
fi

# SECTION 12: GitHub Source
print_header "12. GITHUB SOURCE"

print_section "Git Remote"
GIT_REMOTE_RAW=$(git -C "$WORKLOAD_DIR" remote get-url origin 2>/dev/null || echo "")
GIT_REMOTE=$(sanitize_git_remote_url "$GIT_REMOTE_RAW")
GIT_COMMIT=$(git -C "$WORKLOAD_DIR" rev-parse --short HEAD 2>/dev/null || echo "unknown")
GIT_BRANCH=$(git -C "$WORKLOAD_DIR" rev-parse --abbrev-ref HEAD 2>/dev/null || echo "unknown")

if [[ -n "$GIT_REMOTE" ]]; then
    if echo "$GIT_REMOTE" | grep -q "github.com"; then
        print_info "Git remote: ${GIT_REMOTE}"
        print_info "Branch: ${GIT_BRANCH} (${GIT_COMMIT})"
    else
        print_warn "Git remote: ${GIT_REMOTE} (not a github.com URL)"
    fi
else
    print_warn "Git remote: Not configured or not a git repository"
fi

# SECTION 13: Summary
print_header "13. SUMMARY"

print_section "Cluster Overview"
echo ""
echo "  Cluster Name:          ${CLUSTER_NAME}"
echo "  SLURM Version:         ${SLURM_VERSION_NUM}"
echo "  Nodes:                 ${TOTAL_NODES} total (${IDLE_NODES} idle, ${DOWN_NODES} down)"
echo "  CPUs:                  ${TOTAL_CPUS}"
echo "  GPUs:                  ${TOTAL_GPUS} × ${GPU_MODEL}"
echo "  AMD GPUs:              ${AMD_GPUS_PRESENT} (${WORKER_AMD_GPU_MODEL:-none})"
echo "  GDRCopy installed:     ${GDRCOPY_INSTALLED} (gdrdrv loaded: ${GDRCOPY_GDRDRV_LOADED})"
echo "  GPU idle (max):        ${GPU_IDLE_TEMP_MAX} °C / ${GPU_IDLE_POWER_MAX} W"
echo "  Xids in dmesg:         ${DMESG_XIDS_COUNT}"
echo "  RDMA:                  ${RDMA_TYPE}"
echo "  Compute fabric:        ${COMPUTE_FABRIC_CLASS} (${COMPUTE_FABRIC_COUNT} NICs)"
echo "  NIC fabric roll-up:    ${NIC_FABRIC_SUMMARY:-none}"
echo "  GPUDirect RDMA:        ${GPUDIRECT_RDMA}"
echo "  NCCL_IB_GID_INDEX:     ${NCCL_GID_INDEX_VALUE}"
echo "  Containers:            Pyxis=${PYXIS_INSTALLED} (${PYXIS_VERSION}), Enroot=${ENROOT_INSTALLED}, Docker(workers)=${DOCKER_ON_WORKERS}, NCT=${NVIDIA_CONTAINER_TOOLKIT}"
echo "  Lmod:                  ${LMOD_INSTALLED}"
echo "  Health Checks:         ${HEALTH_CHECK_CONFIGURED}"
echo "  DCGM-SLURM:            ${DCGM_SLURM}"
echo "  HCA Naming Valid:      ${HCA_NAMING_VALID}"
echo "  NCCL Version:          ${NCCL_VERSION}"
echo "  NHC installed:         ${NHC_INSTALLED}"
echo "  Monitoring stack:      prom=${PROMETHEUS_DETECTED} dcgm-exp=${DCGM_EXPORTER_DETECTED} grafana=${GRAFANA_DETECTED}"
echo "  Auto-remediation:      ${AUTO_REMEDIATION_CONFIGURED} (ResumeProgram: ${RESUME_PROGRAM:-none})"
echo "  Prolog runtime:        ${PROLOG_RUNTIME_SEC}s (under 30s: ${PROLOG_FAST})"
echo "  External IDP:          ${IDP_DETECTED} (${IDP_TYPE})"
echo "  NCU Available:         ${NCU_INSTALLED} (${NCU_VERSION})"
echo "  NCU HW Counters:      ${NCU_COUNTER_ACCESS}"
echo "  perf Installed:        ${PERF_INSTALLED} (paranoid=${PERF_EVENT_PARANOID}, kptr=${PERF_KPTR_RESTRICT})"
echo "  perf stat:             ${PERF_STAT_ACCESS}"
echo "  perf top:              ${PERF_TOP_ACCESS}"
echo "  HPC-X in PATH:         ${HPCX_IN_PATH}"
echo "  Worker-to-worker SSH:  ${SSH_TO_COMPUTE} (${SSH_SOURCE_NODE:-none} to ${SSH_TARGET_NODE:-none})"
echo "  TaskPlugin:            ${TASK_PLUGIN}"
echo "  Boot Drive (head):     ${HEAD_BOOT_DEV} (${HEAD_BOOT_FSTYPE})"
echo "  Boot Drive (worker):   ${WORKER_BOOT_DEVICE} (${WORKER_BOOT_FSTYPE})"
echo "  NVMe (head):           ${HEAD_NVME_COUNT} drives, ${HEAD_NVME_TOTAL_GB} GB"
echo "  NVMe (worker):         ${WORKER_NVME_COUNT} drives, ${WORKER_NVME_TOTAL_GB} GB"
echo "  Shared Filesystems:    ${#SHARED_FS[@]} detected"
echo ""

# GENERATE JSON OUTPUT

# Gate security version minimums on vendor alone (matches cluster-audit-k8s.sh).
SECURITY_GPU_VENDOR="nvidia"
if [[ "${AMD_GPUS_PRESENT:-false}" == "true" ]]; then
    SECURITY_GPU_VENDOR="amd"
fi
# On Slurm on Kubernetes the exporter version exists only in its image tag.
if [[ "$SECURITY_GPU_VENDOR" == "nvidia" ]]; then
    dcgm_exporter_from_kubectl slurm
fi
SECURITY_VERSION_AUDIT_JSON=$(build_security_version_audit \
    "$WORKER_CHECK_OUTPUT" "$SECURITY_DRIVER_VERSION" "$SECURITY_NCT_VERSION" \
    "$SECURITY_RUNC_VERSION" "$SECURITY_DOCKER_VERSION" "$SECURITY_GPU_VENDOR" \
    "" "" "$SECURITY_CONTAINERD_VERSION")

if [[ -n "$CUSTOM_NAME" ]]; then
    AUDIT_CLUSTER_NAME="$CUSTOM_NAME"
else
    AUDIT_CLUSTER_NAME=$(echo "$CLUSTER_NAME" | sed 's/[^a-zA-Z0-9._-]/_/g' | cut -c1-64)
fi

AUDIT_TYPE="slurm"
JSON_OUTPUT=$(build_audit_json)
merge_security_fleet slurm "$WORKER_CHECK_OUTPUT"

if [[ "$JSON_ONLY" == "true" ]]; then
    echo "$JSON_OUTPUT" | jq .
else
    RESULTS_DIR="${OUTPUT_DIR:-${WORKLOAD_DIR}/audit-results}"

    mkdir -p "$RESULTS_DIR"
    OUTPUT_FILE="${RESULTS_DIR}/${AUDIT_TIMESTAMP_FILE}_${AUDIT_CLUSTER_NAME}.json"

    echo "$JSON_OUTPUT" | jq . > "$OUTPUT_FILE"

    print_section "Saving Results"
    print_info "JSON saved: ${OUTPUT_FILE}"
    echo ""
fi
