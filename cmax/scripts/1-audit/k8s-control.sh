#!/bin/bash
# Kubernetes GPU DRA helpers for the audit's Kubernetes collector.

set -euo pipefail

k8s_gpu_dra_enabled() {
    case "${CLUSTERMAX_K8S_GPU_DRA:-0}" in
        1) return 0 ;;
        0|"") return 1 ;;
        *) echo "ERROR: CLUSTERMAX_K8S_GPU_DRA must be 1 or 0" >&2; exit 2 ;;
    esac
}

k8s_ensure_gpu_dra_claim_template() {
    local count="${1:?GPU count required}"
    local ns="${K8S_NAMESPACE:-default}"
    local explicit="${CLUSTERMAX_K8S_GPU_DRA_CLAIM_TEMPLATE:-}"
    local device_class="${CLUSTERMAX_K8S_GPU_DRA_DEVICE_CLASS:-gpu.nvidia.com}"
    local name apply_rc=0
    [[ "$count" =~ ^[1-9][0-9]*$ ]] || {
        echo "ERROR: DRA GPU count must be a positive integer; got ${count}" >&2
        return 2
    }
    if [[ -n "$explicit" ]]; then
        kubectl -n "$ns" get resourceclaimtemplate "$explicit" >/dev/null 2>&1 || {
            echo "ERROR: GPU DRA ResourceClaimTemplate not found: ${ns}/${explicit}" >&2
            return 2
        }
        printf '%s\n' "$explicit"
        return 0
    fi
    name="cmax-gpu-dra-${count}"
    kubectl -n "$ns" apply -f - >/dev/null <<EOF || apply_rc=$?
apiVersion: resource.k8s.io/v1
kind: ResourceClaimTemplate
metadata:
  name: ${name}
  namespace: ${ns}
  labels:
    app.kubernetes.io/name: clustermax-bench
spec:
  spec:
    devices:
      requests:
      - name: gpu
        exactly:
          deviceClassName: ${device_class}
          allocationMode: ExactCount
          count: ${count}
EOF
    if (( apply_rc != 0 )); then
        echo "ERROR: failed to create GPU DRA ResourceClaimTemplate: ${ns}/${name}" >&2
        return "$apply_rc"
    fi
    printf '%s\n' "$name"
}
