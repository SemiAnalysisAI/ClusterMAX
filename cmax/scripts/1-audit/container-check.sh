#!/bin/bash
# Compute-node container runtime inventory (KEY=VALUE output only).

echo "WORKER_CONTAINER_HOSTNAME=$(hostname 2>/dev/null || echo unknown)"

# Distinguish host vs nested tenant container so inner packages do not attest outer host.
RUNTIME_SCOPE="${CLUSTERMAX_CONTAINER_RUNTIME_SCOPE:-}"
if [[ -z "$RUNTIME_SCOPE" ]]; then
    RUNTIME_SCOPE="nested-container"
    if [[ ! -f /.dockerenv && ! -f /run/.containerenv \
        && -x "$(command -v systemd-detect-virt 2>/dev/null)" ]] \
        && ! systemd-detect-virt --container >/dev/null 2>&1; then
        RUNTIME_SCOPE="host"
    fi
fi
echo "WORKER_CONTAINER_RUNTIME_SCOPE=$RUNTIME_SCOPE"
# GPU Operator installs host wrappers outside /usr/bin; only search on host root.
NVIDIA_TOOLKIT_DIR="${CLUSTERMAX_NVIDIA_TOOLKIT_DIR:-/usr/local/nvidia/toolkit}"
if [[ "$RUNTIME_SCOPE" == host && -d "$NVIDIA_TOOLKIT_DIR" ]]; then
    export PATH="$NVIDIA_TOOLKIT_DIR:$PATH"
fi

pkg_version() {
    local pkg ver=""
    for pkg in "$@"; do
        if command -v dpkg-query >/dev/null 2>&1; then
            ver=$(dpkg-query -W -f='${Version}' "$pkg" 2>/dev/null)
        fi
        if [[ -z "$ver" ]] && command -v rpm >/dev/null 2>&1; then
            ver=$(rpm -q --qf '%{VERSION}-%{RELEASE}' "$pkg" 2>/dev/null) || ver=""
        fi
        if [[ -n "$ver" ]]; then
            printf '%s\n' "$ver"
            return 0
        fi
    done
}

DOCKER_PATH=$(command -v docker 2>/dev/null)
DOCKER_VERSION_OUTPUT=""
if [[ -n "$DOCKER_PATH" ]]; then
    DOCKER_VERSION_OUTPUT=$("$DOCKER_PATH" --version 2>/dev/null)
    # Reject nerdctl/Podman compatibility shims named `docker`.
    if ! grep -qE '^Docker version[[:space:]]' <<< "$DOCKER_VERSION_OUTPUT"; then
        DOCKER_PATH=""
    fi
fi
NVIDIA_RUNTIME_CONFIGURED=false
# Prefer device nodes over PATH (srun forwards the login PATH).
GPU_VENDOR=none
if [[ -e "${CLUSTERMAX_AUDIT_ROOT:-}/dev/nvidiactl" ]]; then
    GPU_VENDOR=nvidia
elif [[ -e "${CLUSTERMAX_AUDIT_ROOT:-}/dev/kfd" ]]; then
    GPU_VENDOR=amd
elif command -v nvidia-smi >/dev/null 2>&1; then
    GPU_VENDOR=nvidia
elif command -v amd-smi >/dev/null 2>&1 || command -v rocm-smi >/dev/null 2>&1; then
    GPU_VENDOR=amd
fi
DOCKER_USABLE=not_applicable
if [[ -n "$DOCKER_PATH" ]]; then
    echo "WORKER_CONTAINER_DOCKER_INSTALLED=true"
    echo "WORKER_CONTAINER_DOCKER_PATH=$DOCKER_PATH"
    DOCKER_VERSION=$(printf '%s\n' "$DOCKER_VERSION_OUTPUT" | grep -oE '[0-9]+\.[0-9]+(\.[0-9]+)?' | head -1)
    echo "WORKER_CONTAINER_DOCKER_VERSION=${DOCKER_VERSION:-unknown}"
    DOCKER_RUNTIMES=$(docker info --format '{{json .Runtimes}}' 2>/dev/null)
    if [[ $? -eq 0 ]]; then
        echo "WORKER_CONTAINER_DOCKER_ACCESSIBLE=true"
        if grep -qi 'nvidia' <<< "$DOCKER_RUNTIMES"; then
            NVIDIA_RUNTIME_CONFIGURED=true
            echo "WORKER_CONTAINER_NVIDIA_RUNTIME_CONFIGURED=true"
        else
            echo "WORKER_CONTAINER_NVIDIA_RUNTIME_CONFIGURED=false"
        fi
        DOCKER_USABLE=pass
        if [[ "$GPU_VENDOR" != none ]]; then
            CDI_SPEC=false
            for dir in $(docker info --format '{{json .CDISpecDirs}}' 2>/dev/null | tr -d '[]"' | tr ',' ' '); do
                grep -qsF "$GPU_VENDOR.com/gpu" "$dir"/* && CDI_SPEC=true
            done
            # AMD GPUs still work with --device=/dev/kfd --device=/dev/dri.
            if ! grep -q "\"$GPU_VENDOR\"" <<< "$DOCKER_RUNTIMES" && [[ "$CDI_SPEC" == false ]]; then
                [[ "$GPU_VENDOR" == amd ]] && DOCKER_USABLE=no-amd-runtime || DOCKER_USABLE=no-gpu-runtime
            fi
        fi
    else
        echo "WORKER_CONTAINER_DOCKER_ACCESSIBLE=false"
        echo "WORKER_CONTAINER_NVIDIA_RUNTIME_CONFIGURED=false"
        DOCKER_ERROR=$(docker info 2>&1 >/dev/null)
        if grep -qi 'permission denied' <<< "$DOCKER_ERROR"; then
            DOCKER_USABLE=not_applicable
        elif grep -qiE 'Cannot connect to the Docker daemon|daemon is running' <<< "$DOCKER_ERROR"; then
            DOCKER_USABLE=daemon-down
        else
            DOCKER_USABLE=unknown
        fi
    fi
    DOCKER_SERVER_VERSION=$(docker version --format '{{.Server.Version}}' 2>/dev/null)
else
    echo "WORKER_CONTAINER_DOCKER_INSTALLED=false"
    echo "WORKER_CONTAINER_DOCKER_PATH="
    echo "WORKER_CONTAINER_DOCKER_VERSION=unknown"
    echo "WORKER_CONTAINER_DOCKER_ACCESSIBLE=false"
    echo "WORKER_CONTAINER_NVIDIA_RUNTIME_CONFIGURED=false"
    DOCKER_SERVER_VERSION=""
fi
echo "WORKER_CONTAINER_DOCKER_SERVER_VERSION=${DOCKER_SERVER_VERSION:-unknown}"
echo "WORKER_CONTAINER_DOCKER_USABLE=$DOCKER_USABLE"

# NVIDIA Container Toolkit
NCT_VERSION=""
NCT_PATH=""
for nct_bin in nvidia-container-toolkit nvidia-ctk nvidia-container-runtime; do
    if NCT_PATH=$(command -v "$nct_bin" 2>/dev/null); then
        NCT_VERSION=$("$nct_bin" --version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+(\.[0-9]+)?' | head -1)
        break
    fi
done
[[ -z "$NCT_VERSION" ]] && NCT_VERSION=$(pkg_version nvidia-container-toolkit)

if [[ -n "$NCT_PATH" || -n "$NCT_VERSION" || "$NVIDIA_RUNTIME_CONFIGURED" == "true" ]]; then
    echo "WORKER_CONTAINER_NVIDIA_TOOLKIT_INSTALLED=true"
else
    echo "WORKER_CONTAINER_NVIDIA_TOOLKIT_INSTALLED=false"
fi
echo "WORKER_CONTAINER_NVIDIA_TOOLKIT_PATH=$NCT_PATH"
echo "WORKER_CONTAINER_NVIDIA_TOOLKIT_VERSION=${NCT_VERSION:-unknown}"

# runc
RUNC_PATH=$(command -v runc 2>/dev/null)
RUNC_VERSION=""
if [[ -n "$RUNC_PATH" ]]; then
    RUNC_VERSION=$(runc --version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+([^[:space:]]*)?' | head -1)
fi
[[ -z "$RUNC_VERSION" ]] && RUNC_VERSION=$(pkg_version runc)
echo "WORKER_CONTAINER_RUNC_INSTALLED=$([[ -n "$RUNC_PATH" || -n "$RUNC_VERSION" ]] && echo true || echo false)"
echo "WORKER_CONTAINER_RUNC_PATH=$RUNC_PATH"
echo "WORKER_CONTAINER_RUNC_VERSION=${RUNC_VERSION:-unknown}"

# containerd (match 3-part semver to skip the Go module path `/v2`)
CONTAINERD_PATH=$(command -v containerd 2>/dev/null)
CONTAINERD_VERSION=""
if [[ -n "$CONTAINERD_PATH" ]]; then
    CONTAINERD_VERSION=$(containerd --version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+([^[:space:]]*)?' | head -1)
fi
[[ -z "$CONTAINERD_VERSION" ]] && CONTAINERD_VERSION=$(pkg_version containerd.io containerd)

SECURITY_DOCKER_VERSION="unknown"
SECURITY_NCT_VERSION="unknown"
SECURITY_RUNC_VERSION="unknown"
SECURITY_CONTAINERD_VERSION="unknown"
if [[ "$RUNTIME_SCOPE" == "host" ]]; then
    if [[ -z "$DOCKER_PATH" ]]; then
        SECURITY_DOCKER_VERSION="not-installed"
    else
        SECURITY_DOCKER_VERSION="${DOCKER_SERVER_VERSION:-unknown}"
    fi
    SECURITY_NCT_VERSION="$([[ -n "$NCT_PATH" || -n "$NCT_VERSION" \
        || "$NVIDIA_RUNTIME_CONFIGURED" == "true" ]] \
        && echo "${NCT_VERSION:-unknown}" || echo not-installed)"
    SECURITY_RUNC_VERSION="$([[ -n "$RUNC_PATH" || -n "$RUNC_VERSION" ]] \
        && echo "${RUNC_VERSION:-unknown}" || echo not-installed)"
    SECURITY_CONTAINERD_VERSION="$([[ -n "$CONTAINERD_PATH" || -n "$CONTAINERD_VERSION" ]] \
        && echo "${CONTAINERD_VERSION:-unknown}" || echo not-installed)"
elif [[ -n "$DOCKER_SERVER_VERSION" ]]; then
    # Daemon response attests the host Docker Engine even from inside a container.
    SECURITY_DOCKER_VERSION="$DOCKER_SERVER_VERSION"
fi
echo "WORKER_CONTAINER_SECURITY_DOCKER_VERSION=$SECURITY_DOCKER_VERSION"
echo "WORKER_CONTAINER_SECURITY_NCT_VERSION=$SECURITY_NCT_VERSION"
echo "WORKER_CONTAINER_SECURITY_RUNC_VERSION=$SECURITY_RUNC_VERSION"
echo "WORKER_CONTAINER_SECURITY_CONTAINERD_VERSION=$SECURITY_CONTAINERD_VERSION"

if [[ "${CLUSTERMAX_AUDIT_SCOPE:-full}" == "security" ]]; then
    exit 0
fi

# Honor worker scratch dir (overlayfs /tmp rejects enroot whiteouts).
if [[ -n "${CLUSTERMAX_STEP_TMPDIR:-}" && -d "${CLUSTERMAX_STEP_TMPDIR:-}" ]]; then
    export ENROOT_TEMP_PATH="$CLUSTERMAX_STEP_TMPDIR"
    export TMPDIR="$CLUSTERMAX_STEP_TMPDIR"
fi
ENROOT_PATH=$(command -v enroot 2>/dev/null)
if [[ -n "$ENROOT_PATH" ]]; then
    ENROOT_VERSION=$(enroot version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+(\.[0-9]+)?' | head -1)
    echo "WORKER_CONTAINER_ENROOT_INSTALLED=true"
    echo "WORKER_CONTAINER_ENROOT_PATH=$ENROOT_PATH"
    echo "WORKER_CONTAINER_ENROOT_VERSION=${ENROOT_VERSION:-unknown}"

    # enroot import refuses an output path that exists, so reserve a directory.
    ENROOT_SQSH_DIR=$(mktemp -d /tmp/clustermax-enroot-audit-XXXXXX 2>/dev/null)
    if [[ -z "$ENROOT_SQSH_DIR" ]]; then
        echo "WORKER_CONTAINER_ENROOT_IMPORT=failed"
    else
        ENROOT_SQSH="$ENROOT_SQSH_DIR/hello-world.sqsh"
        if command -v timeout >/dev/null 2>&1; then
            timeout 30 enroot import -o "$ENROOT_SQSH" docker://hello-world >/dev/null 2>&1
        else
            enroot import -o "$ENROOT_SQSH" docker://hello-world >/dev/null 2>&1
        fi
        ENROOT_IMPORT_RC=$?
        if [[ "$ENROOT_IMPORT_RC" -eq 0 ]]; then
            echo "WORKER_CONTAINER_ENROOT_IMPORT=pass"
        elif [[ "$ENROOT_IMPORT_RC" -eq 124 ]]; then
            echo "WORKER_CONTAINER_ENROOT_IMPORT=timeout"
        else
            echo "WORKER_CONTAINER_ENROOT_IMPORT=failed"
        fi
        rm -rf "$ENROOT_SQSH_DIR"
    fi
else
    echo "WORKER_CONTAINER_ENROOT_INSTALLED=false"
    echo "WORKER_CONTAINER_ENROOT_PATH="
    echo "WORKER_CONTAINER_ENROOT_VERSION=unknown"
    echo "WORKER_CONTAINER_ENROOT_IMPORT=not-installed"
fi

# Singularity and Apptainer
SINGULARITY_PATH=$(command -v singularity 2>/dev/null || command -v apptainer 2>/dev/null)
if [[ -n "$SINGULARITY_PATH" ]]; then
    if SINGULARITY_RAW=$("$SINGULARITY_PATH" --version 2>/dev/null); then
        SINGULARITY_USABLE=pass
    else
        SINGULARITY_USABLE=broken
    fi
    SINGULARITY_VERSION=$(printf '%s' "$SINGULARITY_RAW" | tr '\n' ' ' | head -c 200)
    echo "WORKER_CONTAINER_SINGULARITY_INSTALLED=true"
    echo "WORKER_CONTAINER_SINGULARITY_PATH=$SINGULARITY_PATH"
    echo "WORKER_CONTAINER_SINGULARITY_VERSION=${SINGULARITY_VERSION:-unknown}"
    echo "WORKER_CONTAINER_SINGULARITY_USABLE=$SINGULARITY_USABLE"
else
    echo "WORKER_CONTAINER_SINGULARITY_USABLE=not_applicable"
    echo "WORKER_CONTAINER_SINGULARITY_INSTALLED=false"
    echo "WORKER_CONTAINER_SINGULARITY_PATH="
    echo "WORKER_CONTAINER_SINGULARITY_VERSION=unknown"
fi
