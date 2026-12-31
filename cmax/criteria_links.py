"""Stable links from audit checks to the public evaluation criteria."""

from __future__ import annotations


CRITERIA_URL = "https://www.clustermax.ai/criteria"
REFERENCE_LABEL = "ClusterMAX evaluation criteria"

_SECURITY_PATCHING = (
    "security-every-component-patched-to-at-least-the-published-clustermax-"
    "minimum-version-covering-the-gpu-driver-container-runtime-nic-and-dpu-"
    "firmware-and-host-packages"
)
_SECURITY_ESCALATION = (
    "security-protection-against-container-escalation-vulnerabilities"
)
_SECURITY_ISOLATION = (
    "security-strong-isolation-between-tenants-with-dedicated-nodes-per-"
    "tenant-namespace-or-container-only-isolation-is-not-enough-vcluster-"
    "private-nodes-or-standalone-pass-and-vcluster-on-nodes-synced-from-the-"
    "host-cluster-fails"
)
_SECURITY_SSH_PQ = (
    "security-ssh-servers-offer-only-post-quantum-key-exchange-ml-kem-or-"
    "sntrup761-hybrids-and-host-key-ml-dsa-hybrid-methods-a-method-nist-"
    "deprecated-on-december-30-2026-x25519-ed25519-p-256-dsa-sha-1-fails-"
    "and-other-classical-methods-warn"
)
_SECURITY_UFM = (
    "security-infiniband-csps-enable-the-ufm-secured-bare-metal-cloud-profile-"
    "providing-a-comprehensive-set-of-security-features-required-for-secure-"
    "multi-tenant-cloud-environments"
)
_LIFECYCLE_GPU_DIRECT = (
    "lifecycle-out-of-the-box-gpudirect-rdma-between-nic-and-gpu-setup"
)
_LIFECYCLE_DRIVERS = (
    "lifecycle-out-of-the-box-ib-rocev2-and-nvidia-drivers-configuration"
)
_ORCHESTRATION_USERS = "orchestration-easy-process-for-adding-new-cluster-users"
_ORCHESTRATION_RBAC = "orchestration-rbac-and-sso-implementation"
_ORCHESTRATION_SSH = "orchestration-no-ssh-key-copying-required"
_ORCHESTRATION_CUDA = (
    "orchestration-cuda-visible-devices-properly-configured"
)
_ORCHESTRATION_TOPOLOGY = (
    "orchestration-out-of-the-box-slurm-topology-configuration"
)
_ORCHESTRATION_MODULES = "orchestration-slurm-modules-availability"
_ORCHESTRATION_PYXIS = "orchestration-pyxis-container-plugin-support"
_STORAGE_RWX = (
    "storage-storage-integration-with-kubernetes-for-pvcs-storage-class-"
    "including-readwritemany-rwx-pvcs"
)
_NETWORKING_IB_ROCE = "networking-infiniband-or-rocev2-support"
_NETWORKING_TOPOLOGY = "networking-out-of-the-box-slurm-topology-configuration"
_NETWORKING_NCCL_AUTOCONFIG = (
    "networking-nccl-min-nchannels-nccl-proto-nccl-algo-not-set-auto-"
    "configuration"
)
_MONITORING_NCU = "monitoring-ncu-profiling-available-for-all-users"
_MONITORING_HEALTH = "monitoring-automated-active-and-passive-health-checks"
_MONITORING_GRAFANA = "monitoring-out-of-the-box-detailed-managed-grafana"
_MONITORING_DCGM = (
    "monitoring-dcgm-health-checks-plugged-into-the-slurm-healthcheckprogram"
)
_MONITORING_SACCT = (
    "monitoring-sacct-integration-for-job-accounting-and-resource-utilization"
)


# Some release checks are more granular than the public requirements. Those
# checks point to the owning public category instead of claiming that a nearby
# requirement is an exact match.
_CHECK_ANCHORS = {
    "securityVersions.amdDriver.status": _SECURITY_PATCHING,
    "qemu-virtio-serial": _SECURITY_ISOLATION,
    "vmscape": _SECURITY_ISOLATION,
    "observability-isolation": _SECURITY_ISOLATION,
    "thp_madvise.status": "lifecycle",
    "static_hugepages.status": "lifecycle",
    "hugepage_allocation.status": "lifecycle",
    "gpu_fabric.status": _LIFECYCLE_DRIVERS,
    "storage_config.status": "storage",
    "k8s_scheduling.status": "orchestration",
    "operators.gpuOperator.installed": _LIFECYCLE_DRIVERS,
    "operators.workloadSchedulers": "orchestration",
    "slurm.slinkyControllerSeparate": "orchestration",
    "operators.mpiOperator": "orchestration",
    "tenant_pod_defaults.status": "orchestration",
    "tenant_pod_defaults.checks.memlock.status": "lifecycle",
    "tenant_pod_defaults.checks.shm.status": "lifecycle",
    "tenant_pod_defaults.checks.rdmaDevices.status": _LIFECYCLE_GPU_DIRECT,
    "tenant_pod_defaults.checks.gdrcopyDevice.status": _LIFECYCLE_GPU_DIRECT,
    "tenant_pod_defaults.checks.tunedPodAdmission.status": "orchestration",
    "securityVersions.nvidiaDriver.status": _SECURITY_PATCHING,
    "securityVersions.nvidiaContainerToolkit.status": _SECURITY_PATCHING,
    "securityVersions.cudaToolkit.status": _SECURITY_PATCHING,
    "securityVersions.runc.status": _SECURITY_PATCHING,
    "securityVersions.containerd.status": _SECURITY_PATCHING,
    "securityVersions.docker.status": _SECURITY_PATCHING,
    "securityVersions.connectxFirmware.status": _SECURITY_PATCHING,
    "securityVersions.dcgm.status": _SECURITY_PATCHING,
    "securityVersions.dcgmExporter.status": _SECURITY_PATCHING,
    "securityVersions.snap4Container.status": _SECURITY_PATCHING,
    "securityVersions.virtioNetBluefield.status": _SECURITY_PATCHING,
    "securityVersions.virtioNetBluefield.exposure": _SECURITY_ISOLATION,
    "securityVersions.dpuHostIsolation.status": _SECURITY_ISOLATION,
    "security.januscape.status": _SECURITY_ESCALATION,
    "security.kvmSvm.status": _SECURITY_PATCHING,
    "security.guestKernel.newerInstalled": _SECURITY_PATCHING,
    "security.guestKernel.ubuntuCveStatus": _SECURITY_PATCHING,
    "security.ubuntuNobleKernelMinimum.status": _SECURITY_PATCHING,
    "security.fragnesia.status": _SECURITY_PATCHING,
    "security.badEpoll.status": _SECURITY_PATCHING,
    "security.pwnescape.status": _SECURITY_PATCHING,
    "security.slurmGpuDeviceIsolation.status": _SECURITY_ISOLATION,
    "security.sctpSendall.status": _SECURITY_PATCHING,
    "gpu_controls.vboost.status": "lifecycle",
    "networking.rdmaType": _NETWORKING_IB_ROCE,
    "networking.nicFabric.computeFabricClass": _NETWORKING_IB_ROCE,
    "operators.networkOperator.installed": _LIFECYCLE_DRIVERS,
    "containers.nvidiaContainerToolkit": _LIFECYCLE_DRIVERS,
    "containers.workerCheckOk": "orchestration",
    "containers.pyxisRuntimeWorks": _ORCHESTRATION_PYXIS,
    "containers.enroot": "orchestration",
    "containers.enrootImportWorks": "orchestration",
    "containers.dockerOnWorkers": "orchestration",
    "containers.dockerUsable": "orchestration",
    "containers.singularity": "orchestration",
    "containers.singularityUsable": "orchestration",
    "software.nvhpc.status": _LIFECYCLE_DRIVERS,
    "software.ncu.installed": _MONITORING_NCU,
    "software.ncu.profilingEnabled": _MONITORING_NCU,
    "software.lmod.modulesStatus": _ORCHESTRATION_MODULES,
    "software.ubuntuMirror.status": "lifecycle",
    "software.cudaVisibleDevicesStatus": _ORCHESTRATION_CUDA,
    "software.nccl.installed": "networking",
    "software.mpi.srunPmixAvailable": (
        "networking-mpi-distribution-using-higher-performance-hpc-x-mpirun"
    ),
    "software.perf.installed": "monitoring",
    "software.perf.perfEventParanoid": "monitoring",
    "software.perf.kptrRestrict": "monitoring",
    "gpus.driverVersion": _LIFECYCLE_DRIVERS,
    "gpus.gdrcopy.installed": _LIFECYCLE_GPU_DIRECT,
    "gpus.gpuDirectRdmaPath": _LIFECYCLE_GPU_DIRECT,
    "gpus.gpuDirectRdmaPath.nvidiaPeermemLegacy": _LIFECYCLE_GPU_DIRECT,
    "gpus.pcieAcs.enabled": "lifecycle",
    "gpus.thermals.status": "reliability",
    "computeNodeCpu.governors": "lifecycle",
    "gpu_controls.vboost.allowed": "lifecycle",
    "hbm_memory_exposure.status": "lifecycle",
    "kubelet_cpu_manager_policy.status": _SECURITY_ISOLATION,
    "provider.vclusterTenancy.mode": _SECURITY_ISOLATION,
    "vm_iommu.status": "lifecycle",
    "arm_smmu_virtualization.status": "lifecycle",
    "nccl_topo_file.status": _NETWORKING_TOPOLOGY,
    "nccl_ib_qps.status": "networking",
    "networking.topologyConfigured": _ORCHESTRATION_TOPOLOGY,
    "networking.binPacking": "orchestration",
    "networking.gangScheduling": "orchestration",
    "networking.hcaNamingValid": "networking",
    "networking.ingress.controller": "networking",
    "networking.loadBalancer.type": "networking",
    "networking.ncclAutoConfig": _NETWORKING_NCCL_AUTOCONFIG,
    "networking.ibTenantIsolation": "security-pkeys-set-for-infiniband-tenants",
    "storage.rwxStatus": _STORAGE_RWX,
    "storage.defaultClassStatus": _STORAGE_RWX,
    "healthChecks.nhcInstalled": _MONITORING_HEALTH,
    "healthChecks.prologFast": "orchestration",
    "healthChecks.monitoringStack.dcgmExporter": _MONITORING_GRAFANA,
    "healthChecks.dcgmInstalled": _MONITORING_DCGM,
    "healthChecks.dcgmSlurm": _MONITORING_DCGM,
    "access.sudoAvailable": "orchestration",
    "access.userManagement": _ORCHESTRATION_USERS,
    "access.sshToComputeNodes": _ORCHESTRATION_SSH,
    "access.externalIdp.detected": _ORCHESTRATION_RBAC,
    "access.rbac.summary": _ORCHESTRATION_RBAC,
    "access.slurmCommandsOk": "orchestration",
    "access.helm.status": "orchestration",
    "slurm.accounting.sacctAvailable": _MONITORING_SACCT,
    "resourceLimits": "orchestration",
    "bmc-ipmi": _SECURITY_ISOLATION,
    "ingress-nginx-cve-2025-1974": _SECURITY_ISOLATION,
    "ufm-profile": _SECURITY_UFM,
    "pcie-passthrough": _SECURITY_ISOLATION,
    "nvlink-boundary": _SECURITY_ISOLATION,
    "mig-side-channel": _SECURITY_ISOLATION,
    "gpu-ecc-rowhammer": _SECURITY_ISOLATION,
    "nvidia-cdi-hook-monitoring": _SECURITY_ISOLATION,
    "ray-dashboard-exposure": _SECURITY_ISOLATION,
    "aistore": _SECURITY_ISOLATION,
    "ssh-pq-kex": _SECURITY_SSH_PQ,
    "ssh-pq-host-key": _SECURITY_SSH_PQ,
    "tls-pq-kex": "security",
    "tls-legacy": "security",
}


def audit_check_url(check_key: str) -> str | None:
    """Return the public category or requirement permalink for a CLI check."""
    anchor = _CHECK_ANCHORS.get(check_key)
    return f"{CRITERIA_URL}#{anchor}" if anchor else None
