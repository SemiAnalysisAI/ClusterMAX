# Slurm worker evidence

The Slurm audit (`cmax/scripts/1-audit/cluster-audit-slurm.sh`) streams
`host-check.sh` over `srun` stdin using `/usr/bin/env` by absolute path to
collect compute-node evidence for slurmd, CUDA home, geolocation, NHC,
monitoring placement, and InfiniBand control-plane access. SSH checks run from
one compute node to another.

Reports record the collection scope (`slurmdCheckScope`, `checkScope`,
`nhcCheckScope`, `exporterCheckScope`, `ibSmKeyCheckScope`, `sshCheckScope`,
and `runtimeScope`). A successful worker step proves that slurmd launched work
even when the task PID namespace hides the daemon. NHC evidence from a
login-node fallback is labeled `head-fallback`. Remote subnet-manager key state
remains `unverified` unless `opensm` is running locally and its configuration
file is readable. Geolocation reports worker egress IP metadata.

Supplemental Python checks (`vboost.py`, `virtio-net-check.py`,
`platform_config.py`, `nic-topology-check.py`, `hbm_memory_exposure.py`,
`gpu_runtime_exposure.py`, `storage_config.py`, and `vf-interface-exposure.py`)
stream their source over `srun --overlap --input=all --label` via
`checks/_fanout.py`. GPU-reading checks request `--gres=gpu:<N>` from
`scontrol show job -d`, and `join_srun_labeled_output` reassembles chunked
1024-byte `srun` records while preserving unlabeled lines such as SUNK job
banners. Missing worker output leaves the check unverified.

Both `cmax audit` and `cmax audit security` run the same
`cluster-audit-slurm.sh` collector, which sources `security-fleet.sh` to merge
fleet security evidence. The separate security-only collectors were removed;
the security profile filters the reported checks while public hardware and
networking check flags (such as `--skip-scale-out` and `--skip-rdma-iommu` in
`platform_config.py`) remain available.

Unit tests in `tests/audit/` execute extracted shell collector blocks with stub
commands via `bashtest.py` and verify command construction, scope parity, and
driver, kernel, and NVLink regressions offline.
