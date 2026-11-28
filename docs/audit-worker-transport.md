# Audit worker transport

Slurm Python checks stream source to each worker through standard input (`srun
--overlap --input=all --label -N <nodes> --ntasks-per-node=1 python3 -`).
Workers need `python3` and do not require the controller checkout or its virtual
environment. Checks that query GPUs inspect `scontrol show job -d
<SLURM_JOB_ID>` and add `--gres=gpu:<min_per_node>` so workers inside an
allocation can see the job's GPUs. Shell worker steps in
`cluster-audit-slurm.sh` and `security-fleet.sh` stream scripts over standard
input (`bash -s`) and invoke `/usr/bin/env` by absolute path.

Because `srun` forwards task output in 1024-byte chunks that can interleave
across tasks, `checks/_fanout.py` passes `--label` and reassembles each task's
chunked lines before parsing JSON records. Unlabeled lines, such as SUNK job
dashboard banners, are preserved on their own lines so labeled worker records
still parse. An unavailable worker produces missing evidence, and the collector
never substitutes login-node observations for worker observations.

Primary `scontrol` inventory preserves all partition memberships. Login-node SSH
probes select both workers from the requested GPU partition. When partition
membership is missing, the probe skips launching a step and leaves the result
unknown. Allocation-scoped probes stay inside the existing allocation.

Kubernetes GPU node discovery in `checks/_fanout.py` accepts `nvidia.com/gpu`
scalar capacity, `nvidia.com/gpu.count` DRA labels, and `amd.com/gpu` capacity
(with `amd.com/gpu.*` and `beta.amd.com/gpu.*` metadata labels), and supports
vendor filtering on mixed clusters. Kubernetes fan-out runs with bounded
concurrency (`MAX_K8S_FANOUT_WORKERS = 8`) and respects positive
`CLUSTERMAX_AUDIT_K8S_MAX_HOST_CHECKS` caps.

The HBM transport (`checks/system/hbm_memory_exposure.py`) accepts an explicit
`worker_source` parameter. Other passive host collectors, such as
`checks/system/hugepages.py`, reuse its pod creation, read-only host mounts,
timeout, and cleanup paths. CPU Manager policy remains Kubernetes-only.

The fan-out and HBM test suites (`tests/audit/test_fanout.py`,
`tests/audit/test_hbm_memory_exposure.py`, and `tests/audit/test_hugepages.py`)
cover command construction, per-node `--gres` sizing, labeled `srun` chunk
reassembly and SUNK banners, vendor labels, errors, missing worker output, and
Kubernetes fan-out behavior. Live cluster validation remains necessary before
release.
