# ClusterMAX

[English](README.md) | **中文**

`cmax` 是用于审计 GPU 集群配置、健康状态和安全性的命令行工具。

## 快速开始

```bash
# 稳定版
pip install clustermax

# 每日构建版（Nightly）
pip install --pre -U clustermax

# 运行
cmax audit
```

## 运行位置与模式

| 命令 / 模式 | 运行位置 | 原因 | 适用场景 |
|---|---|---|---|
| `cmax audit` / `cmax audit security`（`--slurm`） | Slurm 登录节点（或运行 `slurmctld` 的单节点头节点） | 会在各 GPU 节点调度短时 `srun` 采集任务并查询 Slurm 控制器。在计算节点上运行会触发主机角色警告，因为它处于作业分配内。 | 审计 Slurm 集群（包括 Kubernetes 上的 Slurm 登录 Pod）。 |
| `cmax audit` / `cmax audit security`（`--k8s`） | 任意具备 `kubectl` 访问权限的机器（工作站、跳板机或带 RBAC 权限的 Pod） | 查询 Kubernetes API 并在 GPU 工作节点上创建探针 Pod。在单个工作节点或 Pod 上以独立模式运行会跳过集群级检查。 | 审计 Kubernetes 集群（需要时设置 `KUBECONFIG`）。 |
| `cmax audit --standalone`、`--vm`、`--container`、`--local` | 直接在目标 GPU 主机、虚拟机、容器或本机上运行 | 仅检查本机（GPU、内核、驱动、容器运行时），跳过调度器与横向扩展网络检查。在 Slurm 或 Kubernetes 节点上运行会触发主机角色警告（可用 `--run-here`、`-y` 或显式目标参数覆盖）。 | 审计单台裸金属服务器、虚拟机、容器或工作站，或单独排查某个节点。 |
| `cmax audit review [PATH]` | 任意存有审计产物（`audit.values.json` 或 `audit.out`）的机器 | 离线读取已保存的报告，不执行检查也不连接集群。 | 在本地或 CI（`--no-interactive` / `--command`）中查看历史结果。 |

## 支持的编排器与目标环境

| 编排器 / 目标 | 参数 | 自动检测 | 检测依据 |
|---|---|---|---|
| Slurm | `--slurm` | ✅ | `SLURM_JOB_ID`，或 `PATH` 中存在 `sbatch` |
| Kubernetes | `--k8s` | ✅ | `KUBERNETES_SERVICE_HOST`，或 `kubectl cluster-info` 成功 |
| Kubernetes 上的 Slurm（如 Slinky） | `--slurm` 或 `--k8s` | ✅ | 带 `sbatch` 且 `scontrol ping` 可达的登录 Pod 默认识别为 Slurm；当 Slurm 与 `kubectl` 同时可达时，除非传入 `--slurm`、`--k8s` 或 `-y`，否则交互提示选择 |
| 独立裸金属主机 | `--standalone` | ✅ | Linux 上未检测到编排器、虚拟机或容器时的默认回退 |
| 虚拟机 | `--vm` | ✅ | 未检测到编排器时的 Linux 虚拟机虚拟化特征 |
| 容器 | `--container` | ✅ | 未检测到编排器时的 `/.dockerenv`、`/run/.containerenv` 或容器 cgroup 特征 |
| 本机（macOS） | `--local` | ✅ | 未检测到编排器时的 `Darwin` 系统（Linux GPU 检查会标记为不可用） |

## 目录结构

```text
cmax/                        CLI 入口、目标选择、报告格式化与最低版本同步
cmax/scripts/1-audit/        审计采集脚本（k8s、slurm、standalone）、评分脚本与内置 minimum-versions.json
cmax/scripts/1-audit/checks/ 模块化的网络、GPU 与系统检查
docs/                        技术文档与规范
tests/                       自动化测试套件与测试夹具
tools/                       公开数据检查脚本
```

## 依赖

- Python >= 3.10
- `prompt-toolkit>=3.0.52,<4`
- `PyYAML>=6`
- 开发与测试可选依赖（`dev`）：`build>=1`、`jsonschema>=4`、`pytest>=8`、`pytest-xdist>=3`

## CLI 选项

### 顶层选项（`cmax`）

| 选项 | 说明 |
|---|---|
| `-h`, `--help` | 显示帮助并退出。 |
| `-v`, `-V`, `--version` | 显示已安装版本并退出。 |

### 子命令

| 命令 | 说明 |
|---|---|
| `cmax audit` | 运行完整的集群配置、健康状态和安全审计。 |
| `cmax audit security` | 运行只读安全审计（`versions` 和 `isolation`）。发现严重问题时返回退出码 2。 |
| `cmax audit <profile>` | 运行单个配置项：`versions`、`isolation`、`hardware`、`software`、`containers`、`orchestration`、`networking`、`storage`、`health` 或 `access`。 |
| `cmax audit review [PATH]` | 查看已保存的审计目录、`audit.values.json` 或 `audit.out`（默认打开最新一次审计）。 |

### 审计选项（`cmax audit`、`cmax audit security`、`cmax audit <profile>`）

| 选项 | 说明 |
|---|---|
| `--show` | 仅列出目标包含的检查项，不实际执行。 |
| `--local`, `--vm`, `--container`, `--standalone`, `--slurm`, `--k8s` | 显式指定审计目标（互斥；省略时自动检测）。 |
| `-y`, `--yes` | 自动确认目标、主机角色检查和接口选择，不再提示。 |
| `--run-here` | 即使当前主机像是与目标不匹配的集群节点，也仍在本地继续运行（仍会打印警告）。 |
| `--no-fetch-minimums` | 启动时不拉取线上最低版本表，改用本地缓存或内置版本表评分。 |
| `-v`, `--verbose` | 提高报告详细程度（默认 `-v`，可重复至 `-vvv`）。 |

### NVIDIA GPU 诊断

当工作节点的搜索路径中有 `dcgmi` 时，Slurm 和独立主机审计会运行 `dcgmi diag -r 1`，超时时间为 60 秒。
将 `AUDIT_DCGM_DIAG_R2` 设为 `true` 或 `1` 还会运行 `dcgmi diag -r 2`，超时时间为 15 分钟。
启用二级诊断后，Slurm 为工作节点上的作业步申请的时间从 5 分钟增至 20 分钟。现有作业分配须有足够的剩余时间。

### `cmax audit security` 附加选项

| 选项 | 说明 |
|---|---|
| `--dry-run` | 仅解析安全审计计划，不运行检查。 |
| `-o yaml`, `--output yaml` | 以 YAML 格式输出 `--dry-run` 计划（需配合 `--dry-run`）。 |
| `--output-file PATH` | 将 `--dry-run -o yaml` 结果写入新文件。 |
| `--output-dir DIR` | 将审计日志和报告写入新目录（默认：`~/.clustermax/audit/<timestamp>/`）。 |
| `--exit-zero` | 即使存在严重安全问题也返回退出码 0。 |

### 查看选项（`cmax audit review [PATH]`）

| 选项 | 说明 |
|---|---|
| `-v`, `--verbose` | 提高报告详细程度（默认 `-v`，可重复至 `-vvv`）。 |
| `--command COMMAND` | 执行 `summary`、`all`、`passes`、`show`、`find`、`raw`、`diff PATH` 或 `paths` 后退出，可重复指定。 |
| `--no-interactive` | 打印已保存的审计报告并退出，不进入交互式提示符。 |

## 安全审计版本表

评分所用的最低版本和厂商安全公告发布在 [ClusterMAX 最低版本表](https://www.clustermax.ai/minimum-versions)。

每次实时运行 `cmax audit` 时，CLI 都会在启动阶段从 [minimum-versions.json](https://semianalysisai.github.io/ClusterMAX/minimum-versions.json) 拉取最新的机器可读版本表，并缓存到 `~/.cache/clustermax/`（或 `$XDG_CACHE_HOME/clustermax/`）。在离线环境或传入 `--no-fetch-minimums` 时，CLI 会使用缓存表或包内自带的版本表进行评分。如果 CLI 版本早于该版本表的 schema 版本，会继续使用内置版本表，并提示更新 clustermax。

## YAML 计划示例

```console
$ cmax audit security --vm --dry-run -o yaml
# Resolved dry-run plan for cmax audit security.
# Only the core audit manifest is enabled; unrelated tests are summarized.
version: 4
manifest_selection:
  enabled:
  - audit.audit
  disabled_count: 0
  disabled_by_phase:
    audit: 0
audit_profile:
  name: security
  dry_run: true
  command: cmax audit security
  target:
    selection: explicit
    environment: vm
    harness: standalone
  scope:
    core_collector: true
    checks:
      fabric: true
      gpu: false
      system: false
    general_findings_report: false
    standard_report: true
  artifacts:
  - audit.out
  - audit.values.json
  checks:
  - securityVersions.amdDriver.status
  - provider.vclusterTenancy.mode
  - securityVersions.nvidiaDriver.status
  - securityVersions.nvidiaContainerToolkit.status
  - securityVersions.cudaToolkit.status
  - securityVersions.runc.status
  - securityVersions.containerd.status
  - securityVersions.docker.status
  - securityVersions.connectxFirmware.status
  - securityVersions.dcgm.status
  - securityVersions.dcgmExporter.status
  - securityVersions.snap4Container.status
  - securityVersions.virtioNetBluefield.status
  - securityVersions.virtioNetBluefield.exposure
  - securityVersions.dpuHostIsolation.status
  - security.januscape.status
  - security.kvmSvm.status
  - security.guestKernel.newerInstalled
  - security.ubuntuNobleKernelMinimum.status
  - security.guestKernel.ubuntuCveStatus
  - security.fragnesia.status
  - security.badEpoll.status
  - security.sctpSendall.status
  - security.pwnescape.status
  - security.slurmGpuDeviceIsolation.status
  - qemu-virtio-serial
  - vmscape
  - observability-isolation
  - bmc-ipmi
  - ingress-nginx-cve-2025-1974
  - ufm-profile
  - pcie-passthrough
  - nvlink-boundary
  - mig-side-channel
  - gpu-ecc-rowhammer
  - nvidia-cdi-hook-monitoring
  - ray-dashboard-exposure
  - aistore
  - ssh-pq-kex
  - ssh-pq-host-key
  - tls-pq-kex
  - tls-legacy
```
