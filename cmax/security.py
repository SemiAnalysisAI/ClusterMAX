from __future__ import annotations

import importlib.util
import json
import os
import platform
import re
import shutil
import subprocess
import sys
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path
from types import ModuleType
from typing import Any, Callable, Iterable

from cmax import minimum_links, report_style, runtime_paths
from cmax.yaml_support import load_yaml_module


PASS = "pass"
WARNING = "warning"
CRITICAL = "critical"
# Excluded from pass/fail counts when a check does not apply to this hardware.
NOT_APPLICABLE = "not_applicable"
REPO_ENV = "CLUSTERMAX_REPO_ROOT"

MINIMUMS_READER_RELATIVE = str(runtime_paths.MINIMUMS_READER_RELATIVE)
MINIMUMS_TABLE_RELATIVE = str(runtime_paths.MINIMUMS_TABLE_RELATIVE)
# Path override read by both the CLI and collector subprocesses.
MINIMUMS_ENV = "CLUSTERMAX_MINIMUM_VERSIONS"


class SecurityAuditError(RuntimeError):
    pass


@dataclass(frozen=True)
class SecurityTarget:
    harness: str
    environment: str
    explicit: bool = False


@dataclass(frozen=True)
class SecurityReference:
    label: str
    url: str


@dataclass(frozen=True)
class SecurityCheck:
    id: str
    title: str
    status: str
    observed: str
    importance: str
    assessment: str
    remediation: str
    documentation: str
    references: tuple[SecurityReference, ...]
    grace_period: bool = False
    grace_note: str = ""


@dataclass(frozen=True)
class CheckSpec:
    id: str
    title: str
    importance: str
    remediation: str
    references: tuple[SecurityReference, ...]
    evaluate: Callable[[dict[str, Any]], tuple[str, str, str]]


def _references(*items: tuple[str, str]) -> tuple[SecurityReference, ...]:
    return tuple(SecurityReference(label, url) for label, url in items)


_CONNECTX_REMEDIATION = (
    "Apply the fixed NVIDIA firmware release for every detected ConnectX or "
    "BlueField device. Check the active firmware on each device after vendor-required "
    "activation. Request provider evidence for devices hidden from the tenant."
)


_GUEST_KERNEL_UBUNTU_TITLE = "Active kernel version and Ubuntu CVE status"
_GUEST_KERNEL_UBUNTU_IMPORTANCE = (
    "Installed kernel fixes provide no protection until the fixed kernel is running, "
    "and the newest installed kernel can remain vulnerable."
)
_GUEST_KERNEL_UBUNTU_REMEDIATION = (
    "Install a supported Ubuntu kernel fix, reboot into it, and confirm the running "
    "release after startup."
)
_GUEST_KERNEL_UBUNTU_REFERENCES = _references(
    (
        "Ubuntu security updates",
        "https://documentation.ubuntu.com/security/security-updates/",
    ),
    ("Ubuntu kernel update guidance", "https://ubuntu.com/security/notices"),
)
# The kernel CVEs come from the minimum table, so the check links the CVEs
# that the host fails instead of a fixed list.
_UBUNTU_CVE_ID = re.compile(r"CVE-\d{4}-\d{4,}")


def _guest_kernel_ubuntu_references(audit: Any) -> tuple[SecurityReference, ...]:
    vulnerable = _get(audit, "security.guestKernel.ubuntuVulnerableCves")
    cves = sorted(
        {
            str(cve) for cve in vulnerable
            if isinstance(cve, str) and _UBUNTU_CVE_ID.fullmatch(cve)
        } if isinstance(vulnerable, list) else set(),
        key=lambda cve: tuple(int(part) for part in cve.split("-")[1:]),
    )
    return (
        *_GUEST_KERNEL_UBUNTU_REFERENCES,
        *(SecurityReference(cve, f"https://ubuntu.com/security/{cve}") for cve in cves),
    )


def _command_ok(command: list[str], *, timeout: float = 5.0) -> bool:
    try:
        return (
            subprocess.run(
                command,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=timeout,
            ).returncode
            == 0
        )
    except (OSError, subprocess.TimeoutExpired):
        return False


def _inside_container() -> bool:
    if Path("/.dockerenv").exists() or Path("/run/.containerenv").exists():
        return True
    for path in (Path("/proc/1/cgroup"), Path("/proc/self/cgroup")):
        try:
            value = path.read_text(errors="replace").lower()
        except OSError:
            continue
        if any(
            token in value
            for token in ("docker", "containerd", "kubepods", "libpod", "lxc")
        ):
            return True
    return bool(os.environ.get("container"))


def _systemd_vm_status() -> bool | None:
    command = shutil.which("systemd-detect-virt")
    if not command:
        return None
    try:
        returncode = subprocess.run(
            [command, "--quiet", "--vm"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=5.0,
        ).returncode
    except (OSError, subprocess.TimeoutExpired):
        return None
    if returncode == 0:
        return True
    if returncode == 1:
        return False
    return None


def _inside_vm() -> bool:
    systemd_status = _systemd_vm_status()
    if systemd_status is not None:
        return systemd_status
    dmi_paths = (
        Path("/sys/class/dmi/id/product_name"),
        Path("/sys/class/dmi/id/sys_vendor"),
        Path("/sys/class/dmi/id/board_vendor"),
    )
    markers = (
        "kvm",
        "qemu",
        "vmware",
        "virtualbox",
        "xen",
        "amazon ec2",
        "google compute engine",
        "microsoft corporation",
    )
    for path in dmi_paths:
        try:
            if any(
                marker in path.read_text(errors="replace").lower() for marker in markers
            ):
                return True
        except OSError:
            continue
    return False


def local_environment() -> str:
    """Return the detected kind of this host: container, vm, local, or bare-metal."""
    if _inside_container():
        return "container"
    if _inside_vm():
        return "vm"
    if platform.system() == "Darwin":
        return "local"
    return "bare-metal"


def _local_target(*, explicit: bool) -> SecurityTarget:
    return SecurityTarget("standalone", local_environment(), explicit)


def _slurm_login_pod() -> bool:
    return bool(
        shutil.which("sbatch")
        and shutil.which("scontrol")
        and _command_ok(["scontrol", "ping"])
    )


def detect_target(explicit: str | None = None) -> SecurityTarget:
    if explicit:
        if explicit in {"slurm", "k8s"}:
            return SecurityTarget(explicit, explicit, True)
        if explicit == "local":
            return _local_target(explicit=True)
        if explicit in {"vm", "container", "standalone"}:
            environment = "bare-metal" if explicit == "standalone" else explicit
            return SecurityTarget("standalone", environment, True)
        raise SecurityAuditError(f"unsupported security audit target: {explicit}")

    override = os.environ.get("CLUSTERMAX_HARNESS")
    standalone_override = False
    if override:
        override = override.strip().lower()
        if override not in {"slurm", "k8s", "standalone"}:
            raise SecurityAuditError(f"invalid harness override '{override}'")
        if override != "standalone":
            return SecurityTarget(override, override, True)
        standalone_override = True

    if not standalone_override:
        if os.environ.get("SLURM_JOB_ID"):
            return SecurityTarget("slurm", "slurm")
        if os.environ.get("KUBERNETES_SERVICE_HOST"):
            # Slurm on Kubernetes (for example Slinky) runs login nodes as
            # pods. A pod that reaches a Slurm controller is a Slurm login node.
            if _slurm_login_pod():
                return SecurityTarget("slurm", "slurm")
            return SecurityTarget("k8s", "k8s")
        if shutil.which("sbatch"):
            return SecurityTarget("slurm", "slurm")
        if shutil.which("kubectl") and _command_ok(["kubectl", "get", "--raw", "/version"]):
            return SecurityTarget("k8s", "k8s")
    return _local_target(explicit=standalone_override)


def _runtime_is_valid(root: Path) -> bool:
    return runtime_paths.audit_runner(root).is_file()


def _runtime_at(candidate: Path) -> Path | None:
    for root in (candidate, candidate / "cmax"):
        resolved = root.resolve()
        if _runtime_is_valid(resolved):
            return resolved
    return None


def find_runtime_root(explicit: str | None = None) -> Path:
    configured = explicit or os.environ.get(REPO_ENV)
    if configured:
        configured_root = Path(configured).expanduser().resolve()
        root = _runtime_at(configured_root)
        if root is not None:
            return root
        source = "--repo" if explicit else REPO_ENV
        raise SecurityAuditError(
            f"{source} does not contain the security audit runtime: {configured_root}"
        )

    candidates: list[Path] = []
    cwd = Path.cwd().resolve()
    candidates.extend((cwd, *cwd.parents))
    try:
        candidates.append(runtime_paths.package_runtime_root())
    except RuntimeError:
        pass

    seen: set[Path] = set()
    for candidate in candidates:
        resolved = candidate.resolve()
        if resolved in seen:
            continue
        seen.add(resolved)
        root = _runtime_at(resolved)
        if root is not None:
            return root
    raise SecurityAuditError(
        "security audit runtime not found. Reinstall clustermax or run from a ClusterMAX checkout."
    )


def build_security_plan(runtime_root: Path, target: SecurityTarget) -> dict[str, Any]:
    from cmax import audit_report

    yaml = load_yaml_module(runtime_root)
    config_path = runtime_root / "cmax.yaml"
    try:
        config = yaml.safe_load(config_path.read_text()) or {}
    except OSError as exc:
        raise SecurityAuditError(
            f"security audit configuration not found: {config_path}"
        ) from exc
    except yaml.YAMLError as exc:
        raise SecurityAuditError(
            f"invalid security audit configuration: {config_path}: {exc}"
        ) from exc

    phases = config.get("phase")
    if config.get("version") != 4 or not isinstance(phases, dict):
        raise SecurityAuditError(
            f"security audit configuration is not a version 4 cmax.yaml: {config_path}"
        )
    disabled_by_phase: dict[str, int] = {}
    for phase_name, tests in phases.items():
        if not isinstance(tests, dict):
            raise SecurityAuditError(
                f"security audit configuration has an invalid {phase_name} phase"
            )
        enabled_count = int(phase_name == "audit" and "audit" in tests)
        disabled_by_phase[phase_name] = len(tests) - enabled_count
    checks = audit_report.list_check_specs(
        runtime_root,
        category="security",
        harness=target.harness,
    )

    return {
        "version": 4,
        "manifest_selection": {
            "enabled": ["audit.audit"],
            "disabled_count": sum(disabled_by_phase.values()),
            "disabled_by_phase": disabled_by_phase,
        },
        "audit_profile": {
            "name": "security",
            "dry_run": True,
            "command": "cmax audit security",
            "target": {
                "selection": "explicit" if target.explicit else "auto-detected",
                "environment": target.environment,
                "harness": target.harness,
            },
            "scope": {
                "core_collector": True,
                "checks": {
                    "fabric": True,
                    "gpu": False,
                    "system": target.harness == "k8s",
                },
                "general_findings_report": False,
                "standard_report": True,
            },
            "artifacts": ["audit.out", "audit.values.json"],
            "checks": [check.key for check in checks],
        },
    }


def format_security_plan_yaml(
    target: SecurityTarget, *, repo: str | None = None
) -> str:
    runtime_root = find_runtime_root(repo)
    yaml = load_yaml_module(runtime_root)
    plan = build_security_plan(runtime_root, target)
    header = (
        "# Resolved dry-run plan for cmax audit security.\n"
        "# Only the core audit manifest is enabled; unrelated tests are summarized.\n"
    )
    return header + yaml.safe_dump(plan, sort_keys=False)



def _ubuntu_kernel_cve_group_paths(document: Any) -> set[str]:
    """Return the GA row path of every Ubuntu kernel CVE group in a table.

    This mirrors `groups()` in the audit's ubuntu_kernel_cves.py: a group is
    named by the `kernelGroup` of its rows, or is one `linux` row that allows
    an unfixed tracker state.
    """
    found: set[str] = set()
    components = document.get("components") if isinstance(document, dict) else None
    for component in ("ubuntuJammy", "ubuntuNoble", "ubuntuResolute"):
        block = components.get(component) if isinstance(components, dict) else None
        packages = block.get("packages") if isinstance(block, dict) else None
        if not isinstance(packages, dict):
            continue
        for key, entry in packages.items():
            if not isinstance(entry, dict):
                continue
            group = entry.get("kernelGroup")
            if isinstance(group, str) and group:
                found.add(f"components.{component}.packages.{group}")
            elif entry.get("allowUnfixed") is True and entry.get("package") == "linux":
                found.add(f"components.{component}.packages.{key}")
    return found

def _get(data: dict[str, Any], path: str, default: Any = None) -> Any:
    current: Any = data
    for part in path.split("."):
        if not isinstance(current, dict) or part not in current:
            return default
        current = current[part]
    return current


def _display(value: Any) -> str:
    if isinstance(value, bool):
        return str(value).lower()
    if value is None:
        return "not collected"
    if isinstance(value, (dict, list)):
        return json.dumps(value, sort_keys=True)
    return str(value)


def _grace_details(value: Any) -> tuple[bool, str]:
    if isinstance(value, list):
        # Per-CVE grace records, such as security.guestKernel.ubuntuCveGracePeriods.
        policies = [
            item.get("policy")
            for item in value
            if isinstance(item, dict) and isinstance(item.get("policy"), dict)
        ]
        active = [policy for policy in policies if policy.get("active") is True]
        if not active:
            return False, ""
        notes = [str(policy.get("message") or "").strip() for policy in active]
        return True, " ".join(dict.fromkeys(note for note in notes if note))
    if not isinstance(value, dict):
        return False, ""
    grace = value.get("gracePeriod")
    if not isinstance(grace, dict) or grace.get("active") is not True:
        return False, ""
    return True, str(grace.get("message") or "").strip()


def _version_evaluator(path: str) -> Callable[[dict[str, Any]], tuple[str, str, str]]:
    def evaluate(audit: dict[str, Any]) -> tuple[str, str, str]:
        verdict = _get(audit, path)
        if not isinstance(verdict, dict):
            return (
                WARNING,
                "not collected",
                "The component version was not available, so exposure cannot be ruled out.",
            )
        status = str(verdict.get("status") or "unknown").lower()
        version = _display(verdict.get("version"))
        minimum = _display(verdict.get("minimum"))
        observed = f"observed version {version}; minimum version {minimum}"
        detail = str(verdict.get("detail") or "")
        if status in {"not_applicable", "not-applicable"}:
            return (
                NOT_APPLICABLE,
                observed,
                detail or "The component is not applicable to this host.",
            )
        if status == "pass":
            suffix = detail or (
                "The observed version meets the minimum version."
            )
            return PASS, observed, suffix
        if status == "fail":
            return (
                CRITICAL,
                observed,
                detail or "The observed version is below the published minimum version.",
            )
        return (
            WARNING,
            observed,
            detail
            or "The host version could not be verified, so exposure cannot be ruled out.",
        )

    return evaluate


def _connectx_firmware(audit: dict[str, Any]) -> tuple[str, str, str]:
    verdict = _get(audit, "securityVersions.connectxFirmware")
    if not isinstance(verdict, dict):
        return (
            WARNING,
            "not collected",
            "The NIC firmware inventory was unavailable, so exposure cannot be ruled out.",
        )

    status = str(verdict.get("status") or "unknown").lower()
    minimum = _display(verdict.get("minimum"))
    raw_devices = verdict.get("devices")
    devices = raw_devices if isinstance(raw_devices, list) else []

    def matching_devices(wanted: set[str]) -> list[str]:
        return [
            f"{_display(device.get('device'))}={_display(device.get('version'))}"
            for device in devices
            if isinstance(device, dict)
            and str(device.get("status") or "unknown").lower() in wanted
        ]

    if status in {"not_applicable", "not-applicable"}:
        return (
            NOT_APPLICABLE,
            "no applicable devices",
            "No NVIDIA ConnectX or BlueField firmware was present in the completed inventory.",
        )

    if not devices:
        return (
            WARNING,
            f"observed version not collected; minimum version {minimum}",
            "The NIC firmware inventory was unavailable, so exposure cannot be ruled out.",
        )

    failing = matching_devices({"fail"})
    unknown = matching_devices({"unknown"})
    if status == "fail":
        observed = (
            f"{len(failing)} of {len(devices)} devices below minimum: "
            f"{', '.join(failing)}; minimum version {minimum}"
        )
        return (
            CRITICAL,
            observed,
            "The named devices are below the published firmware minimum version. "
            "Version evidence does not establish VF command-interface access or exploitation.",
        )
    if status == "pass":
        grace_active, grace_note = _grace_details(verdict)
        if grace_active:
            grace_devices = [
                device
                for device in devices
                if isinstance(device, dict) and _grace_details(device)[0]
            ]
            listed = ", ".join(
                f"{_display(device.get('device'))}={_display(device.get('version'))}"
                for device in grace_devices
            )
            detail = str((grace_devices[0] if grace_devices else {}).get("detail") or "")
            return (
                PASS,
                f"observed version {listed or 'firmware'}; minimum version {minimum} "
                "during vendor update window",
                detail or grace_note,
            )
        return (
            PASS,
            f"observed versions for all {len(devices)} devices meet minimum version {minimum}",
            "Every detected ConnectX or BlueField device meets the published firmware minimum version.",
        )

    if unknown:
        observed = (
            f"{len(unknown)} of {len(devices)} devices unverified: "
            f"{', '.join(unknown)}; minimum version {minimum}"
        )
    else:
        device_label = "device" if len(devices) == 1 else "devices"
        observed = (
            f"inventory incomplete after {len(devices)} collected {device_label}; "
            f"minimum version {minimum}"
        )
    return (
        WARNING,
        observed,
        "One or more NIC firmware versions could not be verified, so exposure cannot be ruled out.",
    )


def _status_evaluator(
    path: str,
    *,
    critical: set[str],
    warning: set[str],
    passing: set[str],
    missing_assessment: str,
) -> Callable[[dict[str, Any]], tuple[str, str, str]]:
    def evaluate(audit: dict[str, Any]) -> tuple[str, str, str]:
        value = _get(audit, path)
        normalized = str(value).strip().lower() if value is not None else ""
        parent = _get(audit, path.rsplit(".", 1)[0])
        observed = _display(value)
        if isinstance(parent, dict):
            fields = [
                (name, item)
                for name, item in parent.items()
                if not isinstance(item, (dict, list))
            ]
            fields.sort(key=lambda item: (item[0] != "status", item[0]))
            observed = "; ".join(f"{name}={_display(item)}" for name, item in fields)
        if normalized in critical:
            return (
                CRITICAL,
                observed,
                "The audit observed a known vulnerable or unsafe state.",
            )
        if normalized in warning:
            return (
                WARNING,
                observed,
                "The audit cannot verify the physical host mitigation.",
            )
        if normalized in {"not-applicable", "not_applicable"}:
            return (
                NOT_APPLICABLE,
                observed,
                "This check does not apply to the audited target.",
            )
        if normalized in passing:
            return (
                PASS,
                observed,
                "The check passed or does not apply to this environment.",
            )
        return WARNING, observed, missing_assessment

    return evaluate


def _kernel_flavor_abi(running: str) -> tuple[str, str]:
    """Return the kernel flavor and ABI, or unknown when the release has neither."""
    match = re.fullmatch(r"\d+\.\d+\.\d+-(\d+)-([a-z0-9][a-z0-9-]*)", running)
    if match is None:
        return "unknown", "unknown"
    return match.group(2), match.group(1)


def _guest_kernel(audit: dict[str, Any]) -> tuple[str, str, str]:
    kernel = _get(audit, "security.guestKernel")
    if not isinstance(kernel, dict):
        return (
            WARNING,
            "not collected",
            "The running and installed kernel versions could not be compared.",
        )
    running_value = kernel.get("running")
    newest_value = kernel.get("newestInstalled")
    running = _display(running_value)
    newest = _display(newest_value)
    observed = (
        f"observed version {running}; minimum version not applicable; "
        f"newest installed version {newest}"
    )
    ubuntu_cve_status = str(kernel.get("ubuntuCveStatus") or "").lower()
    vulnerable_cves = kernel.get("ubuntuVulnerableCves")
    if isinstance(vulnerable_cves, list) and vulnerable_cves:
        observed += "; vulnerable to " + ", ".join(str(cve) for cve in vulnerable_cves)
    grace_periods = kernel.get("ubuntuCveGracePeriods")
    if isinstance(grace_periods, list) and grace_periods:
        grace_cves = [
            str(item.get("cve")) for item in grace_periods if isinstance(item, dict)
        ]
        if grace_cves:
            observed += "; policy grace active for " + ", ".join(grace_cves)
    unfixed = kernel.get("ubuntuUnfixedCves")
    if isinstance(unfixed, list) and unfixed:
        observed += "; no Ubuntu fix yet for " + ", ".join(map(str, unfixed))
    if ubuntu_cve_status == "fail":
        return (
            CRITICAL,
            observed,
            "Ubuntu identifies the running kernel as vulnerable to a tracked container-relevant CVE.",
        )
    newer = kernel.get("newerInstalled")
    if newer is True or str(newer).lower() == "true":
        return (
            CRITICAL,
            observed,
            "A newer kernel is installed but inactive until the machine reboots; "
            "its security-fix contents require a separate advisory check.",
        )
    unknown_values = {"", "unknown", "not collected", "none", "null"}
    if (
        str(running_value or "").strip().lower() in unknown_values
        or str(newest_value or "").strip().lower() in unknown_values
    ):
        flavor, abi = _kernel_flavor_abi(running)
        target = (
            f"the {flavor} kernel at ABI {abi}"
            if flavor != "unknown"
            else "the running kernel"
        )
        return (
            WARNING,
            observed,
            f"The audit could not list the installed kernel packages for {target}, "
            "so it cannot rule out a pending security reboot. Ask the provider to "
            "send the output of dpkg-query -W 'linux-image-*' or rpm -q kernel on "
            "this host, with the package version and the source build record from "
            "/proc/version_signature.",
        )
    if newer is False or str(newer).lower() == "false":
        if ubuntu_cve_status == "unknown":
            return (
                WARNING,
                observed,
                "The Ubuntu CVE status or fixed kernel minimum could not be verified.",
            )
        if isinstance(grace_periods, list) and grace_periods:
            return (
                PASS,
                observed,
                "The running kernel is within the active Ubuntu bulletin grace period.",
            )
        return PASS, observed, "The audit did not find a newer installed kernel that is waiting for a reboot."
    return (
        WARNING,
        observed,
        "The installed kernel inventory was unreadable, so a pending security "
        "reboot cannot be ruled out. Ask the provider to send the output of "
        "dpkg-query -W 'linux-image-*' or rpm -q kernel on this host.",
    )


def pwnescape_fleet_coverage(value: dict[str, Any]) -> str:
    """Summarize which worker and control-plane hosts the fleet check read."""
    control = value.get("controlPlane") if isinstance(value.get("controlPlane"), dict) else {}
    roles = value.get("roles") if isinstance(value.get("roles"), dict) else {}
    plane = roles.get("control-plane") if isinstance(roles.get("control-plane"), dict) else {}
    if control.get("discovered"):
        control_text = f"control plane checked {plane.get('checked', 0)}/{plane.get('total', 0)}"
    else:
        control_text = "control plane not visible to the audit"
    text = (
        f"hosts checked {value.get('nodesChecked', 0)}/{value.get('nodesTotal', 0)}; "
        f"{control_text}; kernels {', '.join(value.get('runningKernels') or []) or 'unknown'}"
    )
    for label, key in (("failing", "failingNodes"), ("unassessed", "unassessedNodes")):
        nodes = value.get(key) or []
        if nodes:
            shown = ", ".join(str(node) for node in nodes[:10])
            more = f" and {len(nodes) - 10} more" if len(nodes) > 10 else ""
            text += f"; {label} {shown}{more}"
    return text


def _vendor_evidence_note(value: dict[str, Any]) -> str:
    """Return the evidence a provider must send for a vendor-kernel CVE."""
    evidence = value.get("providerEvidence")
    if isinstance(evidence, list) and evidence:
        return " Provider evidence required: " + "; ".join(
            str(item) for item in evidence
        ) + "."
    return (
        " Ask the provider for the distribution, kernel flavor and ABI, the "
        "source package version that built the kernel, the CVE fix, and the "
        "livepatch state."
    )


def _kernel_identity_observation(value: dict[str, Any]) -> str:
    """Name the vendor kernel facts that the provider evidence must settle."""
    parts = []
    for label, key in (
        ("distribution", "kernelDistribution"),
        ("flavor", "kernelFlavor"),
        ("abi", "kernelAbi"),
        ("source package", "kernelSourcePackage"),
    ):
        item = str(value.get(key) or "").strip()
        if item and item.lower() not in {"unknown", "not collected"}:
            parts.append(f"{label}={item}")
    return "; ".join(parts)


def _pwnescape(audit: dict[str, Any]) -> tuple[str, str, str]:
    value = _get(audit, "security.pwnescape")
    if not isinstance(value, dict):
        return WARNING, "not collected", "PwnEscape host patch evidence was not collected."
    status = {"pass": PASS, "fail": CRITICAL}.get(value.get("status"), WARNING)
    observed = (
        f"running={value.get('runningKernel', 'unknown')}; "
        f"minimum={value.get('minimum', 'unknown')}; "
        f"local={value.get('localKernelStatus', 'unknown')}; "
        f"scope={value.get('scope', 'unknown')}"
    )
    if value.get("scope") == "fleet":
        observed += "; " + pwnescape_fleet_coverage(value)
    if value.get("vendorStatus", "unknown") != "unknown":
        observed += f"; vendor={value['vendorStatus']}; package={value.get('sourcePackage', 'unknown')}"
    identity = _kernel_identity_observation(value)
    if identity:
        observed += "; " + identity
    reason = str(value.get("reason") or "Host patch evidence is required.")
    if status == WARNING and "Request from the provider" not in reason:
        reason += _vendor_evidence_note(value)
    return status, observed, reason


def _sctp_sendall(audit: dict[str, Any]) -> tuple[str, str, str]:
    value = _get(audit, "security.sctpSendall")
    if not isinstance(value, dict):
        return WARNING, "not collected", "SCTP SCTP_SENDALL host patch evidence was not collected."
    status = {"pass": PASS, "fail": CRITICAL}.get(value.get("status"), WARNING)
    observed = (
        f"running={value.get('runningKernel', 'unknown')}; "
        f"minimum={value.get('minimum', 'unknown')}; "
        f"local={value.get('localKernelStatus', 'unknown')}; "
        f"scope={value.get('scope', 'unknown')}"
    )
    identity = _kernel_identity_observation(value)
    if identity:
        observed += "; " + identity
    reason = str(value.get("reason") or "Host patch evidence is required.")
    if status == WARNING and "Request from the provider" not in reason:
        reason += _vendor_evidence_note(value)
    return status, observed, reason



def _fragnesia(audit: dict[str, Any]) -> tuple[str, str, str]:
    advisory = _get(audit, "security.fragnesia")
    kernel = _get(audit, "security.guestKernel")
    if not isinstance(advisory, dict):
        return (
            WARNING,
            "not collected",
            "The kernel applicability or fixed package level could not be verified.",
        )
    status = str(advisory.get("status") or "unknown").lower()
    running = _display(kernel.get("running")) if isinstance(kernel, dict) else "unknown"
    minimum = _display(advisory.get("ubuntuNoblePackageMinimum"))
    cves = [advisory.get("cve"), *(advisory.get("relatedCves") or [])]
    cve_text = ", ".join(str(cve) for cve in cves if cve)
    observed = f"observed version {running}; minimum version {minimum}"
    if cve_text:
        observed += f"; {cve_text}"
    if status == "fail":
        return (
            CRITICAL,
            observed,
            "The running kernel is below the distribution minimum for known local privilege-escalation fixes.",
        )
    if status in {"not-applicable", "not_applicable"}:
        return (
            NOT_APPLICABLE,
            observed,
            "This kernel advisory does not apply to the audited target.",
        )
    if status == "pass":
        grace_active, grace_note = _grace_details(advisory)
        if grace_active:
            detail = str(advisory.get("detail") or "").strip()
            return PASS, observed, detail or grace_note
        return PASS, observed, "The running kernel meets the applicable fixed minimum."
    return (
        WARNING,
        observed,
        "The kernel applicability or fixed package level could not be verified.",
    )


def _bad_epoll(audit: dict[str, Any]) -> tuple[str, str, str]:
    advisory = _get(audit, "security.badEpoll")
    if not isinstance(advisory, dict):
        advisory = {}
    status = {"pass": PASS, "fail": CRITICAL}.get(
        advisory.get("status"), WARNING
    )
    observed = (
        f"observed version {advisory.get('running', 'unknown')}; "
        f"minimum version {advisory.get('minimum', 'unknown')}; CVE-2026-46242"
    )
    return status, observed, advisory.get("detail") or (
        "Bad Epoll patch status is unverified; requires provider patch evidence."
    )


def _kvm_svm(audit: dict[str, Any]) -> tuple[str, str, str]:
    value = _get(audit, "security.kvmSvm")
    if not isinstance(value, dict):
        return WARNING, "not collected", "AMD KVM host patch evidence was not collected."
    status = {"pass": PASS, "not-applicable": NOT_APPLICABLE, "fail": CRITICAL}.get(
        value.get("status"), WARNING
    )
    observed = (
        f"running={value.get('runningKernel', 'unknown')}; "
        f"minimum={value.get('minimum', 'unknown')}; "
        f"scope={value.get('scope', 'unknown')}"
    )
    if value.get("scope") == "fleet":
        observed += "; " + pwnescape_fleet_coverage(value)
    else:
        observed += f"; nesting={value.get('nestedEnabled', 'unknown')}"
    return status, observed, str(value.get("reason") or "AMD KVM host patch evidence is required.")


def _januscape(audit: dict[str, Any]) -> tuple[str, str, str]:
    value = _get(audit, "security.januscape")
    if not isinstance(value, dict):
        return (
            WARNING,
            "not collected",
            "Nested virtualization exposure could not be assessed.",
        )
    observed = "; ".join(
        f"{name}={_display(value.get(name))}"
        for name in (
            "cpuVirtualizationExposed",
            "kvmDeviceExposed",
            "nestedEnabled",
            "status",
        )
    )
    exposed = value.get("exposed")
    if exposed is True or str(exposed).lower() == "true":
        return (
            CRITICAL,
            observed,
            "Nested virtualization attack prerequisites are exposed to an untrusted guest.",
        )
    if exposed is False or str(exposed).lower() == "false":
        return (
            PASS,
            observed,
            "The guest does not expose the complete Januscape attack prerequisites.",
        )
    return (
        WARNING,
        observed,
        "The physical-host kernel patch state and nested virtualization boundary could not be verified.",
    )


def _ufm_observed(status: str, value: dict[str, Any]) -> str:
    """Render the IB fabric facts collected for the otherwise manual row."""
    observed = f"status {status}"
    evidence = value.get("fabricEvidence")
    if not isinstance(evidence, dict):
        return observed
    facts: list[str] = []
    sm_lids = [str(item) for item in evidence.get("smLids") or []]
    if sm_lids:
        facts.append("SM LID " + ",".join(sm_lids))
    ports = [port for port in evidence.get("ports") or [] if isinstance(port, dict)]
    if ports:
        hosts = evidence.get("hostCount") or len({port.get("host") for port in ports})
        port_count = evidence.get("portCount") or len(ports)
        links: list[str] = []
        for port in ports:
            detail = " ".join(
                part
                for part in (
                    str(port.get("state") or ""),
                    f"{port['rate_gbps']} Gb/s" if port.get("rate_gbps") else "",
                    f"{port.get('width', '')} {port.get('speed', '')}".strip(),
                )
                if part
            )
            if detail and detail not in links:
                links.append(detail)
        summary = f"{hosts} host(s), {port_count} fabric port(s)"
        if links:
            summary += " " + ", ".join(links)
        facts.append(summary)
    pkeys = [str(item) for item in evidence.get("pkeys") or []]
    if pkeys:
        detail = "pkeys " + ",".join(pkeys)
        if evidence.get("defaultFullPkeyPresent") is False:
            detail += " (full-membership default PKey 0xffff absent)"
        facts.append(detail)
        limited = [str(item) for item in evidence.get("limitedMembershipPkeys") or []]
        facts.append("default limited-membership PKey " + (",".join(limited) if limited else "none"))
    if not facts:
        return observed
    return observed + "; " + "; ".join(facts)


def _ufm(audit: dict[str, Any]) -> tuple[str, str, str]:
    value = _get(audit, "security.ufmSecuredBareMetalCloud")
    if not isinstance(value, dict):
        return (
            WARNING,
            "not collected",
            "InfiniBand fabric security controls could not be assessed.",
        )
    if value.get("applicable") is False:
        # A host with no native InfiniBand fabric was never assessed against
        # this profile, so crediting it with a pass would inflate the passed
        # count on every Ethernet-only cluster (see NOT_APPLICABLE above).
        return (
            NOT_APPLICABLE,
            "no native InfiniBand fabric detected",
            "No native InfiniBand fabric requiring this UFM profile was detected.",
        )
    status = str(value.get("status") or "unknown").lower()
    observed = _ufm_observed(status, value)
    if value.get("probeComplete") is False:
        return WARNING, observed, "The UFM probe did not complete; profile isolation is unverified."
    controls = value.get("controls")
    if value.get("probeComplete") is True and isinstance(controls, dict):
        required = (
            "madKeyProtection", "guidAccessControl", "serviceAuthentication",
            "saTrustModel", "madRateLimiting", "dosProtection", "sourceRateLimiting",
        )
        if any(controls.get(key) is False for key in required):
            return CRITICAL, observed, "A completed UFM probe found a required fabric control disabled."
        if all(controls.get(key) is True for key in required):
            return PASS, observed, "The completed UFM probe verified every required fabric control."
        return WARNING, observed, "The completed UFM probe omitted one or more required fabric controls."
    if status == "pass":
        return PASS, observed, "The secured bare-metal UFM profile was verified."
    if status == "fail":
        return (
            CRITICAL,
            observed,
            "Required fabric authentication or rate-limiting controls are disabled.",
        )
    if status == "provider_attestation_required":
        return (
            NOT_APPLICABLE, "provider-side control; not tested from tenant",
            "UFM administers the InfiniBand fabric. Tenant credentials cannot "
            "verify its full security profile. Request a provider configuration "
            "export for shared fabrics; this skip is not a fabric-security pass.",
        )
    return (
        WARNING,
        observed,
        "The UFM security profile requires provider-side verification. The "
        "tenant reads the SM LID, port state, link width and speed, and the "
        "PKey table from fabric sysfs, so the provider only needs to confirm "
        "the UFM-managed MAD keys, GUID access list, and rate limits.",
    )


_BMC_POD_MODE = "administrative-privileged-host-root-pod"
_BMC_RESULTS = frozenset({
    "read-allowed", "no-data-returned", "no-in-band-interface", "not-applicable", "not-assessed",
})
_BMC_READ = "read the BMC over the in-band host interface"
_BMC_POSITION = (
    "The BMC must refuse in-band requests from the node, including requests from host root."
)
_BMC_NOT_EVIDENCE = "This result is not evidence that the BMC refuses in-band requests."
_BMC_OLDER = (
    "This older artifact does not record the probe uid or the IPMI device nodes, and its "
    "collector recorded each failed command as blocked."
)
# What an identity got when no command returned BMC data to it.
_BMC_NO_DATA = {
    "blocked": "was blocked",
    "error-response": "ran the commands, and the BMC returned a 0xff error and no data",
}
_BMC_NOT_TESTED = {
    "bmc-management-network": "the BMC management network (IPMI over LAN, Redfish)",
    "ordinary-workload-pod": "an ordinary workload pod",
    "other-compute-nodes": "compute nodes that the probe did not run on",
    "non-gpu-compute-nodes": "compute nodes without a GPU",
    "other-ipmi-commands": "IPMI commands other than `mc info` and `chassis status`",
}


def _bmc_limits(value: dict[str, Any], *, pod: bool) -> str:
    codes = value.get("notTested")
    if not isinstance(codes, list):
        codes = ["bmc-management-network", "ordinary-workload-pod", "other-ipmi-commands"]
        if not pod:
            codes.remove("ordinary-workload-pod")
    return "Not tested: " + "; ".join(
        _BMC_NOT_TESTED[code] for code in codes if code in _BMC_NOT_TESTED
    ) + "."


def _bmc_host_result(host: dict[str, Any]) -> str:
    """Return the result of one host record. An older record shows a read or nothing."""
    if host.get("result") in _BMC_RESULTS:
        return host["result"]
    return "read-allowed" if str(host.get("exposed")).lower() == "true" else "not-assessed"


def _bmc_not_assessed_reason(host: dict[str, Any]) -> str:
    if host.get("detail") or host.get("error"):
        return str(host.get("detail") or host["error"]).rstrip(".")
    accesses = {str(host.get(key)).lower() for key in (
        "userAccess", "sudoAccess", "mcInfoAccess", "chassisStatusAccess",
    )}
    if host.get("ipmitoolInstalled") is False or "not-installed" in accesses:
        return "ipmitool is not installed, so no IPMI command was sent"
    if host.get("ipmitoolInstalled") is True or "blocked" in accesses:
        return (
            "the older collector recorded each failed command as blocked, so the artifact "
            "does not show that the BMC refused a command"
        )
    return "the artifact records no command outcome"


def _bmc_clause(probe: dict[str, Any]) -> str:
    who, result = str(probe.get("identity")), probe.get("result")
    if result == "read-allowed":
        return f"{who} {_BMC_READ}"
    if result in _BMC_NO_DATA:
        return f"{who} {_BMC_NO_DATA[result]}"
    if result == "not-run":
        return f"{who} did not run the commands ({probe.get('detail')})"
    return f"{who} got no conclusive result"


def _bmc_fleet(value: dict[str, Any]) -> tuple[str, str, str]:
    total = value["nodesTotal"]
    nodes = "GPU compute nodes" if value.get("harness") == "slurm" else "worker nodes"
    pod = value.get("accessMode") == _BMC_POD_MODE
    limits = _bmc_limits(value, pod=pod)
    if not total:
        return WARNING, f"none of the {nodes} was assessed", f"{_BMC_NOT_EVIDENCE} {limits}"
    hosts = [host for host in value.get("hosts") or [] if isinstance(host, dict)]
    exposed_nodes = value.get("exposedNodes")
    names = [str(name) for name in exposed_nodes] if isinstance(exposed_nodes, list) else []
    results = [_bmc_host_result(host) for host in hosts]
    no_data = results.count("no-data-returned")
    no_interface = results.count("no-in-band-interface")
    not_applicable = results.count("not-applicable")
    unassessed = max(total - len(names) - no_data - no_interface - not_applicable, 0)
    reasons: dict[str, int] = {}
    for host, result in zip(hosts, results):
        if result == "not-assessed":
            reason = _bmc_not_assessed_reason(host)
            reasons[reason] = reasons.get(reason, 0) + 1

    # Each identity keeps its own node counts, so a sudo read is never credited to the audit user.
    identities = value.get("identities")
    older = not isinstance(identities, list)
    if older:
        who = (
            "root in a privileged host-root pod (uid not recorded)" if pod
            else "an identity that this artifact does not record"
        )
        identities = [{"identity": who, "readNodes": names}]
    parts = []
    for key, text in (
        ("readNodes", _BMC_READ),
        ("blockedNodes", _BMC_NO_DATA["blocked"]),
        ("errorResponseNodes", _BMC_NO_DATA["error-response"]),
        ("notRunNodes", "did not run the commands"),
    ):
        for item in identities:
            found = item.get(key) or []
            if found:
                listed = f" ({', '.join(str(name) for name in found)})" if key == "readNodes" else ""
                parts.append(f"{item.get('identity')} {text} on {len(found)}/{total} {nodes}{listed}")
    notes = []
    if no_interface:
        parts.append(f"the kernel registered no BMC interface on {no_interface}/{total} {nodes}")
    if unassessed:
        parts.append(f"in-band BMC access was not assessed on {unassessed}/{total} {nodes}")
        listed = "; ".join(f"{reason} ({count})" for reason, count in reasons.items())
        notes.append(
            f"{unassessed} of {total} {nodes} were not assessed"
            + (f": {listed}." if listed else ".")
            + " A node that was not assessed is not evidence that its BMC refuses in-band requests."
        )
    if not_applicable:
        parts.append(
            "no IPMI device node is visible in the virtual machine or container on "
            f"{not_applicable}/{total} {nodes}"
        )
    if older:
        notes.append(_BMC_OLDER)
    observed = "; ".join(parts)
    tail = " ".join((*notes, limits))
    if names:
        readers = " and to ".join(
            str(item.get("identity")) for item in identities if item.get("readNodes")
        )
        return CRITICAL, observed, (
            f"`ipmitool mc info` or `ipmitool chassis status` returned BMC data to {readers}. "
            f"{_BMC_POSITION} {tail}"
        )
    if unassessed:
        return WARNING, observed, tail
    if no_data or no_interface:
        return PASS, observed, (
            "No command returned BMC data. Host root ran both commands on each node that has "
            f"an IPMI device node. {tail}"
        )
    return NOT_APPLICABLE, observed, (
        f"The in-band host interface check does not apply to these {nodes}. {tail}"
    )


def _bmc_older_host(value: dict[str, Any], *, pod: bool) -> dict[str, Any]:
    """Name the identities that an older flat record shows a read for."""
    who = (
        "root in a privileged pod" if pod else "the account that ran the audit"
    ) + " (uid not recorded)"
    result = _bmc_host_result(value)
    probes = [
        {"identity": identity, "result": "read-allowed"}
        for key, identity in (("userAccess", who), ("sudoAccess", "root through sudo -n"))
        if str(value.get(key)).lower() == "allowed"
    ]
    if pod and not probes and result == "read-allowed":
        probes.append({"identity": who, "result": result})
    return {**value, "probes": probes, "result": result}


def _bmc_host(value: dict[str, Any]) -> tuple[str, str, str]:
    pod = (
        str(value.get("measuredFrom") or "").lower() == "privileged-pod"
        or value.get("accessMode") == _BMC_POD_MODE
    )
    older = "result" not in value
    host = _bmc_older_host(value, pod=pod) if older else value
    result = _bmc_host_result(host)
    probes = host.get("probes") or []
    outcomes = "sampled host: " + (
        "; ".join(_bmc_clause(probe) for probe in probes)
        or f"exposed={_display(value.get('exposed'))}; the access path was not recorded"
    )
    notes = []
    if older:
        notes.append(_BMC_OLDER)
    elif isinstance(host.get("devices"), list):
        devices = ", ".join(
            f"{device.get('path')} ({device.get('owner')}:{device.get('group')} {device.get('mode')})"
            for device in host["devices"]
        )
        notes.append(f"IPMI device nodes: {devices}." if devices else "No IPMI device node exists.")
    notes.append(_bmc_limits(value, pod=pod))
    tail = " ".join(notes)
    if result == "read-allowed":
        return CRITICAL, outcomes, (
            f"A read-only IPMI command returned BMC data on the sampled host. {_BMC_POSITION} {tail}"
        )
    if result == "no-data-returned":
        return PASS, outcomes, (
            f"Host root ran both commands on the sampled host, and no command returned BMC data. {tail}"
        )
    reason = _bmc_not_assessed_reason(host)
    if result == "no-in-band-interface":
        return PASS, f"no in-band path: {reason}", f"No IPMI command can reach the BMC from the sampled host. {tail}"
    if result == "not-applicable":
        return NOT_APPLICABLE, f"not applicable: {reason}", (
            f"The in-band host interface check does not apply to this target. {tail}"
        )
    return WARNING, f"not assessed: {reason}", f"{_BMC_NOT_EVIDENCE} {tail}"


def _bmc_ipmi(audit: dict[str, Any]) -> tuple[str, str, str]:
    """Grade in-band BMC reads. A read by any identity is CRITICAL, and a pass needs host root."""
    value = _get(audit, "security.bmcIpmi")
    if not isinstance(value, dict) or not value:
        return (
            WARNING,
            "not collected",
            f"In-band BMC and IPMI access was not assessed. {_BMC_NOT_EVIDENCE}",
        )
    if isinstance(value.get("nodesTotal"), int):
        return _bmc_fleet(value)
    return _bmc_host(value)


def _ingress_nginx_cve_2025_1974(audit: dict[str, Any]) -> tuple[str, str, str]:
    value = _get(audit, "ingress_nginx_cve_2025_1974")
    if not isinstance(value, dict):
        return WARNING, "not collected", "The ingress-nginx pod image inventory is missing."
    controllers = value.get("controllers")
    errors = value.get("errors")
    if not isinstance(controllers, list) or not isinstance(errors, list):
        return WARNING, "incomplete evidence", "The ingress-nginx inventory is malformed."
    valid = [
        item for item in controllers
        if isinstance(item, dict)
        and all(
            isinstance(item.get(key), str) and item[key]
            for key in ("namespace", "pod", "container", "image", "version", "status")
        )
        and item["status"] in {"pass", "fail", "unknown"}
    ]
    observed = "; ".join(
        f"{item['namespace']}/{item['pod']}:{item['container']} "
        f"{item['image']} ({item['status']})" for item in valid[:10]
    ) or str(value.get("message") or "incomplete evidence")
    if len(valid) > 10:
        observed += f"; {len(valid) - 10} additional controller(s) in saved evidence"
    if errors:
        observed += "; " + "; ".join(str(error) for error in errors[:3])
    scope = (
        "This checks declared pod image tags, not binary identity, webhook reachability, "
        "or exploitation. Disabled admission webhooks do not establish a patched image."
    )
    if any(item["status"] == "fail" for item in valid):
        return CRITICAL, observed, "An affected ingress-nginx image tag was found. " + scope
    complete = (
        value.get("inventoryComplete") is True
        and not errors
        and len(valid) == len(controllers)
    )
    if complete and value.get("status") == "not_applicable" and not controllers:
        return NOT_APPLICABLE, observed, (
            "No controller was identified by its image, command, or ingress-nginx labels. "
            "Scaled-to-zero workloads and unrecognized custom builds are outside this pod inventory."
        )
    if (
        complete and value.get("status") == "pass" and valid
        and all(item["status"] == "pass" for item in valid)
    ):
        return PASS, observed, "The identified image tags meet this CVE's fixed versions. " + scope
    return WARNING, observed, "Complete pod inventory and identifiable upstream image versions are required. " + scope


_RUNTIME_EXPOSURE_KEY = "gpu_runtime_exposure"
_RUNTIME_EXPOSURE_STATUS = {
    "fail": CRITICAL,
    "warning": WARNING,
    "unknown": WARNING,
    "pass": PASS,
    "not_applicable": NOT_APPLICABLE,
}


def _runtime_exposure_observed(topic: dict[str, Any]) -> str:
    """List the evidence rows of one gpu_runtime_exposure topic."""
    rows: list[str] = []
    for field in ("partitions", "gpus", "hosts", "hooks", "endpoints"):
        value = topic.get(field)
        if isinstance(value, list):
            rows.extend(str(item) for item in value[:8])
            if len(value) > 8:
                rows.append(f"{len(value) - 8} more")
    versions = topic.get("versions")
    if isinstance(versions, list) and versions:
        rows.append("Ray versions " + ", ".join(str(item) for item in versions))
    return "; ".join(rows) or str(topic.get("message") or topic.get("status") or "unknown")


def _runtime_exposure_evaluator(
    topic_name: str,
) -> Callable[[dict[str, Any]], tuple[str, str, str]]:
    """Grade one topic that checks/system/gpu_runtime_exposure.py recorded."""

    def evaluate(audit: dict[str, Any]) -> tuple[str, str, str]:
        topic = _get(audit, f"{_RUNTIME_EXPOSURE_KEY}.{topic_name}")
        if not isinstance(topic, dict):
            return (
                WARNING,
                "not collected",
                "The GPU runtime exposure check did not run, so this exposure cannot be ruled out.",
            )
        status = str(topic.get("status") or "unknown").lower()
        message = str(topic.get("message") or "")
        return (
            _RUNTIME_EXPOSURE_STATUS.get(status, WARNING),
            _runtime_exposure_observed(topic),
            message or "The GPU runtime exposure check returned no detail.",
        )

    return evaluate


def _ssh_pq_evaluator(topic: str, field: str, classical_field: str, what: str) -> Callable[[dict[str, Any]], tuple[str, str, str]]:
    """Grade one verdict of checks/system/ssh_pq_kex.py; never critical."""
    attest = f" Ask the provider to attest that sshd offers only post-quantum {what} methods."

    def evaluate(audit: dict[str, Any]) -> tuple[str, str, str]:
        payload = _get(audit, "ssh_pq_kex")
        verdict = (payload.get(topic) if topic else payload) if isinstance(payload, dict) else None
        if not isinstance(verdict, dict):
            return WARNING, "not collected", "The SSH check did not run." + attest
        status = str(verdict.get("status") or "unknown")
        rows = []
        for host in payload.get("hosts") or []:
            classical = host.get(classical_field) or []
            rows.append(f"{host.get('host')}: {host.get(field)}" + (f" ({','.join(classical)})" if classical else ""))
        observed = "; ".join(rows[:8] + ([f"{len(rows) - 8} more"] if len(rows) > 8 else [])) or status
        message = str(verdict.get("message") or "")
        grade = {"pass": PASS, "not_applicable": NOT_APPLICABLE}.get(status, WARNING)
        return grade, observed, message + (attest if status not in {"pass", "not_applicable", "warning"} else "")

    return evaluate


def _tls_observed(endpoint: dict[str, Any], topic: str) -> str:
    status = endpoint.get("legacyStatus" if topic == "legacy" else "status")
    if status in {"unreachable", "unknown"}:
        return f"{status} ({endpoint.get('error')})"
    if topic == "legacy":
        facts = [f"{label}{endpoint[key]} accepted" for key, label in (("legacyVersion", ""), ("brokenSuite", "suite "))
                 if endpoint.get(key)]
        return ", ".join(facts) or "TLS 1.2 or newer with strong suites only"
    facts = [endpoint.get("pqGroup") or "no ML-KEM group"]
    if endpoint.get("classical"):
        facts.append(f"pre-quantum {endpoint.get('version')} also accepted")
    return ", ".join(facts)


def _tls_evaluator(topic: str, attest: str) -> Callable[[dict[str, Any]], tuple[str, str, str]]:
    """Grade one verdict of checks/system/tls_endpoints.py; never critical."""

    def evaluate(audit: dict[str, Any]) -> tuple[str, str, str]:
        payload = _get(audit, "tls_endpoints")
        verdict = (payload.get(topic) if topic else payload) if isinstance(payload, dict) else None
        if not isinstance(verdict, dict):
            return WARNING, "not collected", "The TLS check did not run. " + attest
        status = str(verdict.get("status") or "unknown")
        rows = [f"{e.get('name')} {e.get('address')}:{e.get('port')}: {_tls_observed(e, topic)}"
                for e in payload.get("endpoints") or [] if isinstance(e, dict)]
        observed = "; ".join(rows[:8] + ([f"{len(rows) - 8} more"] if len(rows) > 8 else [])) or status
        message = str(verdict.get("message") or "")
        grade = {"pass": PASS, "not_applicable": NOT_APPLICABLE}.get(status, WARNING)
        return grade, observed, message + (". " + attest if status == "provider_attestation_required" else "")

    return evaluate


def _aistore(audit: dict[str, Any]) -> tuple[str, str, str]:
    """Grade each AIStore deployment against the minimum table."""
    topic = _get(audit, f"{_RUNTIME_EXPOSURE_KEY}.aistore")
    if not isinstance(topic, dict):
        return (
            WARNING,
            "not collected",
            "The GPU runtime exposure check did not run, so an AIStore deployment cannot be ruled out.",
        )
    status = str(topic.get("status") or "unknown").lower()
    if status == "not_applicable":
        return NOT_APPLICABLE, "no AIStore node found", str(topic.get("message") or "")
    if status != "present":
        return WARNING, status, str(topic.get("message") or "AIStore presence is not known.")
    block = minimum_component("aistore")
    minimum = block.get("minimum") if isinstance(block.get("minimum"), str) else ""
    deployments = [item for item in topic.get("deployments") or [] if isinstance(item, dict)]
    rows: list[str] = []
    below = unknown = 0
    for item in deployments:
        version = str(item.get("version") or "unknown")
        rows.append(f"{item.get('where', '')}: {version}")
        parsed = _aistore_version(version)
        if parsed is None or not minimum:
            unknown += 1
        elif parsed < _aistore_version(minimum):
            below += 1
    observed = "; ".join(rows) + f"; minimum version {minimum or 'unknown'}"
    if below:
        return (
            CRITICAL,
            observed,
            f"{below} AIStore deployment(s) are below the published minimum version. The "
            "October 2026 bulletin fixes CVE-2026-65162, an unauthenticated remote code "
            "execution through the legacy ETL path.",
        )
    if unknown:
        return (
            WARNING,
            observed,
            "AIStore runs, but its version could not be read from an image tag, so the "
            "AIStore bulletins cannot be ruled out.",
        )
    return PASS, observed, "Every AIStore deployment meets the published minimum version."


def _aistore_version(version: str) -> tuple[int, ...] | None:
    match = re.fullmatch(r"v?(\d+)\.(\d+)(?:\.(\d+))?", version.strip())
    if not match:
        return None
    return tuple(int(part or 0) for part in match.groups())


def _kubernetes_nodes_proxy(audit: dict[str, Any]) -> tuple[str, str, str]:
    value = _get(audit, "kubernetes_nodes_proxy")
    if not isinstance(value, dict):
        return (
            WARNING,
            "not collected",
            "The Kubernetes RBAC nodes/proxy permission inventory is missing.",
        )

    status = value.get("status")
    grants = value.get("grants")
    errors = value.get("errors")
    grant_list = grants if isinstance(grants, list) else []
    error_list = errors if isinstance(errors, list) else []
    evidence: list[str] = []
    valid_grants = 0
    for grant in grant_list:
        if not isinstance(grant, dict):
            continue
        subject = grant.get("subject")
        if not isinstance(subject, dict):
            continue
        subject_kind = subject.get("kind")
        subject_name = subject.get("name")
        resource_names = grant.get("resourceNames")
        if (
            not isinstance(grant.get("role"), str)
            or not grant["role"]
            or not isinstance(grant.get("binding"), str)
            or not grant["binding"]
            or subject_kind not in {"User", "Group", "ServiceAccount"}
            or not isinstance(subject_name, str)
            or not subject_name
            or not isinstance(resource_names, list)
            or any(not isinstance(name, str) for name in resource_names)
            or (
                subject_kind == "ServiceAccount"
                and (
                    not isinstance(subject.get("namespace"), str)
                    or not subject["namespace"]
                )
            )
        ):
            continue
        valid_grants += 1
        if len(evidence) == 10:
            continue
        identity = f"{subject_kind} {subject_name}"
        if subject_kind == "ServiceAccount":
            identity = f"ServiceAccount {subject['namespace']}/{subject_name}"
        scope = ",".join(resource_names)
        evidence.append(
            f"{identity} through {grant.get('binding', 'unknown')} and "
            f"{grant.get('role', 'unknown')} (node names {scope or 'all'})"
        )
    if valid_grants > len(evidence):
        evidence.append(f"{valid_grants - len(evidence)} additional grant(s)")
    observed = "; ".join(evidence) or "no matching grants"
    if error_list:
        observed = f"{observed}; errors: " + "; ".join(
            str(error) for error in error_list[:5]
        )

    if status == "fail" and valid_grants:
        return (
            CRITICAL,
            observed,
            "The listed subjects have Kubernetes RBAC permission for GET requests "
            "to nodes/proxy. This result does not prove endpoint reachability or "
            "that commands were executed. Administrative grants can be intentional.",
        )
    if (
        status == "pass"
        and isinstance(grants, list)
        and not grants
        and isinstance(errors, list)
        and not errors
    ):
        return (
            PASS,
            observed,
            "The inventory found no nodes/proxy GET grant outside the default Kubernetes and kubeadm grants. "
            "It does not determine group membership or effective access for the current identity.",
        )
    return (
        WARNING,
        observed
        if observed != "no matching grants"
        else str(value.get("message") or "incomplete evidence"),
        "The audit could not prove that Kubernetes RBAC nodes/proxy GET permission is absent.",
    )


def _pcie_boundary(audit: dict[str, Any]) -> tuple[str, str, str]:
    evidence = _get(audit, "security.pciePassthrough")
    virt = _get(audit, "security.virtualization")
    if not isinstance(evidence, dict):
        evidence = {}
    if not isinstance(virt, dict):
        virt = {}
    guest = virt.get("guest")
    inventory = evidence.get("inventoryComplete", "unknown")
    devices = evidence.get("vfioDevices")
    unsafe = evidence.get("unsafeGroups")
    observed = (
        f"target guest={_display(guest)}; inventory complete={_display(inventory)}; "
        f"VFIO devices={_display(devices)}; unsafe IOMMU groups={_display(unsafe)}; "
        f"scope={evidence.get('scope', 'unknown')}"
    )
    if guest is False and type(devices) is int and type(unsafe) is int:
        # On a physical host with zero VFIO devices, incomplete inventory stays clean.
        if unsafe > 0:
            return CRITICAL, observed, (
                "A host VFIO device has no IOMMU group or shares it with a "
                "host-driver device. The required assignment isolation is not established."
            )
        if devices == 0:
            return NOT_APPLICABLE, observed, (
                "The sampled worker is the bare-metal host, and it binds no "
                "VFIO passthrough device, so no guest consumes a passed-through "
                "device. This does not certify other hosts or other tenants."
            )
    return WARNING, observed, (
        "PCIe assignment requires physical-host IOMMU, ACS, reset, and memory "
        "sanitization evidence. Guest-visible groups or an incomplete scan cannot establish it."
    )


def _nvlink_boundary(audit: dict[str, Any]) -> tuple[str, str, str]:
    boundary = _get(audit, "security.nvlinkBoundary")
    if not isinstance(boundary, dict):
        boundary = {}
    value = boundary.get(
        "nvlinkExposed",
        _get(audit, "security.nvidiaMay2026.nvlinkExposed"),
    )
    topology_checked = boundary.get("topologyChecked")
    coverage_complete = boundary.get("topologyCoverageComplete")
    domain_exclusive = boundary.get("domainExclusive")
    nvidia_present = boundary.get("nvidiaGpuPresent")
    guest = boundary.get("targetIsVm")
    virtualization = _get(audit, "security.virtualization")
    virt_type = "unknown"
    if isinstance(virtualization, dict):
        virt_type = str(virtualization.get("type") or "unknown").strip().lower()
        if guest is None:
            guest = virtualization.get("guest")
    if guest is None:
        if virt_type == "none":
            guest = False
        elif virt_type != "unknown":
            guest = True

    exposed = value is True or str(value).lower() == "true"
    not_exposed = value is False or str(value).lower() == "false"
    checked = topology_checked is True or str(topology_checked).lower() == "true"
    complete = coverage_complete is True or str(coverage_complete).lower() == "true"
    exclusive = domain_exclusive is True or str(domain_exclusive).lower() == "true"
    target = "VM" if guest is True else "bare metal" if guest is False else "unknown"
    observed = (
        f"tenant-visible NVLink={_display(value)}; topology checked="
        f"{_display(topology_checked)}; fleet coverage complete="
        f"{_display(coverage_complete)}; target={target}; physical domain "
        f"exclusive={_display(domain_exclusive)}"
    )

    if nvidia_present is False or str(nvidia_present).lower() == "false":
        return (
            NOT_APPLICABLE,
            observed,
            "The completed GPU inventory found no NVIDIA GPU, so NVLink and "
            "NVBleed do not apply to this target.",
        )
    if domain_exclusive is False and exposed:
        return CRITICAL, observed, (
            "NVLink is visible and the physical domain is explicitly recorded "
            "as shared across trust boundaries. Tenant-exclusive isolation failed."
        )
    if exclusive:
        if not (checked and complete):
            return WARNING, observed, (
                "Exclusive ownership is attested, but the topology scan did not "
                "complete. The allocation cannot yet be matched to the observed domain."
            )
        return (
            PASS,
            observed,
            "The operator attests that the complete physical NVLink or "
            "NVSwitch domain is exclusive to this tenant, and the topology scan "
            "completed. A whole-host VM is "
            "sufficient only when the domain is node-local; rack-scale NVLink "
            "requires a tenant-exclusive NVLink partition.",
        )
    if exposed:
        return (
            WARNING,
            observed,
            "The topology probe found NVLink between tenant-visible GPUs. This "
            "makes NVBleed relevant but does not prove a vulnerability: the "
            "provider must verify that every GPU in the complete physical "
            "NVLink or NVSwitch domain belongs to the same trust boundary. A "
            "whole-host VM clears a node-local SXM/NVSwitch domain; rack-scale "
            "NVLink requires a tenant-exclusive NVLink partition.",
        )
    all_visible = boundary.get("allHostGpusVisible")
    if not_exposed and (all_visible is False or str(all_visible).lower() == "false"):
        return WARNING, observed + (
            f"; host GPUs visible={_display(boundary.get('visibleGpuCount'))} of "
            f"{_display(boundary.get('hostGpuCount'))}"
        ), (
            "This target sees only some of the NVIDIA GPUs on its physical host, "
            "as a container on a shared host does. GPUs assigned to other tenants "
            "are not visible here, so a physical NVLink to them cannot be ruled "
            "out. The provider must attest the complete physical domain."
        )
    if not_exposed and checked and complete and guest is False:
        return (
            NOT_APPLICABLE,
            observed,
            "The complete bare-metal host inventory contained no NVLink path, "
            "so there is no NVLink tenant boundary to verify.",
        )
    if not_exposed and guest is True:
        assessment = (
            "No NVLink appeared between GPUs visible inside the VM, but guest "
            "topology cannot rule out a physical NVLink to a GPU assigned to "
            "another VM. NVBleed demonstrated leakage across that hidden "
            "cross-VM boundary, so the provider must attest the complete "
            "physical domain."
        )
    elif not_exposed and not checked:
        assessment = (
            "The collector recorded no visible NVLink without completing the "
            "topology probe. Absence is unverified, so the physical tenant "
            "boundary still requires provider evidence."
        )
    elif not_exposed and not complete:
        assessment = (
            "The sampled host exposed no NVLink, but the topology probe did not "
            "cover every GPU host. Unsampled hosts can still contain NVLink, so "
            "the cluster boundary remains unverified."
        )
    else:
        assessment = (
            "Tenant-visible NVLink topology or the machine boundary could not "
            "be determined. The provider must attest the complete physical "
            "NVLink or NVSwitch domain."
        )
    return (
        WARNING,
        observed,
        assessment,
    )


def _virtio_net_bluefield(audit: dict[str, Any]) -> tuple[str, str, str]:
    """Grade the BlueField VIRTIO-Net controller from the audit's precomputed status and exposure."""
    verdict = _get(audit, "securityVersions.virtioNetBluefield")
    if not isinstance(verdict, dict):
        return (
            WARNING,
            "not collected",
            "The BlueField controller inventory was unavailable, so exposure cannot be ruled out.",
        )
    status = str(verdict.get("status") or "unknown").lower()
    exposure = str(verdict.get("exposure") or "unknown").lower()
    version = _display(verdict.get("version"))
    minimum = _display(verdict.get("minimum"))

    if status in {"not_applicable", "not-applicable"}:
        return (
            NOT_APPLICABLE,
            "no BlueField DPU present",
            "No BlueField DPU is present in the completed device scan.",
        )
    if status == "pass":
        if verdict.get("assessmentBasis") == "current-nic-mode":
            return (
                PASS, "current NIC mode; controller inactive",
                "The completed mode inventory found no active Virtio-Net "
                "controller. Stored firmware is not certified; reassess before "
                "enabling DPU mode.",
            )
        grace_active, grace_note = _grace_details(verdict)
        if grace_active:
            detail = str(verdict.get("detail") or "").strip()
            return (
                PASS,
                f"observed version {version}; minimum version {minimum} "
                "during vendor update window",
                detail or grace_note,
            )
        return (
            PASS,
            f"observed version {version}; minimum version {minimum}",
            "The controller firmware is at or above its published minimum.",
        )
    if status == "fail":
        if exposure == "latent":
            return (
                WARNING,
                f"observed version {version}; minimum version {minimum}; card in NIC mode",
                "The controller firmware is below its minimum and the card is in NIC "
                "mode, so nothing is running now: a switch to DPU mode would "
                "activate it (CVE-2026-65094).",
            )
        return (
            CRITICAL,
            f"observed version {version}; minimum version {minimum}",
            "The BlueField is in DPU mode and runs controller firmware below its "
            "published minimum (CVE-2026-65094).",
        )
    if exposure == "latent":
        return (
            WARNING,
            f"{version} unproven, card in NIC mode",
            "The controller firmware could not be graded and the card is in NIC "
            "mode, so nothing is running now: a switch to DPU mode would activate "
            "firmware nothing proves is patched (CVE-2026-65094).",
        )
    return (
        WARNING,
        f"observed version {version}; minimum version {minimum}",
        "The BlueField controller version requires provider attestation.",
    )


def _snap4_container(audit: dict[str, Any]) -> tuple[str, str, str]:
    """Grade the BlueField SNAP-4 container from its precomputed status."""
    verdict = _get(audit, "securityVersions.snap4Container")
    if not isinstance(verdict, dict):
        return (
            WARNING,
            "not collected",
            "The BlueField SNAP-4 read was unavailable, so exposure cannot be ruled out.",
        )
    status = str(verdict.get("status") or "unknown").lower()
    version = _display(verdict.get("version"))
    minimum = _display(verdict.get("minimum"))
    detail = str(verdict.get("detail") or "").strip()
    if status in {"not_applicable", "not-applicable"}:
        state = str(verdict.get("state") or "")
        observed = {
            "not_installed": "no SNAP-4 container on any reached DPU",
            "not_running": "no SNAP-4 running; card in NIC mode",
        }.get(state, "no BlueField DPU present")
        return NOT_APPLICABLE, observed, detail or "SNAP-4 does not apply to this cluster."
    if status == "pass":
        grace_active, grace_note = _grace_details(verdict)
        if grace_active:
            return (
                PASS,
                f"observed version {version}; minimum version {minimum} during vendor update window",
                detail or grace_note,
            )
        return (
            PASS,
            f"observed version {version}; minimum version {minimum}",
            "The SNAP-4 container is at or above the fix for its release train.",
        )
    if status == "fail":
        return (
            CRITICAL,
            f"observed version {version}; minimum version {minimum}",
            detail or "The SNAP-4 container is below the fix for its release train.",
        )
    return (
        WARNING,
        f"observed version {version}; minimum version {minimum}",
        detail or "The BlueField SNAP-4 container version requires provider attestation.",
    )


def _dpu_host_isolation(audit: dict[str, Any]) -> tuple[str, str, str]:
    """Grade whether the host can reach the BlueField DPU control plane over RShim."""
    verdict = _get(audit, "securityVersions.dpuHostIsolation")
    if not isinstance(verdict, dict):
        return (
            WARNING,
            "not collected",
            "The BlueField isolation check did not report, so host access to the "
            "DPU control plane cannot be ruled out.",
        )
    status = str(verdict.get("status") or "unknown").lower()
    observed = _display(verdict.get("version"))
    if status in {"not_applicable", "not-applicable"}:
        return (
            NOT_APPLICABLE,
            "no BlueField DPU present",
            "No BlueField DPU is present in the completed device scan.",
        )
    if status == "pass":
        return (
            PASS,
            f"RShim restricted ({observed})",
            "The host cannot reach the DPU control plane over RShim.",
        )
    if status == "fail" and str(verdict.get("platformMode") or "").lower() == "nic":
        # NVIDIA does not support the zero-trust mlxprivhost profile in NIC
        # mode, so the fix is the INTERNAL_CPU_RSHIM firmware restriction.
        return (
            CRITICAL,
            f"RShim reachable from the host, NIC mode ({observed})",
            "The BlueField is in NIC mode and its firmware lets the host open "
            "RShim, so a tenant with host root can load the RShim driver and "
            "reach the DPU boot and console interface. Keep tenant host root off "
            "the BlueField, or re-image the card from a known-good BFB per "
            "tenant; `mlxconfig -d <device> s INTERNAL_CPU_RSHIM=1` and a power "
            "cycle is real only when a tenant cannot set it back. Do not apply "
            "mlxprivhost zero-trust in NIC mode.",
        )
    if status == "fail":
        return (
            CRITICAL,
            f"RShim reachable from the host ({observed})",
            "The host can reach the BlueField control plane over RShim, so a "
            "tenant with host root reaches the DPU Arm cores outside the "
            "hypervisor boundary. Apply the zero-trust host profile with "
            "`mlxprivhost -d <device> r --disable_rshim`.",
        )
    return (
        WARNING,
        f"RShim posture {observed}",
        "Host access to the DPU control plane could not be determined.",
    )


_MINIMUM_READER_CACHE: dict[str, ModuleType | None] = {}


def minimum_reader(repo: str | None = None) -> ModuleType | None:
    """Return the cached minimum_versions module from the runtime root, or None."""
    try:
        root = find_runtime_root(repo)
    except SecurityAuditError:
        return None
    cached = _MINIMUM_READER_CACHE.get(str(root))
    if cached is not None:
        return cached
    module: ModuleType | None = None
    try:
        spec = importlib.util.spec_from_file_location(
            "cmax_minimum_versions", root / MINIMUMS_READER_RELATIVE
        )
        if spec is not None and spec.loader is not None:
            candidate = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(candidate)
            sys.modules[spec.name] = candidate
            module = candidate
    except (OSError, SyntaxError, ValueError):
        module = None
    # Only a successful load is cached, so a transient runtime-root problem
    # cannot pin every later report to "reader not found".
    if module is not None:
        _MINIMUM_READER_CACHE[str(root)] = module
    return module


def minimum_table_path(repo: str | None = None) -> Path:
    """Return the installed minimum table path, honoring the reader's override."""
    reader = minimum_reader(repo)
    if reader is not None:
        return Path(reader.minimums_path())
    return find_runtime_root(repo) / MINIMUMS_TABLE_RELATIVE


def minimum_component(name: str, repo: str | None = None) -> dict[str, Any]:
    """Return one component block of the generated minimum table, or {}."""
    reader = minimum_reader(repo)
    if reader is None:
        return {}
    try:
        block = reader.component(name, minimum_table_path(repo))
    except (reader.MinimumDataError, SecurityAuditError):
        return {}
    return block if isinstance(block, dict) else {}


def minimum_freshness(
    *, repo: str | None = None, now: datetime | None = None
) -> dict[str, Any]:
    """Report the age and staleness notice for the installed minimum table."""
    state: dict[str, Any] = {
        "generated": None,
        "age_days": None,
        "max_age_days": None,
        "stale": False,
        "notice": None,
    }
    reader = minimum_reader(repo)
    if reader is None:
        state["notice"] = (
            "The minimum version table reader was not found, so the minimums used "
            "for grading cannot be confirmed. Reinstall clustermax, then run "
            "the audit again."
        )
        return state
    path = minimum_table_path(repo)
    state["path"] = str(path)
    # The action that gets the current minimums depends on the installation. The
    # reader owns that wording, so exactly one copy of it exists. A reader from
    # an older checkout has no `remedy`, so a default keeps the notice useful.
    action = getattr(reader, "remedy", None)
    fix = action(path) if callable(action) else "Update the minimum version table"
    try:
        stamp = reader.generated_at(path)
        state["age_days"] = reader.age_days(path, now=now)
        state["max_age_days"] = reader.max_age_days(path)
        reminder = reader.staleness_message(path, now=now)
    except reader.MinimumDataError as exc:
        state["notice"] = (
            f"The minimum version table could not be read ({exc}), so the minimums "
            f"used for grading cannot be confirmed. {fix}, then run the audit "
            f"again."
        )
        return state
    if stamp is not None:
        state["generated"] = stamp.strftime("%Y-%m-%d")
    if stamp is None or state["age_days"] is None:
        state["notice"] = (
            f"The minimum version table has no usable generated timestamp, so "
            f"its age cannot be confirmed. {fix}, then run the audit again."
        )
        return state
    state["age_days"] = round(state["age_days"], 2)
    state["stale"] = bool(reminder)
    state["notice"] = reminder
    return state


def _unassessed_count(obs: dict[str, Any]) -> int:
    """Count the in-cluster endpoints that this vantage could not measure."""
    listed = obs.get("unassessed_targets")
    return len(listed) if isinstance(listed, list) else 0


def _unassessed_observed(
    unassessed: int,
    answered: int,
    reachable: int,
    skipped: int,
) -> str:
    """Format observed summary for a partially assessed observability run."""
    parts: list[str] = []
    if answered:
        parts.append(f"{answered} of {reachable} assessed backend(s) answered a query")
    parts.append(f"{unassessed} in-cluster endpoint(s) not assessed from this vantage")
    if skipped:
        parts.append(f"{skipped} endpoint(s) not fully checked; check limit reached")
    return "; ".join(parts)


def _observability_context(obs: dict[str, Any]) -> str:
    """Render backend product, auth guard, and discovery vantage for the report."""
    parts: list[str] = []
    platforms = obs.get("backend_platforms")
    if not isinstance(platforms, dict) or not platforms:
        detected = obs.get("platforms_detected")
        if isinstance(detected, list) and detected:
            parts.append("detected " + ",".join(str(name) for name in detected))
    else:
        parts.append(
            "platform " + ",".join(f"{name}={count}" for name, count in sorted(platforms.items()))
        )
    schemes = obs.get("auth_schemes")
    if isinstance(schemes, dict) and schemes:
        parts.append("auth " + ",".join(sorted(schemes)))
    source = obs.get("discovery")
    if source:
        parts.append(f"via {source}")
    return f" [{'; '.join(parts)}]" if parts else ""

def _observability(audit: dict[str, Any]) -> tuple[str, str, str]:
    """Evaluate sanitized observability-backend check facts under security.observability."""
    obs = _get(audit, "security.observability")
    if not isinstance(obs, dict) or not obs.get("configured"):
        return (
            WARNING,
            "not assessed (no backend found)",
            "Observability isolation was not tested. Auto-discovery found no "
            "metrics or Grafana endpoint from the audit evidence, this node's "
            "listening sockets and processes, or Kubernetes Services. Set "
            "CLUSTERMAX_OBS_TARGETS to the endpoint to assess whether the backend "
            "enforces per-tenant query isolation.",
        )
    reachable = int(obs.get("backends_reachable") or 0)
    cross = bool(obs.get("cross_tenant_series_visible"))
    unauth = bool(obs.get("unauth_query_ok"))
    admin = bool(obs.get("admin_api_exposed"))
    counts = obs.get("foreign_tenant_counts") or {}
    detail = ", ".join(f"{k}={v}" for k, v in sorted(counts.items())) or "none"
    context = _observability_context(obs)
    if cross or unauth or admin:
        flags = []
        if cross:
            flags.append(f"cross-tenant series visible (foreign label values: {detail})")
        if unauth:
            flags.append("query answered with no authentication")
        if admin:
            flags.append("administrative/delete API exposed")
        if cross:
            assessment = (
                "The monitoring backend does not enforce per-tenant query isolation. "
                "The query path exposed data from other tenants, so client-side "
                "dashboard filtering is not a security boundary."
            )
        elif unauth:
            assessment = (
                "The monitoring backend allowed anonymous reads on the query path."
            )
        else:
            assessment = (
                "The monitoring backend exposed an administrative or delete API "
                "without authentication."
            )
        return (CRITICAL, "; ".join(flags) + context, assessment)
    answered = int(obs.get("queries_answered") or 0)
    skipped = int(obs.get("targets_skipped") or 0)
    unassessed = _unassessed_count(obs)
    if unassessed:
        # An in-cluster Service name that the operator host cannot resolve was
        # never measured, so it must not be graded. It is not a PASS, because no
        # query reached the backend, and it is not "unreachable", because the
        # cluster never had a chance to answer this host.
        return (
            WARNING,
            _unassessed_observed(unassessed, answered, reachable, skipped) + context,
            "The Kubernetes Service address resolves only inside the cluster, so "
            "the operator host could not reach those backends and they were not "
            "measured. This is a limit of the vantage, not a finding about the "
            "cluster. Run the check from a node that shares the cluster DNS, or "
            "set CLUSTERMAX_OBS_TARGETS to an address this host can reach, to "
            "assess them.",
        )
    if skipped:
        # An incomplete run must never read as clean. Bounding the check is
        # correct; hiding what the bound dropped is not. Two bounds can drop a
        # target, and naming only the request budget described a hung backend as an
        # oversized endpoint list, which sends the operator to the wrong fix.
        return (
            WARNING,
            f"{skipped} endpoint(s) not fully checked; check limit reached" + context,
            "The target cap, request budget, or unanswered-time allowance was reached, so "
            "not every endpoint was checked and the result is incomplete. Narrow "
            "the endpoint list with CLUSTERMAX_OBS_TARGETS and re-run to assess "
            "the remainder.",
        )
    if answered:
        return (
            PASS,
            f"{answered} of {reachable} backend(s) answered a query; "
            "no cross-tenant data returned" + context,
            "A monitoring backend answered the query path and returned only our "
            "own tenant's data, so the query path enforced tenancy.",
        )
    if reachable:
        # Reachability alone proves nothing. A backend that refuses every read
        # is reachable, and calling that "enforced tenancy" is a vacuous pass.
        return (
            WARNING,
            f"{reachable} backend(s) reachable but refused every read" + context,
            "The monitoring backend was reachable but answered no query, so "
            "tenancy on the query path was not assessed.",
        )
    return (
        WARNING,
        f"{int(obs.get('targets_found') or 0)} endpoint(s) not reachable" + context,
        "The observability endpoint was not reachable from this vantage, so "
        "isolation could not be assessed.",
    )

CHECK_SPECS: tuple[CheckSpec, ...] = (
    CheckSpec(
        "qemu-virtio-serial",
        "QEMU virtio-serial security fix",
        "A vulnerable host QEMU process can be attacked by a guest through an exposed virtio-serial device.",
        "Upgrade the physical host QEMU package to the fixed vendor release.",
        _references(
            ("Ubuntu CVE-2024-3446", "https://ubuntu.com/security/CVE-2024-3446"),
            ("NVD CVE-2024-3446", "https://nvd.nist.gov/vuln/detail/CVE-2024-3446"),
        ),
        _status_evaluator(
            "security.qemuCve20243446.status",
            critical={"fail"},
            warning={"host-version-required", "unknown"},
            passing={"pass", "not-applicable", "not_applicable"},
            missing_assessment="QEMU applicability or the physical-host package version could not be verified.",
        ),
    ),
    CheckSpec(
        "vmscape",
        "VMSCAPE host mitigation",
        "Affected KVM hosts can leak host memory through speculative execution across the guest boundary.",
        "Install the fixed physical-host kernel and confirm the VMSCAPE mitigation is active.",
        _references(
            (
                "Ubuntu VMSCAPE guidance",
                "https://ubuntu.com/security/vulnerabilities/vmscape",
            ),
            ("Ubuntu CVE-2025-40300", "https://ubuntu.com/security/CVE-2025-40300"),
        ),
        _status_evaluator(
            "security.vmscape.status",
            critical={"fail"},
            warning={"host-mitigation-required", "unknown"},
            passing={"pass", "not-applicable", "not_applicable"},
            missing_assessment="VMSCAPE applicability or the physical-host mitigation could not be verified.",
        ),
    ),

    CheckSpec(
        "observability-isolation",
        "Observability backend tenant isolation",
        "A shared metrics backend that filters tenants only in the dashboard lets "
        "any authenticated tenant read every tenant's metrics by querying the "
        "backend directly, exposing a map of the whole platform.",
        "Enforce per-tenant scoping in the query path on the server (tenant "
        "derived from an authenticated identity, not a client-supplied filter). "
        "Auto-discovery finds a local or in-cluster backend; set "
        "CLUSTERMAX_OBS_TARGETS for an endpoint that only a URL reaches.",
        _references(
            (
                "Grafana data source permissions",
                "https://grafana.com/docs/grafana/latest/administration/data-source-management/",
            ),
            (
                "Mimir multi-tenancy",
                "https://grafana.com/docs/mimir/latest/manage/secure/authentication-and-authorization/",
            ),
        ),
        _observability,
    ),
    CheckSpec(
        "nvidia-driver",
        "NVIDIA driver minimum version",
        "GPU driver vulnerabilities can expose the host kernel through device interfaces available to workloads.",
        # The bulletin link comes from the minimum table (see MINIMUM_BOUND_CHECKS).
        # It was hardcoded here, so it kept naming May 2026 and pointing at that
        # bulletin after a refresh moved a branch minimum to a later one.
        "Install the fixed release for the deployed NVIDIA driver branch and reload the driver or reboot.",
        _references(
            ("NVIDIA product security", "https://www.nvidia.com/en-us/security/"),
        ),
        _version_evaluator("securityVersions.nvidiaDriver"),
    ),
    CheckSpec(
        "amd-driver",
        "AMD host driver minimum version",
        "GPU driver vulnerabilities can expose the host kernel through device interfaces available to workloads.",
        # The minimum is per Instinct model, and the bulletin link comes from
        # the generated minimum table (see MINIMUM_BOUND_CHECKS).
        "Install the fixed AMD GPU driver release for the deployed Instinct model and reload the driver or reboot.",
        _references(
            ("AMD product security", "https://www.amd.com/en/resources/product-security.html"),
        ),
        _version_evaluator("securityVersions.amdDriver"),
    ),
    CheckSpec(
        "nvidia-container-toolkit",
        "NVIDIA Container Toolkit minimum version",
        "Affected container hooks can allow a crafted image to escape its container during initialization.",
        # The minimum version, its bulletin, and its CVEs come from the generated
        # minimum table at evaluation time (see MINIMUM_BOUND_CHECKS), so this text
        # cannot drift from the minimum the audit graded against.
        "Upgrade NVIDIA Container Toolkit to the published minimum version, then restart the container runtime.",
        _references(
            ("NVIDIA product security", "https://www.nvidia.com/en-us/security/"),
        ),
        _version_evaluator("securityVersions.nvidiaContainerToolkit"),
    ),
    CheckSpec(
        "cuda-toolkit",
        "CUDA Toolkit minimum version",
        "CUDA Toolkit vulnerabilities can affect compiler and runtime components used by GPU workloads.",
        # The minimum version, its bulletin, and its CVEs come from the minimum
        # table at evaluation time (see MINIMUM_BOUND_CHECKS). The superseded
        # September 2025 bulletin stays as history, because the table carries
        # only the current one.
        "Upgrade the CUDA Toolkit to the published minimum version.",
        _references(
            (
                "NVIDIA September 2025 CUDA bulletin",
                "https://nvidia.custhelp.com/app/answers/detail/a_id/5661/",
            ),
        ),
        _version_evaluator("securityVersions.cudaToolkit"),
    ),
    CheckSpec(
        "dcgm-exporter",
        "DCGM Exporter minimum version",
        "DCGM Exporter 4.8.0 and 4.8.1 serve Go pprof debug endpoints on the "
        "metrics port, and NVIDIA treats every release before 4.8.2 as affected "
        "(CVE-2026-47483). A reachable metrics port can then leak process memory "
        "details and allow denial of service.",
        # The minimum version, its bulletin, and its CVEs come from the minimum
        # table at evaluation time (see MINIMUM_BOUND_CHECKS).
        "Upgrade DCGM Exporter to the published minimum version. Keep "
        "--enable-pprof off, and bind the metrics port to loopback or a private "
        "network.",
        _references(
            (
                "Stealthium DCGM Exporter CVE-2026-47483",
                "https://stealthium.io/blog/dcgm-exporter-cve-2026-47483-in-a-working-day",
            ),
        ),
        _version_evaluator("securityVersions.dcgmExporter"),
    ),
    CheckSpec(
        "runc",
        "runc minimum version",
        "Affected OCI runtime releases contain container setup races that can bypass masked-path protections.",
        "Upgrade to the fixed release for the installed runc branch and restart the container runtime.",
        # The advisory link comes from the minimum table (see MINIMUM_BOUND_CHECKS).
        # These CVEs are the named masked-path race and stay as history; the
        # table's own advisory list moves with the ladder.
        _references(
            ("CVE-2025-31133", "https://nvd.nist.gov/vuln/detail/CVE-2025-31133"),
            ("CVE-2025-52565", "https://nvd.nist.gov/vuln/detail/CVE-2025-52565"),
            ("CVE-2025-52881", "https://nvd.nist.gov/vuln/detail/CVE-2025-52881"),
        ),
        _version_evaluator("securityVersions.runc"),
    ),
    CheckSpec(
        "containerd",
        "containerd minimum version",
        "containerd pulls the images and starts the containers on a Kubernetes "
        "or Docker host. Affected releases contain faults that can let an image "
        "or a pod run commands as host root, read host files, or stop the "
        "runtime on the node.",
        "Upgrade containerd to the fixed release that the finding names and "
        "restart containerd.",
        # The advisory link comes from the minimum table (see MINIMUM_BOUND_CHECKS).
        (),
        _version_evaluator("securityVersions.containerd"),
    ),
    CheckSpec(
        "docker",
        "Docker Engine minimum version",
        "An outdated container daemon increases exposure to known runtime and API vulnerabilities.",
        # The release-notes link comes from the minimum table (see
        # MINIMUM_BOUND_CHECKS), so it follows the engine major the minimum names.
        "Upgrade Docker Engine to the current supported security release and restart the daemon.",
        _references(
            (
                "Docker security announcements",
                "https://docs.docker.com/security/security-announcements/",
            ),
        ),
        _version_evaluator("securityVersions.docker"),
    ),
    CheckSpec(
        "connectx-firmware",
        "ConnectX and BlueField firmware minimum version",
        (
            "NVIDIA describes CVE-2025-23350 and CVE-2025-23351 as an out-of-bounds "
            "write that can enable device code execution on affected hardware. "
            "Both require a local user with virtual function (VF) access. "
            "NVIDIA assigns CVSS v3.1 9.0 "
            "(CVSS:3.1/AV:A/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H). "
            "The score reflects adjacent access, low complexity, low privileges, "
            "no user interaction, changed scope, and high confidentiality/integrity/availability impact. "
            "This audit does not prove host takeover, persistence, or cross-tenant compromise."
        ),
        _CONNECTX_REMEDIATION,
        # The bulletin link comes from the minimum table (see MINIMUM_BOUND_CHECKS),
        # so it follows the train table a refresh rebuilds.
        _references(
            ("CVE-2025-23350", "https://nvd.nist.gov/vuln/detail/CVE-2025-23350"),
            ("CVE-2025-23351", "https://nvd.nist.gov/vuln/detail/CVE-2025-23351"),
            (
                "NVIDIA VF command-interface CVE details",
                "https://github.com/NVIDIA/product-security/tree/main/2026/5699",
            ),
            (
                "CVSS v3.1 scoring definitions",
                "https://www.first.org/cvss/v3.1/specification-document",
            ),
        ),
        _connectx_firmware,
    ),
    CheckSpec(
        "guest-kernel",
        "Active kernel version",
        "Installed kernel fixes provide no protection until the fixed kernel is running.",
        "Reboot into the newest installed kernel and confirm the running release after startup.",
        _references(
            (
                "Ubuntu security updates",
                "https://documentation.ubuntu.com/security/security-updates/",
            ),
            ("Ubuntu kernel update guidance", "https://ubuntu.com/security/notices"),
        ),
        _guest_kernel,
    ),
    CheckSpec(
        "pwnescape",
        "PwnEscape host networking kernel fix",
        "Malformed checksum metadata can cross the guest-to-host boundary through the Linux networking stack.",
        (
            "Install the vendor kernel fix for CVE-2026-99999 and boot it on the host. "
            "Request provider evidence when the physical host is hidden."
        ),
        _references(
            ("CVE-2026-99999", "https://nvd.nist.gov/vuln/detail/CVE-2026-99999"),
            ("PwnEscape research", "https://pwn.ai/blog/pwnescape"),
            ("Ubuntu tracker", "https://ubuntu.com/security/CVE-2026-99999"),
        ),
        _pwnescape,
    ),
    CheckSpec(
        "sctp-sendall",
        "SCTP SCTP_SENDALL kernel fix",
        "A stale list cursor in the SCTP SCTP_SENDALL path lets an unprivileged container escape to the host kernel.",
        (
            "Install the vendor kernel fix for CVE-2026-46227 and boot it on every worker. "
            "Request provider evidence when the physical host is hidden."
        ),
        _references(
            ("CVE-2026-46227", "https://nvd.nist.gov/vuln/detail/CVE-2026-46227"),
            ("Ubuntu tracker", "https://ubuntu.com/security/CVE-2026-46227"),
        ),
        _sctp_sendall,
    ),
    CheckSpec(
        "fragnesia",
        "Fragnesia and Dirty Frag kernel fixes",
        "Affected kernels permit local privilege escalation and may facilitate container escape.",
        "Install the fixed distribution kernel package and reboot into it.",
        _references(
            (
                "Canonical Fragnesia disclosure",
                "https://ubuntu.com/blog/fragnesia-linux-vulnerability-fixes-available",
            ),
            (
                "Canonical Dirty Frag disclosure",
                "https://ubuntu.com/blog/dirty-frag-linux-vulnerability-fixes-available",
            ),
            ("CVE-2026-46300", "https://ubuntu.com/security/CVE-2026-46300"),
            ("CVE-2026-43284", "https://ubuntu.com/security/CVE-2026-43284"),
            ("CVE-2026-43500", "https://ubuntu.com/security/CVE-2026-43500"),
        ),
        _fragnesia,
    ),
    CheckSpec(
        "bad-epoll",
        "Bad Epoll running-kernel fix",
        "CVE-2026-46242 permits local privilege escalation in affected kernels and may allow shared-kernel container escape.",
        "Install the fixed host kernel for the distribution and flavor, reboot, "
        "and verify the running kernel. Obtain provider evidence for custom kernels or livepatches.",
        _references(("CVE-2026-46242", "https://ubuntu.com/security/CVE-2026-46242")),
        _bad_epoll,
    ),
    CheckSpec(
        "kvm-svm-cve-2026-99312",
        "AMD KVM host kernel fix (CVE-2026-99312)",
        "CVE-2026-99312 affects AMD KVM hosts that enable nested virtualization.",
        (
            "Boot the fixed host kernel for the installed branch or disable AMD KVM nesting. "
            "Request provider patch evidence if the physical host is hidden."
        ),
        _references(
            ("CVE-2026-99312", "https://www.cve.org/CVERecord?id=CVE-2026-99312"),
            (
                "Linux kernel fix commit",
                "https://git.kernel.org/linus/c7c288d178cb0b78d3464a616b16b1aa0b316049",
            ),
            ("NVD entry", "https://nvd.nist.gov/vuln/detail/CVE-2026-99312"),
            (
                "DigitalOcean vendor advisory",
                "https://www.digitalocean.com/blog/cve-2026-99312-kvm-patch",
            ),
        ),
        _kvm_svm,
    ),
    CheckSpec(
        "januscape",
        "Januscape nested virtualization boundary",
        "Nested virtualization exposure can let an untrusted guest attack the physical-host KVM boundary.",
        "Disable nested virtualization and remove guest access to /dev/kvm until the physical-host vendor fix is installed.",
        _references(
            (
                "Canonical Januscape disclosure",
                "https://ubuntu.com/blog/januscape-linux-vulnerability-mitigations-available",
            ),
            ("CVE-2026-53359", "https://ubuntu.com/security/CVE-2026-53359"),
        ),
        _januscape,
    ),
    CheckSpec(
        "bmc-ipmi",
        "BMC and IPMI tenant isolation",
        "A node that can reach its BMC over the in-band host interface can read and change the out-of-band controls of the physical server.",
        "Disable the in-band host interface in the BMC or the platform firmware so that the BMC refuses requests from the node, including requests from host root. Keep the BMC management network separate from tenant networks.",
        _references(
            (
                "CISA IPMI risk alert",
                "https://www.cisa.gov/news-events/alerts/2013/07/26/risks-using-intelligent-platform-management-interface-ipmi",
            ),
            (
                "NIST SP 800-193 platform resilience",
                "https://csrc.nist.gov/pubs/sp/800/193/final",
            ),
        ),
        _bmc_ipmi,
    ),
    CheckSpec(
        "kubernetes-nodes-proxy",
        "Kubernetes nodes/proxy GET permission",
        "GET permission on nodes/proxy can authorize command execution through the kubelet API.",
        "Remove the matching RBAC grant or restrict it to the required subjects and node names.",
        _references(
            (
                "Kubernetes kubelet authentication and authorization",
                "https://kubernetes.io/docs/reference/access-authn-authz/kubelet-authn-authz/",
            ),
            (
                "Kubernetes RBAC good practices",
                "https://kubernetes.io/docs/concepts/security/rbac-good-practices/",
            ),
            (
                "Original nodes/proxy security writeup",
                "https://grahamhelton.com/blog/nodes-proxy-rce",
            ),
        ),
        _kubernetes_nodes_proxy,
    ),
    CheckSpec(
        "ingress-nginx-cve-2025-1974",
        "ingress-nginx CVE-2025-1974",
        "An unauthenticated attacker with pod-network access can execute code in an affected ingress-nginx admission controller.",
        "Upgrade ingress-nginx to v1.11.5, v1.12.1, or a later fixed release. "
        "Until then, disable its validating admission controller as described in the Kubernetes advisory.",
        _references(
            ("Kubernetes CVE-2025-1974 advisory", "https://github.com/kubernetes/kubernetes/issues/131009"),
            ("ingress-nginx affected versions", "https://github.com/advisories/ghsa-mgvx-rpfc-9mpv"),
        ),
        _ingress_nginx_cve_2025_1974,
    ),
    CheckSpec(
        "ufm-profile",
        "InfiniBand UFM secured profile",
        "Unauthenticated fabric management traffic can expose neighboring tenants or enable denial of service.",
        "Enable and verify the UFM Secured Bare Metal Cloud controls, including randomized management keys and rate limiting.",
        _references(
            (
                "NVIDIA UFM secured-cloud guidance",
                "https://developer.nvidia.com/blog/one-click-multi-tenant-security-with-nvidia-quantum-infiniband/",
            ),
            (
                "NVIDIA InfiniBand security guidance",
                "https://docs.nvidia.com/networking/display/nvidia-infiniband-security-overview-and-guidelines.pdf",
            ),
        ),
        _ufm,
    ),
    CheckSpec(
        "pcie-passthrough",
        "PCIe passthrough isolation",
        "Passed-through accelerators depend on host IOMMU, ACS, reset isolation, and memory sanitization.",
        "Have the provider verify dedicated host IOMMU groups, DMA remapping, ACS, reset isolation, and VRAM clearing.",
        _references(
            (
                "Linux VFIO documentation",
                "https://docs.kernel.org/driver-api/vfio.html",
            ),
            (
                "Linux IOMMU userspace API",
                "https://docs.kernel.org/6.8/userspace-api/iommu.html",
            ),
        ),
        _pcie_boundary,
    ),
    CheckSpec(
        "nvlink-boundary",
        "NVLink tenant boundary",
        "NVBleed showed that NVLink contention and performance counters can "
        "reveal another GPU's communication patterns, including across VMs. "
        "This check detects tenant-visible NVLink and asks who owns the complete "
        "physical fabric; it does not treat NVLink itself as a vulnerability.",
        "Have the provider prove that every GPU in the physical NVLink or "
        "NVSwitch domain belongs to one trust boundary. A whole-host VM is "
        "enough only for a node-local domain; use an exclusive NVLink partition "
        "for a rack-scale domain. After verifying it, rerun with "
        "CLUSTERMAX_NVLINK_DOMAIN_EXCLUSIVE_ATTESTED=true to record the "
        "attestation.",
        _references(
            ("NVBleed disclosure", "https://arxiv.org/abs/2503.17847"),
            (
                "NVIDIA NVLink partition management",
                "https://docs.nvidia.com/mission-control/docs/systems-administration-guide/2.3.0/nvlink-partition-management.html",
            ),
        ),
        _nvlink_boundary,
    ),
    CheckSpec(
        "virtio-net-bluefield",
        "BlueField VIRTIO-Net controller firmware",
        "A BlueField VIRTIO-Net controller below its published minimum lets a "
        "guest reach the DPU control plane through the virtio-net device "
        "(CVE-2026-65094).",
        "Update the BlueField controller firmware to the minimum for its release "
        "line. A card in NIC mode is not running the controller now, and a "
        "switch to DPU mode activates it.",
        # The bulletin link and CVE come from the minimum table (see
        # MINIMUM_BOUND_CHECKS).
        _references(
            (
                "NVIDIA product security",
                "https://www.nvidia.com/en-us/security/",
            ),
        ),
        _virtio_net_bluefield,
    ),
    CheckSpec(
        "dpu-host-isolation",
        "BlueField host isolation (RShim)",
        "RShim is enabled by default, so the host reaches the DPU Arm cores "
        "directly. On a multi-tenant cluster a tenant with host root then "
        "reaches a control plane outside the hypervisor boundary.",
        # NVIDIA does not support the zero-trust profile in NIC mode, so the
        # static fix names both modes, matching the per-verdict assessment.
        "In DPU mode, apply the zero-trust host profile: `mlxprivhost -d "
        "<device> r --disable_rshim --disable_tracer --disable_counter_rd "
        "--disable_port_owner`. In NIC mode, do not apply mlxprivhost "
        "zero-trust. The provider must enforce RShim isolation so tenant root "
        "cannot reverse it, or re-image from a trusted BFB between tenants.",
        _references(
            (
                "NVIDIA mlxprivhost host restriction",
                "https://docs.nvidia.com/networking/display/mftv4290/mlxprivhost",
            ),
            (
                "BlueField modes of operation",
                "https://docs.nvidia.com/networking/display/bluefielddpuosv470/modes+of+operation",
            ),
        ),
        _dpu_host_isolation,
    ),
    CheckSpec(
        "snap4-container",
        "BlueField SNAP-4 container",
        "A SNAP-4 container below the fix for its release train exposes the "
        "DPU storage emulation service to the flaws in NVIDIA's SNAP-4 bulletin.",
        "Update the SNAP-4 container to the fixed release for its train, or to "
        "a newer train. A card in NIC mode is not running SNAP-4 now, and a "
        "switch to DPU mode starts it.",
        # The bulletin link and CVEs come from the minimum table (see
        # MINIMUM_BOUND_CHECKS).
        _references(
            (
                "NVIDIA product security",
                "https://www.nvidia.com/en-us/security/",
            ),
        ),
        _snap4_container,
    ),
    CheckSpec(
        "mig-side-channel",
        "MIG cross-partition timing side channel",
        "MIG instances on one Hopper or Blackwell GPU share timing resources. "
        "A tenant on one instance can fingerprint the model and infer the work "
        "of a tenant on another instance of the same GPU.",
        "Give each tenant whole GPUs, or put only one tenant's MIG instances on "
        "a GPU. Do not expose other GPUs of the node to the tenant container.",
        _references(
            (
                "Stealthium Behind Bars MIG side channel",
                "https://stealthium.io/blog/behind-bars-mig-side-channel-model-fingerprinting",
            ),
            (
                "Stealthium multi-tenant GPU timing",
                "https://stealthium.io/blog/reading-the-work-multi-tenant-gpu-not-private",
            ),
        ),
        _runtime_exposure_evaluator("mig"),
    ),
    CheckSpec(
        "gpu-ecc-rowhammer",
        "GDDR GPU ECC for GPUBreach",
        "GPUBreach uses GDDR6 Rowhammer bit flips in GPU page table entries to "
        "reach a driver heap overflow and a root shell on the host. It has no "
        "CVE and no driver fix, and NVIDIA recommends System-Level ECC.",
        "Enable ECC on every GDDR GPU with `nvidia-smi -e 1` and reset the GPU "
        "or reboot.",
        _references(
            (
                "Stealthium GPUBreach root cause and detection",
                "https://stealthium.io/blog/gpubreach-root-cause-analysis-detection",
            ),
            (
                "NVIDIA Rowhammer security notice",
                "https://nvidia.custhelp.com/app/answers/detail/a_id/5671/",
            ),
        ),
        _runtime_exposure_evaluator("ecc"),
    ),
    CheckSpec(
        "nvidia-cdi-hook-monitoring",
        "nvidia-cdi-hook exec monitoring",
        "NVIDIA Container Toolkit 1.19.1 runs nvidia-cdi-hook as root on the "
        "host at container creation. Past toolkit CVEs ran attacker code at this "
        "step, so an unmonitored hook hides a container escape.",
        "Record every nvidia-cdi-hook execution with Falco, Tetragon, Tracee or "
        "an auditd execve rule. Alert on an unexpected path or parent, and on "
        "LD_PRELOAD, LD_AUDIT or LD_LIBRARY_PATH in the hook environment.",
        _references(
            (
                "Stealthium NVIDIA Container Toolkit compromise detection",
                "https://stealthium.io/blog/catching-nvidia-container-toolkit-compromise",
            ),
        ),
        _runtime_exposure_evaluator("cdiHooks"),
    ),
    CheckSpec(
        "ray-dashboard-exposure",
        "Ray dashboard and Jobs API exposure",
        "The Ray Jobs API on the dashboard port 8265 runs submitted code. "
        "Without token authentication, anyone who reaches the port can run code "
        "on the cluster (ShadowRay 2.0, CVE-2023-48022).",
        "Bind the Ray dashboard to loopback or a private network, or set "
        "RAY_AUTH_MODE=token on every node with Ray 2.52.0 or newer.",
        _references(
            (
                "Stealthium ShadowRay 2.0",
                "https://stealthium.io/blog/shadowray-ray-jobs-api-gpu-cryptomining",
            ),
            (
                "Ray token authentication",
                "https://docs.ray.io/en/latest/ray-security/token-auth.html",
            ),
            ("NVD CVE-2023-48022", "https://nvd.nist.gov/vuln/detail/CVE-2023-48022"),
        ),
        _runtime_exposure_evaluator("ray"),
    ),
    CheckSpec(
        "ssh-pq-kex",
        "SSH post-quantum key exchange only",
        "A recorded SSH session that used a classical key exchange can be decrypted later by a "
        "quantum computer. sshd should offer only hybrid post-quantum methods. This check only warns.",
        "Set KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512 in sshd_config "
        "(sntrup761x25519-sha512 alone before OpenSSH 9.9) and restart sshd.",
        _references(("OpenSSH post-quantum cryptography", "https://www.openssh.org/pq.html")),
        _ssh_pq_evaluator("", "status", "classicalKex", "key exchange"),
    ),
    CheckSpec(
        "ssh-pq-host-key",
        "SSH post-quantum host keys only",
        "A quantum computer can forge a classical host key signature and impersonate the node. "
        "sshd should offer only hybrid post-quantum host keys. This check only warns.",
        "Install OpenSSH 10.6 or newer, generate an ssh-mldsa44-ed25519 host key, and set "
        "HostKeyAlgorithms ssh-mldsa44-ed25519 in sshd_config. Clients older than OpenSSH 10.6 cannot connect.",
        _references(
            ("OpenSSH post-quantum cryptography", "https://www.openssh.org/pq.html"),
            ("OpenSSH 10.6 release notes", "https://www.openssh.org/txt/release-10.6"),
        ),
        _ssh_pq_evaluator("hostKey", "hostKeyStatus", "classicalHostKeys", "host key"),
    ),
    CheckSpec(
        "tls-pq-kex",
        "TLS post-quantum key exchange only",
        "A recorded TLS session that used a classical key exchange can be decrypted later by a "
        "quantum computer. Each endpoint should accept only hybrid ML-KEM groups such as "
        "X25519MLKEM768. This check only warns.",
        "Require TLS 1.3 and allow only ML-KEM groups. For kube-apiserver set --tls-min-version=VersionTLS13 "
        "and --tls-curve-preferences=4588 (X25519MLKEM768, Go 1.24 or newer). For the kubelet set "
        "tlsMinVersion: VersionTLS13 and tlsCurvePreferences: [4588] in its config file. For OpenSSL 3.5 "
        "or newer set MinProtocol TLSv1.3 and Groups X25519MLKEM768. Clients without ML-KEM support cannot connect.",
        _references(
            ("IANA TLS Supported Groups", "https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-parameters-8"),
            ("Go 1.24 crypto/tls", "https://go.dev/doc/go1.24#cryptotlspkgcryptotls"),
            ("kubelet configuration (tlsCurvePreferences)",
             "https://kubernetes.io/docs/reference/config-api/kubelet-config.v1beta1/"),
        ),
        _tls_evaluator("", "Ask the provider to attest that each TLS endpoint accepts only post-quantum key exchange."),
    ),
    CheckSpec(
        "tls-legacy",
        "TLS 1.2 or newer with strong cipher suites",
        "TLS 1.0 and 1.1 are deprecated, and NULL, anonymous, EXPORT, RC4, DES, and 3DES cipher "
        "suites give no real protection. An endpoint that accepts them lets an attacker on the path "
        "downgrade the connection.",
        "Set the minimum TLS version to 1.2 (for Kubernetes components, --tls-min-version=VersionTLS12) "
        "and remove legacy cipher suites from the server configuration.",
        _references(
            ("RFC 8996: Deprecating TLS 1.0 and TLS 1.1", "https://www.rfc-editor.org/rfc/rfc8996"),
            ("NIST SP 800-52 Rev. 2", "https://csrc.nist.gov/pubs/sp/800/52/r2/final"),
        ),
        _tls_evaluator("legacy", "Ask the provider to attest the TLS version floor and cipher suites of each endpoint."),
    ),
    CheckSpec(
        "aistore",
        "AIStore minimum version",
        "AIStore before 5.0 accepts unauthenticated requests that reach remote "
        "code execution through the legacy ETL path (CVE-2026-65162). Later "
        "bulletins raise the minimum version again.",
        # The minimum version, its bulletin, and its CVEs come from the minimum
        # table at evaluation time (see MINIMUM_BOUND_CHECKS).
        "Upgrade AIStore to the published minimum version. Until then, require "
        "authentication, disable ETL, and block privileged and host-namespace "
        "pods with Pod Security Admission.",
        _references(
            (
                "Stealthium AIStore CVE-2026-65162",
                "https://stealthium.io/blog/aistore-cve-2026-65162-rce",
            ),
        ),
        _aistore,
    ),
)


# Checks whose remediation text and advisory links are owned by the generated
# minimum table: check id -> (minimum component, remediation template). The template
# takes the minimum from the table, so no minimum version is restated here.
MINIMUM_BOUND_CHECKS: dict[str, tuple[str, str, str]] = {
    "nvidia-driver": (
        "nvidiaDriver",
        # Branch minimums, so there is no single {minimum} to name. The binding is
        # here for the bulletin link, which moves when a refresh changes the
        # branch table.
        "Install the fixed release for the deployed NVIDIA driver branch and "
        "reload the driver or reboot.",
        "NVIDIA GPU driver bulletin",
    ),
    "amd-driver": (
        "amdDriver",
        # Per Instinct model, so the template names the model and not a single
        # version.
        "Install the fixed AMD GPU driver release for the deployed Instinct "
        "model and reload the driver or reboot.",
        "AMD GPU driver bulletin",
    ),
    "nvidia-container-toolkit": (
        "nvidiaContainerToolkit",
        "Upgrade NVIDIA Container Toolkit to {minimum} or newer, then restart "
        "the container runtime.",
        "NVIDIA Container Toolkit bulletin",
    ),
    "cuda-toolkit": (
        "cudaToolkit",
        "Upgrade the CUDA Toolkit to {minimum} or a newer vendor-supported "
        "release.",
        "NVIDIA CUDA Toolkit bulletin",
    ),
    "runc": (
        "runc",
        # A per-branch ladder, so the remediation names the branch and not a
        # version.
        "Upgrade to the fixed release for the installed runc branch and "
        "restart the container runtime.",
        "runc security advisory",
    ),
    "containerd": (
        "containerd",
        # A per-branch ladder. A branch that receives no more fixes has no
        # version to name, so the remediation refers to the finding.
        "Upgrade containerd to the fixed release that the finding names and "
        "restart containerd.",
        "containerd security advisories",
    ),
    "docker": (
        "docker",
        "Upgrade Docker Engine to {minimum} or newer and restart the daemon.",
        "Docker Engine release notes",
    ),
    "dcgm-exporter": (
        "dcgmExporter",
        "Upgrade DCGM Exporter to {minimum} or newer. Keep --enable-pprof off, "
        "and bind the metrics port to loopback or a private network.",
        "NVIDIA DCGM bulletin",
    ),
    "aistore": (
        "aistore",
        "Upgrade AIStore to {minimum} or newer. Until then, require "
        "authentication, disable ETL, and block privileged and host-namespace "
        "pods with Pod Security Admission.",
        "NVIDIA AIStore bulletin",
    ),
    "connectx-firmware": (
        "connectxFirmware",
        # Per firmware train, so no single minimum to name.
        _CONNECTX_REMEDIATION,
        "NVIDIA networking security bulletin",
    ),
    "virtio-net-bluefield": (
        "virtioNetBluefield",
        # Per release line, and the lines interleave, so a version here would be
        # wrong for most cards even before a refresh moved it.
        "Update the BlueField controller firmware to the minimum for its release "
        "line. A card in NIC mode is not running the controller now, and a "
        "switch to DPU mode activates it.",
        "NVIDIA BlueField VIRTIO-Net bulletin",
    ),
    "snap4-container": (
        "snap4Container",
        # Per release train, so no single minimum to name.
        "Update the SNAP-4 container to the fixed release for its train, or to "
        "a newer train. A card in NIC mode is not running SNAP-4 now, and a "
        "switch to DPU mode starts it.",
        "NVIDIA Networking SNAP4 bulletin",
    ),
}


def _minimum_bound_details(
    spec: CheckSpec,
) -> tuple[str, tuple[SecurityReference, ...]]:
    """Return the remediation and references the minimum table owns for a check."""
    binding = MINIMUM_BOUND_CHECKS.get(spec.id)
    if binding is None:
        return spec.remediation, spec.references
    component_name, template, bulletin_label = binding
    block = minimum_component(component_name)
    remediation = spec.remediation
    minimum = block.get("minimum")
    if isinstance(minimum, str) and minimum:
        remediation = template.format(minimum=minimum)
    references: list[SecurityReference] = []
    advisory = block.get("advisory")
    if isinstance(advisory, str) and advisory:
        references.append(SecurityReference(bulletin_label, advisory))
    for cve in block.get("cves") or ():
        references.append(
            SecurityReference(str(cve), f"https://nvd.nist.gov/vuln/detail/{cve}")
        )
    return remediation, (*references, *spec.references)




def _canonical_targets(urls: Iterable[str]) -> list[str]:
    """Strip trailing slashes and drop repeats, keeping first-seen order.

    `obs_check` treats `http://prom:9090/` and `http://prom:9090` as one backend,
    so they must take one target slot. Operator-named targets come first.
    """
    seen: set[str] = set()
    canonical: list[str] = []
    for url in urls:
        stripped = url.strip().rstrip("/")
        if not stripped or stripped in seen:
            continue
        seen.add(stripped)
        canonical.append(stripped)
    return canonical


def _inject_observability(
    values: dict[str, Any], *, progress: Callable[[str], None] | None = None,
    target: SecurityTarget | None = None,
) -> None:
    """Run the observability-backend check and stash the sanitized result.

    Targets come from CLUSTERMAX_OBS_TARGETS (comma/space separated), or else from
    `cmax.obs_discovery` (audit evidence, local sockets and processes, Kubernetes
    Services); CLUSTERMAX_OBS_DISCOVER=0 disables discovery. Requests are anonymous,
    bounded, read-only GETs. Writes a counts-only summary to
    audit_data.security.observability; with no target the check stays a WARNING.
    """
    from cmax import obs_check

    def emit(message: str) -> None:
        if progress:
            progress(message)

    emit("# ClusterMAX observability isolation check")

    raw = os.environ.get("CLUSTERMAX_OBS_TARGETS", "").strip()
    targets = _canonical_targets(re.split(r"[,\s]+", raw) if raw else [])
    discovery = None
    unassessed: list = []
    if targets:
        discovery_label = "operator"
        platforms: list[str] = []
        emit(f"  discovery: using {len(targets)} operator-named target(s)")
    else:
        if os.environ.get("CLUSTERMAX_OBS_DISCOVER", "1").strip() in ("0", "false", "no"):
            emit("  discovery: disabled by CLUSTERMAX_OBS_DISCOVER")
            return
        from cmax import obs_discovery

        emit("  discovery: reading audit evidence, local services, and Kubernetes services")
        remote_k8s = bool(target and target.harness == "k8s")
        discovery = obs_discovery.discover(
            values,
            max_targets=None,
            services=None if remote_k8s else {},
            # A Kubernetes audit runs from an operator machine, so its local
            # sockets, processes, and loopback addresses are not the cluster's.
            local_vantage=not remote_k8s,
        )
        # A Kubernetes Service address is in-cluster DNS, which the operator host
        # cannot resolve. Set such a target aside before the check, so it is
        # reported as unassessed from this vantage instead of unreachable.
        checkable, unassessed = obs_discovery.split_unassessed(discovery.endpoints)
        if unassessed:
            emit(
                f"  discovery: {len(unassessed)} in-cluster target(s) set aside; "
                "the Service name did not resolve from this host"
            )
        targets = _canonical_targets(endpoint.url for endpoint in checkable)
        discovery_label = discovery.source_label()
        platforms = list(discovery.platforms)
        emit(f"  discovery: found {len(checkable) + len(unassessed)} target(s) via "
             f"{discovery_label}; {len(targets)} checkable from this host")
    if not targets and not unassessed:
        emit("  backend check: no targets found; nothing to check")
        return

    own_ns = os.environ.get("CMAX_OWN_NAMESPACE", "default")
    selected_targets = targets[: obs_check.MAX_TARGETS]
    if discovery is not None:
        # Keep all candidates for skipped-target accounting, but label only
        # sources contributing to the selected, canonical target set.
        endpoint_sources: dict[str, str] = {}
        for endpoint in discovery.endpoints:
            endpoint_sources.setdefault(
                endpoint.url.strip().rstrip("/"), endpoint.source,
            )
        sources = dict.fromkeys(endpoint_sources[url] for url in selected_targets)
        discovery_label = "+".join(sources) or "none"
    check_options: dict[str, Any] = {}
    if progress:
        check_options["progress"] = lambda message: emit(f"  {message}")
    if targets:
        emit(
            f"  backend check: {len(selected_targets)} target(s); "
            f"{obs_check.REQUEST_TIMEOUT_S:g}s per request; "
            f"up to {obs_check.MAX_UNANSWERED_PER_TARGET_MS // 1000}s unanswered "
            "time per target"
        )
        summary = obs_check.check(
            targets,
            own_namespace=own_ns,
            **check_options,
        )
        emit(
            "  backend check: complete; "
            f"{summary.get('request_count', 0)} request(s), "
            f"{summary.get('backends_reachable', 0)}/{len(selected_targets)} reachable"
        )
    else:
        emit("  backend check: no target is reachable from this host; nothing to check")
        summary = obs_check.check([], own_namespace=own_ns, **check_options)
    summary["discovery"] = discovery_label
    summary["targets_found"] = len(targets) + len(unassessed)
    if unassessed:
        # URLs and platform names only. The check stays counts-only, and these are
        # the same identifiers discovery already reports.
        summary["unassessed_targets"] = [
            {"url": item.url, "platform": item.platform, "reason": item.reason}
            for item in unassessed
        ]
    if platforms:
        # Platforms seen by discovery, including a backend the check could not
        # reach. "Grafana is running but did not answer" must stay visible.
        summary["platforms_detected"] = platforms
    audit = values.setdefault("audit_data", {})
    if not isinstance(audit, dict):
        audit = values["audit_data"] = {}
    security = audit.setdefault("security", {})
    if not isinstance(security, dict):
        security = audit["security"] = {}
    security["observability"] = summary

def _vf_interface_summary(audit: dict[str, Any]) -> str:
    """Describe passive evidence without promoting it to an exploit verdict."""
    evidence = audit.get("vf_interface_exposure")
    if not isinstance(evidence, dict):
        return (
            "VF/interface exposure: unknown (no collection evidence); "
            "command access unverified"
        )
    records = evidence.get("records")
    records = [r for r in records if isinstance(r, dict)] if isinstance(records, list) else []
    vf_count = 0
    for record in records:
        devices = record.get("devices")
        if isinstance(devices, list):
            vf_count += sum(
                1 for device in devices if isinstance(device, dict)
                and device.get("function_type") == "vf"
            )
    scope = evidence.get("scope")
    coverage = scope.get("coverage", "unknown") if isinstance(scope, dict) else "unknown"
    return (
        f"VF/interface exposure: {evidence.get('status', 'unknown')}; "
        f"{len(records)} process views, {vf_count} VF mappings; "
        f"scope={coverage}; command access unverified"
    )


def evaluate_security(values: dict[str, Any]) -> list[SecurityCheck]:
    audit = (
        values.get("audit_data")
        if isinstance(values.get("audit_data"), dict)
        else values
    )
    checks: list[SecurityCheck] = []
    grace_paths = {
        "nvidia-driver": "securityVersions.nvidiaDriver",
        "nvidia-container-toolkit": "securityVersions.nvidiaContainerToolkit",
        "cuda-toolkit": "securityVersions.cudaToolkit",
        "dcgm-exporter": "securityVersions.dcgmExporter",
        "runc": "securityVersions.runc",
        "containerd": "securityVersions.containerd",
        "docker": "securityVersions.docker",
        "connectx-firmware": "securityVersions.connectxFirmware",
        "virtio-net-bluefield": "securityVersions.virtioNetBluefield",
        "snap4-container": "securityVersions.snap4Container",
        "fragnesia": "security.fragnesia",
        "guest-kernel": "security.guestKernel.ubuntuCveGracePeriods",
    }
    for spec in CHECK_SPECS:
        status, observed, assessment = spec.evaluate(audit)
        if spec.id == "connectx-firmware":
            observed = f"{observed}; {_vf_interface_summary(audit)}"
        title = spec.title
        importance = spec.importance
        remediation, references = _minimum_bound_details(spec)
        if spec.id == "guest-kernel":
            ubuntu_cve_status = str(
                _get(audit, "security.guestKernel.ubuntuCveStatus") or ""
            ).lower()
            if ubuntu_cve_status in {"fail", "pass", "unknown"}:
                title = _GUEST_KERNEL_UBUNTU_TITLE
                importance = _GUEST_KERNEL_UBUNTU_IMPORTANCE
                remediation = _GUEST_KERNEL_UBUNTU_REMEDIATION
                references = _guest_kernel_ubuntu_references(audit)
        minimum_url = minimum_links.security_check_url(spec.id)
        if minimum_url:
            references = (
                SecurityReference(minimum_links.REFERENCE_LABEL, minimum_url),
                *references,
            )
        grace_active, grace_note = _grace_details(
            _get(audit, grace_paths.get(spec.id, "")) if spec.id in grace_paths else None
        )
        if status != PASS:
            grace_active, grace_note = False, ""
        version_path = {
            "nvidia-driver": "securityVersions.nvidiaDriver.advisory",
            "amd-driver": "securityVersions.amdDriver.advisory",
            "nvidia-container-toolkit": "securityVersions.nvidiaContainerToolkit.advisory",
            "cuda-toolkit": "securityVersions.cudaToolkit.advisory",
            "dcgm-exporter": "securityVersions.dcgmExporter.advisory",
            "runc": "securityVersions.runc.advisory",
            "containerd": "securityVersions.containerd.advisory",
            "docker": "securityVersions.docker.advisory",
            "connectx-firmware": "securityVersions.connectxFirmware.advisory",
        }.get(spec.id)
        if version_path:
            advisory = str(_get(audit, version_path) or "").strip()
            if advisory and advisory not in {reference.url for reference in references}:
                references = (
                    SecurityReference("Detected component advisory", advisory),
                    *references,
                )
        if spec.id == "nvidia-driver":
            findings = _get(audit, "securityVersions.nvidiaDriver.cveFindings")
            if isinstance(findings, dict):
                scopes = []
                for cve, finding in findings.items():
                    if not isinstance(finding, dict):
                        continue
                    assessment += (
                        f"\n{finding.get('name', cve)} ({cve}): "
                        f"{finding.get('status', 'unknown')}. "
                        f"Found {_display(finding.get('version'))}; "
                        f"published minimum {_display(finding.get('minimum'))}. "
                        f"{finding.get('detail', '')}"
                    )
                    grace = finding.get("gracePeriod") or {}
                    if grace.get("active") is True:
                        assessment += f" {grace.get('message', '')}"
                    if finding.get("scope") and finding["scope"] not in scopes:
                        scopes.append(finding["scope"])
                    for source in finding.get("sources") or []:
                        if isinstance(source, dict) and source.get("url") and source["url"] not in {
                            reference.url for reference in references
                        }:
                            references = (
                                *references,
                                SecurityReference(str(source.get("name") or cve), source["url"]),
                            )
                if scopes:
                    assessment += "\n" + " ".join(scopes)
        documentation = references[0].url if references else ""
        checks.append(
            SecurityCheck(
                spec.id,
                title,
                status,
                observed,
                importance,
                assessment,
                remediation,
                documentation,
                references,
                grace_active,
                grace_note,
            )
        )
    return checks


def counts(checks: list[SecurityCheck]) -> dict[str, int]:
    return {
        status: sum(check.status == status for check in checks)
        for status in (PASS, WARNING, CRITICAL, NOT_APPLICABLE)
    }


_paint = report_style.paint


def format_report(
    checks: list[SecurityCheck],
    target: SecurityTarget,
    log_dir: Path,
    *,
    verbosity: int = 1,
    color: bool = False,
    now: datetime | None = None,
) -> str:
    verbosity = min(max(verbosity, 1), 3)
    # The security profile uses the same status block as the complete audit.
    # Level one shows every check and its observed value. Level two adds links.
    # Level three adds the issue explanation and recommended remediation.
    total = counts(checks)
    detection = "explicit" if target.explicit else "auto-detected"
    lines = [
        _paint("# ClusterMAX security audit report", "bold", color=color),
        "",
        _paint(
            f"  {target.environment} · {detection} · harness={target.harness}",
            "dim",
            color=color,
        ),
    ]

    # The least severe checks come first, so an operator who reads upward from
    # the footer reaches the most important findings first. Normal passing and
    # skipped checks are always visible because level one is the minimum.
    visible_statuses = (PASS, NOT_APPLICABLE, WARNING, CRITICAL)
    for status in visible_statuses:
        for check in (c for c in checks if c.status == status):
            lines.append("")
            details = []
            assessment = check.observed
            if verbosity >= 3:
                assessment = check.assessment
                details.extend(
                    (("Observed", check.observed), ("Why", check.importance))
                )
            # Remediation is for a check that found something to fix. A pass
            # has nothing, and neither does a criterion for hardware this
            # machine does not have: printing "apply the zero-trust host
            # profile" under "no BlueField DPU present" reads as an action item.
            recommendation = ""
            if verbosity >= 3 and check.grace_period:
                suffix = f" {check.grace_note}" if check.grace_note else ""
                recommendation = f"{check.remediation}{suffix}"
            elif verbosity >= 3 and check.status not in (PASS, NOT_APPLICABLE):
                recommendation = check.remediation
            all_references = tuple(
                (reference.label, reference.url)
                for reference in check.references
            )
            references = minimum_links.canonical_references(all_references)
            if verbosity < 2 and (
                not references or references[0][0] != minimum_links.REFERENCE_LABEL
            ):
                references = ()
            lines.extend(
                report_style.format_check(
                    title=check.title,
                    check_id=check.id,
                    status=check.status,
                    assessment=assessment,
                    details=details,
                    recommendation=recommendation,
                    references=references,
                    color=color,
                )
            )

    summary = ", ".join(
        (
            report_style.count(
                f"{total[CRITICAL]} failed", CRITICAL, color=color
            ),
            report_style.count(
                f"{total[WARNING]} warning"
                f"{'' if total[WARNING] == 1 else 's'}",
                WARNING,
                color=color,
            ),
            report_style.count(f"{total[PASS]} passed", PASS, color=color),
            report_style.count(
                f"{total[NOT_APPLICABLE]} skipped",
                NOT_APPLICABLE,
                color=color,
            ),
        )
    )
    lines.extend(("", summary))

    if total[CRITICAL]:
        lines.append(
            f"{_paint('Action required:', 'red', color=color)} "
            f"{total[CRITICAL]} critical finding"
            f"{'' if total[CRITICAL] == 1 else 's'}."
        )
    elif total[WARNING]:
        lines.append(
            f"{_paint('Review required:', 'yellow', color=color)} warnings need "
            "host or provider verification."
        )
    else:
        lines.append(
            _paint("No known critical exposure detected.", "green", color=color)
        )

    # Minimum-data staleness sits next to the summary, at every verbosity level:
    # an operator who reads only the last few lines must still see that the
    # grading may be out of date. It is a notice about this tool, so it changes
    # no count and no exit code.
    notice = minimum_freshness(now=now)["notice"]
    if notice:
        lines.append(f"{_paint('Minimum data:', 'yellow', color=color)} {notice}")

    lines.append(
        _paint(f"report saved to {log_dir / 'security-report.log'}", "dim", color=color)
    )
    if verbosity < 3:
        hint = {
            1: "run with -vv for CVE and documentation links, -vvv for issue details and remediation",
            2: "run with -vvv for issue details and remediation",
        }[verbosity]
        lines.append(_paint(hint, "dim", color=color))
    return "\n".join(lines)


def write_reports(
    checks: list[SecurityCheck], target: SecurityTarget, log_dir: Path
) -> None:
    payload = {
        "schema_version": 1,
        "target": asdict(target),
        "counts": counts(checks),
        # Provenance of the minimums the checks were graded against. Recorded
        # beside the checks, never counted as one of them.
        "minimum_data": minimum_freshness(),
        "checks": [asdict(check) for check in checks],
    }
    (log_dir / "security-report.json").write_text(json.dumps(payload, indent=2) + "\n")
    (log_dir / "security-report.log").write_text(
        format_report(checks, target, log_dir, verbosity=3) + "\n"
    )


def _minimum_leaves(table: dict[str, Any]) -> dict[str, str]:
    """Flatten component minimums to dotted paths, skipping provenance (`source`)."""
    leaves: dict[str, str] = {}

    def walk(prefix: str, node: Any) -> None:
        if isinstance(node, dict):
            for key, value in sorted(node.items()):
                if key == "source":
                    continue
                walk(f"{prefix}.{key}" if prefix else key, value)
        elif isinstance(node, list):
            leaves[prefix] = ", ".join(str(item) for item in node)
        else:
            leaves[prefix] = _display(node)

    components = table.get("components") if isinstance(table, dict) else None
    walk("", components if isinstance(components, dict) else {})
    return leaves


def minimum_changes(before: dict[str, Any], after: dict[str, Any]) -> list[str]:
    """Return one `minimum: old -> new` line for every minimum that moved."""
    old_leaves = _minimum_leaves(before)
    new_leaves = _minimum_leaves(after)
    return [
        f"{key}: {old_leaves.get(key, 'absent')} -> {new_leaves.get(key, 'absent')}"
        for key in sorted(set(old_leaves) | set(new_leaves))
        if old_leaves.get(key) != new_leaves.get(key)
    ]


def sync_minimum_table(*, repo: str | None = None) -> bool:
    """Fetch the published minimum table; fall back to cache or installed copy without raising."""
    try:
        from cmax import minimum_sync
    except ImportError as exc:
        print(
            f"minimum fetch skipped: the fetch module is unavailable ({exc}). "
            "Continuing with the installed minimum table.",
            flush=True,
        )
        return False
    pinned = os.environ.get(MINIMUMS_ENV, "").strip()
    if pinned:
        # An explicit path is a deliberate pin, for example a captured table
        # that reproduces an earlier audit. The flag must not silently
        # replace it.
        print(
            f"minimum fetch skipped: {MINIMUMS_ENV} pins the minimum table to "
            f"{pinned}. Unset it to fetch the published table.",
            flush=True,
        )
        return False
    installed_generated: str | None = None
    installed_path: Path | None = None
    installed_document: dict[str, Any] = {}
    try:
        installed_path = minimum_table_path(repo)
        installed_document = json.loads(installed_path.read_text())
        installed_generated = str(installed_document.get("generated") or "")
    except (SecurityAuditError, OSError, json.JSONDecodeError, AttributeError):
        # The installed table is missing or unreadable. The fetch is then the
        # only path to a usable table, so it continues with no age minimum.
        installed_generated = None

    reader = minimum_reader(repo)

    def expand(document: Any) -> Any:
        # Kernel CVE groups are stored once per CVE; compare the graded rows.
        return reader.expand(document) if reader and isinstance(document, dict) else document

    try:
        installed_document = expand(installed_document)
    except (RuntimeError, AttributeError):
        installed_document = {}

    def supports_release_checks(path: Path) -> bool:
        # A newly published client may precede website-table publication. Do
        # not replace its shipped kernel mappings with an otherwise newer table
        # that silently drops those checks. Explicit user pins remain untouched.
        requirements = (
            "components.ubuntuNoble.packages.linuxBadEpoll",
            "components.ubuntuNoble.packages.linuxBadEpollNvidia617",
            "components.ubuntuNoble.packages.linuxFragnesiaNvidia617",
            "components.ubuntuJammy.packages.linuxBadEpoll",
            "components.ubuntuResolute.packages.linuxBadEpoll",
            "components.ubuntuResolute.packages.linuxFragnesia",
            "components.linuxKvmSvm",
            "components.containerd",
        )
        try:
            candidate = expand(json.loads(path.read_text()))
        except (OSError, ValueError, RuntimeError, AttributeError):
            return False
        missing = [
            key for key in requirements
            if isinstance(_get(installed_document, key), dict)
            and not isinstance(_get(candidate, key), dict)
        ]
        # Every Ubuntu kernel CVE group, named or discovered, keeps its GA row.
        # The grader reads the groups from the table, so a table without a
        # group would stop grading that CVE instead of failing.
        missing.extend(
            path for path in sorted(_ubuntu_kernel_cve_group_paths(installed_document))
            if not isinstance(_get(candidate, path), dict)
        )
        if (_get(installed_document, "components.connectxFirmware.gaRanges")
                and not _get(candidate, "components.connectxFirmware.gaRanges")):
            missing.append("components.connectxFirmware.gaRanges")
        if missing:
            print(
                "minimum fetch warning: published/cache table lacks mappings required "
                "by this release: " + ", ".join(missing)
                + ". Keeping the installed table.",
                flush=True,
            )
            return False
        return True

    result = minimum_sync.sync(installed_generated=installed_generated)
    print(f"minimum fetch: {result.message}", flush=True)
    installed = minimum_sync.parse_stamp(installed_generated)
    if not result.ok or result.path is None:
        # The fetch failed. One earlier launch with a working network left the
        # published table in the cache, so grade against that copy when it is
        # not older than the installed table. The audit still runs either way;
        # the warning names the age of the table it grades against.
        # `result.generated` is set only when a valid published table was
        # deliberately rejected as older than the installed table. That is a
        # decision and not a failure, so the cache must not override it, and
        # the message above already says the installed table stays.
        cached = minimum_sync.cached_table() if result.generated is None else None
        if cached is not None:
            cache_file, cached_generated = cached
            stamp = minimum_sync.parse_stamp(cached_generated)
            if stamp is not None and (installed is None or stamp >= installed) \
                    and supports_release_checks(cache_file):
                os.environ[MINIMUMS_ENV] = str(cache_file)
                print(
                    f"minimum fetch warning: could not update the minimum "
                    f"table. Grading against the last fetched table "
                    f"(generated {cached_generated}) from {cache_file}.",
                    flush=True,
                )
                stale = minimum_sync.stale_warning(
                    minimum_sync.table_refreshed(cache_file)
                )
                if stale:
                    print(stale, flush=True)
                return True
        suffix = (
            f" (generated {installed_generated})" if installed_generated else ""
        )
        print(
            f"minimum fetch warning: could not update the minimum table. "
            f"Grading against the installed table{suffix}.",
            flush=True,
        )
        if result.generated is None:
            # The fetch failed. A rejected older publication is a decision,
            # not a failure, so it gives no staleness warning.
            stale = minimum_sync.stale_warning(
                minimum_sync.refreshed_stamp(installed_document)
            )
            if stale:
                print(stale, flush=True)
        return False
    if not supports_release_checks(result.path):
        return False
    fetched = minimum_sync.parse_stamp(result.generated)
    if fetched is not None and installed is not None and fetched < installed:
        # The cached table is older than the installed table. This happens when
        # a new release ships a newer table than the last fetch.
        print(
            f"minimum fetch: the cached table (generated {result.generated}) is "
            f"older than the installed table {installed_path} "
            f"(generated {installed_generated}). Grading against the installed "
            f"table.",
            flush=True,
        )
        return False
    os.environ[MINIMUMS_ENV] = str(result.path)
    print(f"minimum table in use: {result.path}", flush=True)
    return True


def refresh_minimum_table(*, repo: str | None = None) -> bool:
    """Regenerate the installed minimum table from upstream advisory feeds without raising."""
    try:
        path = minimum_table_path(repo)
    except SecurityAuditError as exc:
        print(f"minimum refresh skipped: {exc}", flush=True)
        return False
    try:
        # Imported lazily so a missing generator degrades to this message
        # instead of breaking every `cmax` import.
        from cmax import minimum_refresh
    except ImportError as exc:
        print(
            f"minimum refresh skipped: the minimum generator is unavailable ({exc}). "
            f"Continuing with the committed minimum table {path}.",
            flush=True,
        )
        return False
    writable = (
        os.access(path, os.W_OK) if path.exists() else os.access(path.parent, os.W_OK)
    )
    if not writable:
        print(
            f"minimum refresh could not write {path}: the installed minimum table is "
            "read-only, which is normal for a pip-installed wheel. Continuing "
            "with the committed minimum table. Run the refresh from a ClusterMAX "
            "checkout, or rely on the default startup fetch of the published "
            "table.",
            flush=True,
        )
        return False
    try:
        existing = json.loads(path.read_text())
    except (OSError, json.JSONDecodeError):
        existing = {}
    try:
        table = minimum_refresh.build_minimums(existing=existing or None)
    except (Exception, SystemExit) as exc:  # network, parse, or fail-closed abort
        print(
            f"minimum refresh failed: {exc}. Continuing with the committed minimum "
            f"table {path}.",
            flush=True,
        )
        return False
    if not isinstance(table, dict) or not table.get("components"):
        print(
            "minimum refresh failed: the generator returned no components. "
            f"Continuing with the committed minimum table {path}.",
            flush=True,
        )
        return False
    # The generator owns the committed rendering, so a refreshed table stays
    # byte-identical to what the daily pull request would land.
    serialize = getattr(minimum_refresh, "serialize", None)
    payload = (
        serialize(table)
        if callable(serialize)
        else json.dumps(table, indent=2, sort_keys=True) + "\n"
    )
    try:
        path.write_text(payload)
    except OSError as exc:
        print(
            f"minimum refresh could not write {path}: {exc}. Continuing with the "
            "committed minimum table.",
            flush=True,
        )
        return False
    changes = minimum_changes(existing, table)
    print(f"minimum table refreshed: {path}", flush=True)
    for line in changes or ["no change"]:
        print(f"  {line}", flush=True)
    return True
