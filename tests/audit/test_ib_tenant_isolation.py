#!/usr/bin/env python3
"""IB tenant isolation: PKey verdict in the collector and its graded rule."""

from __future__ import annotations

import subprocess
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import bashtest

AUDIT_SCRIPTS = Path(__file__).resolve().parents[2] / "cmax" / "scripts" / "1-audit"
COMMON_PATH = AUDIT_SCRIPTS / "audit-common.sh"
audit_findings = bashtest.load_python_script(
    AUDIT_SCRIPTS / "audit_findings.py", "audit_findings_ib_tenant_isolation"
)
KEY = "networking.ibTenantIsolation"


def verdict(ports: dict[str, tuple[str, str, str]], worker_ok: str = "true") -> tuple[str, str]:
    lines = [f'source "{COMMON_PATH}"', f"WORKER_CHECK_OK={worker_ok}", "HCA_DEVICES_LIST=()"]
    for dev, (state, link_layer, pkeys) in ports.items():
        lines += [
            f"HCA_DEVICES_LIST+=({dev})",
            f"WORKER_IB_STATE_{dev}={state}",
            f"WORKER_IB_LINK_LAYER_{dev}={link_layer}",
            f"WORKER_PKEYS_{dev}='{pkeys}'",
        ]
    lines.append('ib_tenant_isolation_verdict; echo "$IB_TENANT_ISOLATION"; echo "$IB_TENANT_ISOLATION_DETAIL"')
    out = subprocess.run(["bash", "-c", "\n".join(lines)], check=True, capture_output=True, text=True)
    status, detail = out.stdout.strip().split("\n", 1)
    return status, detail


class CollectorVerdictTests(unittest.TestCase):
    def test_tenant_pkey_with_limited_default_passes(self) -> None:
        ports = {f"mlx5_{i}": ("ACTIVE", "InfiniBand", "0x7fff,0x8012") for i in range(2)}
        ports["mlx5_eth"] = ("ACTIVE", "Ethernet", "0xffff")
        self.assertEqual(verdict(ports), ("pass", "2/2 active IB ports have a tenant PKey"))

    def test_default_only_fails(self) -> None:
        ports = {"mlx5_0": ("ACTIVE", "InfiniBand", "0xffff"), "mlx5_1": ("ACTIVE", "InfiniBand", "0x7FFF")}
        self.assertEqual(verdict(ports)[0], "fail")

    def test_full_default_member_beside_tenant_pkey_is_unknown(self) -> None:
        status, detail = verdict({"mlx5_0": ("ACTIVE", "InfiniBand", "0xffff,0x8012")})
        self.assertEqual(status, "unknown")
        self.assertIn("0xffff", detail)

    def test_mixed_or_unread_ports_are_unknown(self) -> None:
        mixed = {"mlx5_0": ("ACTIVE", "InfiniBand", "0x8012"), "mlx5_1": ("ACTIVE", "InfiniBand", "0x7fff")}
        self.assertEqual(verdict(mixed)[0], "unknown")
        self.assertEqual(verdict({"mlx5_0": ("ACTIVE", "InfiniBand", "")})[0], "unknown")

    def test_no_active_ib_port_is_not_applicable(self) -> None:
        ports = {"mlx5_0": ("DOWN", "InfiniBand", ""), "mlx5_1": ("ACTIVE", "Ethernet", "0xffff")}
        self.assertEqual(verdict(ports)[0], "not_applicable")

    def test_missing_worker_check_is_unknown(self) -> None:
        self.assertEqual(verdict({"mlx5_0": ("ACTIVE", "InfiniBand", "0x8012")}, "false")[0], "unknown")

    def test_worker_pkey_sample_reads_slots_0_through_15(self) -> None:
        import tempfile

        with tempfile.TemporaryDirectory() as root:
            pkey_dir = Path(root) / "sys/class/infiniband/mlx5_0/ports/1/pkeys"
            pkey_dir.mkdir(parents=True)
            for idx in range(128):
                (pkey_dir / str(idx)).write_text("0x0000\n")
            (pkey_dir / "0").write_text("0x7fff\n")
            (pkey_dir / "2").write_text("0x8012\n")
            (pkey_dir / "12").write_text("0xffff\n")
            (pkey_dir / "100").write_text("0x80aa\n")
            block = bashtest.extract_block(
                AUDIT_SCRIPTS / "host-check.sh",
                "# PKeys. A port can expose 128 slots, and a few sysfs reads can block.",
                'echo "WORKER_PKEYS_${dev}=${pkeys}"',
            )
            run = bashtest.run_bash(
                "state=ACTIVE\ndev=mlx5_0\n" + block,
                env={"CLUSTERMAX_AUDIT_ROOT": root},
            )
        self.assertEqual(run.returncode, 0, run.stderr)
        pkeys = run.stdout.strip().split("=", 1)[1]
        self.assertIn("0x8012", pkeys)
        self.assertIn("0xffff", pkeys)
        self.assertNotIn("0x80aa", pkeys)
        status, detail = verdict({"mlx5_0": ("ACTIVE", "InfiniBand", pkeys)})
        self.assertEqual(status, "unknown")
        self.assertIn("full default member", detail)


class RuleTests(unittest.TestCase):
    def found(self, status: str, harness: str = "slurm") -> set[str]:
        data = {"cluster": {"orchestrator": harness}, "networking": {"ibTenantIsolation": status}}
        return {f.title for f in audit_findings.detect_findings(data) if f.key == KEY}

    def test_pass_and_not_applicable_are_clean(self) -> None:
        self.assertEqual(self.found("pass"), set())
        self.assertEqual(self.found("not_applicable"), set())

    def test_fail_is_flagged(self) -> None:
        (title,) = self.found("fail")
        self.assertIn("only the default PKey", title)

    def test_unknown_is_unverified_not_fail(self) -> None:
        (title,) = self.found("unknown")
        self.assertIn("could not be verified", title)

    def test_rule_is_slurm_only(self) -> None:
        self.assertEqual(self.found("fail", "k8s"), set())

    def test_rule_maps_to_the_criterion(self) -> None:
        self.assertEqual(audit_findings.CHECK_CRITERIA[KEY], "ib-tenant-isolation")


if __name__ == "__main__":
    unittest.main()
