"""IB tenant isolation: PKey verdict in the collector and its graded rule."""

from __future__ import annotations

import subprocess
import sys
import tempfile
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
    def test_verdict_cases(self) -> None:
        cases = [
            ("tenant_pkey_pass",
             {"mlx5_0": ("ACTIVE", "InfiniBand", "0x7fff,0x8012"),
              "mlx5_1": ("ACTIVE", "InfiniBand", "0x7fff,0x8012"),
              "mlx5_eth": ("ACTIVE", "Ethernet", "0xffff")},
             "true", "pass", "2/2 active IB ports have a tenant PKey"),
            ("default_only_fail",
             {"mlx5_0": ("ACTIVE", "InfiniBand", "0xffff"),
              "mlx5_1": ("ACTIVE", "InfiniBand", "0x7FFF")},
             "true", "fail", ""),
            ("full_default_beside_tenant",
             {"mlx5_0": ("ACTIVE", "InfiniBand", "0xffff,0x8012")},
             "true", "unknown", "0xffff"),
            ("mixed_ports",
             {"mlx5_0": ("ACTIVE", "InfiniBand", "0x8012"),
              "mlx5_1": ("ACTIVE", "InfiniBand", "0x7fff")},
             "true", "unknown", ""),
            ("unread_pkeys", {"mlx5_0": ("ACTIVE", "InfiniBand", "")}, "true", "unknown", ""),
            ("no_active_ib",
             {"mlx5_0": ("DOWN", "InfiniBand", ""),
              "mlx5_1": ("ACTIVE", "Ethernet", "0xffff")},
             "true", "not_applicable", ""),
            ("missing_worker_check",
             {"mlx5_0": ("ACTIVE", "InfiniBand", "0x8012")}, "false", "unknown", ""),
        ]
        for label, ports, worker_ok, expected_status, detail_fragment in cases:
            with self.subTest(case=label):
                status, detail = verdict(ports, worker_ok)
                self.assertEqual(status, expected_status)
                if detail_fragment:
                    self.assertIn(detail_fragment, detail)

    def test_worker_pkey_sample_reads_slots_0_through_15(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            pkey_dir = Path(root) / "sys/class/infiniband/mlx5_0/ports/1/pkeys"
            pkey_dir.mkdir(parents=True)
            for idx in range(128):
                (pkey_dir / str(idx)).write_text("0x0000\n")
            for idx, val in ((0, "0x7fff"), (2, "0x8012"), (12, "0xffff"), (100, "0x80aa")):
                (pkey_dir / str(idx)).write_text(f"{val}\n")
            block = bashtest.extract_block(
                AUDIT_SCRIPTS / "host-check.sh",
                "# PKeys. A port can expose 128 slots, and a few sysfs reads can block.",
                'echo "WORKER_PKEYS_${dev}=${pkeys}"',
            )
            run = bashtest.run_bash("state=ACTIVE\ndev=mlx5_0\n" + block, env={"CLUSTERMAX_AUDIT_ROOT": root})
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(run.stdout.strip(), "WORKER_PKEYS_mlx5_0=0x7fff,0x8012,0xffff")


class RuleTests(unittest.TestCase):
    def test_rule_findings_and_mapping(self) -> None:
        def found(status: str, harness: str = "slurm") -> set[str]:
            data = {"cluster": {"orchestrator": harness}, "networking": {"ibTenantIsolation": status}}
            return {f.title for f in audit_findings.detect_findings(data) if f.key == KEY}

        self.assertEqual(found("pass"), set())
        self.assertEqual(found("not_applicable"), set())
        self.assertEqual(found("fail", "k8s"), set())
        (fail_title,) = found("fail")
        self.assertIn("only the default PKey", fail_title)
        (unknown_title,) = found("unknown")
        self.assertIn("could not be verified", unknown_title)
        self.assertEqual(audit_findings.CHECK_CRITERIA[KEY], "ib-tenant-isolation")
