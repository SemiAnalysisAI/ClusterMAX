#!/usr/bin/env python3
"""dedicated-tenant-nodes: vCluster on host-synced nodes fails, private nodes pass."""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

import bashtest

ROOT = Path(__file__).resolve().parents[2]
WORKLOAD = ROOT / "cmax" / "scripts" / "1-audit"
sys.path.insert(0, str(ROOT))

from cmax import audit_report, criteria_links, security  # noqa: E402

audit_findings = bashtest.load_python_script(WORKLOAD / "audit_findings.py", "audit_findings_tenant_nodes")
KEY = "provider.vclusterTenancy.mode"
DETECT_BLOCK = bashtest.extract_block(
    WORKLOAD / "cluster-audit-k8s.sh",
    "# vCluster (loft.sh) virtual-cluster tenancy",
    'print_section "Provider Detection"',
)


def values(tenancy: dict | None, harness: str = "k8s") -> dict:
    audit = {"provider": {"vclusterTenancy": tenancy}} if tenancy is not None else {}
    return {"cluster": {"orchestrator": harness}, "audit_data": audit}


def row(data: dict):
    checks = audit_report.evaluate(data, security.find_runtime_root())
    return next((check for check in checks if check.key == KEY), None)


def findings(data: dict) -> list:
    return [f for f in audit_findings.detect_findings(data) if f.key == KEY]


class DedicatedTenantNodesTests(unittest.TestCase):
    def test_mapping(self) -> None:
        self.assertEqual(audit_findings.CHECK_CRITERIA[KEY], "dedicated-tenant-nodes")
        self.assertTrue(criteria_links.audit_check_url(KEY))

    def test_host_nodes_fail(self) -> None:
        data = values({"detected": True, "mode": "host-nodes", "signals": ["fake-nodes:2"]})
        self.assertIn("fake-nodes:2", findings(data)[0].detected)
        self.assertEqual(row(data).status, audit_report.FAIL)

    def test_private_and_none_pass(self) -> None:
        for mode in ("private", "none"):
            data = values({"detected": mode == "private", "mode": mode})
            self.assertFalse(findings(data))
            self.assertEqual(row(data).status, audit_report.PASS)

    def test_unknown_warns(self) -> None:
        data = values({"detected": True, "mode": "unknown"})
        self.assertEqual(len(findings(data)), 1)
        self.assertEqual(row(data).status, audit_report.WARNING)

    def test_absent_or_not_k8s(self) -> None:
        self.assertIsNone(row(values(None)))
        self.assertEqual(row(values(None, "slurm")).status, audit_report.SKIPPED)

    def mode(self, nodes: dict | str, daemonsets: str = "") -> str:
        run = bashtest.run_bash(
            "add_signal() { :; }\nprint_section() { :; }\n" + DETECT_BLOCK + 'echo "$VCLUSTER_MODE"\n',
            stubs={"kubectl": f'[[ "$*" == *daemonsets* ]] && echo "{daemonsets}"; true'},
            env={
                "NODES_JSON": nodes if isinstance(nodes, str) else json.dumps(nodes),
                "K8S_MINOR": "30",
                "PROVIDER": "unknown",
            },
        )
        return run.stdout.strip().splitlines()[-1]

    def test_collector_modes(self) -> None:
        def node(labels: dict) -> dict:
            return {"items": [{"metadata": {"labels": labels}, "status": {"nodeInfo": {"kubeletVersion": "v1.30.2"}}}]}

        synced = node({"vcluster.loft.sh/managed-by": "vc1"})
        private = node({"vcluster.loft.sh/node-pool": "gpu"})
        host = node({"kubernetes.io/os": "linux"})
        self.assertEqual(self.mode(synced), "host-nodes")
        self.assertEqual(self.mode(private, "kube-proxy calico-node"), "private")
        self.assertEqual(self.mode(private), "unknown")
        self.assertEqual(self.mode(host), "none")
        # vCluster Standalone v0.38: no loft labels, a vcluster:// provider ID.
        standalone = node({"kubernetes.io/os": "linux"})
        standalone["items"][0]["spec"] = {"providerID": "vcluster://node-1"}
        self.assertEqual(self.mode(standalone), "private")
        self.assertEqual(self.mode(standalone, "kube-flannel-ds kube-proxy"), "private")
        self.assertEqual(self.mode({"items": []}), "unknown")
        self.assertEqual(self.mode(""), "unknown")


if __name__ == "__main__":
    unittest.main()
