"""Behavior tests for the Kubernetes nodes/proxy RBAC inventory."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

CHECK = Path(__file__).resolve().parents[2] / "cmax/scripts/1-audit/checks/system/kubernetes_nodes_proxy.py"


def role(name: str, rules: list[dict[str, object]] | None = None,
         labels: dict[str, str] | None = None) -> dict[str, object]:
    metadata: dict[str, object] = {"name": name}
    if labels is not None:
        metadata["labels"] = labels
    value: dict[str, object] = {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole", "metadata": metadata}
    if rules is not None:
        value["rules"] = rules
    return value


def binding(name: str, role_name: str, subjects: list[dict[str, str]] | None = None,
            labels: dict[str, str] | None = None) -> dict[str, object]:
    metadata: dict[str, object] = {"name": name}
    if labels is not None:
        metadata["labels"] = labels
    value: dict[str, object] = {
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": "ClusterRoleBinding",
        "metadata": metadata,
        "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": role_name},
    }
    if subjects is not None:
        value["subjects"] = subjects
    return value


def inventory(*items: dict[str, object]) -> dict[str, object]:
    return {"items": list(items)}


def run_collector(
    roles: dict[str, object] | None = None,
    bindings: dict[str, object] | None = None,
    *,
    kubectl_body: str | None = None,
) -> dict[str, object]:
    if kubectl_body is None:
        kubectl_body = (
            "#!/bin/sh\n"
            'case "$2" in\n'
            f"  clusterroles*) printf '%s' {json.dumps(roles)!r} ;;\n"
            f"  clusterrolebindings*) printf '%s' {json.dumps(bindings)!r} ;;\n"
            "  *) exit 9 ;;\n"
            "esac\n"
        )
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        kubectl = directory / "kubectl"
        kubectl.write_text(kubectl_body)
        kubectl.chmod(0o755)
        process = subprocess.run(
            [sys.executable, str(CHECK)],
            capture_output=True, text=True, timeout=30,
            env={
                **os.environ,
                "PATH": f"{directory}:{os.environ.get('PATH', '')}",
                "CLUSTERMAX_AUDIT_HARNESS": "k8s",
            },
        )
    if process.returncode != 0:
        raise AssertionError(process.stderr)
    return json.loads(process.stdout)["kubernetes_nodes_proxy"]


class KubernetesNodesProxyTests(unittest.TestCase):
    def test_nodes_proxy_and_star_proxy_bindings_are_reported(self) -> None:
        cases = [
            (
                "nodes_proxy_resource_names",
                inventory(
                    role("proxy-reader", [{"apiGroups": [""], "resources": ["nodes/proxy"], "verbs": ["get"], "resourceNames": ["gpu-1"]}]),
                    role("node-reader", [{"apiGroups": [""], "resources": ["nodes"], "verbs": ["get"]}]),
                ),
                inventory(
                    binding("metadata-collector", "proxy-reader", [{"kind": "ServiceAccount", "namespace": "nvsentinel", "name": "metadata-collector"}]),
                    binding("node-reader-binding", "node-reader", [{"kind": "User", "name": "bob"}]),
                ),
                [{
                    "role": "proxy-reader", "binding": "metadata-collector",
                    "subject": {"kind": "ServiceAccount", "namespace": "nvsentinel", "name": "metadata-collector"},
                    "resourceNames": ["gpu-1"],
                }],
            ),
            (
                "star_proxy_subresource",
                inventory(role("proxy-subresource", [{"apiGroups": [""], "resources": ["*/proxy"], "verbs": ["get"]}])),
                inventory(binding("tenant-proxy", "proxy-subresource", [{"kind": "User", "name": "alice"}])),
                [{
                    "role": "proxy-subresource", "binding": "tenant-proxy",
                    "subject": {"kind": "User", "namespace": "", "name": "alice"},
                    "resourceNames": [],
                }],
            ),
        ]
        for label, roles, bindings, expected in cases:
            with self.subTest(case=label):
                result = run_collector(roles, bindings)
                self.assertEqual(result["status"], "fail")
                self.assertEqual(result["errors"], [])
                self.assertEqual(result["grants"], expected)

    def test_only_default_subjects_are_exempt(self) -> None:
        stock_label = {"kubernetes.io/bootstrapping": "rbac-defaults"}
        gc = "system:controller:generic-garbage-collector"
        gc_sa = {"kind": "ServiceAccount", "namespace": "kube-system", "name": "generic-garbage-collector"}
        wildcard_get = [{"apiGroups": ["*"], "resources": ["*"], "verbs": ["get"]}]
        result = run_collector(
            inventory(
                role("cluster-admin", [{"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}], labels=stock_label),
                role("support", wildcard_get),
                role(gc, wildcard_get, labels=stock_label),
                role("system:kubelet-api-admin", [{"apiGroups": [""], "resources": ["nodes/proxy"], "verbs": ["*"]}], labels=stock_label),
            ),
            inventory(
                binding("cluster-admin", "cluster-admin", [
                    {"kind": "Group", "name": "system:masters"},
                    {"kind": "User", "name": "alice"},
                ], labels=stock_label),
                binding(gc, gc, [gc_sa], labels=stock_label),
                binding("copied-gc", gc, [gc_sa]),
                binding("kubeadm:apiserver-kubelet-client", "system:kubelet-api-admin", [
                    {"kind": "User", "name": "kube-apiserver-kubelet-client"},
                ]),
                binding("kubeadm:cluster-admins", "cluster-admin", [{"kind": "Group", "name": "kubeadm:cluster-admins"}]),
                binding("tenant-cluster-admin", "cluster-admin", [{"kind": "User", "name": "alice"}]),
                binding("support-binding", "support", [{"kind": "Group", "name": "provider:support"}]),
            ),
        )
        self.assertEqual(result["status"], "fail")
        self.assertEqual(result["grants"], [
            {
                "role": "cluster-admin", "binding": "cluster-admin",
                "subject": {"kind": "User", "namespace": "", "name": "alice"},
                "resourceNames": [],
            },
            {
                "role": gc, "binding": "copied-gc",
                "subject": gc_sa,
                "resourceNames": [],
            },
            {
                "role": "support", "binding": "support-binding",
                "subject": {"kind": "Group", "namespace": "", "name": "provider:support"},
                "resourceNames": [],
            },
            {
                "role": "cluster-admin", "binding": "tenant-cluster-admin",
                "subject": {"kind": "User", "namespace": "", "name": "alice"},
                "resourceNames": [],
            },
        ])

    def test_unreadable_rbac_reports_errors_and_never_passes(self) -> None:
        result = run_collector(
            kubectl_body="#!/bin/sh\necho 'Error from server (Forbidden): forbidden' >&2\nexit 1\n"
        )
        self.assertNotEqual(result["status"], "pass")
        self.assertEqual(result["grants"], [])
        for resource in ("clusterroles", "clusterrolebindings"):
            self.assertTrue(
                any(resource in err and "Forbidden" in err for err in result["errors"]),
                result["errors"],
            )
