#!/usr/bin/env python3
"""Network Operator detection and grading in the default k8s audit."""

from __future__ import annotations

import json
from pathlib import Path

import bashtest
import pytest

from cmax import audit_report, security


WORKLOAD = Path(__file__).resolve().parents[2] / "cmax" / "scripts" / "1-audit"
SCRIPT = WORKLOAD / "cluster-audit-k8s.sh"
KEY = "operators.networkOperator.installed"

audit_findings = bashtest.load_python_script(
    WORKLOAD / "audit_findings.py", "audit_findings_network_operator"
)


def _values(installed, *, vcluster: dict | None = None) -> dict:
    audit = {"operators": {"networkOperator": {
        "installed": installed, "namespace": "none", "version": "unknown",
    }}}
    if vcluster is not None:
        audit["provider"] = {"vclusterTenancy": vcluster}
    return {"cluster": {"orchestrator": "k8s"}, "audit_data": audit}


def _findings(values: dict) -> list:
    return [f for f in audit_findings.detect_findings(values) if f.key == KEY]


def _status(values: dict) -> str:
    checks = audit_report.evaluate(values, security.find_runtime_root())
    return next(c for c in checks if c.key == KEY).status


HOST_NODES = {"detected": True, "mode": "host-nodes"}
PRIVATE = {"detected": True, "mode": "private"}
LEGACY = {"detected": True}


@pytest.mark.parametrize(
    ("installed", "vcluster", "severity", "status"),
    [
        (True, None, None, audit_report.PASS),
        (False, None, audit_findings.MISSING, audit_report.FAIL),
        (False, {"detected": False, "mode": "none"}, audit_findings.MISSING, audit_report.FAIL),
        ("unknown", None, audit_findings.CONFIG, audit_report.WARNING),
        ("provider-managed", None, None, audit_report.PASS),
        (True, HOST_NODES, None, audit_report.PASS),
        (False, HOST_NODES, audit_findings.CONFIG, audit_report.WARNING),
        (False, LEGACY, audit_findings.CONFIG, audit_report.WARNING),
        (False, PRIVATE, audit_findings.MISSING, audit_report.FAIL),
        (True, PRIVATE, None, audit_report.PASS),
        ("unknown", HOST_NODES, audit_findings.CONFIG, audit_report.WARNING),
    ],
)
def test_network_operator_grading(installed, vcluster, severity, status) -> None:
    values = _values(installed, vcluster=vcluster)
    found = _findings(values)
    assert [f.severity for f in found] == ([severity] if severity else [])
    assert _status(values) == status


def test_rule_is_k8s_only() -> None:
    values = _values(False)
    values["cluster"]["orchestrator"] = "slurm"
    assert _findings(values) == []


def _run_detection(namespaces: set[str], deployments: dict | None, crd: bool, empty: str = "",
                   alloc: str = "0", ds: dict | None = None) -> dict:
    snippet = "\n".join([
        bashtest.extract_block(
            SCRIPT, "# Network Operator detection", "# RDMA / EFA detection"
        ),
        'printf "NS=%s\\nINSTALLED=%s\\n" "$NETWORK_NS" "$NETWORK_OPERATOR_INSTALLED"',
    ])
    kubectl = (
        'case "$1 $2" in\n'
        '  "get namespace") [[ " $CMAX_NS $CMAX_EMPTY " == *" $3 "* ]] ;;\n'
        '  "get pods") [[ " $CMAX_NS " == *" $4 "* ]] && echo pod/x; true ;;\n'
        '  "get deployments") [[ -n "$CMAX_DEPLOYS" ]] && printf "%s" "$CMAX_DEPLOYS" ;;\n'
        '  "get ds") printf "%s" "$CMAX_DS" ;;\n'
        '  "api-resources "*) [[ "$CMAX_CRD" == 1 ]] && echo nicclusterpolicies ;;\n'
        '  *) true ;;\n'
        'esac'
    )
    run = bashtest.run_bash(
        snippet,
        stubs={"kubectl": kubectl, "print_header": "", "print_section": "",
               "print_info": "", "print_warn": ""},
        env={
            "CMAX_NS": " ".join(sorted(namespaces)),
            "CMAX_DEPLOYS": json.dumps(deployments) if deployments is not None else "",
            "CMAX_CRD": "1" if crd else "0",
            "CMAX_EMPTY": empty,
            "CMAX_DS": json.dumps(ds or {"items": []}),
            "NODES_JSON": json.dumps({"items": [{"status": {"allocatable": {"rdma/ib": alloc}}}]}),
        },
    )
    assert run.returncode == 0, run.stderr
    return dict(line.split("=", 1) for line in run.stdout.splitlines() if "=" in line)


def _deploy(namespace: str, image: str) -> dict:
    return {"items": [{"metadata": {"namespace": namespace, "name": "x"},
                       "spec": {"template": {"spec": {"containers": [{"image": image}]}}}}]}


def test_detects_operator_in_known_namespace() -> None:
    assert _run_detection({"nvidia-network-operator"}, {"items": []}, False) == {
        "NS": "nvidia-network-operator", "INSTALLED": "true"}


def test_empty_leftover_namespace_is_false() -> None:
    assert _run_detection(set(), {"items": []}, False, "nvidia-network-operator")["INSTALLED"] == "false"


def test_detects_operator_deployment_in_custom_namespace() -> None:
    deploys = _deploy("netops", "nvcr.io/nvidia/cloud-native/network-operator:v25.4.0")
    assert _run_detection(set(), deploys, False) == {"NS": "netops", "INSTALLED": "true"}


def test_absent_operator_is_false() -> None:
    deploys = _deploy("kube-system", "registry.k8s.io/coredns/coredns:v1.11.1")
    assert _run_detection(set(), deploys, False)["INSTALLED"] == "false"


def test_crd_without_operator_is_unknown() -> None:
    assert _run_detection(set(), {"items": []}, True)["INSTALLED"] == "unknown"


def test_unreadable_deployments_is_unknown() -> None:
    assert _run_detection(set(), None, False)["INSTALLED"] == "unknown"


CW_DS = {"items": [{"metadata": {"namespace": "cw-rdma", "name": "rdma-shared-dp"}, "status": {"numberReady": 3},
                    "spec": {"template": {"spec": {"containers": [
                        {"image": "images.coreweave.com/cluster-images/mellanox/k8s-rdma-shared-dev-plugin:v1.5.3"}]}}}}]}


@pytest.mark.parametrize(("alloc", "ready", "expected"), [
    ("64", 3, {"NS": "cw-rdma", "INSTALLED": "provider-managed"}),
    ("0", 3, {"NS": "", "INSTALLED": "false"}),
    ("64", 0, {"NS": "", "INSTALLED": "false"}),
])
def test_provider_managed_rdma_stack(alloc, ready, expected) -> None:
    ds = json.loads(json.dumps(CW_DS))
    ds["items"][0]["status"]["numberReady"] = ready
    assert _run_detection(set(), {"items": []}, False, alloc=alloc, ds=ds) == expected
