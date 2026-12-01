"""Kubernetes cluster checks: collector sections and their graded rows."""

from __future__ import annotations

import json
import unittest
from pathlib import Path

import bashtest
import pytest

from cmax import audit_report, runtime_paths

AUDIT_SCRIPTS = Path(__file__).resolve().parents[2] / "cmax" / "scripts" / "1-audit"
SCRIPT = AUDIT_SCRIPTS / "cluster-audit-k8s.sh"
RUNTIME_ROOT = runtime_paths.package_runtime_root()
audit_findings = bashtest.load_python_script(AUDIT_SCRIPTS / "audit_findings.py", "audit_findings_k8s_checks")
QUIET = "print_section(){ :; }; print_info(){ :; }; print_warn(){ :; }; print_detail(){ :; }\n"
PASS, WARNING, FAIL, SKIPPED = audit_report.PASS, audit_report.WARNING, audit_report.FAIL, audit_report.SKIPPED
MISSING, CONFIG = audit_findings.MISSING, audit_findings.CONFIG
HOST_NODES = {"detected": True, "mode": "host-nodes"}
PRIVATE = {"detected": True, "mode": "private"}
NO_VCLUSTER = {"detected": False, "mode": "none"}


def graded(key: str, audit_data: dict, harness: str = "k8s"):
    values = {"cluster": {"orchestrator": harness}, "audit_data": audit_data}
    found = [f for f in audit_findings.detect_findings(values) if f.key == key]
    row = next((c for c in audit_report.evaluate(values, RUNTIME_ROOT, harness=harness) if c.key == key), None)
    return found, row


def run(snippet: str, **kwargs) -> str:
    result = bashtest.run_bash(QUIET + snippet, **kwargs)
    assert result.returncode == 0, result.stderr
    return result.stdout.strip()


def block(start: str, end: str) -> str:
    return bashtest.extract_block(SCRIPT, start, end)


def lb(kind, metallb=False, with_ip=0, total=0):
    return {"networking": {"loadBalancer": {
        "type": kind, "metallbInstalled": metallb, "servicesWithIP": with_ip, "totalLBServices": total}}}


def tenancy(installed, vcluster=None, operator="gpuOperator"):
    data = {"operators": {operator: {"installed": installed, "namespace": "none"}}}
    if vcluster is not None:
        data["provider"] = {"vclusterTenancy": vcluster}
    return data


LB, INGRESS, HELM = "networking.loadBalancer.type", "networking.ingress.controller", "access.helm.status"
GANG, BINPACK, MPI = "networking.gangScheduling", "networking.binPacking", "operators.mpiOperator"
GPU_OP, NET_OP = "operators.gpuOperator.installed", "operators.networkOperator.installed"
TENANT = "provider.vclusterTenancy.mode"
SLINKY = "slurm.slinkyControllerSeparate"
# None in the severities column means the row has no finding to check.
GRADES = [
    *[(SLINKY, {"slurm": {SLINKY.split(".")[1]: v}}, h, sev, st) for v, h, sev, st in (
        (False, "k8s", [CONFIG], WARNING), (True, "k8s", [], PASS),
        (None, "k8s", [], None), (False, "slurm", [], SKIPPED))],
    (LB, lb("cloud", with_ip=2, total=2), "k8s", [], PASS),
    (LB, lb("metallb", metallb=True), "k8s", [], PASS),
    (LB, lb("kube-vip"), "k8s", [], PASS),
    (LB, lb("none"), "k8s", [CONFIG], WARNING),
    (LB, lb("pending", total=3), "k8s", [CONFIG], WARNING),
    (LB, lb("unknown"), "k8s", [], WARNING),
    (LB, {}, "k8s", [], None),
    (LB, lb("none"), "slurm", None, SKIPPED),
    *[(INGRESS, {"networking": {"ingress": {"controller": c}}}, "k8s", [], PASS)
      for c in ("nginx", "traefik", "other", "gateway-api:example.com/gw")],
    (INGRESS, {"networking": {"ingress": {"controller": "none"}}}, "k8s", [CONFIG], WARNING),
    (INGRESS, {"networking": {"ingress": {"controller": "unknown"}}}, "k8s", None, WARNING),
    (INGRESS, {}, "k8s", [], None),
    (INGRESS, {"networking": {"ingress": {"controller": "none"}}}, "slurm", None, SKIPPED),
    *[(HELM, {"access": {"helm": {"status": s}}}, "k8s", [], PASS) for s in ("pass", "namespace")],
    (HELM, {"access": {"helm": {"status": "fail"}}}, "k8s", [MISSING], FAIL),
    *[(HELM, {"access": {"helm": {"status": s}}}, "k8s", [CONFIG], WARNING) for s in ("timeout", "not-installed")],
    (HELM, {"access": {"helm": {"status": "fail"}}}, "slurm", [], SKIPPED),
    (GANG, {"networking": {"gangScheduling": True, "gangMechanisms": ["kueue"]}}, "k8s", None, PASS),
    (GANG, {"networking": {"gangScheduling": False, "gangMechanisms": []}}, "k8s", None, FAIL),
    (GANG, {"networking": {"gangScheduling": "unknown"}}, "k8s", None, WARNING),
    (GANG, {"networking": {"topologyAware": True}}, "k8s", None, None),
    (GANG, {"networking": {"gangScheduling": False}}, "slurm", None, SKIPPED),
    (BINPACK, {"networking": {"binPacking": True}}, "k8s", [], PASS),
    (BINPACK, {"networking": {"binPacking": False}}, "k8s", [CONFIG], WARNING),
    (BINPACK, {"networking": {"binPacking": "unknown"}}, "k8s", [], WARNING),
    (BINPACK, {"networking": {}}, "k8s", [], None),
    *[(BINPACK, {"networking": {"binPacking": False}}, h, [], SKIPPED) for h in ("slurm", "standalone")],
    (MPI, {"operators": {"mpiOperator": True}}, "k8s", [], PASS),
    (MPI, {"operators": {"mpiOperator": False}}, "k8s", [MISSING], FAIL),
    (MPI, {"operators": {"mpiOperator": "unknown"}}, "k8s", [CONFIG], WARNING),
    (MPI, {"operators": {"mpiOperator": None}}, "k8s", [], None),
    (MPI, {"operators": {"mpiOperator": False}}, "slurm", [], SKIPPED),
    *[(GPU_OP, tenancy(True, v), "k8s", None, PASS) for v in (None, HOST_NODES, PRIVATE)],
    *[(GPU_OP, tenancy(False, v), "k8s", None, FAIL) for v in (None, NO_VCLUSTER, PRIVATE)],
    *[(GPU_OP, tenancy(False, v), "k8s", None, WARNING) for v in (HOST_NODES, {"detected": True})],
    (GPU_OP, tenancy("unknown"), "k8s", None, WARNING),
    (GPU_OP, tenancy(False), "slurm", None, SKIPPED),
    *[(NET_OP, tenancy(i, v, "networkOperator"), "k8s", s, st) for i, v, s, st in (
        (True, None, [], PASS), (False, None, [MISSING], FAIL), (False, NO_VCLUSTER, [MISSING], FAIL),
        ("unknown", None, [CONFIG], WARNING), ("provider-managed", None, [], PASS), (True, HOST_NODES, [], PASS),
        (False, HOST_NODES, [CONFIG], WARNING), (False, {"detected": True}, [CONFIG], WARNING),
        (False, PRIVATE, [MISSING], FAIL), (True, PRIVATE, [], PASS), ("unknown", HOST_NODES, [CONFIG], WARNING),
    )],
    (NET_OP, tenancy(False, None, "networkOperator"), "slurm", [], SKIPPED),
    (TENANT, {"provider": {"vclusterTenancy": HOST_NODES}}, "k8s", [MISSING], FAIL),
    (TENANT, {"provider": {"vclusterTenancy": PRIVATE}}, "k8s", [], PASS),
    (TENANT, {"provider": {"vclusterTenancy": NO_VCLUSTER}}, "k8s", [], PASS),
    (TENANT, {"provider": {"vclusterTenancy": {"detected": True, "mode": "unknown"}}}, "k8s", [CONFIG], WARNING),
    (TENANT, {}, "k8s", [], None),
    (TENANT, {}, "slurm", None, SKIPPED),
]


class GradingTests(unittest.TestCase):
    def test_grading(self) -> None:
        for key, audit_data, harness, severities, status in GRADES:
            with self.subTest(key=key, audit_data=audit_data, harness=harness):
                found, row = graded(key, audit_data, harness)
                if severities is not None:
                    self.assertEqual([f.severity for f in found], severities)
                self.assertEqual(row and row.status, status)


def test_rows_show_the_collected_evidence() -> None:
    found, _ = graded(LB, lb("pending", total=3))
    assert "3 LoadBalancer Service(s)" in found[0].detected
    _, row = graded(MPI, {"operators": {"mpiOperator": True, "mpiOperatorApi": "hpc.example.com"}})
    assert row.observed == "true; API group hpc.example.com"
    found, _ = graded(TENANT, {"provider": {"vclusterTenancy": {**HOST_NODES, "signals": ["fake-nodes:2"]}}})
    assert "fake-nodes:2" in found[0].detected


LB_BLOCK = block("# Load Balancer detection\n", "# Ingress Controller detection\n")


def lb_services(*with_ip: bool) -> str:
    return json.dumps({"items": [
        {"spec": {"type": "LoadBalancer"},
         "status": {"loadBalancer": {"ingress": [{"ip": "203.0.113.9"}]} if has else {}}}
        for has in with_ip
    ]})


@pytest.mark.parametrize("services, pods, namespace, expected", [
    (lb_services(True, False), "", False, "cloud false 1 2"),
    (lb_services(False), "", False, "pending false 0 1"),
    (lb_services(), "", False, "none false 0 0"),
    (None, "", False, "unknown false 0 0"),
    (lb_services(), r"speaker-abc 1/1 Running 0 1d\n", True, "metallb true 0 0"),
    (lb_services(), r"speaker-abc 0/1 CrashLoopBackOff 3 1d\n", True, "none false 0 0"),
    (lb_services(), r"kube-system kube-vip-ds-x 1/1 Running 0 1d\n", False, "kube-vip false 0 0"),
])
def test_load_balancer_collector(services, pods, namespace, expected) -> None:
    svc = "exit 1" if services is None else 'printf %s "$SVC"'
    kubectl = (
        'case "$*" in\n'
        f'  "get namespace metallb-system") exit {0 if namespace else 1} ;;\n'
        '  "get pods -A --no-headers"|"get pods -n metallb-system --no-headers") printf "%b" "$PODS" ;;\n'
        f'  "get svc --all-namespaces -o json") {svc} ;;\n'
        "  *) exit 1 ;;\nesac\n"
    )
    out = run("set -e\n" + LB_BLOCK + 'echo "$LOADBALANCER_TYPE $METALLB_INSTALLED $LB_WITH_IP $LB_SERVICES"\n',
              stubs={"kubectl": kubectl}, env={"PODS": pods, "SVC": services or ""})
    assert out == expected


INGRESS_BLOCK = block("# Ingress Controller detection", "# Count ingress resources")
NGINX_CLASS = json.dumps({"items": [{"metadata": {"name": "nginx", "annotations": {
    "ingressclass.kubernetes.io/is-default-class": "true"}}, "spec": {"controller": "k8s.io/ingress-nginx"}}]})


@pytest.mark.parametrize("classes, gateway, namespace, empty, expected", [
    (NGINX_CLASS, "", "", "", "nginx"),
    ('{"items":[]}', "example.com/gw", "", "", "gateway-api:example.com/gw"),
    ('{"items":[]}', "", "", "", "none"),
    ('{"items":[]}', "", "", "ingress-nginx", "none"),
    (None, "", "", "", "unknown"),
    (None, "", "ingress-nginx", "", "nginx"),
])
def test_ingress_collector(classes, gateway, namespace, empty, expected) -> None:
    listed = "exit 1" if classes is None else 'printf %s "$CLASSES"'
    kubectl = (
        'case "$2" in\n'
        f"  ingressclass) {listed} ;;\n"
        '  namespace) [[ "$3" == "$NS" || "$3" == "$EMPTY" ]] ;;\n'
        '  pods) [[ "$4" == "$NS" ]] && echo pod/x; true ;;\n'
        '  gatewayclass) printf %s "$GATEWAY" ;;\nesac\n'
    )
    env = {"CLASSES": classes or "", "NS": namespace or "-", "EMPTY": empty or "-", "GATEWAY": gateway}
    assert run(INGRESS_BLOCK + 'echo "$INGRESS_CONTROLLER"\n', stubs={"kubectl": kubectl}, env=env) == expected


HELM_BLOCK = block('HELM_INSTALLED="false"', 'print_warn "helm: not found"') + "fi\n"
HELM_VERSION = '[[ "$1" == version ]] && { echo v3.15.0; exit 0; }\n'


@pytest.mark.parametrize("helm, status", [
    (HELM_VERSION + "exit 0", "pass"),
    (HELM_VERSION + 'for a; do [[ "$a" == --all-namespaces ]] && exit 1; done; exit 0', "namespace"),
    (HELM_VERSION + "exit 1", "fail"),
    (HELM_VERSION + "exit 124", "timeout"),
    (None, "not-installed"),
])
def test_helm_collector(helm, status) -> None:
    stubs = {"timeout": 'shift; exec "$@"', "head": 'exec /usr/bin/head "$@"', "tr": 'exec /usr/bin/tr "$@"'}
    if helm is not None:
        stubs["helm"] = helm
    out = run("set -e\nJSON_ONLY=true\n" + HELM_BLOCK + 'echo "$HELM_STATUS"', stubs=stubs, path_only=True)
    assert out.splitlines()[-1] == status


GANG_PROBE = block("# BEGIN gang API probe", "# END gang API probe")
VOLCANO = "podgroups  pg  scheduling.volcano.sh/v1beta1  true  PodGroup\n"


@pytest.mark.parametrize("api, gang, volcano_conf, expected", [
    ("podgroups  pg,pgs  scheduling.x-k8s.io/v1alpha1  true  PodGroup\n", "false", "", "true coscheduling"),
    ("podgroups  pg  scheduling.run.ai/v2alpha2  true  PodGroup\n", "false", "", "true kai-scheduler"),
    ("", "false", "", "unknown"),
    (VOLCANO, "false", "", "unknown"),
    (VOLCANO, "false", "actions: enqueue", "false"),
    ("pods  po  v1  true  Pod\n", "false", "", "false"),
    ("", "true", "", "true"),
])
def test_gang_probe(api, gang, volcano_conf, expected) -> None:
    out = run(
        f"set -euo pipefail\nGANG_SCHEDULING={gang}; GANG_MECHANISMS=(); VOLCANO_CONF={volcano_conf!r}\n"
        + GANG_PROBE + 'echo "$GANG_SCHEDULING ${GANG_MECHANISMS[*]}"',
        stubs={"kubectl": f"printf '%s' {api!r}\n" if api else "exit 1\n"},
    )
    assert out == expected


BINPACK_BLOCK = block("# 9. Bin packing:", "unset BINPACK_CM_JSON")
MOST_ALLOCATED = ('{"items": [{"data": {"c.yaml": "kind: KubeSchedulerConfiguration\\n'
                  'scoringStrategy:\\n  type: MostAllocated"}}]}')


@pytest.mark.parametrize("shards, configmaps, expected", [
    ('{"items": [{"spec": {}}]}', '{"items": []}', "true kai-binpack"),
    ('{"items": [{"spec": {"placementStrategy": {"gpu": "spread"}}}]}', '{"items": []}', "false"),
    ("", MOST_ALLOCATED, "true kube-scheduler-mostallocated"),
    ("", "", '"unknown"'),
])
def test_bin_packing_collector(shards, configmaps, expected) -> None:
    stub = ('case "$*" in *schedulingshards*) printf %s "$SHARDS";; '
            '*configmap*) [ -n "$CMS" ] && printf %s "$CMS" || exit 1;; esac')
    out = run("BIN_PACKING=false\nBINPACK_MECHANISMS=()\nVOLCANO_CONF=''\n" + BINPACK_BLOCK
              + 'echo "$BIN_PACKING_JSON ${BINPACK_MECHANISMS[*]}"',
              stubs={"kubectl": stub}, env={"SHARDS": shards, "CMS": configmaps})
    assert out == expected


MPI_BLOCK = block("# Any served MPIJob kind counts", 'MPI_OPERATOR="unknown"') + "fi\n"
NOTFOUND = 'echo "Error from server (NotFound): not found" >&2; exit 1'
FORBIDDEN = 'echo "Error from server (Forbidden)" >&2; exit 1'


@pytest.mark.parametrize("crd, discovery, expected", [
    ("echo customresourcedefinition.apiextensions.k8s.io/mpijobs.kubeflow.org", "exit 1", "true kubeflow.org"),
    (NOTFOUND, "exit 1", "false"),
    (NOTFOUND, "echo hpc-mpijobs hpc.example.com/v2beta1 true MPIJob", "true hpc.example.com"),
    (NOTFOUND, "echo pods v1 true Pod", "false"),
    (FORBIDDEN, "echo mpijobs kubeflow.org/v2beta1 true MPIJob", "true kubeflow.org"),
    (FORBIDDEN, "echo pytorchjobs kubeflow.org/v1 true PyTorchJob", "false"),
    (FORBIDDEN, "exit 1", "unknown"),
])
def test_mpi_operator_collector(crd, discovery, expected) -> None:
    stub = f'case "$1" in get) {crd} ;; api-resources) {discovery} ;; esac'
    assert run(MPI_BLOCK + 'printf "%s %s" "$MPI_OPERATOR" "$MPI_OPERATOR_API"', stubs={"kubectl": stub}) == expected


GPU_OPERATOR_NS = bashtest.extract_function(SCRIPT, "find_gpu_operator_namespace")


@pytest.mark.parametrize("kubectl, found", [
    ('[[ "$*" == *"component=gpu-operator"* ]] && echo ops-gpu || exit 1', "ops-gpu"),
    *[('case "$2" in namespace) [[ "$3" == gpu-operator ]] ;; '
       f'pods) [[ "$4" == gpu-operator ]] && {{ {pods}; }} ;; *) exit 1 ;; esac', found)
      for pods, found in (("true", ""), ("echo pod/x", "gpu-operator"), ("exit 1", "gpu-operator"))],
])
def test_gpu_operator_namespace_discovery(kubectl, found) -> None:
    assert bashtest.run_bash(GPU_OPERATOR_NS + "find_gpu_operator_namespace", stubs={"kubectl": kubectl}).stdout.strip() == found


NETWORK_BLOCK = block("# Network Operator detection", "# RDMA / EFA detection")
NETWORK_KUBECTL = (
    'case "$1 $2" in\n'
    '  "get namespace") [[ " $CMAX_NS $CMAX_EMPTY " == *" $3 "* ]] ;;\n'
    '  "get pods") [[ " $CMAX_NS " == *" $4 "* ]] && echo pod/x; true ;;\n'
    '  "get deployments") [[ -n "$CMAX_DEPLOYS" ]] && printf "%s" "$CMAX_DEPLOYS" ;;\n'
    '  "get ds") printf "%s" "$CMAX_DS" ;;\n'
    '  "api-resources "*) [[ "$CMAX_CRD" == 1 ]] && echo nicclusterpolicies ;;\n'
    "  *) true ;;\nesac"
)


def deployment(namespace: str, image: str, ready: int | None = None) -> dict:
    item = {"metadata": {"namespace": namespace, "name": "x"},
            "spec": {"template": {"spec": {"containers": [{"image": image}]}}}}
    if ready is not None:
        item["status"] = {"numberReady": ready}
    return {"items": [item]}


RDMA_PLUGIN = "registry.example/mellanox/k8s-rdma-shared-dev-plugin:v1.5.3"
EMPTY = {"items": []}


@pytest.mark.parametrize("namespaces, deploys, crd, empty, alloc, ds, expected", [
    ("nvidia-network-operator", EMPTY, False, "", "0", EMPTY, "nvidia-network-operator true"),
    ("", EMPTY, False, "nvidia-network-operator", "0", EMPTY, " false"),
    ("", deployment("netops", "nvcr.io/nvidia/cloud-native/network-operator:v25.4.0"), False, "", "0", EMPTY,
     "netops true"),
    ("", deployment("kube-system", "registry.k8s.io/coredns/coredns:v1.11.1"), False, "", "0", EMPTY, " false"),
    ("", EMPTY, True, "", "0", EMPTY, " unknown"),
    ("", None, False, "", "0", EMPTY, " unknown"),
    ("", EMPTY, False, "", "64", deployment("rdma", RDMA_PLUGIN, 3), "rdma provider-managed"),
    ("", EMPTY, False, "", "0", deployment("rdma", RDMA_PLUGIN, 3), " false"),
    ("", EMPTY, False, "", "64", deployment("rdma", RDMA_PLUGIN, 0), " false"),
])
def test_network_operator_collector(namespaces, deploys, crd, empty, alloc, ds, expected) -> None:
    result = bashtest.run_bash(
        NETWORK_BLOCK + '\necho "$NETWORK_NS $NETWORK_OPERATOR_INSTALLED"',
        stubs={"kubectl": NETWORK_KUBECTL, "print_header": "", "print_section": "", "print_info": "", "print_warn": ""},
        env={
            "CMAX_NS": namespaces, "CMAX_EMPTY": empty, "CMAX_CRD": "1" if crd else "0",
            "CMAX_DEPLOYS": "" if deploys is None else json.dumps(deploys), "CMAX_DS": json.dumps(ds),
            "NODES_JSON": json.dumps({"items": [{"status": {"allocatable": {"rdma/ib": alloc}}}]}),
        },
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.splitlines()[-1] == expected


TENANCY_BLOCK = block("# vCluster (loft.sh) virtual-cluster tenancy", 'print_section "Provider Detection"')


def tenancy_nodes(labels: dict, provider_id: str | None = None) -> str:
    node = {"metadata": {"labels": labels}, "status": {"nodeInfo": {"kubeletVersion": "v1.30.2"}}}
    if provider_id:
        node["spec"] = {"providerID": provider_id}
    return json.dumps({"items": [node]})


@pytest.mark.parametrize("nodes, daemonsets, mode", [
    (tenancy_nodes({"vcluster.loft.sh/managed-by": "vc1"}), "", "host-nodes"),
    (tenancy_nodes({"vcluster.loft.sh/node-pool": "gpu"}), "kube-proxy calico-node", "private"),
    (tenancy_nodes({"vcluster.loft.sh/node-pool": "gpu"}), "", "unknown"),
    (tenancy_nodes({"kubernetes.io/os": "linux"}), "", "none"),
    # vCluster Standalone: no loft labels, a vcluster:// provider ID.
    (tenancy_nodes({"kubernetes.io/os": "linux"}, "vcluster://node-1"), "", "private"),
    (tenancy_nodes({"kubernetes.io/os": "linux"}, "vcluster://node-1"), "kube-flannel-ds kube-proxy", "private"),
    ('{"items": []}', "", "unknown"),
    ("", "", "unknown"),
])
def test_vcluster_tenancy_collector(nodes, daemonsets, mode) -> None:
    out = run("add_signal() { :; }\n" + TENANCY_BLOCK + 'echo "$VCLUSTER_MODE"\n',
              stubs={"kubectl": f'[[ "$*" == *daemonsets* ]] && echo "{daemonsets}"; true'},
              env={"NODES_JSON": nodes, "K8S_MINOR": "30", "PROVIDER": "unknown"})
    assert out.splitlines()[-1] == mode


SLINKY_FUNCTION = bashtest.extract_function(SCRIPT, "k8s_audit_slinky_controller_separate")


def slinky_pod(daemon: str, node: str, slinky: bool = True) -> dict:
    labels = {"app.kubernetes.io/name": daemon, "app.kubernetes.io/instance": "controller"}
    if daemon == "slurmd" and slinky:
        labels["slinky.slurm.net/cluster"] = "controller"
    return {"metadata": {"namespace": "slurm", "labels": labels}, "spec": {"nodeName": node},
            "status": {"containerStatuses": [{"name": daemon, "state": {"running": {}}}]}}


@pytest.mark.parametrize("pods, expected", [
    ([slinky_pod("slurmctld", "system-1"), slinky_pod("slurmd", "gpu-1")], True),
    ([slinky_pod("slurmctld", "gpu-1"), slinky_pod("slurmd", "gpu-1")], False),
    # A Slinky worker with no controller in its cluster is a failure.
    ([slinky_pod("slurmd", "gpu-1")], False),
    # A slurmd pod without the Slinky cluster label is not Slinky.
    ([slinky_pod("slurmctld", "system-1"), slinky_pod("slurmd", "gpu-1", slinky=False)], None),
    (None, None),
])
def test_slinky_controller_collector(pods, expected) -> None:
    pods_json = json.dumps({} if pods is None else {"items": pods})
    out = run(SLINKY_FUNCTION + '\nprintf \'%s\\n\' "$PODS_JSON" | k8s_audit_slinky_controller_separate',
              env={"PODS_JSON": pods_json})
    assert json.loads(out) is expected


AUTH_FUNCTION = bashtest.extract_function(SCRIPT, "add_kubectl_auth_check")
# kubectl auth can-i prints its answer on stdout and also exits 1 on a denial.
GRANT = 'echo yes'
DENY = 'echo no; exit 1'


def run_checks(kubectl: str, out: Path, *calls: str) -> bashtest.BashRun:
    return bashtest.run_bash(
        "set -euo pipefail\n"
        "print_info() { echo \"INFO $*\"; }\n"
        "print_warn() { echo \"WARN $*\"; }\n"
        "KUBECTL_AUTH_JSON_ENTRIES=()\n"
        "KUBECTL_RBAC_SUMMARY=pass\n"
        + AUTH_FUNCTION
        + "\n"
        + "\n".join(calls)
        + "\nprintf '%s\\n' \"${KUBECTL_AUTH_JSON_ENTRIES[@]}\" | jq -s . > \"$CMAX_AUTH_OUT\""
        "\necho \"SUMMARY=$KUBECTL_RBAC_SUMMARY\"\n",
        stubs={"kubectl": kubectl},
        env={"CMAX_AUTH_OUT": str(out)},
    )


def entries(tmp_path: Path, kubectl: str, *calls: str) -> tuple[list[dict], bashtest.BashRun]:
    out = tmp_path / "auth.json"
    run = run_checks(kubectl, out, *calls)
    assert run.returncode == 0, run.stderr
    return json.loads(out.read_text()), run


@pytest.mark.parametrize(
    "call",
    [
        "add_kubectl_auth_check createPods create pods --all-namespaces",
        "add_kubectl_auth_check listNodes list nodes",
    ],
)
def test_denial_is_one_valid_json_entry(tmp_path: Path, call: str) -> None:
    # A doubled "no" line would make jq reject the whole document.
    parsed, run = entries(tmp_path, DENY, call)
    assert len(parsed) == 1
    assert parsed[0]["allowed"] is False
    assert parsed[0]["result"] == "no"
    assert "SUMMARY=fail" in run.stdout
    assert "\nno\n" not in run.stdout


def test_grant_and_denial_together(tmp_path: Path) -> None:
    kubectl = 'if [[ "$3" == list && "$4" == pods ]]; then echo yes; else echo no; exit 1; fi'
    parsed, run = entries(
        tmp_path,
        kubectl,
        "add_kubectl_auth_check listPods list pods --all-namespaces",
        "add_kubectl_auth_check createPods create pods --all-namespaces",
    )
    assert [(e["name"], e["allowed"], e["result"], e["scope"]) for e in parsed] == [
        ("listPods", True, "yes", "--all-namespaces"),
        ("createPods", False, "no", "--all-namespaces"),
    ]
    assert run.calls("kubectl") == [
        ["auth", "can-i", "list", "pods", "--all-namespaces"],
        ["auth", "can-i", "create", "pods", "--all-namespaces"],
    ]


def test_grant_has_cluster_scope_without_namespace_flag(tmp_path: Path) -> None:
    parsed, run = entries(tmp_path, GRANT, "add_kubectl_auth_check listNodes list nodes")
    assert parsed == [{
        "name": "listNodes", "verb": "list", "resource": "nodes",
        "scope": "cluster", "allowed": True, "result": "yes",
    }]
    assert run.calls("kubectl") == [["auth", "can-i", "list", "nodes"]]
    assert "SUMMARY=pass" in run.stdout


@pytest.mark.parametrize(
    "kubectl",
    [
        "printf 'no - RBAC: access denied\\n'; exit 1",  # authorizer reason
        "printf 'no\\r\\n'; exit 1",              # CRLF output
        "printf '\"quoted\\\\\\n'; exit 1",       # never spliced raw into JSON
    ],
)
def test_unusual_answers_stay_valid_json_and_denied(tmp_path: Path, kubectl: str) -> None:
    parsed, _ = entries(tmp_path, kubectl, "add_kubectl_auth_check createPods create pods --all-namespaces")
    assert len(parsed) == 1
    assert parsed[0]["allowed"] is False
    assert parsed[0]["result"] in {"no", "\"quoted\\"}


def test_unanswered_check_is_unknown_not_denied(tmp_path: Path) -> None:
    parsed, run = entries(tmp_path, "exit 1", "add_kubectl_auth_check listNodes list nodes")
    assert parsed[0]["allowed"] is False
    assert parsed[0]["result"] == "error"
    assert "SUMMARY=unknown" in run.stdout


def test_denial_outranks_unanswered_check(tmp_path: Path) -> None:
    kubectl = 'if [[ "$3" == list ]]; then exit 1; else echo no; exit 1; fi'
    _, run = entries(
        tmp_path,
        kubectl,
        "add_kubectl_auth_check createPods create pods --all-namespaces",
        "add_kubectl_auth_check listNodes list nodes",
    )
    assert "SUMMARY=fail" in run.stdout
