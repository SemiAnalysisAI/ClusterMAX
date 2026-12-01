from cmax import k8s_topology


def _node(name, gpus, ready="True", **labels):
    return {
        "metadata": {"name": name, "labels": labels},
        "status": {"allocatable": {"nvidia.com/gpu": str(gpus)}, "conditions": [{"type": "Ready", "status": ready}]},
    }


NODES = {"items": [
    _node("a", 8, **{"nvidia.com/gpu.product": "NVIDIA-H100-80GB-HBM3"}),
    _node("b", 4, **{"nvidia.com/gpu.product": "NVIDIA-H100-80GB-HBM3"}),
    _node("down", 8, ready="False"),
    _node("cp", 8, **{"node-role.kubernetes.io/control-plane": ""}),
]}


def _run(monkeypatch, slices, env):
    monkeypatch.setattr(k8s_topology, "_kubectl", lambda args, _env: NODES if args[1] == "nodes" else {"items": slices})
    lines = []
    k8s_topology.apply(env, lines.append)
    return lines


def test_scalar_topology_exports_resource_and_warns_on_expectations(monkeypatch):
    env = {"CLUSTERMAX_EXPECTED_GPUS_PER_NODE": "8", "CLUSTERMAX_EXPECTED_GPU_MODEL": "B200"}
    lines = _run(monkeypatch, [], env)
    assert env["CLUSTERMAX_K8S_GPU_RESOURCE"] == "nvidia.com/gpu" and "CLUSTERMAX_K8S_GPU_DRA" not in env
    assert len([line for line in lines if "warning" in line]) == 2
    assert lines[-1] == "==> cmax audit: Kubernetes GPU density: 4 GPUs/node (nvidia.com/gpu, NVIDIA-H100-80GB-HBM3)"


def test_dra_slices_enable_claims_unless_disabled(monkeypatch):
    slices = [{"spec": {"driver": "gpu.nvidia.com", "nodeName": node, "devices": [{}] * 8}} for node in ("a", "down")]
    env = {}
    assert _run(monkeypatch, slices, env)[-1].endswith("8 GPUs/node (nvidia.com/gpu, DRA gpu.nvidia.com, NVIDIA-H100-80GB-HBM3)")
    assert env["CLUSTERMAX_K8S_GPU_DRA"] == "1"
    env = {"CLUSTERMAX_K8S_GPU_DRA": "0"}
    assert "DRA" not in _run(monkeypatch, slices, env)[-1] and env["CLUSTERMAX_K8S_GPU_DRA"] == "0"


def test_unreachable_cluster_degrades_to_a_warning(monkeypatch):
    def fail(args, env):
        raise k8s_topology.Unavailable("connection refused")
    monkeypatch.setattr(k8s_topology, "_kubectl", fail)
    lines, env = [], {}
    k8s_topology.apply(env, lines.append)
    assert lines == ["==> cmax audit: warning: could not inspect Kubernetes GPU nodes: connection refused; continuing with audit-based topology"]
    assert env == {}
