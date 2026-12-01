"""audit.values.json schema tests."""

from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path

import jsonschema
import pytest

AUDIT_DIR = Path(__file__).resolve().parents[2] / "cmax" / "scripts" / "1-audit"
SCHEMA = json.loads((AUDIT_DIR / "audit.values.schema.json").read_text())
VALIDATOR = jsonschema.Draft7Validator(SCHEMA)

spec = importlib.util.spec_from_file_location("merge_audit_schema", AUDIT_DIR / "merge_audit.py")
merge_audit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(merge_audit)

AUDIT = {
    "audit": {"timestamp": "2026-06-02T06:17:42Z"},
    "nodes": {"total": 2, "totalCpus": 448, "totalMemoryGB": 4096},
    "gpus": {"total": 16, "model": "NVIDIA H100 80GB HBM3", "perNode": 8, "memoryMB": 81559, "driverVersion": "580.65.06"},
    "software": {"ncclVersion": "2.27.3", "cudaVersion": "13.0", "workerCheckOk": True},
    "location": {"cloudRegion": "us-east-1", "loc": "37.5,-77.4"},
    "slurm": {"version": "25.05.1"},
}


def values(harness: str = "slurm", **audit_data) -> dict:
    audit = copy.deepcopy(AUDIT)
    audit.update(copy.deepcopy(audit_data))
    return merge_audit.build_values(audit, harness=harness, check_data={})


def errors(doc: dict) -> list[str]:
    return [error.message for error in VALIDATOR.iter_errors(doc)]


def test_schema_is_valid() -> None:
    jsonschema.Draft7Validator.check_schema(SCHEMA)


@pytest.mark.parametrize("harness", ["slurm", "k8s", "standalone"])
def test_merged_values_match_the_schema(harness: str) -> None:
    assert errors(values(harness)) == []


@pytest.mark.parametrize(
    ("field", "value"),
    [("nodes", -1), ("total_cpus", 1.5), ("gpus_per_node", "8"), ("audited_at", ""), ("orchestrator", "nomad")],
)
def test_rejects_malformed_cluster_fields(field: str, value: object) -> None:
    doc = values()
    doc["cluster"][field] = value
    assert errors(doc)


def test_graded_security_version_requires_its_minimum() -> None:
    graded = {"nvidiaDriver": {"status": "pass", "installed": "580.65.06"}}
    assert errors(values(securityVersions=graded))
    graded["nvidiaDriver"]["minimum"] = "580.65.06"
    assert errors(values(securityVersions=graded)) == []
    assert errors(values(security={"versions": {"runc": {"status": "fail", "minimum": " "}}}))
    assert errors(values(securityVersions={"runc": {"status": "unknown"}})) == []


def test_current_collector_records_minimum_metadata() -> None:
    versions = {"virtioNetBluefield": {"status": "not_applicable"}}
    assert errors(values(securityVersions=versions))
    for metadata, ok in (({"generated": ""}, False), ({"error": "unreadable"}, True), ({"generated": "2026-06-01"}, True)):
        versions["floorsMetadata"] = metadata
        assert (errors(values(securityVersions=versions)) == []) is ok


def test_check_evidence_shapes() -> None:
    hugepages = {"status": "neutral", "message": "", "errors": [], "hosts": {"n1": {"status": "pass", "message": "", "total_bytes": 0}}}
    assert errors(values(static_hugepages=hugepages)) == []
    hugepages["hosts"]["n1"]["total_bytes"] = -1
    assert errors(values(static_hugepages=hugepages))
    scheduling = {
        "collectedAt": "2026-09-12T00:00:00Z", "namespace": "tenant", "controllerConfigs": [], "findings": [],
        "resources": {"nodes": {"resource": "nodes", "namespace": "", "status": "forbidden", "complete": False, "items": []}},
        "status": "warning", "message": "",
    }
    assert errors(values("k8s", k8s_scheduling=scheduling)) == []
    scheduling["resources"]["nodes"]["status"] = "pass"
    assert errors(values("k8s", k8s_scheduling=scheduling))
