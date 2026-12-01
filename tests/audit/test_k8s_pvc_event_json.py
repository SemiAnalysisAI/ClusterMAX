"""Kubernetes storage Event messages must remain valid audit JSON."""

import json
import os
from pathlib import Path
import re
import subprocess

import pytest


COLLECTOR = (
    Path(__file__).resolve().parents[2]
    / "cmax/scripts/1-audit/cluster-audit-k8s.sh"
)


@pytest.mark.parametrize(
    "message",
    [
        "",
        "PVC bound in 2s",
        'failed to provision volume with StorageClass "example-rwx"',
        'mount failed: exit status 32\nMounting arguments: -t nfs server:/data\nNo such file',
        'path C:\\scratch\\results\tcontains "quotes" and Unicode →',
    ],
)
def test_pvc_event_message_round_trips_through_collector_json(message):
    source = COLLECTOR.read_text()
    block = re.search(r'    "pvcTest": \{.*?\n    \},', source, re.DOTALL)
    assert block is not None
    fragment = block.group(0).rstrip(",")
    result = subprocess.run(
        ["bash", "-c", "cat <<EOF\n{\n" + fragment + "\n}\nEOF\n"],
        env={**os.environ, "PVC_TEST_RESULT": "warning", "PVC_TEST_MESSAGE": message},
        capture_output=True,
        text=True,
        check=True,
    )
    assert json.loads(result.stdout)["pvcTest"] == {
        "result": "warning",
        "message": message,
    }
