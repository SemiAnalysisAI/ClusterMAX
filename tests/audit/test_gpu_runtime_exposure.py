"""Behavior tests for the passive GPU runtime exposure check."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[2]
CHECK = REPO_ROOT / "cmax" / "scripts" / "1-audit" / "checks" / "system" / "gpu_runtime_exposure.py"
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import bashtest  # noqa: E402
from cmax import security  # noqa: E402

exposure = bashtest.load_python_script(CHECK, "gpu_runtime_exposure")

GPU_QUERY = "0, NVIDIA H100 80GB HBM3, Enabled, Enabled\n1, NVIDIA H100 80GB HBM3, Disabled, Enabled\n"
GPU_LISTING = """GPU 0: NVIDIA H100 80GB HBM3 (UUID: GPU-a)
  MIG 3g.40gb     Device  0: (UUID: MIG-a)
  MIG 1g.10gb     Device  1: (UUID: MIG-b)
GPU 1: NVIDIA H100 80GB HBM3 (UUID: GPU-b)
"""


def _tcp_line(address_hex: str, port: int, state: str = "0A") -> str:
    return f"   0: {address_hex}:{port:04X} 00000000:0000 {state} 0 0 0 0 0 0 0"


def fake_proc(root: Path, *, listen: str | None = None, auth: str | None = None,
              ray_site: Path | None = None, extra: dict[str, str] | None = None) -> None:
    (root / "net").mkdir(parents=True)
    header = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode"
    lines = [header] + ([_tcp_line(listen, exposure.RAY_DASHBOARD_PORT)] if listen else [])
    (root / "net" / "tcp").write_text("\n".join(lines) + "\n")
    (root / "net" / "tcp6").write_text(header + "\n")
    if ray_site is not None:
        pid = root / "100"
        pid.mkdir()
        script = ray_site / "ray" / "dashboard" / "dashboard.py"
        (pid / "cmdline").write_bytes(b"\0".join([b"python3", str(script).encode()]))
        (pid / "comm").write_text("python3\n")
        env = b"PATH=/usr/bin\0" + (f"RAY_AUTH_MODE={auth}".encode() if auth else b"")
        (pid / "environ").write_bytes(env)
    for number, (pid_name, comm) in enumerate((extra or {}).items(), start=200):
        pid = root / str(number)
        pid.mkdir()
        (pid / "cmdline").write_bytes(pid_name.encode())
        (pid / "comm").write_text(comm + "\n")


def ray_site(root: Path, version: str) -> Path:
    site = root / "lib" / "python3.12" / "site-packages"
    (site / "ray" / "dashboard").mkdir(parents=True)
    (site / "ray" / "dashboard" / "dashboard.py").write_text("")
    (site / f"ray-{version}.dist-info").mkdir()
    return site


class GpuFactsTests(unittest.TestCase):
    def test_query_and_listing_count_mig_instances_per_gpu(self) -> None:
        gpus = exposure.parse_gpu_query(GPU_QUERY)
        self.assertEqual([gpu["mig_mode"] for gpu in gpus], ["Enabled", "Disabled"])
        self.assertEqual(exposure.count_mig_instances(GPU_LISTING), {0: 2, 1: 0})

    def test_mig_grading_across_architectures_and_coverage(self) -> None:
        hopper = [{"host": "n1", "index": 0, "name": "NVIDIA H100 80GB HBM3",
                   "mig_mode": "Enabled", "ecc_mode": "Enabled", "mig_instances": 2}]
        ampere = [{"host": "n1", "index": 0, "name": "NVIDIA A100-SXM4-80GB",
                   "mig_mode": "Enabled", "ecc_mode": "Enabled", "mig_instances": 7}]
        whole = [{"host": "n1", "index": 0, "name": "NVIDIA H200",
                  "mig_mode": "Disabled", "ecc_mode": "Enabled", "mig_instances": 0}]
        k8s_nodes = [{"host": "k1", "gpu_model": "NVIDIA-H100-80GB-HBM3", "mig_instances": 7}]

        verdict = exposure.grade_mig(hopper, [], True)
        self.assertEqual(verdict["status"], "warning")
        self.assertIn("n1 GPU 0", verdict["partitions"][0])
        self.assertEqual(exposure.grade_mig(ampere, [], True)["status"], "pass")
        self.assertEqual(exposure.grade_mig(ampere, [], False)["status"], "unknown")
        self.assertEqual(exposure.grade_mig(whole, [], True)["status"], "not_applicable")
        self.assertEqual(exposure.grade_mig([], [], False)["status"], "unknown")
        self.assertEqual(exposure.grade_mig([], k8s_nodes, True)["status"], "warning")

    def test_ecc_grading_across_memory_types_and_coverage(self) -> None:
        gddr_off = [{"host": "n1", "index": 0, "name": "NVIDIA L40S", "ecc_mode": "Disabled"}]
        gddr_on = [{"host": "n1", "index": 0, "name": "NVIDIA RTX A6000", "ecc_mode": "Enabled"}]
        hbm = [{"host": "n1", "index": 0, "name": "NVIDIA H100 80GB HBM3", "ecc_mode": "Enabled"}]
        self.assertEqual(exposure.grade_ecc(gddr_off, True)["status"], "warning")
        self.assertEqual(exposure.grade_ecc(gddr_on, True)["status"], "pass")
        self.assertEqual(exposure.grade_ecc(gddr_on, False)["status"], "unknown")
        self.assertEqual(exposure.grade_ecc(hbm, True)["status"], "not_applicable")
        self.assertEqual(exposure.grade_ecc([], True)["status"], "unknown")


class CdiHookTests(unittest.TestCase):
    SPEC = {
        "cdiVersion": "0.5.0",
        "kind": "nvidia.com/gpu",
        "containerEdits": {
            "hooks": [
                {"hookName": "createContainer", "path": "/usr/bin/nvidia-cdi-hook",
                 "args": ["nvidia-cdi-hook", "update-ldcache"]},
            ]
        },
    }

    def test_json_and_yaml_spec_hook_parsing(self) -> None:
        clean = exposure.cdi_hooks_in_spec(json.dumps(self.SPEC))
        self.assertEqual(clean, [{"path": "/usr/bin/nvidia-cdi-hook",
                                  "hook": "createContainer", "loader_env": []}])
        tampered = json.loads(json.dumps(self.SPEC))
        tampered["containerEdits"]["hooks"][0]["env"] = ["LD_PRELOAD=/tmp/x.so"]
        self.assertEqual(
            exposure.cdi_hooks_in_spec(json.dumps(tampered))[0]["loader_env"], ["LD_PRELOAD"]
        )
        yaml_text = "containerEdits:\n  hooks:\n  - hookName: createContainer\n    path: /usr/bin/nvidia-cdi-hook\n"
        self.assertEqual(exposure.cdi_hooks_in_spec(yaml_text)[0]["path"], "/usr/bin/nvidia-cdi-hook")

    def test_local_facts_read_cdi_dirs_and_audit_rules(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "cdi").mkdir()
            (root / "cdi" / "nvidia.json").write_text(json.dumps(self.SPEC))
            (root / "rules.d").mkdir()
            (root / "rules.d" / "gpu.rules").write_text(
                "-w /usr/bin/nvidia-cdi-hook -p x -k nvidia_cdi_hook\n"
            )
            fake_proc(root / "proc", extra={"auditd": "auditd"})
            with mock.patch.object(exposure, "CDI_SPEC_DIRS", (str(root / "cdi"),)), \
                    mock.patch.object(exposure, "AUDIT_RULE_PATHS", (str(root / "rules.d"),)):
                facts = exposure.local_cdi_facts(str(root / "proc"))
        self.assertEqual(len(facts["specs"]), 1)
        self.assertTrue(facts["audit_rules_cover_hook"])
        self.assertEqual(facts["monitors"], ["auditd"])
        self.assertEqual(exposure.grade_cdi([{"host": "n1", "cdi": facts}], None)["status"], "pass")

    def test_cdi_grading_monitors_loader_env_and_k8s_operator(self) -> None:
        spec = {"file": "/etc/cdi/nvidia.json",
                "hooks": [{"path": "/usr/bin/nvidia-cdi-hook", "hook": "", "loader_env": []}]}
        host = {"host": "n1", "cdi": {"specs": [spec], "monitors": [], "audit_rules_cover_hook": False}}
        self.assertEqual(exposure.grade_cdi([host], None)["status"], "warning")
        auditd_only = {"host": "n1", "cdi": {**host["cdi"], "monitors": ["auditd"]}}
        self.assertEqual(exposure.grade_cdi([auditd_only], None)["status"], "warning")
        spec["hooks"][0]["loader_env"] = ["LD_AUDIT"]
        self.assertEqual(exposure.grade_cdi([host], None)["status"], "fail")
        empty = {"host": "n1", "cdi": {"specs": [], "monitors": []}}
        self.assertEqual(exposure.grade_cdi([empty], None)["status"], "not_applicable")
        self.assertEqual(exposure.grade_cdi([], {"cdi_enabled": True, "monitors": []})["status"], "warning")
        self.assertEqual(exposure.grade_cdi([], {"cdi_enabled": True, "monitors": ["falco"]})["status"], "pass")


class RayTests(unittest.TestCase):
    def test_dashboard_on_every_address_without_token_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake_proc(root / "proc", listen="00000000", ray_site=ray_site(root, "2.49.1"))
            facts = exposure.local_ray_facts(str(root / "proc"))
        self.assertEqual(facts["listen"], ["0.0.0.0"])
        self.assertEqual(facts["dashboards"], [{"version": "2.49.1", "auth_mode": "disabled"}])
        verdict = exposure.grade_ray([{"host": "n1", "ray": facts}], None)
        self.assertEqual(verdict["status"], "fail")
        self.assertIn("CVE-2023-48022", verdict["message"])

    def test_token_auth_loopback_older_version_and_absence(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake_proc(root / "proc", listen="00000000", auth="token", ray_site=ray_site(root, "2.60.0"))
            token = exposure.local_ray_facts(str(root / "proc"))
        loopback = {"dashboards": [{"version": "2.60.0", "auth_mode": "disabled"}], "listen": ["127.0.0.1"]}
        old_loopback = {"dashboards": [{"version": "2.40.0", "auth_mode": "disabled"}], "listen": ["127.0.0.1"]}
        absent = {"dashboards": [], "listen": []}

        self.assertEqual(exposure.grade_ray([{"host": "n1", "ray": token}], None)["status"], "pass")
        self.assertEqual(exposure.grade_ray([{"host": "n1", "ray": loopback}], None)["status"], "pass")
        self.assertEqual(exposure.grade_ray([{"host": "n1", "ray": old_loopback}], None)["status"], "warning")
        self.assertEqual(exposure.grade_ray([{"host": "n1", "ray": absent}], None)["status"], "not_applicable")

    def test_kubernetes_head_without_token_does_not_pass(self) -> None:
        head = {"namespace": "ml", "pod": "ray-head", "version": "2.60.0", "auth_mode": "disabled"}
        k8s = {"ray": [head], "ray_exposed_services": []}
        verdict = exposure.grade_ray([], k8s)
        self.assertEqual(verdict["status"], "warning")
        self.assertNotIn("loopback", verdict["message"])
        head["auth_mode"] = "token"
        self.assertEqual(exposure.grade_ray([], k8s)["status"], "pass")


class KubernetesTests(unittest.TestCase):
    PAYLOADS = {
        "nodes": {"items": [{
            "metadata": {"name": "k1", "labels": {"nvidia.com/gpu.product": "NVIDIA-H100-80GB-HBM3"}},
            "status": {"capacity": {"nvidia.com/mig-1g.10gb": "7"}},
        }]},
        "clusterpolicies": {"items": [{"spec": {"cdi": {"enabled": True}}}]},
        "pods": {"items": [
            {"metadata": {"name": "ray-head", "namespace": "ml", "labels": {"ray.io/node-type": "head"}},
             "spec": {"containers": [{"image": "rayproject/ray:2.47.1-py311-gpu", "env": []}]},
             "status": {"phase": "Running"}},
            {"metadata": {"name": "ais-target-0", "namespace": "ais", "labels": {}},
             "spec": {"containers": [{"image": "aistorage/aisnode:v5.0"}]},
             "status": {"phase": "Running"}},
        ]},
        "services": {"items": [{
            "metadata": {"name": "ray-head-svc", "namespace": "ml"},
            "spec": {"type": "LoadBalancer", "ports": [{"port": 8265}]},
        }]},
    }

    def test_api_inventory_finds_each_topic(self) -> None:
        facts = exposure.k8s_facts(self.PAYLOADS)
        self.assertEqual(facts["nodes"][0]["mig_instances"], 7)
        self.assertTrue(facts["cdi_enabled"])
        self.assertEqual(facts["ray"][0]["version"], "2.47.1")
        self.assertEqual(facts["aistore"][0]["version"], "5.0")
        self.assertEqual(exposure.grade_ray([], facts)["status"], "fail")
        aistore = exposure.grade_aistore([], facts)
        self.assertEqual(aistore["status"], "present")
        self.assertTrue(aistore["minimum"])
        self.assertEqual(aistore["versionStatus"], "fail")
        self.assertEqual(aistore["deployments"][0]["status"], "fail")
        with mock.patch.object(exposure, "aistore_minimum", return_value=("", "")):
            self.assertEqual(exposure.grade_aistore([], facts)["versionStatus"], "unknown")


class PayloadTests(unittest.TestCase):
    def test_standalone_payload_has_every_topic(self) -> None:
        def runner(command, **_kwargs):
            out = GPU_QUERY if any("--query-gpu" in part for part in command) else GPU_LISTING
            return subprocess.CompletedProcess(command, 0, out, "")

        with mock.patch.object(exposure, "local_cdi_facts", return_value={"specs": [], "monitors": []}), \
                mock.patch.object(exposure, "local_ray_facts", return_value={"dashboards": [], "listen": []}), \
                mock.patch.object(exposure, "local_aistore_facts", return_value={"processes": 0}):
            payload = exposure.build_payload(
                harness="standalone", runner=runner, which=lambda name: f"/usr/bin/{name}"
            )[exposure.KEY]
        self.assertEqual(payload["mig"]["status"], "warning")
        self.assertEqual(payload["ecc"]["status"], "not_applicable")
        self.assertEqual(payload["cdiHooks"]["status"], "not_applicable")
        self.assertEqual(payload["status"], "warning")
        self.assertIn("mig", payload["message"])

    def test_below_minimum_aistore_fails_the_combined_status(self) -> None:
        def payload_for(image: str) -> dict:
            def runner(command, **_kwargs):
                kind = command[2]
                if kind == "pods":
                    body = {"items": [{
                        "metadata": {"name": "ais-target-0", "namespace": "ais", "labels": {}},
                        "spec": {"containers": [{"image": image}]},
                        "status": {"phase": "Running"},
                    }]}
                elif kind == "clusterpolicies.nvidia.com":
                    return subprocess.CompletedProcess(command, 1, "", "missing")
                else:
                    body = {"items": []}
                return subprocess.CompletedProcess(command, 0, json.dumps(body), "")

            quiet = {"status": "not_applicable", "message": "quiet"}
            with mock.patch.object(exposure, "grade_mig", return_value=quiet), \
                    mock.patch.object(exposure, "grade_ecc", return_value=quiet), \
                    mock.patch.object(exposure, "grade_cdi", return_value=quiet), \
                    mock.patch.object(exposure, "grade_ray", return_value=quiet), \
                    mock.patch.object(exposure, "aistore_minimum",
                                      return_value=("5.1", "https://example.invalid/aistore")):
                return exposure.build_payload(harness="k8s", runner=runner)[exposure.KEY]

        below = payload_for("aistorage/aisnode:v5.0")
        self.assertEqual(below["aistore"]["status"], "present")
        self.assertEqual(below["aistore"]["versionStatus"], "fail")
        self.assertEqual(below["status"], "fail")
        self.assertIn("aistore", below["message"])
        unread = payload_for("aistorage/aisnode:latest")
        self.assertEqual(unread["aistore"]["versionStatus"], "unknown")
        self.assertEqual(unread["status"], "unknown")

    def test_an_unread_source_does_not_clear_its_topics(self) -> None:
        node = {"metadata": {"name": "k1", "labels": {"nvidia.com/gpu.product": "NVIDIA-H100-80GB-HBM3"}}}
        driver = {"metadata": {"name": "nvidia-driver-a", "namespace": "gpu-operator"}, "status": {"phase": "Running"}}
        token_head = {
            "metadata": {"name": "ray-head", "namespace": "ml", "labels": {"ray.io/node-type": "head"}},
            "spec": {"containers": [{"image": "rayproject/ray:2.52.0",
                                     "env": [{"name": "RAY_AUTH_MODE", "value": "token"}]}]},
        }
        forbidden = "Error from server (Forbidden)"
        stale_crd = "Error from server (NotFound): the server could not find the requested resource"
        no_crd = "E1224 memcache.go:287] discovery failed\n" * 10 + \
            'error: the server doesn\'t have a resource type "clusterpolicies"'

        def statuses(failed: dict[str, str], pods: list[dict]) -> list[str]:
            def runner(command, **_kwargs):
                if "exec" in command:
                    return subprocess.CompletedProcess(command, 0, "0, NVIDIA H100, Disabled, Enabled\n", "")
                kind = command[2].split(".")[0]
                if kind in failed and "-n" not in command:
                    return subprocess.CompletedProcess(command, 1, "", failed[kind])
                body = {"items": {"nodes": [node], "pods": [driver, *pods]}.get(kind, [])}
                return subprocess.CompletedProcess(command, 0, json.dumps(body), "")

            payload = exposure.build_payload(harness="k8s", env={}, runner=runner)[exposure.KEY]
            return [payload[topic]["status"] for topic in ("ray", "aistore", "cdiHooks", "mig")]

        clear, unknown = "not_applicable", "unknown"
        for failed, pods, expected in (
            ({"clusterpolicies": no_crd}, [], [clear, clear, clear, clear]),
            ({"clusterpolicies": stale_crd}, [], [clear, clear, clear, clear]),
            ({"clusterpolicies": forbidden}, [], [clear, clear, unknown, clear]),
            ({"services": forbidden}, [], [unknown, clear, clear, unknown]),
            ({"services": forbidden}, [token_head], ["pass", clear, clear, unknown]),
            ({"pods": forbidden}, [], [unknown, unknown, clear, unknown]),
        ):
            with self.subTest(failed=failed, expected=expected):
                self.assertEqual(statuses(failed, pods), expected)

        host = {"host": "n1", "gpu": {"status": "ok", "gpus": []}}
        with mock.patch.object(exposure, "slurm_results", return_value=([host], ["only 1 of 2 nodes reported"])):
            payload = exposure.build_payload(harness="slurm")[exposure.KEY]
        self.assertEqual({payload[topic]["status"] for topic in ("ray", "aistore", "cdiHooks")}, {unknown})

    def test_worker_runs_from_stdin_and_script_is_executable(self) -> None:
        self.assertTrue(os.access(CHECK, os.X_OK))
        proc = subprocess.run(
            [sys.executable, "-", "--worker"],
            input=CHECK.read_text(),
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, timeout=60,
            env={**os.environ, "PATH": "/nonexistent"},
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        record = json.loads(proc.stdout)
        self.assertIn("host", record)
        self.assertEqual(record["gpu"]["status"], "nvidia_smi_missing")


def audit_with(topic: str, value: dict) -> dict:
    return {"gpu_runtime_exposure": {topic: value}}


class SecurityGradeTests(unittest.TestCase):
    def _check(self, check_id: str, audit: dict) -> security.SecurityCheck:
        return next(check for check in security.evaluate_security(audit) if check.id == check_id)

    def test_topic_status_maps_to_security_status(self) -> None:
        cases = {"fail": security.CRITICAL, "warning": security.WARNING,
                 "unknown": security.WARNING, "pass": security.PASS,
                 "not_applicable": security.NOT_APPLICABLE}
        for status, expected in cases.items():
            with self.subTest(status=status):
                check = self._check("ray-dashboard-exposure", audit_with(
                    "ray", {"status": status, "message": "m", "endpoints": ["n1 listens"]}
                ))
                self.assertEqual(check.status, expected)
                self.assertIn("n1 listens", check.observed)

        na = self._check("mig-side-channel", audit_with(
            "mig", {"status": "not_applicable", "message": "No GPU has more than one MIG instance."}
        ))
        self.assertEqual(na.status, security.NOT_APPLICABLE)
        self.assertEqual(na.observed, "No GPU has more than one MIG instance.")

        for check_id in ("mig-side-channel", "gpu-ecc-rowhammer",
                         "nvidia-cdi-hook-monitoring", "ray-dashboard-exposure", "aistore"):
            with self.subTest(missing=check_id):
                self.assertEqual(self._check(check_id, {}).status, security.WARNING)

    def test_aistore_grades_each_deployment_against_the_table(self) -> None:
        present = {"status": "present", "deployments": [{"where": "ais/ais-target-0", "version": "5.0"}]}
        block = {"minimum": "5.1", "advisory": "https://example.invalid/aistore", "cves": []}
        with mock.patch.object(security, "minimum_component",
                               side_effect=lambda name, repo=None: block if name == "aistore" else {}):
            below = self._check("aistore", audit_with("aistore", present))
            present["deployments"][0]["version"] = "5.2"
            fixed = self._check("aistore", audit_with("aistore", present))
            present["deployments"][0]["version"] = "unknown"
            unknown = self._check("aistore", audit_with("aistore", present))
        self.assertEqual(below.status, security.CRITICAL)
        self.assertIn("minimum version 5.1", below.observed)
        self.assertEqual(fixed.status, security.PASS)
        self.assertEqual(unknown.status, security.WARNING)
        self.assertEqual(
            self._check("aistore", audit_with("aistore", {"status": "not_applicable"})).status,
            security.NOT_APPLICABLE,
        )

    def test_dcgm_exporter_is_graded_from_the_collected_verdict(self) -> None:
        audit = {"securityVersions": {"dcgmExporter": {
            "status": "fail", "version": "4.8.1", "minimum": "4.8.2",
            "detail": "Below the DCGM Exporter minimum version (4.8.2)",
        }}}
        check = self._check("dcgm-exporter", audit)
        self.assertEqual(check.status, security.CRITICAL)
        self.assertIn("observed version 4.8.1", check.observed)
        self.assertIn("--enable-pprof", check.remediation)
