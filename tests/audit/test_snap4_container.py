"""Tests for BlueField SNAP-4 read (virtio-net-check.py) and grade (security_version_audit.py)."""

from __future__ import annotations

import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path

from tests.audit.test_security_version_audit import security
from tests.audit.test_virtio_net_check import (
    BLUEFIELD3_LSPCI,
    DPU_MODE_MLXCONFIG,
    NIC_MODE_MLXCONFIG,
    NO_BLUEFIELD_LSPCI,
    VIRTNET_VERSION_JSON,
    CheckHarness,
    load_check_module,
)

minimums = security.minimum_versions

SNAP_IMAGE_ID = "sha256:5d3f0b2c9a"
RUNNING_PS = json.dumps({
    "containers": [
        {
            "id": "c1", "metadata": {"name": "doca-snap"},
            "image": {"image": SNAP_IMAGE_ID}, "imageRef": SNAP_IMAGE_ID,
            "state": "CONTAINER_RUNNING",
        },
        {
            "id": "c2", "metadata": {"name": "doca-telemetry"},
            "image": {"image": "sha256:other"}, "imageRef": "sha256:other",
        },
    ]
})
IMAGES = json.dumps({
    "images": [
        {"id": SNAP_IMAGE_ID, "repoTags": ["nvcr.io/nvidia/doca/doca_snap:4.9.0-doca3.1.0"]},
        {"id": "sha256:other", "repoTags": ["nvcr.io/nvidia/doca/doca_telemetry:1.21.4-doca3.1.0"]},
    ]
})


def listing(*, manifests: str = "", ps: str | None = RUNNING_PS, images: str = IMAGES) -> str:
    lines = ["@@SNAP4-MANIFESTS@@", manifests]
    if ps is None:
        lines += ["@@SNAP4-NO-CRICTL@@"]
    else:
        lines += ["@@SNAP4-PS@@", ps, "@@SNAP4-IMAGES@@", images, "@@SNAP4-END@@"]
    return "\n".join(lines) + "\n"


class Snap4ListingParseTests(unittest.TestCase):
    def setUp(self) -> None:
        self.check = load_check_module()

    def test_running_image_tag_manifest_and_untagged_parsing(self) -> None:
        parsed = self.check.parse_snap4_listing(listing())
        self.assertTrue(parsed["reached"])
        self.assertTrue(parsed["listed"])
        self.assertEqual(parsed["running"], ["4.9.0"])

        # Named image ref needs no separate images listing.
        ps_named = json.dumps(
            {"containers": [{"metadata": {"name": "x"}, "image": {"image": "nvcr.io/nvidia/doca/doca_snap:4.5.5-doca2.9.1"}}]}
        )
        self.assertEqual(self.check.parse_snap4_listing(listing(ps=ps_named, images="{}"))["running"], ["4.5.5"])

        # Manifest version is read when nothing runs.
        manifest_only = self.check.parse_snap4_listing(
            listing(
                manifests="    image: nvcr.io/nvidia/doca/doca_snap:4.9.1-doca3.2.0",
                ps=json.dumps({"containers": []}),
            )
        )
        self.assertEqual(manifest_only["running"], [])
        self.assertEqual(manifest_only["configured"], ["4.9.1"])

        # Untagged snap container is flagged.
        ps_untagged = json.dumps({"containers": [{"metadata": {"name": "snap"}, "image": {"image": "sha256:none"}}]})
        untagged = self.check.parse_snap4_listing(listing(ps=ps_untagged, images="{}"))
        self.assertEqual(untagged["running"], [])
        self.assertTrue(untagged["runningWithoutVersion"])

    def test_missing_or_failed_crictl_is_not_listed(self) -> None:
        self.assertFalse(self.check.parse_snap4_listing(listing(ps=None))["listed"])
        empty = self.check.parse_snap4_listing("")
        self.assertFalse(empty["reached"])
        self.assertFalse(empty["listed"])
        failed = self.check.parse_snap4_listing("@@SNAP4-MANIFESTS@@\n@@SNAP4-PS@@\n@@SNAP4-PS-FAILED@@\n")
        self.assertTrue(failed["reached"])
        self.assertFalse(failed["listed"])


class Snap4HostReadTests(CheckHarness):
    def bluefield(self, mode: str = DPU_MODE_MLXCONFIG) -> None:
        self.stub_output("lspci", BLUEFIELD3_LSPCI)
        self.stub_output("mlxconfig", mode)
        (self.root / "dev" / "rshim0").touch()

    def ssh_prints(self, text: str, *, returncode: int = 0) -> None:
        data = self.tmp / "ssh-snap4.stdout"
        data.write_text(text)
        self.stub(
            "ssh",
            f'for arg in "$@"; do\n'
            f'  case "$arg" in *crictl*) /bin/cat "{data}"; exit {returncode} ;; esac\n'
            f"done\nexit 1",
        )

    def snap_calls(self) -> str:
        path = self.calls / "ssh.calls"
        text = path.read_text() if path.exists() else ""
        return text if "crictl" in text else ""

    def test_running_container_is_read_over_rshim_and_summarized(self) -> None:
        self.bluefield()
        self.ssh_prints(listing())

        record = self.host_record(CLUSTERMAX_DPU_SSH_DISABLE="")
        snap = record["snap4"]
        self.assertEqual(snap["state"], "version")
        self.assertEqual(snap["versions"], ["4.9.0"])
        self.assertEqual(snap["source"], "rshim-ssh/crictl")
        self.assertTrue(record["rshimHostAccess"]["dpuReachedFromHost"])
        argv = self.snap_calls()
        self.assertIn("BatchMode=yes", argv)
        self.assertIn("sudo -n crictl", argv)
        for verb in ("crictl pull", "crictl run", "crictl stop", "crictl exec", "crictl rm"):
            self.assertNotIn(verb, argv)

        summary = self.run_check("--summary", CLUSTERMAX_DPU_SSH_DISABLE="")
        rolled = json.loads(summary["snap4Json"])
        self.assertEqual(rolled["state"], "version")
        self.assertEqual(rolled["observed"][0]["version"], "4.9.0")

    def test_reached_empty_and_unreachable_dpu_states(self) -> None:
        self.bluefield()
        self.ssh_prints(listing(ps=json.dumps({"containers": []})))
        snap = self.host_record(CLUSTERMAX_DPU_SSH_DISABLE="")["snap4"]
        self.assertEqual(snap["state"], "not_installed")
        self.assertEqual(snap["versions"], [])

        self.stub("ssh", 'echo "Permission denied (publickey)." >&2\nexit 255')
        unreachable = self.host_record(CLUSTERMAX_DPU_SSH_DISABLE="")["snap4"]
        self.assertEqual(unreachable["state"], "unknown")
        self.assertIn("attest", unreachable["reason"])

    def test_cases_that_never_dial_dpu(self) -> None:
        cases = [
            ("disabled_ssh", lambda: self.bluefield(), {}, "unknown"),
            ("nic_mode", lambda: self.bluefield(NIC_MODE_MLXCONFIG), {"CLUSTERMAX_DPU_SSH_DISABLE": ""}, "not_running"),
            ("no_bluefield", lambda: self.stub_output("lspci", NO_BLUEFIELD_LSPCI), {"CLUSTERMAX_DPU_SSH_DISABLE": ""}, "not_applicable"),
        ]
        for label, setup, env, expected in cases:
            with self.subTest(case=label):
                (self.calls / "ssh.calls").unlink(missing_ok=True)
                setup()
                self.ssh_prints(listing())
                snap = self.host_record(**env)["snap4"]
                self.assertEqual(snap["state"], expected)
                self.assertEqual(self.snap_calls(), "")

    def test_on_dpu_read_runs_locally(self) -> None:
        self.stub_output("lspci", BLUEFIELD3_LSPCI)
        self.stub_output("mlxconfig", DPU_MODE_MLXCONFIG)
        payload = self.tmp / "virtnet-version.json"
        payload.write_text(VIRTNET_VERSION_JSON)
        self.stub("virtnet", f'case "$1" in version) /bin/cat "{payload}" ;; *) exit 1 ;; esac')
        for tool in ("sh", "grep"):
            os.symlink(shutil.which(tool), self.bin / tool)
        (self.tmp / "ps.json").write_text(RUNNING_PS)
        (self.tmp / "images.json").write_text(IMAGES)
        self.stub(
            "crictl",
            f'case "$1" in ps) /bin/cat "{self.tmp}/ps.json" ;; images) /bin/cat "{self.tmp}/images.json" ;; esac',
        )
        self.ssh_prints(listing())

        snap = self.host_record(CLUSTERMAX_DPU_SSH_DISABLE="")["snap4"]
        self.assertEqual(snap["versions"], ["4.9.0"])
        self.assertEqual(snap["source"], "local/crictl")
        self.assertEqual(self.snap_calls(), "")


class Snap4SummaryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.check = load_check_module()

    def record(self, host: str, state: str, versions=(), source="rshim-ssh/crictl", reason="r") -> dict:
        return {
            "host": host, "state": "version",
            "snap4": {"state": state, "versions": list(versions), "source": source, "reason": reason},
        }

    def test_rollup_preserves_readings_nic_precedence_and_coverage_gap(self) -> None:
        summary = self.check.summarize_snap4([
            self.record("a", "version", ["4.9.1"]),
            self.record("b", "version", ["4.7.0"]),
            self.record("c", "unknown", reason="DPU not reached"),
        ])
        self.assertEqual(summary["state"], "unknown")
        self.assertEqual([e["version"] for e in summary["observed"]], ["4.7.0", "4.9.1"])
        self.assertEqual(summary["hostsChecked"], 3)

        nic_peer = self.check.summarize_snap4([
            self.record("a", "version", ["4.9.1"]),
            self.record("b", "not_running"),
        ])
        self.assertEqual(nic_peer["state"], "not_running")

        gapped = self.check.apply_coverage_gap(
            {"snap4": {"state": "not_installed", "reason": "", "observed": []}},
            ["node-7: srun failed"],
        )
        self.assertEqual(gapped["snap4"]["state"], "incomplete")


SNAP4_BLOCK = {
    "kind": "releaseLines",
    "lines": {"4.5": {"fixed": "4.5.5"}, "4.9": {"fixed": "4.9.1"}},
    "advisory": "https://nvidia.custhelp.com/app/answers/detail/a_id/5744",
    "cves": ["CVE-2025-33215", "CVE-2025-33216"],
    "source": {"aId": 5744, "feed": "nvidia-csaf"},
}


class Snap4VerdictTests(unittest.TestCase):
    def setUp(self) -> None:
        table = json.loads(minimums.minimums_path().read_text())
        table["components"]["snap4Container"] = SNAP4_BLOCK
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        self.table_path = Path(holder.name) / "minimums.json"
        self.table_path.write_text(json.dumps(table))
        previous = os.environ.get(minimums.MINIMUMS_ENV)
        os.environ[minimums.MINIMUMS_ENV] = str(self.table_path)
        minimums._CACHE = None

        def restore() -> None:
            if previous is None:
                os.environ.pop(minimums.MINIMUMS_ENV, None)
            else:
                os.environ[minimums.MINIMUMS_ENV] = previous
            minimums._CACHE = None

        self.addCleanup(restore)

    def grade(self, version: str) -> tuple[str, str]:
        verdict, _ = security.snap4_verdict(version)
        return verdict.status, verdict.minimum

    def result(self, state: str, *observed: tuple[str, str], reason: str = "") -> dict:
        return security.snap4_container_result({
            "state": state,
            "reason": reason,
            "observed": [{"version": v, "host": h, "source": "rshim-ssh/crictl"} for v, h in observed],
        })

    def test_manifest_is_running_version_only_after_empty_list(self) -> None:
        check = load_check_module()
        host = {"scanComplete": True, "bluefield3Present": True, "mode": "dpu", "host": "dpu-1"}

        def grade(**read: object) -> tuple[dict, dict]:
            payload = {
                "via": "rshim-ssh", "attempted": True, "reached": True,
                "running": [], "runningWithoutVersion": False, "error": None, **read,
            }
            snap = check.decide_snap4(host, payload)
            return snap, security.snap4_container_result(check.summarize_snap4([{**host, "snap4": snap}]))

        snap, result = grade(listed=False, configured=["4.9.1"], error="crictl ps did not answer, even under sudo -n")
        self.assertEqual(snap["state"], "unknown")
        self.assertNotEqual(result["status"], "pass")

        snap, result = grade(listed=True, configured=["4.9.1"], runningWithoutVersion=True)
        self.assertEqual(snap["state"], "unknown")
        self.assertEqual(snap["versions"], [])
        self.assertNotEqual(result["status"], "pass")

        _, result = grade(listed=False, configured=["4.9.0"], error="crictl is not installed on the DPU")
        self.assertEqual(result["status"], "fail")
        self.assertEqual(result["version"], "4.9.0")

        snap, result = grade(listed=True, configured=["4.9.1"])
        self.assertEqual(snap["state"], "version")
        self.assertEqual(snap["versions"], ["4.9.1"])
        self.assertEqual(result["status"], "pass")

    def test_per_train_minimum_grading(self) -> None:
        cases = [
            ("4.9.0", ("fail", "4.9.1")),
            ("4.9.1", ("pass", "4.9.1")),
            ("4.5.4", ("fail", "4.5.5")),
            ("4.5.5", ("pass", "4.5.5")),
            ("4.7.2", ("fail", "4.9.1")),
            ("4.3.0", ("fail", "4.5.5")),
            ("4.12.0", ("pass", "4.9.1")),
        ]
        for version, expected in cases:
            with self.subTest(version=version):
                self.assertEqual(self.grade(version), expected)

    def test_rollup_verdicts(self) -> None:
        worst = self.result("version", ("4.12.0", "a"), ("4.9.0", "b"), ("4.5.5", "c"))
        self.assertEqual((worst["status"], worst["version"], worst["minimum"], worst["host"]), ("fail", "4.9.0", "4.9.1", "b"))

        fail_unread = self.result("unknown", ("4.7.0", "a"), reason="DPU not reached")
        self.assertEqual(fail_unread["status"], "fail")
        self.assertIn("Not every DPU was read", fail_unread["detail"])

        pass_unread = self.result("unknown", ("4.9.1", "a"), reason="DPU not reached")
        self.assertEqual(pass_unread["status"], "unknown")
        self.assertIn("not every DPU was read", pass_unread["detail"])

        self.assertEqual(self.result("not_running", ("4.9.1", "a"))["status"], "pass")
        for state in ("not_applicable", "not_installed", "not_running"):
            with self.subTest(state=state):
                self.assertEqual(self.result(state)["status"], "not_applicable")

        unread = self.result("unknown", reason="the DPU did not answer")
        self.assertEqual(unread["status"], "unknown")
        self.assertIn("did not answer", unread["detail"])
        self.assertEqual(security.snap4_container_result(None)["status"], "unknown")

    def test_missing_table_entry_is_unknown_and_absence_remains_not_applicable(self) -> None:
        table = json.loads(self.table_path.read_text())
        table["components"].pop("snap4Container", None)
        self.table_path.write_text(json.dumps(table))
        minimums._CACHE = None
        read = security.snap4_container_result(
            {"state": "version", "observed": [{"version": "4.9.1", "host": "a", "source": "x"}]}
        )
        self.assertEqual(read["status"], "unknown")
        absent = security.snap4_container_result({"state": "not_applicable", "observed": []})
        self.assertEqual(absent["status"], "not_applicable")
