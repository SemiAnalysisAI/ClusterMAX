"""Behavior tests for the BlueField VIRTIO-Net check."""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

AUDIT_SCRIPTS = Path(__file__).resolve().parents[2] / "cmax" / "scripts" / "1-audit"
CHECK = AUDIT_SCRIPTS / "checks" / "fabric" / "virtio-net-check.py"

BLUEFIELD3_LSPCI = (
    "0000:46:00.0 Ethernet controller [0200]: Mellanox Technologies MT43244 "
    "BlueField-3 integrated ConnectX-7 network controller [15b3:a2dc] (rev 01)\n"
    "0000:46:00.1 Ethernet controller [0200]: Mellanox Technologies MT43244 "
    "BlueField-3 integrated ConnectX-7 network controller [15b3:a2dc] (rev 01)\n"
    "0000:00:04.0 SCSI storage controller [0100]: Red Hat, Inc. Virtio block "
    "device [1af4:1001]\n"
)
NO_BLUEFIELD_LSPCI = (
    "0000:17:00.0 Infiniband controller [0207]: Mellanox Technologies MT2910 "
    "Family [ConnectX-7] [15b3:1021]\n"
    "0000:00:04.0 SCSI storage controller [0100]: Red Hat, Inc. Virtio block "
    "device [1af4:1001]\n"
)
DPU_MODE_MLXCONFIG = """
Device #1:
----------
Configurations:                              Current
         INTERNAL_CPU_MODEL                  EMBEDDED_CPU(1)
         INTERNAL_CPU_OFFLOAD_ENGINE         ENABLED(0)
         INTERNAL_CPU_RSHIM                  ENABLED(0)
"""
NIC_MODE_MLXCONFIG = """
Configurations:                              Current
         INTERNAL_CPU_MODEL                  EMBEDDED_CPU(1)
         INTERNAL_CPU_OFFLOAD_ENGINE         DISABLED(1)
         INTERNAL_CPU_RSHIM                  ENABLED(0)
"""
ZERO_TRUST_MLXCONFIG = """
Configurations:                              Current
         INTERNAL_CPU_MODEL                  EMBEDDED_CPU(1)
         INTERNAL_CPU_OFFLOAD_ENGINE         ENABLED(0)
         INTERNAL_CPU_RSHIM                  DISABLED(1)
"""
VIRTNET_VERSION_JSON = (
    '[\n  { "Original Controller": "v24.10.17" },\n'
    '  { "Destination Controller": "v24.10.19" }\n]\n'
)


def load_check_module():
    # Return a fresh module so cache mutations do not leak between tests.
    spec = importlib.util.spec_from_file_location("virtio_net_check", CHECK)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class CheckHarness(unittest.TestCase):
    def setUp(self) -> None:
        holder = tempfile.TemporaryDirectory(prefix="virtio-net-check-")
        self.addCleanup(holder.cleanup)
        self.tmp = Path(holder.name)
        self.bin = self.tmp / "bin"
        self.bin.mkdir()
        self.root = self.tmp / "root"
        (self.root / "dev").mkdir(parents=True)
        (self.root / "sys" / "class" / "net").mkdir(parents=True)
        self.calls = self.tmp / "calls"
        self.calls.mkdir()

    def stub(self, name: str, body: str) -> None:
        path = self.bin / name
        path.write_text(
            "#!/bin/bash\n"
            f'printf "%s\\n" "$*" >> "{self.calls}/{name}.calls"\n' + body + "\n"
        )
        path.chmod(0o755)

    def stub_output(self, name: str, stdout: str, *, returncode: int = 0) -> None:
        data = self.tmp / f"{name}.stdout"
        data.write_text(stdout)
        self.stub(name, f'/bin/cat "{data}"\nexit {returncode}')

    def stub_missing(self, name: str) -> None:
        target = self.bin / name
        if target.exists():
            target.unlink()

    def stub_root_only(self, name: str, stdout: str) -> None:
        data = self.tmp / f"{name}.stdout"
        data.write_text(stdout)
        self.stub(
            name,
            'if [ -n "$STUB_SUDO" ]; then\n'
            f'  /bin/cat "{data}"\n'
            "  exit 0\n"
            "fi\n"
            'echo "-E- Failed to open the device" >&2\n'
            "exit 1",
        )

    def stub_sudo(self) -> None:
        self.stub(
            "sudo",
            'while [ "$1" = "-n" ]; do shift; done\nexport STUB_SUDO=1\nexec "$@"',
        )

    def stub_sudo_denied(self) -> None:
        self.stub("sudo", 'echo "sudo: a password is required" >&2\nexit 1')

    def calls_for(self, name: str) -> list[str]:
        path = self.calls / f"{name}.calls"
        return path.read_text().splitlines() if path.exists() else []

    def run_check(self, *args: str, **env_overrides: str) -> dict:
        env = {
            **os.environ,
            "PATH": str(self.bin),
            "CLUSTERMAX_AUDIT_ROOT": str(self.root),
            "CLUSTERMAX_HARNESS": "standalone",
            "CLUSTERMAX_AUDIT_HARNESS": "standalone",
            "CLUSTERMAX_DPU_SSH_DISABLE": "1",
            **env_overrides,
        }
        result = subprocess.run(
            [sys.executable, str(CHECK), *args],
            capture_output=True,
            text=True,
            env=env,
            timeout=60,
        )
        self.assertEqual(result.returncode, 0, f"check failed: {result.stderr}")
        return json.loads(result.stdout)

    def host_record(self, **env_overrides: str) -> dict:
        return self.run_check("--collect-host", **env_overrides)


class VersionCollectionTests(CheckHarness):
    def test_virtnet_version_json_yields_original_controller(self) -> None:
        self.stub_output("lspci", BLUEFIELD3_LSPCI)
        self.stub_output("mlxconfig", DPU_MODE_MLXCONFIG)
        payload = self.tmp / "virtnet-version.json"
        payload.write_text(VIRTNET_VERSION_JSON)
        self.stub("virtnet", f'case "$1" in version) /bin/cat "{payload}" ;; *) exit 1 ;; esac')

        record = self.host_record()
        self.assertEqual(record["version"], "24.10.17")
        self.assertEqual(record["versionSource"], "virtnet-version")
        self.assertEqual(record["state"], "version")

        summary = self.run_check("--summary")
        self.assertEqual(summary["virtioNet"], "24.10.17")

    def test_virtnet_dash_v_is_never_graded(self) -> None:
        self.stub_output("lspci", BLUEFIELD3_LSPCI)
        self.stub_output("mlxconfig", DPU_MODE_MLXCONFIG)
        self.stub(
            "virtnet",
            'case "$1" in\n'
            '  -v) echo "Nvidia virtio-net-controller command line interface v24.10.50" ;;\n'
            "  *) exit 1 ;;\n"
            "esac",
        )

        record = self.host_record()
        self.assertIsNone(record["version"])
        self.assertIsNone(record["versionSource"])
        self.assertEqual(record["state"], "unknown")
        self.assertEqual(record["cliVersion"], "24.10.50")
        self.assertIn("24.10.50", record["reason"])
        self.assertIn("not graded", record["reason"])

        summary = self.run_check("--summary")
        self.assertEqual(summary["virtioNet"], "unknown")
        self.assertEqual(summary["state"], "unknown")


class ReleaseLineTests(CheckHarness):
    def bluefield_dpu(self, version_json: str, *, list_json: str | None = "[]") -> None:
        self.stub_output("lspci", BLUEFIELD3_LSPCI)
        self.stub_output("mlxconfig", DPU_MODE_MLXCONFIG)
        list_case = f"  list) echo '{list_json}' ;;\n" if list_json is not None else ""
        self.stub(
            "virtnet",
            f'case "$1" in\n  version) echo \'{version_json}\' ;;\n{list_case}  *) exit 1 ;;\nesac',
        )

    def test_bundle_identity_line_parsing(self) -> None:
        cases = [
            ("missing", '[{"Original Controller": "v25.10.4"}]', "exit 1", "25.10.4", None, False),
            (
                "lts24",
                '[{"Original Controller": "v24.10.17"}]',
                'echo "DOCA_2.9.3_BSP_4.9.3_LTS24_Ubuntu_22.04-1.24-10.prod"',
                "24.10.17",
                "LTS24",
                True,
            ),
            (
                "lowercase_ga",
                '[{"Original Controller": "v25.10.4"}]',
                'echo "DOCA_2.9.3_BSP_4.9.3_Ubuntu_22.04-ga-1.x86_64.prod"',
                "25.10.4",
                None,
                False,
            ),
            (
                "conflicting",
                '[{"Original Controller": "v25.10.4"}]',
                'echo "DOCA_2.9.3_LTS24_upgraded_from_LTS23_Ubuntu_22.04"',
                "25.10.4",
                None,
                False,
            ),
        ]
        for label, version_json, cat_body, expected_version, expected_line, check_release in cases:
            with self.subTest(case=label):
                (self.calls / "cat.calls").unlink(missing_ok=True)
                self.bluefield_dpu(version_json)
                self.stub("cat", cat_body)
                record = self.host_record()
                self.assertEqual(record["version"], expected_version)
                self.assertEqual(record["line"], expected_line)
                if check_release:
                    self.assertIn("/etc/mlnx-release", " ".join(self.calls_for("cat")))

    def test_line_from_virtnet_label_short_circuits_bundle_read(self) -> None:
        self.bluefield_dpu('[{"Original Controller": "v25.10.6", "Channel": "GA"}]', list_json=None)
        self.stub("cat", 'echo "should not be needed"')

        record = self.host_record()
        self.assertEqual(record["line"], "GA")
        self.assertEqual(self.calls_for("cat"), [])


class ScopeStateTests(CheckHarness):
    def sysfs_device(self, slot: str, vendor: str, device: str, pci_class: str) -> Path:
        path = self.root / "sys" / "bus" / "pci" / "devices" / slot
        path.mkdir(parents=True)
        (path / "vendor").write_text(f"0x{vendor}\n")
        (path / "device").write_text(f"0x{device}\n")
        (path / "class").write_text(f"0x{pci_class}\n")
        return path

    def test_bluefield3_without_virtnet_is_informed_unknown(self) -> None:
        self.stub_output("lspci", BLUEFIELD3_LSPCI)
        self.stub_output("mlxconfig", DPU_MODE_MLXCONFIG)
        record = self.host_record()
        self.assertEqual(record["state"], "unknown")
        self.assertTrue(record["bluefield3Present"])
        self.assertEqual(record["mode"], "dpu")
        self.assertIsNone(record["version"])
        self.assertIn("DPU ARM side", record["reason"])
        self.assertIn("attest", record["reason"])

    def test_nic_mode_is_not_running(self) -> None:
        self.stub_output("lspci", BLUEFIELD3_LSPCI)
        self.stub_output("mlxconfig", NIC_MODE_MLXCONFIG)
        record = self.host_record()
        self.assertEqual(record["state"], "not_running")
        self.assertEqual(record["mode"], "nic")
        self.assertTrue(record["bluefield3Present"])
        self.assertIn("firmware stays installed", record["reason"])

    def test_no_bluefield_with_completed_scan_is_not_applicable(self) -> None:
        self.stub_output("lspci", NO_BLUEFIELD_LSPCI)
        record = self.host_record()
        self.assertEqual(record["state"], "not_applicable")
        self.assertFalse(record["bluefield3Present"])
        self.assertEqual(record["bluefieldDevices"], [])
        self.assertEqual(record["virtioPciDevices"], 1)

    def test_sysfs_fallback_when_lspci_missing(self) -> None:
        # Containerized slurmd images often lack pciutils but mount host sysfs.
        self.stub_missing("lspci")
        self.stub_missing("mlxconfig")
        self.sysfs_device("0000:17:00.0", "15b3", "1021", "020700")
        self.sysfs_device("0000:00:04.0", "1af4", "1001", "010000")

        absent = self.host_record()
        self.assertTrue(absent["scanComplete"])
        self.assertEqual(absent["pciSource"], "sysfs")
        self.assertFalse(absent["bluefield3Present"])
        self.assertEqual(absent["virtioPciDevices"], 1)
        self.assertEqual(absent["state"], "not_applicable")

        # Unreadable sysfs entry keeps fallback incomplete when no BF-3 is seen.
        broken_dir = self.root / "sys" / "bus" / "pci" / "devices" / "0000:18:00.0"
        broken_dir.mkdir(parents=True)
        broken = self.host_record()
        self.assertFalse(broken["scanComplete"])
        self.assertIsNone(broken["bluefield3Present"])
        self.assertIn("sysfs could not read 1", broken["scanError"])
        self.assertEqual(broken["state"], "incomplete")
        broken_dir.rmdir()

        self.sysfs_device("0000:9a:00.0", "15b3", "a2dc", "020000")
        present = self.host_record()
        self.assertTrue(present["scanComplete"])
        self.assertEqual(present["pciSource"], "sysfs")
        self.assertTrue(present["bluefield3Present"])
        self.assertEqual(present["bluefieldDevices"][0]["slot"], "0000:9a:00.0")
        self.assertEqual(present["state"], "incomplete")

        # lspci wins over sysfs when available.
        self.stub_output("lspci", NO_BLUEFIELD_LSPCI)
        lspci_wins = self.host_record()
        self.assertEqual(lspci_wins["pciSource"], "lspci")
        self.assertFalse(lspci_wins["bluefield3Present"])

    def test_incomplete_pci_scans(self) -> None:
        self.stub_missing("lspci")
        for label, setup, expected_err in (
            ("missing_lspci", lambda: None, None),
            ("failed_partial", lambda: self.stub_output("lspci", NO_BLUEFIELD_LSPCI, returncode=1), None),
            ("empty_without_sysfs", lambda: self.stub_output("lspci", ""), "no PCI device"),
        ):
            with self.subTest(case=label):
                setup()
                record = self.host_record()
                self.assertEqual(record["state"], "incomplete")
                self.assertFalse(record["scanComplete"])
                self.assertIsNone(record["bluefield3Present"])
                if expected_err:
                    self.assertIn(expected_err, record["scanError"])

        bus = self.root / "sys" / "bus" / "pci" / "devices"
        bus.mkdir(parents=True)

        # Failed lspci stays incomplete even beside an empty sysfs bus.
        self.stub_output("lspci", "", returncode=1)
        failed = self.host_record()
        self.assertFalse(failed["scanComplete"])
        self.assertEqual(failed["state"], "incomplete")

        # Corroborated empty bus is not_applicable.
        self.stub_output("lspci", "")
        empty = self.host_record()
        self.assertTrue(empty["scanComplete"])
        self.assertIsNone(empty["scanError"])
        self.assertFalse(empty["bluefield3Present"])
        self.assertEqual(empty["state"], "not_applicable")

        # Populated sysfs bus refutes an empty lspci listing.
        (bus / "0000:03:00.0").mkdir()
        mismatch = self.host_record()
        self.assertFalse(mismatch["scanComplete"])
        self.assertEqual(mismatch["state"], "incomplete")

    @unittest.skipIf(os.geteuid() == 0, "root can list any directory")
    def test_unreadable_sysfs_bus_does_not_corroborate(self) -> None:
        self.stub_output("lspci", "")
        bus = self.root / "sys" / "bus" / "pci" / "devices"
        bus.mkdir(parents=True)
        bus.chmod(0o000)
        self.addCleanup(bus.chmod, 0o755)
        record = self.host_record()
        self.assertFalse(record["scanComplete"])
        self.assertEqual(record["state"], "incomplete")

    def test_bluefield_in_partial_lspci_counts_as_present(self) -> None:
        self.stub_output("lspci", BLUEFIELD3_LSPCI, returncode=1)
        self.stub_output("mlxconfig", DPU_MODE_MLXCONFIG)
        record = self.host_record()
        self.assertTrue(record["scanComplete"])
        self.assertTrue(record["bluefield3Present"])
        self.assertEqual(record["state"], "unknown")

    def test_mlxconfig_errors_and_absence_are_incomplete(self) -> None:
        self.stub_output("lspci", BLUEFIELD3_LSPCI)

        self.stub_missing("mlxconfig")
        missing = self.host_record()
        self.assertEqual(missing["state"], "incomplete")
        self.assertIn("mlxconfig", missing["reason"])

        # Working sudo does not blame sudo when mlxconfig is absent.
        self.stub_sudo()
        missing_with_sudo = self.host_record()
        self.assertEqual(missing_with_sudo["state"], "incomplete")
        self.assertIn("mlxconfig is not installed", missing_with_sudo["reason"])
        self.assertIn("install NVIDIA MFT", missing_with_sudo["reason"])
        self.assertNotIn("sudo", missing_with_sudo["reason"])

        self.stub("mlxconfig", 'echo "-E- You must be root to run this tool" >&2\nexit 1')
        self.stub("mst", 'echo "-E- Root permissions required" >&2\nexit 1')
        self.stub_sudo_denied()
        denied = self.host_record()
        self.assertEqual(denied["state"], "incomplete")
        self.assertTrue(denied["bluefield3Present"])
        self.assertEqual(denied["mode"], "unknown")
        self.assertIn("root", denied["reason"])
        self.assertIn("mlxconfig", denied["modeError"])


class EscalationPathTests(unittest.TestCase):
    def test_privileged_prefix_cases(self) -> None:
        check = load_check_module()
        cases = [
            (0, "/usr/bin/sudo", [], check.ESCALATION_ROOT),
            (1000, "/usr/bin/sudo", ["/usr/bin/sudo", "-n"], check.ESCALATION_SUDO),
            (1000, None, [], check.ESCALATION_UNAVAILABLE),
        ]
        for euid, sudo, expected_prefix, expected_label in cases:
            with self.subTest(euid=euid, sudo=sudo):
                prefix, label = check.privileged_prefix(which=lambda _n: sudo, euid=lambda: euid)
                self.assertEqual((prefix, label), (expected_prefix, expected_label))


@unittest.skipIf(os.geteuid() == 0, "a root caller holds the rights and never escalates")
class PrivilegedModeReadTests(CheckHarness):
    def test_tenant_mode_read_escalates_and_proves_rshim(self) -> None:
        self.stub_output("lspci", BLUEFIELD3_LSPCI)
        self.stub_root_only("mlxconfig", NIC_MODE_MLXCONFIG)
        self.stub_sudo()

        record = self.host_record()
        self.assertEqual(record["mode"], "nic")
        self.assertEqual(record["state"], "not_running")
        self.assertIsNone(record["modeError"])
        self.assertEqual(record["modeSource"], "sudo mlxconfig")
        self.assertEqual(record["modeEscalation"], "sudo -n")
        self.assertEqual(len(self.calls_for("mlxconfig")), 2)
        sudo_argv = self.calls_for("sudo")[0]
        self.assertTrue(sudo_argv.startswith("-n "))
        self.assertIn("mlxconfig", sudo_argv)

        rshim = json.loads(self.run_check("--summary")["dpuIsolationJson"])["rshimHostAccess"]
        self.assertEqual(rshim["internalCpuRshim"], "0")
        self.assertIs(rshim["rshimRestricted"], False)

    def test_working_unprivileged_read_never_calls_sudo(self) -> None:
        self.stub_output("lspci", BLUEFIELD3_LSPCI)
        self.stub_output("mlxconfig", DPU_MODE_MLXCONFIG)
        self.stub_sudo()
        record = self.host_record()
        self.assertEqual(record["mode"], "dpu")
        self.assertEqual(record["modeSource"], "mlxconfig")
        self.assertEqual(self.calls_for("sudo"), [])

    def test_escalated_read_reaches_isolation_evidence(self) -> None:
        self.stub_output("lspci", BLUEFIELD3_LSPCI)
        self.stub_root_only("mlxconfig", ZERO_TRUST_MLXCONFIG)
        self.stub_sudo()
        evidence = json.loads(self.run_check("--summary")["dpuIsolationJson"])
        self.assertEqual(evidence["rshimHostAccess"]["internalCpuRshim"], "1")
        self.assertTrue(evidence["rshimHostAccess"]["rshimRestricted"])
        self.assertIsNone(evidence["modeError"])

    def test_denied_sudo_and_failed_open_do_not_load_mst(self) -> None:
        self.stub_output("lspci", BLUEFIELD3_LSPCI)
        self.stub_root_only("mlxconfig", NIC_MODE_MLXCONFIG)
        self.stub("mst", "exit 1")
        self.stub_sudo_denied()
        denied = self.host_record()
        self.assertEqual(denied["state"], "incomplete")
        self.assertEqual(denied["mode"], "unknown")
        self.assertEqual(denied["modeEscalation"], "sudo -n")
        self.assertTrue(self.calls_for("sudo"))
        self.assertIn("sudo -n retry did not answer", denied["reason"])

        (self.calls / "sudo.calls").unlink(missing_ok=True)
        (self.calls / "mst.calls").unlink(missing_ok=True)
        self.stub("mlxconfig", 'echo "-E- Failed to open the device" >&2\nexit 1')
        self.stub("mst", "exit 0")
        self.stub_sudo()
        failed = self.host_record()
        self.assertEqual(failed["state"], "incomplete")
        self.assertFalse(self.calls_for("mst"))
        self.assertFalse(any(call.startswith("-n mst") for call in self.calls_for("sudo")))


class NamedModeQueryTests(CheckHarness):
    """Named-parameter mlxconfig query avoids slow full-card dumps."""

    def test_mode_read_queries_named_parameters(self) -> None:
        self.stub_output("lspci", BLUEFIELD3_LSPCI)
        self.stub_output("mlxconfig", NIC_MODE_MLXCONFIG)
        record = self.host_record()
        self.assertEqual(record["mode"], "nic")
        calls = self.calls_for("mlxconfig")
        self.assertEqual(len(calls), 1)
        self.assertTrue(
            calls[0].endswith("q INTERNAL_CPU_MODEL INTERNAL_CPU_OFFLOAD_ENGINE INTERNAL_CPU_RSHIM"),
            calls[0],
        )

    def test_unsupported_named_parameter_falls_back_to_full_dump(self) -> None:
        self.stub_output("lspci", BLUEFIELD3_LSPCI)
        data = self.tmp / "full.stdout"
        data.write_text(NIC_MODE_MLXCONFIG)
        self.stub_sudo()
        for label, err_line in (
            ("unknown_param", "echo '-E- Unknown Parameter: INTERNAL_CPU_RSHIM'"),
            ("unsupported_param", 'echo "-E- The Device doesn\'t support INTERNAL_CPU_RSHIM parameter"'),
        ):
            with self.subTest(case=label):
                (self.calls / "mlxconfig.calls").unlink(missing_ok=True)
                (self.calls / "sudo.calls").unlink(missing_ok=True)
                self.stub(
                    "mlxconfig",
                    f'if [ "${{@: -1}}" = "q" ]; then /bin/cat "{data}"; exit 0; fi\n'
                    "echo 'Configurations:   Default   Current   Next Boot'\n"
                    f"{err_line}\nexit 3",
                )
                record = self.host_record()
                self.assertEqual(record["mode"], "nic")
                self.assertEqual(record["modeSource"], "mlxconfig")
                calls = self.calls_for("mlxconfig")
                self.assertEqual(len(calls), 2)
                self.assertTrue(calls[1].endswith(" q"), calls[1])
                self.assertEqual(self.calls_for("sudo"), [])

    def test_full_dump_never_runs_after_failed_open(self) -> None:
        self.stub_output("lspci", BLUEFIELD3_LSPCI)
        self.stub("mlxconfig", 'echo "-E- Failed to open the device" >&2\nexit 1')
        self.stub_sudo_denied()
        record = self.host_record()
        self.assertEqual(record["state"], "incomplete")
        calls = self.calls_for("mlxconfig")
        self.assertEqual(len(calls), 1)
        self.assertFalse(calls[0].endswith(" q"))


class RshimEvidenceTests(CheckHarness):
    def test_rshim_reachability_and_zero_trust_evidence(self) -> None:
        self.stub_output("lspci", BLUEFIELD3_LSPCI)
        self.stub_output("mlxconfig", DPU_MODE_MLXCONFIG)
        (self.root / "dev" / "rshim0").touch()
        (self.root / "sys" / "class" / "net" / "tmfifo_net0").mkdir()

        record = self.host_record()
        rshim = record["rshimHostAccess"]
        self.assertTrue(rshim["rshimDeviceNode"])
        self.assertTrue(rshim["tmfifoNet0"])
        self.assertEqual(rshim["internalCpuRshim"], "0")
        self.assertFalse(rshim["rshimRestricted"])
        self.assertNotIn("grade", record)
        self.assertNotIn("status", record)

        (self.root / "dev" / "rshim0").unlink()
        self.stub_output("mlxconfig", ZERO_TRUST_MLXCONFIG)
        zt = self.host_record()["rshimHostAccess"]
        self.assertEqual(zt["internalCpuRshim"], "1")
        self.assertTrue(zt["rshimRestricted"])
        self.assertFalse(zt["rshimDeviceNode"])

    def test_rshim_ssh_batch_mode_and_unreachable_fallback(self) -> None:
        self.stub_output("lspci", BLUEFIELD3_LSPCI)
        self.stub_output("mlxconfig", DPU_MODE_MLXCONFIG)
        (self.root / "sys" / "class" / "net" / "tmfifo_net0").mkdir()
        self.stub(
            "ssh",
            'for arg in "$@"; do\n'
            '  if [ "$arg" = version ]; then echo \'[{"Original Controller": "v23.10.20"}]\'; exit 0; fi\n'
            "done\nexit 1",
        )
        record = self.host_record(CLUSTERMAX_DPU_SSH_DISABLE="")
        self.assertEqual(record["version"], "23.10.20")
        self.assertEqual(record["versionSource"], "rshim-ssh/virtnet-version")
        self.assertTrue(record["rshimHostAccess"]["dpuReachedFromHost"])
        argv = self.calls_for("ssh")[0]
        self.assertIn("BatchMode=yes", argv)
        self.assertIn("192.168.100.2", argv)

        self.stub("ssh", 'echo "Permission denied (publickey)." >&2\nexit 255')
        denied = self.host_record(CLUSTERMAX_DPU_SSH_DISABLE="")
        self.assertEqual(denied["state"], "unknown")
        self.assertFalse(denied["rshimHostAccess"]["dpuReachedFromHost"])
        self.assertIn("did not answer", denied["reason"])


class SummaryAndCollectorTests(CheckHarness):
    def test_absent_bluefield_summary(self) -> None:
        self.stub_output("lspci", NO_BLUEFIELD_LSPCI)
        summary = self.run_check("--summary")
        self.assertEqual(summary["state"], "not_applicable")
        self.assertEqual(summary["virtioNet"], "not-installed")
        self.assertEqual(summary["virtioNetMode"], "absent")
        self.assertIsNone(summary["virtioNetLine"])

    def test_unresolved_dpu_summary_and_isolation_evidence(self) -> None:
        self.stub_output("lspci", BLUEFIELD3_LSPCI)
        self.stub_output("mlxconfig", DPU_MODE_MLXCONFIG)
        (self.root / "dev" / "rshim0").touch()
        summary = self.run_check("--summary")
        self.assertEqual(summary["state"], "unknown")
        self.assertEqual(summary["virtioNet"], "unknown")
        evidence = json.loads(summary["dpuIsolationJson"])
        self.assertTrue(evidence["scanComplete"])
        self.assertTrue(evidence["bluefield3Present"])
        self.assertTrue(evidence["rshimHostAccess"]["rshimDeviceNode"])
        self.assertFalse(evidence["rshimHostAccess"]["rshimRestricted"])
        self.assertEqual(evidence["rshimHostAccess"]["internalCpuRshim"], "0")

    def test_missing_scan_summary_is_incomplete(self) -> None:
        self.stub_missing("lspci")
        summary = self.run_check("--summary")
        self.assertEqual(summary["state"], "incomplete")
        self.assertEqual(summary["virtioNet"], "unknown")

    def test_read_version_and_line_pass_through(self) -> None:
        self.stub_output("lspci", BLUEFIELD3_LSPCI)
        self.stub_output("mlxconfig", DPU_MODE_MLXCONFIG)
        self.stub(
            "virtnet",
            'case "$1" in version) echo \'[{"Original Controller": "v24.10.17"}]\' ;; list) echo \'[]\' ;; *) exit 1 ;; esac',
        )
        self.stub("cat", 'echo "DOCA_2.9.3_BSP_4.9.3_LTS24_Ubuntu_22.04"')
        summary = self.run_check("--summary")
        self.assertEqual(summary["state"], "version")
        self.assertEqual(summary["virtioNet"], "24.10.17")
        self.assertEqual(summary["virtioNetLine"], "LTS24")

    def test_nic_mode_summary_and_full_payload(self) -> None:
        self.stub_output("lspci", BLUEFIELD3_LSPCI)
        self.stub_output("mlxconfig", NIC_MODE_MLXCONFIG)

        summary = self.run_check("--summary")
        self.assertEqual(summary["virtioNet"], "unknown")
        self.assertEqual(summary["virtioNetMode"], "nic")
        self.assertEqual(summary["state"], "not_running")

        payload = self.run_check()
        block = payload["virtio_net_bluefield"]
        self.assertEqual(block["summary"]["state"], "not_running")
        self.assertEqual(block["summary"]["mode"], "nic")
        self.assertEqual(len(block["hosts"]), 1)
        self.assertEqual(next(iter(block["hosts"].values()))["state"], "not_running")


class FanOutCoverageTests(CheckHarness):
    def slurm_env(self) -> dict[str, str]:
        return {
            "CLUSTERMAX_HARNESS": "slurm",
            "CLUSTERMAX_AUDIT_HARNESS": "slurm",
            "SLURM_JOB_ID": "",
        }

    def test_login_node_without_allocation_is_incomplete(self) -> None:
        self.stub_output("lspci", NO_BLUEFIELD_LSPCI)
        summary = self.run_check("--summary", **self.slurm_env())
        self.assertEqual(summary["state"], "incomplete")
        self.assertEqual(summary["virtioNet"], "unknown")
        self.assertNotEqual(summary["virtioNetMode"], "absent")
        self.assertIn("did not reach every host", summary["virtioNetReason"])
        evidence = json.loads(summary["dpuIsolationJson"])
        self.assertFalse(evidence["scanComplete"])
        self.assertIn("did not reach every host", evidence["scanError"])

    def test_failed_srun_does_not_clear_cluster_from_local_host(self) -> None:
        self.stub_output("lspci", NO_BLUEFIELD_LSPCI)
        self.stub("srun", 'echo "srun: error: Unable to allocate resources" >&2\nexit 1')
        summary = self.run_check(
            "--summary", **{**self.slurm_env(), "SLURM_JOB_ID": "4242", "SLURM_NNODES": "4"}
        )
        self.assertIn("--collect-host", " ".join(self.calls_for("srun")))
        self.assertEqual(summary["state"], "incomplete")
        self.assertEqual(summary["virtioNet"], "unknown")


class WorstObservedTests(CheckHarness):
    def host_record_dict(self, host: str, **fields: object) -> dict:
        record = {
            "host": host,
            "state": "unknown",
            "version": None,
            "versionSource": None,
            "line": None,
            "mode": "dpu",
            "scanComplete": True,
            "bluefield3Present": True,
            "reason": f"{host}: unresolved",
            "rshimHostAccess": {},
        }
        record.update(fields)
        return record

    def nic_unread(self, host: str = "node-b") -> dict:
        return self.host_record_dict(
            host,
            state="not_running",
            mode="nic",
            reason=(
                "BlueField-3 is in NIC mode (INTERNAL_CPU_OFFLOAD_ENGINE=1), so the "
                "virtio-net controller is not running and there is no exposure now. "
                "The firmware stays installed, so a change back to DPU mode would "
                "activate it unchanged."
            ),
        )

    def fan_out(self, *records: dict, nnodes: str = "2", lspci: str = BLUEFIELD3_LSPCI) -> dict:
        self.stub_output("lspci", lspci)
        if lspci == BLUEFIELD3_LSPCI:
            self.stub_output("mlxconfig", DPU_MODE_MLXCONFIG)
        payload = self.tmp / "srun.stdout"
        payload.write_text("\n".join(json.dumps(r) for r in records) + "\n")
        self.stub("srun", f'/bin/cat "{payload}"')
        return self.run_check(
            "--summary",
            CLUSTERMAX_HARNESS="slurm",
            CLUSTERMAX_AUDIT_HARNESS="slurm",
            SLURM_JOB_ID="4242",
            SLURM_NNODES=nnodes,
        )

    def test_srun_fan_out_worst_observed_and_partial_host_count(self) -> None:
        summary = self.fan_out(
            self.host_record_dict(
                "node-a", state="version", version="24.10.17",
                versionSource="virtnet-version", line="LTS24",
            ),
            self.host_record_dict("node-b"),
        )
        self.assertEqual(summary["state"], "unknown")
        self.assertEqual(summary["virtioNet"], "unknown")
        self.assertEqual(summary["virtioNetWorstObserved"], "24.10.17")
        self.assertEqual(summary["virtioNetWorstObservedLine"], "LTS24")
        self.assertEqual(summary["virtioNetWorstObservedMode"], "dpu")
        self.assertEqual(summary["virtioNetWorstObservedHost"], "node-a")

        short_clean = self.fan_out(
            self.host_record_dict("node-a", state="not_applicable", bluefield3Present=False, mode="unknown"),
            nnodes="4",
            lspci=NO_BLUEFIELD_LSPCI,
        )
        self.assertEqual(short_clean["state"], "incomplete")
        self.assertEqual(short_clean["virtioNet"], "unknown")
        self.assertIn("1 of 4 host records", short_clean["virtioNetReason"])

        short_fail = self.fan_out(
            self.host_record_dict("node-a", state="version", version="24.10.17", line="LTS24"),
            nnodes="4",
        )
        self.assertEqual(short_fail["state"], "incomplete")
        self.assertEqual(short_fail["virtioNet"], "unknown")
        self.assertEqual(short_fail["virtioNetWorstObserved"], "24.10.17")
        self.assertEqual(short_fail["virtioNetWorstObservedLine"], "LTS24")

    def test_summarize_worst_observed_and_mixed_readings(self) -> None:
        check = load_check_module()

        def flat(*records: dict) -> dict:
            return check.collector_summary({"virtio_net_bluefield": {"summary": check.summarize(list(records))}})

        # Shared mode and line pick the lowest version.
        same = flat(
            self.host_record_dict("node-a", state="version", version="24.10.60", line="LTS24"),
            self.host_record_dict("node-b", state="version", version="24.10.17", line="LTS24"),
        )
        self.assertEqual(same["state"], "version")
        self.assertEqual(same["virtioNet"], "24.10.17")
        self.assertEqual(same["virtioNetWorstObserved"], "24.10.17")
        self.assertEqual(same["virtioNetWorstObservedMode"], "dpu")
        self.assertEqual(same["virtioNetWorstObservedHost"], "node-b")
        self.assertEqual([e["version"] for e in json.loads(same["virtioNetObservedJson"])], ["24.10.17", "24.10.60"])

        # Mixed modes, unlabelled readings, mixed schemes, and disagreeing lines preserve each reading.
        mixed_modes = flat(
            self.host_record_dict("node-a", state="not_running", version="24.10.17", mode="nic"),
            self.host_record_dict("node-b", state="version", version="24.10.50", mode="dpu"),
        )
        self.assertEqual(mixed_modes["virtioNetWorstObserved"], "")
        self.assertEqual(
            {e["version"]: e["mode"] for e in json.loads(mixed_modes["virtioNetObservedJson"])},
            {"24.10.17": "nic", "24.10.50": "dpu"},
        )

        unlabelled = flat(
            self.host_record_dict("node-a", state="version", version="23.10.30", mode="dpu"),
            self.host_record_dict("node-b", state="version", version="24.10.17", mode="dpu"),
        )
        self.assertEqual(unlabelled["virtioNetWorstObserved"], "")
        self.assertEqual(
            sorted(e["version"] for e in json.loads(unlabelled["virtioNetObservedJson"])),
            ["23.10.30", "24.10.17"],
        )

        schemes = flat(
            self.host_record_dict("node-a", state="version", version="1.8.0"),
            self.host_record_dict("node-b", state="version", version="24.10.17"),
        )
        self.assertEqual(schemes["virtioNetWorstObserved"], "")
        observed = json.loads(schemes["virtioNetObservedJson"])
        self.assertEqual(sorted(e["version"] for e in observed), ["1.8.0", "24.10.17"])
        self.assertEqual(sorted(e["scheme"] for e in observed), ["calendar", "legacy"])

        lines = flat(
            self.host_record_dict("node-a", state="version", version="25.10.4", line="GA"),
            self.host_record_dict("node-b", state="version", version="25.10.5", line="LTS25"),
        )
        self.assertEqual(lines["virtioNetWorstObserved"], "")
        self.assertEqual(len(json.loads(lines["virtioNetObservedJson"])), 2)

        # NIC-mode peer blocks a fleet-wide version summary while preserving the observed reading.
        for host_name, version in (("node-a", "24.10.50"), ("node-c", "24.10.17")):
            with self.subTest(version=version):
                nic_peer = flat(
                    self.host_record_dict(host_name, state="version", version=version, line="LTS24"),
                    self.nic_unread(),
                )
                self.assertEqual(nic_peer["state"], "not_running")
                self.assertEqual(nic_peer["virtioNet"], "unknown")
                self.assertIn("NIC mode", nic_peer["virtioNetReason"])
                self.assertIn("firmware stays installed", nic_peer["virtioNetReason"])
                self.assertEqual(nic_peer["virtioNetWorstObserved"], version)
                self.assertEqual(nic_peer["virtioNetWorstObservedLine"], "LTS24")
                self.assertEqual(nic_peer["virtioNetWorstObservedHost"], host_name)

        empty = flat(self.host_record_dict("node-a"), self.host_record_dict("node-b"))
        self.assertEqual(empty["virtioNetWorstObserved"], "")
        self.assertEqual(json.loads(empty["virtioNetObservedJson"]), [])


class CheckCacheTests(unittest.TestCase):
    def test_reuses_valid_cache_and_recollects_invalid_cache(self) -> None:
        check = load_check_module()
        payload = {
            "virtio_net_bluefield": {
                "hosts": {"gpu-a": {"state": "incomplete"}},
                "summary": {"state": "incomplete"},
            }
        }
        with tempfile.TemporaryDirectory() as tmp:
            cache = Path(tmp) / "virtio-net.json"
            env = {check.CHECK_CACHE_ENV: str(cache)}
            with mock.patch.object(check, "build_check_payload", return_value=payload) as build:
                first = check.load_or_build_payload(harness="k8s", env=env)
                second = check.load_or_build_payload(harness="k8s", env=env)
                self.assertEqual(first, payload)
                self.assertEqual(second, payload)
                build.assert_called_once_with(harness="k8s", env=env)

            cache.write_text("not json")
            with mock.patch.object(check, "build_check_payload", return_value=payload) as build:
                result = check.load_or_build_payload(harness="k8s", env=env)
                self.assertEqual(result, payload)
                self.assertEqual(json.loads(cache.read_text()), payload)
                build.assert_called_once_with(harness="k8s", env=env)


class KubernetesNamespaceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.check = load_check_module()

    def test_nvidia_branded_and_amd_operator_discovery(self) -> None:
        calls = []

        def nvidia_runner(command, **kwargs):
            calls.append(command)
            return subprocess.CompletedProcess(command, 0 if command[-1] == "nvidia" else 1, "", "")

        self.assertEqual(self.check.k8s_namespace(env={}, runner=nvidia_runner), "nvidia")
        self.assertIn(["kubectl", "get", "namespace", "nvidia"], calls)

        namespaces = {
            "items": [
                {"metadata": {"name": "default"}},
                {"metadata": {"name": "example-nvidia-gpu-operator"}},
            ]
        }

        def branded_runner(command, **kwargs):
            if command[1:3] == ["get", "namespace"]:
                return subprocess.CompletedProcess(command, 1, "", "")
            return subprocess.CompletedProcess(command, 0, json.dumps(namespaces), "")

        self.assertEqual(
            self.check.k8s_namespace(env={}, runner=branded_runner),
            "example-nvidia-gpu-operator",
        )

        def amd_runner(command, **kwargs):
            return subprocess.CompletedProcess(command, 0 if command[-1] == "kube-amd-gpu" else 1, "", "")

        self.assertEqual(self.check.k8s_namespace(env={}, runner=amd_runner), "kube-amd-gpu")
        names = ("amd-operator-metrics-exporter-abcde", "amd-operator-device-plugin-abcde")
        pods = {"items": [{"metadata": {"name": n}, "status": {"phase": "Running"}} for n in names]}
        listed = lambda command, **kwargs: subprocess.CompletedProcess(command, 0, json.dumps(pods), "")
        self.assertEqual(
            self.check.k8s_driver_pod("kube-amd-gpu", "gpu-worker", runner=listed),
            {"name": "amd-operator-device-plugin-abcde", "container": None, "hostRoot": False},
        )

    def test_privileged_device_plugin_collects_from_host_root(self) -> None:
        pods = {
            "items": [
                {
                    "metadata": {"name": "nvidia-device-plugin-daemonset-abcde"},
                    "status": {"phase": "Running"},
                    "spec": {
                        "volumes": [{"name": "host-root", "hostPath": {"path": "/"}}],
                        "containers": [
                            {
                                "name": "nvidia-device-plugin",
                                "securityContext": {"privileged": True},
                                "volumeMounts": [{"name": "host-root", "mountPath": "/host"}],
                            }
                        ],
                    },
                }
            ]
        }
        commands = []
        collector = "\n".join(["@@LSPCI_BEGIN@@", NO_BLUEFIELD_LSPCI, "@@LSPCI_END@@"])

        def runner(command, **kwargs):
            commands.append(command)
            out = json.dumps(pods) if command[1:3] == ["get", "pods"] else collector
            return subprocess.CompletedProcess(command, 0, out, "")

        record, error = self.check.run_k8s_node_check(
            "example-nvidia-gpu-operator", "gpu-1", runner=runner
        )
        self.assertIsNone(error)
        self.assertEqual(record["state"], "not_applicable")
        exec_command = commands[-1]
        self.assertIn("nvidia-device-plugin", exec_command)
        self.assertEqual(exec_command[-5:-2], ["chroot", "/host", "sh"])


class ReleaseLineDetectionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.check = load_check_module()

    def runner_for(self, outputs: dict[str, str]):
        def run(command, **kwargs):
            key = "list" if command[-1] == "list" else "release"
            return types.SimpleNamespace(returncode=0, stdout=outputs.get(key, ""), stderr="")

        return run

    def test_detect_line_single_and_ambiguous(self) -> None:
        for inputs, expected in (
            (["bundle LTS24 25.10.4"], "LTS24"),
            (["bundle GA 25.10.4"], "GA"),
            (["bundle LTS24 25.10.4", "channel GA"], None),
            (["LTS24 GA 25.10.4"], None),
            (["LTS23 and LTS24"], None),
        ):
            with self.subTest(inputs=inputs):
                self.assertEqual(self.check.detect_line(inputs), expected)

    def test_collect_line_fallbacks_and_contradictions(self) -> None:
        line, evidence = self.check.collect_line(
            ["virtnet"], ["Original Controller: 25.10.4 LTS24", "channel GA"],
            runner=self.runner_for({"list": "GA"}), timeout=5,
        )
        self.assertIsNone(line)
        self.assertIn("Original Controller: 25.10.4 LTS24", evidence)

        line, _ = self.check.collect_line(
            ["virtnet"], ["Original Controller: 25.10.4"],
            runner=self.runner_for({"list": "channel LTS24"}), timeout=5,
        )
        self.assertEqual(line, "LTS24")

        line, evidence = self.check.collect_line(
            ["virtnet"], ["Original Controller: 25.10.4"],
            runner=self.runner_for({"list": "LTS24 and GA channels", "release": "LTS24"}), timeout=5,
        )
        self.assertIsNone(line)
        self.assertEqual(len(evidence), 3)


class IsolationSelectionTests(unittest.TestCase):
    WORKLOAD = CHECK.parent.parent.parent

    def setUp(self) -> None:
        self.check = load_check_module()

    def record(
        self, host: str, *, scan: bool, present: bool | None, rshim: dict,
        state: str = "unknown", scan_error: str | None = None,
    ) -> dict:
        return {
            "host": host, "state": state, "version": None, "versionSource": None,
            "line": None, "mode": "dpu", "scanComplete": scan,
            "bluefield3Present": present, "scanError": scan_error, "modeError": None,
            "rshimHostAccess": rshim, "reason": f"{host}: {state}",
        }

    def proven(self, host: str = "node-a") -> dict:
        return self.record(host, scan=True, present=True, rshim={
            "rshimDeviceNode": True, "tmfifoNet0": False,
            "rshimRestricted": False, "internalCpuRshim": "0",
        })

    def hardened(self, host: str = "node-h") -> dict:
        return self.record(host, scan=True, present=True, rshim={
            "rshimDeviceNode": False, "tmfifoNet0": False,
            "rshimRestricted": True, "internalCpuRshim": "1",
        })

    def unreadable(self, host: str = "node-u") -> dict:
        return self.record(host, scan=True, present=True, rshim={
            "rshimDeviceNode": False, "tmfifoNet0": False,
            "rshimRestricted": None, "internalCpuRshim": "unknown",
        })

    def incomplete(self, host: str = "node-b") -> dict:
        return self.record(
            host, scan=False, present=None, rshim={},
            state="incomplete", scan_error="mlxconfig is not installed",
        )

    def grade(self, records: list[dict]) -> tuple[dict, dict]:
        summary = self.check.summarize(records)
        flat = self.check.collector_summary({"virtio_net_bluefield": {"summary": summary}})
        proc = subprocess.run(
            [
                sys.executable, str(self.WORKLOAD / "security_version_audit.py"),
                "--virtio-net", flat["virtioNet"],
                "--virtio-net-mode", flat["virtioNetMode"],
                "--virtio-net-state", flat["state"],
                "--dpu-isolation-json", flat["dpuIsolationJson"],
            ],
            capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(proc.returncode, 0, f"evaluator failed: {proc.stderr}")
        return json.loads(flat["dpuIsolationJson"]), json.loads(proc.stdout)["dpuHostIsolation"]

    def test_proven_and_scanless_isolation_selection(self) -> None:
        evidence, verdict = self.grade([self.proven(), self.incomplete()])
        self.assertEqual(verdict["status"], "fail")
        self.assertEqual(evidence["host"], "node-a")
        self.assertEqual(evidence["unassessedHosts"], ["node-b"])

        scanless_rshim = self.record(
            "node-n", scan=False, present=None, state="incomplete",
            scan_error="lspci not found",
            rshim={
                "rshimDeviceNode": True, "tmfifoNet0": False,
                "rshimRestricted": None, "internalCpuRshim": "unknown",
            },
        )
        evidence, verdict = self.grade([scanless_rshim, self.hardened()])
        self.assertEqual(verdict["status"], "fail")
        self.assertEqual(evidence["host"], "node-n")
        self.assertNotIn("node-n", evidence["unassessedHosts"])

        scanless_mlxconfig = self.record(
            "node-m", scan=False, present=None, state="incomplete",
            scan_error="lspci not found",
            rshim={
                "rshimDeviceNode": False, "tmfifoNet0": False,
                "rshimRestricted": False, "internalCpuRshim": "0",
            },
        )
        evidence, verdict = self.grade([scanless_mlxconfig, self.hardened()])
        self.assertNotEqual(verdict["status"], "fail")
        self.assertIn("node-m", evidence["unassessedHosts"])

    def test_hardened_and_incomplete_combinations(self) -> None:
        cases = [
            ("hardened+incomplete", [self.hardened(), self.incomplete()], "unknown"),
            ("hardened+unreadable", [self.hardened(), self.unreadable()], "unknown"),
            ("all_hardened", [self.hardened("node-h"), self.hardened("node-i")], "pass"),
            ("all_incomplete", [self.incomplete("node-b"), self.incomplete("node-c")], "unknown"),
        ]
        for label, records, expected in cases:
            with self.subTest(case=label):
                _, verdict = self.grade(records)
                self.assertEqual(verdict["status"], expected)


SEVERITY_MATRIX = Path(__file__).parent / "fixtures" / "virtio-net-severity-matrix.json"

# Keep explicit fleet inputs; the expected output is not recomputed by test logic.

_RSHIM = {
    "proven": {"rshimDeviceNode": True, "tmfifoNet0": False, "rshimRestricted": False,
               "internalCpuRshim": "0", "dpuReachedFromHost": None},
    "tmfifo": {"rshimDeviceNode": False, "tmfifoNet0": True, "rshimRestricted": None,
               "internalCpuRshim": "unknown", "dpuReachedFromHost": None},
    "hardened": {"rshimDeviceNode": False, "tmfifoNet0": False, "rshimRestricted": True,
                 "internalCpuRshim": "1", "dpuReachedFromHost": None},
    "unreadable": {"rshimDeviceNode": False, "tmfifoNet0": False, "rshimRestricted": None,
                   "internalCpuRshim": "unknown", "dpuReachedFromHost": None},
    "empty": {},
}

_CONTROLLER = {
    "v_pass": dict(state="version", version="24.10.50", line="LTS24", mode="dpu"),
    "v_fail": dict(state="version", version="24.10.17", line="LTS24", mode="dpu"),
    "v_pass_nic": dict(state="version", version="24.10.50", line="LTS24", mode="nic"),
    "v_fail_nic": dict(state="version", version="24.10.17", line="LTS24", mode="nic"),
    "v_ga": dict(state="version", version="25.10.4", line="GA", mode="dpu"),
    "v_lts25": dict(state="version", version="25.10.5", line="LTS25", mode="dpu"),
    "v_unlabelled": dict(state="version", version="25.10.4", line=None, mode="dpu"),
    "v_legacy": dict(state="version", version="1.8.0", line=None, mode="dpu"),
    "nic_unread": dict(state="not_running", version=None, line=None, mode="nic"),
    "unk_dpu": dict(state="unknown", version=None, line=None, mode="dpu"),
    "incomplete": dict(state="incomplete", version=None, line=None, mode="unknown",
                       scan=False, present=None, scan_error="mlxconfig is not installed"),
    "not_applic": dict(state="not_applicable", version=None, line=None, mode="unknown",
                       present=False),
}

_MATRIX_GAP = ["node-z: virtio-net check exec failed"]

_MATRIX_PAIRS = [
    ("v_pass+nic_unread", ("v_pass", "empty"), ("nic_unread", "empty")),
    ("v_fail+nic_unread", ("v_fail", "empty"), ("nic_unread", "empty")),
    ("v_pass+v_fail", ("v_pass", "empty"), ("v_fail", "empty")),
    ("v_pass+unk_dpu", ("v_pass", "empty"), ("unk_dpu", "empty")),
    ("v_pass+incomplete", ("v_pass", "empty"), ("incomplete", "empty")),
    ("v_pass+not_applic", ("v_pass", "empty"), ("not_applic", "empty")),
    ("nic_unread+not_applic", ("nic_unread", "empty"), ("not_applic", "empty")),
    ("nic_unread+unk_dpu", ("nic_unread", "empty"), ("unk_dpu", "empty")),
    ("incomplete+not_applic", ("incomplete", "empty"), ("not_applic", "empty")),
    ("not_applic+not_applic", ("not_applic", "empty"), ("not_applic", "empty")),
    ("v_ga+v_lts25", ("v_ga", "empty"), ("v_lts25", "empty")),
    ("v_legacy+v_fail", ("v_legacy", "empty"), ("v_fail", "empty")),
    ("v_fail_nic+unk_dpu", ("v_fail_nic", "empty"), ("unk_dpu", "empty")),
    ("v_pass_nic+v_pass", ("v_pass_nic", "empty"), ("v_pass", "empty")),
    ("v_unlabelled+v_pass", ("v_unlabelled", "empty"), ("v_pass", "empty")),
    ("iso proven+incomplete", ("unk_dpu", "proven"), ("incomplete", "empty")),
    ("iso proven+hardened", ("unk_dpu", "proven"), ("unk_dpu", "hardened")),
    ("iso proven+unreadable", ("unk_dpu", "proven"), ("unk_dpu", "unreadable")),
    ("iso proven+not_applic", ("unk_dpu", "proven"), ("not_applic", "empty")),
    ("iso tmfifo+hardened", ("unk_dpu", "tmfifo"), ("unk_dpu", "hardened")),
    ("iso hardened+incomplete", ("unk_dpu", "hardened"), ("incomplete", "empty")),
    ("iso hardened+unreadable", ("unk_dpu", "hardened"), ("unk_dpu", "unreadable")),
    ("iso hardened+hardened", ("unk_dpu", "hardened"), ("unk_dpu", "hardened")),
    ("iso hardened+not_applic", ("unk_dpu", "hardened"), ("not_applic", "empty")),
    ("iso unreadable+incomplete", ("unk_dpu", "unreadable"), ("incomplete", "empty")),
    ("iso incomplete+incomplete", ("incomplete", "empty"), ("incomplete", "empty")),
    ("iso not_applic+incomplete", ("not_applic", "empty"), ("incomplete", "empty")),
    ("v_fail+proven / nic_unread+hardened", ("v_fail", "proven"), ("nic_unread", "hardened")),
    ("v_pass+hardened / incomplete+empty", ("v_pass", "hardened"), ("incomplete", "empty")),
]

_MATRIX_TRIPLES = [
    ("pass+nic+incomplete", ("v_pass", "hardened"), ("nic_unread", "unreadable"), ("incomplete", "empty")),
    ("fail+pass+incomplete", ("v_fail", "proven"), ("v_pass", "hardened"), ("incomplete", "empty")),
    ("fail+nic+unk", ("v_fail", "hardened"), ("nic_unread", "proven"), ("unk_dpu", "unreadable")),
    ("pass+pass+not_applic", ("v_pass", "hardened"), ("v_pass", "hardened"), ("not_applic", "empty")),
    ("all_incomplete", ("incomplete", "empty"), ("incomplete", "empty"), ("incomplete", "empty")),
    ("all_not_applic", ("not_applic", "empty"), ("not_applic", "empty"), ("not_applic", "empty")),
    ("ga+lts25+incomplete", ("v_ga", "hardened"), ("v_lts25", "hardened"), ("incomplete", "empty")),
    ("legacy+fail+nic", ("v_legacy", "empty"), ("v_fail", "empty"), ("nic_unread", "empty")),
    ("proven+hardened+unreadable", ("unk_dpu", "proven"), ("unk_dpu", "hardened"), ("unk_dpu", "unreadable")),
    ("fail_nic+unk_dpu+incomplete", ("v_fail_nic", "hardened"), ("unk_dpu", "hardened"), ("incomplete", "empty")),
]


def _matrix_host(name: str, archetype: str, rshim: str = "empty") -> dict:
    spec = dict(_CONTROLLER[archetype])
    scan = spec.pop("scan", True)
    present = spec.pop("present", True)
    scan_error = spec.pop("scan_error", None)
    return {
        "host": name, "state": spec["state"], "version": spec["version"],
        "versionSource": "virtnet-version" if spec["version"] else None,
        "cliVersion": None, "line": spec["line"], "mode": spec["mode"],
        "scanComplete": scan, "bluefield3Present": present, "scanError": scan_error,
        "modeError": None, "rshimHostAccess": dict(_RSHIM[rshim]),
        "reason": f"{name}: {spec['state']}/{rshim}",
    }


def severity_matrix_cases() -> list[tuple[str, list[dict], list[str]]]:
    out: list[tuple[str, list[dict], list[str]]] = []
    for archetype in _CONTROLLER:
        for posture in _RSHIM:
            for errors, tag in [([], "clean"), (_MATRIX_GAP, "gap")]:
                out.append((
                    f"1host/{archetype}/{posture}/{tag}",
                    [_matrix_host("node-a", archetype, posture)],
                    errors,
                ))
    for label, a, b in _MATRIX_PAIRS:
        for errors, tag in [([], "clean"), (_MATRIX_GAP, "gap")]:
            out.append((
                f"2host/{label}/{tag}",
                [_matrix_host("node-a", *a), _matrix_host("node-b", *b)],
                errors,
            ))
    for label, a, b, c in _MATRIX_TRIPLES:
        for errors, tag in [([], "clean"), (_MATRIX_GAP, "gap")]:
            out.append((
                f"3host/{label}/{tag}",
                [_matrix_host("node-a", *a), _matrix_host("node-b", *b), _matrix_host("node-c", *c)],
                errors,
            ))
    out.append(("0host/empty/clean", [], []))
    out.append(("0host/empty/gap", [], _MATRIX_GAP))
    return out


class SeverityMatrixTests(unittest.TestCase):
    def setUp(self) -> None:
        self.check = load_check_module()

    def test_every_fleet_shape_resolves_as_recorded(self) -> None:
        expected = json.loads(SEVERITY_MATRIX.read_text())
        observed = severity_signatures(self.check)

        self.assertEqual(sorted(observed), sorted(expected), "matrix case list drifted")
        for name in sorted(expected):
            with self.subTest(case=name):
                self.assertEqual(observed[name], expected[name])


def severity_signatures(check) -> dict[str, str]:
    signatures: dict[str, str] = {}
    for name, records, errors in severity_matrix_cases():
        summary = check.apply_coverage_gap(check.summarize(records), errors)
        flat = check.collector_summary({"virtio_net_bluefield": {"summary": summary}})
        iso = json.loads(flat["dpuIsolationJson"])
        rshim = iso.get("rshimHostAccess") or {}
        observed = json.loads(flat["virtioNetObservedJson"])
        signatures[name] = " | ".join(str(value) for value in [
            flat["state"], flat["virtioNet"], flat["virtioNetMode"], flat["virtioNetLine"],
            flat["virtioNetWorstObserved"], flat["virtioNetWorstObservedLine"],
            flat["virtioNetWorstObservedMode"], flat["virtioNetWorstObservedHost"],
            ",".join(sorted(entry["version"] for entry in observed)) or "-",
            iso.get("host"), iso.get("scanComplete"), iso.get("bluefield3Present"),
            rshim.get("rshimDeviceNode"), rshim.get("tmfifoNet0"), rshim.get("rshimRestricted"),
            ",".join(iso.get("unassessedHosts") or []) or "-",
        ])
    return signatures


class CoverageGapUnitTests(unittest.TestCase):
    def setUp(self) -> None:
        self.check = load_check_module()

    def clean(self, state: str, **extra: object) -> dict:
        summary = {
            "state": state,
            "version": None,
            "mode": "absent" if state == "not_applicable" else "dpu",
            "reason": "prior reason",
            "isolationEvidence": {
                "scanComplete": True,
                "bluefield3Present": False,
                "rshimHostAccess": {},
            },
        }
        summary.update(extra)
        return summary

    def test_apply_coverage_gap_transitions(self) -> None:
        blocked = self.check.apply_coverage_gap(
            self.clean("version", version="25.10.9", mode="dpu"),
            ["node-3: no running nvidia-driver pod for the virtio-net check"],
        )
        self.assertEqual(blocked["state"], "incomplete")
        self.assertEqual(blocked["version"], "25.10.9")
        self.assertIn("node-3", blocked["reason"])

        unknown = self.check.apply_coverage_gap(
            self.clean("unknown", mode="dpu"), ["node-3: virtio-net check exec failed"]
        )
        self.assertEqual(unknown["state"], "unknown")
        self.assertEqual(unknown["mode"], "dpu")

        proven = self.clean("unknown")
        proven["isolationEvidence"]["bluefield3Present"] = True
        proven["isolationEvidence"]["rshimHostAccess"] = {"rshimDeviceNode": True}
        self.assertTrue(
            self.check.apply_coverage_gap(proven, ["node-3: exec failed"])["isolationEvidence"]["scanComplete"]
        )

        nic = self.check.apply_coverage_gap(
            self.clean("not_running", mode="nic"), ["node-3: exec failed"]
        )
        self.assertIsNone(nic["mode"])

        unchanged = self.check.apply_coverage_gap(self.clean("not_applicable"), [])
        self.assertEqual(unchanged["state"], "not_applicable")
        self.assertEqual(unchanged["mode"], "absent")


class IsolationPlatformModeTests(unittest.TestCase):
    """The isolation evidence says NIC only when every unrestricted host is NIC."""

    @staticmethod
    def record(host: str, mode: str, restricted: bool) -> dict:
        return {
            "host": host,
            "mode": mode,
            "scanComplete": True,
            "bluefield3Present": True,
            "rshimHostAccess": {
                "rshimRestricted": restricted,
                "rshimDeviceNode": False,
                "tmfifoNet0": False,
            },
        }

    def test_modes(self) -> None:
        mod = load_check_module()
        cases = {
            "all nic": ([("a", "nic", False), ("b", "nic", False)], "nic"),
            "one dpu": ([("a", "nic", False), ("b", "dpu", False)], "dpu"),
            "one unread": ([("a", "nic", False), ("b", "unknown", False)], "unknown"),
            "restricted dpu ignored": ([("a", "nic", False), ("b", "dpu", True)], "nic"),
        }
        for label, (rows, expected) in cases.items():
            with self.subTest(case=label):
                records = [self.record(*row) for row in rows]
                self.assertEqual(mod.isolation_evidence(records)["platformMode"], expected)


def _write_severity_matrix() -> None:
    module = load_check_module()
    SEVERITY_MATRIX.parent.mkdir(parents=True, exist_ok=True)
    signatures = severity_signatures(module)
    SEVERITY_MATRIX.write_text(json.dumps(signatures, indent=1, sort_keys=True) + "\n")
    print(f"wrote {len(signatures)} cases to {SEVERITY_MATRIX}")


if __name__ == "__main__":
    if "--write-matrix" in sys.argv:
        _write_severity_matrix()
    else:
        unittest.main()
