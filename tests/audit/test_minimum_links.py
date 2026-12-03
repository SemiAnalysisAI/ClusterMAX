from __future__ import annotations

import unittest

from cmax import minimum_links


class MinimumLinksTests(unittest.TestCase):
    def test_security_and_audit_check_urls(self) -> None:
        base = "https://www.clustermax.ai/minimum-versions#"
        for check, expected in (
            ("runc", f"{base}runc"),
            ("containerd", f"{base}containerd"),
            ("nvidia-driver", f"{base}nvidiaDriver"),
            ("fragnesia", f"{base}ubuntuNoble"),
            ("not-a-check", None),
        ):
            with self.subTest(security_check=check):
                self.assertEqual(minimum_links.security_check_url(check), expected)

        for key, expected in (
            ("securityVersions.dcgm.status", f"{base}dcgm"),
            ("securityVersions.containerd.status", f"{base}containerd"),
            ("containers.dockerVersionOk", f"{base}docker"),
            ("security.guestKernel.newerInstalled", None),
            ("securityVersions.notPublished.status", None),
        ):
            with self.subTest(audit_check=key):
                self.assertEqual(minimum_links.audit_check_url(key), expected)

    def test_website_row_replaces_upstream_references(self) -> None:
        website = (
            minimum_links.REFERENCE_LABEL,
            "https://www.clustermax.ai/minimum-versions#runc",
        )
        upstream = (
            "runc release",
            "https://github.com/opencontainers/runc/releases/tag/v1.3.6",
        )
        self.assertEqual(minimum_links.canonical_references((website, upstream)), (website,))
        self.assertEqual(minimum_links.canonical_references((upstream,)), (upstream,))
