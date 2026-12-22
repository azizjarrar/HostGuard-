"""Unit tests for matching installed software and services against CVE records."""

from __future__ import annotations

import json
import unittest

from match_cve_with_services.matcher import match_services_against_cves
from match_cve_with_software.matcher import match_software_against_cves


def _cve(vendor: str, product: str, **bounds: str) -> dict:
    ranges = [{"vendor": vendor, "product": product, **bounds}]
    return {"cve_id": "CVE-2026-0001", "vendor": vendor, "product": product, "cpe_ranges_json": json.dumps(ranges)}


PYTHON = {"name": "Python", "executable": "python.exe", "version": "3.13.2", "vendor": "Python Software Foundation"}


class TestCveMatchers(unittest.TestCase):
    def test_component_cve_does_not_hit_the_base_product(self) -> None:
        driver = _cve("mongodb", "python driver", version_start_inc="3.11.0", version_end_exc="4.18.3")
        self.assertEqual(match_software_against_cves([PYTHON], [driver]), [])

        perfhost = {
            "name": "PerfHost",
            "display_name": "Performance Counter DLL Host",
            "version": "10.0.26100.1",
            "vendor": "Microsoft Corporation",
            "executable_path": "C:\\Windows\\SysWow64\\perfhost.exe",
        }
        monitor = _cve("intel", "performance counter monitor", version_end_exc="2026-04-06")
        self.assertEqual(match_services_against_cves([perfhost], [monitor]), [])

    def test_real_matches_are_kept(self) -> None:
        matches = match_software_against_cves([PYTHON], [_cve("python", "python", version_end_exc="3.13.14")])
        self.assertEqual([(m.match_confidence, m.version_verified) for m in matches], [("HIGH", True)])

        # Same vendor: "TeamViewer Client" and the installed "TeamViewer" are the same product
        app = {"name": "TeamViewer", "executable": "TeamViewer.exe", "version": "15.1.2", "vendor": "TeamViewer GmbH"}
        cve = _cve("teamviewer", "teamviewer client", version_end_exc="15.2")
        self.assertEqual(len(match_software_against_cves([app], [cve])), 1)

        mongod = {"name": "MongoDB", "version": "8.0.3", "vendor": "MongoDB, Inc", "executable_path": "C:\\mongod.exe"}
        matches = match_services_against_cves([mongod], [_cve("mongodb", "mongodb", version_end_exc="8.0.17")])
        self.assertEqual([m.match_confidence for m in matches], ["HIGH"])

    def test_old_cves_need_version_proof(self) -> None:
        shellshock = {**_cve("gnu", "bash", version_end_inc="4.3"), "cve_id": "CVE-2014-6271", "in_cisa_kev": 1}
        git_bash = {"name": "Git", "executable": "bash.exe", "version": "2.47.0.windows.2", "vendor": "The Git Project"}
        unknown = {"name": "bash", "executable": "bash", "version": ""}
        self.assertEqual(match_software_against_cves([git_bash, unknown], [shellshock]), [])

        whatsapp = {"name": "WhatsApp.Root", "executable": "WhatsApp.Root.exe", "version": "1.0.0"}
        old = {**_cve("whatsapp", "whatsapp", version_end_exc="2.20.10"), "cve_id": "CVE-2019-18426"}
        self.assertEqual(match_software_against_cves([whatsapp], [old]), [])

        # Really vulnerable old software is still confirmed
        real = {"name": "GNU Bash", "executable": "bash.exe", "version": "4.2.0"}
        self.assertEqual([m.match_confidence for m in match_software_against_cves([real], [shellshock])], ["HIGH"])

    def test_patched_version_is_not_reported(self) -> None:
        self.assertEqual(match_software_against_cves([PYTHON], [_cve("python", "python", version_end_exc="3.13.2")]), [])

    def test_linux_distro_package_is_only_a_candidate(self) -> None:
        cve = _cve("f5", "nginx", version_end_exc="1.25.0")
        nginx = {"name": "nginx", "executable": "nginx", "package_name": "nginx", "version": "1.24.0-2ubuntu7.3"}
        service = {"name": "nginx.service", "version": "1.24.0-2ubuntu7.3", "vendor": "nginx"}
        for match in (match_software_against_cves([nginx], [cve]) + match_services_against_cves([service], [cve])):
            self.assertEqual(match.match_confidence, "MEDIUM")
            self.assertFalse(match.version_verified)
            self.assertTrue(match.match_reason.endswith("distro_backport_possible"))


if __name__ == "__main__":
    unittest.main()
