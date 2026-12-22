"""Unit tests for deterministic CVE version comparison and range checks."""

from __future__ import annotations

import unittest

from match_cve_with_software.versioning import (
    check_cpe_range,
    check_description_version,
    compare_versions,
    evaluate_cpe_ranges,
    is_distro_patched_version,
    parse_version,
)


class TestCveVersioning(unittest.TestCase):
    def test_parse_and_compare_versions(self) -> None:
        self.assertEqual(parse_version("1:9.6p1-3ubuntu13"), (9, 6))
        self.assertEqual(parse_version("v22"), (22,))
        self.assertIsNone(parse_version("2026-04-06"))
        self.assertEqual(compare_versions((8, 0, 3), (8, 0, 37)), -1)
        self.assertEqual(compare_versions((8, 0), (8, 0, 0)), 0)
        self.assertEqual(compare_versions((42, 9, 2), (42, 9, 1)), 1)

    def test_check_cpe_range_boundaries(self) -> None:
        rng = {"version_start_inc": "8.0.0", "version_end_exc": "8.0.37"}
        cases = [("8.0.3", True), ("8.0.0", True), ("8.0.37", False), ("7.0.14", False), ("", None)]
        for version, expected in cases:
            with self.subTest(version=version):
                self.assertIs(check_cpe_range(version, rng)[0], expected)
        self.assertIs(check_cpe_range("2.4.5", {"exact_version": "2.4.5"})[0], True)
        self.assertIs(check_cpe_range("2.4.6", {"exact_version": "2.4.5"})[0], False)

    def test_upper_bound_suffixes_and_unreadable_bounds(self) -> None:
        cases = [
            # installed, "fixed in" bound, expected
            ("10.0.26100.1", "2026-04-06", None),   # A date is not a version
            ("10.0.26100.1", "2026.4.6", None),     # Calendar versioning vs normal versioning
            ("10.0", "9", False),
            ("8.5", "9", True),
            ("1.1.1k", "1.1.1w", True),             # OpenSSL letter releases
            ("1.1.1w", "1.1.1w", False),
            ("1.0.2u", "1.0.2zg", True),
            ("9.3p1", "9.3p2", True),               # OpenSSH patch releases
            ("9.3p2", "9.3p2", False),
            ("3.0.0-rc1", "3.0.0", True),
            ("1.13.0-250", "1.13.0-251", True),
            ("1.13.0", "1.13.0-251", None),
            ("1.13.1", "1.13.0-251", False),
        ]
        for installed, bound, expected in cases:
            with self.subTest(installed=installed, bound=bound):
                self.assertIs(check_cpe_range(installed, {"version_end_exc": bound})[0], expected)
        self.assertIs(check_cpe_range("3.0.0", {"exact_version": "3.0.0rc1"})[0], False)

    def test_combined_ranges_do_not_depend_on_order(self) -> None:
        safe = {"version_end_exc": "2.0"}
        hit = {"version_start_inc": "3.0", "version_end_exc": "3.5"}
        wildcard: dict = {}
        for ranges, expected in (
            ([safe, hit], True), ([hit, safe], True),
            ([safe, wildcard], None), ([wildcard, safe], None),
            ([safe], False),
        ):
            with self.subTest(ranges=ranges):
                self.assertIs(evaluate_cpe_ranges("3.1", ranges)[0], expected)

    def test_description_bounds(self) -> None:
        cases = [
            ("Chrome prior to 131.0.6778.85 allows...", "159.0.1.1", False),
            ("Chrome prior to 131.0.6778.85 allows...", "130.0.1.1", True),
            # Several release branches: the first number alone must not decide
            ("Server before 7.0.28 and before 8.0.17 allows...", "8.0.3", None),
            ("Affects 1.0.0 through 1.4.2", "1.4.0", True),
            ("No version here", "1.0", None),
        ]
        for text, version, expected in cases:
            with self.subTest(text=text, version=version):
                self.assertIs(check_description_version(version, text)[0], expected)

    def test_distro_packages(self) -> None:
        for version in ("1.24.0-2ubuntu7.3", "9.2p1-2+deb12u3", "8.7p1-38.el9_4.4", "3.1.4-r5"):
            with self.subTest(version=version):
                self.assertTrue(is_distro_patched_version(version))
        for version in ("5:27.3.1-1~ubuntu.24.04~noble", "16.4-1.pgdg22.04+1"):
            with self.subTest(version=version):
                self.assertFalse(is_distro_patched_version(version, is_distro_package=True))
        self.assertTrue(is_distro_patched_version("1.22.1-9", is_distro_package=True))
        self.assertFalse(is_distro_patched_version("24.14.0"))


if __name__ == "__main__":
    unittest.main()
