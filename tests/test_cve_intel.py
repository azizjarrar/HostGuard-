"""Unit tests for IntelDatabase dedup/enrichment/retention and read-only cve_intel API."""

from __future__ import annotations

import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from backend.modules import cve_intel
from intel.database import IntelDatabase
from intel.models import CveRecord
from intel.sources import _parse_nvd_vulnerability


class TestCveIntel(unittest.TestCase):
    def test_dedup_enrichment_retention_and_readonly_query(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "hostguard.db"
            db = IntelDatabase(db_path)
            now = datetime.now(timezone.utc)
            recent = (now - timedelta(days=30)).strftime("%Y-%m-%d")
            old_std = (now - timedelta(days=400)).strftime("%Y-%m-%d")
            old_kev = (now - timedelta(days=500)).strftime("%Y-%m-%d")

            counts = db.save_new_cves(
                [
                    CveRecord(
                        cve_id="CVE-2026-0001",
                        source="nvd",
                        vendor="acme",
                        product="widget",
                        severity="HIGH",
                        cvss_score=7.5,
                        cpe_ranges_json=json.dumps([{"vendor": "acme", "product": "widget", "version_end_exc": "2.0.0"}]),
                        published_at=recent,
                    ),
                    CveRecord(
                        cve_id="CVE-2026-0001",
                        source="epss",
                        epss_score=0.85,
                        published_at=recent,
                    ),
                    CveRecord(cve_id="CVE-2025-9999", source="nvd", severity="HIGH", published_at=old_std),
                    CveRecord(cve_id="CVE-2025-8888", source="cisa_kev", severity="CRITICAL", in_cisa_kev=True, published_at=old_kev),
                ]
            )
            self.assertEqual(counts["added"], 2)       # recent + old_kev kept; old_std skipped
            self.assertEqual(counts["enriched"], 1)    # epss enriched CVE-2026-0001
            self.assertEqual(counts["skipped_old"], 1)

            payload = cve_intel.load_payload(data_dir=tmp)
            self.assertTrue(payload["exists"])
            self.assertEqual(payload["data"]["total_cves"], 2)
            self.assertEqual(payload["data"]["cisa_kev_count"], 1)
            self.assertEqual(payload["data"]["with_cpe_ranges_count"], 1)

            q = cve_intel.query_cves(data_dir=tmp, kev_only=True)
            self.assertEqual(q["total"], 1)
            self.assertEqual(q["items"][0]["cve_id"], "CVE-2025-8888")

    def test_kev_never_expires_and_revised_nvd_data_replaces_old(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = IntelDatabase(Path(tmp) / "hostguard.db")
            log4shell = CveRecord(cve_id="CVE-2021-44228", source="cisa_kev", in_cisa_kev=True, published_at="2021-12-10")
            db.save_new_cves([log4shell])
            self.assertEqual(db.prune_expired(), 0)

            for bound, score in (("2.15.0", 9.0), ("2.17.1", 10.0)):
                ranges = json.dumps([{"vendor": "apache", "product": "log4j", "version_end_exc": bound}])
                db.save_new_cves(
                    [CveRecord(cve_id="CVE-2021-44228", source="nvd", cvss_score=score, cpe_ranges_json=ranges)]
                )
            stored = db.get_cve("CVE-2021-44228")
            self.assertEqual(stored["cvss_score"], 10.0)
            self.assertIn("2.17.1", stored["cpe_ranges_json"])
            # KEV rows do not count as a finished NVD backfill
            self.assertEqual(db.count_nvd_cves(), 0)

    def test_nvd_parser_reads_release_suffix_and_escapes(self) -> None:
        def parse(criteria: str) -> dict:
            match = {"vulnerable": True, "criteria": criteria}
            record = _parse_nvd_vulnerability(
                {"cve": {"id": "CVE-2026-1", "configurations": [{"nodes": [{"cpeMatch": [match]}]}]}}
            )
            return json.loads(record.cpe_ranges_json)[0]

        self.assertEqual(parse("cpe:2.3:a:openbsd:openssh:9.3:p1:*:*:*:*:*:*")["exact_version"], "9.3p1")
        self.assertEqual(parse(r"cpe:2.3:a:acme:a\:b\+\+:1.0:*:*:*:*:*:*:*")["product"], "a:b++")


if __name__ == "__main__":
    unittest.main()
