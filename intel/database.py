"""Local SQLite database for storing, deduplicating, and pruning CVE threat intelligence."""

from __future__ import annotations

import re
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterator

from intel.models import CveRecord

DEFAULT_DB_PATH = Path("data/hostguard.db")
STANDARD_RETENTION_DAYS = 365   # 1 year for standard CVEs (keeps NVD backfill intact)
CRITICAL_RETENTION_DAYS = 730   # 2 years for critical / high-score CVEs (CISA KEV entries never expire)

_CVE_YEAR_RE = re.compile(r"^CVE-(\d{4})-", re.IGNORECASE)


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _utc_now_iso() -> str:
    return _utc_now().isoformat()


def _parse_iso_date(raw: str) -> datetime | None:
    """Parse ISO-8601 date/datetime strings (e.g. '2025-04-10' or '2025-04-10T12:00:00Z')."""
    text = (raw or "").strip()
    if not text:
        return None
    try:
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        dt = datetime.fromisoformat(text)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


def is_critical_cve(
    severity: str = "",
    cvss_score: float | None = None,
    epss_score: float | None = None,
    in_cisa_kev: bool = False,
) -> bool:
    """Return True if a CVE qualifies for the 2-year critical retention tier."""
    if in_cisa_kev:
        return True
    if (severity or "").upper() == "CRITICAL":
        return True
    if cvss_score is not None and cvss_score >= 9.0:
        return True
    if epss_score is not None and epss_score >= 0.7:
        return True
    return False


def is_within_retention(
    cve_id: str,
    published_at: str,
    critical: bool,
    now: datetime | None = None,
    in_cisa_kev: bool = False,
) -> bool:
    """Check whether a CVE falls inside the 2-year (critical) or 1-year (standard) window.

    CISA KEV entries are always kept: old bugs such as Log4Shell are still exploited today.
    """
    if in_cisa_kev:
        return True
    ref_now = now or _utc_now()
    max_days = CRITICAL_RETENTION_DAYS if critical else STANDARD_RETENTION_DAYS
    cutoff = ref_now - timedelta(days=max_days)

    pub_dt = _parse_iso_date(published_at)
    if pub_dt is not None:
        return pub_dt >= cutoff

    # Fallback when a feed (like EPSS) has no exact publish date: check CVE-YYYY year
    match = _CVE_YEAR_RE.match(cve_id)
    if match:
        cve_year = int(match.group(1))
        return cve_year >= cutoff.year

    return True


class IntelDatabase:
    """Thin, zero-dependency SQLite store for CVEs with tiered retention and daily sync logs."""

    def __init__(self, db_path: Path | str = DEFAULT_DB_PATH) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS cves (
                    cve_id TEXT PRIMARY KEY,
                    sources TEXT NOT NULL DEFAULT '',
                    vendor TEXT NOT NULL DEFAULT '',
                    product TEXT NOT NULL DEFAULT '',
                    title TEXT NOT NULL DEFAULT '',
                    description TEXT NOT NULL DEFAULT '',
                    severity TEXT NOT NULL DEFAULT '',
                    cvss_score REAL,
                    epss_score REAL,
                    epss_percentile REAL,
                    in_cisa_kev INTEGER NOT NULL DEFAULT 0,
                    known_ransomware INTEGER NOT NULL DEFAULT 0,
                    required_action TEXT NOT NULL DEFAULT '',
                    cpe_ranges_json TEXT NOT NULL DEFAULT '[]',
                    published_at TEXT NOT NULL DEFAULT '',
                    first_stored_at TEXT NOT NULL DEFAULT '',
                    updated_at TEXT NOT NULL DEFAULT ''
                );

                CREATE INDEX IF NOT EXISTS idx_cves_kev ON cves (in_cisa_kev);
                CREATE INDEX IF NOT EXISTS idx_cves_epss ON cves (epss_score DESC);
                CREATE INDEX IF NOT EXISTS idx_cves_published ON cves (published_at);

                CREATE TABLE IF NOT EXISTS sync_runs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    source TEXT NOT NULL,
                    added_count INTEGER NOT NULL DEFAULT 0,
                    enriched_count INTEGER NOT NULL DEFAULT 0,
                    skipped_old_count INTEGER NOT NULL DEFAULT 0,
                    pruned_count INTEGER NOT NULL DEFAULT 0,
                    status TEXT NOT NULL,
                    error TEXT NOT NULL DEFAULT '',
                    ran_at TEXT NOT NULL
                );
                """
            )
            # Backwards-compatible migration for existing DBs created before cpe_ranges_json
            cols = {row["name"] for row in conn.execute("PRAGMA table_info(cves)").fetchall()}
            if "cpe_ranges_json" not in cols:
                conn.execute("ALTER TABLE cves ADD COLUMN cpe_ranges_json TEXT NOT NULL DEFAULT '[]'")

    def save_new_cves(
        self,
        records: list[CveRecord],
        reference_now: datetime | None = None,
    ) -> dict[str, int]:
        """Insert only NEW CVEs inside the retention window, and enrich scores on existing ones.

        Retention rules:
          - CISA KEV CVEs: always kept
          - Critical / high-score CVEs: kept up to 2 years (730 days)
          - Standard CVEs: kept up to 1 year (365 days)
        """
        added = 0
        enriched = 0
        skipped_existing = 0
        skipped_old = 0

        now_dt = reference_now or _utc_now()
        now_iso = now_dt.isoformat()

        with self._connect() as conn:
            for rec in records:
                existing = conn.execute(
                    """
                    SELECT sources, severity, cvss_score, epss_score, in_cisa_kev, published_at, cpe_ranges_json
                    FROM cves WHERE cve_id = ?
                    """,
                    (rec.cve_id,),
                ).fetchone()

                if existing:
                    # Already in DB: enrich missing fields and refresh revised EPSS/CVSS scores and CPE ranges
                    source_set = {s for s in existing["sources"].split(",") if s}
                    needs_update = (
                        rec.source not in source_set
                        or (rec.epss_score is not None and rec.epss_score != existing["epss_score"])
                        or (rec.cvss_score is not None and rec.cvss_score != existing["cvss_score"])
                        or (rec.in_cisa_kev and not existing["in_cisa_kev"])
                        or (rec.cpe_ranges_json not in ("", "[]") and rec.cpe_ranges_json != existing["cpe_ranges_json"])
                    )
                    if not needs_update:
                        skipped_existing += 1
                        continue

                    source_set.add(rec.source)
                    merged_sources = ",".join(sorted(source_set))
                    conn.execute(
                        """
                        UPDATE cves SET
                            sources          = ?,
                            vendor           = CASE WHEN vendor = '' THEN ? ELSE vendor END,
                            product          = CASE WHEN product = '' THEN ? ELSE product END,
                            title            = CASE WHEN title = '' THEN ? ELSE title END,
                            description      = CASE WHEN description = '' THEN ? ELSE description END,
                            severity         = CASE WHEN ? = 'CRITICAL' THEN 'CRITICAL'
                                                    WHEN severity = '' THEN ? ELSE severity END,
                            cvss_score       = COALESCE(?, cvss_score),
                            epss_score       = COALESCE(?, epss_score),
                            epss_percentile  = COALESCE(?, epss_percentile),
                            in_cisa_kev      = MAX(in_cisa_kev, ?),
                            known_ransomware = MAX(known_ransomware, ?),
                            required_action  = CASE WHEN required_action = '' THEN ? ELSE required_action END,
                            cpe_ranges_json  = CASE WHEN ? NOT IN ('', '[]') THEN ? ELSE cpe_ranges_json END,
                            published_at     = CASE WHEN published_at = '' THEN ? ELSE published_at END,
                            updated_at       = ?
                        WHERE cve_id = ?
                        """,
                        (
                            merged_sources,
                            rec.vendor,
                            rec.product,
                            rec.title,
                            rec.description,
                            rec.severity,
                            rec.severity,
                            rec.cvss_score,
                            rec.epss_score,
                            rec.epss_percentile,
                            int(rec.in_cisa_kev),
                            int(rec.known_ransomware),
                            rec.required_action,
                            rec.cpe_ranges_json,
                            rec.cpe_ranges_json,
                            rec.published_at,
                            now_iso,
                            rec.cve_id,
                        ),
                    )
                    enriched += 1
                    continue

                # Brand-new CVE: check retention policy before inserting
                critical = is_critical_cve(
                    severity=rec.severity,
                    cvss_score=rec.cvss_score,
                    epss_score=rec.epss_score,
                    in_cisa_kev=rec.in_cisa_kev,
                )
                if not is_within_retention(
                    rec.cve_id, rec.published_at, critical, now=now_dt, in_cisa_kev=rec.in_cisa_kev
                ):
                    skipped_old += 1
                    continue

                conn.execute(
                    """
                    INSERT INTO cves (
                        cve_id, sources, vendor, product, title, description,
                        severity, cvss_score, epss_score, epss_percentile,
                        in_cisa_kev, known_ransomware, required_action,
                        cpe_ranges_json, published_at, first_stored_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        rec.cve_id,
                        rec.source,
                        rec.vendor,
                        rec.product,
                        rec.title,
                        rec.description,
                        rec.severity,
                        rec.cvss_score,
                        rec.epss_score,
                        rec.epss_percentile,
                        int(rec.in_cisa_kev),
                        int(rec.known_ransomware),
                        rec.required_action,
                        rec.cpe_ranges_json or "[]",
                        rec.published_at,
                        now_iso,
                        rec.updated_at or now_iso,
                    ),
                )
                added += 1

        return {
            "added": added,
            "enriched": enriched,
            "skipped_existing": skipped_existing,
            "skipped_old": skipped_old,
        }

    def prune_expired(self, reference_now: datetime | None = None) -> int:
        """Delete CVEs older than 1 year (standard) or 2 years (critical/high-score); KEV entries never expire."""
        now_dt = reference_now or _utc_now()
        to_delete: list[str] = []

        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT cve_id, severity, cvss_score, epss_score, in_cisa_kev, published_at
                FROM cves
                """
            ).fetchall()

            for row in rows:
                critical = is_critical_cve(
                    severity=row["severity"],
                    cvss_score=row["cvss_score"],
                    epss_score=row["epss_score"],
                    in_cisa_kev=bool(row["in_cisa_kev"]),
                )
                if not is_within_retention(
                    row["cve_id"], row["published_at"], critical, now=now_dt, in_cisa_kev=bool(row["in_cisa_kev"])
                ):
                    to_delete.append(row["cve_id"])

            if to_delete:
                conn.executemany("DELETE FROM cves WHERE cve_id = ?", [(cid,) for cid in to_delete])

        return len(to_delete)

    def record_sync_run(
        self,
        source: str,
        status: str,
        added_count: int = 0,
        enriched_count: int = 0,
        skipped_old_count: int = 0,
        pruned_count: int = 0,
        error: str = "",
    ) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO sync_runs (
                    source, added_count, enriched_count, skipped_old_count,
                    pruned_count, status, error, ran_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    source,
                    added_count,
                    enriched_count,
                    skipped_old_count,
                    pruned_count,
                    status,
                    error,
                    _utc_now_iso(),
                ),
            )

    def last_successful_sync_at(self) -> datetime | None:
        """Return UTC timestamp of the most recent successful feed sync, or None."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT ran_at FROM sync_runs WHERE status = 'ok' ORDER BY id DESC LIMIT 1"
            ).fetchone()
        if not row:
            return None
        return _parse_iso_date(row["ran_at"])

    def last_successful_source_sync_at(self, source: str) -> datetime | None:
        """Return UTC timestamp of the most recent successful sync for one source, or None."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT ran_at FROM sync_runs WHERE source = ? AND status = 'ok' ORDER BY id DESC LIMIT 1",
                (source,),
            ).fetchone()
        if not row:
            return None
        return _parse_iso_date(row["ran_at"])

    def count_nvd_cves(self) -> int:
        """Return how many non-KEV CVEs came from NVD (KEV entries are fetched separately)."""
        with self._connect() as conn:
            return int(
                conn.execute(
                    "SELECT COUNT(*) FROM cves WHERE sources LIKE '%nvd%' AND in_cisa_kev = 0"
                ).fetchone()[0]
            )

    def is_sync_due(self, interval_hours: int = 24) -> bool:
        """Return True if the DB has never been synced or last sync is older than interval_hours."""
        last_sync = self.last_successful_sync_at()
        if last_sync is None:
            return True
        return _utc_now() - last_sync >= timedelta(hours=interval_hours)

    def get_all_cves(self) -> list[dict]:
        """Return all stored CVE rows ordered by priority (CISA KEV, EPSS, CVSS)."""
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM cves
                ORDER BY in_cisa_kev DESC, COALESCE(epss_score, 0) DESC, COALESCE(cvss_score, 0) DESC
                """
            ).fetchall()
        return [dict(r) for r in rows]

    def get_cve(self, cve_id: str) -> dict | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM cves WHERE cve_id = ?",
                (cve_id.upper(),),
            ).fetchone()
        return dict(row) if row else None

    def search_by_keyword(self, keyword: str, limit: int = 10) -> list[dict]:
        """Find relevant CVEs matching a product/vendor/keyword, prioritizing KEV & high EPSS."""
        like = f"%{keyword}%"
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM cves
                WHERE vendor LIKE ? OR product LIKE ? OR title LIKE ? OR description LIKE ?
                ORDER BY in_cisa_kev DESC, COALESCE(epss_score, 0) DESC, published_at DESC
                LIMIT ?
                """,
                (like, like, like, like, limit),
            ).fetchall()
        return [dict(r) for r in rows]

    def get_stats(self) -> dict:
        with self._connect() as conn:
            total = conn.execute("SELECT COUNT(*) FROM cves").fetchone()[0]
            kev_count = conn.execute("SELECT COUNT(*) FROM cves WHERE in_cisa_kev = 1").fetchone()[0]
            high_epss = conn.execute(
                "SELECT COUNT(*) FROM cves WHERE epss_score >= 0.7"
            ).fetchone()[0]
            critical_count = conn.execute(
                """
                SELECT COUNT(*) FROM cves
                WHERE in_cisa_kev = 1 OR severity = 'CRITICAL'
                   OR cvss_score >= 9.0 OR epss_score >= 0.7
                """
            ).fetchone()[0]
            nvd_count = conn.execute(
                "SELECT COUNT(*) FROM cves WHERE sources LIKE '%nvd%'"
            ).fetchone()[0]
        last_sync = self.last_successful_sync_at()
        return {
            "total_cves": total,
            "critical_tier_2y": critical_count,
            "standard_tier_1y": total - critical_count,
            "cisa_kev_count": kev_count,
            "high_epss_count": high_epss,
            "nvd_recent_count": nvd_count,
            "last_sync_utc": last_sync.isoformat() if last_sync else None,
        }
