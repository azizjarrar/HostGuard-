"""API handler for CVE Threat Intel Sources & Local DB transparency page."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

from backend.modules.common import DEFAULT_DATA_DIR
from intel.database import CRITICAL_RETENTION_DAYS, STANDARD_RETENTION_DAYS
from intel.sources import (
    CISA_KEV_URL,
    FIRST_EPSS_URL,
    NVD_API_URL,
    NVD_DEFAULT_BACKFILL_DAYS,
    NVD_DEFAULT_BACKFILL_TARGET,
)

SLUG = "cve_intel_page"

_SOURCE_META = [
    {
        "key": "cisa_kev",
        "name": "CISA KEV",
        "url": CISA_KEV_URL,
        "fetch_policy": "Full catalog, never expires (with NVD version ranges)",
        "provides": "Confirmed actively exploited CVEs, ransomware flag, required action",
        "has_cpe_ranges": False,
    },
    {
        "key": "epss",
        "name": "FIRST EPSS",
        "url": FIRST_EPSS_URL,
        "fetch_policy": "Top 500 CVEs with epss-gt=0.70 per run",
        "provides": "Exploitation probability score (0–1) and percentile",
        "has_cpe_ranges": False,
    },
    {
        "key": "nvd",
        "name": "NIST NVD 2.0",
        "url": NVD_API_URL,
        "fetch_policy": (
            f"Initial backfill up to {NVD_DEFAULT_BACKFILL_TARGET:,} CRITICAL/HIGH "
            f"({NVD_DEFAULT_BACKFILL_DAYS}d, 120d chunks), then daily lastModStartDate"
        ),
        "provides": "Descriptions, CVSS v3.x scores, structured CPE version bounds",
        "has_cpe_ranges": True,
    },
]


def _open_readonly(db_path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=5)
    conn.row_factory = sqlite3.Row
    return conn


def load_payload(data_dir: Path | str = DEFAULT_DATA_DIR) -> dict[str, Any]:
    """Return Threat Intel source metadata, exact SQLite counts, and recent sync history."""
    base = Path(data_dir)
    db_path = base / "hostguard.db"
    payload: dict[str, Any] = {
        "ok": True,
        "slug": SLUG,
        "title": "CVE Sources & DB",
        "subtitle": "Transparency view of active threat-intel feeds, sync history, retention tiers, and stored CVEs.",
        "source_file": str(db_path),
        "schedule": "Daily at 03:00 local time",
        "exists": db_path.is_file(),
        "size_bytes": db_path.stat().st_size if db_path.is_file() else 0,
        "generated_at": None,
        "error": None,
        "data": None,
    }
    if not db_path.is_file():
        return payload

    conn = _open_readonly(db_path)
    try:
        tables = {
            r[0]
            for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
        if "cves" not in tables:
            payload["error"] = "Table 'cves' has not been initialized yet. Run: python -m intel"
            return payload

        total = int(conn.execute("SELECT COUNT(*) FROM cves").fetchone()[0])
        kev_count = int(conn.execute("SELECT COUNT(*) FROM cves WHERE in_cisa_kev = 1").fetchone()[0])
        high_epss = int(conn.execute("SELECT COUNT(*) FROM cves WHERE epss_score >= 0.7").fetchone()[0])
        with_epss = int(conn.execute("SELECT COUNT(*) FROM cves WHERE epss_score IS NOT NULL").fetchone()[0])
        nvd_count = int(conn.execute("SELECT COUNT(*) FROM cves WHERE sources LIKE '%nvd%'").fetchone()[0])
        with_cpe = int(
            conn.execute(
                "SELECT COUNT(*) FROM cves WHERE cpe_ranges_json IS NOT NULL "
                "AND cpe_ranges_json != '[]' AND cpe_ranges_json != ''"
            ).fetchone()[0]
        )
        critical_tier = int(
            conn.execute(
                "SELECT COUNT(*) FROM cves WHERE in_cisa_kev = 1 OR severity = 'CRITICAL' "
                "OR cvss_score >= 9.0 OR epss_score >= 0.7"
            ).fetchone()[0]
        )
        pub_row = conn.execute(
            "SELECT MIN(published_at), MAX(published_at) FROM cves WHERE published_at != ''"
        ).fetchone()
        earliest_pub = pub_row[0] if pub_row and pub_row[0] else None
        latest_pub = pub_row[1] if pub_row and pub_row[1] else None

        breakdown_rows = conn.execute(
            "SELECT sources, COUNT(*) AS cnt FROM cves GROUP BY sources ORDER BY cnt DESC"
        ).fetchall()
        source_breakdown = [
            {"sources": str(r["sources"] or "unknown"), "count": int(r["cnt"])}
            for r in breakdown_rows
        ]

        sev_rows = conn.execute(
            "SELECT CASE WHEN severity='' THEN 'UNRATED' ELSE UPPER(severity) END AS sev, "
            "COUNT(*) AS cnt FROM cves GROUP BY sev ORDER BY cnt DESC"
        ).fetchall()
        severity_breakdown = [
            {"severity": str(r["sev"]), "count": int(r["cnt"])}
            for r in sev_rows
        ]

        sync_runs: list[dict[str, Any]] = []
        last_by_source: dict[str, dict[str, Any]] = {}
        last_ok_at: str | None = None
        if "sync_runs" in tables:
            run_rows = conn.execute(
                "SELECT id, source, added_count, enriched_count, skipped_old_count, "
                "pruned_count, status, error, ran_at FROM sync_runs ORDER BY id DESC LIMIT 20"
            ).fetchall()
            for r in run_rows:
                item = {
                    "id": int(r["id"]),
                    "source": str(r["source"]),
                    "added_count": int(r["added_count"]),
                    "enriched_count": int(r["enriched_count"]),
                    "skipped_old_count": int(r["skipped_old_count"]),
                    "pruned_count": int(r["pruned_count"]),
                    "status": str(r["status"]),
                    "error": str(r["error"] or ""),
                    "ran_at": str(r["ran_at"] or ""),
                }
                sync_runs.append(item)
                if item["source"] not in last_by_source:
                    last_by_source[item["source"]] = item
                if not last_ok_at and item["status"] == "ok":
                    last_ok_at = item["ran_at"]

        source_counts = {
            "cisa_kev": kev_count,
            "epss": with_epss,
            "nvd": nvd_count,
        }
        sources_out = [
            {
                **meta,
                "stored_count": source_counts.get(meta["key"], 0),
                "last_run": last_by_source.get(meta["key"]),
            }
            for meta in _SOURCE_META
        ]

        payload["generated_at"] = last_ok_at
        payload["data"] = {
            "db_size_bytes": payload["size_bytes"],
            "total_cves": total,
            "critical_tier_2y": critical_tier,
            "standard_tier_1y": max(0, total - critical_tier),
            "cisa_kev_count": kev_count,
            "high_epss_count": high_epss,
            "with_epss_count": with_epss,
            "nvd_count": nvd_count,
            "with_cpe_ranges_count": with_cpe,
            "earliest_published": earliest_pub,
            "latest_published": latest_pub,
            "retention": {
                "critical_days": CRITICAL_RETENTION_DAYS,
                "standard_days": STANDARD_RETENTION_DAYS,
            },
            "last_sync_utc": last_ok_at,
            "sources": sources_out,
            "source_breakdown": source_breakdown,
            "severity_breakdown": severity_breakdown,
            "sync_runs": sync_runs,
        }
        return payload
    except sqlite3.Error as exc:
        payload["error"] = f"SQLite read error: {exc}"
        return payload
    finally:
        conn.close()


def query_cves(
    data_dir: Path | str = DEFAULT_DATA_DIR,
    q: str = "",
    source: str = "all",
    severity: str = "all",
    kev_only: bool = False,
    cpe_only: bool = False,
    page: int = 1,
    page_size: int = 25,
) -> dict[str, Any]:
    """Read-only paginated search across stored CVEs in data/hostguard.db."""
    db_path = Path(data_dir) / "hostguard.db"
    if not db_path.is_file():
        return {"ok": True, "total": 0, "page": 1, "page_size": page_size, "items": []}

    safe_size = max(10, min(int(page_size or 25), 100))
    safe_page = max(1, int(page or 1))
    clauses: list[str] = []
    params: list[Any] = []

    text = str(q or "").strip()
    if text:
        like = f"%{text}%"
        clauses.append("(cve_id LIKE ? OR vendor LIKE ? OR product LIKE ? OR title LIKE ? OR description LIKE ?)")
        params.extend([like, like, like, like, like])

    src = str(source or "all").strip().lower()
    if src in ("cisa_kev", "epss", "nvd"):
        clauses.append("sources LIKE ?")
        params.append(f"%{src}%")

    sev = str(severity or "all").strip().upper()
    if sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        clauses.append("UPPER(severity) = ?")
        params.append(sev)
    elif sev == "UNRATED":
        clauses.append("(severity = '' OR severity IS NULL)")

    if kev_only:
        clauses.append("in_cisa_kev = 1")
    if cpe_only:
        clauses.append("cpe_ranges_json IS NOT NULL AND cpe_ranges_json != '[]' AND cpe_ranges_json != ''")

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""

    conn = _open_readonly(db_path)
    try:
        total = int(conn.execute(f"SELECT COUNT(*) FROM cves {where_sql}", params).fetchone()[0])
        total_pages = max(1, (total + safe_size - 1) // safe_size)
        if safe_page > total_pages:
            safe_page = total_pages
        offset = (safe_page - 1) * safe_size

        rows = conn.execute(
            f"""
            SELECT cve_id, sources, vendor, product, title, description,
                   severity, cvss_score, epss_score, epss_percentile,
                   in_cisa_kev, known_ransomware, required_action,
                   published_at, updated_at, cpe_ranges_json
            FROM cves
            {where_sql}
            ORDER BY in_cisa_kev DESC, COALESCE(published_at, '') DESC, COALESCE(cvss_score, 0) DESC
            LIMIT ? OFFSET ?
            """,
            [*params, safe_size, offset],
        ).fetchall()

        items: list[dict[str, Any]] = []
        for r in rows:
            try:
                cpe_ranges = json.loads(r["cpe_ranges_json"] or "[]")
                if not isinstance(cpe_ranges, list):
                    cpe_ranges = []
            except json.JSONDecodeError:
                cpe_ranges = []
            items.append(
                {
                    "cve_id": r["cve_id"],
                    "sources": r["sources"],
                    "vendor": r["vendor"],
                    "product": r["product"],
                    "title": r["title"],
                    "description": r["description"],
                    "severity": r["severity"],
                    "cvss_score": r["cvss_score"],
                    "epss_score": r["epss_score"],
                    "epss_percentile": r["epss_percentile"],
                    "in_cisa_kev": bool(r["in_cisa_kev"]),
                    "known_ransomware": bool(r["known_ransomware"]),
                    "required_action": r["required_action"],
                    "published_at": r["published_at"],
                    "updated_at": r["updated_at"],
                    "cpe_count": len(cpe_ranges),
                    "cpe_ranges": cpe_ranges[:40],
                }
            )
        return {
            "ok": True,
            "total": total,
            "page": safe_page,
            "page_size": safe_size,
            "total_pages": total_pages,
            "items": items,
        }
    finally:
        conn.close()
