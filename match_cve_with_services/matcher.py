"""High-accuracy deterministic CVE-to-service matcher (zero AI, strict false-positive guards)."""

from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path

from match_cve_with_services.models import CveServiceMatch
from match_cve_with_software.identity import (
    comparable_version,
    is_outdated_candidate,
    names_different_component,
)
from match_cve_with_software.versioning import (
    check_description_version,
    evaluate_cpe_ranges,
    is_distro_patched_version,
)

# Generic words that MUST NEVER match a service product on their own
_STOPWORDS = {
    "a", "an", "and", "app", "application", "agent", "auto", "background", "client",
    "cloud", "com", "common", "component", "console", "control", "core", "corp",
    "corporation", "daemon", "default", "desktop", "device", "driver", "edition",
    "engine", "enterprise", "exe", "for", "framework", "foundation", "gmbh", "helper",
    "host", "inc", "intel", "launcher", "lib", "library", "linux", "llc", "local",
    "ltd", "manager", "microsoft", "module", "monitor", "net", "network", "of",
    "online", "operating", "os", "panel", "platform", "process", "pro", "product",
    "program", "project", "runtime", "security", "server", "service", "services",
    "setup", "shell", "software", "standard", "suite", "support", "svc", "system",
    "systemd", "the", "tool", "tools", "tray", "unknown", "update", "updater",
    "utility", "version", "web", "win", "win32", "win64", "windows", "worker",
    "x64", "x86",
}

# Built-in OS plumbing services/binaries that should NOT trigger noisy broad OS CVE matches
_GENERIC_OS_BINARIES = {
    "svchost", "lsass", "services", "spoolsv", "wininit", "csrss", "smss", "dwm",
    "taskhostw", "dllhost", "searchindexer", "sgrmbroker", "msdtc", "vds", "vssvc",
    "wmiprvse", "msiexec", "trustedinstaller", "tiworker", "systemd", "dbus-daemon",
}

# Curated service-name / daemon aliases mapping OS service names -> CVE product names
_SERVICE_ALIASES: dict[str, set[str]] = {
    "ssh": {"openssh"},
    "sshd": {"openssh"},
    "openssh-server": {"openssh"},
    "nginx": {"nginx"},
    "httpd": {"apache http server", "http server"},
    "apache2": {"apache http server", "http server"},
    "mysql": {"mysql"},
    "mysqld": {"mysql"},
    "mariadb": {"mariadb"},
    "postgresql": {"postgresql"},
    "postgres": {"postgresql"},
    "redis": {"redis"},
    "redis-server": {"redis"},
    "mongod": {"mongodb"},
    "mongodb": {"mongodb"},
    "docker": {"docker", "docker engine"},
    "dockerd": {"docker", "docker engine"},
    "com.docker.service": {"docker desktop", "docker engine", "docker"},
    "w3svc": {"internet information services", "iis"},
    "mssqlserver": {"sql server"},
    "openvpn": {"openvpn"},
    "openvpnservice": {"openvpn"},
    "tailscaled": {"tailscale"},
    "grafana-server": {"grafana"},
    "jenkins": {"jenkins"},
    "gitlab-runner": {"gitlab runner"},
    "tomcat": {"apache tomcat"},
    "tomcat9": {"apache tomcat"},
    "tomcat10": {"apache tomcat"},
    "haproxy": {"haproxy"},
    "bind9": {"bind"},
    "named": {"bind"},
    "postfix": {"postfix"},
    "exim4": {"exim"},
    "dovecot": {"dovecot"},
    "smbd": {"samba"},
    "samba": {"samba"},
    "vsftpd": {"vsftpd"},
    "proftpd": {"proftpd"},
    "splunkd": {"splunk"},
    "elastic": {"elasticsearch"},
    "elasticsearch": {"elasticsearch"},
    "kibana": {"kibana"},
    "postgres16": {"postgresql"},
    "edgeupdate": {"microsoft edge"},
    "gupdate": {"google chrome", "chromium"},
}

_NON_ALNUM_RE = re.compile(r"[^a-z0-9]+")


@lru_cache(maxsize=65536)
def _normalize_text(raw: str) -> str:
    return _NON_ALNUM_RE.sub(" ", (raw or "").lower()).strip()


@lru_cache(maxsize=65536)
def _meaningful_tokens(raw: str) -> frozenset[str]:
    return frozenset(
        tok
        for tok in _normalize_text(raw).split()
        if len(tok) >= 3 and tok not in _STOPWORDS
    )


def _extract_exe_stem(raw_path: str) -> str:
    """Extract lowercase binary stem from a service command line or path."""
    cleaned = (raw_path or "").strip()
    if not cleaned:
        return ""
    if cleaned.startswith('"') and '"' in cleaned[1:]:
        exe = cleaned[1 : cleaned.index('"', 1)]
    else:
        exe = cleaned.split()[0]
    stem = Path(exe.replace("\\", "/")).stem.lower()
    return stem


def _strip_service_suffix(name: str) -> str:
    lower = (name or "").strip().lower()
    if lower.endswith(".service"):
        lower = lower[:-8]
    if "@" in lower:
        lower = lower.split("@", 1)[0]
    return lower


def _is_generic_os_service(svc: dict) -> bool:
    exe_stem = _extract_exe_stem(str(svc.get("executable_path") or ""))
    if exe_stem in _GENERIC_OS_BINARIES:
        return True
    svc_stem = _strip_service_suffix(str(svc.get("name") or ""))
    if svc_stem.startswith("systemd-"):
        return True
    vendor_norm = _normalize_text(str(svc.get("vendor") or ""))
    raw_path_lower = str(svc.get("executable_path") or "").lower()
    # Skip built-in Windows System32 services signed by Microsoft unless explicitly mapped (e.g. sshd/w3svc)
    if (
        "\\windows\\system32\\" in raw_path_lower
        and "microsoft" in vendor_norm
        and svc_stem not in _SERVICE_ALIASES
    ):
        return True
    return False


def _service_matches_product(svc: dict, cve_vendor: str, cve_product: str) -> tuple[bool, str]:
    """Strictly verify whether a service entry corresponds to (cve_vendor, cve_product)."""
    prod_norm = _normalize_text(cve_product)
    prod_tokens = _meaningful_tokens(cve_product)
    if not prod_norm or not prod_tokens:
        return False, ""

    svc_name_stem = _strip_service_suffix(str(svc.get("name") or ""))
    svc_name_norm = _normalize_text(svc_name_stem)
    svc_disp_norm = _normalize_text(str(svc.get("display_name") or ""))
    svc_exe_stem = _normalize_text(_extract_exe_stem(str(svc.get("executable_path") or "")))
    svc_vendor_norm = _normalize_text(str(svc.get("vendor") or ""))

    alias_phrases = set()
    for key in (svc_name_stem, svc_exe_stem):
        if key in _SERVICE_ALIASES:
            alias_phrases |= _SERVICE_ALIASES[key]

    svc_identities = [x for x in (svc_name_norm, svc_disp_norm, svc_exe_stem) if x] + [
        _normalize_text(p) for p in alias_phrases
    ]
    svc_all_tokens = (
        _meaningful_tokens(svc_name_norm)
        | _meaningful_tokens(svc_disp_norm)
        | _meaningful_tokens(svc_exe_stem)
    )
    for phrase in alias_phrases:
        svc_all_tokens |= _meaningful_tokens(phrase)

    if not svc_all_tokens:
        return False, ""

    cve_vendor_tokens = _meaningful_tokens(cve_vendor)
    svc_vendor_tokens = _meaningful_tokens(svc_vendor_norm) | _meaningful_tokens(svc_disp_norm)
    vendor_match = bool(cve_vendor_tokens and svc_vendor_tokens and (cve_vendor_tokens & svc_vendor_tokens))
    # Detect explicit vendor contradiction (e.g. Microsoft "Sense" vs Qlik "Sense")
    svc_publisher_tokens = {
        tok for tok in _normalize_text(svc_vendor_norm).split() if len(tok) >= 3
    } - {"corp", "corporation", "inc", "llc", "ltd", "gmbh", "software", "technologies"}
    cve_publisher_tokens = {
        tok for tok in _normalize_text(cve_vendor).split() if len(tok) >= 3
    } - {"corp", "corporation", "inc", "llc", "ltd", "gmbh", "software", "technologies"}
    vendor_conflict = bool(
        cve_publisher_tokens
        and svc_publisher_tokens
        and not (cve_publisher_tokens & svc_publisher_tokens)
    )

    # 1. Exact identity match (require no explicit vendor conflict on single-word generic names like "Sense")
    if prod_norm in svc_identities and len(prod_norm) >= 4:
        if len(prod_tokens) == 1 and vendor_conflict and not alias_phrases:
            return False, ""
        return True, "exact_service_product_match"

    # Different component of a similarly named product (e.g. Intel "Performance Counter Monitor" vs PerfHost)
    if names_different_component(cve_product, svc_identities, vendor_match):
        return False, ""

    if len(prod_tokens) >= 2 and prod_tokens.issubset(svc_all_tokens):
        return True, "multi_token_service_product_match"

    if len(prod_tokens) == 1:
        tok = next(iter(prod_tokens))
        if len(tok) >= 5 and tok in svc_all_tokens:
            if tok in (svc_name_norm, svc_exe_stem) or vendor_match:
                return True, "service_token_and_vendor_or_name_match"

    return False, ""


@lru_cache(maxsize=65536)
def _parse_cpe_ranges(raw_json: str) -> list[dict]:
    try:
        parsed = json.loads(raw_json or "[]")
        return parsed if isinstance(parsed, list) else []
    except json.JSONDecodeError:
        return []


def match_services_against_cves(
    services_list: list[dict],
    cves: list[dict],
) -> list[CveServiceMatch]:
    """Deterministically match discovered OS services against stored CVEs with version checks."""
    matches: list[CveServiceMatch] = []
    seen_pairs: set[tuple[str, str, str]] = set()

    for svc in services_list:
        if _is_generic_os_service(svc):
            continue

        svc_name = str(svc.get("name") or "").strip()
        svc_disp = str(svc.get("display_name") or "").strip()
        svc_status = str(svc.get("status") or "").strip()
        svc_ver = str(svc.get("version") or "").strip()
        is_package = svc_name.endswith(".service")
        svc_check_ver = comparable_version(svc_ver, is_package)
        svc_vendor = str(svc.get("vendor") or "").strip()
        svc_path = str(svc.get("executable_path") or "").strip()

        for cve in cves:
            cve_id = str(cve.get("cve_id") or "").strip().upper()
            if not cve_id:
                continue

            pair_key = (svc_name.lower(), svc_ver, cve_id)
            if pair_key in seen_pairs:
                continue

            cpe_ranges = _parse_cpe_ranges(str(cve.get("cpe_ranges_json") or "[]"))
            matched = False
            confidence = "MEDIUM"
            version_verified = False
            reason = ""
            affected_range = "unspecified_in_feed"

            # Path A: Structured NVD CPE vendor/product + exact version range
            if cpe_ranges:
                product_ranges: list[dict] = []
                prod_reason = ""
                for cpe in cpe_ranges:
                    ok, hit_reason = _service_matches_product(
                        svc,
                        str(cpe.get("vendor") or ""),
                        str(cpe.get("product") or ""),
                    )
                    if ok:
                        product_ranges.append(cpe)
                        prod_reason = prod_reason or hit_reason
                if product_ranges:
                    ver_result, affected_range = evaluate_cpe_ranges(svc_check_ver, product_ranges)
                    if ver_result is False or is_outdated_candidate(cve_id, ver_result):
                        # Proven safe by structured CPE data, or too old to report without proof -> skip Path B
                        continue
                    matched = True
                    if ver_result is True:
                        confidence = "HIGH"
                        version_verified = True
                        reason = f"cpe_{prod_reason}_and_version_in_range"
                    else:
                        reason = f"cpe_{prod_reason}_version_unverified"

            # Path B: CISA KEV / CVE vendor + product + description version bound check
            if not matched:
                cve_vendor = str(cve.get("vendor") or "")
                cve_product = str(cve.get("product") or "")
                ok, prod_reason = _service_matches_product(svc, cve_vendor, cve_product)
                if not ok:
                    continue

                ver_result, range_label = check_description_version(
                    svc_check_ver,
                    str(cve.get("description") or ""),
                )
                if ver_result is False or is_outdated_candidate(cve_id, ver_result):
                    continue

                matched = True
                if ver_result is True:
                    confidence = "HIGH"
                    version_verified = True
                    reason = f"{prod_reason}_and_description_version_match"
                    affected_range = range_label
                else:
                    confidence = "MEDIUM"
                    version_verified = False
                    reason = f"{prod_reason}_version_unverified"
                    affected_range = range_label

            # Debian/Ubuntu/RHEL backport fixes without changing the version, so the range proves nothing
            if version_verified and is_distro_patched_version(svc_ver, is_distro_package=svc_name.endswith(".service") and not svc_path):
                confidence = "MEDIUM"
                version_verified = False
                reason = f"{reason}_distro_backport_possible"

            if matched:
                seen_pairs.add(pair_key)
                matches.append(
                    CveServiceMatch(
                        service_name=svc_name,
                        service_display_name=svc_disp,
                        service_status=svc_status,
                        service_version=svc_ver,
                        service_vendor=svc_vendor,
                        service_path=svc_path,
                        cve_id=cve_id,
                        cve_sources=str(cve.get("sources") or ""),
                        cve_vendor=str(cve.get("vendor") or ""),
                        cve_product=str(cve.get("product") or ""),
                        severity=str(cve.get("severity") or ""),
                        cvss_score=cve.get("cvss_score"),
                        epss_score=cve.get("epss_score"),
                        in_cisa_kev=bool(cve.get("in_cisa_kev", 0)),
                        known_ransomware=bool(cve.get("known_ransomware", 0)),
                        match_confidence=confidence,
                        version_verified=version_verified,
                        match_reason=reason,
                        affected_range=affected_range,
                        required_action=str(cve.get("required_action") or ""),
                        description=str(cve.get("description") or ""),
                    )
                )

    return sorted(
        matches,
        key=lambda m: (
            0 if m.match_confidence == "HIGH" else 1,
            0 if m.in_cisa_kev else 1,
            -(m.epss_score or 0.0),
            -(m.cvss_score or 0.0),
            m.service_name.lower(),
            m.cve_id,
        ),
    )
