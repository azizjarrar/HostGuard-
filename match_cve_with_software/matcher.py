"""High-accuracy deterministic CVE-to-software matcher (zero AI, strict false-positive guards)."""

from __future__ import annotations

import json
import re
from functools import lru_cache

from match_cve_with_software.models import CveSoftwareMatch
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

# Generic words that MUST NEVER match a software product on their own
_STOPWORDS = {
    "a", "an", "and", "app", "application", "applications", "agent", "background",
    "browser", "client", "cloud", "com", "common", "component", "console", "control",
    "core", "corp", "corporation", "daemon", "desktop", "device", "driver", "edition",
    "engine", "enterprise", "exe", "for", "framework", "foundation", "gmbh", "helper",
    "host", "inc", "intel", "launcher", "lib", "library", "linux", "llc", "ltd",
    "manager", "microsoft", "module", "monitor", "net", "network", "of", "online",
    "operating", "os", "panel", "platform", "process", "pro", "product", "program",
    "project", "runtime", "security", "server", "service", "services", "setup",
    "shell", "software", "standard", "suite", "support", "system", "the", "tool",
    "tools", "tray", "unknown", "update", "updater", "utility", "version", "web",
    "win", "win32", "win64", "windows", "worker", "x64", "x86",
}

# Built-in OS kernel/system binaries that should NOT trigger broad OS CVE false positives
_OS_SYSTEM_EXECUTABLES = {
    "svchost", "csrss", "lsass", "smss", "wininit", "winlogon", "services",
    "dwm", "explorer", "conhost", "dllhost", "sihost", "taskhostw", "runtimebroker",
    "fontdrvhost", "spoolsv", "searchhost", "system", "idle", "registry",
    "memory compression", "systemd", "kthreadd", "kworker", "ksoftirqd", "init",
}

# High-precision canonical aliases where binaries/installers use a different name than CVE feeds
_PRODUCT_ALIASES: dict[str, set[str]] = {
    "chrome": {"google chrome", "chromium", "chromium v8"},
    "msedge": {"microsoft edge", "edge"},
    "httpd": {"apache http server", "http server"},
    "apache2": {"apache http server", "http server"},
    "sshd": {"openssh"},
    "postgres": {"postgresql"},
    "mysqld": {"mysql"},
    "mariadbd": {"mariadb"},
    "redis-server": {"redis"},
    "node": {"node.js", "nodejs"},
    "dockerd": {"docker", "docker engine"},
    "code": {"visual studio code"},
}

_NON_ALNUM_RE = re.compile(r"[^a-z0-9]+")


@lru_cache(maxsize=65536)
def _normalize_text(raw: str) -> str:
    """Lowercase and collapse non-alphanumeric separators to single spaces."""
    return _NON_ALNUM_RE.sub(" ", (raw or "").lower()).strip()


@lru_cache(maxsize=65536)
def _meaningful_tokens(raw: str) -> frozenset[str]:
    """Return meaningful lowercase tokens (length >= 3, excluding generic stopwords)."""
    return frozenset(
        tok
        for tok in _normalize_text(raw).split()
        if len(tok) >= 3 and tok not in _STOPWORDS
    )


def _strip_exe_ext(executable: str) -> str:
    lower = (executable or "").strip().lower()
    if lower.endswith(".exe"):
        return lower[:-4]
    return lower


def _is_generic_os_binary(software: dict) -> bool:
    exe_stem = _strip_exe_ext(str(software.get("executable", "")))
    name_norm = _normalize_text(str(software.get("name", "")))
    if exe_stem in _OS_SYSTEM_EXECUTABLES:
        return True
    if name_norm in ("microsoft windows operating system", "windows operating system"):
        return True
    return False


def _product_matches(software: dict, cve_vendor: str, cve_product: str) -> tuple[bool, str]:
    """Strictly verify whether a software entry corresponds to (cve_vendor, cve_product)."""
    prod_norm = _normalize_text(cve_product)
    prod_tokens = _meaningful_tokens(cve_product)
    if not prod_norm or not prod_tokens:
        return False, ""

    sw_name_norm = _normalize_text(str(software.get("name", "")))
    sw_exe_stem = _normalize_text(_strip_exe_ext(str(software.get("executable", ""))))
    sw_pkg_norm = _normalize_text(str(software.get("package_name", "")))
    sw_vendor_norm = _normalize_text(str(software.get("vendor", "")))

    # Combine software identity tokens (plus curated canonical aliases like chrome -> chromium)
    alias_phrases = _PRODUCT_ALIASES.get(sw_exe_stem, set())
    sw_identities = [x for x in (sw_name_norm, sw_exe_stem, sw_pkg_norm) if x] + [
        _normalize_text(p) for p in alias_phrases
    ]
    sw_all_tokens = (
        _meaningful_tokens(sw_name_norm)
        | _meaningful_tokens(sw_exe_stem)
        | _meaningful_tokens(sw_pkg_norm)
    )
    for phrase in alias_phrases:
        sw_all_tokens |= _meaningful_tokens(phrase)
    if not sw_all_tokens:
        return False, ""

    # Vendor check (when both sides report a vendor)
    cve_vendor_tokens = _meaningful_tokens(cve_vendor)
    sw_vendor_tokens = _meaningful_tokens(sw_vendor_norm) | _meaningful_tokens(sw_name_norm)
    vendor_match = bool(cve_vendor_tokens and sw_vendor_tokens and (cve_vendor_tokens & sw_vendor_tokens))

    # 1. Exact identity match on full product phrase (e.g. "google chrome" == "google chrome", "nginx" == "nginx")
    if prod_norm in sw_identities and len(prod_norm) >= 4:
        return True, "exact_product_match"

    # Different component of a similarly named product (e.g. MongoDB "Python Driver" vs Python itself)
    if names_different_component(cve_product, sw_identities, vendor_match):
        return False, ""

    # 2. Multi-word product phrase where ALL meaningful product tokens appear in software identity
    #    (e.g. CVE product "Chrome" + vendor "Google" matching "Google Chrome")
    if len(prod_tokens) >= 2 and prod_tokens.issubset(sw_all_tokens):
        return True, "multi_token_product_match"

    # 3. Single specific product token (len >= 5, e.g. "nginx", "chrome", "openssh", "electron", "postgres")
    #    matched as a whole token AND either exact executable/package match OR vendor corroborated
    if len(prod_tokens) == 1:
        tok = next(iter(prod_tokens))
        if len(tok) >= 5 and tok in sw_all_tokens:
            if tok in (sw_exe_stem, sw_pkg_norm) or vendor_match:
                return True, "token_and_vendor_or_binary_match"

    return False, ""


def _version_for(software: dict, cve_product: str) -> str:
    """Return the installed version only if it really is the version of cve_product.

    On Windows the version comes from the file's metadata: bash.exe shipped inside Git reports GIT's version.
    """
    version = str(software.get("version", "")).strip()
    if software.get("package_name"):
        return version
    product_tokens = _meaningful_tokens(cve_product)
    exe_stem = _strip_exe_ext(str(software.get("executable", "")))
    name_tokens = _meaningful_tokens(str(software.get("name", "")))
    if name_tokens and exe_stem in product_tokens and not product_tokens & name_tokens:
        return ""
    return comparable_version(version, is_package=False)


@lru_cache(maxsize=65536)
def _parse_cpe_ranges(raw_json: str) -> list[dict]:
    try:
        parsed = json.loads(raw_json or "[]")
        return parsed if isinstance(parsed, list) else []
    except json.JSONDecodeError:
        return []


def match_software_against_cves(
    software_list: list[dict],
    cves: list[dict],
) -> list[CveSoftwareMatch]:
    """Deterministically match running software inventory against stored CVEs with version checks."""
    matches: list[CveSoftwareMatch] = []
    seen_pairs: set[tuple[str, str, str]] = set()

    for sw in software_list:
        if _is_generic_os_binary(sw):
            continue

        sw_name = str(sw.get("name", "")).strip()
        sw_exe = str(sw.get("executable", "")).strip()
        sw_ver = str(sw.get("version", "")).strip()
        sw_vendor = str(sw.get("vendor", "")).strip()
        sw_path = str(sw.get("path", "")).strip()

        for cve in cves:
            cve_id = str(cve.get("cve_id", "")).strip().upper()
            if not cve_id:
                continue

            pair_key = (sw_name.lower(), sw_ver, cve_id)
            if pair_key in seen_pairs:
                continue

            cpe_ranges = _parse_cpe_ranges(str(cve.get("cpe_ranges_json", "[]")))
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
                    ok, hit_reason = _product_matches(
                        sw,
                        str(cpe.get("vendor") or ""),
                        str(cpe.get("product") or ""),
                    )
                    if ok:
                        product_ranges.append(cpe)
                        prod_reason = prod_reason or hit_reason
                if product_ranges:
                    ver_result, affected_range = evaluate_cpe_ranges(
                        _version_for(sw, product_ranges[0].get("product", "")), product_ranges
                    )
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

            # --- Path B: CISA KEV / CVE vendor + product + description version bound check ---
            if not matched:
                cve_vendor = str(cve.get("vendor", ""))
                cve_product = str(cve.get("product", ""))
                ok, prod_reason = _product_matches(sw, cve_vendor, cve_product)
                if not ok:
                    continue

                ver_result, range_label = check_description_version(
                    _version_for(sw, cve_product),
                    str(cve.get("description", "")),
                )
                if ver_result is False or is_outdated_candidate(cve_id, ver_result):
                    # Installed version is newer than the fix -> skip false positive!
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
            if version_verified and is_distro_patched_version(sw_ver, is_distro_package=bool(sw.get("package_name"))):
                confidence = "MEDIUM"
                version_verified = False
                reason = f"{reason}_distro_backport_possible"

            if matched:
                seen_pairs.add(pair_key)
                matches.append(
                    CveSoftwareMatch(
                        software_name=sw_name,
                        software_executable=sw_exe,
                        software_version=sw_ver,
                        software_vendor=sw_vendor,
                        software_path=sw_path,
                        cve_id=cve_id,
                        cve_sources=str(cve.get("sources", "")),
                        cve_vendor=str(cve.get("vendor", "")),
                        cve_product=str(cve.get("product", "")),
                        severity=str(cve.get("severity", "")),
                        cvss_score=cve.get("cvss_score"),
                        epss_score=cve.get("epss_score"),
                        in_cisa_kev=bool(cve.get("in_cisa_kev", 0)),
                        known_ransomware=bool(cve.get("known_ransomware", 0)),
                        match_confidence=confidence,
                        version_verified=version_verified,
                        match_reason=reason,
                        affected_range=affected_range,
                        required_action=str(cve.get("required_action", "")),
                        description=str(cve.get("description", "")),
                    )
                )

    # Sort: HIGH confidence first, then CISA KEV, then highest EPSS/CVSS
    return sorted(
        matches,
        key=lambda m: (
            0 if m.match_confidence == "HIGH" else 1,
            0 if m.in_cisa_kev else 1,
            -(m.epss_score or 0.0),
            -(m.cvss_score or 0.0),
            m.software_name.lower(),
            m.cve_id,
        ),
    )
