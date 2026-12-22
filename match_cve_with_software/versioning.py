"""Deterministic version parsing and range comparison (no AI, zero external dependencies).

Rule of thumb: every check returns True / False only when it can be PROVEN from the two versions.
Anything ambiguous (unparsable bound, different versioning scheme, vendor-specific suffix) returns None,
which callers report as an unverified candidate instead of a confirmed (or ruled out) vulnerability.
"""

from __future__ import annotations

import re

# Matches standard dotted numeric versions like "131.0.6778.85", "2.4.62", "10.0.26100"
_VERSION_NUM_RE = re.compile(r"(\d+(?:\.\d+){1,5})")
# Whole-string integer versions such as "9" or "v22" (4+ digits look like a year/build, not a version)
_INTEGER_VERSION_RE = re.compile(r"^[vV]?(\d{1,3})$")
# Feed bounds must START with a version, so "2026-04-06" (a date) is never read as "04.06" or similar
_BOUND_RE = re.compile(r"^[vV]?(\d+(?:\.\d+){1,5})")

_PATCH_SUFFIX_RE = re.compile(r"^p(\d+)", re.IGNORECASE)                       # OpenSSH 9.6p1
_LETTER_SUFFIX_RE = re.compile(r"^([a-z]{1,2})(?![a-z0-9])", re.IGNORECASE)    # OpenSSL 1.1.1k / 1.0.2zg
_PRERELEASE_RE = re.compile(r"^[-._~+ ]?(rc|alpha|beta|preview|pre|dev|milestone|[abm](?=\d))", re.IGNORECASE)
_BUILD_SUFFIX_RE = re.compile(r"^-(\d+)$")                                     # 1.13.0-251

_CALVER_MIN_MAJOR = 1900

# Conservative version-bound patterns found in CVE descriptions (e.g. NVD / CISA KEV)
_VERSION_TOKEN = r"v?(\d+(?:\.\d+){1,4}(?:p\d+|[a-z](?![a-z0-9]))?)"
_DESC_BEFORE_RE = re.compile(
    r"(?:prior\s+to|before|earlier\s+than|versions?\s+<\s*)\s*(?:versions?\s+)?" + _VERSION_TOKEN,
    re.IGNORECASE,
)
_DESC_THROUGH_RE = re.compile(
    r"(?:through|up\s+to(?:\s+and\s+including)?|versions?\s*<=\s*)\s*" + _VERSION_TOKEN,
    re.IGNORECASE,
)
_DESC_RANGE_RE = re.compile(
    r"(?<![\d.])" + _VERSION_TOKEN + r"\s+(?:through|to|-)\s+" + _VERSION_TOKEN,
    re.IGNORECASE,
)

# Linux distributions backport security fixes WITHOUT changing the upstream version number
_DISTRO_REVISION_RE = re.compile(
    r"(ubuntu|[+~]deb\d|\+esm|\.el\d|\.fc\d|\.amzn\d|\.module[+_]el|-r\d+$)", re.IGNORECASE
)
# Vendor repositories (Docker, PostgreSQL PGDG...) that ship the real upstream version
_UPSTREAM_REPO_RE = re.compile(r"(~ubuntu\.|~debian\.|pgdg)", re.IGNORECASE)


def _strip_epoch(raw: str) -> str:
    text = (raw or "").strip()
    # Strip Debian epoch prefix like '1:9.6p1-3ubuntu13'
    if ":" in text and text.split(":", 1)[0].isdigit():
        text = text.split(":", 1)[1]
    return text


def _to_tuple(raw: str) -> tuple[int, ...]:
    return tuple(int(part) for part in raw.split("."))


def _split_version(raw: str, strict: bool = False) -> tuple[tuple[int, ...], str] | None:
    """Return (numeric tuple, text right after it), or None when no version can be read."""
    text = _strip_epoch(raw)
    if not text:
        return None
    integer = _INTEGER_VERSION_RE.match(text)
    if integer:
        return (int(integer.group(1)),), ""
    match = _BOUND_RE.match(text) if strict else _VERSION_NUM_RE.search(text)
    if not match:
        return None
    return _to_tuple(match.group(1)), text[match.end(1):]


def parse_version(raw: str) -> tuple[int, ...] | None:
    """Extract the leading numeric version tuple from a string, e.g. '1.24.0-1ubuntu1' -> (1, 24, 0)."""
    parsed = _split_version(raw)
    return parsed[0] if parsed else None


def compare_versions(a: tuple[int, ...], b: tuple[int, ...]) -> int:
    """Compare two version tuples by right-padding shorter tuple with zeros (-1, 0, or 1)."""
    max_len = max(len(a), len(b))
    pa = a + (0,) * (max_len - len(a))
    pb = b + (0,) * (max_len - len(b))
    if pa < pb:
        return -1
    if pa > pb:
        return 1
    return 0


def _suffix_rank(suffix: str) -> tuple[int, ...] | None:
    """Rank what follows the numbers: pre-release < nothing < p1/letter releases. None = not comparable."""
    text = suffix.strip()
    if not text:
        return (0,)
    if _PRERELEASE_RE.match(text):
        return (-1,)
    patch = _PATCH_SUFFIX_RE.match(text)
    if patch:
        return (int(patch.group(1)),)
    letters = _LETTER_SUFFIX_RE.match(text)
    if letters:
        return tuple(ord(ch) - ord("a") + 1 for ch in letters.group(1).lower())
    if text[0] in "-+~. _(":
        return (0,)     # Packaging revision or free text, not part of the upstream version
    return None


def compare_to_bound(installed_version: str, bound: str) -> int | None:
    """Compare an installed version with a CVE feed bound (-1, 0, 1), or None when not comparable."""
    inst = _split_version(installed_version)
    ref = _split_version(bound, strict=True)
    if inst is None or ref is None:
        return None
    inst_nums, inst_suffix = inst
    ref_nums, ref_suffix = ref

    # Different versioning schemes (e.g. 10.0.26100 vs calendar version 2026.4) cannot be ordered
    if (inst_nums[0] >= _CALVER_MIN_MAJOR) != (ref_nums[0] >= _CALVER_MIN_MAJOR):
        return None

    order = compare_versions(inst_nums, ref_nums)
    if order != 0:
        return order

    # Vendor build numbers after a dash are only comparable when both sides have one
    ref_build = _BUILD_SUFFIX_RE.match(ref_suffix)
    if ref_build:
        inst_build = _BUILD_SUFFIX_RE.match(inst_suffix)
        if not inst_build:
            return None
        return compare_versions((int(inst_build.group(1)),), (int(ref_build.group(1)),))

    inst_rank, ref_rank = _suffix_rank(inst_suffix), _suffix_rank(ref_suffix)
    if inst_rank is None or ref_rank is None:
        return None
    if inst_rank == ref_rank == (-1,):
        return 0 if inst_suffix.lower() == ref_suffix.lower() else None
    return compare_versions(inst_rank, ref_rank) if inst_rank != ref_rank else 0


def check_cpe_range(installed_version: str, cpe_range: dict) -> tuple[bool | None, str]:
    """Check whether installed_version falls inside a structured NVD CPE version range.

    Returns:
      - (True, range_label)   -> confirmed vulnerable
      - (False, range_label)  -> confirmed NOT vulnerable (patched or outside range)
      - (None, label)         -> cannot verify version (missing version, wildcard CPE, or unreadable bound)
    """
    if parse_version(installed_version) is None:
        return None, "installed_version_missing"

    exact = cpe_range.get("exact_version", "")
    if exact:
        order = compare_to_bound(installed_version, exact)
        return (None if order is None else order == 0), f"== {exact}"

    # (bound value, label operator, comparison results that keep us INSIDE the range)
    checks = [
        (cpe_range.get("version_start_inc", ""), ">=", (0, 1)),
        (cpe_range.get("version_start_exc", ""), ">", (1,)),
        (cpe_range.get("version_end_inc", ""), "<=", (-1, 0)),
        (cpe_range.get("version_end_exc", ""), "<", (-1,)),
    ]
    checks = [c for c in checks if c[0]]
    if not checks:
        return None, "wildcard_no_version_bound"

    label = " and ".join(f"{op} {bound}" for bound, op, _inside in checks)
    unverified = False
    for bound, _op, inside in checks:
        order = compare_to_bound(installed_version, bound)
        if order is None:
            unverified = True
        elif order not in inside:
            return False, label
    return (None if unverified else True), label


def evaluate_cpe_ranges(installed_version: str, cpe_ranges: list[dict]) -> tuple[bool | None, str]:
    """Combine every range listed for one product, independent of feed order.

    Any confirmed range wins; otherwise any unverifiable range keeps the CVE as a candidate;
    only when ALL ranges exclude the version is the software considered safe.
    """
    unverified_label = ""
    last_label = "unspecified_in_feed"
    for cpe in cpe_ranges:
        result, last_label = check_cpe_range(installed_version, cpe)
        if result is True:
            return True, last_label
        if result is None and not unverified_label:
            unverified_label = last_label
    if unverified_label:
        return None, unverified_label
    return False, last_label


def check_description_version(installed_version: str, description: str) -> tuple[bool | None, str]:
    """Conservatively check version bounds stated in CVE text (e.g. 'prior to 131.0.6778.85').

    Returns:
      - (True, label)   -> installed version falls inside every stated vulnerable bound
      - (False, label)  -> installed version is outside every stated bound
      - (None, label)   -> no reliable bound, or several release branches that disagree
    """
    if parse_version(installed_version) is None:
        return None, "installed_version_missing"

    text = description or ""
    if not text:
        return None, "no_description"

    # 1. Explicit ranges: "1.0.0 through 1.4.2"
    ranges = [
        {"version_start_inc": m.group(1), "version_end_inc": m.group(2)}
        for m in _DESC_RANGE_RE.finditer(text)
    ]
    if ranges:
        return evaluate_cpe_ranges(installed_version, ranges)

    # 2. Upper bounds: "prior to 131.0.6778.85" / "before 2.4.62" / "through 4.2.1"
    bounds = [{"version_end_exc": m.group(1)} for m in _DESC_BEFORE_RE.finditer(text)]
    bounds += [{"version_end_inc": m.group(1)} for m in _DESC_THROUGH_RE.finditer(text)]
    if not bounds:
        return None, "unspecified_in_feed"

    results = [check_cpe_range(installed_version, b) for b in bounds]
    label = " or ".join(dict.fromkeys(lbl for _res, lbl in results))
    verdicts = {res for res, _lbl in results}
    # "before 8.0.17, before 7.0.28" lists release branches: a mixed verdict proves nothing
    return (verdicts.pop() if len(verdicts) == 1 else None), label


def is_distro_patched_version(version: str, is_distro_package: bool = False) -> bool:
    """True when a Linux distro may have backported the fix without bumping the upstream version."""
    text = version or ""
    if _UPSTREAM_REPO_RE.search(text):
        return False
    return bool(_DISTRO_REVISION_RE.search(text)) or (is_distro_package and "-" in text)
