"""Shared product-identity guard for the software and service CVE matchers."""

from __future__ import annotations

import re
from datetime import datetime, timezone

_NON_ALNUM_RE = re.compile(r"[^a-z0-9]+")

# Words that turn "<product>" into a DIFFERENT product ("Python" vs MongoDB's "Python Driver").
_COMPONENT_QUALIFIERS = {
    "addon", "agent", "api", "binding", "bindings", "client", "connector", "console", "dashboard",
    "desktop", "driver", "exporter", "extension", "framework", "gateway", "helper", "integration",
    "lib", "library", "manager", "module", "monitor", "operator", "plugin", "proxy", "sdk", "tool",
    "tools", "toolkit", "wrapper",
}


def names_different_component(cve_product: str, identities: list[str], vendor_match: bool) -> bool:
    """True when the CVE names a component (driver, plugin, agent...) that the installed item is not.

    A matching vendor is accepted, so "TeamViewer Client" by TeamViewer still matches an app named "TeamViewer".
    """
    if vendor_match:
        return False
    qualifiers = set(_NON_ALNUM_RE.sub(" ", cve_product.lower()).split()) & _COMPONENT_QUALIFIERS
    if not qualifiers:
        return False
    own_words = {word for text in identities for word in _NON_ALNUM_RE.sub(" ", text.lower()).split()}
    return not qualifiers <= own_words


# Default file versions that build tools stamp on apps whose author never set one
_PLACEHOLDER_VERSIONS = {"0.0.0", "0.0.0.0", "1.0.0", "1.0.0.0"}
_CVE_YEAR_RE = re.compile(r"^CVE-(\d{4})-", re.IGNORECASE)
MAX_UNVERIFIED_CVE_AGE_YEARS = 2


def comparable_version(version: str, is_package: bool) -> str:
    """Return the version, or '' (unknown) when it is only a build-tool placeholder."""
    return "" if not is_package and version.strip() in _PLACEHOLDER_VERSIONS else version


def is_outdated_candidate(cve_id: str, version_result: bool | None) -> bool:
    """True for old CVEs whose version could not be checked.

    Old exploited CVEs (Log4Shell, Shellshock...) are only worth reporting with version evidence.
    """
    if version_result is not None:
        return False
    match = _CVE_YEAR_RE.match(cve_id)
    return bool(match) and datetime.now(timezone.utc).year - int(match.group(1)) > MAX_UNVERIFIED_CVE_AGE_YEARS
