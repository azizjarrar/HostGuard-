"""Linux service collector using systemctl + dpkg/rpm/apk package version lookup (stdlib only)."""

from __future__ import annotations

import shutil
import subprocess

from services.models import SystemService


def _get_unit_enabled_states() -> dict[str, str]:
    """Map unit_name -> enabled/disabled/static via `systemctl list-unit-files`."""
    states: dict[str, str] = {}
    proc = subprocess.run(
        ["systemctl", "list-unit-files", "--type=service", "--no-legend", "--no-pager"],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    for line in proc.stdout.splitlines():
        parts = line.split()
        if len(parts) >= 2:
            states[parts[0]] = parts[1].lower()
    return states


def _get_installed_packages_map() -> dict[str, str]:
    """Build a fast package_name -> version map from dpkg, rpm, or apk (1 subprocess call)."""
    pkg_map: dict[str, str] = {}
    if shutil.which("dpkg-query"):
        proc = subprocess.run(
            ["dpkg-query", "-W", "-f=${Package}\t${Version}\n"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        for line in proc.stdout.splitlines():
            if "\t" in line:
                pkg, ver = line.split("\t", 1)
                pkg_map[pkg.strip().lower()] = ver.strip()
        return pkg_map

    if shutil.which("rpm"):
        proc = subprocess.run(
            ["rpm", "-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\n"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        for line in proc.stdout.splitlines():
            if "\t" in line:
                pkg, ver = line.split("\t", 1)
                pkg_map[pkg.strip().lower()] = ver.strip()
        return pkg_map

    return pkg_map


def _lookup_pkg_version(unit_name: str, pkg_map: dict[str, str]) -> tuple[str | None, str | None]:
    stem = unit_name.lower()
    if stem.endswith(".service"):
        stem = stem[:-8]
    if "@" in stem:
        stem = stem.split("@", 1)[0]

    candidates = [stem]
    if stem == "ssh" or stem == "sshd":
        candidates.extend(["openssh-server", "openssh"])
    elif stem == "httpd":
        candidates.extend(["apache2", "httpd"])
    elif stem == "docker":
        candidates.extend(["docker-ce", "docker.io", "docker"])

    for cand in candidates:
        if cand in pkg_map:
            return pkg_map[cand], cand
    return None, None


def fetch_services_linux() -> list[SystemService]:
    """Collect installed/active Linux services via systemd (or sysv `service` fallback)."""
    results: list[SystemService] = []
    pkg_map = _get_installed_packages_map()

    if shutil.which("systemctl"):
        enabled_map = _get_unit_enabled_states()
        proc = subprocess.run(
            ["systemctl", "list-units", "--type=service", "--all", "--no-legend", "--no-pager"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        seen: set[str] = set()
        for line in proc.stdout.splitlines():
            cleaned = line.lstrip("●* ").strip()
            parts = cleaned.split(None, 4)
            if len(parts) < 4:
                continue
            unit = parts[0]
            active_state = parts[2].lower()
            sub_state = parts[3].lower()
            desc = parts[4].strip() if len(parts) > 4 else None
            seen.add(unit)

            version, pkg_name = _lookup_pkg_version(unit, pkg_map)
            status = sub_state if sub_state in ("running", "exited", "dead", "failed") else active_state
            results.append(
                SystemService(
                    name=unit,
                    display_name=desc,
                    status=status,
                    start_mode=enabled_map.get(unit),
                    version=version,
                    vendor=pkg_name,
                    executable_path=None,
                    account=None,
                    pid=None,
                )
            )

        for unit, start_mode in enabled_map.items():
            if unit not in seen:
                version, pkg_name = _lookup_pkg_version(unit, pkg_map)
                results.append(
                    SystemService(
                        name=unit,
                        display_name=None,
                        status="inactive",
                        start_mode=start_mode,
                        version=version,
                        vendor=pkg_name,
                        executable_path=None,
                        account=None,
                        pid=None,
                    )
                )
        return results

    if shutil.which("service"):
        proc = subprocess.run(
            ["service", "--status-all"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        combined = proc.stdout + "\n" + proc.stderr
        for line in combined.splitlines():
            line = line.strip()
            if not line.startswith("["):
                continue
            marker = line[1:4].strip()
            name = line[5:].strip()
            if not name:
                continue
            version, pkg_name = _lookup_pkg_version(name, pkg_map)
            status = "running" if marker == "+" else ("stopped" if marker == "-" else "unknown")
            results.append(
                SystemService(
                    name=name,
                    display_name=None,
                    status=status,
                    start_mode=None,
                    version=version,
                    vendor=pkg_name,
                    executable_path=None,
                    account=None,
                    pid=None,
                )
            )

    return results
