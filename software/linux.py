"""Linux running-software collector using /proc + ps and dpkg/rpm/apk package version lookup."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

from software.models import RunningSoftware


def _lookup_package_info(exe_path: str, cache: dict[str, tuple[str, str]]) -> tuple[str, str]:
    """Resolve a Linux binary path to (package_name, version) using dpkg, rpm, or apk."""
    if not exe_path:
        return "", ""
    if exe_path in cache:
        return cache[exe_path]

    pkg_name = ""
    version = ""

    try:
        # Debian / Ubuntu
        if shutil.which("dpkg") and shutil.which("dpkg-query"):
            owner = subprocess.run(
                ["dpkg", "-S", exe_path],
                capture_output=True,
                text=True,
                timeout=3,
                check=False,
            )
            if owner.returncode == 0 and ":" in owner.stdout:
                pkg_name = owner.stdout.splitlines()[0].split(":", 1)[0].strip()
                ver = subprocess.run(
                    ["dpkg-query", "-W", "-f=${Version}", pkg_name],
                    capture_output=True,
                    text=True,
                    timeout=3,
                    check=False,
                )
                if ver.returncode == 0:
                    version = ver.stdout.strip()

        # RHEL / Rocky / CentOS / Fedora
        elif shutil.which("rpm"):
            res = subprocess.run(
                ["rpm", "-qf", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}", exe_path],
                capture_output=True,
                text=True,
                timeout=3,
                check=False,
            )
            if res.returncode == 0 and "\t" in res.stdout:
                pkg_name, version = res.stdout.strip().split("\t", 1)

        # Alpine Linux
        elif shutil.which("apk"):
            res = subprocess.run(
                ["apk", "info", "--who-owns", exe_path],
                capture_output=True,
                text=True,
                timeout=3,
                check=False,
            )
            if res.returncode == 0 and "is owned by" in res.stdout:
                owned = res.stdout.split("is owned by", 1)[1].strip()
                parts = owned.rsplit("-", 2)
                if len(parts) >= 2:
                    pkg_name = parts[0]
                    version = "-".join(parts[1:])
    except (OSError, subprocess.SubprocessError):
        pass

    cache[exe_path] = (pkg_name, version)
    return pkg_name, version


def fetch_running_software_linux() -> list[RunningSoftware]:
    """Collect deduplicated running software with package names and versions on Linux."""
    proc = subprocess.run(
        ["ps", "-eo", "pid=,comm="],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )

    groups: dict[str, dict] = {}
    pkg_cache: dict[str, tuple[str, str]] = {}

    for line in proc.stdout.splitlines():
        parts = line.strip().split(None, 1)
        if len(parts) != 2 or not parts[0].isdigit():
            continue

        pid = int(parts[0])
        comm = parts[1].strip()

        # Try resolving the actual executable path from /proc/<pid>/exe
        exe_path = ""
        try:
            exe_path = os.readlink(f"/proc/{pid}/exe")
            # Strip Linux '(deleted)' suffix if binary was upgraded while running
            if exe_path.endswith(" (deleted)"):
                exe_path = exe_path[: -len(" (deleted)")]
        except OSError:
            pass

        key = exe_path or f"comm:{comm}"
        if key not in groups:
            pkg_name, version = _lookup_package_info(exe_path, pkg_cache)
            executable = Path(exe_path).name if exe_path else comm
            groups[key] = {
                "name": pkg_name or executable,
                "executable": executable,
                "version": version,
                "vendor": "",
                "package_name": pkg_name,
                "path": exe_path,
                "pids": [],
            }
        groups[key]["pids"].append(pid)

    results: list[RunningSoftware] = []
    for item in groups.values():
        pids = sorted(item["pids"])
        results.append(
            RunningSoftware(
                name=item["name"],
                executable=item["executable"],
                version=item["version"],
                vendor=item["vendor"],
                package_name=item["package_name"],
                path=item["path"],
                pids=pids,
                instance_count=len(pids),
            )
        )
    return results
