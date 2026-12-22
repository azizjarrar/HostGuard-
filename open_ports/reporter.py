"""Reporter for HostGuard open-ports snapshots (atomic JSON output under data/)."""

from __future__ import annotations

import json
import os
import tempfile
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

from open_ports.models import OpenPort

DEFAULT_OPEN_PORTS_JSON_PATH = Path("data/open_ports.json")


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def report_open_ports(
    ports: list[OpenPort],
    os_name: str,
    output_path: Path | str = DEFAULT_OPEN_PORTS_JSON_PATH,
) -> dict:
    """Atomically write the current list of open listening ports to a fresh JSON snapshot.

    Because each report writes a clean fresh copy:
      - Newly opened ports are automatically added.
      - Closed ports are automatically removed.
    """
    target = Path(output_path)
    target.parent.mkdir(parents=True, exist_ok=True)

    payload = {
        "generated_at": _utc_now_iso(),
        "os": os_name.lower(),
        "total_open_ports": len(ports),
        "open_ports": [asdict(port) for port in ports],
    }

    encoded = json.dumps(payload, indent=2, ensure_ascii=False).encode("utf-8")

    # Atomic write: write to temp file in same directory, flush, fsync, close, then os.replace
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=target.parent,
            prefix=".open_ports_",
            suffix=".tmp",
            delete=False,
        ) as tmp_file:
            tmp_path = Path(tmp_file.name)
            tmp_file.write(encoded)
            tmp_file.flush()
            os.fsync(tmp_file.fileno())
        os.replace(tmp_path, target)
    except Exception:
        if tmp_path and tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise

    return payload
