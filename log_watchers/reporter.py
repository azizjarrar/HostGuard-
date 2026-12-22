"""Dedicated reporter for HostGuard suspicious log batches (rolling JSONL + optional webhook).

This module is the SOLE writer for data/logs.jsonl.
"""

from __future__ import annotations

import json
import logging
import os
import tempfile
import threading
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

DEFAULT_LOG_REPORT_PATH = Path("data/logs.jsonl")
DEFAULT_MAX_BYTES = 100 * 1024 * 1024  # 100 MB
USER_AGENT = "HostGuard-SecurityAgent/0.1"

logger = logging.getLogger(__name__)


def utc_now_iso() -> str:
    """Return the current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).isoformat()


def _validate_webhook_url(url: str) -> str:
    """Validate that the webhook URL uses http:// or https:// with a valid host."""
    cleaned = url.strip()
    if not cleaned or any(ch.isspace() for ch in cleaned):
        raise ValueError(f"Invalid webhook URL: {url!r}")

    parsed = urllib.parse.urlparse(cleaned)
    if parsed.scheme.lower() not in ("http", "https"):
        raise ValueError(
            f"Webhook URL must use http:// or https:// scheme, got: {parsed.scheme!r}"
        )
    if not parsed.hostname:
        raise ValueError(f"Webhook URL must include a valid host: {url!r}")

    # Access parsed.port so invalid port values raise ValueError early.
    _ = parsed.port
    return cleaned


class RollingFileReporter:
    """Appends structured JSONL suspicious-log records while enforcing a strict FIFO byte cap."""

    def __init__(
        self,
        file_path: Path | str = DEFAULT_LOG_REPORT_PATH,
        max_bytes: int = DEFAULT_MAX_BYTES,
    ) -> None:
        if max_bytes <= 0:
            raise ValueError("max_bytes must be a positive integer.")
        self.file_path = Path(file_path)
        self.max_bytes = int(max_bytes)
        self._lock = threading.Lock()

    def write_record(self, record: dict[str, Any]) -> bool:
        """Append a JSONL record while keeping the file size <= max_bytes (FIFO)."""
        if "timestamp" not in record:
            record = {"timestamp": utc_now_iso(), **record}

        line_bytes = (
            json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n"
        ).encode("utf-8")

        if len(line_bytes) > self.max_bytes:
            logger.warning(
                "[LOG REPORTER] Skipping event (%d bytes) because it exceeds max_bytes (%d).",
                len(line_bytes),
                self.max_bytes,
            )
            return False

        with self._lock:
            self.file_path.parent.mkdir(parents=True, exist_ok=True)
            current_size = self.file_path.stat().st_size if self.file_path.exists() else 0

            # Fast path: file still fits within max_bytes -> O(1) append
            if current_size + len(line_bytes) <= self.max_bytes:
                with self.file_path.open("ab") as handle:
                    handle.write(line_bytes)
                return True

            # Rolling trim path: drop oldest lines from the front on clean line boundaries
            keep_budget = self.max_bytes - len(line_bytes)
            retained = self._read_tail_within_budget(keep_budget)
            self._atomic_replace(retained + line_bytes)
            return True

    def _read_tail_within_budget(self, keep_budget: int) -> bytes:
        """Read the largest suffix of complete lines from file_path fitting within keep_budget."""
        if keep_budget <= 0 or not self.file_path.exists():
            return b""

        with self.file_path.open("rb") as handle:
            file_size = self.file_path.stat().st_size
            if file_size == 0:
                return b""

            if file_size <= keep_budget:
                data = handle.read()
                if data and not data.endswith(b"\n"):
                    last_nl = data.rfind(b"\n")
                    return data[: last_nl + 1] if last_nl != -1 else b""
                return data

            # Seek 1 byte earlier so an exact newline boundary before the suffix is preserved.
            handle.seek(file_size - keep_budget - 1)
            tail = handle.read()

        first_nl = tail.find(b"\n")
        if first_nl == -1:
            return b""

        retained = tail[first_nl + 1 :]
        if retained and not retained.endswith(b"\n"):
            last_nl = retained.rfind(b"\n")
            retained = retained[: last_nl + 1] if last_nl != -1 else b""
        return retained

    def _atomic_replace(self, content: bytes) -> None:
        """Write content to a same-directory temp file and replace the target cleanly."""
        tmp_path: Path | None = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="wb",
                dir=self.file_path.parent,
                prefix=f".{self.file_path.name}.",
                suffix=".tmp",
                delete=False,
            ) as tmp:
                tmp_path = Path(tmp.name)
                tmp.write(content)
                tmp.flush()
                os.fsync(tmp.fileno())
            os.replace(tmp_path, self.file_path)
            tmp_path = None
        finally:
            if tmp_path is not None:
                tmp_path.unlink(missing_ok=True)


class WebhookReporter:
    """Sends suspicious-log batch payloads as HTTP JSON POST requests (stdlib only)."""

    def __init__(self, url: str, timeout: float = 5.0) -> None:
        self.url = _validate_webhook_url(url)
        if timeout <= 0:
            raise ValueError("timeout must be greater than 0.")
        self.timeout = float(timeout)

    def send(self, payload: dict[str, Any]) -> bool:
        """POST a JSON payload to the webhook URL. Returns True on 2xx, False otherwise."""
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        request = urllib.request.Request(
            self.url,
            data=body,
            headers={
                "Content-Type": "application/json",
                "User-Agent": USER_AGENT,
            },
            method="POST",
        )

        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                status = getattr(response, "status", response.getcode())
                if 200 <= status < 300:
                    return True
                logger.warning(
                    "[WEBHOOK] Endpoint %s returned HTTP %s.",
                    self.url,
                    status,
                )
                return False
        except urllib.error.HTTPError as exc:
            logger.warning(
                "[WEBHOOK] HTTP %s from %s: %s",
                exc.code,
                self.url,
                exc.reason,
            )
            return False
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            logger.warning(
                "[WEBHOOK] Delivery failed to %s: %s",
                self.url,
                exc,
            )
            return False


class LogReporter:
    """Sole reporter for suspicious log batches -> data/logs.jsonl + optional webhook."""

    def __init__(
        self,
        file_path: Path | str = DEFAULT_LOG_REPORT_PATH,
        max_bytes: int = DEFAULT_MAX_BYTES,
        webhook_url: str = "",
        webhook_timeout: float = 5.0,
    ) -> None:
        self.file_reporter = RollingFileReporter(file_path=file_path, max_bytes=max_bytes)
        cleaned_url = webhook_url.strip()
        self.webhook_reporter = (
            WebhookReporter(url=cleaned_url, timeout=webhook_timeout)
            if cleaned_url
            else None
        )

    @property
    def file_path(self) -> Path:
        return self.file_reporter.file_path

    def report_log_batch(self, batch: list[str]) -> dict[str, Any] | None:
        """Persist a filtered suspicious log batch locally and forward via webhook if enabled."""
        if not batch:
            return None

        record: dict[str, Any] = {
            "timestamp": utc_now_iso(),
            "event_type": "log_batch",
            "data": {"count": len(batch), "lines": list(batch)},
        }

        try:
            self.file_reporter.write_record(record)
        except OSError as exc:
            logger.warning(
                "[LOG REPORTER] Failed to write log_batch to %s: %s",
                self.file_reporter.file_path,
                exc,
            )

        if self.webhook_reporter is not None:
            self.webhook_reporter.send(record)

        return record
