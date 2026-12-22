"""OS detection, log source discovery, and rotation-safe incremental log file tailing."""

from __future__ import annotations

import os
import platform
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import BinaryIO, Iterator

from log_watchers.iis import find_active_logs, parse_fields_directive, to_combined_format
from log_watchers.models import LogEntry, LogSource

SOURCE_KINDS = ("nginx", "nginx_error", "ssh", "syslog", "iis")

_HEAD_BYTES = 256                       # File start kept to detect truncate-and-rewrite rotation
_MAX_READ_BYTES = 8 * 1024 * 1024       # Per file and poll; the rest is read on the next poll
_IIS_HEADER_SCAN_BYTES = 64 * 1024
_DIRECTORY_RESCAN_SECONDS = 30.0


def detect_os() -> str:
    """Return the normalized OS name: 'linux', 'windows', or 'darwin'."""
    return platform.system().lower()


def parse_log_paths(raw: str) -> list[LogSource]:
    """Parse HOSTGUARD_LOG_PATHS, e.g. 'nginx:/var/log/nginx/site.log,ssh:/var/log/secure'."""
    sources: list[LogSource] = []
    for item in (raw or "").split(","):
        item = item.strip()
        if not item:
            continue
        kind, _sep, path = item.partition(":")
        kind, path = kind.strip().lower(), path.strip()
        if kind not in SOURCE_KINDS or not path:
            raise ValueError(
                f"Invalid HOSTGUARD_LOG_PATHS entry {item!r}. Use kind:path with kind one of: {', '.join(SOURCE_KINDS)}."
            )
        sources.append(LogSource(name=f"custom_{kind}_{Path(path).stem}", kind=kind, path=Path(path)))
    return sources


def get_default_sources(
    os_name: str | None = None,
    only_existing: bool = False,
) -> list[LogSource]:
    """Return built-in log sources for the operating system plus any from HOSTGUARD_LOG_PATHS.

    If only_existing=True, return only the sources that actually exist on disk.
    """
    current_os = (os_name or detect_os()).lower()

    if current_os == "linux":
        sources = [
            LogSource(name="nginx_access", kind="nginx", path=Path("/var/log/nginx/access.log")),
            LogSource(name="nginx_error", kind="nginx_error", path=Path("/var/log/nginx/error.log")),
            LogSource(name="ssh_auth", kind="ssh", path=Path("/var/log/auth.log")),
            LogSource(name="syslog", kind="syslog", path=Path("/var/log/syslog")),
        ]
    elif current_os == "windows":
        sources = [
            LogSource(name="iis_access", kind="iis", path=Path("C:/inetpub/logs/LogFiles")),
        ]
    else:
        sources = []

    known = {src.path for src in sources}
    sources += [src for src in parse_log_paths(os.getenv("HOSTGUARD_LOG_PATHS", "")) if src.path not in known]

    if only_existing:
        return [src for src in sources if src.path.exists()]
    return sources


@dataclass
class _TailState:
    """Read position in one physical file, plus what identifies that file across rotations."""

    offset: int = 0
    file_id: tuple[int, int] | None = None
    head: bytes = b""
    iis_fields: list[str] = field(default_factory=list)


class LogFetcher:
    """Incrementally fetches new complete lines from LogSources without re-reading old ones.

    Handles rename rotation (finishes the old file first), copy-truncate rotation, half-written lines,
    directories (IIS), and unreadable files (reported once, never fatal).
    """

    def __init__(self, sources: list[LogSource], start_at_end: bool = True) -> None:
        self.sources = sources
        self._states: dict[Path, _TailState] = {}
        self._directory_cache: dict[Path, tuple[float, list[Path]]] = {}
        self._reported_errors: set[Path] = set()

        if start_at_end:
            for src in self.sources:
                for path in self._files_for(src):
                    self._start_at_end(path)

    def _files_for(self, src: LogSource) -> list[Path]:
        if not src.path.is_dir():
            return [src.path]
        now = time.monotonic()
        cached = self._directory_cache.get(src.path)
        if cached and now - cached[0] < _DIRECTORY_RESCAN_SECONDS:
            return cached[1]
        files = find_active_logs(src.path)
        self._directory_cache[src.path] = (now, files)
        return files

    def _report_error(self, path: Path, exc: OSError) -> None:
        if path not in self._reported_errors:
            self._reported_errors.add(path)
            print(f"[LOGS] WARNING: cannot read {path}: {exc.strerror or exc}. This log is NOT being monitored.")

    def _start_at_end(self, path: Path) -> None:
        """Skip everything already in the file, up to its last complete line."""
        state = _TailState()
        try:
            with path.open("rb") as handle:
                state.file_id = _file_id(handle)
                state.offset = handle.seek(0, os.SEEK_END)
                _remember_head(handle, state)
                state.iis_fields = _find_iis_fields(handle, state.offset)
        except FileNotFoundError:
            return      # Appears later: read it from its first byte
        except OSError as exc:
            self._report_error(path, exc)
            return
        self._states[path] = state

    def _fetch_lines(self, path: Path) -> list[tuple[str, _TailState]]:
        state = self._states.setdefault(path, _TailState())
        lines: list[tuple[str, _TailState]] = []
        try:
            with path.open("rb") as handle:
                current_id = _file_id(handle)
                if state.file_id is not None and current_id != state.file_id:
                    lines += [(line, state) for line in _drain_rotated_file(path, state)]
                    state = self._states[path] = _TailState()
                elif _was_rewritten(handle, state):
                    state = self._states[path] = _TailState()
                state.file_id = current_id
                lines += [(line, state) for line in _read_new_lines(handle, state)]
        except FileNotFoundError:
            return lines
        except OSError as exc:
            self._report_error(path, exc)
            return lines
        self._reported_errors.discard(path)
        return lines

    def fetch_for_source(self, src: LogSource) -> list[LogEntry]:
        """Read only newly appended lines from ONE specific LogSource."""
        entries: list[LogEntry] = []
        for path in self._files_for(src):
            for line, state in self._fetch_lines(path):
                if src.kind == "iis":
                    if line.startswith("#"):
                        state.iis_fields = parse_fields_directive(line) or state.iis_fields
                        continue
                    line = to_combined_format(line, state.iis_fields)
                entries.append(
                    LogEntry(source_name=src.name, source_kind=src.kind, source_path=str(path), line=line)
                )
        return entries

    def fetch_new_lines(self) -> Iterator[LogEntry]:
        """Yield newly appended lines across all configured sources."""
        for src in self.sources:
            yield from self.fetch_for_source(src)


def _file_id(handle: BinaryIO) -> tuple[int, int]:
    info = os.fstat(handle.fileno())
    return info.st_dev, info.st_ino


def _remember_head(handle: BinaryIO, state: _TailState) -> None:
    wanted = min(_HEAD_BYTES, state.offset)
    if len(state.head) < wanted:
        handle.seek(0)
        state.head = handle.read(wanted)


def _was_rewritten(handle: BinaryIO, state: _TailState) -> bool:
    """True when the same file was truncated, even if it has already grown past the old position."""
    if handle.seek(0, os.SEEK_END) < state.offset:
        return True
    handle.seek(0)
    return handle.read(len(state.head)) != state.head


def _read_new_lines(handle: BinaryIO, state: _TailState, at_eof_flush: bool = False) -> list[str]:
    """Read complete new lines and advance the offset; a half-written last line waits for the next poll."""
    handle.seek(state.offset)
    data = handle.read(_MAX_READ_BYTES)
    end = data.rfind(b"\n") + 1
    if end == 0 or at_eof_flush:
        # Only flush without a newline when the file is finished or one line exceeds the whole buffer
        end = len(data) if at_eof_flush or len(data) == _MAX_READ_BYTES else 0
    state.offset += end
    _remember_head(handle, state)
    decoded = (raw.rstrip(b"\r").decode("utf-8", errors="replace") for raw in data[:end].split(b"\n"))
    return [line for line in decoded if line]


def _drain_rotated_file(path: Path, state: _TailState) -> list[str]:
    """Read what was appended to the old file between the last poll and its rename (access.log -> access.log.1)."""
    lines: list[str] = []
    try:
        for sibling in path.parent.iterdir():
            if sibling == path or not sibling.name.startswith(path.stem):
                continue
            info = sibling.stat()
            if (info.st_dev, info.st_ino) != state.file_id:
                continue
            with sibling.open("rb") as handle:
                while state.offset < info.st_size:
                    before = state.offset
                    is_last_chunk = info.st_size - before <= _MAX_READ_BYTES
                    lines += _read_new_lines(handle, state, at_eof_flush=is_last_chunk)
                    if state.offset == before:
                        break
            break
    except OSError:
        pass
    return lines


def _find_iis_fields(handle: BinaryIO, offset: int) -> list[str]:
    """Recover the '#Fields:' header of an IIS log whose start is being skipped."""
    fields: list[str] = []
    starts = {0, max(0, offset - _IIS_HEADER_SCAN_BYTES)}   # IIS repeats the header after a restart
    for start in sorted(starts):
        handle.seek(start)
        for raw in handle.read(_IIS_HEADER_SCAN_BYTES).split(b"\n"):
            if raw.startswith(b"#Fields:"):
                fields = parse_fields_directive(raw.decode("utf-8", errors="replace").strip()) or fields
    return fields
