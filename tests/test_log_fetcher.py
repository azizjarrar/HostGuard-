"""Unit tests for log tailing: rotation, partial lines, IIS directories, and unreadable files."""

from __future__ import annotations

import contextlib
import io
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from log_watchers.filters import evaluate_log
from log_watchers.logs import LogFetcher, get_default_sources, parse_log_paths
from log_watchers.models import LogSource
from log_watchers.monitor import run_monitor

IIS_HEADER = (
    "#Software: Microsoft Internet Information Services 10.0\n"
    "#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) cs(Referer) sc-status\n"
)


def _iis(method: str, stem: str, query: str, status: int, agent: str = "Mozilla/5.0+(Windows)") -> str:
    return f"2026-12-22 10:00:00 10.0.0.1 {method} {stem} {query} 80 - 203.0.113.9 {agent} - {status}\n"


class TestLogFetcher(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.log = self.dir / "access.log"
        self.source = LogSource(name="web", kind="nginx", path=self.log)

    def _append(self, text: str, path: Path | None = None) -> None:
        with (path or self.log).open("a", encoding="utf-8", newline="") as handle:
            handle.write(text)

    def _lines(self, fetcher: LogFetcher) -> list[str]:
        return [entry.line for entry in fetcher.fetch_new_lines()]

    def test_only_new_complete_lines(self) -> None:
        self._append("old\n")
        fetcher = LogFetcher([self.source])
        self._append("one\r\ntwo\nhalf")
        self.assertEqual(self._lines(fetcher), ["one", "two"])
        self._append("-finished\n")
        self.assertEqual(self._lines(fetcher), ["half-finished"])
        self.assertEqual(self._lines(fetcher), [])

    def test_rename_rotation_loses_nothing(self) -> None:
        self._append("old\n")
        fetcher = LogFetcher([self.source])
        self._append("last in old file\n")
        self.log.rename(self.dir / "access.log.1")
        self._append("ATTACK1\nATTACK2\nATTACK3\nmuch longer than before\n")
        self.assertEqual(
            self._lines(fetcher),
            ["last in old file", "ATTACK1", "ATTACK2", "ATTACK3", "much longer than before"],
        )

    def test_truncated_file_is_read_from_the_start(self) -> None:
        self._append("old\nolder\n")
        fetcher = LogFetcher([self.source])
        self.log.write_text("NEW1\nNEW2 this file is already longer than the old one\n", encoding="utf-8")
        self.assertEqual(self._lines(fetcher)[0], "NEW1")
        self.log.write_text("x\n", encoding="utf-8")
        self.assertEqual(self._lines(fetcher), ["x"])

    def test_file_created_later_is_read_fully(self) -> None:
        fetcher = LogFetcher([self.source])
        self.assertEqual(self._lines(fetcher), [])
        self._append("first\n")
        self.assertEqual(self._lines(fetcher), ["first"])

    def test_iis_directory(self) -> None:
        site = self.dir / "LogFiles" / "W3SVC1"
        site.mkdir(parents=True)
        log = site / "u_ex261222.log"
        self._append(IIS_HEADER + _iis("GET", "/old", "-", 200), log)
        fetcher = LogFetcher([LogSource(name="iis", kind="iis", path=site.parent)])
        self._append(
            _iis("GET", "/app.css", "-", 200)
            + _iis("GET", "/item", "id=1+union+select", 200)
            + _iis("GET", "/.env", "-", 404)
            + _iis("GET", "/app.css", "-", 200, agent="sqlmap/1.8"),
            log,
        )
        entries = list(fetcher.fetch_new_lines())
        self.assertEqual(
            entries[0].line,
            '203.0.113.9 - - [2026-12-22 10:00:00] "GET /app.css HTTP/1.1" 200 - "-" "Mozilla/5.0 (Windows)"',
        )
        self.assertEqual([evaluate_log(entry).keep for entry in entries], [False, True, True, True])

    def test_unreadable_file_is_reported_once_and_others_continue(self) -> None:
        blocked = LogSource(name="auth", kind="ssh", path=self.dir / "auth.log")
        blocked.path.write_text("secret\n", encoding="utf-8")
        real_open = Path.open

        def guarded_open(path: Path, *args, **kwargs):
            if path == blocked.path:
                raise PermissionError(13, "Permission denied")
            return real_open(path, *args, **kwargs)

        out = io.StringIO()
        with patch.object(Path, "open", guarded_open), contextlib.redirect_stdout(out):
            fetcher = LogFetcher([blocked, self.source])
            self._append("works\n")
            self.assertEqual(self._lines(fetcher), ["works"])
            self._lines(fetcher)
        self.assertEqual(out.getvalue().count("NOT being monitored"), 1)

    def test_monitor_survives_a_failing_batch_handler(self) -> None:
        calls: list[int] = []

        def failing_handler(batch: list[str]) -> None:
            calls.append(len(batch))
            raise RuntimeError("disk full")

        def append_line(_seconds: float) -> None:
            self._append("GET /.env\n")

        with contextlib.redirect_stdout(io.StringIO()), patch("log_watchers.monitor.time.sleep", append_line):
            run_monitor([self.source], "linux", max_cycles=3, on_batch=failing_handler)
        self.assertEqual(calls, [1, 1])

    def test_custom_log_paths(self) -> None:
        sources = parse_log_paths("nginx:C:/nginx/logs/access.log, ssh:/var/log/secure")
        self.assertEqual([(s.kind, s.path) for s in sources],
                         [("nginx", Path("C:/nginx/logs/access.log")), ("ssh", Path("/var/log/secure"))])
        with self.assertRaises(ValueError):
            parse_log_paths("/var/log/secure")
        with patch.dict(os.environ, {"HOSTGUARD_LOG_PATHS": "ssh:/var/log/secure"}):
            self.assertIn(Path("/var/log/secure"), [s.path for s in get_default_sources("linux")])


if __name__ == "__main__":
    unittest.main()
