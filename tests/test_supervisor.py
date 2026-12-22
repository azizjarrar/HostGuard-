"""Unit tests for SchedulerSupervisor dead-thread recovery and restart caps."""

from __future__ import annotations

import threading
import unittest

from run_all import SchedulerSupervisor


class _FakeScheduler:
    def __init__(self) -> None:
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self.starts = 0

    def start(self) -> None:
        self.starts += 1
        # Simulate a thread that immediately exits (dead thread)
        t = threading.Thread(target=lambda: None, daemon=True)
        t.start()
        t.join(timeout=1.0)
        self._thread = t


class TestSchedulerSupervisor(unittest.TestCase):
    def test_restarts_dead_threads_up_to_hourly_cap(self) -> None:
        sched = _FakeScheduler()
        sched.start()
        self.assertEqual(sched.starts, 1)

        sup = SchedulerSupervisor([sched], max_restarts_per_hour=2)
        self.assertEqual(sup.check_once(now=100.0), ["_FakeScheduler"])
        self.assertEqual(sup.check_once(now=130.0), ["_FakeScheduler"])
        # Third crash within the same hour must be capped
        self.assertEqual(sup.check_once(now=160.0), [])
        self.assertEqual(sched.starts, 3)

        # After 1 hour passes, restarts are allowed again
        self.assertEqual(sup.check_once(now=3800.0), ["_FakeScheduler"])
        self.assertEqual(sched.starts, 4)


if __name__ == "__main__":
    unittest.main()
