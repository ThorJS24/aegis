"""Live gauges across workers. A tiny in-memory stand-in for Redis lets two workers share state here without a server;
the CI job that has a real Redis also runs the same behaviour through test_bus.py."""
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path

os.environ.setdefault("SECUREAPP_DATA", tempfile.mkdtemp())
os.environ["SECUREAPP_SIM"] = "0"
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import shield  # noqa: E402
from app.bus import Bus  # noqa: E402


class FakeRedis:
    """Only the commands the gauge code uses."""
    def __init__(self):
        self.h: dict = {}
        self.fail = False

    def _check(self):
        if self.fail:
            raise ConnectionError("redis is down")

    def hincrby(self, key, field, n):
        self._check()
        self.h.setdefault(key, {})[field] = int(self.h.get(key, {}).get(field, 0)) + n

    def hset(self, key, field, value):
        self._check()
        self.h.setdefault(key, {})[field] = value

    def hgetall(self, key):
        self._check()
        return {k: str(v) for k, v in self.h.get(key, {}).items()}

    def expire(self, key, seconds):
        self._check()

    def pipeline(self):
        outer = self

        class Pipe:
            def __init__(self):
                self.ops = []

            def hincrby(self, key, field, n):
                self.ops.append((key, field, n))

            def execute(self):
                outer._check()
                for k, f, n in self.ops:
                    outer.hincrby(k, f, n)
        return Pipe()


def worker(shared: FakeRedis, name: str) -> Bus:
    b = Bus("", name)  # no URL, so it does not try to connect; the fake is attached below
    b.enabled = True
    b._r = shared
    return b


class Gauges(unittest.TestCase):
    def setUp(self):
        self.r = FakeRedis()
        self.a, self.b = worker(self.r, "worker-a"), worker(self.r, "worker-b")

    def test_counts_from_every_worker_add_up(self):
        self.assertTrue(self.a.counters_add({"requests": 5, "ids_blocked": 1}))
        self.assertTrue(self.b.counters_add({"requests": 7}))
        self.assertEqual(self.a.counters(), {"requests": 12, "ids_blocked": 1})
        self.assertEqual(self.b.counters(), self.a.counters(), "every worker reads the same totals")

    def test_gauges_sum_the_workers_that_reported_recently(self):
        self.a.gauge_set("queue", 3)
        self.b.gauge_set("queue", 4)
        self.assertEqual(self.a.gauge_total("queue"), (7, 2))
        # a worker that stopped reporting is dropped instead of being counted forever
        key = next(k for k in self.r.h if k.endswith("gauge:queue"))
        self.r.h[key]["worker-b"] = f"4|{time.time() - 60:.0f}"
        self.assertEqual(self.a.gauge_total("queue"), (3, 1))

    def test_without_redis_the_answers_are_none_so_callers_report_one_process(self):
        solo = Bus("", "solo")
        self.assertIsNone(solo.counters())
        self.assertIsNone(solo.gauge_total("queue"))
        self.assertFalse(solo.counters_add({"requests": 1}))

    def test_a_redis_outage_falls_back_instead_of_raising(self):
        self.r.fail = True
        self.assertFalse(self.a.counters_add({"requests": 1}))
        self.assertIsNone(self.a.counters())
        self.assertIsNone(self.a.gauge_total("queue"))
        self.a.gauge_set("queue", 1)  # must not raise


class Flush(unittest.TestCase):
    def setUp(self):
        self.r = FakeRedis()
        self.bus = worker(self.r, "w")
        self._bus, shield.bus = shield.bus, self.bus
        self._counts = dict(shield.COUNTS)
        for k in shield.COUNTS:
            shield.COUNTS[k] = 0
            shield._flushed[k] = 0

    def tearDown(self):
        shield.bus = self._bus
        shield.COUNTS.update(self._counts)
        for k in shield._flushed:
            shield._flushed[k] = 0

    def test_only_the_change_since_the_last_flush_is_sent(self):
        shield.COUNTS["requests"] = 10
        shield.flush_gauges()
        shield.COUNTS["requests"] = 14
        shield.flush_gauges()
        shield.flush_gauges()  # nothing new: must not add anything
        self.assertEqual(self.bus.counters()["requests"], 14)

    def test_a_failed_flush_is_retried_without_losing_or_doubling_counts(self):
        shield.COUNTS["requests"] = 5
        self.r.fail = True
        shield.flush_gauges()
        self.r.fail = False
        shield.COUNTS["requests"] = 8
        shield.flush_gauges()
        self.assertEqual(self.bus.counters()["requests"], 8)

    def test_the_queue_and_open_streams_are_published_as_gauges(self):
        shield.STREAMS = 3
        shield.flush_gauges()
        self.assertEqual(self.bus.gauge_total("stream"), (3, 1))
        self.assertIsNotNone(self.bus.gauge_total("queue"))
        shield.STREAMS = 0


if __name__ == "__main__":
    unittest.main()
