"""Multi-worker behaviour. Two Bus instances stand in for two worker processes sharing one Redis.
Needs a Redis server: set REDIS_URL (the CI job and docker-compose provide one); otherwise these tests are skipped."""
import os
import sys
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
os.environ.setdefault("SECUREAPP_DATA", __import__("tempfile").mkdtemp())

from app.bus import Bus  # noqa: E402

URL = os.environ.get("REDIS_URL", "")
if URL:  # a separate logical database, so the application's own bus in the same process cannot take the leader lock mid-test
    URL = URL.rsplit("/", 1)[0] + "/5"


@unittest.skipUnless(URL, "REDIS_URL not set")
class TwoWorkers(unittest.TestCase):
    def setUp(self):
        self.a, self.b = Bus(URL, "worker-a", ttl=2), Bus(URL, "worker-b", ttl=2)
        self.a.reset_for_tests()

    def test_rate_limit_is_shared(self):
        got = [w.allow("k1", 5, 30) for w in (self.a, self.b) for _ in range(4)]
        self.assertEqual(got.count(True), 5)  # five allowed across both workers, not five each

    def test_gauge_counters_and_values_are_shared(self):
        self.a.counters_add({"requests": 5})
        self.b.counters_add({"requests": 7, "ids_blocked": 2})
        self.assertEqual(self.a.counters(), {"requests": 12, "ids_blocked": 2})
        self.a.gauge_set("queue", 3)
        self.b.gauge_set("queue", 4)
        self.assertEqual(self.b.gauge_total("queue"), (7, 2))

    def test_rejected_requests_do_not_extend_the_window(self):
        for _ in range(3):
            self.a.allow("k2", 3, 30)
        self.assertFalse(self.b.allow("k2", 3, 30))
        self.assertEqual(self.a._r.zcard("aegis:rl:k2"), 3)

    def test_blocks_are_visible_everywhere_and_expire(self):
        self.a.block("203.0.113.5", 2)
        self.assertGreater(self.b.blocked_until("203.0.113.5"), time.time())
        self.b.unblock("203.0.113.5")
        self.assertEqual(self.a.blocked_until("203.0.113.5"), 0)
        self.a.block("203.0.113.6", 1)
        time.sleep(1.3)
        self.assertEqual(self.b.blocked_until("203.0.113.6"), 0)

    def test_strikes_accumulate_across_workers(self):
        self.assertEqual([self.a.strike("198.51.100.1"), self.b.strike("198.51.100.1"), self.a.strike("198.51.100.1")], [1, 2, 3])
        self.b.clear_strikes("198.51.100.1")
        self.assertEqual(self.a.strike("198.51.100.1"), 1)

    def test_exactly_one_leader_and_failover(self):
        self.assertTrue(self.a.is_leader())
        self.assertFalse(self.b.is_leader())
        self.a.step_down()
        self.assertTrue(self.b.is_leader())
        self.assertFalse(self.a.is_leader())

    def test_leader_lapses_if_it_stops_renewing(self):
        self.assertTrue(self.a.is_leader())
        time.sleep(2.3)  # a crashed leader stops renewing; the lock expires
        self.assertTrue(self.b.is_leader())

    def test_events_flow_from_follower_to_leader(self):
        for i in range(3):
            self.assertTrue(self.b.push_event({"kind": "auth.fail", "n": i}))
        self.assertEqual(self.b.pending_events(), 3)
        self.assertEqual([e["n"] for e in self.a.pop_events(10)], [0, 1, 2])
        self.assertEqual(self.a.pop_events(10), [])

    def test_flags_are_shared(self):
        self.a.set_flag("sim_paused", True)
        self.assertIs(self.b.get_flag("sim_paused"), True)
        self.assertEqual(self.b.get_flag("missing", 7), 7)


class RedisDown(unittest.TestCase):
    """If Redis disappears the app keeps serving with per-worker state instead of failing requests."""

    def setUp(self):
        self.bus = Bus("redis://127.0.0.1:1/0", "lonely")

    def test_limiter_falls_back_to_local(self):
        self.assertEqual([self.bus.allow("x", 2, 30) for _ in range(3)], [True, True, False])

    def test_blocks_and_strikes_fall_back(self):
        self.bus.block("192.0.2.1", 30)
        self.assertGreater(self.bus.blocked_until("192.0.2.1"), time.time())
        self.assertEqual(self.bus.strike("192.0.2.2"), 1)

    def test_a_worker_with_no_redis_runs_its_own_detection(self):
        self.assertTrue(self.bus.is_leader())
        self.assertFalse(self.bus.push_event({"x": 1}))  # the caller then keeps the event locally

    def test_disabled_bus_is_plain_in_process_state(self):
        b = Bus("")
        self.assertFalse(b.enabled)
        self.assertTrue(b.is_leader() and b.ping())
        self.assertEqual([b.allow("y", 1, 30) for _ in range(2)], [True, False])


if __name__ == "__main__":
    unittest.main()
