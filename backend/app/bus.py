"""Shared state for running more than one worker.

With REDIS_URL set, rate limits, IP blocks, attack strikes, the simulator flags and the event hand-off to the SIEM live in Redis,
and exactly one worker (the leader) runs detection, the simulator and maintenance. Without it every call falls back to plain
in-process state, which is the single-worker behaviour the app always had.

If Redis becomes unreachable the calls degrade to per-worker state rather than failing requests, and the problem is logged.
"""
import json
import logging
import os
import secrets
import threading
import time
from collections import defaultdict, deque

from . import config

log = logging.getLogger("aegis.bus")
P = "aegis:"
EVENTS = P + "events"
LEADER = P + "leader"
EVENT_CAP = 20000  # the hand-off list never grows without bound if the leader is down

_RENEW = """
if redis.call('get', KEYS[1]) == ARGV[1] then return redis.call('expire', KEYS[1], ARGV[2]) end
return 0
"""


class Bus:
    def __init__(self, url: str = "", worker: str | None = None, ttl: int = 15):
        self.url = url
        self.worker = worker or f"{os.getpid()}-{secrets.token_hex(3)}"
        self.ttl = ttl
        self.enabled = bool(url)
        self._r = None
        self._leader_until = 0.0
        self._warned = 0.0
        self._lock = threading.Lock()
        self._hits: dict = defaultdict(deque)   # fallback state
        self._strikes: dict = defaultdict(list)
        self._blocked: dict = {}
        if self.enabled:
            import redis

            self._r = redis.Redis.from_url(url, socket_timeout=0.4, socket_connect_timeout=0.4, decode_responses=True)
            self._renew = self._r.register_script(_RENEW)

    # ------------------------------------------------------------ plumbing
    def _fail(self, exc):
        if time.time() - self._warned > 30:
            self._warned = time.time()
            log.warning("redis unavailable (%s); using per-worker state until it returns", exc)

    def _try(self, fn, fallback):
        if not self.enabled:
            return fallback()
        try:
            return fn(self._r)
        except Exception as e:  # redis.RedisError and socket errors
            self._fail(e)
            return fallback()

    def ping(self) -> bool:
        if not self.enabled:
            return True
        try:
            return bool(self._r.ping())
        except Exception:
            return False

    # ---------------------------------------------------------- rate limit
    def allow(self, key: str, limit: int, window: int) -> bool:
        """Sliding-window limiter, shared by all workers."""
        def redis_path(r):
            now = time.time()
            k = P + "rl:" + key
            member = f"{now}:{secrets.token_hex(3)}"
            pipe = r.pipeline()
            pipe.zremrangebyscore(k, 0, now - window)
            pipe.zcard(k)
            pipe.zadd(k, {member: now})
            pipe.expire(k, window + 1)
            _, count, _, _ = pipe.execute()
            if count >= limit:
                r.zrem(k, member)  # a rejected request does not extend the window, matching the in-process limiter
                return False
            return True

        def local():
            now = time.monotonic()
            with self._lock:
                q = self._hits[key]
                while q and now - q[0] > window:
                    q.popleft()
                if len(q) >= limit:
                    return False
                q.append(now)
                return True
        return self._try(redis_path, local)

    # ------------------------------------------------------------- blocks
    def blocked_until(self, ip: str) -> float:
        def local():
            u = self._blocked.get(ip, 0)
            if u and u <= time.time():
                self._blocked.pop(ip, None)
                return 0
            return u

        def redis_path(r):
            v = r.get(P + "block:" + ip)
            return float(v) if v else 0
        return self._try(redis_path, local)

    def block(self, ip: str, seconds: int) -> None:
        until = time.time() + seconds
        self._blocked[ip] = until
        self._try(lambda r: r.set(P + "block:" + ip, until, ex=max(1, int(seconds))), lambda: None)

    def unblock(self, ip: str) -> None:
        self._blocked.pop(ip, None)
        self._try(lambda r: r.delete(P + "block:" + ip), lambda: None)

    def strike(self, ip: str, window: int = 300) -> int:
        """Record an attack signature from ip and return how many were seen in the window."""
        def redis_path(r):
            k = P + "strike:" + ip
            n = r.incr(k)
            if n == 1:
                r.expire(k, window)
            return n

        def local():
            now = time.time()
            with self._lock:
                recent = [t for t in self._strikes[ip] if now - t < window] + [now]
                self._strikes[ip] = recent
                return len(recent)
        return self._try(redis_path, local)

    def clear_strikes(self, ip: str) -> None:
        self._strikes.pop(ip, None)
        self._try(lambda r: r.delete(P + "strike:" + ip), lambda: None)

    # --------------------------------------------------------------- flags
    def set_flag(self, name: str, value) -> None:
        self._try(lambda r: r.set(P + "flag:" + name, json.dumps(value)), lambda: None)

    def get_flag(self, name: str, default=None):
        def redis_path(r):
            v = r.get(P + "flag:" + name)
            return json.loads(v) if v is not None else default
        return self._try(redis_path, lambda: default)

    # --------------------------------------------------------------- gauges
    def counters_add(self, deltas: dict) -> bool:
        """Add this worker's new counts to the totals all workers share. False when Redis is not in use or cannot be reached."""
        deltas = {k: int(v) for k, v in deltas.items() if v}
        if not deltas:
            return self.enabled

        def redis_path(r):
            pipe = r.pipeline()
            for k, v in deltas.items():
                pipe.hincrby(P + "ctr", k, v)
            pipe.execute()
            return True
        return self._try(redis_path, lambda: False)

    def counters(self) -> dict | None:
        """Totals across all workers, or None when Redis is not in use (the caller then reports this process only)."""
        if not self.enabled:
            return None

        def redis_path(r):
            return {k: int(v) for k, v in r.hgetall(P + "ctr").items()}
        return self._try(redis_path, lambda: None)

    def gauge_set(self, name: str, value: int) -> None:
        """Publish this worker's current value of something that goes up and down (queue depth, open streams)."""
        def redis_path(r):
            r.hset(P + "gauge:" + name, self.worker, f"{int(value)}|{time.time():.0f}")
            r.expire(P + "gauge:" + name, 60)
        self._try(redis_path, lambda: None)

    def gauge_total(self, name: str, max_age: int = 10) -> tuple[int, int] | None:
        """(sum over workers that reported recently, how many reported), or None when Redis is not in use."""
        if not self.enabled:
            return None

        def redis_path(r):
            total, n, now = 0, 0, time.time()
            for v in r.hgetall(P + "gauge:" + name).values():
                val, ts = v.split("|")
                if now - float(ts) <= max_age:  # a worker that stopped reporting no longer counts
                    total += int(val)
                    n += 1
            return total, n
        return self._try(redis_path, lambda: None)

    # -------------------------------------------------------------- leader
    def is_leader(self) -> bool:
        """True for the one worker that runs detection, the simulator and maintenance. Always True without Redis."""
        if not self.enabled:
            return True
        if time.time() < self._leader_until:
            return True
        return self._elect()

    def _elect(self) -> bool:
        try:
            if self._r.set(LEADER, self.worker, nx=True, ex=self.ttl) or self._renew(keys=[LEADER], args=[self.worker, self.ttl]):
                self._leader_until = time.time() + self.ttl / 2  # re-confirm well before the lock could lapse
                return True
        except Exception as e:
            self._fail(e)
            # Redis is down: the workers cannot agree on a leader, so each keeps its own state (single-worker behaviour)
            return True
        self._leader_until = 0.0
        return False

    def step_down(self) -> None:
        self._leader_until = 0.0
        try:
            if self._r and self._r.get(LEADER) == self.worker:
                self._r.delete(LEADER)
        except Exception:
            pass

    # --------------------------------------------------------- event hand-off
    def push_event(self, ev: dict) -> bool:
        """Followers send events here; the leader's writer pops them. Returns False if the hand-off is unavailable."""
        if not self.enabled:
            return False
        try:
            pipe = self._r.pipeline()
            pipe.rpush(EVENTS, json.dumps(ev))
            pipe.ltrim(EVENTS, -EVENT_CAP, -1)
            pipe.execute()
            return True
        except Exception as e:
            self._fail(e)
            return False

    def pop_events(self, n: int = 100) -> list:
        if not self.enabled:
            return []
        try:
            pipe = self._r.pipeline()
            pipe.lrange(EVENTS, 0, n - 1)
            pipe.ltrim(EVENTS, n, -1)
            items, _ = pipe.execute()
            return [json.loads(i) for i in items]
        except Exception as e:
            self._fail(e)
            return []

    def pending_events(self) -> int:
        try:
            return int(self._r.llen(EVENTS)) if self.enabled else 0
        except Exception:
            return 0

    def reset_for_tests(self) -> None:
        self._hits.clear(), self._strikes.clear(), self._blocked.clear()
        self._leader_until = 0.0
        if self.enabled:
            try:
                for k in self._r.scan_iter(P + "*"):
                    self._r.delete(k)
            except Exception:
                pass


bus = Bus(config.REDIS_URL)
