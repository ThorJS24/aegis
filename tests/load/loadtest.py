"""Load and resilience test: concurrent readers, live SSE clients and an attack burst, against a real server process.

  python tests/load/loadtest.py [--readers 40] [--seconds 20] [--burst 400]

Reports latency percentiles with and without the attack burst, SSE delivery, dropped events, and whether the audit chain is still intact.
The point of the burst: IDS detections write to the audit trail and the SIEM, and must not stall ordinary requests.
"""
import argparse
import json
import os
import shutil
import socket
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import httpx
import pyotp

ROOT = Path(__file__).resolve().parents[2]
PW = "Str0ng!Passw0rd"
READ_PATHS = ["/api/overview", "/api/risks", "/api/controls", "/api/compliance", "/api/roadmap", "/api/siem/alerts", "/api/siem/stats", "/api/incidents", "/api/siem/history?hours=1&limit=50"]


def pct(xs, p):
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(len(xs) * p))] if xs else float("nan")


def summarise(name, lat, errors):
    print(f"  {name:34} n={len(lat):5}  p50={pct(lat, .50):6.1f} ms  p95={pct(lat, .95):6.1f} ms  p99={pct(lat, .99):6.1f} ms  max={max(lat, default=0):6.1f} ms  errors={errors}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--readers", type=int, default=40)
    ap.add_argument("--seconds", type=int, default=20)
    ap.add_argument("--burst", type=int, default=400)
    a = ap.parse_args()
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    data = tempfile.mkdtemp(prefix="aegis-load-")
    env = {**os.environ, "SECUREAPP_DATA": data, "PORT": str(port), "SECUREAPP_RATE_LIMIT": "1000000", "SECUREAPP_TRUSTED_IPS": "127.0.0.1"}
    env = {**env, "AEGIS_NO_KEY_FILE": "1"}
    srv = subprocess.Popen([sys.executable, str(ROOT / "run.py")], env=env, cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    base = f"http://127.0.0.1:{port}"
    try:
        for _ in range(60):
            try:
                httpx.get(base + "/api/auth/status", timeout=1)
                break
            except Exception:
                time.sleep(0.5)
        c = httpx.Client(base_url=base, timeout=30)
        r = c.post("/api/auth/setup", json={"username": "admin", "password": PW, "org_name": "Load Org", "kind": "college", "demo": True})
        h = {"x-requested-with": "aegis", "x-csrf-token": r.json()["csrf"]}
        secret = c.post("/api/auth/mfa/setup", headers=h).json()["secret"]
        assert c.post("/api/auth/mfa/enable", headers=h, json={"code": pyotp.TOTP(secret).now()}).status_code == 200
        cookies = dict(c.cookies)
        time.sleep(12)  # let the simulator warm up
        print(f"server up on :{port}; {a.readers} readers, {a.seconds}s, burst of {a.burst} attack requests\n")

        stop = threading.Event()
        phase = {"name": "baseline"}
        lat = {"baseline": [], "burst": []}
        errs = {"baseline": 0, "burst": 0}
        lock = threading.Lock()

        def reader(i):
            cl = httpx.Client(base_url=base, cookies=cookies, timeout=30)
            k = i
            while not stop.is_set():
                ph = phase["name"]
                t = time.perf_counter()
                try:
                    ok = cl.get(READ_PATHS[k % len(READ_PATHS)]).status_code == 200
                except Exception:
                    ok = False
                ms = (time.perf_counter() - t) * 1000
                with lock:
                    lat[ph].append(ms)
                    errs[ph] += 0 if ok else 1
                k += 1

        sse_counts = []

        def sse(i):
            n = 0
            try:
                with httpx.Client(base_url=base, cookies=cookies, timeout=None) as cl, cl.stream("GET", "/api/siem/stream") as st:
                    for line in st.iter_lines():
                        if line.startswith("event:"):
                            n += 1
                        if stop.is_set():
                            break
            except Exception:
                pass
            sse_counts.append(n)

        pool = ThreadPoolExecutor(a.readers + 8)
        for i in range(a.readers):
            pool.submit(reader, i)
        for i in range(5):
            threading.Thread(target=sse, args=(i,), daemon=True).start()

        time.sleep(a.seconds / 2)
        phase["name"] = "burst"
        attacker = httpx.Client(base_url=base, timeout=30)
        t0 = time.perf_counter()
        payloads = ["' OR 1=1--", "<script>alert(1)</script>", "../../etc/passwd", "UNION SELECT user,pass FROM users"]
        with ThreadPoolExecutor(16) as ex:
            codes = list(ex.map(lambda i: attacker.get("/api/siem/history", params={"q": payloads[i % 4]}).status_code, range(a.burst)))
        burst_s = time.perf_counter() - t0
        time.sleep(max(1, a.seconds / 2 - burst_s))
        stop.set()
        time.sleep(1)

        print("Latency of ordinary authenticated requests")
        summarise("baseline (no attack)", lat["baseline"], errs["baseline"])
        summarise("while the attack burst runs", lat["burst"], errs["burst"])
        print(f"\nBurst: {a.burst} hostile requests in {burst_s:.1f}s ({a.burst / burst_s:.0f}/s); all blocked with 403: {codes.count(403) == a.burst}")
        print(f"Throughput: {(len(lat['baseline']) + len(lat['burst'])) / a.seconds:.0f} requests/s across {a.readers} readers")
        st = c.get("/api/demo/status").json()
        print(f"SIEM: events stored {st['simulated_events'] + st['real_events']}, dropped by the write queue: {st['dropped']}")
        print(f"SSE: 5 clients received {sse_counts} events each")
        v = c.get("/api/audit/verify?full=true").json()
        print(f"Audit trail after the burst: {v['count']} entries, hash chain intact: {v['ok']}")
        base_p95, burst_p95 = pct(lat["baseline"], .95), pct(lat["burst"], .95)
        print(f"\nResult: p95 latency {base_p95:.0f} ms -> {burst_p95:.0f} ms during the burst ({burst_p95 / max(base_p95, 1):.1f}x)")
        return 0 if (errs["baseline"] == 0 and errs["burst"] == 0 and v["ok"] and codes.count(403) == a.burst) else 1
    finally:
        if os.name == "nt":  # with WORKERS > 1 the workers are child processes that survive killing the parent
            subprocess.run(["taskkill", "/PID", str(srv.pid), "/T", "/F"], capture_output=True)
        srv.kill()
        shutil.rmtree(data, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
