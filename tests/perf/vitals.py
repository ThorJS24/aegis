"""Measure what a person feels when a page loads: largest contentful paint, layout shift, long tasks and bytes transferred.

  python tests/perf/vitals.py [--throttle 4] [--runs 3] [--out vitals.json] [--enforce]

It starts a throw-away server with demo data, signs in, and loads each page in Chromium with a cold cache, taking the median of --runs.
--throttle slows the CPU by that factor (4 is a mid-range phone), because a fast development machine hides most problems.
With --enforce the exit code is 1 when a page misses its budget, so it can gate a build.

Budgets follow Google's published "good" thresholds for LCP (2.5 s) and CLS (0.1); the long-task budget (600 ms with the CPU slowed 4x, about 150 ms on a normal laptop) is Aegis's own, a stand-in for blocking time.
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
import time
import urllib.request
from pathlib import Path

import httpx
import pyotp
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[2]
PW = "Str0ng!Passw0rd"
PAGES = ["/", "/inbox", "/siem", "/incidents", "/framework/risks", "/framework/controls", "/network", "/architecture", "/learn", "/audit", "/settings", "/legal"]
BUDGET = {"lcp_ms": 2500, "cls": 0.1, "long_task_ms": 600}

INIT = """
window.__v = { lcp: 0, cls: 0, longMs: 0 }; window.__shifts = [];
new PerformanceObserver((l) => { for (const e of l.getEntries()) window.__v.lcp = e.startTime; }).observe({ type: 'largest-contentful-paint', buffered: true });
new PerformanceObserver((l) => { for (const e of l.getEntries()) if (!e.hadRecentInput) { window.__v.cls += e.value; window.__shifts.push({ v: +e.value.toFixed(3), t: Math.round(e.startTime), n: (e.sources || []).map((x) => (x.node ? (x.node.nodeName + '.' + String(x.node.className || '').slice(0, 60)) : '?')) }); } }).observe({ type: 'layout-shift', buffered: true });
new PerformanceObserver((l) => { for (const e of l.getEntries()) window.__v.longMs += Math.max(0, e.duration - 50); }).observe({ type: 'longtask', buffered: true });
"""


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--throttle", type=float, default=4.0)
    ap.add_argument("--runs", type=int, default=3)
    ap.add_argument("--out", default="")
    ap.add_argument("--enforce", action="store_true")
    ap.add_argument("--only", default="", help="comma-separated pages to measure instead of all")
    ap.add_argument("--debug", action="store_true", help="print what moved on pages that shift")
    a = ap.parse_args()
    port, data = free_port(), tempfile.mkdtemp(prefix="aegis-vitals-")
    srv = subprocess.Popen([sys.executable, str(ROOT / "run.py")], env={**os.environ, "SECUREAPP_DATA": data, "PORT": str(port), "AEGIS_NO_KEY_FILE": "1"}, cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    base = f"http://127.0.0.1:{port}"
    rows, failed = [], []
    try:
        for _ in range(80):
            try:
                urllib.request.urlopen(base + "/api/auth/status", timeout=1)
                break
            except Exception:
                time.sleep(0.5)
        c = httpx.Client(base_url=base, timeout=30)
        r = c.post("/api/auth/setup", json={"username": "admin", "password": PW, "org_name": "Northbridge College", "kind": "college", "demo": True})
        h = {"x-requested-with": "aegis", "x-csrf-token": r.json()["csrf"]}
        secret = c.post("/api/auth/mfa/setup", headers=h).json()["secret"]
        c.post("/api/auth/mfa/enable", headers=h, json={"code": pyotp.TOTP(secret).now()})
        time.sleep(4)  # let the demo traffic settle so every page has something to draw
        with sync_playwright() as pw:
            b = pw.chromium.launch(headless=True)
            for path in (a.only.split(",") if a.only else PAGES):
                runs = []
                for _ in range(a.runs):
                    ctx = b.new_context(viewport={"width": 1280, "height": 800}, reduced_motion="reduce")  # a new context each time is a cold cache
                    ctx.add_cookies([{"name": k, "value": v, "url": base} for k, v in c.cookies.items()])
                    ctx.add_init_script(INIT)
                    p = ctx.new_page()
                    cdp = ctx.new_cdp_session(p)
                    if a.throttle > 1:
                        cdp.send("Emulation.setCPUThrottlingRate", {"rate": a.throttle})
                    p.goto(base + path, wait_until="networkidle")
                    time.sleep(1.0)
                    v = p.evaluate("window.__v")
                    kb = p.evaluate("performance.getEntriesByType('resource').reduce((s, e) => s + (e.transferSize || 0), 0) / 1024")
                    if a.debug and v["cls"] > 0.05:
                        print(path, p.evaluate("window.__shifts"))
                    runs.append({"lcp_ms": round(v["lcp"]), "cls": round(v["cls"], 4), "long_task_ms": round(v["longMs"]), "kb": round(kb)})
                    ctx.close()
                med = {k: statistics.median(x[k] for x in runs) for k in runs[0]}
                bad = [k for k in BUDGET if med[k] > BUDGET[k]]
                rows.append({"page": path, **med, "over": bad})
                if bad:
                    failed.append(path)
            b.close()
    finally:
        srv.kill()
        shutil.rmtree(data, ignore_errors=True)
    print(f"\nCPU slowed {a.throttle:g}x, cold cache, median of {a.runs}. Budget: LCP {BUDGET['lcp_ms']} ms, CLS {BUDGET['cls']}, long tasks {BUDGET['long_task_ms']} ms\n")
    print(f"{'page':24}{'LCP ms':>8}{'CLS':>8}{'long ms':>9}{'KB':>7}  note")
    for r in rows:
        print(f"{r['page']:24}{r['lcp_ms']:>8.0f}{r['cls']:>8.3f}{r['long_task_ms']:>9.0f}{r['kb']:>7.0f}  {'OVER: ' + ', '.join(r['over']) if r['over'] else 'ok'}")
    if a.out:
        Path(a.out).write_text(json.dumps({"throttle": a.throttle, "budget": BUDGET, "pages": rows}, indent=2))
    return 1 if (a.enforce and failed) else 0


if __name__ == "__main__":
    sys.exit(main())
