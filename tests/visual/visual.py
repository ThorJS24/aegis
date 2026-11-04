"""Visual regression: screenshots of pages whose content does not change from run to run, compared with stored baselines.

  python tests/visual/visual.py            compare (exit 1 on a difference above the threshold)
  python tests/visual/visual.py --update   accept the current look as the new baseline

Baselines are taken in Chromium at a fixed size, in both themes, with animations disabled. Differences are written next to the
baselines as *.diff.png so you can see what moved. Fonts differ between operating systems, so baselines are only valid on the
platform that made them; CI should generate its own with --update on a trusted commit.
"""
import argparse
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import httpx
import pyotp
from PIL import Image, ImageChops
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[2]
BASE_DIR = Path(__file__).parent / "baseline"
PW = "Str0ng!Passw0rd"
STILL = {"learn", "arch-crypto", "arch-shield"}
THRESHOLD = 0.004  # fraction of pixels allowed to differ (anti-aliasing noise)
PAGES = [("crosswalk", "/framework/frameworks"), ("soa", "/framework/soa"), ("checklists", "/framework/checklists"), ("registers", "/registers/consent"),
         ("email", "/email"), ("policies", "/framework/policies"), ("procedures", "/framework/procedures"),
         ("learn", "/learn"), ("arch-crypto", "/architecture?open=crypto"), ("arch-shield", "/architecture?open=shield")]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--update", action="store_true")
    ap.add_argument("--browser", default="chromium")
    a = ap.parse_args()
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    data = tempfile.mkdtemp(prefix="aegis-vis-")
    srv = subprocess.Popen([sys.executable, str(ROOT / "run.py")], env={**os.environ, "SECUREAPP_DATA": data, "PORT": str(port), "DATABASE_URL": "", "REDIS_URL": "", "SECUREAPP_SIM": "0"},
                           cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    base = f"http://127.0.0.1:{port}"
    failures, taken = [], 0
    try:
        for _ in range(60):
            try:
                httpx.get(base + "/api/auth/status", timeout=1)
                break
            except Exception:
                time.sleep(0.5)
        c = httpx.Client(base_url=base, timeout=30)
        r = c.post("/api/auth/setup", json={"username": "admin", "password": PW, "org_name": "Visual Org", "kind": "college", "demo": True})
        hdr = {"x-requested-with": "aegis", "x-csrf-token": r.json()["csrf"]}
        secret = c.post("/api/auth/mfa/setup", headers=hdr).json()["secret"]
        c.post("/api/auth/mfa/enable", headers=hdr, json={"code": pyotp.TOTP(secret).now()})
        BASE_DIR.mkdir(parents=True, exist_ok=True)
        with sync_playwright() as p:
            browser = getattr(p, a.browser).launch(headless=True)
            for theme in ("light", "dark"):
                ctx = browser.new_context(viewport={"width": 1280, "height": 900}, color_scheme=theme)
                ctx.add_cookies([{"name": k, "value": v, "url": base} for k, v in c.cookies.items()])
                ctx.add_init_script(f"try{{localStorage.setItem('aegis-theme','{theme}')}}catch(e){{}}")
                page = ctx.new_page()
                # the walkthrough and diagram pages animate on their own; with reduced motion they hold still, so their baselines are stable
                ctx_rm = browser.new_context(viewport={"width": 1280, "height": 900}, color_scheme=theme, reduced_motion="reduce")
                ctx_rm.add_cookies([{"name": k, "value": v, "url": base} for k, v in c.cookies.items()])
                ctx_rm.add_init_script(f"try{{localStorage.setItem('aegis-theme','{theme}')}}catch(e){{}}")
                page_rm = ctx_rm.new_page()
                for name, path in PAGES:
                    page = page_rm if name in STILL else ctx.pages[0]
                    page.goto(base + path)
                    page.wait_for_load_state("networkidle")
                    time.sleep(0.8)
                    # live alert toasts arrive at random moments and are not part of the page being compared
                    page.evaluate("document.querySelectorAll('[data-sonner-toaster]').forEach(e => { e.style.display = 'none'; })")
                    shot = Path(tempfile.mkdtemp()) / "now.png"
                    page.screenshot(path=str(shot), full_page=False, animations="disabled", caret="initial")
                    target = BASE_DIR / f"{name}-{theme}.png"
                    taken += 1
                    if a.update or not target.exists():
                        shutil.copy(shot, target)
                        print(f"  baseline written: {target.name}")
                        continue
                    old, new = Image.open(target).convert("RGB"), Image.open(shot).convert("RGB")
                    if old.size != new.size:
                        failures.append((target.name, "size changed"))
                        continue
                    diff = ImageChops.difference(old, new)
                    changed = sum(1 for px in diff.convert("L").getdata() if px > 24) / (old.size[0] * old.size[1])
                    ok = changed <= THRESHOLD
                    print(f"  {'PASS' if ok else 'FAIL'} {target.name}  {changed * 100:.2f}% of pixels differ")
                    if not ok:
                        failures.append((target.name, f"{changed * 100:.2f}%"))
                        Image.merge("RGB", [diff.split()[0].point(lambda v: 255 if v > 24 else 0)] * 3).save(BASE_DIR / f"{name}-{theme}.diff.png")
                ctx.close(); ctx_rm.close()
            browser.close()
    finally:
        subprocess.run(["taskkill", "/PID", str(srv.pid), "/T", "/F"], capture_output=True) if os.name == "nt" else srv.kill()
        shutil.rmtree(data, ignore_errors=True)
    print(f"\n{taken - len(failures)} of {taken} screens match" if not a.update else f"\n{taken} baselines written")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
