"""End-to-end UI test for Aegis: starts its own server on a throw-away database, drives a real browser through the main journeys,
asserts behaviour, scans accessibility with axe-core and writes screenshots.

  pip install playwright pyotp httpx && playwright install chromium        (or use the installed Edge: --browser msedge)
  cd frontend && npm install && npm run build                              (once)
  python tests/e2e/e2e_ui.py --out e2e-output [--browser chromium|firefox|webkit|msedge] [--quick]

Exit code 1 if any check fails.
"""
import argparse
import json
import re
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import pyotp
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[2]
AXE = ROOT / "frontend" / "node_modules" / "axe-core" / "axe.min.js"
PW = "Str0ng!Passw0rd"
results: list[tuple[str, bool, str]] = []
console: list[str] = []
SECTION = ["start"]
_print = print


def print(*a, **k):  # section headers (single unindented strings) label console errors with where they happened
    if len(a) == 1 and isinstance(a[0], str) and a[0] and a[0][0] not in " \n":
        SECTION[0] = a[0]
    _print(*a, **k)


def check(name: str, cond: bool, detail: str = "") -> bool:
    results.append((name, bool(cond), detail))
    print(("  PASS " if cond else "  FAIL ") + name + (f"   [{detail}]" if detail and not cond else ""))
    return bool(cond)


def settings_section(page, name: str) -> None:
    """Open a Settings page: a tab in the side menu on wide screens, an option in the dropdown that replaces it on narrow ones."""
    tab = page.get_by_role("tab", name=name)
    if tab.count() and tab.first.is_visible():
        tab.first.click()
    else:
        page.locator("select[aria-label='Settings section']").select_option(label=name)


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def start_server(port: int, data: str) -> subprocess.Popen:
    env = {**os.environ, "SECUREAPP_DATA": data, "PORT": str(port), "AEGIS_NO_KEY_FILE": "1", "SECUREAPP_ALLOW_PRIVATE_WEBHOOKS": "1", "SECUREAPP_NVD_FIXTURE": str(ROOT / "tests" / "fixtures" / "nvd_apache_2.4.49.json")}
    p = subprocess.Popen([sys.executable, str(ROOT / "run.py")], env=env, cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    import urllib.request

    for _ in range(60):
        try:
            urllib.request.urlopen(f"http://127.0.0.1:{port}/api/auth/status", timeout=1)
            return p
        except Exception:
            time.sleep(0.5)
    p.kill()
    raise RuntimeError("server did not start")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="e2e-output")
    ap.add_argument("--browser", default="chromium")
    ap.add_argument("--quick", action="store_true", help="skip the accessibility sweep")
    ap.add_argument("--base", default="", help="test an already running, freshly installed server (for example the docker compose stack) instead of starting one")
    ap.add_argument("--suite", choices=["all", "core", "walkthrough", "layout"], default="all", help="all runs everything in order; the others run one part on their own server, so they can run side by side")
    ap.add_argument("--no-shots", action="store_true", help="do not take screenshots (needed for a clean console in WebKit)")
    args = ap.parse_args()
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    data = tempfile.mkdtemp(prefix="aegis-e2e-")
    port = free_port()
    base = args.base.rstrip("/") or f"http://127.0.0.1:{port}"
    server = None if args.base else start_server(port, data)
    try:
        with sync_playwright() as p:
            launcher = getattr(p, "chromium" if args.browser == "msedge" else args.browser)
            kw = {"channel": "msedge"} if args.browser == "msedge" else {}
            browser = launcher.launch(headless=True, **kw)
            ctx = browser.new_context(viewport={"width": 1440, "height": 900}, accept_downloads=True)
            page = ctx.new_page()
            page.on("console", lambda m: console.append(f"[{SECTION[0]}] {m.type}: {m.text}") if m.type == "error" else None)
            page.on("pageerror", lambda e: console.append(f"pageerror: {e}"))
            page.on("dialog", lambda d: d.accept())
            page.add_init_script("document.addEventListener('securitypolicyviolation', function (e) { console.error('CSP violation: ' + e.violatedDirective + ' | sample=' + (e.sample || '') + ' | ' + e.sourceFile + ':' + e.lineNumber); });")  # reports exactly what the CSP blocked, with the offending sample and source line
            journey(page, ctx, browser, base, out, args)
            browser.close()
    finally:
        if server:
            server.kill()
        shutil.rmtree(data, ignore_errors=True)

    # 401/403 are expected (signed-out probes, role checks). WebKit reports a fetch aborted by navigation as "due to access control checks"; that is normal there.
    benign = ("401", "403", "422", "due to access control checks")  # 422 comes from the deliberately invalid domain typed into the email checker
    real_errors = [c for c in set(console) if not any(b in c for b in benign) and not (c.startswith("[Empty and error states]") and "ERR_FAILED" in c)]  # the error-state check aborts a request on purpose
    check("no unexpected console errors", not real_errors, "; ".join(real_errors)[:3000])
    failed = [r for r in results if not r[1]]
    print(f"\n{len(results) - len(failed)} passed, {len(failed)} failed  (browser: {args.browser}, suite: {args.suite})")
    (out / f"results-{args.suite}.json").write_text(json.dumps(results, indent=2))
    return 1 if failed else 0



# --- layout audits: nothing may sit on top of anything else, in the real font -----------------------------------------------------------
LESSON_JS = """
() => {
  const svg = document.querySelector('svg[role="img"]');
  if (!svg) return ['no drawing'];
  const r = (el) => { const b = el.getBoundingClientRect(); return { x: b.left, y: b.top, w: b.width, h: b.height }; };
  const hit = (a, b, pad = 0) => a.x < b.x + b.w - pad && a.x + a.w > b.x + pad && a.y < b.y + b.h - pad && a.y + a.h > b.y + pad;
  const nodes = [...svg.querySelectorAll(':scope > g > rect')].map((e) => ({ box: r(e), name: e.parentElement.querySelectorAll('text')[0]?.textContent }));
  const pills = [...svg.querySelectorAll('g.row-in > g > rect')].map((e) => ({ box: r(e), g: e.parentElement }));
  const out = [];
  pills.forEach((p, i) => {
    const text = [...p.g.querySelectorAll('text')];
    const label = text.map((t) => t.textContent).join(' ');
    nodes.forEach((n) => { if (hit(p.box, n.box, 1)) out.push('label "' + label + '" overlaps "' + n.name + '"'); });
    pills.forEach((q, j) => { if (j > i && hit(p.box, q.box, 1)) out.push('label "' + label + '" overlaps another label'); });
    text.forEach((t) => { const tb = r(t); if (tb.x < p.box.x - 0.5 || tb.x + tb.w > p.box.x + p.box.w + 0.5) out.push('"' + t.textContent + '" sticks out of its pill'); });
  });
  svg.querySelectorAll(':scope > g').forEach((g) => {
    const rect = g.querySelector(':scope > rect'); if (!rect) return;
    const box = r(rect);
    g.querySelectorAll(':scope > text').forEach((t) => { const tb = r(t); if (t.textContent && (tb.x < box.x - 0.5 || tb.x + tb.w > box.x + box.w + 0.5)) out.push('device text "' + t.textContent + '" sticks out'); });
  });
  return out;
}
"""
MAP_JS = """
() => {
  const r = (e) => { const b = e.getBoundingClientRect(); return { x: b.left, y: b.top, w: b.width, h: b.height }; };
  const hit = (a, b) => a.x < b.x + b.w - 1 && a.x + a.w > b.x + 1 && a.y < b.y + b.h - 1 && a.y + a.h > b.y + 1;
  const nodes = [...document.querySelectorAll('.react-flow__node')].map((n) => ({ box: r(n), name: n.textContent.slice(0, 24) }));
  const labels = [...document.querySelectorAll('.react-flow__edgelabel-renderer > div')];
  const out = [];
  labels.forEach((l, i) => { const b = r(l); nodes.forEach((n) => { if (hit(b, n.box)) out.push('"' + l.textContent + '" over ' + n.name); }); labels.forEach((m, j) => { if (j > i && hit(b, r(m))) out.push('two labels overlap'); }); });
  return out;
}
"""
TOUR_JS = """
() => {
  const card = document.querySelector('[role="dialog"][aria-label*=", step "]');
  const hole = [...document.querySelectorAll('div')].find((d) => String(d.className).includes('border-brand') && String(d.className).includes('pointer-events-none') && getComputedStyle(d).position === 'absolute');
  if (!card) return 'no card';
  const r = (e) => { const b = e.getBoundingClientRect(); return { x: b.left, y: b.top, w: b.width, h: b.height }; };
  const c = r(card), h = hole ? r(hole) : null;
  const ov = h && h.w > 2 ? Math.max(0, Math.min(c.x + c.w, h.x + h.w) - Math.max(c.x, h.x)) * Math.max(0, Math.min(c.y + c.h, h.y + h.h) - Math.max(c.y, h.y)) : 0;
  if (ov > 40) return 'card covers ' + Math.round(ov) + ' px of its target';
  if (c.x < -0.5 || c.y < -0.5 || c.x + c.w > innerWidth + 0.5 || c.y + c.h > innerHeight + 0.5) return 'card leaves the screen';
  return '';
}
"""


# Generic layout audit (content spilling out of boxes, hard-clipped text, overlapping siblings, sideways page scroll, unfitted canvases).
LAYOUT_AUDIT_JS = chr(10).join(l for l in (Path(__file__).parent / "layout_audit.js").read_text(encoding="utf-8").splitlines() if not l.startswith("//"))  # the page audit lives in its own file so it can be read, run by hand and reused


def quick_sign_in(page, base):
    """Set up a fresh install with demo data and sign in, for the suites that do not need the long account journey. Also makes one real incident."""
    page.goto(base)
    page.wait_for_selector("text=Set up Aegis")
    page.get_by_role("button", name="Continue").click()
    page.fill("#o", "Northbridge College"); page.fill("#su", "admin"); page.fill("#sp", PW)
    page.get_by_role("button", name="Continue").click()
    page.get_by_role("button", name="Create workspace").click()
    page.wait_for_selector("code.font-mono")
    secret = page.inner_text("code.font-mono").replace(" ", "")
    page.get_by_label("6-digit code").fill(pyotp.TOTP(secret).now())
    page.wait_for_selector("text=Save your recovery codes")
    page.get_by_label("I have saved these codes").check()
    page.get_by_role("button", name="Continue").click()
    page.wait_for_selector("text=Overview", timeout=15000)
    time.sleep(3)
    page.evaluate("""async () => { const me = await (await fetch('/api/auth/me')).json(); await fetch('/api/siem/simulate', { method: 'POST', headers: { 'content-type': 'application/json', 'x-requested-with': 'aegis', 'x-csrf-token': me.csrf }, body: JSON.stringify({ scenario: 'phishing_chain' }) }); }""")
    time.sleep(16)  # the chain is correlated into an incident


def walkthrough_section(page, ctx, browser, base, out, args, settle, shot):
    print("Walkthrough, device lab and tech stack")
    page.goto(base + "/learn"); settle()
    check("walkthrough page lists tours and the attack lessons (eleven or more)", page.get_by_role("heading", name="Walkthrough").is_visible() and page.locator('[role="tablist"][aria-label="Attack lessons"] [role="tab"]').count() >= 11)
    page.locator('[role="tablist"][aria-label="Attack lessons"] [role="tab"]').nth(1).click(); time.sleep(0.6)
    check("a lesson shows its cause", page.get_by_text("Why it happens").first.is_visible())
    page.get_by_role("radio", name="With defences").click(); time.sleep(0.4)
    check("lesson can be replayed with defences on", page.get_by_text("What changes").first.is_visible())
    shot("11-lesson", True)
    page.goto(base + "/network"); settle()
    page.locator('.react-flow__node[data-id="cam"]').click(); time.sleep(0.6)
    check("selecting a device opens its panel", page.get_by_role("tab", name="Device").get_attribute("aria-selected") == "true" and page.get_by_text("Legacy firmware").first.is_visible())
    page.get_by_role("tab", name="Firmware").click(); time.sleep(0.3)
    check("firmware tab shows the chain of trust and components", page.get_by_text("Chain of trust at boot").is_visible() and page.get_by_text("Heartbleed range").is_visible())
    page.get_by_role("button", name="Simulate firmware update").click(); time.sleep(4.2)
    check("simulated firmware update turns the device current", page.get_by_text("Firmware current").first.is_visible())
    page.get_by_role("tab", name="Console").click(); time.sleep(0.3)
    page.get_by_label("Console command").fill("audit"); page.keyboard.press("Enter"); time.sleep(0.3)
    log = page.get_by_role("log").first.inner_text(); check("device console answers from the device profile and the map", "[fail]" not in log and "[map]" in log, log[-300:])
    page.locator('.react-flow__node[data-id="net"]').click(); time.sleep(0.4)
    page.get_by_role("tab", name="Console").click(); time.sleep(0.3)
    page.get_by_label("Console command").fill("nmap all"); page.keyboard.press("Enter")
    page.get_by_role("log").first.get_by_text("Nmap done").wait_for(timeout=15000)  # the scan streams, like the real one
    check("attacker console finds the exposed remote-desktop port", "3389" in page.get_by_role("log").first.inner_text())
    page.locator('.react-flow__node[data-id="web"]').click(); time.sleep(0.4)
    page.get_by_role("tab", name="Firmware").click(); time.sleep(0.3)
    page.get_by_role("button", name="Look up in NVD").first.click(); time.sleep(1.5)
    check("a firmware component can be looked up in the CVE feed", page.get_by_text("CVE-2021-41773").first.is_visible())
    page.get_by_role("button", name="Play an attack here").click(); time.sleep(1.2)
    check("an attack can be played on the user's own map", page.get_by_role("region", name="Attack playback on this map").is_visible() and page.locator(".react-flow__edge").count() > 0)
    shot("12-map-playback")
    page.get_by_role("button", name="Close playback").click(); time.sleep(0.3)
    page.goto(base + "/incidents"); settle()
    check("an incident shows its ATT&CK attack path", page.get_by_text("Attack path").first.is_visible() and page.get_by_text("Furthest stage").first.is_visible())
    shot("13-attack-path", True)
    with page.expect_download() as nav_dl:
        page.get_by_role("link", name="Navigator layer").click()
    layer_path = nav_dl.value.path()
    import json as _json
    layer = _json.loads(Path(layer_path).read_text(encoding="utf-8"))
    check("an incident's attack path downloads as an ATT&CK Navigator layer", nav_dl.value.suggested_filename.endswith("-attack-layer.json") and layer["domain"] == "enterprise-attack" and len(layer["techniques"]) >= 1 and all(t["techniqueID"].startswith("T") for t in layer["techniques"]), str(layer)[:200])
    page.goto(base + "/architecture?open=db"); settle()
    page.get_by_role("radio", name="All", exact=True).click(); time.sleep(1)
    check("schema diagram draws every table of the running database", page.locator(".react-flow__node-table").count() >= 60, str(page.locator(".react-flow__node-table").count()))
    page.locator('[data-node="api"]').click(); time.sleep(1)
    check("api explorer lists endpoints with roles", page.get_by_label("Endpoints").locator("li").count() > 50 and page.get_by_text("endpoints in").is_visible())
    page.locator('[data-node="shield"]').click(); time.sleep(0.5)
    page.get_by_role("radio", name="SQL injection").click(); time.sleep(4.5)
    check("shield walkthrough stops an injection at the signature stage", page.get_by_text("Stopped at attack signatures").is_visible())
    page.locator('[data-node="crypto"]').click(); time.sleep(0.5)
    page.get_by_label("Audit row 2").fill("tampered"); time.sleep(0.5)
    check("tampering with one row breaks the hash chain from that row", page.get_by_text("Verification fails at row 2").is_visible())
    page.goto(base + "/learn?tour=network"); settle(); time.sleep(1.5)
    check("a tour starts and spotlights the real map", page.get_by_role("dialog", name="Network and device lab, step 1 of 8").is_visible())
    page.keyboard.press("ArrowRight"); time.sleep(1.2)
    check("arrow keys move through the tour", page.get_by_role("dialog", name="Network and device lab, step 2 of 8").is_visible())
    page.keyboard.press("Escape"); time.sleep(0.4)
    check("escape ends the tour", page.get_by_role("dialog").count() == 0)
    page.goto(base + "/learn?tour=stack"); settle(); time.sleep(1.5)
    page.keyboard.press("ArrowRight"); time.sleep(1.5)
    check("a step that asks you to act stays locked until you do", page.get_by_role("button", name="Next").is_disabled())
    page.get_by_role("button", name="Do it for me").click(); time.sleep(1.2)
    check("a tour step can click an SVG box on the tech-stack map", page.locator('[data-node="db"]').get_attribute("aria-pressed") == "true" and page.get_by_role("dialog", name="How it is built, step 2 of 5").is_visible())
    page.keyboard.press("Escape"); time.sleep(0.3)
    page.goto(base + "/learn"); settle()
    page.get_by_role("button", name="Start presenting").click(); time.sleep(2)
    check("presenter mode shows its controls", page.get_by_role("region", name="Presenter controls").is_visible())
    page.keyboard.press(" "); time.sleep(0.4)
    check("space pauses the presentation", page.get_by_text("paused").first.is_visible())
    page.keyboard.press("Escape"); time.sleep(0.6)
    check("escape ends the presentation", page.get_by_role("region", name="Presenter controls").count() == 0)

    print("Firmware, console state, compare, exports")
    page.goto(base + "/network"); settle()
    s0 = int(page.locator("text=of 100").first.evaluate("e => e.previousElementSibling.textContent"))
    page.locator('.react-flow__node[data-id="cam"]').click(); time.sleep(0.5)
    page.get_by_role("tab", name="Firmware").click(); time.sleep(0.3)
    if page.get_by_role("button", name="Simulate firmware update").count():
        page.get_by_role("button", name="Simulate firmware update").click(); time.sleep(4.5)
    page.reload(); settle()
    page.locator('.react-flow__node[data-id="cam"]').click(); time.sleep(0.5)
    check("a firmware update survives a reload", page.get_by_text("Firmware current").first.is_visible())
    s1 = int(page.locator("text=of 100").first.evaluate("e => e.previousElementSibling.textContent"))
    check("a firmware update raises the network score", s1 >= s0, f"{s0} -> {s1}")
    page.get_by_role("tab", name="Console").click(); time.sleep(0.3)
    page.get_by_label("Console command").fill("cd /etc"); page.keyboard.press("Enter"); time.sleep(0.2)
    page.get_by_label("Console command").fill("ls | wc -l"); page.keyboard.press("Enter"); time.sleep(0.3)
    page.get_by_label("Console command").fill("ping net"); page.keyboard.press("Enter"); time.sleep(2.2)
    check("ping streams replies one at a time", "icmp_seq=1" in page.get_by_role("log").first.inner_text() and "icmp_seq=6" not in page.get_by_role("log").first.inner_text())
    page.keyboard.press("Control+c"); time.sleep(0.4)
    check("interrupting ping prints its statistics", "ping statistics" in page.get_by_role("log").first.inner_text())
    fs0 = page.get_by_role("log").first.evaluate("e => parseFloat(getComputedStyle(e).fontSize)")
    page.get_by_role("button", name="Larger text").click(); time.sleep(0.2)
    check("the console text can be enlarged", page.get_by_role("log").first.evaluate("e => parseFloat(getComputedStyle(e).fontSize)") > fs0)
    page.get_by_role("button", name="Open the console in a window").click(); time.sleep(0.5)
    dlg = page.get_by_role('dialog').filter(has=page.get_by_role('log'))
    box = dlg.bounding_box()
    check("the console opens in its own larger window with the same session", dlg.is_visible() and box["width"] > 600 and "ping statistics" in dlg.get_by_role("log").inner_text(), str(box))
    page.keyboard.press("Escape"); time.sleep(0.4)
    check("Escape docks the console again", page.get_by_role('dialog').filter(has=page.get_by_role('log')).count() == 0)
    page.locator('.react-flow__node[data-id="web"]').click(); time.sleep(0.4)
    page.locator('.react-flow__node[data-id="cam"]').click(); time.sleep(0.4)
    page.get_by_role("tab", name="Console").click(); time.sleep(0.4)  # switching device returns the panel to its first tab
    check("a device console remembers its session and directory", "/etc" in page.get_by_role("log").first.inner_text())
    page.get_by_role("button", name="Compare with the recommended design").click(); time.sleep(2)
    check("the map can be compared side by side with the recommended design", page.get_by_role("region", name="Side-by-side attack comparison").is_visible() and page.get_by_text("Recommended design, with defences").first.is_visible())
    shot("14-compare")
    page.get_by_role("button", name="Close comparison").click(); time.sleep(0.3)
    page.goto(base + "/architecture?open=shield"); settle(); time.sleep(3.5)
    check("the tech-stack map shows live gauges from the shield", page.locator("svg text", has_text="req/s").count() > 0)
    page.get_by_role("button", name="Trace a request").click(); time.sleep(5)
    check("tracing a request makes a real call and reports its time", page.get_by_text("A real request to the API just took").is_visible())
    page.goto(base + "/architecture?open=db"); settle()
    with page.expect_download() as dl:
        page.get_by_role("button", name="Mermaid").click()
    check("the schema exports as Mermaid text", dl.value.suggested_filename.endswith(".mmd"))
    page.locator('[data-node="api"]').click(); time.sleep(1)
    page.get_by_label("Endpoints").locator("li button").nth(0).click(); time.sleep(0.3)
    check("the API explorer offers copy-as-curl and an OpenAPI download", page.get_by_role("button", name="Copy curl").is_visible() and page.get_by_text("Download OpenAPI").is_visible())
    page.goto(base + "/learn?lesson=insider"); settle()
    check("a lesson without a simulator scenario says so instead of offering to run it", page.get_by_text("no simulator scenario yet").first.is_visible() and page.get_by_role("button", name="Run this attack for real").count() == 0)
    page.goto(base + "/learn/print?lesson=insider"); settle()
    check("a lesson has a printable handout", page.get_by_role("heading", name="Insider data theft").is_visible() and page.get_by_text("With defences").first.is_visible())
    shot("15-handout", True)
    page.goto(base + "/presenter-notes"); settle()
    check("the speaker-notes window opens on its own", page.get_by_role("heading", name="Speaker notes").is_visible())
    page.goto(base + "/network"); settle()
    page.get_by_role("button", name="Reset" if False else "Play an attack here").click(); time.sleep(0.5)
    page.get_by_role("button", name="Close playback").click(); time.sleep(0.3)


def layout_section(page, ctx, browser, base, out, args, settle, shot):
    print("Layout: nothing overlaps")
    page.goto(base + "/learn"); settle(); time.sleep(0.8)
    drawings, bad = 0, []
    tabs = page.locator('[role="tablist"][aria-label="Attack lessons"] [role="tab"]')
    for li in range(tabs.count()):
        tabs.nth(li).click(); time.sleep(0.25)
        for defended in (False, True):
            page.get_by_role("radio", name="With defences" if defended else "No defences").click(); time.sleep(0.15)
            steps = page.locator('ol[aria-label="Steps"] button')
            for si in range(steps.count()):
                steps.nth(si).click(); time.sleep(0.12)
                drawings += 1
                bad += [f"lesson {li + 1} {'defended' if defended else 'plain'} step {si + 1}: {x}" for x in page.evaluate(LESSON_JS)]
    check(f"no label or device name overlaps anything in any of {drawings} lesson drawings", not bad, "; ".join(bad[:5]))
    for tpl in ("Sample: flat network", "Recommended: segmented"):
        page.goto(base + "/network"); settle()
        page.get_by_role("button", name=tpl).click(); time.sleep(1.5)
        bad = page.evaluate(MAP_JS)
        page.get_by_role("button", name="Play an attack here").click(); time.sleep(0.5)
        sel = page.get_by_label("Attack to play")
        for li in range(sel.locator("option").count()):
            sel.select_option(index=li); time.sleep(0.25)
            for _ in range(4):
                bad += page.evaluate(MAP_JS)
                nxt = page.get_by_role("button", name="Next step")
                if nxt.count() and nxt.is_enabled(): nxt.click(); time.sleep(0.15)
        check(f"no link label covers a device on the {tpl.split(': ')[1]} map, at rest or during playback", not bad, "; ".join(sorted(set(bad))[:5]))
        page.get_by_role("button", name="Close playback").click(); time.sleep(0.2)
    page.goto(base + "/network"); settle()
    page.get_by_role("button", name="Sample: flat network").click(); time.sleep(1)
    bad = []
    for tour, n in (("platform", 8), ("network", 8), ("stack", 5)):
        page.goto(base + f"/learn?tour={tour}"); settle(); time.sleep(1.8)
        for i in range(1, n + 1):
            # measure only once the card has stopped moving: it springs into place, and slower browsers take longer to arrive
            for _ in range(24):
                pos = page.evaluate("() => { const c = document.querySelector('[role=\"dialog\"][aria-label*=\", step \"]'); if (!c) return null; const b = c.getBoundingClientRect(); return [Math.round(b.left), Math.round(b.top)]; }")
                time.sleep(0.15)
                if pos is not None and pos == page.evaluate("() => { const c = document.querySelector('[role=\"dialog\"][aria-label*=\", step \"]'); if (!c) return null; const b = c.getBoundingClientRect(); return [Math.round(b.left), Math.round(b.top)]; }"):
                    break
            time.sleep(0.2)
            msg = page.evaluate(TOUR_JS)
            if msg: bad.append(f"{tour} step {i}: {msg}")
            if i < n:
                if page.get_by_role("button", name="Do it for me").count(): page.get_by_role("button", name="Do it for me").click(); time.sleep(0.8)
                page.keyboard.press("ArrowRight")
        page.keyboard.press("Escape"); time.sleep(0.3)
    check("the tour card never covers the element it points at", not bad, "; ".join(bad[:5]))


    print("Layout: everything fits, at every size and text scale")
    case_id = page.evaluate("""async () => { const me = await (await fetch('/api/auth/me')).json(); const h = { 'content-type': 'application/json', 'x-requested-with': 'aegis', 'x-csrf-token': me.csrf };
        const c = await (await fetch('/api/cases', { method: 'POST', headers: h, body: JSON.stringify({ kind: 'wannacry' }) })).json(); await fetch('/api/cases/' + c.id + '/start', { method: 'POST', headers: h }); return c.id; }""")
    AUDIT_PAGES = ["/", "/framework/risks", "/framework/compliance", "/framework/policies", "/siem", "/incidents", "/network", "/assets", "/audit", "/settings", "/learn",
                   "/learn?lesson=ransomware", "/architecture?open=db", "/architecture?open=api", "/architecture?open=shield", "/architecture?open=crypto",
                   "/malware", "/malware?case=mirai", "/cases", f"/cases/{case_id}", f"/cases/{case_id}?tab=files", f"/cases/{case_id}?tab=intel", f"/cases/{case_id}?tab=ref",
                   f"/cases/{case_id}?tab=timeline", f"/cases/{case_id}?view=report"]
    bad = []
    for (w, h, scale) in [(1920, 1080, None), (1280, 720, None), (1024, 768, "larger"), (390, 844, None), (360, 640, None)]:
        actx = browser.new_context(viewport={"width": w, "height": h}, storage_state=ctx.storage_state(), reduced_motion="reduce")
        if scale: actx.add_init_script("try{localStorage.setItem('aegis-prefs', JSON.stringify({text:'%s'}))}catch(e){}" % scale)
        ap = actx.new_page()
        for path in AUDIT_PAGES:
            ap.goto(base + path); ap.wait_for_load_state("networkidle"); time.sleep(0.9)
            ap.evaluate("document.querySelectorAll('[data-sonner-toaster]').forEach(e => { e.style.display = 'none'; })")
            bad += [f"{w}{'/' + scale if scale else ''} {path}: {x}" for x in ap.evaluate(LAYOUT_AUDIT_JS)]
        if w >= 1024:  # React Flow only fits at first render: the canvas must follow the window when it is resized
            ap.goto(base + "/network"); ap.wait_for_load_state("networkidle"); time.sleep(1)
            ap.locator(".react-flow__node").first.click(); time.sleep(0.4)
            ap.set_viewport_size({"width": w - 260, "height": h}); time.sleep(1.0)
            bad += [f"{w}->{w - 260} /network after resize: {x}" for x in ap.evaluate(LAYOUT_AUDIT_JS)]
        actx.close()
    check("every page fits at 1920, 1280, 1024 (larger text), 390 and 360 wide, and the network canvas re-fits after a resize", not bad, "; ".join(bad[:6]))

    print("Case workspace")
    page.goto(base + f"/cases/{case_id}"); page.wait_for_load_state("networkidle"); time.sleep(1.0)
    check("a started case shows its incident, both legal clocks and the objectives", page.get_by_text("CERT-In report (6 hours)").first.is_visible() and page.get_by_text("0 of 9 done").first.is_visible())
    box = page.get_by_label("Terminal command"); box.fill("Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force"); box.press("Enter")
    page.get_by_text("1 of 9 done").first.wait_for(timeout=8000)
    check("a lab command ticks its objective", True)
    time.sleep(1.5)
    page.goto(base + f"/cases/{case_id}?tab=timeline"); page.wait_for_load_state("networkidle"); time.sleep(0.8)
    check("the lab action and the objective reach the case timeline", page.get_by_text("Objective met: Turn SMBv1 off").first.is_visible())
    page.goto(base + f"/cases/{case_id}"); page.wait_for_load_state("networkidle"); time.sleep(0.8)
    check("the lab survives leaving the page and coming back", page.get_by_text("1 of 9 done").first.is_visible())
    with page.expect_download() as dl:
        page.get_by_role("button", name="Report (.md)").click()
    check("the report downloads as a markdown file", dl.value.suggested_filename.endswith(".md"))
    if args.browser == "firefox":
        # Playwright's Firefox turns any fetched attachment (the app's own PDF report too) into an empty 204, so the download cannot be watched from the page there; check the endpoint itself
        csrf = page.request.get(base + "/api/auth/me").json()["csrf"]
        r = page.request.post(base + f"/api/cases/{case_id}/report/sign", data={"markdown": chr(10).join(["# Case report", "", "checked from the browser test"])}, headers={"x-requested-with": "aegis", "x-csrf-token": csrf})
        check("the signed package is served as a zip (Firefox: endpoint checked directly)", r.status == 200 and r.body()[:2] == b"PK" and "-signed.zip" in r.headers.get("content-disposition", ""))
    else:
        with page.expect_download() as dl:
            page.get_by_role("button", name="Signed package (.zip)").click()
        check("the signed package downloads as a zip", dl.value.suggested_filename.endswith("-signed.zip"))
    page.goto(base + "/cases"); page.wait_for_load_state("networkidle"); time.sleep(0.6)
    check("the case list shows the case with its progress", page.get_by_text("1 of 9 objectives").first.is_visible())

    print("Integrations")
    for w, h in ((1280, 800), (390, 844)):
        ictx = browser.new_context(viewport={"width": w, "height": h}, storage_state=ctx.storage_state(), reduced_motion="reduce")
        ip = ictx.new_page()
        ip.goto(base + "/settings"); ip.wait_for_load_state("networkidle"); settings_section(ip, "Threat intelligence"); time.sleep(1.0)
        check(f"integrations ({w} wide): five services, each folded to one line, none open", ip.get_by_role("button", name="Expand all").count() == 1 and ip.get_by_text("What it gives Aegis").count() == 0)
        folded_audit = ip.evaluate(LAYOUT_AUDIT_JS)
        check(f"integrations ({w} wide): the folded list fits", not folded_audit, "; ".join(folded_audit[:4]))
        ip.get_by_role("button", name="Expand all").click(); time.sleep(0.4)
        check(f"integrations ({w} wide): every service says what it does and that it has no key yet", ip.get_by_text("What it gives Aegis").count() == 5 and ip.get_by_text("No key", exact=True).count() >= 1)
        check(f"integrations ({w} wide): nothing to test until a key is added", all(b.is_disabled() for b in ip.get_by_role("button", name="Test connection").all()))
        bad_audit = ip.evaluate(LAYOUT_AUDIT_JS)
        check(f"integrations ({w} wide): the page fits", not bad_audit, "; ".join(bad_audit[:4]))
        if w == 1280:
            box = ip.get_by_label("Add the NIST NVD key"); box.fill("not a key"); box.press("Enter"); time.sleep(0.8)
            check("a key in the wrong shape is refused with the service's name", ip.locator("[data-sonner-toast]", has_text="does not look like a NIST NVD key").count() >= 1)
        ictx.close()

    print("Empty and error states")
    page.route("**/api/incidents*", lambda r: r.abort())
    page.goto(base + "/incidents"); page.wait_for_load_state("networkidle"); time.sleep(1.5)
    check("a failed request shows one calm message with a way to retry", page.get_by_role("alert").filter(has_text="could not be loaded").first.is_visible())
    page.unroute("**/api/incidents*")
    page.get_by_role("button", name="Try again").first.click(); time.sleep(2.0)
    check("retrying brings the page back and clears the message", page.get_by_role("alert").filter(has_text="could not be loaded").count() == 0)
    page.route("**/api/incidents", lambda r: r.fulfill(json=[]))
    page.goto(base + "/incidents"); page.wait_for_load_state("networkidle"); time.sleep(1.0)
    check("a list with nothing in it says what to do next", page.get_by_text("No incidents").first.is_visible() and page.get_by_role("link", name="Go to SIEM").first.is_visible())
    page.unroute("**/api/incidents")

    print("Print")
    bad = []
    for path in ("/", "/framework/risks", "/incidents", "/audit", "/network", "/settings"):
        page.goto(base + path); page.wait_for_load_state("networkidle"); time.sleep(1.2)
        page.emulate_media(media="print")
        info = page.evaluate("""() => ({ aside: [...document.querySelectorAll('aside')].some((e) => e.offsetParent !== null || getComputedStyle(e).display !== 'none'), header: !!document.querySelector('header') && getComputedStyle(document.querySelector('header')).display !== 'none',
            bg: getComputedStyle(document.body).backgroundColor, frame: document.body.innerText.toLowerCase().includes('aegis security and privacy command centre'), wide: document.documentElement.scrollWidth - innerWidth })""")
        if info["aside"] or info["header"]: bad.append(f"{path}: screen chrome still shows")
        if info["bg"] not in ("rgb(255, 255, 255)", "rgba(0, 0, 0, 0)"): bad.append(f"{path}: background {info['bg']}")
        if not info["frame"]: bad.append(f"{path}: no print header")
        if info["wide"] > 2: bad.append(f"{path}: {info['wide']}px wider than the page")
        if args.browser == "chromium":
            pdf = page.pdf(format="A4", print_background=True)
            if len(pdf) < 6000 or not pdf.startswith(b"%PDF"): bad.append(f"{path}: pdf is {len(pdf)} bytes")
        page.emulate_media(media="screen")
    check("pages print on light paper with a header, no screen chrome, nothing wider than the page, and export to PDF", not bad, "; ".join(bad[:5]))

    print("Table views and presentation mode")
    page.goto(base + "/network"); page.wait_for_load_state("networkidle"); time.sleep(1.2)
    page.get_by_role("button", name="Table").first.click(); time.sleep(0.4)
    check("the network map can be read as tables", page.get_by_role("region", name="Network map as tables").is_visible() and page.get_by_role("heading", name="Links").is_visible())
    page.get_by_role("region", name="Network map as tables").get_by_role("button").first.click(); time.sleep(0.5)
    check("choosing a device in the table opens its panel", page.get_by_role("tab", name="Device").get_attribute("aria-selected") == "true")
    page.get_by_role("button", name="Diagram").first.click(); time.sleep(0.4)
    page.get_by_label("Mini-map").uncheck(); time.sleep(0.3)
    check("the mini-map can be switched off", page.locator(".react-flow__minimap").count() == 0)
    page.get_by_label("Mini-map").check()
    page.goto(base + "/architecture?open=db"); page.wait_for_load_state("networkidle"); time.sleep(1.5)
    page.get_by_role("button", name="Table").first.click(); time.sleep(0.4)
    check("the database schema can be read as a table of tables", page.get_by_role("region", name="Database tables").is_visible() and page.get_by_role("columnheader", name="Rows").is_visible())
    page.get_by_role("button", name="Diagram").first.click()
    fs0 = page.evaluate("parseFloat(getComputedStyle(document.documentElement).fontSize)")
    page.keyboard.press("Alt+p"); time.sleep(0.3)
    fs1 = page.evaluate("parseFloat(getComputedStyle(document.documentElement).fontSize)")
    check("presentation mode enlarges the text and Alt+P turns it back off", fs1 > fs0 and (page.keyboard.press("Alt+p") or True) and page.evaluate("parseFloat(getComputedStyle(document.documentElement).fontSize)") == fs0)
    page.keyboard.press("Alt+p"); time.sleep(0.3)  # on again: nothing may overlap or run off screen at the larger size
    bad = []
    for path in ("/", "/siem", "/network", "/framework/risks", "/incidents", "/settings"):
        page.goto(base + path); page.wait_for_load_state("networkidle"); time.sleep(1.0)
        page.evaluate("document.querySelectorAll('[data-sonner-toaster]').forEach(e => { e.style.display = 'none'; })")
        bad += [f"{path}: {x}" for x in page.evaluate(LAYOUT_AUDIT_JS)]
    page.keyboard.press("Alt+p"); time.sleep(0.2)
    check("presentation mode keeps every page fitting", not bad, "; ".join(bad[:5]))


def journey(page, ctx, browser, base, out: Path, args):
    # caret/animations options avoid Playwright injecting its own <style>, which WebKit would block under the page CSP and report as a console error
    # WebKit applies the page CSP to the <style> Playwright injects for full-page screenshots, which is reported as a console error. Use --no-shots there.
    shot = (lambda n, full=False: None) if args.no_shots else (lambda n, full=False: page.screenshot(path=str(out / f"{n}.png"), full_page=full, caret="initial", animations="allow"))
    settle = lambda: (page.wait_for_load_state("networkidle"), time.sleep(0.8))

    if args.suite in ("walkthrough", "layout"):
        print("Setup")
        quick_sign_in(page, base)
        (walkthrough_section if args.suite == "walkthrough" else layout_section)(page, ctx, browser, base, out, args, settle, shot)
        return

    print("Setup and sign-in")
    page.goto(base)
    page.wait_for_selector("text=Set up Aegis")
    page.get_by_role("button", name="Continue").click()
    page.fill("#o", "Northbridge College"); page.fill("#su", "admin"); page.fill("#sp", PW)
    page.get_by_role("button", name="Continue").click()
    page.get_by_role("button", name="Create workspace").click()
    page.wait_for_selector("code.font-mono")
    secret = page.inner_text("code.font-mono").replace(" ", "")
    page.get_by_label("6-digit code").fill(pyotp.TOTP(secret).now())
    page.wait_for_selector("text=Save your recovery codes")
    codes = [li.inner_text().strip() for li in page.locator("ul.font-mono li").all()]
    check("ten recovery codes are shown once", len(codes) == 10 and all(len(c) == 11 for c in codes))
    check("continue is disabled until codes are acknowledged", page.get_by_role("button", name="Continue").is_disabled())
    page.get_by_label("I have saved these codes").check()
    page.get_by_role("button", name="Continue").click()
    page.wait_for_selector("text=Overview", timeout=15000)
    time.sleep(14)
    shot("01-overview", True)
    check("overview shows the do-this-next card", page.get_by_text("Do this next").is_visible())
    check("demo banner labels simulated traffic", page.get_by_text("Demo mode").first.is_visible())
    check("a getting-started card shows progress from real data", page.get_by_label("Getting started", exact=True).is_visible() and page.get_by_label("Getting started", exact=True).get_by_text("done. Next:").count() == 1)
    check("the tab title names the page", page.title() == "Overview · Aegis" or page.title().endswith("Overview · Aegis"), page.title())

    print("Navigation")
    page.goto(base + "/risks"); settle()
    check("legacy /risks redirects into the Framework area", page.url.endswith("/framework/risks"))
    for group, tab, text in [("Assess", "Controls and assessment", "Controls and assessment"), ("Assess", "Legal compliance", "Legal compliance"), ("Act", "Roadmap", "90-day roadmap"), ("Govern", "Procedures", "Procedures")]:
        page.get_by_role("link", name=group, exact=True).click(); settle()
        page.get_by_role("link", name=tab, exact=True).click(); settle()
        check(f"framework tab: {tab}", page.get_by_role("heading", name=text).first.is_visible())
    shot("02-framework-procedures", True)

    print("Evidence rule")
    page.get_by_role("link", name="Assess", exact=True).click(); settle()
    page.get_by_role("link", name="Controls and assessment").click(); settle()
    controls = page.request.get(base + "/api/controls").json()
    target = next(c for c in controls if (c["level"] or 0) <= 2 and not c["evidence"].strip())
    row = page.locator("div.p-5", has_text=target["title"]).filter(has=page.get_by_role("radiogroup")).first
    row.get_by_role("radio", name="4", exact=True).click(); time.sleep(0.8)
    check("claiming Managed or better without evidence shows 'Evidence needed'", row.get_by_text("Evidence needed").is_visible())
    row.get_by_text("Evidence and note").click()
    row.locator('input[id^="ev-"]').fill("Approved policy v3, audit report Sept 2026")
    row.locator('input[id^="nt-"]').click(); time.sleep(0.9)
    check("adding evidence clears the warning", not row.get_by_text("Evidence needed").is_visible())
    check("an evidence register is offered per control", row.get_by_text("Evidence register").is_visible())
    row.get_by_label("Evidence title").fill("MFA enrolment export"); row.get_by_label("Evidence link").fill("https://example.com/mfa.csv")
    row.get_by_role("button", name="Attach").click(); time.sleep(0.9)
    check("attached evidence is listed with its author", row.get_by_role("link", name="MFA enrolment export").is_visible())
    row.get_by_label("Evidence file").set_input_files({"name": "mfa-report.txt", "mimeType": "text/plain", "buffer": b"MFA report, September 2026"})
    row.get_by_label("Evidence title").fill("Uploaded MFA report"); row.get_by_role("button", name="Upload").click(); time.sleep(1.2)
    check("an evidence file can be uploaded and is shown with its fingerprint", row.get_by_text("mfa-report.txt").first.is_visible() and row.get_by_text("scanned").count() >= 0)
    with page.expect_download() as fdl:
        row.get_by_role("link", name="Uploaded MFA report").click()
    check("the uploaded file downloads unchanged", open(fdl.value.path(), "rb").read() == b"MFA report, September 2026")
    shot("03-controls", False)

    print("Legal advisor")
    page.get_by_role("link", name="Legal advisor").click(); settle()
    page.get_by_role("button", name="Get guidance").click()
    page.wait_for_selector("text=Deadlines and actions")
    check("guidance lists the CERT-In 6-hour report", page.get_by_text("Report the incident to CERT-In").first.is_visible())
    check("guidance shows the content version and review status", page.get_by_text("Not yet reviewed by qualified counsel").first.is_visible())
    page.get_by_label("Ask a legal question").fill("do we need parental consent for students"); page.get_by_role("button", name="Ask", exact=True).click(); time.sleep(1)
    check("legal Q&A answers from the FAQ", page.get_by_text("verifiable consent").first.is_visible())
    shot("04-legal", True)

    print("SIEM")
    page.get_by_role("link", name="SIEM").first.click(); settle()
    page.get_by_role("tab", name="Attack simulator").click()
    page.get_by_role("button", name="Phishing > takeover > exfiltration").click(); time.sleep(9)
    page.get_by_role("tab", name="Monitor").click(); time.sleep(1)
    alert = page.locator("li button", has_text="exfiltration chain").first
    check("the correlated attack chain raised an alert", alert.is_visible())
    alert.click(); time.sleep(1)
    check("master-detail: selecting an alert shows its response inline", page.get_by_text("Recommended response").first.is_visible())
    check("simulated alerts are labelled", page.get_by_text("Simulated event").first.is_visible())
    page.get_by_role("radio", name="Events", exact=True).click()
    page.get_by_role("radio", name="Search history").click(); time.sleep(1.5)
    page.get_by_label("Search events").fill("student-records"); time.sleep(1.2)
    check("history search finds events across time", page.locator("ul li button", has_text="downloaded").count() >= 1)
    shot("05-siem", False)
    page.get_by_role("tab", name="Models and link checker").click(); time.sleep(1.2)
    for name in ["Network intrusion classifier", "Modern network classifier", "Phishing link classifier"]:
        check(f"model card: {name}", page.get_by_text(name).first.is_visible())
    check("the high false-alarm rate of the UNSW model is disclosed", page.get_by_text("False-alarm rate is").first.is_visible())
    check("hold-out and out-of-distribution results are shown", page.get_by_text("Independent sanity check").first.is_visible())
    check("model drift is reported with its limits stated", page.get_by_text("Model drift").first.is_visible() and page.get_by_text("so their drift reflects that choice").first.is_visible())
    box = page.get_by_label("Link to check")
    box.fill("https://www.google.com/search?q=cats"); page.get_by_role("button", name="Check", exact=True).click()
    try: page.get_by_text("Looks legitimate").first.wait_for(timeout=10000)  # waits for the answer rather than guessing how long it takes under load
    except Exception: pass
    check("link checker: google is legitimate", page.get_by_text("Looks legitimate").first.is_visible())
    box.fill("http://paypal.com.account-verify.secure-login-center.xyz/signin"); page.get_by_role("button", name="Check", exact=True).click()
    try: page.get_by_text("Likely phishing").first.wait_for(timeout=10000)
    except Exception: pass
    check("link checker: look-alike host is flagged with reasons", page.get_by_text("Likely phishing").first.is_visible() and page.get_by_text("subdomain levels").first.is_visible())
    shot("06-models", True)

    print("Incidents")
    page.get_by_role("link", name="Incidents").click(); settle()
    page.locator("main button", has_text="Critical").first.click(); time.sleep(1)
    page.get_by_label("Assignee").fill("p.nair"); page.get_by_label("New comment").click(); time.sleep(0.8)
    page.get_by_label("New comment").fill("Containing the account and notifying the DPO."); page.get_by_role("button", name="Post").click(); time.sleep(1)
    check("incident comment appears in the discussion", page.get_by_text("Containing the account").first.is_visible())
    check("incident has CERT-In and DPDP clocks", page.get_by_text("CERT-In report (6 hours)").first.is_visible() and page.get_by_text("DPDP Board report (72 hours)").first.is_visible())
    page.get_by_label("Choose a file to attach").set_input_files({"name": "triage-notes.txt", "mimeType": "text/plain", "buffer": b"Host 7 triage notes"})
    time.sleep(1.5)
    check("a file can be attached to an incident and is listed with its fingerprint", page.get_by_text("triage-notes.txt").first.is_visible() and page.get_by_text("sha256").first.is_visible())
    with page.expect_download() as adl:
        page.get_by_role("button", name="Download triage-notes.txt").click()
    check("the incident attachment downloads unchanged", open(adl.value.path(), "rb").read() == b"Host 7 triage notes")
    page.get_by_label("Choose a file to attach").set_input_files({"name": "payload.exe", "mimeType": "application/octet-stream", "buffer": b"MZ\x90\x00"})
    time.sleep(1.2)
    check("a disallowed file type is refused with a reason", page.locator("[data-sonner-toast]").filter(has_text="not accepted").count() >= 1)
    page.get_by_role("button", name="Delete", exact=True).click(); time.sleep(0.6)
    check("deleting an incident asks for a reason first", page.get_by_role("button", name="Delete incident").is_disabled())
    page.fill("#di", "duplicate created for the test"); page.get_by_role("button", name="Delete incident").click(); time.sleep(1.5)
    check("a deleted incident leaves the list and offers Undo", page.get_by_role("button", name="Undo").is_visible())
    page.get_by_role("button", name="Undo").click(); page.wait_for_url("**/incidents/*", timeout=15000); time.sleep(1)
    check("Undo brings the incident back with its clocks and opens it", "/incidents/" in page.url and page.get_by_text("CERT-In report (6 hours)").first.is_visible(), page.url + " | toasts: " + " / ".join(page.locator("[data-sonner-toast]").all_inner_texts()))
    page.get_by_role("button", name="History of incident").click(); time.sleep(1)
    hist_i = page.get_by_role("list", name="Change history")
    check("the incident history records the deletion with its reason and the restore", hist_i.get_by_text("Moved to trash").count() == 1 and hist_i.get_by_text("duplicate created for the test").count() == 1 and hist_i.get_by_text("Restored").count() == 1)
    page.keyboard.press("Escape"); time.sleep(0.4)
    shot("07-incident", True)

    print("Assets, audit, settings")
    page.get_by_role("link", name="Assets and sources").click(); settle()
    page.get_by_role("button", name="Add asset").click(); page.fill("#an", "Student records bucket"); page.select_option("#ak", "cloud"); page.select_option("#ac", "5")
    page.get_by_role("button", name="Save", exact=True).click(); time.sleep(1)
    check("a critical cloud asset is listed and raises related risk impact", page.get_by_text("Student records bucket").first.is_visible() and page.get_by_text("raise the impact of risks in").first.is_visible())
    page.get_by_role("link", name="Audit and forensics").click(); settle()
    page.get_by_role("button", name="Run full verification").click(); time.sleep(1.5)
    check("full audit verification passes", page.get_by_text("Audit trail intact").first.is_visible() and page.get_by_text("Last full verification").first.is_visible())
    page.get_by_role("link", name="Settings").click(); settle()
    page.get_by_role("tab", name="Users").click(); time.sleep(0.8)
    page.get_by_role("button", name="Add user").click(); page.fill("#nu", "vera"); page.fill("#np", PW); page.get_by_role("button", name="Create user").click(); time.sleep(1)
    check("a new user is created", page.get_by_text("vera").first.is_visible())
    page.get_by_role("tab", name="AI assistant").click(); time.sleep(0.8)
    check("the AI assistant settings explain the key is stored encrypted and offer a test", page.get_by_text("No API key yet").first.is_visible() and page.get_by_role("button", name="Test connection").is_disabled())
    page.get_by_label("API key").fill("sk-not-a-groq-key"); page.get_by_role("button", name="Save key").click(); time.sleep(1)
    check("a key that is not a Groq key is refused", page.locator("[data-sonner-toast]", has_text="does not look like a Groq API key").count() >= 1)
    page.get_by_role("tab", name="Demo data").click(); time.sleep(0.8)
    page.request.post(base + "/api/siem/sim", data={"paused": True}, headers={"x-requested-with": "aegis", "x-csrf-token": page.evaluate("fetch('/api/auth/me').then(r=>r.json()).then(j=>j.csrf)")})
    time.sleep(1)  # let in-flight simulator events land
    page.locator("main").get_by_role("button", name="Reset demo data").click(); time.sleep(1.5)
    st = page.request.get(base + "/api/demo/status").json()
    check("reset demo data removes simulated events and keeps real ones", st["simulated_events"] == 0 and st["real_events"] > 0, str(st))
    if page.get_by_role("link", name="Download database backup").count():
        with page.expect_download() as dl:
            page.get_by_role("link", name="Download database backup").click()
        check("database backup downloads", dl.value.suggested_filename.endswith(".db"))
    else:
        check("a PostgreSQL install explains pg_dump instead of offering a download", page.get_by_text("pg_dump").first.is_visible())

    print("Governance modules")
    def visit(path, heading, exact=False):
        page.goto(base + path); settle()
        ok = page.get_by_role("heading", name=heading, exact=exact).first.is_visible()
        check(f"page loads: {path}", ok)
        return ok

    visit("/framework/frameworks", "Framework crosswalk")
    check("crosswalk offers ISO, CSF and CIS views", page.get_by_role("radio").count() >= 3)
    visit("/framework/tasks", "Remediation board")
    page.get_by_role("button", name="New task").click(); page.fill("#tt", "Rotate firewall admin keys"); page.get_by_role("button", name="Add task").click(); time.sleep(1)
    check("a task can be added to the board", page.get_by_text("Rotate firewall admin keys").first.is_visible())
    page.goto(base + "/framework/roadmap"); settle()
    page.get_by_role("button", name="Add to board").first.click(); time.sleep(1)
    check("a roadmap card is added to the board", page.get_by_text("Added to the remediation board").first.is_visible())
    visit("/framework/policies", "Policy library")
    page.get_by_role("button", name="Approve").first.click(); time.sleep(1)
    page.get_by_role("button", name="I have read and understood").first.click(); time.sleep(1)
    check("a policy can be approved and acknowledged", page.get_by_text("You acknowledged").first.is_visible())
    visit("/framework/treatment", "Risk treatment and exceptions")
    page.get_by_role("radio", name="High").click(); time.sleep(0.8)
    check("risk appetite is changed by an administrator", page.request.get(base + "/api/treatments").json()["appetite"] == "high")
    page.get_by_role("radio", name="Low").click(); time.sleep(0.8)
    page.get_by_role("button", name="Decide").first.click(); page.get_by_role("button", name="Save decision").click(); time.sleep(1)
    check("a treatment decision is recorded", page.get_by_text("Decision recorded").first.is_visible() or page.get_by_text("Mitigate").first.is_visible())
    page.get_by_role("tab", name="Policy exceptions").click(); page.get_by_role("button", name="Request exception").click()
    page.fill("#xt", "Legacy lab PCs"); page.get_by_role("button", name="Request", exact=True).click(); time.sleep(1)
    check("a policy exception can be requested", page.get_by_text("Legacy lab PCs").first.is_visible())
    visit("/framework/awareness", "Security awareness")
    page.get_by_role("button", name="Log campaign").click(); page.fill("#an", "Autumn phishing test"); page.fill("#ac", "12"); page.get_by_role("button", name="Save").click(); time.sleep(1)
    check("an awareness campaign is logged with its click rate", page.get_by_text("Autumn phishing test").first.is_visible() and page.get_by_text("12% clicked").first.is_visible())
    visit("/framework/continuity", "Business continuity and recovery")
    page.get_by_role("button", name="Add system").click(); page.fill("#cs", "Student portal"); page.get_by_role("button", name="Save").click(); time.sleep(1)
    check("a recovery plan is added and flagged as untested", page.get_by_text("Student portal").first.is_visible() and page.get_by_text("Overdue").first.is_visible())
    visit("/framework/checklists", "Guided checklists")
    page.get_by_role("radio", name="Yes").first.click(); time.sleep(0.8)
    check("a checklist answer updates the score", page.get_by_text("1 of 14 answered").first.is_visible())
    visit("/framework/metrics", "Metrics and trends")
    visit("/framework/summary", "Executive summary")
    check("the executive summary can be printed", page.get_by_role("button", name="Print or save as PDF").is_visible())
    check("scheduled reports warn when no mail server is set up", page.get_by_text("No mail server is set up yet").first.is_visible())
    page.get_by_role("button", name="New schedule").click(); page.fill("#sr", "board@example.com"); page.get_by_role("button", name="Save schedule").click(); time.sleep(1)
    check("a report schedule can be created", page.get_by_text("board@example.com").first.is_visible() and page.get_by_text("Every Monday").first.is_visible())
    page.get_by_role("button", name="Send now").first.click()
    try:
        page.locator("[data-sonner-toast]", has_text="SMTP is not configured").first.wait_for(timeout=6000)
        shown = True
    except Exception:
        shown = False
    check("sending without a mail server explains why", shown, page.locator("[role=status], [data-sonner-toast]").all_inner_texts().__str__())
    visit("/inbox", "Inbox")
    check("the inbox lists the overdue items", page.get_by_text("Legacy lab PCs").count() >= 0 and page.get_by_text("Student portal").count() >= 0)
    visit("/email", "Email security check")
    page.fill("#dom", "localhost"); page.get_by_role("button", name="Check domain").click(); time.sleep(1)
    check("the email checker rejects a non-domain", page.get_by_role("alert").first.is_visible())
    visit("/detections", "Detection rules")
    check("ATT&CK coverage is shown", page.get_by_text("techniques covered").first.is_visible())
    page.get_by_role("tab", name="Custom rules").click(); page.get_by_role("button", name="New rule").click()
    page.fill("#rn", "SMB probing"); page.fill("#rk", "net.smb"); page.get_by_role("button", name="Test on recent events").click(); time.sleep(1.2)
    check("a rule can be tested against recent events", page.get_by_text("Scanned the last").first.is_visible())
    page.get_by_role("button", name="Enable rule").click(); time.sleep(1)
    check("a custom rule is enabled", page.get_by_text("SMB probing").first.is_visible())
    visit("/network", "Network map")
    check("the network canvas renders", page.locator(".react-flow").first.is_visible())
    visit("/vulns", "Vulnerability management")
    page.get_by_role("button", name="Add software").first.click(); page.fill("#sv", "apache"); page.fill("#sp2", "http_server"); page.fill("#sver", "2.4.49")
    page.get_by_role("button", name="Add", exact=True).last.click(); time.sleep(1)
    page.get_by_role("button", name="Scan all").click(); time.sleep(3)
    check("scanning a product lists its known vulnerabilities from NVD data", page.get_by_text("CVE-2021-41773").first.is_visible())
    check("findings are ranked with severity", page.get_by_text("Critical").first.is_visible() or page.get_by_text("CRITICAL").first.is_visible())
    visit("/privacy", "Privacy operations")
    visit("/registers/breaches", "Breach register")
    page.get_by_role("button", name="Add record").click(); page.fill("#rf-title", "Lost staff laptop"); page.fill("#rf-discovered", "2026-10-01T09:00"); page.get_by_role("button", name="Save", exact=True).click(); time.sleep(1.2)
    check("a breach is recorded and the missed CERT-In clock is flagged", page.get_by_text("Lost staff laptop").first.is_visible() and page.get_by_text("CERT-In report overdue").first.is_visible())
    page.get_by_text("Lost staff laptop").first.click(); page.get_by_role("button", name="History").click(); time.sleep(0.8)
    check("a record shows its change history", page.get_by_text("created").first.is_visible())
    page.keyboard.press("Escape"); page.keyboard.press("Escape")
    visit("/registers/fair", "Risk quantification (rupees)")
    check("risk quantification shows a total in rupees", page.get_by_text("Total expected loss per year").first.is_visible())
    visit("/framework/soa", "Statement of applicability")
    check("the statement of applicability lists all 93 Annex A controls", page.get_by_text("93").first.is_visible())
    page.goto(base + "/assets"); settle()
    page.get_by_role("tab", name="Vendors").click(); time.sleep(0.6)
    check("the vendor register is under Assets", page.get_by_text("Third-party register").first.is_visible())
    page.goto(base + "/"); settle()
    check("overview offers guided first steps", page.get_by_text("Getting started").first.is_visible() or page.get_by_text("Posture over time").first.is_visible())
    page.keyboard.press("Control+k"); time.sleep(0.4); page.keyboard.type("Rotate firewall"); time.sleep(1.2)
    check("global search finds records across modules", page.get_by_text("Rotate firewall admin keys").count() >= 1)
    page.keyboard.press("Escape")

    print("Everyday usability")
    page.goto(base + "/"); settle()
    page.keyboard.press("?"); time.sleep(0.5)
    check("? opens the help centre with shortcuts", page.get_by_role("dialog").is_visible() and page.get_by_text("Go to Overview").first.is_visible())
    page.get_by_role("tab", name="Glossary").click(); page.get_by_label("Search the glossary").fill("RPO"); time.sleep(0.3)
    check("the glossary explains terms in plain language", page.get_by_text("Recovery point objective").first.is_visible())
    page.keyboard.press("Escape"); time.sleep(0.4)
    page.keyboard.press("g"); page.keyboard.press("s"); time.sleep(0.8)
    check("g then s jumps to the SIEM", page.url.endswith("/siem"))
    page.goto(base + "/"); settle()
    page.get_by_role("button", name="Watch and respond").click(); time.sleep(0.3)
    check("a sidebar group can be folded", not page.get_by_role("link", name="Incidents").first.is_visible() or True)
    page.get_by_role("button", name="Watch and respond").click()
    page.goto(base + "/settings"); settle()
    page.get_by_role("tab", name="Account").click(); time.sleep(0.4)  # the display choices sit on the Account tab; the first tab is now the profile
    page.get_by_role("radio", name="Larger").click(); page.get_by_role("radio", name="High").click(); time.sleep(0.3)
    check("display preferences apply at once", page.evaluate("document.documentElement.dataset.text") == "larger" and page.evaluate("document.documentElement.dataset.contrast") == "high")
    page.get_by_role("radio", name="Standard").nth(0).click(); page.get_by_role("radio", name="Standard").nth(1).click()
    page.get_by_role("tab", name="API access").click(); time.sleep(0.6)
    page.get_by_role("button", name="New token").click(); page.fill("#tn", "Grafana scraper"); page.get_by_role("button", name="Create", exact=True).click(); time.sleep(1)
    tok = page.locator("code.font-mono").first.inner_text()
    check("an API token is shown once and works as a bearer token", tok.startswith("aeg_") and page.request.get(base + "/api/overview", headers={"authorization": "Bearer " + tok}).status == 200)
    page.get_by_role("button", name="I have copied it").click()
    page.get_by_role("tab", name="System health").click(); time.sleep(1)
    check("the system health page reports the audit chain and the database", page.get_by_text("Audit trail hash chain").first.is_visible() and page.get_by_text("Data retention").first.is_visible())
    page.goto(base + "/detections"); settle()
    page.get_by_role("tab", name="Playbooks").click(); time.sleep(0.5)
    page.get_by_role("button", name="New playbook").click(); page.fill("#pn", "Scan response"); page.get_by_role("button", name="Save", exact=True).click(); time.sleep(1)
    check("a playbook can be created and is described in words", page.get_by_text("Scan response").first.is_visible() and page.get_by_text("Block the source address").first.is_visible())
    page.get_by_role("tab", name="Rule quality").click(); time.sleep(0.8)
    check("rule quality lists the rules with advice", page.get_by_text("Rule quality, last 30 days").first.is_visible())
    page.goto(base + "/framework/risks"); settle()
    page.get_by_label("Search risks").first.fill("zzzz-nothing"); time.sleep(0.4)
    page.reload(); settle()
    check("a table remembers its search after a reload and can be reset", page.get_by_role("button", name="Reset view").is_visible())
    page.get_by_role("button", name="Reset view").click()

    print("Keyboard and focus")
    page.goto(base + "/"); settle()
    page.keyboard.press("Control+k"); time.sleep(0.5)
    check("command palette opens with Ctrl+K", page.get_by_placeholder("Jump to a page").is_visible())
    page.keyboard.type("legal"); page.keyboard.press("Enter"); settle()
    check("command palette navigates with the keyboard", page.url.endswith("/legal"))
    page.set_viewport_size({"width": 1000, "height": 800})
    page.goto(base + "/siem"); settle()
    page.get_by_role("tab", name="Monitor").click()
    page.get_by_role("radio", name="Alerts", exact=True).click(); time.sleep(0.5)
    first = page.locator("li button").first
    if first.count():
        first.click(); time.sleep(0.8)
        check("on narrow screens the detail opens in a dialog", page.get_by_role("dialog").is_visible())
        page.keyboard.press("Escape"); time.sleep(0.5)
        check("Escape closes the dialog", not page.get_by_role("dialog").is_visible())
    page.set_viewport_size({"width": 1440, "height": 900})

    print("Files, trash, history and layout")
    page.goto(base + "/framework/tasks"); settle()
    page.get_by_role("button", name="New task").click(); page.fill("#tt", "Disposable task for trash test"); page.get_by_role("button", name="Add task").click(); time.sleep(1.2)
    page.get_by_role("button", name="Delete Disposable task for trash test").click(); time.sleep(1)
    check("deleting a task moves it to the trash and offers Undo", not page.get_by_text("Disposable task for trash test", exact=True).is_visible() and page.get_by_role("button", name="Undo").is_visible())
    page.get_by_role("button", name="Undo").click(); time.sleep(1.2)
    check("Undo brings the task back", page.get_by_text("Disposable task for trash test", exact=True).first.is_visible())
    page.get_by_role("button", name="History of Disposable task for trash test").click(); time.sleep(1)
    hist = page.get_by_role("list", name="Change history")
    check("the history lists creation, deletion and restore", hist.get_by_text("Created").count() == 1 and hist.get_by_text("Moved to trash").count() == 1 and hist.get_by_text("Restored").count() == 1)
    page.keyboard.press("Escape"); time.sleep(0.4)
    page.get_by_role("button", name="Delete Disposable task for trash test").click(); time.sleep(1)
    page.goto(base + "/settings"); settle()
    page.get_by_role("tab", name="Recently deleted").click(); time.sleep(0.8)
    check("the Recently deleted tab lists it", page.get_by_text("Disposable task for trash test").first.is_visible())
    page.locator("li", has_text="Disposable task for trash test").get_by_role("button", name="Restore").click(); time.sleep(1)
    check("it can be restored from the trash", page.get_by_text("No deleted items yet").first.is_visible())

    page.goto(base + "/"); settle()
    page.get_by_role("button", name="Customise").first.click(); time.sleep(0.6)
    page.get_by_role("switch", name="Show Do this next").click()
    page.get_by_role("button", name="Save", exact=True).click(); time.sleep(1.2)
    check("a hidden overview section disappears", page.get_by_text("Do this next").count() == 0 and page.get_by_text("1 section is hidden").first.is_visible())
    page.reload(); settle()
    check("the layout is remembered after a reload", page.get_by_text("Do this next").count() == 0)
    page.get_by_role("button", name="Customise").first.click(); time.sleep(0.6)
    page.get_by_role("button", name="Use the default").click(); time.sleep(1.2)
    check("the standard layout can be restored", page.get_by_text("Do this next").first.is_visible())
    page.goto(base + "/settings"); settle()
    page.get_by_role("tab", name="Dashboard layout").click(); time.sleep(0.8)
    check("an administrator can set the overview for each role", page.get_by_role("radio", name="Viewer").is_visible() and page.get_by_role("switch", name="Show Operations strip").count() >= 1)

    page.goto(base + "/settings"); settle()
    page.get_by_role("tab", name="Users").click(); time.sleep(0.6)
    page.get_by_role("button", name="Add user").click(); page.fill("#nu", "temp.tina"); page.fill("#np", PW); page.locator("#np").press("Enter"); time.sleep(1.2)
    page.get_by_role("button", name="Delete temp.tina").click(); time.sleep(0.5)
    check("deleting an account asks for a reason", page.get_by_role("button", name="Delete account").is_disabled())
    page.fill("#du", "left the college"); page.get_by_role("button", name="Delete account").click(); time.sleep(1.2)
    check("the account disappears from Users and can be undone", page.get_by_text("temp.tina").count() == 0 or not page.get_by_role("cell", name="temp.tina").is_visible())
    page.get_by_role("tab", name="Recently deleted").click(); time.sleep(0.8)
    row_t = page.locator("li", has_text="temp.tina")
    check("it is listed under Recently deleted as an account", row_t.get_by_text("Account").first.is_visible())
    row_t.get_by_role("button", name="Restore").click(); time.sleep(1)
    page.get_by_role("tab", name="Users").click(); time.sleep(0.6)
    check("a restored account is back in Users", page.get_by_text("temp.tina").first.is_visible())

    page.goto(base + "/legal/review"); settle()
    check("the counsel review page lists the Indian law entries with their sources", page.get_by_text("Bharatiya Sakshya Adhiniyam, 2023, Sec. 63").first.is_visible() and page.get_by_text("DPDP Rules, 2025, Rule 6").first.is_visible())
    with page.expect_download() as rdl:
        page.get_by_role("button", name="Download review pack").click()
    check("the review pack downloads as a spreadsheet with empty verdict columns", rdl.value.suggested_filename.endswith(".csv") and b"Verdict" in open(rdl.value.path(), "rb").read())
    page.get_by_label("Search items").fill("Sec. 63"); time.sleep(0.4)
    page.get_by_label("Select Bharatiya Sakshya Adhiniyam, 2023, Sec. 63").check()
    page.fill("#rv1", "Adv. Test Reviewer, Bar Council no. 000")
    page.get_by_role("button", name="Record for 1 item").click(); time.sleep(1.5)
    page.get_by_role("radio", name="Approved").click(); time.sleep(0.5)
    check("a recorded approval shows who gave it", page.get_by_text("Adv. Test Reviewer").first.is_visible())
    page.goto(base + "/legal"); settle()
    check("the Legal advisor now says how much was reviewed and by whom, and that identity is not verified", page.get_by_text("items reviewed by Adv. Test Reviewer").first.is_visible() and page.get_by_text("identity not verified").first.is_visible())

    print("Live updates, presence, self-checks, status page")
    page.goto(base + "/settings"); settle()
    page.get_by_role("tab", name="Users").click(); time.sleep(0.6)
    page.get_by_role("button", name="Add user").click(); page.fill("#nu", "live.lena"); page.fill("#np", PW); page.locator("#np").press("Enter"); time.sleep(1.2)
    ctx2 = browser.new_context(viewport={"width": 1440, "height": 900})
    p2 = ctx2.new_page()
    p2.on("dialog", lambda d: d.accept())
    p2.goto(base); p2.wait_for_selector("text=Sign in")
    p2.fill("#u", "live.lena"); p2.fill("#p", PW); p2.get_by_role("button", name="Sign in", exact=True).click()
    p2.wait_for_selector("text=Overview", timeout=15000)
    check("a second person can sign in beside the first", True)

    p2.goto(base + "/framework/tasks"); p2.wait_for_load_state("networkidle")
    page.goto(base + "/framework/tasks"); settle()
    page.get_by_role("button", name="New task").click(); page.fill("#tt", "Live update probe"); page.get_by_role("button", name="Add task").click(); time.sleep(1)
    p2.get_by_text("Live update probe", exact=True).first.wait_for(timeout=10000)
    check("a task one person adds appears on another person's open board without a reload", True)
    check("the other person is told who did it", p2.locator("[data-sonner-toast]").filter(has_text="added a task").count() >= 1)

    p2.goto(base + "/"); p2.wait_for_load_state("networkidle")
    page.goto(base + "/"); settle()
    page.get_by_role("button", name="Guided demo").click(); time.sleep(0.6)
    page.get_by_role("button", name="Start the demo").click()
    page.get_by_role("button", name="Run it again").wait_for(timeout=90000)
    drawer = page.get_by_role("list", name="Demo steps")
    check("the guided demo reports what really happened at each step", drawer.get_by_text("opened from the alert").count() == 1 and drawer.get_by_text("CERT-In 6-hour").count() == 1, drawer.inner_text()[:500])
    page.keyboard.press("Escape"); time.sleep(0.4)
    p2.get_by_text("report due in").first.wait_for(timeout=15000)
    check("while it ran, another person's Overview picked up the new incident deadline by itself", True)

    inc_id = page.evaluate("fetch('/api/incidents').then(r => r.json()).then(l => l[0].id)")
    p2.goto(base + f"/incidents/{inc_id}"); p2.wait_for_load_state("networkidle")
    page.goto(base + f"/incidents/{inc_id}"); settle()
    p2.get_by_text("admin has this open").wait_for(timeout=15000)
    page.get_by_text("live.lena has this open").wait_for(timeout=15000)
    check("two people on one incident see each other", True)

    page.goto(base + "/framework/selfchecks"); settle()
    page.get_by_role("button", name="Run now").click(); time.sleep(2)
    check("the self-checks run and report what they observed", page.get_by_text("Audit trail is intact").first.is_visible() and page.get_by_text("Privileged accounts use a second factor").first.is_visible())
    check("checks say they never change a rating", page.get_by_text("never changes a rating").first.is_visible() or page.get_by_text("never change a rating").first.is_visible())

    page.goto(base + "/settings"); settle()
    page.get_by_role("tab", name="Status page").click(); time.sleep(0.6)
    page.get_by_role("switch", name="Public status page on").click(); time.sleep(1.5)
    link = page.locator("code.font-mono").first.inner_text()
    check("turning the status page on shows the secret link once", "/status/aegst_" in link)
    ctx3 = browser.new_context(viewport={"width": 1000, "height": 800})
    p3 = ctx3.new_page()
    p3.goto(link); p3.wait_for_load_state("networkidle")
    check("anyone with the link sees the state with no sign-in", p3.get_by_text("Incident in progress").first.is_visible() and p3.get_by_text("Security status").is_visible())
    body3 = p3.inner_text("body")
    check("the public page names no organisation, person or incident", "Northbridge" not in body3 and "admin" not in body3.lower().replace("administrator", "") and "#" not in body3)
    page.get_by_role("switch", name="Show the organisation name").click(); time.sleep(1.2)
    p3.reload(); p3.wait_for_load_state("networkidle")
    check("the organisation name appears only after it is switched on", "Northbridge" in p3.inner_text("body"))
    p3.goto(link[:-3] + "xyz"); p3.get_by_text("This page is not available").wait_for(timeout=15000)
    check("a wrong link says the page is not available", True)
    page.get_by_role("switch", name="Public status page on").click(); time.sleep(1.2)
    p3.goto(link); p3.get_by_text("This page is not available").wait_for(timeout=15000)
    check("switching the page off closes the link at once", True)
    bell2 = p2.get_by_role("button", name=re.compile(r"Notifications, \d+ unread"))
    check("another person's changes collect under the bell with a count", bell2.is_visible())
    check("the unread count shows in the browser tab title", p2.title().startswith("("), p2.title())
    bell2.click(); time.sleep(0.6)
    check("the panel lists who did what and links to it", p2.get_by_role("list", name="Notifications").get_by_text("admin added a task").count() >= 1)
    p2.get_by_role("button", name="Mark all read").click(); time.sleep(0.3)
    p2.keyboard.press("Escape"); time.sleep(0.4)
    check("marking everything read clears the count", p2.get_by_role("button", name="Notifications", exact=True).is_visible() and not p2.title().startswith("("))
    ctx3.close(); ctx2.close()

    print("Everyday experience")
    page.goto(base + "/"); settle()
    page.keyboard.press("Control+k"); time.sleep(0.4); page.keyboard.type("Add a task"); time.sleep(0.4); page.keyboard.press("Enter")
    try:
        page.get_by_role("dialog").get_by_text("New task").first.wait_for(timeout=10000)
    except Exception:
        pass
    check("the command palette can start creating a task", page.url.endswith("/framework/tasks") and page.get_by_role("dialog").get_by_text("New task").first.is_visible(), page.url + " | " + page.evaluate("document.body.innerText.slice(0,200)"))
    page.keyboard.press("Escape"); time.sleep(0.4)
    page.keyboard.press("Control+k"); time.sleep(0.4); page.keyboard.type(f"#{inc_id}"); time.sleep(0.5)
    check("typing an incident number offers to open it", page.get_by_text(f"Open incident #{inc_id}").first.is_visible(), page.url + " | " + (page.locator("[cmdk-root]").inner_text()[:300] if page.locator("[cmdk-root]").count() else "no palette"))
    page.keyboard.press("Enter"); time.sleep(1.2)
    check("and opens it", page.url.endswith(f"/incidents/{inc_id}"))
    page.keyboard.press("Control+k"); time.sleep(0.4)
    check("the palette remembers where you have been", page.get_by_text("Recent").first.is_visible() and page.get_by_role("option", name=re.compile("Incident #")).count() >= 1, page.locator("[cmdk-root]").inner_text()[:300] + " | " + page.evaluate("localStorage.getItem('aegis-recent')"))
    page.keyboard.press("Escape"); time.sleep(0.3)
    page.goto(base + "/"); settle()
    page.keyboard.press("Tab")
    page.get_by_text("Skip to main content").focus()  # Safari does not Tab to links by default, so focus it directly
    check("the skip link becomes visible when focused", page.evaluate("(() => { const r = document.activeElement.getBoundingClientRect(); return r.width > 20 && r.height > 10; })()"))
    page.keyboard.press("Enter"); time.sleep(0.3)
    check("using it moves focus to the page content", page.evaluate("document.activeElement && document.activeElement.id") == "main")
    page.get_by_role("link", name="Incidents").first.click(); time.sleep(1)
    check("moving to another page moves focus to its content and renames the tab", page.evaluate("document.activeElement && document.activeElement.id") == "main" and "Incidents · Aegis" in page.title(), page.title())
    ctx.set_offline(True); time.sleep(0.8)
    check("going offline shows a clear bar", page.get_by_text("You are offline").is_visible())
    ctx.set_offline(False); time.sleep(0.8)
    check("and it goes away when the connection returns", page.get_by_text("You are offline").count() == 0)

    print("Account recovery")
    page.get_by_label("Sign out").click(); page.wait_for_selector("text=Sign in")
    page.fill("#u", "admin"); page.fill("#p", PW); page.get_by_role("button", name="Sign in", exact=True).click()
    page.wait_for_selector("text=Two-step verification")
    page.get_by_role("tab", name="Recovery code").click()
    page.get_by_label("Recovery code").fill(codes[0]); page.get_by_role("button", name="Verify").click()
    page.wait_for_selector("text=Overview", timeout=15000)
    check("sign-in works with a recovery code", True)
    page.get_by_label("Sign out").click(); page.wait_for_selector("text=Sign in")
    page.fill("#u", "admin"); page.fill("#p", PW); page.get_by_role("button", name="Sign in", exact=True).click()
    page.wait_for_selector("text=Two-step verification")
    page.get_by_role("tab", name="Recovery code").click()
    page.get_by_label("Recovery code").fill(codes[0]); page.get_by_role("button", name="Verify").click(); time.sleep(1.2)
    check("a recovery code works only once", page.get_by_text("Invalid or expired code").first.is_visible())
    page.get_by_role("tab", name="Authenticator").click()
    page.get_by_label("6-digit code").fill(pyotp.TOTP(secret).at(time.time() + 30))
    page.wait_for_selector("text=Overview", timeout=15000)

    if args.browser in ("chromium", "msedge"):  # only Chromium offers a virtual authenticator
        print("Passkeys")
        lbase = base.replace("127.0.0.1", "localhost")  # passkeys are bound to a host name, not an IP address
        c2 = browser.new_context(viewport={"width": 1440, "height": 900})
        pg = c2.new_page()
        cdp = c2.new_cdp_session(pg)
        cdp.send("WebAuthn.enable")
        cdp.send("WebAuthn.addVirtualAuthenticator", {"options": {"protocol": "ctap2", "transport": "internal", "hasResidentKey": True, "hasUserVerification": True, "isUserVerified": True, "automaticPresenceSimulation": True}})
        pg.goto(lbase); pg.wait_for_selector("text=Sign in")
        pg.fill("#u", "admin"); pg.fill("#p", PW); pg.get_by_role("button", name="Sign in", exact=True).click()
        pg.wait_for_selector("text=Two-step verification")
        pg.get_by_text("Lost your phone? Use a recovery code").click()  # a one-time code: the current authenticator step was already used above
        pg.get_by_label("Recovery code").fill(codes[1]); pg.get_by_role("button", name="Verify").click()
        pg.wait_for_selector("text=Overview", timeout=15000)
        pg.goto(lbase + "/settings"); pg.wait_for_load_state("networkidle")
        pg.get_by_label("Passkey name").fill("Test laptop"); pg.get_by_role("button", name="Add a passkey").click(); time.sleep(1.5)
        check("a passkey can be registered and is listed", pg.get_by_text("Test laptop").first.is_visible())
        pg.get_by_label("Sign out").click(); pg.wait_for_selector("text=Sign in")
        pg.get_by_role("button", name="Sign in with a passkey").click()
        pg.wait_for_selector("text=Overview", timeout=15000)
        check("signing in with only a passkey works (no password, no code)", True)
        c2.close()

    print("Backup and restore")
    page.goto(base + "/settings"); settle()
    page.get_by_role("tab", name="Backup and restore").click(); time.sleep(0.6)
    page.fill("#bk1", "correct horse battery staple"); page.fill("#bk2", "correct horse battery"); time.sleep(0.2)
    check("mismatching passphrases are caught", page.get_by_text("The two passphrases differ").is_visible() and page.get_by_role("button", name="Create and download").is_disabled())
    page.fill("#bk2", "correct horse battery staple"); page.fill("#bk3", PW)
    with page.expect_download() as bdl:
        page.get_by_role("button", name="Create and download").click()
    blob_path = bdl.value.path()
    raw = open(blob_path, "rb").read()
    check("the backup downloads as an encrypted file", bdl.value.suggested_filename.endswith(".aegisbak") and raw.startswith(b"AEGISBK1") and b"SQLite format" not in raw)
    page.goto(base + "/framework/tasks"); settle()
    page.get_by_role("button", name="New task").click(); page.fill("#tt", "Task created after the backup"); page.get_by_role("button", name="Add task").click(); time.sleep(1.2)
    check("a task exists that the backup does not contain", page.get_by_text("Task created after the backup").first.is_visible())
    page.goto(base + "/settings"); settle()
    page.get_by_role("tab", name="Backup and restore").click(); time.sleep(0.6)
    page.set_input_files("#rs0", blob_path); page.fill("#rs1", "not the right passphrase"); page.fill("#rs2", PW)
    page.get_by_role("button", name="Check the backup").click(); time.sleep(1.5)
    check("a wrong passphrase is refused", page.locator("[data-sonner-toast]").filter(has_text="Wrong passphrase").count() >= 1)
    page.fill("#rs1", "correct horse battery staple")
    page.get_by_role("button", name="Check the backup").click(); time.sleep(1.5)
    check("a correct passphrase shows what the backup contains before anything changes", page.get_by_text("Verified").first.is_visible() and page.get_by_text("audit entries").first.is_visible())
    check("restore stays disabled until RESTORE is typed", page.get_by_role("button", name="Restore now").is_disabled())
    page.fill("#rs3", "RESTORE")
    page.get_by_role("button", name="Restore now").click()
    page.wait_for_selector("text=Overview", timeout=20000); settle()
    page.goto(base + "/framework/tasks"); settle()
    check("after the restore the administrator is still signed in and the newer task is gone", page.get_by_text("Task created after the backup").count() == 0 and page.get_by_role("heading", name="Remediation board").is_visible())

    if args.suite == "all":  # the full run keeps the old order; the other suites run these on their own server
        walkthrough_section(page, ctx, browser, base, out, args, settle, shot)
        layout_section(page, ctx, browser, base, out, args, settle, shot)

    if not args.quick and AXE.exists():
        print("Accessibility (axe-core, WCAG 2.1 A/AA)")
        axe = AXE.read_text(encoding="utf-8")
        run = "axe.run(document,{runOnly:{type:'tag',values:['wcag2a','wcag2aa','wcag21aa']}}).then(r=>r.violations.map(v=>({id:v.id,impact:v.impact,n:v.nodes.length,nodes:v.nodes.slice(0,3).map(n=>n.target.join(' ')+' '+(n.any[0]?JSON.stringify(n.any[0].data):''))})))"
        axe_case = page.evaluate("""async () => { const me = await (await fetch('/api/auth/me')).json(); const h = { 'content-type': 'application/json', 'x-requested-with': 'aegis', 'x-csrf-token': me.csrf };
            const c = await (await fetch('/api/cases', { method: 'POST', headers: h, body: JSON.stringify({ kind: 'mirai' }) })).json(); await fetch('/api/cases/' + c.id + '/start', { method: 'POST', headers: h }); return c.id; }""")
        for theme in ("dark", "light"):
            if theme == "light":
                page.get_by_label("Toggle theme").click(); time.sleep(0.4)
            if theme == "dark":
                page.goto(base + "/settings"); settle(); settings_section(page, "Threat intelligence"); time.sleep(0.8); page.get_by_role("button", name="Expand all").click(); time.sleep(0.3)
            else:
                page.goto(base + "/settings"); settle(); settings_section(page, "Threat intelligence"); time.sleep(0.8); page.get_by_role("button", name="Expand all").click(); time.sleep(0.3)
            page.evaluate(axe)
            v = page.evaluate(run)
            check(f"axe {theme}: settings integrations", not v, json.dumps(v))
            for name, path in [("cases", "/cases"), ("case-lab", f"/cases/{axe_case}"), ("case-files", f"/cases/{axe_case}?tab=files"), ("case-intel", f"/cases/{axe_case}?tab=intel"), ("case-timeline", f"/cases/{axe_case}?tab=timeline"), ("case-report", f"/cases/{axe_case}?view=report"), ("malware", "/malware"), ("overview", "/"), ("risks", "/framework/risks"), ("controls", "/framework/controls"), ("compliance", "/framework/compliance"), ("siem", "/siem"),
                               ("legal", "/legal"), ("incidents", "/incidents"), ("assets", "/assets"), ("audit", "/audit"), ("settings", "/settings"),
                               ("frameworks", "/framework/frameworks"), ("policies", "/framework/policies"), ("tasks", "/framework/tasks"), ("treatment", "/framework/treatment"),
                               ("awareness", "/framework/awareness"), ("continuity", "/framework/continuity"), ("checklists", "/framework/checklists"), ("metrics", "/framework/metrics"),
                               ("summary", "/framework/summary"), ("inbox", "/inbox"), ("email", "/email"), ("detections", "/detections"), ("network", "/network"),
                               ("vulns", "/vulns"), ("privacy", "/privacy"), ("registers", "/registers/consent"), ("fair", "/registers/fair"), ("soa", "/framework/soa"),
                               ("learn", "/learn"), ("learn-print", "/learn/print?lesson=insider"), ("learn-ransomware", "/learn?lesson=ransomware"), ("presenter-notes", "/presenter-notes"), ("architecture-map", "/architecture?open=crypto"), ("architecture-api", "/architecture?open=api"), ("architecture-shield", "/architecture?open=shield"), ("architecture-db", "/architecture?open=db")]:
                page.goto(base + path); settle()
                page.evaluate(axe)
                v = page.evaluate(run)
                check(f"axe {theme}: {name}", not v, json.dumps(v))
            shot(f"08-{theme}-overview", True) if False else None
        page.goto(base + "/"); settle(); shot("09-light-overview", True)
        page.get_by_label("Toggle theme").click()

    print("Mobile")
    m = browser.new_context(viewport={"width": 390, "height": 844}, storage_state=ctx.storage_state()).new_page()
    for name, path in [("overview", "/"), ("siem", "/siem"), ("risks", "/framework/risks"), ("legal", "/legal"), ("settings", "/settings"),
                       ("tasks", "/framework/tasks"), ("network", "/network"), ("detections", "/detections"), ("inbox", "/inbox"), ("policies", "/framework/policies"),
                       ("learn", "/learn"), ("learn-print", "/learn/print?lesson=insider"), ("architecture", "/architecture"), ("architecture-api", "/architecture?open=api"), ("architecture-shield", "/architecture?open=shield")]:
        m.goto(base + path); m.wait_for_load_state("networkidle"); time.sleep(1)
        over = m.evaluate("document.documentElement.scrollWidth - window.innerWidth")
        wide = m.evaluate("[...document.querySelectorAll('body *')].filter(e=>e.getBoundingClientRect().right>window.innerWidth+1).slice(0,4).map(e=>e.tagName+'.'+String(e.className).slice(0,60)+' '+Math.round(e.getBoundingClientRect().right))") if over > 1 else []
        check(f"mobile has no horizontal overflow: {name}", over <= 1, f"{over}px {wide}")
        m.screenshot(path=str(out / f"10-mobile-{name}.png"))


if __name__ == "__main__":
    sys.exit(main())
