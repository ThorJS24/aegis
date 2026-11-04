"""Run the three e2e suites side by side, each on its own server and database, and report them together.

  python tests/e2e/run_all.py --out e2e-output [--browser chromium|firefox|webkit] [--quick] [--no-shots]

The suites are independent: `core` is the long account and compliance journey (and the accessibility and phone sweeps), `walkthrough` covers the
tours, lessons, device lab and tech stack, `layout` checks that nothing overlaps or runs off screen. Run alone, any of them is
`python tests/e2e/e2e_ui.py --suite <name>`. Exit code 1 if any suite fails.
"""
import argparse
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
SUITES = ("core", "walkthrough", "layout")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="e2e-output")
    ap.add_argument("--browser", default="chromium")
    ap.add_argument("--quick", action="store_true")
    ap.add_argument("--no-shots", action="store_true")
    ap.add_argument("--suites", nargs="*", choices=SUITES, default=list(SUITES))
    a = ap.parse_args()
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    started = time.time()
    procs = {}
    for name in a.suites:
        cmd = [sys.executable, "-u", str(HERE / "e2e_ui.py"), "--suite", name, "--out", str(out / name), "--browser", a.browser]
        cmd += (["--quick"] if a.quick else []) + (["--no-shots"] if a.no_shots else [])
        log = open(out / f"{name}.log", "w", encoding="utf-8")
        procs[name] = (subprocess.Popen(cmd, stdout=log, stderr=subprocess.STDOUT), log)
        print(f"started {name}", flush=True)
    codes = {}
    for name, (p, log) in procs.items():
        codes[name] = p.wait()
        log.close()
    print()
    bad = 0
    for name in a.suites:
        text = (out / f"{name}.log").read_text(encoding="utf-8", errors="replace")
        summary = next((l for l in reversed(text.splitlines()) if " passed, " in l), "no summary: the suite did not finish")
        fails = [l.strip() for l in text.splitlines() if l.strip().startswith("FAIL")]
        print(f"{name:12s} {summary.strip()}")
        for f in fails[:6]:
            print(f"    {f[:300]}")
        bad += 1 if codes[name] else 0
    print(f"\n{len(a.suites)} suites in {time.time() - started:.0f} s (run one after another they would take about the sum of the above)")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
