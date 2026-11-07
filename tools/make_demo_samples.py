"""Generate INERT demo samples for the ClamAV upload scan and the Sigma-style ransomware rule.

Nothing here is malware. No executable, script or macro is written; every output is plain text or JSON.

  eicar-test.txt                 The industry-standard EICAR antivirus test string. ClamAV flags it as
                                 Eicar-Test-Signature, so it exercises the upload scanner's "FOUND" path.
                                 The string is assembled at run time and is NOT committed, because real
                                 antivirus (Windows Defender included) would quarantine the repo file.
  lookalike-file-events.jsonl    Synthetic EDR-style FileRename events: one host renaming ~700 files to
                                 ".WNCRY"-style names inside one minute, plus a quiet second host. It trips
                                 the "mass file-change rate" rule in frontend/public/sigma-rules/aiims-ransomware.yml
                                 (condition: > 500 distinct FileName per ComputerName within 1m) on the busy host only.
  lookalike-ransom-note.txt      Harmless text shaped like a ransom note (no real address, no payment instructions).

Usage:  python tools/make_demo_samples.py [output_dir]      (default: demo-samples/, which is git-ignored)
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))
from app.demo_samples import EICAR, NOTE, file_events  # noqa: E402  (the same generators the case lab uses, so the file and the portal agree)


def main() -> None:
    out = Path(sys.argv[1] if len(sys.argv) > 1 else "demo-samples")
    out.mkdir(parents=True, exist_ok=True)
    (out / "eicar-test.txt").write_text(EICAR, encoding="ascii")
    (out / "lookalike-file-events.jsonl").write_text("\n".join(json.dumps(r) for r in file_events()) + "\n", encoding="utf-8")
    (out / "lookalike-ransom-note.txt").write_text(NOTE, encoding="utf-8")
    print(f"Wrote 3 inert samples to {out.resolve()}")
    print("If eicar-test.txt vanishes straight away, your antivirus quarantined it: that is the expected behaviour.")


if __name__ == "__main__":
    main()
