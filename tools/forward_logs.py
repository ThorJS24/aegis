"""Tail a log file and forward matching lines to Aegis as signed events.

  python tools/forward_logs.py --url http://127.0.0.1:8000 --device dev_xxxx --secret <secret> --file /var/log/auth.log

Register a device in the app (Assets and sources > IoT devices and collectors) to get the id and secret.
Understands OpenSSH "Failed password" / "Accepted password" lines out of the box; add patterns to RULES for other sources.
Every message is signed with HMAC-SHA256 over timestamp.nonce.body, so it cannot be forged, altered or replayed.
"""
import argparse
import hashlib
import hmac
import json
import re
import secrets
import time
import urllib.request

RULES = [
    (re.compile(r"Failed password for (?:invalid user )?(\S+) from (\d+\.\d+\.\d+\.\d+)"), "auth", "auth.fail", 2),
    (re.compile(r"Accepted (?:password|publickey) for (\S+) from (\d+\.\d+\.\d+\.\d+)"), "auth", "auth.success", 0),
]


def send(url, device, secret, event):
    body = json.dumps(event).encode()
    ts, nonce = str(time.time()), secrets.token_hex(8)
    sig = hmac.new(secret.encode(), f"{ts}.{nonce}.".encode() + body, hashlib.sha256).hexdigest()
    req = urllib.request.Request(url.rstrip("/") + "/api/ingest/event", body, {"X-Device-Id": device, "X-Timestamp": ts, "X-Nonce": nonce, "X-Signature": sig, "Content-Type": "application/json"})
    return urllib.request.urlopen(req, timeout=10).status


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", required=True)
    ap.add_argument("--device", required=True)
    ap.add_argument("--secret", required=True)
    ap.add_argument("--file", required=True)
    ap.add_argument("--from-start", action="store_true", help="read the whole file first instead of only new lines")
    a = ap.parse_args()
    with open(a.file, "r", errors="replace") as f:
        if not a.from_start:
            f.seek(0, 2)
        while True:
            line = f.readline()
            if not line:
                time.sleep(0.5)
                continue
            for rx, source, kind, sev in RULES:
                m = rx.search(line)
                if m:
                    send(a.url, a.device, a.secret, {"source": source, "kind": kind, "severity": sev, "actor": m.group(1), "ip": m.group(2), "msg": line.strip()[:190]})
                    break


if __name__ == "__main__":
    main()
