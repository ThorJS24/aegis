"""Checks that need something real on the other end: a mail server you can read the mailbox of, and an OpenID Connect provider.

  python tests/real_world/realcheck.py smtp --host smtp.example.com --port 587 --user me@example.com --sender me@example.com --to you@example.com
  python tests/real_world/realcheck.py oidc --issuer https://login.example.com/realms/college

The SMTP password is read from the AEGIS_SMTP_PASSWORD environment variable, never from the command line. Each check prints PASS, FAIL or WARN with the
reason, and the exit status is 1 if anything failed. Passkeys on a hardware key and the GitHub-hosted CI run cannot be scripted: see docs/real-world-checks.md.
The functions return plain lists so the test suite can run them against local stand-ins; what they do against a real provider is up to the provider.
"""
import argparse
import json
import os
import smtplib
import socket
import ssl
import sys
import time
import urllib.error
import urllib.request
import uuid
from email.message import EmailMessage
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "backend"))

Result = tuple  # (status "PASS" | "FAIL" | "WARN", name, detail)


def _get(url: str, timeout: float = 10):
    req = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": "aegis-realcheck"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read(1_000_000)), r.status


def check_oidc(issuer: str, timeout: float = 10) -> list:
    out: list = []
    add = lambda status, name, detail="": out.append((status, name, detail))
    issuer = issuer.rstrip("/")
    local = issuer.startswith(("http://localhost", "http://127.0.0.1"))
    add("PASS" if issuer.startswith("https://") else ("WARN" if local else "FAIL"), "issuer uses HTTPS", issuer if issuer.startswith("https://") else "plain HTTP is acceptable only for a local test provider")
    try:
        disc, _ = _get(issuer + "/.well-known/openid-configuration", timeout)
    except ssl.SSLError as e:
        add("FAIL", "discovery document reachable", f"TLS problem: {e}")
        return out
    except (urllib.error.URLError, OSError, ValueError) as e:
        add("FAIL", "discovery document reachable", str(e)[:200])
        return out
    add("PASS", "discovery document reachable", "/.well-known/openid-configuration")
    add("PASS" if disc.get("issuer", "").rstrip("/") == issuer else "FAIL", "issuer in the document matches the one you configured", disc.get("issuer", "(missing)"))
    for k in ("authorization_endpoint", "token_endpoint", "jwks_uri"):
        add("PASS" if disc.get(k) else "FAIL", f"has {k}", disc.get(k, "missing"))
    add("PASS" if "code" in disc.get("response_types_supported", []) else "FAIL", "supports the authorization-code flow", ", ".join(disc.get("response_types_supported", [])))
    algs = disc.get("id_token_signing_alg_values_supported", [])
    add("PASS" if any(a in algs for a in ("RS256", "ES256", "PS256")) else "FAIL", "signs id_tokens with an algorithm Aegis accepts (RS256, ES256 or PS256)", ", ".join(algs) or "not stated")
    pk = disc.get("code_challenge_methods_supported")
    add("PASS" if pk and "S256" in pk else "WARN", "advertises PKCE with S256", ", ".join(pk) if pk else "not advertised; many providers support it without saying so, test a real sign-in")
    scopes = disc.get("scopes_supported", [])
    add("PASS" if "openid" in scopes else "WARN", "supports the openid scope", ", ".join(scopes[:8]) or "not stated")
    add("PASS" if "email" in scopes else "WARN", "supports the email scope", "Aegis needs a verified e-mail to create an account")
    claims = disc.get("claims_supported", [])
    add("PASS" if "groups" in claims or "roles" in claims else "WARN", "offers a groups claim for role mapping", "groups/roles not listed; you may need to add a mapper in the provider" if "groups" not in claims and "roles" not in claims else "")
    jwks_uri = disc.get("jwks_uri")
    if jwks_uri:
        try:
            keys, _ = _get(jwks_uri, timeout)
            ks = keys.get("keys", [])
            add("PASS" if ks else "FAIL", "signing keys are published", f"{len(ks)} key(s): {', '.join(sorted({k.get('alg') or k.get('kty', '?') for k in ks}))}")
        except Exception as e:  # noqa: BLE001 - report whatever went wrong
            add("FAIL", "signing keys are published", str(e)[:200])
    return out


def check_smtp(host: str, port: int, user: str, password: str, sender: str, to: str, use_tls: bool = True, confirm=None, timeout: float = 20) -> list:
    """Sends one real message. `confirm` is called with the token and should return True if the person saw it arrive in the inbox."""
    from app import notify  # the same certificate-verifying context the application uses

    out: list = []
    add = lambda status, name, detail="": out.append((status, name, detail))
    try:
        addr = socket.gethostbyname(host)
        add("PASS", "host name resolves", addr)
    except OSError as e:
        add("FAIL", "host name resolves", str(e))
        return out
    token = uuid.uuid4().hex[:10]
    try:
        with smtplib.SMTP(host, port, timeout=timeout) as s:
            add("PASS", "server answers", f"{host}:{port}")
            if use_tls:
                try:
                    s.starttls(context=notify.tls_context())
                except ssl.SSLCertVerificationError as e:
                    add("FAIL", "certificate is valid for this host name", str(e)[:200])
                    return out
                cert = s.sock.getpeercert() if hasattr(s.sock, "getpeercert") else {}
                subject = dict(x[0] for x in cert.get("subject", ())) if cert else {}
                add("PASS", "certificate is valid for this host name", f"{subject.get('commonName', '?')}, expires {cert.get('notAfter', '?')}")
            else:
                add("WARN", "connection is encrypted", "TLS is off: the password and messages cross the network in clear text")
            if user:
                try:
                    s.login(user, password)
                    add("PASS", "login accepted", user)
                except smtplib.SMTPException as e:
                    add("FAIL", "login accepted", str(e)[:200])
                    return out
            msg = EmailMessage()
            msg["Subject"], msg["From"], msg["To"] = f"Aegis delivery check {token}", sender, to
            msg.set_content(f"This message was sent by tests/real_world/realcheck.py at {time.strftime('%Y-%m-%d %H:%M:%S')}.\nCheck code: {token}\nIf you can read this in your inbox (not spam), the SMTP settings work.")
            refused = s.send_message(msg)
            add("PASS" if not refused else "FAIL", "server accepted the message", "accepted" if not refused else f"refused: {refused}")
    except (smtplib.SMTPException, OSError) as e:
        add("FAIL", "server answers", str(e)[:200])
        return out
    if confirm is not None:
        add("PASS" if confirm(token) else "FAIL", "message arrived in the inbox, not spam", f"check code {token}")
    return out


def _print(results: list) -> int:
    width = max(len(n) for _, n, _ in results)
    for status, name, detail in results:
        print(f"  {status:4}  {name.ljust(width)}  {detail}")
    failed = [r for r in results if r[0] == "FAIL"]
    print(f"\n{len(results) - len(failed)} of {len(results)} fine, {sum(1 for r in results if r[0] == 'WARN')} warning(s), {len(failed)} failed")
    return 1 if failed else 0


def main() -> int:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    o = sub.add_parser("oidc")
    o.add_argument("--issuer", required=True)
    m = sub.add_parser("smtp")
    m.add_argument("--host", required=True)
    m.add_argument("--port", type=int, default=587)
    m.add_argument("--user", default="")
    m.add_argument("--sender", required=True)
    m.add_argument("--to", required=True)
    m.add_argument("--no-tls", action="store_true")
    a = ap.parse_args()
    if a.cmd == "oidc":
        return _print(check_oidc(a.issuer))
    ask = lambda token: input(f"\nOpen the mailbox of {a.to}. Is there a message titled 'Aegis delivery check {token}' in the inbox (not spam)? [y/N] ").strip().lower().startswith("y")
    return _print(check_smtp(a.host, a.port, a.user, os.environ.get("AEGIS_SMTP_PASSWORD", ""), a.sender, a.to, not a.no_tls, confirm=ask))


if __name__ == "__main__":
    sys.exit(main())
