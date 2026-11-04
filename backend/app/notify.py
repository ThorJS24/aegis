"""Alert and deadline notifications: generic JSON webhook (Slack / Teams compatible) and SMTP e-mail.

Settings live in the database; the SMTP password is sealed with AES-256-GCM. Webhook targets are checked
so the server cannot be pointed at internal addresses (SSRF) unless explicitly allowed for lab use.
"""
import ipaddress
import json
import logging
import os
import smtplib
import socket
import ssl
import threading
import time
import urllib.request
from email.message import EmailMessage
from urllib.parse import urlparse

from . import config, crypto, db

KEY = "notify"
DEFAULTS = {"webhook_url": "", "min_severity": 3, "smtp_host": "", "smtp_port": 587, "smtp_user": "", "smtp_password": "", "smtp_from": "", "smtp_to": "", "smtp_tls": True}
log = logging.getLogger("aegis.notify")
_cache = {"at": 0.0, "cfg": dict(DEFAULTS)}


def load(conn=None) -> dict:
    own = conn is None
    conn = conn or db.connect()
    try:
        row = conn.execute("SELECT value FROM settings WHERE key=?", (KEY,)).fetchone()
    finally:
        if own:
            conn.close()
    cfg = {**DEFAULTS, **(json.loads(row["value"]) if row else {})}
    return cfg


def public(conn) -> dict:
    cfg = load(conn)
    pw = cfg.pop("smtp_password")
    return {**cfg, "smtp_password_set": bool(pw)}


def save(conn, data: dict) -> None:
    cur = load(conn)
    new = {**cur, **{k: v for k, v in data.items() if k in DEFAULTS}}
    if "smtp_password" in data:
        new["smtp_password"] = crypto.seal(data["smtp_password"].encode(), b"smtp") if data["smtp_password"] else cur["smtp_password"]
    if new["webhook_url"]:
        check_url(new["webhook_url"])
    conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES (?,?)", (KEY, json.dumps(new)))
    conn.commit()
    _cache["at"] = 0.0


def check_url(url: str) -> None:
    u = urlparse(url)
    if u.scheme not in ("http", "https") or not u.hostname:
        raise ValueError("Webhook must be an http(s) URL.")
    if config.ALLOW_PRIVATE_WEBHOOKS:
        return
    for info in socket.getaddrinfo(u.hostname, u.port or (443 if u.scheme == "https" else 80)):
        ip = ipaddress.ip_address(info[4][0])
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:
            raise ValueError("Webhook points to a private or internal address, which is not allowed.")


def _deliver(cfg: dict, title: str, text: str, severity: int) -> dict:
    result = {"webhook": None, "email": None}
    if cfg["webhook_url"]:
        try:
            check_url(cfg["webhook_url"])
            body = json.dumps({"text": f"*{title}*\n{text}", "title": title, "severity": severity, "source": "aegis"}).encode()
            req = urllib.request.Request(cfg["webhook_url"], body, {"Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=8) as r:
                result["webhook"] = f"HTTP {r.status}"
        except Exception as exc:
            result["webhook"] = f"failed: {exc}"[:200]
            log.warning("webhook delivery failed: %s", exc)
    if cfg["smtp_host"] and cfg["smtp_to"]:
        try:
            msg = EmailMessage()
            msg["Subject"], msg["From"], msg["To"] = f"[Aegis] {title}", cfg["smtp_from"] or cfg["smtp_user"], cfg["smtp_to"]
            msg.set_content(text)
            with smtplib.SMTP(cfg["smtp_host"], int(cfg["smtp_port"]), timeout=10) as s:
                if cfg["smtp_tls"]:
                    s.starttls(context=tls_context())
                if cfg["smtp_user"]:
                    s.login(cfg["smtp_user"], crypto.unseal(cfg["smtp_password"], b"smtp").decode() if cfg["smtp_password"] else "")
                s.send_message(msg)
            result["email"] = "sent"
        except Exception as exc:
            result["email"] = f"failed: {exc}"[:200]
            log.warning("e-mail delivery failed: %s", exc)
    return result


def tls_context() -> ssl.SSLContext:
    """STARTTLS must check the mail server's certificate: smtplib's default context accepts any certificate, which lets anyone on the path read the
    SMTP password and the messages. A lab server with a self-signed certificate can opt out with SECUREAPP_SMTP_TLS_VERIFY=0."""
    ctx = ssl.create_default_context()
    if os.environ.get("SECUREAPP_SMTP_TLS_VERIFY") == "0":
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    return ctx


def send_mail(cfg: dict, to: list, subject: str, text: str, attachments=()) -> None:
    """Send one message through the configured SMTP server (raises on failure). attachments: (filename, media_type, bytes)."""
    msg = EmailMessage()
    msg["Subject"], msg["From"], msg["To"] = subject, cfg["smtp_from"] or cfg["smtp_user"] or "aegis@localhost", ", ".join(to)
    msg.set_content(text)
    for name, mime, data in attachments:
        main, _, sub = mime.partition("/")
        msg.add_attachment(data, maintype=main, subtype=sub, filename=name)
    with smtplib.SMTP(cfg["smtp_host"], int(cfg["smtp_port"]), timeout=20) as s:
        if cfg["smtp_tls"]:
            s.starttls(context=tls_context())
        if cfg["smtp_user"]:
            s.login(cfg["smtp_user"], crypto.unseal(cfg["smtp_password"], b"smtp").decode() if cfg["smtp_password"] else "")
        s.send_message(msg)


def send(title: str, text: str, severity: int = 3, wait: bool = False):
    cfg = load()
    if not (cfg["webhook_url"] or (cfg["smtp_host"] and cfg["smtp_to"])):
        return None
    if wait:
        return _deliver(cfg, title, text, severity)
    threading.Thread(target=_deliver, args=(cfg, title, text, severity), daemon=True, name="notify").start()
    return None


def maybe_alert(spec: dict) -> None:
    """Called for every new alert; sends when it meets the configured minimum severity."""
    now = time.time()
    if now - _cache["at"] > 15:
        _cache.update(at=now, cfg=load())
    cfg = _cache["cfg"]
    if spec["severity"] >= cfg["min_severity"] and (cfg["webhook_url"] or cfg["smtp_host"]):
        send(f"{spec['title']}", f"{spec['summary']}\nTactic: {spec['tactic']} {spec['technique']}\nSimulated: {'yes' if spec.get('sim') else 'no'}", spec["severity"])
