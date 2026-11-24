"""The wording and layout of every message Aegis sends to a phone, in one place.

One call builds a message once and gives two renderings: plain text for SMS, WhatsApp and any web API, and HTML for Telegram.
Rules followed, from the Chrome/web.dev guidance on SMS codes and the Telegram Bot API:
  - Plain text: the code comes first (it shows in the lock-screen preview), then how long it lasts, then a warning not to share it.
    The last line is `@host #code` when the public address is known, which lets browsers offer the code for autofill only on the real site.
    ASCII only, so a message stays one SMS segment.
  - Telegram: <b> for the title, <code> for the code (one tap copies it), <i> for the footer; every value is escaped, because Telegram rejects stray < > &.
"""
from __future__ import annotations

import html
from dataclasses import dataclass
from urllib.parse import urlparse

from . import config

_ICON = {"code": "\U0001F510", "verify": "✅", "test": "\U0001F4E1", "login": "\U0001F6AA", "approve": "\U0001F514", "alert": "⚠️"}
_NEVER = "Never share this code. Aegis staff will never ask for it."
_IGNORE = "Did not ask for it? Ignore this message and tell your administrator."


@dataclass
class Msg:
    plain: str
    html: str

    def __str__(self) -> str:
        return self.plain


def _host() -> str:
    return (urlparse(config.PUBLIC_URL).hostname or "") if config.PUBLIC_URL else ""


def _mins(seconds: int) -> str:
    m = max(1, round(seconds / 60))
    return f"{m} minute{'s' if m != 1 else ''}"


def _build(kind: str, title: str, lead: str, code: str = "", facts: list[tuple[str, str]] | None = None, foot: str = "", plain_foot: str = "") -> Msg:
    e = html.escape
    facts = [(k, v) for k, v in (facts or []) if v]
    p = [f"{code} is your Aegis {title.lower()}." if code else f"Aegis {title.lower()}: {lead}"]
    p += [f"{k}: {v}" for k, v in (facts[:1] if code else facts)]  # a code message stays short: how long it lasts, nothing more
    if plain_foot or foot:
        p.append(plain_foot or foot)
    host = _host()
    text = "\n".join(p)
    if code and host:
        text += f"\n\n@{host} #{code}"
    h = [f"{_ICON.get(kind, '')} <b>{e(title if not code else 'Aegis ' + title.lower())}</b>"]
    if code:
        h += ["", f"<code>{e(code)}</code>", ""]
    else:
        h += ["", e(lead), ""]
    h += [f"<b>{e(k)}</b>  {e(v)}" for k, v in facts]
    if foot:
        h += ["", f"<i>{e(foot)}</i>"]
    return Msg(text, "\n".join(h).rstrip())


def code(value: str, ttl: int, ip: str = "", purpose: str = "sign-in") -> Msg:
    """A six-digit code. purpose: 'sign-in' or 'phone confirmation'."""
    return _build("code" if purpose == "sign-in" else "verify", f"{purpose} code", "", code=value,
                  facts=[("Valid for", _mins(ttl) + " (works once)"), ("Asked from", ip)],
                  foot=f"{_NEVER} {_IGNORE}", plain_foot=f"{_NEVER}\n{_IGNORE}")


def test() -> Msg:
    return _build("test", "Test message", "phone codes are working. You can close this.", foot="Nothing to do.")


def login(user: str, ip: str, device: str, when: str) -> Msg:
    """A new session was opened on the account."""
    return _build("login", "New sign-in", f"{user}, your account was just signed in to.", facts=[("From", ip), ("Device", device), ("Time", when)],
                  foot="Not you? Change your password now and tell your administrator.")


def approve(what: str, number: str, ip: str = "", ttl: int = 120) -> Msg:
    """An approval is waiting; the number must match the one on the screen asking."""
    return _build("approve", "Approval needed", f"Approve {what}?", facts=[("Number to match", number), ("Asked from", ip), ("Waiting for", _mins(ttl))],
                  foot="Approve only if the number matches the screen you are using. If you did not start this, deny it.")


def alert(title: str, detail: str, ip: str = "") -> Msg:
    return _build("alert", title, detail, facts=[("From", ip)], foot="If this was not you, tell your administrator.")
