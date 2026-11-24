"""Phone-number sign-in: getting a six-digit code to a phone by a route that costs nothing to try.

Real SMS is the hard part, especially to an Indian number (operators require registered sender names and message templates, and free SMS services mostly
refuse or limit it). So this module does not pretend there is one answer. It offers five routes behind one function, `send`, and the administrator picks:

  demo      the code is written to an admin-only inbox in Aegis instead of being sent: shows the whole flow with no account anywhere
  telegram  a free Telegram bot. The person presses Start in the bot and shares their contact, which proves the number is theirs; codes then arrive in Telegram
  callmebot a free WhatsApp gateway for personal use: the person registers their own number with the service once and gets a key
  twilio    real SMS on a Twilio trial (the trial can only text numbers verified in Twilio first)
  http      any provider with a simple web API (TextBelt, Fast2SMS, MSG91 ...), configured with a URL and a body template

A phone number is a weaker factor than an authenticator app or a passkey (numbers can be taken over by a SIM swap), and the policy says so.
Secrets (bot token, API keys) are sealed with AES-256-GCM like the SMTP password, and are never sent back to the browser or written to the audit log.
"""
import html
import json
import logging
import re
import time
import urllib.error
import urllib.parse
import urllib.request

import phonenumbers
from phonenumbers import geocoder

from . import crypto, notify

KEY = "sms_config"
PROVIDERS = ("demo", "telegram", "callmebot", "twilio", "http")
DEFAULTS = {"provider": "demo", "default_region": "IN", "telegram_token": "", "callmebot_key": "", "twilio_sid": "", "twilio_token": "", "twilio_from": "", "http_url": "", "http_method": "POST",
            "http_body": "phone={to}&message={text}&key={key}", "http_headers": "", "http_key": ""}
SECRETS = ("telegram_token", "callmebot_key", "twilio_token", "http_key")
POLLER = {"on": False}  # True while the background bot is running, so nothing else reads Telegram updates
log = logging.getLogger("aegis.sms")


class SmsError(Exception):
    def __init__(self, message: str, status: int = 502):
        super().__init__(message)
        self.message, self.status = message, status


DEFAULT_REGION = "IN"
_MOBILE_OK = {phonenumbers.PhoneNumberType.MOBILE, phonenumbers.PhoneNumberType.FIXED_LINE_OR_MOBILE, phonenumbers.PhoneNumberType.VOIP, phonenumbers.PhoneNumberType.UNKNOWN, phonenumbers.PhoneNumberType.PERSONAL_NUMBER}
_TYPE_NAME = {phonenumbers.PhoneNumberType.MOBILE: "mobile", phonenumbers.PhoneNumberType.FIXED_LINE: "landline", phonenumbers.PhoneNumberType.FIXED_LINE_OR_MOBILE: "mobile or landline",
              phonenumbers.PhoneNumberType.VOIP: "internet phone", phonenumbers.PhoneNumberType.TOLL_FREE: "toll-free", phonenumbers.PhoneNumberType.PREMIUM_RATE: "premium-rate", phonenumbers.PhoneNumberType.UNKNOWN: "number"}


def regions() -> list[str]:
    return sorted(phonenumbers.SUPPORTED_REGIONS)


def check_region(region: str) -> str:
    r = (region or "").strip().upper()
    if r not in phonenumbers.SUPPORTED_REGIONS:
        raise ValueError("Unknown country.")
    return r


def describe(raw: str, region: str | None = None) -> dict:
    """Read a number the way people type it and say what it is. Handles a leading plus, a 00 international prefix, a country code typed without a plus, a national leading 0,
    and brackets, hyphens, dots and spaces anywhere. `region` (like IN) is the country to assume when the number has no country code of its own.
    Returns {valid, error, e164, international, national, country_code, region, country}."""
    out = {"valid": False, "error": "", "e164": "", "international": "", "national": "", "country_code": None, "region": "", "country": ""}
    text = (raw or "").strip()
    if not text:
        out["error"] = "Enter your phone number."
        return out
    if re.search(r"[A-Za-z]", text.replace("x", "").replace("X", "")) or re.search(r"[xX#;]|ext", text):
        out["error"] = "Enter the number only, with no letters or extension."
        return out
    try:
        num = phonenumbers.parse(text, (region or "").upper() or None)
    except phonenumbers.NumberParseException as e:
        t = e.error_type
        out["error"] = ("Start with a plus and the country code, like +91, or pick the country." if t == phonenumbers.NumberParseException.INVALID_COUNTRY_CODE
                        else "That is too short to be a phone number." if t == phonenumbers.NumberParseException.TOO_SHORT_NSN else "That does not look like a phone number.")
        return out
    out.update({"country_code": num.country_code, "region": phonenumbers.region_code_for_number(num) or "", "e164": phonenumbers.format_number(num, phonenumbers.PhoneNumberFormat.E164),
                "international": phonenumbers.format_number(num, phonenumbers.PhoneNumberFormat.INTERNATIONAL), "national": phonenumbers.format_number(num, phonenumbers.PhoneNumberFormat.NATIONAL)})
    try:
        out["country"] = geocoder.country_name_for_number(num, "en") or ""
    except Exception:  # the names are a courtesy; never fail a sign-in because they could not be looked up
        out["country"] = ""
    if not phonenumbers.is_possible_number(num):
        out["error"] = "That is the wrong length for a number in " + (out["country"] or f"+{num.country_code}") + "."
        return out
    if not phonenumbers.is_valid_number(num):
        out["error"] = "That is not a valid number" + (f" in {out['country']}" if out["country"] else "") + ". Check the digits."
        return out
    kind = phonenumbers.number_type(num)
    out["type"] = _TYPE_NAME.get(kind, "number")
    if kind not in _MOBILE_OK:
        out["error"] = f"That looks like a {out['type']} number, and a code cannot be sent to it. Use a mobile number."
        return out
    out["valid"] = True
    return out


def normalize(number: str, region: str | None = None) -> str:
    """The number in E.164 (a plus, the country code, the digits), or a ValueError with a reason a person can act on."""
    d = describe(number, region)
    if not d["valid"]:
        raise ValueError(d["error"])
    return d["e164"]


def mask(number: str) -> str:
    if number.startswith("tg:"):
        return "Telegram"
    return f"{number[:3]}••••{number[-3:]}" if len(number) > 6 else number


# ------------------------------------------------------------------ settings
def load(conn) -> dict:
    row = conn.execute("SELECT value FROM settings WHERE key=?", (KEY,)).fetchone()
    return {**DEFAULTS, **(json.loads(row["value"]) if row else {})}


def public(conn) -> dict:
    cfg = load(conn)
    out = {k: v for k, v in cfg.items() if k not in SECRETS}
    out.update({f"{k}_set": bool(cfg[k]) for k in SECRETS})
    out["ready"] = ready(cfg)
    return out


def ready(cfg: dict) -> bool:
    p = cfg["provider"]
    if p == "demo":
        return True
    if p == "telegram":
        return bool(cfg["telegram_token"])
    if p == "callmebot":
        return bool(cfg["callmebot_key"])
    if p == "twilio":
        return bool(cfg["twilio_sid"] and cfg["twilio_token"] and cfg["twilio_from"])
    return bool(cfg["http_url"])


def save(conn, data: dict) -> None:
    cur = load(conn)
    new = {**cur}
    for k in DEFAULTS:
        if k not in data or k in SECRETS:
            continue
        new[k] = data[k]
    if new["provider"] not in PROVIDERS:
        raise ValueError("Unknown provider.")
    new["default_region"] = check_region(new["default_region"])
    if new["http_method"] not in ("GET", "POST"):
        raise ValueError("The method must be GET or POST.")
    _headers(new["http_headers"], "")  # refuse a malformed header block now rather than at the first sign-in
    for k in SECRETS:  # an empty value keeps what is stored, so the form never has to hold a secret
        if data.get(k):
            new[k] = crypto.seal(str(data[k]).strip().encode(), b"sms")
    if new["http_url"]:
        if not new["http_url"].lower().startswith("https://"):
            raise ValueError("The provider address must start with https://")
        notify.check_url(new["http_url"].replace("{to}", "x").replace("{key}", "x").replace("{text}", "x"))
    conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES (?,?)", (KEY, json.dumps(new)))
    conn.commit()


def _secret(cfg: dict, key: str) -> str:
    return crypto.unseal(cfg[key], b"sms").decode() if cfg[key] else ""


# ------------------------------------------------------------------ the routes
def _call(req: urllib.request.Request) -> tuple[int, str]:
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, r.read(4096).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read(2048).decode("utf-8", "replace")
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        raise SmsError("Could not reach the message provider. Check the settings and that this server can reach the internet.") from e


def _json(text: str) -> dict:
    try:
        v = json.loads(text)
        return v if isinstance(v, dict) else {}
    except ValueError:
        return {}


def _telegram_contacts(conn, token: str) -> None:
    """Pick up any waiting Telegram messages (contact shares, link tokens, button taps). The background bot does this all the time; this is the fallback for a server where it is not running."""
    if POLLER["on"]:
        return
    from . import tgbot

    off = conn.execute("SELECT value FROM settings WHERE key='sms_tg_offset'").fetchone()
    status, body = _call(urllib.request.Request(f"https://api.telegram.org/bot{token}/getUpdates?timeout=0&offset={int(off['value']) if off else 0}"))
    data = _json(body)
    if status != 200 or not data.get("ok"):
        raise SmsError("Telegram refused the bot token. Check it with @BotFather.")
    last = None
    for u in data.get("result", []):
        last = u["update_id"]
        try:
            tgbot.handle(conn, token, u)
        except Exception:
            log.warning("telegram update failed")
    if last is not None:
        conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES ('sms_tg_offset', ?)", (str(last + 1),))
    conn.commit()


def send(conn, to: str, text, user_id: int | None = None) -> str:
    """Deliver one message. Returns the provider's name. Raises SmsError with a reason that is safe to show: never a key, never the message."""
    cfg = load(conn)
    p = cfg["provider"]
    if p == "demo":
        conn.execute("INSERT INTO sms_demo (created, to_number, body) VALUES (?,?,?)", (time.time(), to, str(text)))
        conn.execute("DELETE FROM sms_demo WHERE id NOT IN (SELECT id FROM sms_demo ORDER BY id DESC LIMIT 20)")
        conn.commit()
        return "demo"
    if p == "telegram":
        token = _secret(cfg, "telegram_token")
        _telegram_contacts(conn, token)
        row = (conn.execute("SELECT chat_id FROM tg_links WHERE user_id=?", (user_id,)).fetchone() if user_id else None) or conn.execute("SELECT chat_id FROM tg_contacts WHERE phone=?", (to,)).fetchone()
        if not row:
            raise SmsError("This number has not been linked to the Telegram bot yet. Open the bot, press Start, tap the “Share my phone number” button it shows, then ask for the code again.", 409)
        fields = {"chat_id": row["chat_id"], "text": getattr(text, "plain", text)}
        if hasattr(text, "html"):  # a composed message has a Telegram layout: bold title, tap-to-copy code
            fields.update({"text": text.html, "parse_mode": "HTML", "link_preview_options": '{"is_disabled":true}'})
        status, resp = _call(urllib.request.Request(f"https://api.telegram.org/bot{token}/sendMessage", data=urllib.parse.urlencode(fields).encode(), method="POST"))
        if (status != 200 or not _json(resp).get("ok")) and hasattr(text, "html"):  # never lose a code over a formatting problem: send it plain
            fields = {"chat_id": row["chat_id"], "text": text.plain}
            status, resp = _call(urllib.request.Request(f"https://api.telegram.org/bot{token}/sendMessage", data=urllib.parse.urlencode(fields).encode(), method="POST"))
        if status != 200 or not _json(resp).get("ok"):
            raise SmsError("Telegram would not deliver the message.")
        return "telegram"
    text = str(text)  # every other route carries plain text
    if to.startswith("tg:"):
        raise SmsError("This account receives codes on Telegram, but the delivery route is no longer Telegram. Ask an administrator, or add a phone number.")
    if p == "callmebot":
        q = urllib.parse.urlencode({"phone": to, "text": text, "apikey": _secret(cfg, "callmebot_key")})
        status, resp = _call(urllib.request.Request(f"https://api.callmebot.com/whatsapp.php?{q}"))
        said = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", resp)).strip()  # it answers in a small HTML page, and errors do not always come with an error status
        if status != 200 or re.search(r"invalid|error|not (?:registered|found|authori)|unauthori", said, re.I):
            raise SmsError(f"CallMeBot refused the message: {said[-140:] or status}. The number must be registered with CallMeBot, and the key must be the one it gave you for that number.")
        return "callmebot"
    if p == "twilio":
        sid = cfg["twilio_sid"]
        import base64
        auth = base64.b64encode(f"{sid}:{_secret(cfg, 'twilio_token')}".encode()).decode()
        req = urllib.request.Request(f"https://api.twilio.com/2010-04-01/Accounts/{urllib.parse.quote(sid)}/Messages.json", data=urllib.parse.urlencode({"To": to, "From": cfg["twilio_from"], "Body": text}).encode(),
                                     headers={"Authorization": f"Basic {auth}"}, method="POST")
        status, resp = _call(req)
        if status >= 300:
            raise SmsError(f"Twilio said: {str(_json(resp).get('message', 'the message was refused'))[:160]}")
        return "twilio"
    # generic: a URL, a body and some headers, with {to}, {plus}, {local}, {text} and {key} filled in
    key = _secret(cfg, "http_key")
    body_t = cfg["http_body"].strip()
    as_json = body_t[:1] in ("{", "[")
    url = _fill(cfg["http_url"], to, text, key, quote=True)
    body = _fill(cfg["http_body"], to, text, key, quote=not as_json, json_escape=as_json).encode() if cfg["http_method"] == "POST" else None
    headers = {"Content-Type": "application/json" if as_json else "application/x-www-form-urlencoded", **_headers(cfg["http_headers"], key)}
    status, resp = _call(urllib.request.Request(url, data=body, headers=headers, method=cfg["http_method"]))
    reply = _json(resp)
    if status >= 300 or reply.get("success") is False or reply.get("return") is False or str(reply.get("type", "")).lower() == "error":
        raise SmsError(f"The provider refused the message ({str(reply.get('error') or reply.get('message') or status)[:120]}).")
    return "http"


_TOKEN = re.compile(r"\{(to|plus|local|text|key)\}")
_HEADER = re.compile(r"^[A-Za-z0-9-]{1,40}$")


def _fill(template: str, to: str, text: str, key: str, quote: bool = True, json_escape: bool = False) -> str:
    """Put the number, message and key into a template. Only the five known tokens are replaced, so a JSON body with its own braces is left alone.
    {to} the digits with the country code, {plus} the same with a leading plus, {local} the last ten digits (Fast2SMS wants this for Indian numbers)."""
    digits = to.lstrip("+")
    values = {"to": digits, "plus": "+" + digits, "local": digits[-10:], "text": text, "key": key}

    def one(m):
        v = values[m.group(1)]
        if json_escape:
            return json.dumps(v)[1:-1]
        return urllib.parse.quote(v, safe="") if quote else v
    return _TOKEN.sub(one, template)


def _headers(block: str, key: str) -> dict:
    out = {}
    for line in [x for x in (block or "").splitlines() if x.strip()]:
        name, sep, value = line.partition(":")
        name, value = name.strip(), value.strip()
        if not sep or not _HEADER.match(name) or chr(13) in value or chr(10) in value:
            raise ValueError("Each header must look like Name: value.")
        out[name] = _TOKEN.sub(lambda m: key if m.group(1) == "key" else m.group(0), value)
    if len(out) > 5:
        raise ValueError("Use at most five headers.")
    return out


def demo_inbox(conn, limit: int = 10) -> list[dict]:
    return [dict(r) for r in conn.execute("SELECT id, created, to_number, body FROM sms_demo ORDER BY id DESC LIMIT ?", (limit,)).fetchall()]
