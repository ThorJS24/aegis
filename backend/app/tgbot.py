"""Aegis on Telegram: a linked chat can receive codes, approve or refuse sign-ins, manage sessions and flip a few settings.

How a chat gets linked: a signed-in person asks Aegis for a link (password confirmed), opens it, and Telegram sends the bot `/start <token>`.
The token is random, single use, hashed at rest and lives ten minutes, so the chat is tied to the account that asked, with no phone number to match.

Everything the bot can do is something the person could already do in the app, on their own account, and nothing weakens a sign-in:
  approvals keep number matching (three numbers, one is right), sessions can only be ended, and settings can only be switched among what the policy allows.
Not offered here on purpose: changing a password, removing a passkey, or anything that turns a stolen chat into a stolen account.
"""
from __future__ import annotations

import hashlib
import html
import json
import logging
import re
import secrets
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

from . import audit, db, mfa, sms, smsfmt
from .bus import bus

log = logging.getLogger("aegis.tgbot")
LINK_TTL = 600
COMMANDS = [("menu", "Show the menu"), ("approvals", "Sign-ins waiting for you"), ("sessions", "Where you are signed in"), ("settings", "Switch sign-in options"), ("help", "What this bot does"), ("unlink", "Disconnect this chat")]
_e = html.escape
_state = {"running": False}


# ------------------------------------------------------------------ the API
def api(token: str, method: str, **params) -> dict:
    """One Bot API call. Returns the parsed reply; never raises, so a Telegram hiccup cannot break a sign-in."""
    data = urllib.parse.urlencode({k: (json.dumps(v) if isinstance(v, (dict, list, bool)) else v) for k, v in params.items()}).encode()
    req = urllib.request.Request(f"https://api.telegram.org/bot{token}/{method}", data=data, method="POST")
    try:
        if method != "getUpdates":
            return sms._json(sms._call(req)[1])
        with urllib.request.urlopen(req, timeout=40) as r:  # a long poll waits up to 20 s for news, and its reply can be long
            return sms._json(r.read(1 << 20).decode("utf-8", "replace"))
    except urllib.error.HTTPError as e:
        return sms._json(e.read(4096).decode("utf-8", "replace"))
    except (sms.SmsError, urllib.error.URLError, TimeoutError, OSError):
        return {}


def say(token: str, chat_id, text: str, keyboard: list | None = None, edit: tuple | None = None) -> None:
    """Send (or, with edit=(chat, message_id), replace) a message in the bot's HTML layout."""
    p: dict = {"text": text, "parse_mode": "HTML", "link_preview_options": {"is_disabled": True}}
    if keyboard is not None:
        p["reply_markup"] = {"inline_keyboard": keyboard}
    if edit:
        api(token, "editMessageText", chat_id=edit[0], message_id=edit[1], **p)
    else:
        api(token, "sendMessage", chat_id=chat_id, **p)


def token_of(conn) -> str:
    cfg = sms.load(conn)
    return sms._secret(cfg, "telegram_token") if cfg["provider"] == "telegram" and cfg["telegram_token"] else ""


def bot_name(token: str) -> str:
    return (api(token, "getMe").get("result") or {}).get("username", "")


# ------------------------------------------------------------------ linking
_ALPHA = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"  # no 0/O/1/I: easy to read off a screen and type
_CODE = re.compile(r"^[A-Z2-9]{8}$")
_guesses: dict[str, list[float]] = {}  # chat id -> times of recent wrong pairing codes


def _norm(t: str) -> str:
    return re.sub(r"[\s-]", "", t).upper()


def _h(t: str) -> str:
    return hashlib.sha256(_norm(t).encode()).hexdigest()


def _too_many_guesses(chat_id) -> bool:
    hits = [t for t in _guesses.get(str(chat_id), []) if time.time() - t < 600]
    _guesses[str(chat_id)] = hits
    return len(hits) >= 5


def make_link(conn, user) -> dict:
    token = token_of(conn)
    if not token:
        raise mfa.MfaError("Telegram is not set up on this server. An administrator adds the bot under Settings, Sign-in policy, Phone codes.", 409)
    name = bot_name(token)
    if not name:
        raise mfa.MfaError("Telegram did not answer. Check the bot token under Settings, Sign-in policy.", 502)
    t = "".join(secrets.choice(_ALPHA) for _ in range(8))  # one use, ten minutes, five wrong tries per chat: guessing it is pointless
    conn.execute("DELETE FROM tg_link_tokens WHERE user_id=? OR expires < ?", (user["id"], time.time()))
    conn.execute("INSERT INTO tg_link_tokens (token_hash, user_id, expires) VALUES (?,?,?)", (_h(t), user["id"], time.time() + LINK_TTL))
    conn.commit()
    return {"url": f"https://t.me/{name}?start={t}", "bot": name, "code": f"{t[:4]}-{t[4:]}", "expires_in": LINK_TTL}


def status(conn, user_id: int) -> dict:
    row = conn.execute("SELECT username, created FROM tg_links WHERE user_id=?", (user_id,)).fetchone()
    return {"linked": bool(row), "username": (row["username"] if row else ""), "since": (row["created"] if row else 0)}


def unlink(conn, user_id: int) -> None:
    conn.execute("DELETE FROM tg_links WHERE user_id=?", (user_id,))
    conn.execute("UPDATE users SET mfa_phone='', phone_verified=0, sms_mfa=0 WHERE id=? AND mfa_phone LIKE 'tg:%'", (user_id,))
    conn.commit()


def _link(conn, token: str, chat: dict, frm: dict, secret: str) -> bool:
    row = conn.execute("SELECT user_id, expires FROM tg_link_tokens WHERE token_hash=?", (_h(secret),)).fetchone()
    if not row or row["expires"] < time.time():
        _guesses.setdefault(str(chat["id"]), []).append(time.time())
        say(token, chat["id"], "⚠️ <b>That code did not work</b>\n\nIt may have expired (codes last ten minutes) or been mistyped.\nIn Aegis press <b>Connect Telegram</b> to get a fresh one.")
        return False
    conn.execute("DELETE FROM tg_link_tokens WHERE token_hash=?", (_h(secret),))
    conn.execute("DELETE FROM tg_links WHERE chat_id=?", (str(chat["id"]),))  # a chat belongs to one account
    conn.execute("INSERT OR REPLACE INTO tg_links (user_id, chat_id, username, created) VALUES (?,?,?,?)", (row["user_id"], str(chat["id"]), (frm.get("username") or frm.get("first_name") or "")[:64], time.time()))
    conn.execute("UPDATE users SET mfa_phone='tg:linked', phone_verified=1 WHERE id=? AND (mfa_phone='' OR mfa_phone LIKE 'tg:%' OR phone_verified=0)", (row["user_id"],))
    conn.commit()
    u = db.one(conn, "SELECT username FROM users WHERE id=?", (row["user_id"],))
    audit.log("auth.telegram_linked", "medium", "a Telegram chat was linked to this account", u["username"] if u else "-", "-", conn=conn)
    say(token, chat["id"], f"✅ <b>Telegram connected</b>\n\nThis chat is now linked to <b>{_e(u['username'] if u else 'your account')}</b>.\nYou can get sign-in codes here, approve or refuse sign-ins, and manage sessions.", _menu())
    return True


# ------------------------------------------------------------------ who is talking
def _user(conn, chat_id):
    return conn.execute("SELECT u.* FROM tg_links l JOIN users u ON u.id=l.user_id WHERE l.chat_id=?", (str(chat_id),)).fetchone()


def _menu() -> list:
    return [[{"text": "🔔 Approvals", "callback_data": "m:ap"}, {"text": "🖥 Sessions", "callback_data": "m:ss"}],
            [{"text": "⚙️ Settings", "callback_data": "m:st"}, {"text": "❓ Help", "callback_data": "m:hp"}]]


def _back() -> list:
    return [{"text": "« Menu", "callback_data": "m:mn"}]


def _ago(ts: float) -> str:
    s = max(0, int(time.time() - ts))
    return "just now" if s < 60 else f"{s // 60} min ago" if s < 3600 else f"{s // 3600} h ago" if s < 86400 else f"{s // 86400} d ago"


# ------------------------------------------------------------------ views (each returns text and a keyboard)
def view_menu(conn, u):
    n = len(mfa.pending_for(conn, dict(u)))
    waiting = "Nothing is waiting for you." if not n else f"🔔 <b>{n} sign-in{'s' if n != 1 else ''} waiting for you</b>"
    return f"🛡 <b>Aegis</b>\n\nSigned in as <b>{_e(u['username'])}</b>.\n{waiting}", _menu()


def view_help(conn, u):
    cmds = "\n".join(f"/{c} · {d}" for c, d in COMMANDS)
    return ("❓ <b>What this bot does</b>\n\n• Sends your sign-in codes\n• Asks you to approve or refuse a sign-in\n• Shows where you are signed in, and signs a device out\n• Switches a few sign-in options\n\n"
            f"<b>Commands</b>\n{cmds}\n\n<i>Anyone holding this chat can do these things, so keep your phone locked. Passwords and passkeys can only be changed in Aegis.</i>"), [_back()]


def view_approvals(conn, u):
    items = mfa.pending_for(conn, dict(u))
    if not items:
        return "🔔 <b>Approvals</b>\n\nNothing is waiting. When someone signs in as you and picks “approve on another device”, it shows up here.", [_back()]
    text, kb = ["🔔 <b>Sign-in waiting for you</b>"], []
    for it in items[:3]:
        text.append(f"\n<b>{_e(it['device'])}</b> from <b>{_e(it['ip'] or 'unknown')}</b> · {it['expires_in']}s left\nTap the number <b>shown on the sign-in screen</b>. If you did not just start a sign-in, tap Refuse.")
        kb.append([{"text": str(n), "callback_data": f"ap:{it['id']}:{n}"} for n in it["options"]])
        kb.append([{"text": "⛔ Refuse", "callback_data": f"ap:{it['id']}:x"}])
    kb.append(_back())
    return "\n".join(text), kb


def view_sessions(conn, u):
    rows = conn.execute("SELECT sid_hash, created, last_seen, pending_mfa, ip, ua FROM sessions WHERE user_id=? ORDER BY last_seen DESC LIMIT 8", (u["id"],)).fetchall()
    if not rows:
        return "🖥 <b>Sessions</b>\n\nNo active sessions.", [_back()]
    text, kb = ["🖥 <b>Where you are signed in</b>\n"], []
    for i, r in enumerate(rows, 1):
        wait = " · <i>waiting for the second step</i>" if r["pending_mfa"] else ""
        text.append(f"<b>{i}. {_e(mfa.device_name(r['ua']) if r['ua'] else 'Unknown device')}</b>\n    {_e(r['ip'] or 'unknown')} · active {_ago(r['last_seen'])}{wait}")
        kb.append([{"text": f"Sign out {i}", "callback_data": f"ss:{r['sid_hash'][:16]}"}])
    if len(rows) > 1:
        kb.append([{"text": "Sign out all of them", "callback_data": "so"}])
    kb.append(_back())
    return "\n".join(text) + "\n\n<i>Signing out a device ends it at once.</i>", kb


def view_settings(conn, u):
    pol = mfa.policy(conn)
    u = db.one(conn, "SELECT * FROM users WHERE id=?", (u["id"],))
    on = lambda v: "🟢 On" if v else "⚪ Off"  # noqa: E731
    lines = ["⚙️ <b>Settings</b>\n", f"Codes in Telegram: <b>{on(u['sms_mfa'])}</b>", f"Approve on another device: <b>{on(u['push_enabled'])}</b>", f"Alerts for new sign-ins: <b>{on(u['tg_alerts'])}</b>"]
    kb = []
    if pol["allowed"].get("sms", True):
        kb.append([{"text": ("Turn off" if u["sms_mfa"] else "Turn on") + " codes in Telegram", "callback_data": "st:sms"}])
    if pol["allowed"].get("push", True):
        kb.append([{"text": ("Turn off" if u["push_enabled"] else "Turn on") + " approvals", "callback_data": "st:push"}])
    kb.append([{"text": ("Turn off" if u["tg_alerts"] else "Turn on") + " new sign-in alerts", "callback_data": "st:al"}])
    kb.append([{"text": "Disconnect this chat", "callback_data": "st:un"}])
    kb.append(_back())
    return "\n".join(lines), kb


VIEWS = {"mn": view_menu, "ap": view_approvals, "ss": view_sessions, "st": view_settings, "hp": view_help}
CMD = {"menu": "mn", "start": "mn", "approvals": "ap", "sessions": "ss", "settings": "st", "help": "hp"}


# ------------------------------------------------------------------ handling an update
def _toggle(conn, u, what: str) -> str:
    col = {"sms": "sms_mfa", "push": "push_enabled", "al": "tg_alerts"}[what]
    cur = db.one(conn, f"SELECT {col} FROM users WHERE id=?", (u["id"],))[col]
    conn.execute(f"UPDATE users SET {col}=? WHERE id=?", (0 if cur else 1, u["id"]))
    conn.commit()
    audit.log("auth.telegram_setting", "medium", f"{col} {'turned off' if cur else 'turned on'} from Telegram", u["username"], "-", conn=conn)
    return "Turned off." if cur else "Turned on."


def _callback(conn, token: str, q: dict) -> None:
    msg = q.get("message") or {}
    chat = (msg.get("chat") or {}).get("id")
    u = _user(conn, chat)
    answer = {"callback_query_id": q["id"]}
    if not u:
        api(token, "answerCallbackQuery", text="This chat is not linked to an account.", show_alert=True, **answer)
        return
    d, edit, note = q.get("data", ""), (chat, msg.get("message_id")), ""
    key = d.split(":")[0]
    if key == "ap" and d.count(":") == 2:
        _, cid, pick = d.split(":")
        try:
            res = mfa.answer_push(conn, dict(u), cid, None if pick == "x" else int(pick), "telegram", "-")
            note = "Approved." if res == "approved" else "Refused." if pick == "x" else "That was not the number on the screen, so the sign-in was refused."
        except mfa.MfaError as e:
            note = e.message
    elif key == "ss" and len(d) == 19:
        n = conn.execute("DELETE FROM sessions WHERE user_id=? AND substr(sid_hash,1,16)=?", (u["id"], d[3:])).rowcount
        conn.commit()
        audit.log("auth.session_ended", "info", "a session was signed out from Telegram", u["username"], "-", conn=conn)
        note = "Signed out." if n else "Already gone."
    elif key == "so":
        n = conn.execute("DELETE FROM sessions WHERE user_id=?", (u["id"],)).rowcount
        conn.commit()
        audit.log("auth.sessions_ended", "medium", f"{n} session(s) signed out from Telegram", u["username"], "-", conn=conn)
        note, key = f"{n} signed out.", "ss"
    elif key == "st" and d[3:] in ("sms", "push", "al"):
        note = _toggle(conn, u, d[3:])
    elif key == "st" and d == "st:un":
        unlink(conn, u["id"])
        api(token, "answerCallbackQuery", text="Disconnected.", **answer)
        say(token, chat, "👋 <b>Disconnected</b>\n\nThis chat no longer receives codes. Connect again any time from Aegis.", [], edit)
        return
    elif key == "m":
        key = d[2:]
    api(token, "answerCallbackQuery", **({"text": note} if note else {}), **answer)
    if key in VIEWS:
        t, kb = VIEWS[key](conn, u)
        say(token, chat, (f"<i>{_e(note)}</i>\n\n" if note else "") + t, kb, edit)


def handle(conn, token: str, u: dict) -> None:
    """One Telegram update. The contact-sharing path stays so an existing phone-number link keeps working."""
    if u.get("callback_query"):
        return _callback(conn, token, u["callback_query"])
    m = u.get("message") or {}
    chat, frm, text = m.get("chat") or {}, m.get("from") or {}, (m.get("text") or "").strip()
    if not chat.get("id") or chat.get("type", "private") != "private":
        return
    c = m.get("contact")
    if c and c.get("user_id") and c["user_id"] == frm.get("id"):
        num = "+" + re.sub(r"\D", "", c.get("phone_number", ""))
        conn.execute("INSERT OR REPLACE INTO tg_contacts (phone, chat_id, created) VALUES (?,?,?)", (num, str(chat["id"]), time.time()))
        conn.commit()
        api(token, "sendMessage", chat_id=chat["id"], parse_mode="HTML", reply_markup=json.dumps({"remove_keyboard": True}),
            text=f"✅ <b>Number linked</b>\n\n<b>{_e(sms.mask(num))}</b> can now receive Aegis codes here.\nGo back to Aegis and ask for the code again.")
        return
    cmd, _, arg = text.partition(" ")
    cmd = cmd.lstrip("/").split("@")[0].lower() if cmd.startswith("/") else ""
    user = _user(conn, chat["id"])
    guess = _norm(arg if cmd == "start" else (text if not cmd else ""))  # a pairing code arrives as /start CODE, or typed on its own
    if guess and _CODE.match(guess) and not user:
        if _too_many_guesses(chat["id"]):
            say(token, chat["id"], "⏳ <b>Too many wrong codes</b>\n\nWait ten minutes, then get a new code in Aegis.")
            return
        _link(conn, token, chat, frm, guess)
        return
    if not user:  # whatever was sent, answer it: silence is what made this feel broken
        api(token, "sendMessage", chat_id=chat["id"], parse_mode="HTML",
            text="🔐 <b>Aegis</b>\n\nThis chat is not connected to an account yet.\n\n<b>1.</b> In Aegis open Settings, Sign-in and security\n<b>2.</b> Press <b>Connect Telegram</b>\n<b>3.</b> Type the 8-character code it shows into this chat, like <code>K7QM-4TZ9</code>\n\n<i>A code lasts ten minutes and works once.</i>")
        return
    if not cmd and text:  # a linked person typed something that is not a command: point at the menu
        say(token, chat["id"], "Use the buttons, or send /menu.", _menu())
        return
    if cmd == "unlink":
        unlink(conn, user["id"])
        say(token, chat["id"], "👋 <b>Disconnected</b>\n\nThis chat no longer receives codes.")
        return
    view = CMD.get(cmd)
    if view:
        t, kb = VIEWS[view](conn, user)
        say(token, chat["id"], t, kb)


# ------------------------------------------------------------------ things Aegis tells the person
def _push(fn) -> None:
    threading.Thread(target=fn, daemon=True, name="tg-notice").start()


def push_request(user_id: int, cid: str) -> None:
    """A sign-in is waiting for approval: put it in front of the person's Telegram, with number matching."""
    def go():
        conn = db.connect()
        try:
            token = token_of(conn)
            link = conn.execute("SELECT chat_id FROM tg_links WHERE user_id=?", (user_id,)).fetchone()
            u = db.one(conn, "SELECT * FROM users WHERE id=?", (user_id,))
            if not (token and link and u):
                return
            for it in mfa.pending_for(conn, u):
                if it["id"] == cid:
                    say(token, link["chat_id"], smsfmt.approve("this sign-in", "the number on your sign-in screen", it["ip"], it["expires_in"]).html,
                        [[{"text": str(n), "callback_data": f"ap:{cid}:{n}"} for n in it["options"]], [{"text": "⛔ Refuse", "callback_data": f"ap:{cid}:x"}]])
        except Exception as e:  # never let a notice break the sign-in
            log.warning("telegram approval notice failed: %s", type(e).__name__)
        finally:
            conn.close()
    _push(go)


def login_alert(user_id: int, ip: str, ua: str) -> None:
    def go():
        conn = db.connect()
        try:
            token = token_of(conn)
            link = conn.execute("SELECT chat_id FROM tg_links WHERE user_id=?", (user_id,)).fetchone()
            u = db.one(conn, "SELECT username, tg_alerts FROM users WHERE id=?", (user_id,))
            if token and link and u and u["tg_alerts"]:
                say(token, link["chat_id"], smsfmt.login(u["username"], ip, mfa.device_name(ua), time.strftime("%d %b, %H:%M")).html, [[{"text": "🖥 See sessions", "callback_data": "m:ss"}]])
        except Exception as e:
            log.warning("telegram sign-in alert failed: %s", type(e).__name__)
        finally:
            conn.close()
    _push(go)


# ------------------------------------------------------------------ the long poll
def start() -> None:
    if _state["running"]:
        return
    _state["running"] = True
    threading.Thread(target=_run, daemon=True, name="telegram-bot").start()


def _run() -> None:
    announced = ""
    while True:
        try:
            if not bus.is_leader():
                time.sleep(10)
                continue
            conn = db.connect()
            try:
                token = token_of(conn)
                if not token:
                    sms.POLLER["on"] = False
                    time.sleep(5)
                    continue
                if token != announced:
                    api(token, "setMyCommands", commands=[{"command": c, "description": d} for c, d in COMMANDS])
                    announced = token
                sms.POLLER["on"] = True
                off = conn.execute("SELECT value FROM settings WHERE key='sms_tg_offset'").fetchone()
                r = api(token, "getUpdates", timeout=20, offset=int(off["value"]) if off else 0, allowed_updates=["message", "callback_query"])
                if not r.get("ok"):
                    time.sleep(5)
                    continue
                for u in r.get("result", []):
                    m = u.get("message") or {}
                    log.info("telegram update %s: %s", u.get("update_id"), "button" if u.get("callback_query") else "contact" if m.get("contact") else ("/start with a link" if (m.get("text") or "").startswith("/start ") else (m.get("text") or "other")[:12]))
                    try:
                        handle(conn, token, u)
                    except Exception as e:
                        log.warning("telegram update failed: %s", type(e).__name__)
                    conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES ('sms_tg_offset', ?)", (str(u["update_id"] + 1),))
                    conn.commit()
            finally:
                conn.close()
        except Exception as e:
            log.warning("telegram poll failed: %s: %s", type(e).__name__, str(e)[:120])
            time.sleep(5)
