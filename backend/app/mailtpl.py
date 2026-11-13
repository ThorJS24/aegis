"""Every e-mail Aegis sends, built from one layout.

Design rules (from current e-mail practice, checked against what the major clients actually render):
 - One column, 600 px, table layout with inline styles. Nothing is loaded from the internet: no images, no tracking pixels, no web fonts.
 - One purpose and one action per message. The code, the alert or the notice comes first; the explanation after it.
 - The code is one selectable element (letter-spaced, not split into boxes), so copy and paste gives six digits, not "4 8 2 9 1 3".
 - Buttons are real links in a table cell (at least 44 px high), with an Outlook fallback drawn in VML, and white text that survives colour inversion.
 - A dark palette for clients that honour prefers-color-scheme, plus the attribute selectors Outlook.com uses. No pure black or pure white text.
 - iOS and Gmail are told not to turn the code, an address or a date into links.
 - A preheader (the preview line), a language, a plain-text twin for every message, and a size far under the 102 KB at which Gmail clips.
 - Colour is never the only signal: severity is always written in words.
"""
from html import escape as _e
from time import localtime, strftime, time

BRAND = "#2d4fc4"
INK = "#1c1e24"
MUTED = "#5d6270"
SANS = "-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif"
MONO = "SFMono-Regular,Menlo,Consolas,'Liberation Mono',monospace"

# tone -> the colour of the thin bar across the top of the message, and of a callout's left rule. Nothing else is coloured.
TONES = {"info": BRAND, "ok": "#2a7d56", "warn": "#b7791f", "med": "#b7791f", "high": "#c2570c", "crit": "#b42318"}
SEVERITY = {4: ("Critical", "crit"), 3: ("High", "high"), 2: ("Medium", "med"), 1: ("Low", "info"), 0: ("Info", "info")}


def _when(ts: float | None = None, tz: str = "") -> str:
    """A time in the reader's own zone when they have set one, otherwise the server's, and it always says which."""
    if tz:
        try:
            from datetime import datetime
            from zoneinfo import ZoneInfo
            return datetime.fromtimestamp(ts if ts is not None else time(), ZoneInfo(tz)).strftime("%d %b %Y, %H:%M") + f" ({tz.replace('_', ' ')})"
        except Exception:
            pass
    return strftime("%d %b %Y, %H:%M", localtime(ts)) + " (server time)"


def _br(text: str) -> str:
    return _e(text).replace("\n", "<br>")


# ---------------------------------------------------------------------------------------------- building blocks
def _code(code: str, caption: str = "Select it with a double-click, or press and hold.") -> str:
    return (f'<table role="presentation" cellpadding="0" cellspacing="0" border="0" style="margin:24px 0 0;"><tr>'
            f'<td class="code" bgcolor="#f3f4f7" style="padding:14px 20px 14px 22px;border:1px solid #d9dce3;border-radius:6px;background:#f3f4f7;'
            f'font-family:{MONO};font-size:30px;line-height:1.1;font-weight:600;letter-spacing:.24em;color:{INK};-webkit-user-select:all;user-select:all;">{_e(code)}</td></tr></table>'
            f'<p class="muted" style="margin:8px 0 0;font-size:13px;line-height:1.5;color:{MUTED};">{_e(caption)}</p>')


def _expiry(minutes: int) -> str:
    return f'<p class="muted" style="margin:14px 0 0;font-size:15px;line-height:1.6;color:{MUTED};">It expires in <strong class="ink" style="color:{INK};font-weight:600;">{minutes} minutes</strong> and works once.</p>'


def _details(rows: list[tuple[str, str, str]], title: str = "") -> str:
    """A plain list of facts: a label and its value, with a hairline between. No icons, no box."""
    body = "".join(
        f'<tr><td class="muted" valign="top" style="padding:9px 16px 9px 0;width:110px;font-size:14px;line-height:1.5;color:{MUTED};border-top:1px solid #e6e8ee;">{_e(k)}</td>'
        f'<td class="ink" valign="top" style="padding:9px 0;font-size:14px;line-height:1.5;color:{INK};border-top:1px solid #e6e8ee;word-break:break-word;">{_e(v)}</td></tr>'
        for _, k, v in rows)
    cap = f'<p class="ink" style="margin:28px 0 4px;font-size:14px;font-weight:600;color:{INK};">{_e(title)}</p>' if title else ""
    return cap + f'<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" class="facts" style="{"margin:0;" if title else "margin:24px 0 0;"}border-bottom:1px solid #e6e8ee;">{body}</table>'


def _callout(title: str, text: str, tone: str = "warn") -> str:
    """A short note with a rule down its left side. The rule's colour is the only decoration."""
    bar = {"warn": "#b7791f", "danger": "#b42318", "ok": "#2a7d56", "info": "#8a90a0"}[tone]
    return (f'<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="margin:22px 0 0;"><tr>'
            f'<td class="note" style="border-left:3px solid {bar};padding:2px 0 2px 14px;font-size:14px;line-height:1.6;color:{INK};">'
            f'<strong style="font-weight:600;">{_e(title)}</strong><br><span class="muted" style="color:{MUTED};">{text}</span></td></tr></table>')


def _button(label: str, url: str, tone: str = "info") -> str:
    """A link that looks like a button everywhere: a padded link in a table cell (44 px tall), and a drawn rounded rectangle for desktop Outlook."""
    width = max(200, min(400, len(label) * 9 + 56))
    u = _e(url, quote=True)
    return (f'<table role="presentation" cellpadding="0" cellspacing="0" border="0" style="margin:26px 0 0;"><tr><td>'
            f'<!--[if mso]><v:roundrect xmlns:v="urn:schemas-microsoft-com:vml" xmlns:w="urn:schemas-microsoft-com:office:word" href="{u}" style="height:44px;v-text-anchor:middle;width:{width}px;" arcsize="14%" stroke="f" fillcolor="{BRAND}">'
            f'<w:anchorlock/><center style="color:#ffffff;font-family:Segoe UI,Arial,sans-serif;font-size:15px;font-weight:600;">{_e(label)}</center></v:roundrect><![endif]-->'
            f'<!--[if !mso]><!--><a href="{u}" class="btn" style="display:inline-block;padding:13px 24px;border-radius:6px;background:{BRAND};font-size:15px;line-height:18px;font-weight:600;color:#ffffff;text-decoration:none;">{_e(label)}</a><!--<![endif]-->'
            f'</td></tr></table>')


def _shell(preheader: str, badge: str, tone: str, title: str, intro: str, body: str, why: str = "You are receiving this because someone used your Aegis account name.") -> str:
    bar = TONES[tone]
    return f"""<!doctype html>
<html lang="en" xmlns="http://www.w3.org/1999/xhtml" xmlns:v="urn:schemas-microsoft-com:vml" xmlns:o="urn:schemas-microsoft-com:office:office"><head>
<meta charset="utf-8"><meta http-equiv="Content-Type" content="text/html; charset=UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="X-UA-Compatible" content="IE=edge">
<meta name="x-apple-disable-message-reformatting"><meta name="format-detection" content="telephone=no,date=no,address=no,email=no,url=no">
<meta name="color-scheme" content="light dark"><meta name="supported-color-schemes" content="light dark">
<title>{_e(title)}</title>
<!--[if mso]><noscript><xml><o:OfficeDocumentSettings><o:AllowPNG/><o:PixelsPerInch>96</o:PixelsPerInch></o:OfficeDocumentSettings></xml></noscript>
<style>td,th,div,p,a,h1,h2,strong{{font-family:'Segoe UI',Arial,sans-serif !important;}}</style><![endif]-->
<style>
  body {{ margin:0; padding:0; width:100% !important; -webkit-text-size-adjust:100%; -ms-text-size-adjust:100%; }}
  table {{ border-collapse:collapse; mso-table-lspace:0pt; mso-table-rspace:0pt; }}
  a {{ color:{BRAND}; }}
  a[x-apple-data-detectors] {{ color:inherit !important; text-decoration:none !important; }}
  u + #body a {{ color:inherit; text-decoration:none; }}
  @media (max-width:620px) {{ .wrap {{ width:100% !important; }} .pad {{ padding:24px 20px !important; }} .code {{ font-size:24px !important; padding:12px 14px 12px 16px !important; }} h1 {{ font-size:21px !important; }} }}
  @media (prefers-color-scheme:dark) {{
    body, .bg {{ background:#101114 !important; }}
    .card {{ background:#17181c !important; border-color:#2b2d34 !important; }}
    .ink, h1 {{ color:#ebecf1 !important; }} .muted {{ color:#a0a5b3 !important; }}
    .code {{ background:#1f2127 !important; border-color:#363944 !important; color:#f2f3f7 !important; }}
    .facts td {{ border-color:#2b2d34 !important; }} .facts {{ border-color:#2b2d34 !important; }}
    a {{ color:#8ea4f5; }} .btn {{ background:#4a68e0 !important; color:#ffffff !important; }}
  }}
  [data-ogsc] .ink, [data-ogsc] h1 {{ color:#ebecf1 !important; }} [data-ogsc] .muted {{ color:#a0a5b3 !important; }}
  [data-ogsb] .card {{ background-color:#17181c !important; }} [data-ogsb] .bg {{ background-color:#101114 !important; }} [data-ogsb] .code {{ background-color:#1f2127 !important; }} [data-ogsc] .code {{ color:#f2f3f7 !important; }}
</style></head>
<body id="body" class="bg" style="margin:0;padding:0;background:#f4f5f7;font-family:{SANS};">
<div style="display:none;max-height:0;overflow:hidden;opacity:0;color:transparent;mso-hide:all;">{_e(preheader)}{"&#8199;&zwnj;" * 12}</div>
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" class="bg" style="background:#f4f5f7;"><tr><td align="center" style="padding:28px 12px;">
  <!--[if mso]><table role="presentation" width="560" align="center" cellpadding="0" cellspacing="0" border="0"><tr><td><![endif]-->
  <table role="presentation" class="wrap" width="560" cellpadding="0" cellspacing="0" border="0" style="width:560px;max-width:560px;">
    <tr><td class="card pad" bgcolor="#ffffff" style="background:#ffffff;border:1px solid #e1e3e9;border-top:3px solid {bar};border-radius:6px;padding:30px 36px 32px;">
      <p class="ink" style="margin:0 0 22px;font-size:15px;font-weight:700;letter-spacing:.01em;color:{INK};">Aegis<span class="muted" style="font-weight:400;color:{MUTED};"> &middot; {_e(badge)}</span></p>
      <h1 class="ink" style="margin:0 0 10px;font-size:23px;line-height:1.3;color:{INK};font-weight:600;">{_e(title)}</h1>
      <p class="muted" style="margin:0;font-size:15.5px;line-height:1.6;color:{MUTED};">{intro}</p>
      {body}
    </td></tr>
    <tr><td style="padding:18px 4px 0;">
      <p class="muted" style="margin:0 0 4px;font-size:13px;line-height:1.6;color:#6c7180;">{_e(why)} Aegis never asks for your password or a code by e-mail, phone or chat.</p>
      <p class="muted" style="margin:0;font-size:12px;color:#8a8f9c;">This is an automatic message. Replies are not read.</p>
    </td></tr>
  </table>
  <!--[if mso]></td></tr></table><![endif]-->
</td></tr></table></body></html>"""


def _reasons(items: list[str]) -> str:
    return "; ".join(r if i == 0 else r[:1].lower() + r[1:] for i, r in enumerate(items))


def _ctx_rows(ctx: dict) -> list[tuple[str, str, str]]:
    rows = [("", "Network", ctx.get("ip") or "unknown"), ("", "Device", ctx.get("device") or "unknown"), ("", "Time", _when(ctx.get("ts"), ctx.get("tz", "")))]
    if ctx.get("reasons"):
        rows.append(("", "Why asked", _reasons(ctx["reasons"])))
    return rows


def _plain_ctx(ctx: dict) -> str:
    out = f"From: {ctx.get('ip', 'unknown')} on {ctx.get('device', 'unknown')}\nWhen: {_when(ctx.get('ts'), ctx.get('tz', ''))}\n"
    return out + (f"Why: {_reasons(ctx['reasons'])}\n" if ctx.get("reasons") else "")


# ---------------------------------------------------------------------------------------------- the messages
def render(kind: str, ctx: dict) -> tuple[str, str, str]:
    """(subject, plain text, html). ctx: user, code, minutes, hours, ip, device, ts, reasons, url, and for alerts title, text, severity, rows, action."""
    user = ctx.get("user", "there")
    url = ctx.get("url", "")

    if kind == "login_code":
        code, mins = ctx["code"], ctx.get("minutes", 10)
        text = (f"Hello {user},\n\nYour Aegis sign-in code is {code}. It expires in {mins} minutes and works once.\n\n" + _plain_ctx(ctx)
                + "\nIf this was not you, do not share the code. Change your password and ask an administrator to review your account.\n\nAegis")
        body = (''
                + _code(code) + _expiry(mins) + _details(_ctx_rows(ctx), "This sign-in attempt")
                + _callout("Do not share this code", "Anyone who has it and your password can sign in as you. Aegis staff will never ask you for it.")
                + (_button("This wasn’t me — secure my account", url, "high") if url else ""))
        return f"{code} is your Aegis sign-in code", text, _shell(f"Your code is {code}. It expires in {mins} minutes.", "Sign-in code", "info", "Confirm it’s you", f"Hi {_e(user)}, enter this code to finish signing in to Aegis.", body)

    if kind == "verify_email":
        code, mins = ctx["code"], ctx.get("minutes", 15)
        text = f"Hello {user},\n\nTo use this address for Aegis sign-in codes, enter {code}. It expires in {mins} minutes.\n\nIf you did not ask for this, ignore this message.\n\nAegis"
        body = (''
                + _code(code) + _expiry(mins)
                + _callout("Why this matters", "Once confirmed, this address can receive sign-in codes and security notices. Until then it is not used for anything.", "ok"))
        return f"Confirm your e-mail address for Aegis ({code})", text, _shell(f"Confirm your address: {code}", "Confirm address", "ok", "Confirm your e-mail address", f"Hi {_e(user)}, you asked to use this address with your Aegis account.", body, "You are receiving this because this address was entered on an Aegis account.")

    if kind == "new_signin":
        text = (f"Hello {user},\n\nYour account was just signed in.\n\n" + _plain_ctx(ctx) + "\nIf this was you, no action is needed. If not, change your password now and ask an administrator to review your account.\n\nAegis")
        body = (_details(_ctx_rows(ctx), "Sign-in details")
                + _callout("Not you?", "Change your password straight away. That signs out every other device. Then ask an administrator to review your account.", "danger")
                + (_button("Review my account", url, "high") if url else ""))
        return "New sign-in to your Aegis account", text, _shell("Your account was signed in from a new device or place.", "Security notice", "warn", "New sign-in detected", f"Hi {_e(user)}, we noticed a sign-in that looks different from your usual ones.", body)

    if kind == "password_changed":
        text = f"Hello {user},\n\nThe password on your Aegis account was just changed, and every other device was signed out.\n\n" + _plain_ctx(ctx) + "\nIf this was not you, contact an administrator at once.\n\nAegis"
        body = (_details(_ctx_rows(ctx), "What happened")
                + _callout("Not you?", "Someone who knows your old password changed it. Ask an administrator to reset your account and review recent sign-ins.", "danger")
                + (_button("Open my account settings", url) if url else ""))
        return "Your Aegis password was changed", text, _shell("Your password was changed and other devices were signed out.", "Security notice", "warn", "Your password was changed", f"Hi {_e(user)}, this is a confirmation. Every other device was signed out.", body)

    if kind == "account_locked":
        mins = ctx.get("minutes", 15)
        text = f"Hello {user},\n\nYour Aegis account was locked for {mins} minutes after too many wrong attempts.\n\n" + _plain_ctx(ctx) + "\nIf this was not you, someone is guessing your password. Tell an administrator.\n\nAegis"
        body = (_details(_ctx_rows(ctx), "The last attempt")
                + _callout("What to do", f"Wait {mins} minutes and sign in again. If you did not make these attempts, someone is guessing your password: tell an administrator and change it once you are back in.", "warn")
                + (_button("Go to Aegis", url) if url else ""))
        return "Your Aegis account was locked", text, _shell("Too many wrong attempts. The account is locked for a short time.", "Account locked", "crit", "Your account is locked", f"Hi {_e(user)}, there were too many wrong passwords or codes, so Aegis paused sign-in for {mins} minutes.", body)

    if kind == "mfa_changed":
        what = ctx.get("what", "Your sign-in methods were changed")
        text = f"Hello {user},\n\n{what}.\n\n" + _plain_ctx(ctx) + "\nIf this was not you, contact an administrator at once.\n\nAegis"
        body = (_details([("", "Change", what)] + _ctx_rows(ctx)[:3], "What changed")
                + _callout("Not you?", "A second step protects your account. If you did not make or ask for this change, contact an administrator right away.", "danger")
                + (_button("Review my sign-in methods", url) if url else ""))
        return "A sign-in method on your Aegis account changed", text, _shell(what + ".", "Security notice", "warn", "Your sign-in methods changed", f"Hi {_e(user)}, this is a notice, not a request.", body)

    if kind == "recovery_code":
        code, hrs = ctx["code"], ctx.get("hours", 24)
        text = (f"Hello {user},\n\nAn administrator approved your recovery request. Your one-time recovery code is {code}. It works once and expires in {hrs} hours.\n"
                "Use it on the sign-in screen, then review your sign-in methods.\n\nIf you did not ask for this, tell an administrator at once.\n\nAegis")
        body = (''
                + _code(code, "Works once, for one sign-in") + f'<p class="muted" style="margin:14px 0 0;font-size:15px;line-height:1.6;color:{MUTED};">It is valid for <strong class="ink" style="color:{INK};font-weight:600;">{hrs} hours</strong>.</p>'
                + _callout("What happens next", "After you sign in with it, Aegis signs out your other devices and asks you to review your sign-in methods.", "warn")
                + (_button("Go to the sign-in page", url) if url else ""))
        return "Your Aegis account recovery code", text, _shell("An administrator approved your recovery request.", "Account recovery", "warn", "Your recovery code", f"Hi {_e(user)}, an administrator approved your request to get back into your account.", body)

    if kind == "recovery_requested":
        who, rsn = ctx.get("who", "A user"), ctx.get("reason") or "No reason given."
        text = f"{who} cannot complete two-step sign-in and asked for recovery.\n\n" + _plain_ctx(ctx) + f"Reason: {rsn}\n\nCheck it is really them, then approve or decline under Settings, Sign-in policy. You cannot approve your own request.\n\nAegis"
        body = (_details([("", "Person", who), ("", "Reason", rsn)] + _ctx_rows(ctx)[:3], "The request")
                + _callout("Before you approve", "Confirm it is really them, by phone or in person. The code you create lets whoever holds it sign in as them.", "warn")
                + (_button("Review the request", url) if url else ""))
        return f"Recovery requested by {who}", text, _shell(f"{who} cannot use any sign-in method and is asking to be let back in.", "Needs a decision", "high", "Someone needs a recovery decision", f"{_e(who)} cannot complete two-step sign-in.", body, "You are receiving this because you are set to receive Aegis alerts.")

    if kind == "alert":
        title, sev = ctx.get("title", "Alert"), int(ctx.get("severity", 3))
        label, tone = SEVERITY.get(sev, SEVERITY[3])
        if ctx.get("tone"):
            tone, label = ctx["tone"], ctx.get("label", label)
        rows = [(i, k, v) for i, k, v in ctx.get("rows", [])]
        rows.append(("", "Raised", _when(ctx.get("ts"))))
        sim = bool(ctx.get("simulated"))
        text = f"{label.upper()}: {title}\n\n{ctx.get('text', '')}\n\n" + "".join(f"{k}: {v}\n" for _, k, v in rows) + (f"\nRecommended: {ctx['action']}\n" if ctx.get("action") else "") + ("\nThis event is simulated.\n" if sim else "") + "\nAegis"
        body = (_details(rows, "Details")
                + (_callout("Recommended action", _br(ctx["action"]), "info") if ctx.get("action") else "")
                + (_callout("Simulated event", "This came from the attack simulator or replayed data, not from a live attack.", "ok") if sim else "")
                + (_button("Open it in Aegis", url, tone) if url else ""))
        return f"[Aegis] {title}", text, _shell(f"{label}: {title}", f"{label}{' (simulated)' if sim else ''}", tone, title, _br(ctx.get("text", "")), body, "You are receiving this because alert e-mail is turned on under Settings, Notifications.")

    if kind == "test":
        text = "If you can read this, Aegis can send you e-mail, and alerts and sign-in codes will reach you.\n\nAegis"
        body = _callout("What this proves", "The mail server, port, login and sender address are all correct. Alerts at or above your chosen severity, sign-in codes, and scheduled reports now use this connection.", "ok")
        return "[Aegis] Test message", text, _shell("E-mail from Aegis works.", "Test message", "ok", "E-mail is working", "If you can read this, Aegis can send you e-mail.", body, "You are receiving this because someone pressed Send test in Settings, Notifications.")

    if kind == "report":
        d = ctx["data"]
        rows = [("", "Posture", f"{d['posture']} / 100 ({d['maturity']})"), ("", "Risk remaining", f"{d['residual']}%   (critical {d['critical']}, high {d['high']})"),
                ("", "Legal duties met", f"{d['met']} of {d['total']}"), ("", "Controls assessed", f"{d['assessed']} of {d['controls']}"),
                ("", "Open incidents", str(d["incidents"])), ("", "Open alerts", str(d["alerts"])), ("", "Overdue tasks", str(d["tasks"])), ("", "Overdue privacy requests", str(d["requests"]))]
        text = f"Aegis security report for {d['org']}\nGenerated {d['generated']}\n\n" + "\n".join(f"{k}: {v}" for _, k, v in rows) + "\n\nThe full report is attached as a PDF. Scores come from self-assessed answers and simulated or replayed events; treat them as a planning aid.\n\nAegis"
        body = (_details(rows, "At a glance")
                + _callout("The full report is attached", "Open the PDF for the detail behind each number. Scores come from self-assessed answers and simulated or replayed events, so treat them as a planning aid.", "info")
                + (_button("Open Aegis", url) if url else ""))
        return ctx.get("subject", "[Aegis] Security report"), text, _shell(f"Posture {d['posture']}/100, {d['incidents']} open incidents. Full PDF attached.", "Scheduled report", "info", f"{d['org']}: security report", f"Generated {_e(d['generated'])}. A summary is below and the full report is attached.", body, "You are receiving this because you are on the recipient list of a scheduled report.")

    raise ValueError(kind)


# ---------------------------------------------------------------------------------------------- gallery
CATALOGUE = {
    "login_code": ("Sign-in code", "Sent when someone chooses e-mail as their second step."),
    "verify_email": ("Confirm address", "Sent to prove an address belongs to the account."),
    "new_signin": ("New sign-in notice", "Sent after a sign-in from a new device or place."),
    "password_changed": ("Password changed", "Confirms a password change and that other devices were signed out."),
    "account_locked": ("Account locked", "Sent when too many wrong attempts lock an account."),
    "mfa_changed": ("Sign-in method changed", "Sent when a method is added or removed, or an administrator resets them."),
    "recovery_requested": ("Recovery requested", "Sent to alert recipients when someone asks to be let back in."),
    "recovery_code": ("Recovery code", "Sent to the person once an administrator approves."),
    "alert": ("Security alert", "Sent for alerts at or above your chosen severity, with the rule's own advice."),
    "test": ("Test message", "What the Send test button sends."),
    "report": ("Scheduled report", "The summary that goes with the PDF."),
}


def sample(kind: str) -> dict:
    """Plausible, clearly invented values, so a template can be seen and mailed to yourself without waiting for the real event."""
    import time
    base = {"user": "sample.user", "code": "482913", "minutes": 10, "hours": 24, "ip": "203.0.113.42", "device": "Edge on Windows", "ts": time.time(), "reasons": ["A device this account has not used before", "An unusual hour"],
            "url": "https://aegis.example/settings", "who": "sample.user", "reason": "I lost my phone", "what": "An authenticator app was added to your account"}
    if kind == "recovery_code":
        base["code"] = "a1b2c-d3e4f"
    if kind == "alert":
        base.update(title="Brute-force login attempts (sample)", text="11 failed logins from 203.0.113.42 within 60 s (target: admin).", severity=3,
                    rows=[("", "Tactic", "Credential Access"), ("", "Technique", "T1110"), ("", "Entity", "203.0.113.42")], action="Block the source IP, enforce MFA, review the targeted account.", simulated=True)
    if kind == "report":
        base["data"] = {"org": "Sample College", "generated": strftime("%Y-%m-%d %H:%M", localtime()) + " (server time)", "posture": 61, "maturity": "Defined", "residual": 42, "critical": 1, "high": 6, "met": 14, "total": 24,
                        "assessed": 48, "controls": 55, "incidents": 2, "alerts": 5, "tasks": 3, "requests": 0}
        base["subject"] = "[Aegis] Weekly report (sample)"
    return base
