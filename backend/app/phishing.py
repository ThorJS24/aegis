"""The phishing library: how each kind of phishing attack works, what the victim sees, what the attacker ends up with, and what stops it.
A campaign is played against the people in the organisation as events through the same detections as everything else. Nothing real is sent, and the
sign-in pages shown in the interface are drawings: they never collect or transmit anything a person types."""
import hashlib
import random
import threading
import time
import uuid

from . import siem

DOMAIN = "co11ege-support.com"  # a look-alike of college.edu: the digits 1 1 stand in for the letters l l
REAL = "college.edu"

# what each defence is, in words a manager can act on
DEFENCES = {
    "gateway": {"label": "Mail gateway with SPF, DKIM and DMARC", "text": "Mail that pretends to come from your domain, or from a domain registered last week, is held back before anyone sees it."},
    "awareness": {"label": "Training and a Report button", "text": "People look at the sender and the address before they click, and report a strange message in one tap so the rest can be warned."},
    "mfa": {"label": "A second step at sign-in (code or phone approval)", "text": "A stolen password alone is not enough. It does not help against a page that relays the code in real time."},
    "passkeys": {"label": "Passkeys (phishing-resistant sign-in)", "text": "A passkey only works on the real site. On a look-alike address the browser simply has nothing to offer, so there is nothing to capture or relay."},
    "consent": {"label": "Administrator approval for new apps", "text": "No app can be given access to mail and files by one person clicking Allow. An administrator reviews it first."},
    "callback": {"label": "Call back to confirm bank-detail changes", "text": "A payment change is only made after phoning the supplier on a number you already had, never one from the message."},
}

KITS = {
    "harvest": {
        "name": "Credential capture page", "channel": "E-mail", "year": "the most common attack",
        "summary": "A message says your password is about to expire. The link opens a copy of the college sign-in page on a look-alike address. Whatever is typed goes to the attacker, and the person is then sent on to the real site so that nothing seems wrong.",
        "how": ["Register a domain that looks like yours (co11ege-support.com) and get a free certificate for it. That is why the padlock shows.",
                "Copy your real sign-in page, so it is identical, and point its form at a server the attacker controls.",
                "Send a message that creates urgency: a password about to expire, a parcel, a payslip.",
                "Record each username and password as it is typed, then send the person on to the real site.",
                "Try the password on your real services, and on other sites the person may have reused it on."],
        "lure": {"kind": "email", "from": "IT Service Desk <helpdesk@co11ege-support.com>", "subject": "Action required: your password expires in 24 hours",
                 "body": ["Dear user,", "Your college password will expire in 24 hours. To keep access to your e-mail and the student portal, confirm your account now.", "Keep my password", "If you do nothing, your account will be locked."], "cta": "Keep my password",
                 "link": f"https://login.{DOMAIN}/signin",
                 "flags": [["From", "The sender domain is co11ege-support.com: the digits 11 stand in for the letters ll, and it is not college.edu."], ["Subject", "A deadline and a threat. Real IT teams rarely lock you out of your account over e-mail."],
                           ["Greeting", "\"Dear user\": a real message from your own IT team uses your name."], ["Link", "The button goes to a different address from the college's. Hover over a link to read where it really goes."]]},
        "page": {"url": f"https://login.{DOMAIN}/signin", "title": "College sign-in", "fields": ["Username", "Password"], "button": "Sign in",
                 "flags": ["The padlock is there. A padlock only means the connection is private, not that the site is yours.", f"The address ends {DOMAIN}, not {REAL}.", "You arrived from a message, not from your own bookmark."]},
        "captured": [["Username", "student.demo"], ["Password", "(a demonstration value, never a real one)"], ["From", "the person's own address and browser"], ["Time", "at once, and copied to the attacker's list"]],
        "why": "The page is a pixel-for-pixel copy, the connection is encrypted, and the message arrives at the moment people are busy. The person has no reason to doubt it until it is too late.",
        "signs": ["A message from a domain registered days ago that fails SPF.", "Several people open the same unknown link within minutes.", "Passwords typed into a site that is not yours, seen in proxy or browser-protection logs.", "A sign-in from a new country soon after a click."],
        "defences": ["gateway", "awareness", "mfa", "passkeys"],
        "techniques": [("T1566.002", "Phishing: spearphishing link"), ("T1078", "Valid accounts")],
        "detects": ["spoofed_mail", "cred_harvest", "phish_login", "exfil_chain"],
        "click": 0.35, "submit": 0.65, "gateway": 0.65, "style": "password",
    },
    "relay": {
        "name": "MFA relay (adversary in the middle)", "channel": "E-mail", "year": "rising fast",
        "summary": "The fake page does not just copy the sign-in page: it sits between the person and the real site, passing everything along. The person types their password and their one-time code, the real site accepts them, and the attacker keeps the signed-in session.",
        "how": ["Set up a relay server on a look-alike domain that forwards every request to your real sign-in page and every answer back.",
                "The person types their password. The relay passes it on, and the real site asks for the second step.",
                "The person types the code from their phone. The relay passes that on too, in time.",
                "The real site signs the relay in and hands it a session cookie. The attacker keeps the cookie.",
                "With the cookie the attacker is signed in as the person, with no password or code needed, and can set up a hidden forwarding rule."],
        "lure": {"kind": "email", "from": "Microsoft Teams <no-reply@co11ege-support.com>", "subject": "You have a new voice message (0:42)",
                 "body": ["A voice message from Dean's office is waiting for you.", "Listen to message", "This link is private. Sign in with your college account to play it."], "cta": "Listen to message",
                 "link": f"https://secure.{DOMAIN}/play",
                 "flags": [["From", "A well-known product name, but the domain is not Microsoft's and not yours."], ["Subject", "Curiosity: a message that sounds like it matters."], ["Link", "Signing in to listen to a voice message is not how it works."]]},
        "page": {"url": f"https://secure.{DOMAIN}/play", "title": "College sign-in", "fields": ["Username", "Password", "One-time code"], "button": "Verify",
                 "flags": ["Everything works, including the second step, because the real site is behind it.", f"Only the address is wrong: {DOMAIN}.", "Asking for the code straight after the password is normal, which is why people do not notice."]},
        "captured": [["Username", "student.demo"], ["Password", "(a demonstration value)"], ["One-time code", "passed on within seconds, so it still works"], ["Session cookie", "aeg_session=demo-not-a-real-token"]],
        "why": "It defeats the usual second step, because the code is used at once, by the relay, on the real site. Only a sign-in method tied to the real address (a passkey) cannot be relayed.",
        "signs": ["A sign-in that succeeds from a new network right after the person clicked a link.", "The same session used from two networks within minutes.", "A new mailbox rule that forwards everything to an outside address."],
        "defences": ["gateway", "awareness", "passkeys"],
        "techniques": [("T1557", "Adversary-in-the-middle"), ("T1539", "Steal web session cookie"), ("T1111", "Multi-factor authentication interception"), ("T1566.002", "Phishing: spearphishing link")],
        "detects": ["spoofed_mail", "cred_harvest", "phish_login", "session_hijack", "mailbox_rule", "exfil_chain"],
        "click": 0.35, "submit": 0.65, "gateway": 0.65, "style": "relay",
    },
    "oauth": {
        "name": "Malicious app consent", "channel": "E-mail", "year": "growing",
        "summary": "There is no fake page and no password. The person is shown the real sign-in, then a request: \"Document Viewer would like to read your mail and files. Allow?\" One click gives an attacker's app a standing key to the account.",
        "how": ["Register an app with a harmless name and ask for broad permissions: read mail, read all files, stay signed in.",
                "Send a link that starts the real sign-in and then the consent screen for that app.",
                "The person signs in normally and clicks Allow, thinking it is a document viewer.",
                "The app gets a token. It keeps working after a password change and ignores the second step.",
                "The attacker reads mail and files through the app's own access, quietly."],
        "lure": {"kind": "email", "from": "Shared Documents <share@docs-college-portal.com>", "subject": "Fee structure 2026.pdf shared with you",
                 "body": ["A document was shared with you.", "Open document", "You will be asked to sign in and allow access."], "cta": "Open document",
                 "link": "https://login.microsoftonline.example/consent?app=Document+Viewer",
                 "flags": [["From", "A sharing-service look-alike on a domain that is not yours."], ["Link", "It goes through the genuine sign-in, which is why it feels safe."], ["Consent screen", "A viewer has no need to read all your mail and files."]]},
        "page": {"url": "https://login.microsoftonline.example/consent", "title": "Document Viewer wants to access your account", "fields": [], "button": "Allow",
                 "flags": ["The page is the real one. Only the app asking for access is the attacker's.", "Permissions requested: read all mail, read all files, stay signed in.", "The publisher is shown as unverified."]},
        "captured": [["Access", "read your mail and all your files"], ["Lasts", "until someone removes the app, even after a password change"], ["Second step", "never asked again"]],
        "why": "The sign-in is genuine and the second step passes, so there is nothing to spot on the page. The harm is in what the person approves.",
        "signs": ["A new app given access to mail and files by an ordinary user.", "An app from an unverified publisher asking for broad permissions.", "Mail being read by something that is not a person."],
        "defences": ["awareness", "consent"],
        "techniques": [("T1528", "Steal application access token"), ("T1566.002", "Phishing: spearphishing link"), ("T1114", "Email collection")],
        "detects": ["spoofed_mail", "risky_oauth"],
        "click": 0.25, "submit": 0.6, "gateway": 0.65, "style": "consent",
    },
    "qr": {
        "name": "QR-code phishing (quishing)", "channel": "E-mail, poster or PDF", "year": "since 2022",
        "summary": "The lure carries a QR code instead of a link. Mail filters read links, not pictures, and the person scans it with their own phone, outside the college's protections, which opens the capture page.",
        "how": ["Make a QR code that points at the capture page and put it in an image, a PDF or even a printed poster.",
                "The message says to scan to \"re-enrol your device\" or \"view the timetable\".",
                "The person scans it with a personal phone that the college does not manage.",
                "The phone opens the fake sign-in page, where a small screen hides the address bar.",
                "The password is captured and used from somewhere else."],
        "lure": {"kind": "email", "from": "Student Services <services@co11ege-support.com>", "subject": "Scan to confirm your timetable and re-enrol your device",
                 "body": ["Scan the code below with your phone to confirm your timetable for the new term.", "[ QR code ]", "Deadline: today, 5 pm."],
                 "link": f"https://m.{DOMAIN}/enrol",
                 "flags": [["Image", "The link is hidden inside a picture, so a link scanner has nothing to read."], ["Device", "It asks you to leave your managed laptop for your own phone."], ["Deadline", "Pressure to act before thinking."]]},
        "page": {"url": f"https://m.{DOMAIN}/enrol", "title": "College sign-in", "fields": ["Username", "Password"], "button": "Sign in",
                 "flags": ["On a phone the address bar is short and often hidden.", f"The address ends {DOMAIN}.", "It opened from a picture, not from a link you could hover over."]},
        "captured": [["Username", "student.demo"], ["Password", "(a demonstration value)"], ["Device", "a personal phone, outside the college's protections"]],
        "why": "It slips past the tools that look at links, and it moves the attack to a device nobody is watching.",
        "signs": ["Mail with a large image and almost no text from a new domain.", "Sign-ins from a mobile network soon after the message arrived.", "Several people reporting the same picture."],
        "defences": ["gateway", "awareness", "mfa", "passkeys"],
        "techniques": [("T1566.002", "Phishing: spearphishing link"), ("T1078", "Valid accounts")],
        "detects": ["spoofed_mail", "cred_harvest", "phish_login", "exfil_chain"],
        "click": 0.4, "submit": 0.6, "gateway": 0.1, "style": "password",
    },
    "smishing": {
        "name": "Text-message phishing (smishing)", "channel": "SMS", "year": "constant",
        "summary": "A text says a parcel is held, a fee is unpaid or the bank has frozen a card. It reaches people on their own phones, past every mail filter, and links to the same kind of capture page.",
        "how": ["Buy a list of phone numbers, or pick the numbers of staff from public pages.",
                "Send a short text from a spoofed sender name with a shortened link.",
                "The person taps the link on their phone and lands on the capture page.",
                "They type their college or bank password, and perhaps the code they were sent.",
                "The attacker uses what was typed, straight away."],
        "lure": {"kind": "sms", "from": "COLLEGE-INFO", "subject": "",
                 "body": [f"Your exam fee is unpaid and your hall ticket is on hold. Pay now: bit.ly/3x-fee-college"],
                 "link": f"https://pay.{DOMAIN}/fee",
                 "flags": [["Sender", "A name can be set to anything. It may even appear in the same thread as the college's real texts."], ["Link", "A shortened link hides the real address."], ["Pressure", "Hall ticket on hold: a consequence designed to make you hurry."]]},
        "page": {"url": f"https://pay.{DOMAIN}/fee", "title": "Pay exam fee", "fields": ["Username", "Password"], "button": "Pay now",
                 "flags": ["It asks you to sign in to pay, which the real portal does not.", f"The address ends {DOMAIN}.", "It opened from a text, on a phone."]},
        "captured": [["Username", "student.demo"], ["Password", "(a demonstration value)"], ["Phone", "a personal phone"]],
        "why": "A text feels personal and urgent, nothing in the mail system can see it, and the small screen hides the address.",
        "signs": ["Staff reporting a text they were not expecting.", "Sign-ins soon after, from a new country.", "A cluster of people entering the same unknown site."],
        "defences": ["awareness", "mfa", "passkeys"],
        "techniques": [("T1660", "Phishing (mobile)"), ("T1078", "Valid accounts")],
        "detects": ["cred_harvest", "phish_login", "exfil_chain"],
        "click": 0.3, "submit": 0.6, "gateway": 0.0, "style": "password",
    },
    "bec": {
        "name": "Invoice fraud (business e-mail compromise)", "channel": "E-mail", "year": "the costliest kind",
        "summary": "No link and no attachment: a plain message that looks like it is from the Principal or a regular supplier, asking finance to pay an invoice or change a bank account. Filters find little to catch, and people do exactly what was asked.",
        "how": ["Study the organisation: who approves payments, who the suppliers are and how they write.",
                "Register a domain one letter off, or set a display name so the message looks like it comes from the Principal.",
                "Send a short, calm request: new bank details, an urgent payment, please keep it confidential.",
                "Finance changes the details and pays, because it looks routine.",
                "The money moves on within hours and is hard to get back."],
        "lure": {"kind": "email", "from": "Dr. R. Menon (Principal) <principal@co11ege-support.com>", "subject": "Urgent: supplier payment today",
                 "body": ["Please change the bank details for the lab-equipment supplier to the account below and pay this week's invoice today.", "I am in a meeting and cannot take calls. Please keep this between us.", "Sent from my phone"],
                 "link": "",
                 "flags": [["From", "The display name is the Principal's, but the address is not the college's."], ["Request", "A change of bank details by e-mail, with a rush."], ["Secrecy", "\"Cannot take calls\" and \"keep this between us\" are the attacker closing the doors that would expose them."]]},
        "page": {"url": "", "title": "", "fields": [], "button": "", "flags": []},
        "captured": [["Money", "the payment goes to an account the attacker controls"], ["Detail", "the real supplier is paid late and calls to ask where it is"]],
        "why": "It uses trust and routine, not technology. There is nothing to click, so it passes filters and training that only teaches people to spot bad links.",
        "signs": ["An inbound message from a look-alike of an executive's address.", "A supplier's bank details changed shortly after an e-mail.", "A payment to an account that has never been paid before."],
        "defences": ["gateway", "awareness", "callback"],
        "techniques": [("T1656", "Impersonation"), ("T1566", "Phishing")],
        "detects": ["spoofed_mail"],
        "click": 0.2, "submit": 1.0, "gateway": 0.65, "style": "bec",
    },
}


class PhishingError(ValueError):
    pass


def catalogue() -> dict:
    kits = []
    for kid, k in KITS.items():
        kits.append({"id": kid, **{f: k[f] for f in ("name", "channel", "year", "summary", "how", "lure", "page", "captured", "why", "signs", "defences", "style")},
                     "techniques": [{"id": i, "name": n} for i, n in k["techniques"]],
                     "detects": [{"id": r, "title": siem.RULES[r]["title"]} for r in k["detects"]]})
    return {"kits": kits, "defences": DEFENCES, "staff": list(siem.STAFF), "domain": DOMAIN, "real": REAL}


def _draws(kit: str, who: str) -> tuple:
    """Three fixed 'luck' numbers per person and kit. They do not depend on the defences, so switching a defence on can only make an outcome better, never random."""
    r = random.Random(int(hashlib.sha256(f"{kit}|{who}".encode()).hexdigest()[:12], 16))
    return r.random(), r.random(), r.random(), r.random()


def plan(kit_id: str, audience: list, on: list) -> dict:
    kit = KITS.get(kit_id)
    if not kit:
        raise PhishingError("Unknown kind of phishing.")
    people = [p for p in dict.fromkeys(audience) if p in siem.STAFF]
    if not people:
        raise PhishingError("Choose at least one person to send it to.")
    d = {x for x in on if x in kit["defences"]}
    style = kit["style"]
    click_p = kit["click"] * (0.5 if "awareness" in d else 1.0)
    block_p = kit["gateway"] if "gateway" in d else 0.0
    rows, funnel = [], dict(sent=len(people), delivered=0, clicked=0, submitted=0, reported=0, taken=0, blocked=0)
    stopped: list = []
    for who in people:
        u0, u1, u2, u3 = _draws(kit_id, who)
        row = {"who": who, "outcome": "ignored", "detail": "Did not click.", "events": []}
        if u0 < block_p:
            funnel["blocked"] += 1
            row.update(outcome="blocked", detail="Held back by the mail gateway.")
        else:
            funnel["delivered"] += 1
            if u1 < click_p:
                funnel["clicked"] += 1
                row["events"].append("click")
                reported = "awareness" in d and u3 < 0.5
                if reported:
                    funnel["reported"] += 1
                    row.update(outcome="reported", detail="Clicked, then reported it. The rest of the college can be warned.")
                    row["events"].append("report")
                elif u2 < kit["submit"]:
                    funnel["submitted"] += 1
                    row["events"].append("submit")
                    if style == "bec":
                        if "callback" in d:
                            row.update(outcome="stopped", detail="Phoned the supplier on the number on file, and the fraud was caught.")
                            stopped.append("callback")
                        else:
                            funnel["taken"] += 1
                            row.update(outcome="taken", detail="Changed the bank details and paid. The money has left.")
                            row["events"].append("takeover")
                    elif style == "consent":
                        if "consent" in d:
                            row.update(outcome="stopped", detail="The request went to an administrator, who refused the app.")
                            stopped.append("consent")
                        else:
                            funnel["taken"] += 1
                            row.update(outcome="taken", detail="Clicked Allow. The attacker's app can read mail and files.")
                            row["events"].append("takeover")
                    elif style == "relay":
                        if "passkeys" in d:
                            row.update(outcome="stopped", detail="The passkey would not work on the look-alike address, so nothing was captured.")
                            stopped.append("passkeys")
                        else:
                            funnel["taken"] += 1
                            row.update(outcome="taken", detail="Typed the password and the code. The attacker kept the signed-in session.")
                            row["events"].append("takeover")
                    else:
                        if "passkeys" in d:
                            row.update(outcome="stopped", detail="The passkey would not work on the look-alike address, so nothing was captured.")
                            stopped.append("passkeys")
                        elif "mfa" in d:
                            row.update(outcome="entered", detail="Typed their password, but the attacker was stopped by the second step.")
                            stopped.append("mfa")
                            row["events"].append("mfa_denied")
                        else:
                            funnel["taken"] += 1
                            row.update(outcome="taken", detail="Typed their password. The attacker signed in as them.")
                            row["events"].append("takeover")
                else:
                    row.update(outcome="clicked", detail="Clicked, but did not go on.")
        rows.append(row)
    return {"kit": kit_id, "name": kit["name"], "audience": people, "defences": sorted(d), "funnel": funnel, "people": [{k: v for k, v in r.items() if k != "events"} for r in rows],
            "stopped_by": sorted(set(stopped)), "style": style, "_rows": rows}


def _script(p: dict) -> list:
    """The events of the campaign, in time order: (seconds, stage, tactic, technique, [event tuples])."""
    kit = KITS[p["kit"]]
    rows, style = p["_rows"], p["style"]
    ext = siem._ext_ip()
    cc = siem.rng.choice(["NG", "RO", "RU", "VN"])
    dom = DOMAIN
    delivered = [r for r in rows if r["outcome"] != "blocked"]
    out = []

    def ev(src, kind, sev, who, ip, msg, data=None):
        return (src, kind, sev, who, ip, msg, data or {})

    mails = [ev("mail", "mail.inbound", 1, f"{r['who']}@{REAL}", None, f"mail from {dom} (SPF fail)", {"from_domain": dom, "spf": "fail", "lookalike": True}) for r in delivered[:6]]
    if mails:
        out.append((0.0, "The message is delivered", "Initial Access", "T1566", mails))
    if style == "bec":
        for r in rows:
            if "takeover" in r["events"]:
                out.append((4.0, "Finance changes the supplier's bank details", "Impact", "T1656", [ev("payments", "payment.bank_change", 3, r["who"], siem.STAFF[r["who"]][0], f"{r['who']} changed supplier bank details after an e-mail request", {"by_email": True})]))
        return out
    clicked = [r for r in rows if "click" in r["events"]]
    if clicked:
        out.append((3.0, "People open the link", "Initial Access", "T1566.002", [ev("mail", "mail.click", 2, r["who"], siem.STAFF[r["who"]][0], f"{r['who']} clicked https://login.{dom}/signin  flagged as phishing", {"flagged": True, "url": f"https://login.{dom}/signin", "p_phish": 0.97}) for r in clicked]))
    reported = [r for r in rows if "report" in r["events"]]
    if reported:
        out.append((5.0, "People report it", "Defence", "", [ev("mail", "mail.report", 0, r["who"], siem.STAFF[r["who"]][0], f"{r['who']} reported the message as phishing", {}) for r in reported]))
    if style in ("password", "relay"):
        sub = [r for r in rows if "submit" in r["events"]]
        if sub:
            out.append((7.0, "Credentials are typed into the look-alike page", "Credential Access", "T1566.002",
                        [ev("web", "web.credential_post", 3, r["who"], siem.STAFF[r["who"]][0], f"{r['who']} submitted a password to https://login.{dom}/signin", {"domain": dom, "fields": ["username", "password"], "domain_age_days": 2, "lookalike_of": REAL}) for r in sub]))
    if style == "consent":
        grants = [r for r in rows if "takeover" in r["events"]]
        if grants:
            out.append((8.0, "The app is given access", "Credential Access", "T1528", [ev("cloud", "cloud.oauth_grant", 3, r["who"], siem.STAFF[r["who"]][0], f"{r['who']} granted 'Document Viewer' access to mail and files", {"app": "Document Viewer", "scopes": ["Mail.Read", "Files.Read.All", "offline_access"], "publisher_verified": False}) for r in grants]))
    else:
        denied = [r for r in rows if "mfa_denied" in r["events"]]
        if denied:
            out.append((9.0, "The second step stops the attacker", "Credential Access", "T1078", [ev("auth", "auth.mfa_denied", 2, r["who"], ext, f"sign-in for {r['who']} from {ext} stopped at the second step", {"country": cc}) for r in denied]))
        taken = [r for r in rows if "takeover" in r["events"]]
        if taken:
            out.append((10.0, "The attacker signs in as the person", "Initial Access", "T1078", [ev("auth", "auth.success", 3, r["who"], ext, f"login ok {r['who']} (new device)", {"country": cc, "new_device": True}) for r in taken]))
            if style == "relay":
                out.append((12.0, "The stolen session is used from another network", "Credential Access", "T1539", [ev("auth", "auth.token_reuse", 3, r["who"], ext, f"session of {r['who']} used from {ext} ({cc}) minutes after {siem.STAFF[r['who']][0]}", {"country": cc, "orig_country": siem.HOME_COUNTRY}) for r in taken]))
                out.append((14.0, "A hidden forwarding rule is set up", "Collection", "T1114.003", [ev("mail", "mail.rule_created", 3, taken[0]["who"], ext, f"{taken[0]['who']}: rule 'forward all' to an outside address", {"external": True, "rule": "forward all"})]))
            out.append((16.0, "Student records are copied out", "Exfiltration", "T1530", [ev("cloud", "cloud.download", 3, taken[0]["who"], ext, f"{taken[0]['who']} downloaded student-records.zip 1840 MB", {"mb": 1840, "object": "student-records.zip"})]))
    return out


def public(p: dict) -> dict:
    return {k: v for k, v in p.items() if not k.startswith("_")}


def timeline(p: dict) -> list:
    return [{"t": t, "stage": s, "tactic": tac, "technique": tech, "events": len(e)} for t, s, tac, tech, e in p["_script"]]


CAMPAIGNS: dict[str, dict] = {}


def run(p: dict, who: str = "") -> str:
    cid = uuid.uuid4().hex[:10]
    script = p["_script"]
    state = {"id": cid, "kit": p["kit"], "name": p["name"], "state": "running", "done": 0, "total": len(script), "current": "", "started": time.time(), "by": who}
    CAMPAIGNS[cid] = state
    for old in sorted(CAMPAIGNS, key=lambda k: CAMPAIGNS[k]["started"])[:-20]:
        CAMPAIGNS.pop(old, None)

    def go():
        t0 = time.time()
        try:
            for t, stage, _tac, _tech, events in script:
                wait = t - (time.time() - t0)
                if wait > 0:
                    time.sleep(wait)
                state["current"] = stage
                for src, kind, sev, actor, ip, msg, data in events:
                    siem.emit_on(None, src, kind, sev, actor, ip, msg, data)
                state["done"] += 1
            state["state"] = "finished"
        except Exception as e:  # keep the simulator alive
            state["state"] = f"stopped: {type(e).__name__}"
        state["current"] = ""

    threading.Thread(target=go, daemon=True, name=f"scn-phish-{cid}").start()
    return cid


def build(kit_id: str, audience: list, on: list) -> dict:
    p = plan(kit_id, audience, on)
    p["_script"] = _script(p)
    p["steps"] = timeline(p)
    p["events"] = sum(len(s[4]) for s in p["_script"])
    p["seconds"] = p["_script"][-1][0] if p["_script"] else 0
    return p
