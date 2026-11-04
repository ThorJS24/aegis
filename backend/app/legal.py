"""Legal advisor: scenario-driven guidance for Indian cyber incidents and privacy duties.

Rule-based decision support, not a lawyer. Every statutory statement carries a source and, where it depends on
commencement dates, scope or my reading of a notification, a `verify` flag. Review content with qualified counsel.
"""
from datetime import date, datetime, timezone

from . import kb

_CONTENT = kb._legal_content()

DISCLAIMER = ("Decision support based on a summary of Indian law and the CERT-In Directions. It is not legal advice and does not create a "
              "lawyer-client relationship. Items marked Verify depend on commencement dates or scope. Confirm with qualified counsel before acting.")

DPDP_R7_COMMENCEMENT = date.fromisoformat(kb.LEGAL_META["dpdp_r7_commencement"])

def clock_rules(today: date | None = None) -> list[dict]:
    """The deadlines the app counts down, each with its legal basis and whether it is in force today. A clock that is not in force yet is
    a readiness drill, not a legal deadline, and the screens say so."""
    today = today or date.today()
    out = []
    for c in kb.LEGAL_CLOCKS:
        start = date.fromisoformat(c["in_force_from"])
        out.append({**c, "status": "in_force" if today >= start else "not_yet", "days_until": max(0, (start - today).days)})
    return out


SCENARIOS = {
    "data_breach": {"title": "Personal data breach", "summary": "Personal data was exposed, stolen, lost or accessed without authority.", "facts": ["personal_data", "children", "health", "cards", "financial_loss", "ongoing"]},
    "ransomware": {"title": "Ransomware or destructive malware", "summary": "Systems or data are encrypted or destroyed, possibly with a ransom demand.", "facts": ["personal_data", "ongoing", "financial_loss"]},
    "account_takeover": {"title": "Account takeover / credential compromise", "summary": "An attacker is using a valid account (brute force, stolen or phished credentials).", "facts": ["personal_data", "ongoing", "financial_loss"]},
    "phishing_fraud": {"title": "Phishing or payment fraud", "summary": "Staff or customers were deceived by phishing, spoofed e-mail or fraudulent payment requests.", "facts": ["personal_data", "financial_loss", "ongoing"]},
    "ddos": {"title": "DDoS / service disruption", "summary": "Public services are flooded or unavailable because of an attack.", "facts": ["ongoing", "financial_loss"]},
    "insider": {"title": "Insider misuse or data theft", "summary": "An employee, student or contractor misused access or took data.", "facts": ["personal_data", "children", "health", "financial_loss"]},
    "vendor_breach": {"title": "Breach at a vendor or cloud provider", "summary": "A processor, SaaS or cloud provider holding your data was breached.", "facts": ["personal_data", "children", "health", "cards"]},
    "iot_compromise": {"title": "Compromised IoT devices", "summary": "Cameras, sensors or access-control devices were taken over or spoofed.", "facts": ["personal_data", "ongoing"]},
    "card_data": {"title": "Payment card data exposure", "summary": "Card numbers or payment credentials may have been exposed.", "facts": ["cards", "personal_data", "financial_loss", "ongoing"]},
    "rights_request": {"title": "Data principal request", "summary": "A person asks to access, correct or erase their personal data, or complains.", "facts": ["children"]},
    "children_data": {"title": "Processing children's data", "summary": "Planning or reviewing processing of data of people under 18.", "facts": ["children"]},
}

FACT_LABELS = {
    "personal_data": "Personal data of individuals is involved", "children": "Data of children (under 18) is involved",
    "health": "Health records are involved", "cards": "Payment card data is involved", "financial_loss": "Money was lost or diverted",
    "ongoing": "The attack is still in progress", "vendor": "A vendor or processor was involved",
}

RULE_TO_SCENARIO = {
    "bruteforce": "account_takeover", "cred_compromise": "account_takeover", "impossible_travel": "account_takeover", "phish_login": "phishing_fraud",
    "exfil_chain": "data_breach", "bulk_download": "data_breach", "public_bucket": "data_breach", "web_attack": "data_breach", "ddos": "ddos", "ml_dos": "ddos",
    "port_scan": "account_takeover", "ml_probe": "account_takeover", "ml_r2l": "account_takeover", "ml_u2r": "insider", "iot_spoof": "iot_compromise",
    "iot_firmware": "iot_compromise", "priv_escalation": "insider", "card_testing": "card_data", "spoofed_mail": "phishing_fraud",
}

CERTIN_SCENARIOS = {"data_breach", "ransomware", "account_takeover", "phishing_fraud", "ddos", "insider", "vendor_breach", "iot_compromise", "card_data"}


def _o(id, who, action, due, kind, law, ref, detail, verify=False, draft=None, note=""):
    return dict(id=id, who=who, action=action, due_hours=due, kind=kind, law=law, ref=ref, detail=detail, verify=verify, draft=draft, note=note)


def _obligations(sc: str, f: dict) -> list:
    pd = f.get("personal_data") or sc in ("data_breach",)
    out = []
    out.append(_o("evidence", "Internal", "Preserve evidence before changing anything", 1, "recommended", "Bharatiya Sakshya Adhiniyam, 2023", "Sec. 63",
                  "Snapshot logs, images and mail headers; record who handled what and when. Electronic records are admissible with a certificate under Sec. 63 (replaced Sec. 65B of the Evidence Act).", True))
    out.append(_o("logs", "Internal", "Retain ICT logs for at least 180 days, in India", None, "mandatory", "CERT-In Directions, 28 Apr 2022", "Direction (iv)",
                  "Keep system logs available for investigation, stored within Indian jurisdiction, with clocks synchronised to NIC/NPL NTP.", False))
    if sc in CERTIN_SCENARIOS:
        out.append(_o("certin", "CERT-In", "Report the incident to CERT-In", 6, "mandatory", "CERT-In Directions, 28 Apr 2022", "Direction (ii); IT Act Sec. 70B(6)",
                      "Report within 6 hours of noticing or being informed. E-mail incident@cert-in.org.in (phone 1800-11-4949); include time of occurrence and detection, affected systems and IPs, what happened and actions taken. Failure to comply is punishable under Sec. 70B(7).",
                      True, draft="certin"))
    if pd and sc != "rights_request":
        started = date.today() >= DPDP_R7_COMMENCEMENT
        note = "" if started else f"Per the DPDP Rules 2025 phasing, the breach-intimation provisions are reported to commence about {DPDP_R7_COMMENCEMENT:%d %b %Y}. Until then this is best practice and may be required by your contracts, but is not yet enforceable under the DPDP Act."
        out.append(_o("board", "Data Protection Board of India", "Intimate the Board of the personal data breach", 0, "mandatory" if started else "recommended", "DPDP Act, 2023; DPDP Rules, 2025", "Sec. 8(6); Rule 7",
                      "Inform the Board without delay, then give the detailed report within 72 hours: nature, extent, timing and location of the breach, likely impact, findings on the cause, remedial steps and what individuals were told.", True, draft="board", note=note))
        out.append(_o("board72", "Data Protection Board of India", "Submit the detailed breach report", 72, "mandatory" if started else "recommended", "DPDP Rules, 2025", "Rule 7(2)",
                      "Within 72 hours of becoming aware (the Board may allow longer on written request).", True, draft="board", note=note))
        out.append(_o("individuals", "Affected individuals", "Tell each affected person", 0, "mandatory" if started else "recommended", "DPDP Act, 2023; DPDP Rules, 2025", "Sec. 8(6); Rule 7(1)",
                      "Plain-language notice: what happened and when, what data, likely consequences, what you have done, what they can do to protect themselves, and a contact point.", True, draft="individuals", note=note))
        if not started:
            out.append(_o("spdi", "Internal", "Check liability under Sec. 43A and the SPDI Rules (still in force)", None, "recommended", "IT Act, 2000; IT (SPDI) Rules, 2011", "Sec. 43A; Rule 8",
                          "A body corporate that is negligent in protecting sensitive personal data and causes wrongful loss may owe compensation. Implementing a recognised standard such as ISO/IEC 27001 is a defence of reasonable security. Sec. 43A is to be omitted when the DPDP Act's repeal provision commences.", True))
    if f.get("children") and sc in ("data_breach", "insider", "vendor_breach", "children_data", "rights_request"):
        out.append(_o("children", "Parents / guardians", "Notify parents or guardians, not only the child", 0 if sc != "children_data" else None, "mandatory" if sc != "children_data" else "recommended", "DPDP Act, 2023", "Sec. 9",
                      "For anyone under 18 consent and communication run through a parent or lawful guardian. No tracking, behavioural monitoring or targeted advertising directed at children (check the Rules' exemptions for educational institutions).", True))
    if f.get("health"):
        out.append(_o("health", "Patients / health regulator", "Follow health-data rules and notify patients", 0, "recommended", "ABDM Health Data Management Policy", "Policy (if ABDM-linked)",
                      "If the facility is ABDM-linked, its policy applies on top of the DPDP Act. Inform the treating clinicians and patients. The US HIPAA Rule is only a benchmark in India.", True))
    if f.get("cards") or sc == "card_data":
        out.append(_o("acquirer", "Payment gateway / acquirer / card networks", "Tell your payment gateway or acquirer immediately", 0, "mandatory", "PCI DSS v4.0.1; merchant agreement", "Incident response requirement",
                      "Your contract and card-network rules normally require immediate notice and a PCI forensic investigation. Do not store or e-mail full card numbers or CVVs in the response.", True))
        out.append(_o("rbi", "Bank", "Ask the bank to block affected cards and review settlements", 4, "recommended", "RBI card-on-file tokenisation guidance", "Circulars 2021-22",
                      "Merchants must not store card numbers. Confirm that no PAN or CVV was retained and rotate gateway API keys.", True))
    if f.get("financial_loss") or sc in ("phishing_fraud", "card_data", "account_takeover"):
        out.append(_o("cyber", "Police / National Cyber Crime Portal", "File a complaint at cybercrime.gov.in and call 1930 for financial fraud", 2, "recommended", "IT Act, 2000; Bharatiya Nyaya Sanhita, 2023", "IT Act Sec. 66, 66C, 66D; BNS Sec. 318, 319",
                      "Report quickly: the 1930 helpline and the portal can ask banks to freeze fraudulent transfers, which works best within hours. A written complaint also supports insurance and recovery.", True, draft="police"))
        out.append(_o("bank", "Your bank", "Ask the bank to freeze or recall transfers", 2, "recommended", "RBI guidance on unauthorised electronic transactions", "Customer-protection circulars",
                      "Give the bank transaction references. Early reporting limits loss.", True))
    if sc == "ransomware":
        out.append(_o("law", "Police / cyber cell", "Report to law enforcement", 24, "recommended", "IT Act, 2000", "Sec. 66, 66F (as applicable)",
                      "Do this alongside CERT-In. Take disk and memory images before restoring so evidence survives.", True))
        out.append(_o("restore", "Internal", "Restore from clean offline backups; do not reconnect until verified", None, "recommended", "ISO/IEC 27001", "A.8.13", "Rebuild from known-good images, rotate all credentials and keys, and monitor closely for re-entry."))
    if sc == "ddos":
        out.append(_o("isp", "ISP / CDN provider", "Ask your ISP or CDN to filter upstream", 1, "recommended", "Service contract", "-", "Enable scrubbing and rate limits; keep traffic captures as evidence."))
    if sc == "insider":
        out.append(_o("hr", "HR / counsel", "Start a documented disciplinary and legal process", 24, "recommended", "IT Act, 2000", "Sec. 43, 66, 72A",
                      "Suspend access first, then follow your policy. Disclosing personal information in breach of a lawful contract is an offence under Sec. 72A. Consider a police complaint and civil remedies.", True))
        out.append(_o("access", "Internal", "Revoke access and review what the person touched", 1, "recommended", "ISO/IEC 27001", "A.5.18", "Disable accounts, collect devices, and review audit logs for scope."))
    if sc == "vendor_breach":
        out.append(_o("vendor", "Vendor", "Demand a written incident report and containment steps", 24, "recommended", "DPDP Act, 2023", "Sec. 8(1), 8(2)",
                      "You remain responsible for data your processor handles. Use the contract's breach clauses: scope, timeline, root cause, affected records.", True))
    if sc in ("account_takeover", "phishing_fraud"):
        out.append(_o("reset", "Internal", "Disable the account, revoke sessions and reset credentials with MFA", 1, "recommended", "ISO/IEC 27001", "A.8.5", "Check mail rules, forwarding and OAuth grants the attacker may have created."))
    if sc == "iot_compromise":
        out.append(_o("iot", "Internal", "Quarantine the devices and re-flash with signed firmware", 4, "recommended", "ISO/IEC 27001", "A.8.8", "Revoke device secrets and review the IoT VLAN. Camera footage and location data are personal data."))
    if sc == "rights_request":
        out.append(_o("verify", "Internal", "Verify the requester's identity", 48, "recommended", "DPDP Act, 2023", "Sec. 11-12", "Check identity proportionately before disclosing anything."))
        out.append(_o("respond", "Data principal", "Fulfil or answer the request within the prescribed period", 720, "mandatory", "DPDP Act, 2023; DPDP Rules, 2025", "Sec. 11, 12, 13",
                      "Give a summary of data and who it was shared with, correct or erase when asked unless a law requires retention, and tell the person how to complain. Check the Rules for the exact response period; 30 days is a safe internal target.", True))
        out.append(_o("grievance", "Data principal", "Offer the grievance route; unresolved complaints can go to the Board", None, "mandatory", "DPDP Act, 2023", "Sec. 13", "Publish a contact and respond before the person approaches the Board.", True))
    if sc == "children_data":
        out.append(_o("consent", "Parents / guardians", "Obtain verifiable parental consent before processing", None, "mandatory", "DPDP Act, 2023", "Sec. 9(1)", "Verify that the adult is the lawful guardian using a reliable method.", True))
        out.append(_o("tracking", "Internal", "Switch off tracking, behavioural monitoring and targeted ads for under-18s", None, "mandatory", "DPDP Act, 2023", "Sec. 9(3)", "Educational activity and safety exemptions exist in the Rules for specified institutions. Confirm scope.", True))
    out.append(_o("review", "Management", "Brief management and record decisions", 4, "recommended", "ISO/IEC 27001", "A.5.24-A.5.27", "Keep a decision log. It shows reasonable security and good faith if a regulator asks."))
    return out


EXPOSURE = {k: [tuple(x) for x in v] for k, v in _CONTENT["exposure"].items()}

EVIDENCE = ["Raw logs from firewalls, servers, cloud and authentication (export, do not edit)", "Mail headers and original messages, not screenshots only",
            "Disk and memory images of affected hosts before rebuilding", "Timeline of detection, decisions and who was told when", "The signed audit export from this application"]
AVOID = ["Do not wipe or reinstall systems before evidence is captured.", "Do not negotiate or pay without senior management and counsel.",
         "Do not delete logs to 'clean up': the 180-day rule applies.", "Do not send personal data or card numbers in the incident e-mails.", "Do not delay CERT-In while you investigate; report what you know and update."]


def _draft(kind: str, org: str, sc: dict, when: str, f: dict) -> dict:
    n = {"unknown": "an unknown number of", "under_100": "fewer than 100", "100_10000": "100 to 10,000", "over_10000": "more than 10,000"}[f.get("affected_count", "unknown")]
    if kind == "certin":
        body = (f"To: incident@cert-in.org.in\nSubject: Cyber incident report - {org}\n\nOrganisation: {org}\nReporting contact: [name, designation, phone, e-mail]\n"
                f"Incident type: {sc['title']}\nDate and time of occurrence: [if known]\nDate and time of detection: {when}\nAffected systems / IP addresses / URLs: [list]\n"
                f"Description: [what happened, how it was detected]\nImpact: personal data involved: {'yes' if f.get('personal_data') else 'no / not yet known'}; people affected: {n}\n"
                "Actions taken so far: [containment steps]\nLogs attached: [yes/no]\nWe will send updates as the investigation continues.")
        return {"id": "certin", "title": "CERT-In incident report", "body": body}
    if kind == "board":
        body = (f"To: Data Protection Board of India\nFrom: {org} (Data Fiduciary)\nSubject: Intimation of personal data breach\n\n1. Nature of the breach: {sc['title']} - [describe]\n"
                f"2. Extent: {n} people affected; data categories: [list]\n3. Timing and location: detected {when}; [systems / location]\n4. Likely impact: [harm to individuals]\n"
                "5. Findings on cause and person responsible: [preliminary]\n6. Remedial and mitigation steps: [list]\n7. Intimation to affected people: [date, method]\n8. Contact: [name, phone, e-mail]\n\n"
                "(Detailed report to follow within 72 hours of becoming aware.)")
        return {"id": "board", "title": "Intimation to the Data Protection Board", "body": body}
    if kind == "individuals":
        body = (f"Subject: Important: a security incident affecting your information at {org}\n\nDear [name],\n\nOn {when} we found that {sc['summary'].lower()} "
                "Your [data types] may have been involved.\n\nWhat this could mean for you: [e.g. phishing attempts, misuse of identity details].\nWhat we have done: [containment, reset, reported to authorities].\n"
                "What you can do: change your password, watch for suspicious messages, and contact your bank if you see unfamiliar transactions.\n"
                "We will never ask for your password or OTP.\n\nQuestions: [contact name, phone, e-mail].\n\nSincerely,\n[Name], " + org)
        return {"id": "individuals", "title": "Notice to affected individuals", "body": body}
    body = (f"To: The Station House Officer, Cyber Crime Police Station\nSubject: Complaint under the Information Technology Act, 2000\n\nI, [name, designation], on behalf of {org}, report that {sc['summary'].lower()} "
            f"detected {when}. Financial loss: [amount, accounts, transaction IDs].\nWe request registration of a complaint and have preserved the relevant logs. Portal acknowledgement no.: [cybercrime.gov.in]")
    return {"id": "police", "title": "Police complaint (cybercrime.gov.in summary)", "body": body}


def advise(scenario: str, facts: dict, discovered_at: float | None, org_name: str) -> dict:
    sc = SCENARIOS[scenario]
    facts = {k: v for k, v in facts.items() if k in sc["facts"] or k == "affected_count"}  # only facts that matter for this scenario
    now = datetime.now(timezone.utc).timestamp()
    t0 = discovered_at or now
    when = datetime.fromtimestamp(t0, timezone.utc).strftime("%d %b %Y %H:%M UTC")
    obs = _obligations(scenario, facts)
    rows, draft_kinds = [], []
    for o in obs:
        h = o.pop("due_hours")
        due = t0 + h * 3600 if h is not None else None
        label = "On an ongoing basis" if h is None else "Immediately / without delay" if h == 0 else (f"Within {h} hour" + ("s" if h != 1 else "")) if h < 48 else f"Within {h // 24} days"
        rows.append({**o, "due_at": due, "due_label": label, "asap": h == 0, "overdue": bool(due and h and now > due)})
        if o["draft"] and o["draft"] not in draft_kinds:
            draft_kinds.append(o["draft"])
    rows.sort(key=lambda r: (r["due_at"] is None, r["due_at"] or 0))
    mandatory = [r for r in rows if r["kind"] == "mandatory" and r["due_at"] is not None]
    head = ("Immediate actions: " + "; ".join(f"{r['action']} ({r['due_label'].lower()})" for r in mandatory[:3])) if mandatory else "No fixed statutory deadline applies. Follow the recommended steps."
    exposure = [{"item": a, "ref": b, "penalty": c, "verify": d} for k in [r["id"] for r in rows] for a, b, c, d in EXPOSURE.get(k, [])]
    notify = list(dict.fromkeys(r["who"] for r in rows if r["who"] != "Internal"))
    return {
        "scenario": {"id": scenario, "title": sc["title"], "summary": sc["summary"]}, "discovered_at": t0, "now": now, "headline": head,
        "obligations": rows, "exposure": exposure, "notify": notify, "evidence": EVIDENCE, "avoid": AVOID,
        "drafts": [_draft(k, org_name, sc, when, facts) for k in draft_kinds], "disclaimer": DISCLAIMER,
    }


FAQ = [tuple(x) for x in _CONTENT["faq"]]


_index = {}


def ask(question: str, limit: int = 3) -> list:
    """Retrieve the closest FAQ answers (TF-IDF cosine similarity). Returns [] when nothing is relevant."""
    if not _index:
        from sklearn.feature_extraction.text import TfidfVectorizer

        docs = [f"{q} {q} {a}" for q, a, _ in FAQ]
        vec = TfidfVectorizer(stop_words="english", ngram_range=(1, 2), sublinear_tf=True).fit(docs)
        _index.update(vec=vec, mat=vec.transform(docs))
    sims = (_index["vec"].transform([question[:300]]) @ _index["mat"].T).toarray()[0]
    ranked = sorted(range(len(FAQ)), key=lambda i: -sims[i])[:limit]
    return [{"question": FAQ[i][0], "answer": FAQ[i][1], "source": FAQ[i][2], "score": round(float(sims[i]), 3)} for i in ranked if sims[i] >= 0.12]
