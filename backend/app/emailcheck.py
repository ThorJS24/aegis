"""Email authentication checker: SPF, DKIM (common selectors), DMARC, MTA-STS and a plain-language grade.
Only public DNS TXT lookups are made, and only for syntactically valid hostnames (never IP literals)."""
import re

import dns.exception
import dns.resolver

DOMAIN = re.compile(r"^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$")
SELECTORS = ["default", "google", "selector1", "selector2", "k1", "mail", "dkim", "s1", "s2", "mandrill", "smtp"]


def valid(domain: str) -> bool:
    return bool(DOMAIN.match(domain))


def _txt(name: str, resolver) -> list:
    try:
        ans = resolver.resolve(name, "TXT", lifetime=4)
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers, dns.exception.Timeout):
        return []
    return ["".join(p.decode("utf-8", "replace") for p in r.strings) for r in ans]


def check(domain: str, resolver=None) -> dict:
    domain = domain.strip().lower().rstrip(".")
    if not valid(domain):
        raise ValueError("Enter a domain name such as example.com.")
    r = resolver or dns.resolver.Resolver()
    r.timeout = 3
    findings, score = [], 0

    spf = [t for t in _txt(domain, r) if t.lower().startswith("v=spf1")]
    spf_res = {"found": bool(spf), "record": spf[0] if spf else None}
    if len(spf) > 1:
        findings.append(("high", "Several SPF records", "Receivers treat more than one SPF record as an error. Merge them into one."))
    elif not spf:
        findings.append(("high", "No SPF record", "Publish a TXT record such as 'v=spf1 include:<your mail provider> -all' so receivers can tell which servers may send for you."))
    else:
        rec = spf[0].lower()
        score += 30
        if rec.endswith("+all") or rec.endswith(" all") or "?all" in rec:
            score -= 20
            findings.append(("high", "SPF allows anyone", "The record ends in +all or ?all, so it does not restrict senders. End it with -all (or ~all while testing)."))
        elif "~all" in rec:
            findings.append(("low", "SPF uses soft fail", "~all is acceptable during rollout. Move to -all once legitimate senders are listed."))
        if rec.count("include:") + rec.count("a ") + rec.count("mx") > 9:
            findings.append(("medium", "SPF may exceed 10 DNS lookups", "More than 10 lookups makes SPF fail permanently. Flatten or remove unused includes."))

    dm = [t for t in _txt(f"_dmarc.{domain}", r) if t.lower().startswith("v=dmarc1")]
    policy = None
    if dm:
        m = re.search(r"\bp=(none|quarantine|reject)", dm[0].lower())
        policy = m.group(1) if m else None
        score += {"none": 10, "quarantine": 30, "reject": 40}.get(policy, 0)
        if policy == "none":
            findings.append(("medium", "DMARC is monitor-only", "p=none reports abuse but does not stop spoofed mail. Move to quarantine, then reject, once reports look clean."))
        if "rua=" not in dm[0].lower():
            findings.append(("low", "No DMARC aggregate reports", "Add rua=mailto:... to see who sends mail as your domain."))
    else:
        findings.append(("high", "No DMARC record", "Publish _dmarc TXT 'v=DMARC1; p=none; rua=mailto:...' to start, then tighten the policy."))
    dmarc_res = {"found": bool(dm), "record": dm[0] if dm else None, "policy": policy}

    found = []
    for sel in SELECTORS:
        if any("p=" in t.lower() for t in _txt(f"{sel}._domainkey.{domain}", r)):
            found.append(sel)
    if found:
        score += 20
    else:
        findings.append(("medium", "No DKIM key found on common selectors", "Your provider may use a different selector name. Check the mail provider's DKIM setup page; unsigned mail is easier to spoof."))

    sts = [t for t in _txt(f"_mta-sts.{domain}", r) if "v=stsv1" in t.lower()]
    if sts:
        score += 10
    else:
        findings.append(("low", "No MTA-STS policy", "MTA-STS forces encrypted delivery to your mail servers. Optional, but recommended."))

    score = max(0, min(100, score))
    grade = "A" if score >= 90 else "B" if score >= 70 else "C" if score >= 50 else "D" if score >= 30 else "F"
    return {"domain": domain, "score": score, "grade": grade, "spf": spf_res, "dmarc": dmarc_res,
            "dkim": {"found": bool(found), "selectors": found, "note": "Only common selector names are tried, so a miss is not proof of absence."},
            "mta_sts": bool(sts), "findings": [{"level": a, "title": b, "fix": c} for a, b, c in findings]}
