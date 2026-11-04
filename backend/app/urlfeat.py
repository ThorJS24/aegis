"""Hostname features for the phishing-link model. The page is never fetched, and the path and query are deliberately ignored.

Why host-only: in the public phishing datasets the path/query/scheme strongly correlate with the label by accident of how the data
was collected (for example every legitimate PhiUSIIL URL is exactly https://www.<domain>), so a model that sees them learns the
collection artefact. The host carries most genuine phishing signals: brand names in odd places, hyphens, digits, subdomain depth,
IP literals, punycode and throwaway TLDs. Path-level hints are reported separately as plain rules.

Shared by the trainer (ml/train.py) and the runtime so a link scored in the app uses exactly the features the model learned from.
"""
import math
import re
from urllib.parse import urlparse

KEYWORDS = ("login", "signin", "verify", "secure", "account", "update", "bank", "confirm", "password", "wallet", "support", "billing", "invoice",
            "recover", "suspend", "unlock", "free", "bonus", "claim", "refund", "reward", "alert", "validate", "auth", "service", "helpdesk", "webmail", "online")
BRANDS = ("paypal", "google", "gmail", "microsoft", "office365", "outlook", "apple", "icloud", "amazon", "facebook", "instagram", "whatsapp", "netflix", "linkedin",
          "dropbox", "docusign", "coinbase", "binance", "metamask", "hdfc", "sbi", "icici", "axis", "irctc", "paytm", "phonepe", "flipkart", "upi", "irs", "dhl", "fedex")
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "ow.ly", "rb.gy", "cutt.ly", "shorturl.at", "tiny.cc"}
TOP_TLDS = ["com", "org", "net", "edu", "gov", "in", "co", "io", "uk", "de", "fr", "jp", "au", "ca", "br", "ru", "cn", "info", "biz", "dev", "app"]
RISKY_TLDS = {"xyz", "top", "tk", "ml", "ga", "cf", "gq", "icu", "cc", "work", "click", "link", "site", "online", "live", "shop", "club", "buzz", "cyou", "rest", "support", "zip", "mov"}
IP_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$|^0x[0-9a-f]+$|^\d{8,10}$", re.I)

NAMES = ["host_len", "labels", "hyphens", "digits", "digit_ratio", "letter_ratio", "has_userinfo", "is_ip", "subdomains", "tld_len", "tld_idx", "risky_tld",
         "host_entropy", "longest_label", "keywords", "brand_in_subdomain", "brand_hits", "punycode", "shortener", "tokens", "label_digit_mix", "vowel_ratio",
         "consonant_run", "registered_len", "registered_hyphens", "registered_digits", "has_port"]


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    return -sum(n / len(s) * math.log2(n / len(s)) for n in (s.count(c) for c in set(s)))


def host_of(url: str):
    raw = url.strip()[:2048]
    parsed = urlparse(raw if "://" in raw else "http://" + raw)
    try:
        port = parsed.port
    except ValueError:
        port = None
    host = (parsed.hostname or "").lower()
    return host, ("@" in (parsed.netloc or "")), port is not None, parsed


def features(url: str) -> list:
    host, userinfo, has_port, _ = host_of(url)
    host = host[4:] if host.startswith("www.") else host
    labels = [l for l in host.split(".") if l] or [""]
    tld = labels[-1] if len(labels) > 1 else ""
    registered = ".".join(labels[-2:]) if len(labels) >= 2 else host
    nonfinal = ".".join(labels[:-2]) if len(labels) > 2 else ""
    reg_label = labels[-2] if len(labels) >= 2 else labels[0]
    letters, digits = sum(c.isalpha() for c in host), sum(c.isdigit() for c in host)
    vowels = sum(c in "aeiou" for c in host)
    brand_hits = sum(b in host for b in BRANDS)
    brand_sub = sum(b in nonfinal or (b in reg_label and reg_label != b) for b in BRANDS)  # brand name where it should not be
    run = max((len(m) for m in re.findall(r"[^aeiou0-9.\-]+", host)), default=0)
    return [len(host), len(labels), host.count("-"), digits, digits / max(1, len(host)), letters / max(1, len(host)), int(userinfo), int(bool(IP_RE.match(host))),
            max(0, len(labels) - 2), len(tld), TOP_TLDS.index(tld) if tld in TOP_TLDS else len(TOP_TLDS), int(tld in RISKY_TLDS), _entropy(host),
            max(len(l) for l in labels), sum(k in host for k in KEYWORDS), brand_sub, brand_hits, int("xn--" in host), int(host in SHORTENERS),
            len(re.split(r"[.\-]", host)), sum(any(c.isdigit() for c in l) and any(c.isalpha() for c in l) for l in labels), vowels / max(1, letters), run,
            len(registered), registered.count("-"), sum(c.isdigit() for c in registered), int(has_port)]


def reasons(url: str) -> list:
    """Plain-language red flags for the UI, from the hostname and from simple path rules."""
    host, userinfo, has_port, parsed = host_of(url)
    f = dict(zip(NAMES, features(url)))
    out = []
    if f["is_ip"]:
        out.append("The address is a raw IP, not a domain name")
    if userinfo:
        out.append("Contains '@' before the host, which can hide the real destination")
    if f["punycode"]:
        out.append("Uses punycode (xn--), which can imitate another domain")
    if f["shortener"]:
        out.append("A link shortener hides the destination")
    if f["brand_in_subdomain"]:
        out.append("A well-known brand name appears where it should not (subdomain or inside another name)")
    if f["subdomains"] >= 3:
        out.append(f"{int(f['subdomains'])} subdomain levels: the real domain is easy to miss")
    if f["risky_tld"]:
        out.append("Uses a top-level domain often used for throwaway sites")
    if f["keywords"] >= 2:
        out.append("Several sensitive words in the domain (login, verify, secure, account...)")
    if f["hyphens"] >= 2:
        out.append("Many hyphens in the domain name")
    if f["digits"] >= 4:
        out.append("Many digits in the domain name")
    if parsed.scheme == "http":
        out.append("Not HTTPS (path and query were not scored)")
    return out
