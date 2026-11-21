"""What a browser's User-Agent and an address say about a sign-in: browser and version, system, kind of device, and what sort of network the address is on.
No lookup leaves this server: there is no geolocation here, because asking a third party about every sign-in address would leak exactly what this is meant to protect."""
from __future__ import annotations

import ipaddress
import re


def parse(ua: str) -> dict:
    u = ua or ""
    low = u.lower()

    def ver(pattern: str) -> str:
        m = re.search(pattern, u, re.I)
        return m.group(1).split(".")[0] if m else ""

    if "edg/" in low or "edge/" in low:
        browser, v = "Edge", ver(r"edg(?:e)?/([\d.]+)")
    elif "opr/" in low or "opera" in low:
        browser, v = "Opera", ver(r"(?:opr|opera)/([\d.]+)")
    elif "firefox" in low or "fxios" in low:
        browser, v = "Firefox", ver(r"(?:firefox|fxios)/([\d.]+)")
    elif "chrome" in low or "crios" in low:
        browser, v = "Chrome", ver(r"(?:chrome|crios)/([\d.]+)")
    elif "safari" in low and "version/" in low:
        browser, v = "Safari", ver(r"version/([\d.]+)")
    elif low.startswith(("curl", "python", "go-http", "okhttp", "postman", "insomnia")) or "httpclient" in low:
        browser, v = u.split("/")[0][:24] or "A script", ver(r"/([\d.]+)")
    else:
        browser, v = "An unknown browser", ""

    nt = {"10.0": "Windows 10 or 11", "6.3": "Windows 8.1", "6.2": "Windows 8", "6.1": "Windows 7"}
    if "windows nt" in low:
        os_ = nt.get(re.search(r"windows nt ([\d.]+)", low).group(1), "Windows")  # type: ignore[union-attr]
    elif "android" in low:
        os_ = "Android " + (ver(r"android ([\d.]+)") or "").strip()
    elif "iphone" in low or "ipad" in low:
        m = re.search(r"os (\d+)[_\d]*", low)
        os_ = ("iPadOS " if "ipad" in low else "iOS ") + (m.group(1) if m else "")
    elif "cros" in low:
        os_ = "ChromeOS"
    elif "mac os x" in low:
        os_ = "macOS"
    elif "linux" in low or "x11" in low:
        os_ = "Linux"
    else:
        os_ = "an unknown system"
    kind = "tool or script" if browser not in ("Edge", "Opera", "Firefox", "Chrome", "Safari", "An unknown browser") else "tablet" if ("ipad" in low or "tablet" in low) else "phone" if ("mobile" in low or "iphone" in low or "android" in low) else "computer"
    name = f"{browser} {v}".strip()
    return {"browser": name, "os": os_.strip(), "kind": kind, "label": f"{name} on {os_.strip()}", "full": f"{name} on {os_.strip()} ({kind})"}


def ip_kind(ip: str) -> str:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return "unknown address"
    if a.is_loopback:
        return "this same computer (localhost)"
    if a.is_private or a.is_link_local:
        return "a private network (home, office, VPN or Wi-Fi)"
    if a.is_multicast or a.is_reserved or a.is_unspecified:
        return "a reserved address"
    return "the public internet" + (" (IPv6)" if a.version == 6 else "")
