"""Single sign-on with OpenID Connect (authorization-code flow with PKCE).

Safety decisions
- The id_token is verified with the provider's published keys: signature, issuer, audience, expiry and the per-login nonce.
- The state/nonce/PKCE verifier live server-side in the one-time `challenges` table; the browser only carries the opaque state.
- Accounts are keyed by (issuer, subject), never by e-mail, and an SSO identity is never merged into an existing local account
  automatically: that is the classic account-takeover route when a provider does not verify e-mail addresses.
- New accounts are created only if the e-mail is verified and its domain is on the allow-list; they get the default role unless a
  group in the token maps to a role. Nobody becomes an administrator unless an administrator mapped a group to that role.
- The client secret is sealed at rest and never returned. Provider URLs must be https (http is allowed only for localhost, for development).
"""
import json
import re
import secrets
import time
import urllib.parse
import urllib.request

import jwt

from . import crypto

KEY = "sso"
DEFAULTS = {"enabled": False, "label": "Single sign-on", "issuer": "", "client_id": "", "client_secret": "", "scopes": "openid email profile",
            "allowed_domains": [], "default_role": "viewer", "role_claim": "groups", "role_map": {}, "auto_provision": True}
ROLES = ("viewer", "analyst", "admin")
_disc: dict = {}


class SsoError(Exception):
    pass


def load(conn) -> dict:
    row = conn.execute("SELECT value FROM settings WHERE key=?", (KEY,)).fetchone()
    return {**DEFAULTS, **(json.loads(row["value"]) if row else {})}


def public(conn) -> dict:
    c = load(conn)
    secret = c.pop("client_secret")
    return {**c, "client_secret_set": bool(secret)}


def check_url(url: str) -> str:
    u = urllib.parse.urlparse(url)
    if u.scheme not in ("https", "http") or not u.hostname:
        raise ValueError("The issuer must be an http(s) URL.")
    if u.scheme == "http" and u.hostname not in ("localhost", "127.0.0.1"):
        raise ValueError("Use https for the identity provider (plain http is allowed only for localhost).")
    return url.rstrip("/")


def save(conn, data: dict) -> None:
    cur = load(conn)
    new = {**cur}
    for k in ("enabled", "auto_provision"):
        if k in data:
            new[k] = bool(data[k])
    for k, limit in (("label", 40), ("client_id", 200), ("scopes", 200), ("role_claim", 60)):
        if k in data:
            new[k] = str(data[k]).strip()[:limit]
    if "issuer" in data:
        new["issuer"] = check_url(data["issuer"]) if data["issuer"] else ""
    if "allowed_domains" in data:
        doms = [d.strip().lower().lstrip("@") for d in data["allowed_domains"] if d.strip()]
        if any(not re.fullmatch(r"[a-z0-9.-]{3,100}", d) for d in doms):
            raise ValueError("Allowed domains look like example.com.")
        new["allowed_domains"] = doms
    if "default_role" in data:
        if data["default_role"] not in ROLES:
            raise ValueError("Unknown role.")
        new["default_role"] = data["default_role"]
    if "role_map" in data:
        if any(v not in ROLES for v in data["role_map"].values()) or len(data["role_map"]) > 30:
            raise ValueError("Group mappings must map to viewer, analyst or admin.")
        new["role_map"] = {str(k)[:100]: v for k, v in data["role_map"].items()}
    if data.get("client_secret"):
        new["client_secret"] = crypto.seal(data["client_secret"].encode(), b"sso")
    if new["enabled"] and not (new["issuer"] and new["client_id"] and new["client_secret"]):
        raise ValueError("Enter the issuer, client id and client secret before turning SSO on.")
    if new["enabled"] and not new["allowed_domains"] and new["auto_provision"]:
        raise ValueError("List at least one allowed e-mail domain, or turn off automatic account creation.")
    conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES (?,?)", (KEY, json.dumps(new)))
    conn.commit()
    _disc.clear()


# ------------------------------------------------------------------ network
def _get_json(url: str, timeout: float = 8.0) -> dict:
    check_url(url)
    req = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": "aegis/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.load(r)
    except Exception as e:
        raise SsoError(f"Could not reach the identity provider ({type(e).__name__}).") from None


def discovery(cfg: dict) -> dict:
    cached = _disc.get(cfg["issuer"])
    if cached and time.time() - cached[0] < 600:
        return cached[1]
    d = _get_json(cfg["issuer"] + "/.well-known/openid-configuration")
    if d.get("issuer", "").rstrip("/") != cfg["issuer"]:
        raise SsoError("The provider's issuer does not match the one configured.")
    for k in ("authorization_endpoint", "token_endpoint", "jwks_uri"):
        if k not in d:
            raise SsoError(f"The provider's discovery document has no {k}.")
        check_url(d[k])
    _disc[cfg["issuer"]] = (time.time(), d)
    return d


def authorize_url(cfg: dict, redirect_uri: str, state: str, nonce: str, verifier: str) -> str:
    import base64
    import hashlib

    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    q = {"response_type": "code", "client_id": cfg["client_id"], "redirect_uri": redirect_uri, "scope": cfg["scopes"], "state": state, "nonce": nonce,
         "code_challenge": challenge, "code_challenge_method": "S256"}
    return discovery(cfg)["authorization_endpoint"] + ("&" if "?" in discovery(cfg)["authorization_endpoint"] else "?") + urllib.parse.urlencode(q)


def exchange(cfg: dict, code: str, redirect_uri: str, verifier: str, nonce: str) -> dict:
    """Swap the code for tokens and return the verified id_token claims."""
    d = discovery(cfg)
    body = urllib.parse.urlencode({"grant_type": "authorization_code", "code": code, "redirect_uri": redirect_uri, "client_id": cfg["client_id"],
                                   "client_secret": crypto.unseal(cfg["client_secret"], b"sso").decode(), "code_verifier": verifier}).encode()
    req = urllib.request.Request(d["token_endpoint"], body, {"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json", "User-Agent": "aegis/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            tok = json.load(r)
    except Exception as e:
        raise SsoError(f"The identity provider refused the sign-in ({type(e).__name__}).") from None
    raw = tok.get("id_token")
    if not raw:
        raise SsoError("The provider returned no id_token.")
    try:
        key = jwt.PyJWKClient(d["jwks_uri"], cache_keys=True, timeout=8).get_signing_key_from_jwt(raw).key
        claims = jwt.decode(raw, key, algorithms=["RS256", "ES256", "PS256"], audience=cfg["client_id"], issuer=cfg["issuer"],
                            options={"require": ["exp", "iat", "iss", "aud", "sub"]}, leeway=30)
    except Exception as e:
        raise SsoError(f"The sign-in token could not be verified ({type(e).__name__}).") from None
    if not secrets.compare_digest(str(claims.get("nonce", "")), nonce):
        raise SsoError("The sign-in token was not issued for this login attempt.")
    return claims


# ------------------------------------------------------------------ accounts
def role_for(cfg: dict, claims: dict) -> str:
    groups = claims.get(cfg["role_claim"]) or []
    if isinstance(groups, str):
        groups = [groups]
    mapped = [cfg["role_map"][g] for g in groups if g in cfg["role_map"]]
    return max(mapped, key=ROLES.index) if mapped else cfg["default_role"]


def username_for(conn, claims: dict) -> str:
    base = re.sub(r"[^A-Za-z0-9._-]", "", (claims.get("preferred_username") or claims.get("email", "user").split("@")[0]))[:24] or "user"
    if len(base) < 3:
        base = (base + "usr")[:24]
    name, n = base, 1
    while conn.execute("SELECT 1 FROM users WHERE username=?", (name,)).fetchone():
        n += 1
        name = f"{base}{n}"
    return name


def login(conn, cfg: dict, claims: dict) -> dict:
    """Return the local user for these verified claims, creating it if policy allows."""
    iss, sub = claims["iss"], claims["sub"]
    row = conn.execute("SELECT user_id FROM sso_identities WHERE issuer=? AND subject=?", (iss, sub)).fetchone()
    role = role_for(cfg, claims)
    if row:
        user = conn.execute("SELECT * FROM users WHERE id=? AND deleted IS NULL", (row["user_id"],)).fetchone()
        if not user:
            raise SsoError("This identity is linked to an account that no longer exists.")
        user = dict(user)
        if user["role"] != role:  # the provider's groups stay in charge of the role
            conn.execute("UPDATE users SET role=? WHERE id=?", (role, user["id"]))
            conn.commit()
            user["role"] = role
        return user
    if not cfg["auto_provision"]:
        raise SsoError("There is no Aegis account for this identity, and automatic account creation is off.")
    email = str(claims.get("email", "")).lower()
    if not email or claims.get("email_verified") is not True:
        raise SsoError("The provider has not verified this e-mail address, so an account cannot be created.")
    if email.rsplit("@", 1)[-1] not in cfg["allowed_domains"]:
        raise SsoError("This e-mail domain is not allowed to sign in.")
    name = username_for(conn, claims)
    unusable = crypto.hash_password(secrets.token_urlsafe(48) + "Aa1!")  # nobody knows this password: SSO is the only way in
    cur = conn.execute("INSERT INTO users (username, pw_hash, role, created, sso) VALUES (?,?,?,?,1)", (name, unusable, role, time.time()))
    conn.execute("INSERT INTO sso_identities (user_id, issuer, subject, email, created) VALUES (?,?,?,?,?)", (cur.lastrowid, iss, sub, email, time.time()))
    conn.commit()
    return dict(conn.execute("SELECT * FROM users WHERE id=?", (cur.lastrowid,)).fetchone())
