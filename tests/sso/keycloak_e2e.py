"""SSO against a real Keycloak (not a stand-in): create a realm, client, group and user, then sign in through the browser.

  docker run -d --name aegis-kc -p 8081:8080 -e KC_BOOTSTRAP_ADMIN_USERNAME=kcadmin -e KC_BOOTSTRAP_ADMIN_PASSWORD=kcadmin-pass quay.io/keycloak/keycloak:26.0 start-dev
  python tests/sso/keycloak_e2e.py [--browser msedge]

It starts its own Aegis on a temporary database, so nothing real is touched.
"""
import argparse
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import httpx
import pyotp
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[2]
KC = "http://localhost:8081"
PW = "Str0ng!Passw0rd"
results = []


def check(name, ok, detail=""):
    results.append((name, bool(ok)))
    print(("  PASS " if ok else "  FAIL ") + name + ("" if ok else f"   [{detail}]"))


def keycloak_setup(redirect: str) -> None:
    tok = httpx.post(f"{KC}/realms/master/protocol/openid-connect/token", data={"grant_type": "password", "client_id": "admin-cli", "username": "kcadmin", "password": "kcadmin-pass"}).json()["access_token"]
    h = {"Authorization": f"Bearer {tok}"}
    api = f"{KC}/admin/realms"
    httpx.delete(f"{api}/campus", headers=h)
    assert httpx.post(api, headers=h, json={"realm": "campus", "enabled": True}).status_code == 201
    r = httpx.post(f"{api}/campus/clients", headers=h, json={
        "clientId": "aegis", "secret": "kc-client-secret", "enabled": True, "publicClient": False, "standardFlowEnabled": True, "redirectUris": [redirect],
        "attributes": {"pkce.code.challenge.method": "S256"},
        "protocolMappers": [{"name": "groups", "protocol": "openid-connect", "protocolMapper": "oidc-group-membership-mapper",
                             "config": {"claim.name": "groups", "full.path": "false", "id.token.claim": "true", "access.token.claim": "true", "userinfo.token.claim": "true"}}]})
    assert r.status_code == 201, r.text
    assert httpx.post(f"{api}/campus/groups", headers=h, json={"name": "aegis-analysts"}).status_code == 201
    gid = httpx.get(f"{api}/campus/groups", headers=h).json()[0]["id"]
    r = httpx.post(f"{api}/campus/users", headers=h, json={"username": "priya", "email": "priya@example.com", "emailVerified": True, "enabled": True, "firstName": "Priya", "lastName": "Nair",
                                                         "credentials": [{"type": "password", "value": "Priya-pass-1", "temporary": False}]})
    assert r.status_code == 201, r.text
    uid = httpx.get(f"{api}/campus/users?username=priya", headers=h).json()[0]["id"]
    assert httpx.put(f"{api}/campus/users/{uid}/groups/{gid}", headers=h).status_code == 204
    r = httpx.post(f"{api}/campus/users", headers=h, json={"username": "mallory", "email": "mallory@evil.com", "emailVerified": True, "enabled": True, "firstName": "Mal", "lastName": "Lory",
                                                         "credentials": [{"type": "password", "value": "Mallory-pass-1", "temporary": False}]})
    assert r.status_code == 201, r.text


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--browser", default="chromium")
    a = ap.parse_args()
    for _ in range(90):
        try:
            if httpx.get(f"{KC}/realms/master", timeout=2).status_code == 200:
                break
        except Exception:
            time.sleep(2)
    else:
        sys.exit("Keycloak is not answering on :8081")
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    base = f"http://localhost:{port}"
    keycloak_setup(base + "/api/auth/sso/callback")
    data = tempfile.mkdtemp(prefix="aegis-kc-")
    srv = subprocess.Popen([sys.executable, str(ROOT / "run.py")], env={**os.environ, "SECUREAPP_DATA": data, "PORT": str(port), "AEGIS_NO_KEY_FILE": "1", "DATABASE_URL": "", "REDIS_URL": "", "SECUREAPP_SIM": "0"},
                           cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(60):
            try:
                httpx.get(base + "/api/auth/status", timeout=1)
                break
            except Exception:
                time.sleep(0.5)
        c = httpx.Client(base_url=base, timeout=30)
        r = c.post("/api/auth/setup", json={"username": "admin", "password": PW, "org_name": "Kc Org", "kind": "college", "demo": False})
        csrf = r.json()["csrf"]
        hdr = {"x-requested-with": "aegis", "x-csrf-token": csrf}
        secret = c.post("/api/auth/mfa/setup", headers=hdr).json()["secret"]
        c.post("/api/auth/mfa/enable", headers=hdr, json={"code": pyotp.TOTP(secret).now()})
        r = c.put("/api/sso/settings", headers=hdr, json={"enabled": True, "label": "Keycloak", "issuer": f"{KC}/realms/campus", "client_id": "aegis", "client_secret": "kc-client-secret",
                                                           "allowed_domains": ["example.com"], "role_map": {"aegis-analysts": "analyst"}})
        check("SSO settings accepted for a real provider", r.status_code == 200, r.text)
        t = c.post("/api/sso/test", headers=hdr)
        check("discovery against Keycloak works", t.status_code == 200 and "token_endpoint" in t.json().get("endpoints", []), t.text)

        with sync_playwright() as p:
            launcher = getattr(p, "chromium" if a.browser == "msedge" else a.browser)
            browser = launcher.launch(headless=True, **({"channel": "msedge"} if a.browser == "msedge" else {}))
            page = browser.new_context().new_page()
            page.goto(base); page.wait_for_selector("text=Continue with Keycloak")
            check("the sign-in page offers the provider", True)
            page.get_by_role("button", name="Continue with Keycloak").click()
            page.wait_for_selector("#username", timeout=20000)
            check("the browser is sent to Keycloak", page.url.startswith(KC))
            page.fill("#username", "priya"); page.fill("#password", "Priya-pass-1"); page.click("#kc-login")
            page.wait_for_url(base + "/", timeout=20000)
            page.wait_for_selector("text=Overview", timeout=20000)
            me = page.evaluate("fetch('/api/auth/me').then(r=>r.json())")
            check("Keycloak user lands signed in with the role from her group", me["username"] == "priya" and me["role"] == "analyst" and me["sso"] is True, json.dumps(me))
            check("an SSO analyst is not asked to set up MFA again", me["mfa_setup_required"] is False)

            ctx2 = browser.new_context()
            pg2 = ctx2.new_page()
            pg2.goto(base); pg2.get_by_role("button", name="Continue with Keycloak").click()
            pg2.wait_for_selector("#username", timeout=20000)
            pg2.fill("#username", "mallory"); pg2.fill("#password", "Mallory-pass-1"); pg2.click("#kc-login")
            pg2.wait_for_url(lambda u: u.startswith(base), timeout=20000)
            pg2.wait_for_selector("text=Sign in", timeout=20000)
            check("a verified e-mail in a domain that is not allowed is refused", "domain" in pg2.content().lower() and pg2.evaluate("fetch('/api/auth/me').then(r=>r.status)") == 401)
            browser.close()
    finally:
        subprocess.run(["taskkill", "/PID", str(srv.pid), "/T", "/F"], capture_output=True) if os.name == "nt" else srv.kill()
        shutil.rmtree(data, ignore_errors=True)
    failed = [n for n, ok in results if not ok]
    print(f"\n{len(results) - len(failed)} passed, {len(failed)} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
