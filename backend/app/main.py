import logging
import os
import secrets
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from . import config, db, logging_setup, shield, siem
from .bus import bus
from .routes_auth import router as auth_router
from .routes_cases import router as cases_router
from .routes_framework import router as framework_router
from .routes_brief import router as brief_router
from .routes_data import router as data_router
from .routes_grc import router as grc_router
from .routes_live import router as live_router
from .routes_confirm import router as confirm_router
from .routes_identity import router as identity_router, sso_router
from .routes_reg import router as reg_router
from .routes_platform import router as platform_router
from .routes_ext import router as ext_router
from .routes_more import router as more_router
from .routes_ops import router as ops_router
from .routes_pki import router as pki_router
from .routes_malware import router as malware_router
from .routes_phishing import router as phishing_router
from .routes_sqli import router as sqli_router
from .routes_org import router as org_router
from .routes_recon import router as recon_router
from .routes_mfa import router as mfa_router
from .routes_profile import people_router, router as profile_router
from .routes_access import me_router as privacy_router, public as invite_router, router as access_router
from .routes_trust import anchor_router, capacity_router, router as trust_router
from .routes_briefing import public as briefing_public, router as briefing_router
from .explain import router as explain_router


@asynccontextmanager
async def lifespan(app: FastAPI):
    import anyio.to_thread

    anyio.to_thread.current_default_thread_limiter().total_tokens = 100  # sync endpoints run here; the default of 40 saturates under load
    logging_setup.setup()
    logging.getLogger("aegis").info("starting up")
    db.init()
    conn = db.connect()
    import time

    for r in conn.execute("SELECT ip, until FROM blocked_ips WHERE until > ?", (time.time(),)):
        if not bus.blocked_until(r["ip"]):  # re-arm blocks that survived a restart (or a Redis flush)
            bus.block(r["ip"], int(r["until"] - time.time()) + 1)
    has_users = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] > 0
    conn.close()
    if os.environ.get("SECUREAPP_SYNC_INGEST") != "1":
        siem.start_writer()  # queue event writes so request handlers never block on the database
        from . import maintenance

        maintenance.start()
    from . import tgbot

    tgbot.start()  # answers the Telegram bot's buttons and commands while a Telegram route is set up
    shield.start_gauge_flusher()  # with Redis, publishes this worker's counters once a second for the Tech stack page
    if has_users:  # the simulator starts at setup on a fresh install
        siem.start_background()
    yield
    bus.step_down()  # hand leadership over at once instead of making the others wait for the lock to expire


app = FastAPI(title="Aegis", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
app.include_router(auth_router)
app.include_router(cases_router)
app.include_router(framework_router)
app.include_router(brief_router)
app.include_router(more_router)
app.include_router(grc_router)
app.include_router(identity_router)
app.include_router(confirm_router)
app.include_router(sso_router)
app.include_router(reg_router)
app.include_router(platform_router)
app.include_router(data_router)
app.include_router(live_router)
app.include_router(ext_router)
app.include_router(ops_router)
app.include_router(pki_router)
app.include_router(mfa_router)
app.include_router(malware_router)
app.include_router(phishing_router)
app.include_router(sqli_router)
app.include_router(org_router)
app.include_router(recon_router)
app.include_router(profile_router)
app.include_router(people_router)
app.include_router(access_router)
app.include_router(invite_router)
app.include_router(privacy_router)
app.include_router(trust_router)
app.include_router(anchor_router)
app.include_router(capacity_router)
app.include_router(briefing_router)
app.include_router(briefing_public)
app.include_router(explain_router)
app.add_middleware(shield.Shield)


@app.exception_handler(HTTPException)
async def http_error(_, exc: HTTPException):
    return JSONResponse({"detail": exc.detail}, status_code=exc.status_code, headers=getattr(exc, "headers", None))  # keeps Retry-After and the like


_FIELD = {"missing": "is required", "string_too_short": "is too short", "string_too_long": "is too long", "value_error": "is not valid", "int_parsing": "must be a whole number",
          "float_parsing": "must be a number", "bool_parsing": "must be yes or no", "greater_than_equal": "is too small", "less_than_equal": "is too large", "literal_error": "is not one of the allowed choices",
          "json_invalid": "is not valid JSON"}


@app.exception_handler(RequestValidationError)
async def invalid_input(_, exc: RequestValidationError):
    """Say which field is wrong and why in plain words, instead of a list of internal error objects."""
    parts = []
    for e in exc.errors()[:6]:
        loc = [str(x) for x in e.get("loc", ()) if x not in ("body", "query", "path")]
        why = _FIELD.get(e.get("type", ""), (e.get("msg") or "is not valid").removeprefix("Value error, "))
        parts.append(f"{loc[-1].replace('_', ' ')} {why}" if loc else why.capitalize())
    return JSONResponse({"detail": "; ".join(parts) or "Some of what was sent is not valid."}, status_code=422)


@app.exception_handler(Exception)
async def server_error(request, exc: Exception):  # never leak stack traces, but give the person a reference the log can be searched for
    ref = secrets.token_hex(4)
    logging.getLogger("aegis").error("unhandled error ref=%s %s %s: %s", ref, request.method, request.url.path, type(exc).__name__, exc_info=exc)
    return JSONResponse({"detail": f"Something went wrong on the server. Nothing you did caused it. Quote reference {ref} if it keeps happening.", "ref": ref}, status_code=500)


if (config.DIST / "assets").exists():
    app.mount("/assets", StaticFiles(directory=config.DIST / "assets"), name="assets")


@app.get("/{full_path:path}", include_in_schema=False)
def spa(full_path: str):
    if full_path.startswith("api/"):
        raise HTTPException(404, "Not found.")
    root = config.DIST.resolve()
    target = (root / full_path).resolve()
    if full_path and target.is_file() and root in target.parents:  # no path traversal out of dist
        return FileResponse(target)
    index = root / "index.html"
    if index.exists():
        nonce = secrets.token_urlsafe(18)  # fresh per response: lets the UI's own injected <style> run without allowing inline styles in general
        html = index.read_text(encoding="utf-8").replace("__CSP_NONCE__", nonce)
        return HTMLResponse(html, headers={"content-security-policy": shield.csp(nonce), "cache-control": "no-store"})
    return JSONResponse({"detail": "Frontend not built. Run: cd frontend && npm run build"}, status_code=404)
