import os
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DATA_DIR = Path(os.environ.get("SECUREAPP_DATA", ROOT / "data"))
DATA_DIR.mkdir(parents=True, exist_ok=True)
DB_PATH = DATA_DIR / "aegis.db"
DIST = ROOT / "frontend" / "dist"

# Optional shared services. Empty means the single-process defaults: SQLite file and in-memory state.
DATABASE_URL = os.environ.get("DATABASE_URL", "")  # postgresql://user:pass@host:5432/db
ALLOWED_HOSTS = {h.strip().lower() for h in os.environ.get("SECUREAPP_ALLOWED_HOSTS", "").split(",") if h.strip()}  # host names passkeys may be bound to (localhost is always allowed)


def passkey_host_ok(name: str) -> bool:
    """May a passkey be bound to this host name? localhost, any name listed in SECUREAPP_ALLOWED_HOSTS, or a name matching a listed pattern such as
    *.ngrok-free.dev (one leading * stands for one or more whole labels, so evil-ngrok-free.dev and ngrok-free.dev itself do not match)."""
    name = name.lower().rstrip(".")
    if name == "localhost" or name in ALLOWED_HOSTS:
        return True
    return any(p.startswith("*.") and name.endswith(p[1:]) and len(name) > len(p) - 1 for p in ALLOWED_HOSTS)
REDIS_URL = os.environ.get("REDIS_URL", "")  # redis://host:6379/0, needed to run more than one worker
UPLOAD_DIR = Path(os.environ.get("SECUREAPP_UPLOADS", DATA_DIR / "uploads"))

SECURE_COOKIES = os.environ.get("SECUREAPP_TLS") == "1"
SIM_ENABLED = os.environ.get("SECUREAPP_SIM", "1") == "1"  # background event simulator

SESSION_IDLE = 30 * 60
PWNED_CHECK = os.environ.get("SECUREAPP_PWNED_CHECK", "1") != "0"  # ask haveibeenpwned (only the first 5 characters of a hash leave this server) whether a new password is in a known breach; off = never ask
SESSION_ABSOLUTE = int(os.environ.get("SECUREAPP_SESSION_SECONDS", 8 * 3600))  # a sign-in ends after this long however active it is
MAX_FAILS = 5
LOCK_SECONDS = 300

RATE_GLOBAL = (int(os.environ.get("SECUREAPP_RATE_LIMIT", "600")), 60)  # requests per minute per IP (raise only for load tests)
RATE_AUTH = (12, 60)
IDS_STRIKES = 3
BLOCK_SECONDS = 120
MAX_BODY = 256 * 1024
MAX_UPLOAD = int(os.environ.get("SECUREAPP_MAX_UPLOAD_MB", "10")) * 1024 * 1024 + 4096  # evidence uploads only (raw body)
UPLOAD_PATH = "/api/evidence/upload"
MAX_RESTORE = int(os.environ.get("SECUREAPP_MAX_RESTORE_MB", "300")) * 1024 * 1024


def upload_limit(path: str):
    """Routes whose body is a raw file rather than JSON, with the largest body each may carry; None for every other route."""
    if path == UPLOAD_PATH or (path.startswith("/api/incidents/") and path.endswith("/attachments")):
        return MAX_UPLOAD
    if path == "/api/admin/restore":
        return MAX_RESTORE
    return None


# routes whose body is *supposed* to contain attack-looking text (imported logs): the body is parsed, never executed, so it is not signature-scanned
CONTENT_PATHS = {"/api/siem/import", "/api/sqli/try", "/api/sqli/shell", "/api/sqli/records/edit"}  # the SQL injection lab sends attack text on purpose, to a sandbox that runs it against made-up data
# the cryptography lab takes arbitrary text to hash, sign and encrypt (it may well look like an attack), and ciphertext that is random base64
PKI_CONTENT = {"/api/pki/" + p for p in ("hash", "sign", "verify", "encrypt", "decrypt", "csr", "check")}


def is_content_path(path: str) -> bool:
    """The case lab saves what an analyst typed into an emulated terminal (net use, sc stop, grep ... | ...). It is stored and shown, never run."""
    return path in CONTENT_PATHS or path in PKI_CONTENT or (path.startswith("/api/cases/") and path.endswith(("/lab", "/report/sign")))

# the address people open Aegis at, used for the buttons in e-mails sent without a request (alerts, reports). Empty: those e-mails have no button.
PUBLIC_URL = os.environ.get("SECUREAPP_PUBLIC_URL", "").rstrip("/")

def base_url(request) -> str:
    """Where a link in an e-mail should point. The configured public address wins. Otherwise the address the request came to is used only if it is one the server is
    known by (localhost, or SECUREAPP_ALLOWED_HOSTS): a forged Host header must never decide where a security e-mail sends its reader. Empty means: no link."""
    if PUBLIC_URL:
        return PUBLIC_URL
    host = request.headers.get("host", "").lower()
    name = host.rsplit(":", 1)[0] if not host.startswith("[") else host
    if name in ({"localhost", "127.0.0.1"} | ALLOWED_HOSTS):
        scheme = "https" if request.url.scheme == "https" or request.headers.get("x-forwarded-proto") == "https" else "http"
        return f"{scheme}://{host}"
    return ""


CERTIN_HOURS = 6
DPDP_REPORT_HOURS = 72

# addresses that are never auto-blocked by the IDS (still rate limited and logged); comma-separated
TRUSTED_IPS = {ip.strip() for ip in os.environ.get("SECUREAPP_TRUSTED_IPS", "").split(",") if ip.strip()}
# a blocked address can still reach these so an administrator can sign in and unblock it
BREAKGLASS_PREFIXES = ("/api/auth/", "/api/blocked")

# scoring integrity: claims of "Managed" or better need evidence, and answers go stale
EVIDENCE_REQUIRED_FROM_LEVEL = 3
UNVERIFIED_CAP = 2
STALE_DAYS = 180
ALLOW_PRIVATE_WEBHOOKS = os.environ.get("SECUREAPP_ALLOW_PRIVATE_WEBHOOKS") == "1"
