"""Start Aegis:  python run.py   (HTTPS with a self-signed cert:  set SECUREAPP_TLS=1)"""
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "backend"))


def _load_key_file() -> None:
    """api-keys.env (git-ignored) holds optional API keys as KEY=value lines. A key already in the environment wins; empty values are skipped."""
    f = ROOT / "api-keys.env"
    if os.environ.get("AEGIS_NO_KEY_FILE") == "1" or not f.is_file():  # the test harnesses set this, so a test server never uses (or spends) real keys
        return
    for line in f.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = (x.strip() for x in line.split("=", 1))
        if k and v and k not in os.environ:
            os.environ[k] = v.strip("\"'")


_load_key_file()

import uvicorn  # noqa: E402

if __name__ == "__main__":
    if sys.version_info < (3, 11):
        print(f"WARNING: Python {sys.version_info[0]}.{sys.version_info[1]} is no longer supported (3.11 or newer is). "
              "Its packages have known security fixes that only exist for 3.11+. Install Python 3.12 for the supported setup.", file=sys.stderr)
    kwargs = {}
    if os.environ.get("SECUREAPP_TLS") == "1":
        from app.config import DATA_DIR  # noqa: E402

        cert, key = DATA_DIR / "tls-cert.pem", DATA_DIR / "tls-key.pem"
        if not cert.exists():
            import datetime

            from cryptography import x509
            from cryptography.hazmat.primitives import hashes, serialization
            from cryptography.hazmat.primitives.asymmetric import ec
            from cryptography.x509.oid import NameOID

            k = ec.generate_private_key(ec.SECP256R1())
            name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
            now = datetime.datetime.now(datetime.timezone.utc)
            c = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(k.public_key())
                 .serial_number(x509.random_serial_number()).not_valid_before(now).not_valid_after(now + datetime.timedelta(days=365))
                 .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), False).sign(k, hashes.SHA256()))
            cert.write_bytes(c.public_bytes(serialization.Encoding.PEM))
            key.write_bytes(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        kwargs = {"ssl_certfile": str(cert), "ssl_keyfile": str(key)}
    if os.environ.get("FORWARDED_ALLOW_IPS"):  # behind a reverse proxy: trust X-Forwarded-For from these addresses only, so rate limits and blocks see real client IPs
        kwargs.update(proxy_headers=True, forwarded_allow_ips=os.environ["FORWARDED_ALLOW_IPS"])
    workers = int(os.environ.get("WORKERS", "1"))
    if workers > 1:  # more than one worker needs shared state: PostgreSQL for data and Redis for limits, blocks and the event hand-off
        from app.config import DATABASE_URL, REDIS_URL  # noqa: E402

        if not (DATABASE_URL and REDIS_URL):
            sys.exit("WORKERS > 1 needs DATABASE_URL (PostgreSQL) and REDIS_URL. Without them each worker would keep its own state.")
        kwargs["workers"] = workers
    uvicorn.run("app.main:app", host=os.environ.get("HOST", "127.0.0.1"), port=int(os.environ.get("PORT", "8000")), log_level="warning", server_header=False, **kwargs)
