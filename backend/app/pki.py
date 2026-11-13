"""Public-key infrastructure for the application: an internal certificate authority, X.509 certificates, digital signatures and
encryption/decryption (book ch. 14 techniques, used for real rather than described).

 - One root CA (ECDSA P-256) is created on first use. Its private key is sealed with the master key (AES-256-GCM), like every other secret.
 - Certificates can be issued for TLS servers, document signing or encryption, with RSA-2048 or ECDSA P-256 keys, or signed from a CSR.
   The private key of an issued certificate is returned once at issue time and kept sealed so the lab can sign and decrypt with it.
 - Revocation is recorded and published as a signed CRL; verification checks the issuer's signature, the validity dates, the key usage and the CRL.
 - Signing is RSA-PSS or ECDSA over SHA-256. Encryption is hybrid: a random AES-256-GCM key encrypts the data and is itself wrapped for the recipient
   (RSA-OAEP, or ephemeral ECDH + HKDF for EC keys). A password mode uses scrypt to derive the AES key.
"""
import base64
import datetime as dt
import hashlib
import hmac as _hmac
import ipaddress
import json
import secrets
import time

from cryptography import x509
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, padding as sympadding, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from . import crypto

CA_CN = "Aegis Internal Root CA"
CA_DAYS = 3650
MAX_PLAIN = 5 * 1024 * 1024
USAGES = {"tls": "TLS server", "signing": "Document and code signing", "encryption": "Encryption of data for this holder"}
ALGOS = {"p256": "ECDSA P-256", "rsa2048": "RSA 2048"}
SCRYPT_N = 2 ** 15


class PkiError(ValueError):
    pass


def _now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def _unb64(s: str) -> bytes:
    try:
        return base64.b64decode(s.encode(), validate=True)
    except Exception as e:
        raise PkiError("That is not valid base64.") from e


def _pem_key(k) -> bytes:
    return k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())


def _load_cert(pem: str) -> x509.Certificate:
    try:
        return x509.load_pem_x509_certificate(pem.encode())
    except Exception as e:
        raise PkiError("That is not a PEM certificate.") from e


def _gen_key(algo: str):
    if algo == "rsa2048":
        return rsa.generate_private_key(65537, 2048)
    if algo == "p256":
        return ec.generate_private_key(ec.SECP256R1())
    raise PkiError("Unknown key type.")


def _name(cn: str, org: str = "Aegis") -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, org), x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _sig_hash(key):
    return hashes.SHA256()


def fingerprint(cert: x509.Certificate) -> str:
    return cert.fingerprint(hashes.SHA256()).hex()


def _row(r) -> dict:
    return dict(r) if not isinstance(r, dict) else r


# ------------------------------------------------------------------ storage
def _ca(conn):
    row = conn.execute("SELECT * FROM pki_certs WHERE kind='ca' ORDER BY serial DESC LIMIT 1").fetchone()
    if row:
        return _row(row)
    key = ec.generate_private_key(ec.SECP256R1())
    now = _now()
    name = _name(CA_CN)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(minutes=5)).not_valid_after(now + dt.timedelta(days=CA_DAYS))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True, content_commitment=False, key_encipherment=False, data_encipherment=False,
                                         key_agreement=False, encipher_only=False, decipher_only=False), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .sign(key, hashes.SHA256()))
    _store(conn, cert, key, "ca", CA_CN, "p256", "")
    return _row(conn.execute("SELECT * FROM pki_certs WHERE kind='ca' ORDER BY serial DESC LIMIT 1").fetchone())


def _store(conn, cert, key, kind, cn, algo, usage, owner=None, shared=True):
    pem = cert.public_bytes(serialization.Encoding.PEM).decode()
    sealed = crypto.seal(_pem_key(key), b"pki:" + format(cert.serial_number, "x").encode()) if key is not None else ""
    conn.execute("INSERT INTO pki_certs (serial, kind, cn, algo, usage, pem, key_sealed, fp, not_before, not_after, issued, revoked, reason, owner, shared) VALUES (?,?,?,?,?,?,?,?,?,?,?,NULL,'',?,?)",
                 (format(cert.serial_number, "x"), kind, cn, algo, usage, pem, sealed, fingerprint(cert), cert.not_valid_before_utc.timestamp(), cert.not_valid_after_utc.timestamp(), time.time(), owner, int(shared)))


def _ca_key(conn, ca):
    return serialization.load_pem_private_key(crypto.unseal(ca["key_sealed"], b"pki:" + ca["serial"].encode()), None)


def _key_of(row):
    if not row["key_sealed"]:
        raise PkiError("The private key for this certificate is not held here, so it cannot be used for signing or decrypting.")
    return serialization.load_pem_private_key(crypto.unseal(row["key_sealed"], b"pki:" + row["serial"].encode()), None)


def get(conn, serial: str) -> dict:
    r = conn.execute("SELECT * FROM pki_certs WHERE serial=?", (serial.lower(),)).fetchone()
    if not r:
        raise PkiError("No such certificate.")
    return _row(r)


def _state(r: dict) -> str:
    if r["revoked"]:
        return "revoked"
    now = time.time()
    return "expired" if r["not_after"] < now else "not yet valid" if r["not_before"] > now else "valid"


def may_use(r: dict, user: dict | None) -> bool:
    """Signing and decrypting use the private key, so they belong to whoever issued the certificate (and to administrators), unless the issuer shared it with the team."""
    if user is None or not r["key_sealed"]:
        return bool(r["key_sealed"]) and user is None
    return bool(r.get("shared", 1)) or r.get("owner") == user["id"] or user["role"] == "admin"


def public(r: dict, user: dict | None = None) -> dict:
    c = _load_cert(r["pem"])
    ext = {}
    try:
        ext["san"] = [str(x.value) for x in c.extensions.get_extension_for_class(x509.SubjectAlternativeName).value]
    except x509.ExtensionNotFound:
        ext["san"] = []
    return {"serial": r["serial"], "kind": r["kind"], "cn": r["cn"], "algo": r["algo"], "algo_label": ALGOS.get(r["algo"], r["algo"]), "usage": r["usage"], "usage_label": USAGES.get(r["usage"], "Certificate authority"),
            "fingerprint": r["fp"], "not_before": r["not_before"], "not_after": r["not_after"], "issued": r["issued"], "revoked": r["revoked"], "reason": r["reason"], "state": _state(r),
            "issuer": c.issuer.rfc4514_string(), "subject": c.subject.rfc4514_string(), "has_key": bool(r["key_sealed"]), "can_use": may_use(r, user) if user is not None else bool(r["key_sealed"]), "shared": bool(r.get("shared", 1)), "mine": bool(user and r.get("owner") == user["id"]), "san": ext["san"], "signature_algorithm": c.signature_hash_algorithm.name if c.signature_hash_algorithm else "",
            "pem": r["pem"]}


def status(conn, user: dict | None = None) -> dict:
    ca = _ca(conn)
    rows = [public(_row(r), user) for r in conn.execute("SELECT * FROM pki_certs WHERE kind='leaf' ORDER BY issued DESC").fetchall()]
    return {"ca": public(ca), "certs": rows, "usages": USAGES, "algos": ALGOS}


# ----------------------------------------------------------------- issuing
def issue(conn, cn: str, usage: str, algo: str, days: int, san: list[str], owner: int | None = None, shared: bool = False) -> dict:
    """A new certificate with a new key pair. Returns the certificate row and the PEM private key, which is shown once."""
    if usage not in USAGES:
        raise PkiError("Unknown usage.")
    ca = _ca(conn)
    ca_cert, ca_key = _load_cert(ca["pem"]), _ca_key(conn, ca)
    key = _gen_key(algo)
    cert = _build(cn, key.public_key(), usage, algo, days, san, ca_cert, ca_key)
    _store(conn, cert, key, "leaf", cn, algo, usage, owner, shared)
    row = get(conn, format(cert.serial_number, "x"))
    return {"cert": public(row, {"id": owner, "role": "admin"} if owner else None), "private_key_pem": _pem_key(key).decode()}


def sign_csr(conn, csr_pem: str, usage: str, days: int) -> dict:
    try:
        csr = x509.load_pem_x509_csr(csr_pem.encode())
    except Exception as e:
        raise PkiError("That is not a PEM certificate request.") from e
    if not csr.is_signature_valid:
        raise PkiError("The request's own signature is invalid, so it was not signed by the key it asks to certify.")
    cn_attr = csr.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    cn = cn_attr[0].value if cn_attr else "unnamed"
    pub = csr.public_key()
    algo = "rsa2048" if isinstance(pub, rsa.RSAPublicKey) else "p256" if isinstance(pub, ec.EllipticCurvePublicKey) else None
    if algo is None:
        raise PkiError("Only RSA and EC keys are supported.")
    if isinstance(pub, rsa.RSAPublicKey) and pub.key_size < 2048:
        raise PkiError("RSA keys below 2048 bits are refused.")
    san = []
    try:
        san = [str(x.value) for x in csr.extensions.get_extension_for_class(x509.SubjectAlternativeName).value]
    except x509.ExtensionNotFound:
        pass
    ca = _ca(conn)
    cert = _build(cn, pub, usage, algo, days, san, _load_cert(ca["pem"]), _ca_key(conn, ca))
    _store(conn, cert, None, "leaf", cn, algo, usage)
    return {"cert": public(get(conn, format(cert.serial_number, "x")))}


def _san(items: list[str]):
    out = []
    for s in items:
        s = s.strip()
        if not s:
            continue
        try:
            out.append(x509.IPAddress(ipaddress.ip_address(s)))
        except ValueError:
            out.append(x509.DNSName(s))
    return out


def _build(cn, pub, usage, algo, days, san, ca_cert, ca_key):
    if not 1 <= days <= 825:
        raise PkiError("Validity must be between 1 and 825 days.")
    now = _now()
    b = (x509.CertificateBuilder().subject_name(_name(cn)).issuer_name(ca_cert.subject).public_key(pub).serial_number(x509.random_serial_number())
         .not_valid_before(now - dt.timedelta(minutes=5)).not_valid_after(now + dt.timedelta(days=days))
         .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
         .add_extension(x509.SubjectKeyIdentifier.from_public_key(pub), critical=False)
         .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_cert.public_key()), critical=False))
    is_rsa = isinstance(pub, rsa.RSAPublicKey)
    ku = dict(digital_signature=False, content_commitment=False, key_encipherment=False, data_encipherment=False, key_agreement=False, key_cert_sign=False, crl_sign=False, encipher_only=False, decipher_only=False)
    if usage == "tls":
        ku.update(digital_signature=True, key_encipherment=is_rsa, key_agreement=not is_rsa)
        b = b.add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        names = _san(san) or [x509.DNSName(cn)]
        b = b.add_extension(x509.SubjectAlternativeName(names), critical=False)
    elif usage == "signing":
        ku.update(digital_signature=True, content_commitment=True)
        b = b.add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CODE_SIGNING, ExtendedKeyUsageOID.EMAIL_PROTECTION]), critical=False)
        if san:
            b = b.add_extension(x509.SubjectAlternativeName(_san(san)), critical=False)
    else:
        ku.update(key_encipherment=is_rsa, key_agreement=not is_rsa, data_encipherment=False)
        b = b.add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.EMAIL_PROTECTION]), critical=False)
    b = b.add_extension(x509.KeyUsage(**ku), critical=True)
    return b.sign(ca_key, hashes.SHA256())


def revoke(conn, serial: str, reason: str) -> dict:
    r = get(conn, serial)
    if r["kind"] == "ca":
        raise PkiError("The root certificate cannot be revoked here. Rotate the CA by deleting it and issuing again.")
    if r["revoked"]:
        raise PkiError("Already revoked.")
    conn.execute("UPDATE pki_certs SET revoked=?, reason=? WHERE serial=?", (time.time(), reason[:120], r["serial"]))
    return public(get(conn, serial))


def crl_pem(conn) -> str:
    ca = _ca(conn)
    ca_cert, ca_key = _load_cert(ca["pem"]), _ca_key(conn, ca)
    now = _now()
    b = x509.CertificateRevocationListBuilder().issuer_name(ca_cert.subject).last_update(now).next_update(now + dt.timedelta(days=7))
    for r in conn.execute("SELECT * FROM pki_certs WHERE revoked IS NOT NULL").fetchall():
        r = _row(r)
        b = b.add_revoked_certificate(x509.RevokedCertificateBuilder().serial_number(int(r["serial"], 16)).revocation_date(dt.datetime.fromtimestamp(r["revoked"], dt.timezone.utc)).build())
    return b.sign(ca_key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM).decode()


# ------------------------------------------------------------ verification
def check_cert(conn, pem: str, need: str | None = None) -> dict:
    """Is this certificate genuinely issued by our CA, in date, not revoked, and fit for the stated use? Every check is reported on its own."""
    cert = _load_cert(pem)
    ca = _ca(conn)
    ca_cert = _load_cert(ca["pem"])
    checks = []

    def add(name, ok, detail):
        checks.append({"name": name, "ok": ok, "detail": detail})

    add("Issuer matches this CA", cert.issuer == ca_cert.subject, f"issued by {cert.issuer.rfc4514_string()}")
    sig_ok = False
    try:
        pub = ca_cert.public_key()
        if isinstance(pub, ec.EllipticCurvePublicKey):
            pub.verify(cert.signature, cert.tbs_certificate_bytes, ec.ECDSA(cert.signature_hash_algorithm))
        else:
            pub.verify(cert.signature, cert.tbs_certificate_bytes, padding.PKCS1v15(), cert.signature_hash_algorithm)
        sig_ok = True
    except (InvalidSignature, Exception):
        sig_ok = False
    add("CA signature is valid", sig_ok, "the issuer's signature over the certificate checks out" if sig_ok else "the signature was not made by this CA's key, so the certificate is forged or altered")
    now = _now()
    inside = cert.not_valid_before_utc <= now <= cert.not_valid_after_utc
    add("Within its validity dates", inside, f"{cert.not_valid_before_utc:%Y-%m-%d} to {cert.not_valid_after_utc:%Y-%m-%d}")
    rev = conn.execute("SELECT revoked, reason FROM pki_certs WHERE serial=?", (format(cert.serial_number, "x"),)).fetchone()
    add("Not revoked", not (rev and rev["revoked"]), "not on the CRL" if not (rev and rev["revoked"]) else f"revoked: {rev['reason'] or 'no reason given'}")
    if need:
        try:
            ku = cert.extensions.get_extension_for_class(x509.KeyUsage).value
        except x509.ExtensionNotFound:
            ku = None
        ok = False
        if ku is not None:
            ok = ku.digital_signature if need == "signing" else (ku.key_encipherment or ku.key_agreement) if need == "encryption" else ku.digital_signature
        add(f"Allowed to be used for {'signing' if need == 'signing' else 'encryption' if need == 'encryption' else need}", bool(ok), "key usage extension permits it" if ok else "the key usage extension does not permit this use")
    return {"valid": all(c["ok"] for c in checks), "checks": checks, "subject": cert.subject.rfc4514_string(), "serial": format(cert.serial_number, "x"), "fingerprint": fingerprint(cert)}


# ------------------------------------------------------------------- algorithms
# Every cipher below is offered so you can pick the one that fits the job. `safe` is whether the cipher also detects tampering.
CIPHERS = {
    "aes-256-gcm": {"label": "AES-256-GCM", "key": 32, "nonce": 12, "safe": True, "family": "AEAD",
                    "about": "The default choice. One pass both encrypts and authenticates. Fast on any CPU with AES instructions. Never reuse a nonce with the same key."},
    "aes-128-gcm": {"label": "AES-128-GCM", "key": 16, "nonce": 12, "safe": True, "family": "AEAD",
                    "about": "Same design with a 128-bit key. Still far beyond brute force; slightly faster. Used by TLS 1.3 on most connections."},
    "chacha20-poly1305": {"label": "ChaCha20-Poly1305", "key": 32, "nonce": 12, "safe": True, "family": "AEAD",
                          "about": "A stream cipher with a Poly1305 tag. Fast in plain software, so it suits phones and IoT devices without AES hardware. Used by TLS and WireGuard."},
    "aes-256-cbc-hmac": {"label": "AES-256-CBC + HMAC-SHA256", "key": 64, "nonce": 16, "safe": True, "family": "Encrypt-then-MAC",
                         "about": "The older construction: CBC hides the data, then a separate HMAC over the ciphertext authenticates it. Needed for systems that predate GCM. The MAC is checked before anything is decrypted."},
    "aes-256-ctr": {"label": "AES-256-CTR (unsafe)", "key": 32, "nonce": 16, "safe": False, "family": "Stream, unauthenticated",
                    "about": "Hides the data but does not detect changes: flipping a bit in the ciphertext flips the same bit in the plaintext and decryption still succeeds. Included to show why authentication matters. Do not use for real data."},
}
KDFS = {
    "scrypt": {"label": "scrypt", "about": "Memory-hard: each guess needs 32 MiB, which slows GPU cracking. Sound default."},
    "argon2id": {"label": "Argon2id", "about": "Winner of the Password Hashing Competition. Memory-hard and resistant to both GPUs and side channels. Best choice when available."},
    "pbkdf2": {"label": "PBKDF2-HMAC-SHA256", "about": "The oldest and most widely supported. CPU-bound only, so it resists GPUs least; compensated with 600,000 rounds. Pick it for FIPS or legacy compatibility."},
}
PURPOSES = {
    "files": {"label": "Files and backups at rest", "mode": "password", "alg": "aes-256-gcm", "kdf": "argon2id",
              "why": "Data that sits on disk for years needs a strong key from a password and tamper detection. AES-256-GCM with Argon2id is the standard answer."},
    "message": {"label": "A message to one named person", "mode": "certificate", "alg": "aes-256-gcm", "kdf": "scrypt",
                "why": "Only the recipient's private key should open it, and you need not share a password. The data is encrypted with a fresh random key, and that key is wrapped for their certificate."},
    "iot": {"label": "A device without AES hardware", "mode": "password", "alg": "chacha20-poly1305", "kdf": "scrypt",
            "why": "ChaCha20-Poly1305 is fast and constant-time in plain software, so a small microcontroller or older phone does not slow down or leak timing."},
    "legacy": {"label": "Compatibility with older systems", "mode": "password", "alg": "aes-256-cbc-hmac", "kdf": "pbkdf2",
               "why": "Older libraries and FIPS-only environments often lack GCM and Argon2. CBC with a separate HMAC (encrypt-then-MAC) and PBKDF2 are the widely supported pair."},
    "lowcost": {"label": "Fast and light (smaller key)", "mode": "password", "alg": "aes-128-gcm", "kdf": "scrypt",
                "why": "128-bit keys are not practically breakable and run a little faster. A fair trade for high-volume traffic."},
    "unsafe": {"label": "See why integrity matters (unsafe on purpose)", "mode": "password", "alg": "aes-256-ctr", "kdf": "scrypt",
               "why": "Encrypt with a cipher that has no authentication, then use `tamper` in the terminal and decrypt: it succeeds and returns altered text. With any other choice decryption refuses."},
}


def catalogue() -> dict:
    return {"ciphers": {k: {kk: vv for kk, vv in v.items()} for k, v in CIPHERS.items()}, "kdfs": KDFS, "purposes": PURPOSES}


def _red(b: bytes) -> str:
    return f"{b[:4].hex()}… ({len(b)} bytes, rest hidden)"


def _t(trace, step, detail=""):
    if trace is not None:
        trace.append({"step": step, "detail": detail})


def derive(kdf: str, password: str, salt: bytes, length: int, params: dict | None = None, trace=None) -> tuple[bytes, dict]:
    p = dict(params or {})
    if kdf == "scrypt":
        p = {"n": SCRYPT_N, "r": 8, "p": 1}
        _t(trace, "Stretch the password with scrypt", f"salt {salt.hex()}, N={p['n']} (32 MiB of memory per guess), r=8, p=1 → {length}-byte key")
        key = Scrypt(salt=salt, length=length, n=p["n"], r=p["r"], p=p["p"]).derive(password.encode())
    elif kdf == "pbkdf2":
        p = {"iterations": 600_000}
        _t(trace, "Stretch the password with PBKDF2-HMAC-SHA256", f"salt {salt.hex()}, {p['iterations']:,} rounds → {length}-byte key")
        key = PBKDF2HMAC(hashes.SHA256(), length, salt, p["iterations"]).derive(password.encode())
    elif kdf == "argon2id":
        p = {"iterations": 3, "lanes": 4, "memory_kib": 65536}
        _t(trace, "Stretch the password with Argon2id", f"salt {salt.hex()}, 3 passes over 64 MiB, 4 lanes → {length}-byte key")
        key = Argon2id(salt=salt, length=length, iterations=p["iterations"], lanes=p["lanes"], memory_cost=p["memory_kib"]).derive(password.encode())
    else:
        raise PkiError("Unknown key derivation.")
    _t(trace, "Key ready", _red(key))
    return key, p


def _check_params(kdf: str, p: dict) -> dict:
    """Parameters come from the message, which anyone could have written, so cap them to stop a message from demanding gigabytes."""
    if kdf == "scrypt":
        return {"n": min(int(p.get("n", SCRYPT_N)), 2 ** 17), "r": 8, "p": 1}
    if kdf == "pbkdf2":
        return {"iterations": min(int(p.get("iterations", 600_000)), 2_000_000)}
    if kdf == "argon2id":
        return {"iterations": min(int(p.get("iterations", 3)), 6), "lanes": min(int(p.get("lanes", 4)), 8), "memory_kib": min(int(p.get("memory_kib", 65536)), 262144)}
    raise PkiError("Unknown key derivation.")


def _aad(alg: str, extra: str = "") -> bytes:
    return f"aegis-v2:{alg}:{extra}".encode()


def _seal_with(alg: str, key: bytes, nonce: bytes, data: bytes, aad: bytes, trace=None) -> tuple[bytes, bytes | None]:
    if alg in ("aes-256-gcm", "aes-128-gcm"):
        ct = AESGCM(key).encrypt(nonce, data, aad)
        _t(trace, f"Encrypt and authenticate with {CIPHERS[alg]['label']}", f"nonce {nonce.hex()}; {len(data)} bytes in → {len(ct) - 16} bytes of ciphertext + 16-byte authentication tag")
        return ct, None
    if alg == "chacha20-poly1305":
        ct = ChaCha20Poly1305(key).encrypt(nonce, data, aad)
        _t(trace, "Encrypt and authenticate with ChaCha20-Poly1305", f"nonce {nonce.hex()}; {len(data)} bytes in → {len(ct) - 16} bytes + 16-byte Poly1305 tag")
        return ct, None
    if alg == "aes-256-cbc-hmac":
        ek, mk = key[:32], key[32:]
        padder = sympadding.PKCS7(128).padder()
        padded = padder.update(data) + padder.finalize()
        _t(trace, "Pad to the 16-byte block size (PKCS#7)", f"{len(data)} → {len(padded)} bytes")
        enc = Cipher(algorithms.AES(ek), modes.CBC(nonce)).encryptor()
        ct = enc.update(padded) + enc.finalize()
        _t(trace, "Encrypt with AES-256 in CBC mode", f"IV {nonce.hex()}; each block is mixed with the previous ciphertext block")
        mac = _hmac.new(mk, aad + nonce + ct, hashlib.sha256).digest()
        _t(trace, "Authenticate: HMAC-SHA256 over IV and ciphertext (encrypt-then-MAC)", f"tag {mac.hex()[:32]}…")
        return ct, mac
    if alg == "aes-256-ctr":
        enc = Cipher(algorithms.AES(key), modes.CTR(nonce)).encryptor()
        ct = enc.update(data) + enc.finalize()
        _t(trace, "Encrypt with AES-256 in CTR mode (no authentication)", f"counter block {nonce.hex()}; ciphertext is the data XOR a keystream, so ciphertext length equals data length ({len(ct)} bytes)")
        return ct, None
    raise PkiError("Unknown cipher.")


def _open_with(alg: str, key: bytes, nonce: bytes, ct: bytes, mac: bytes | None, aad: bytes, trace=None) -> bytes:
    if alg in ("aes-256-gcm", "aes-128-gcm", "chacha20-poly1305"):
        _t(trace, f"Check the authentication tag, then decrypt with {CIPHERS[alg]['label']}", "one wrong bit anywhere in the data, nonce or header and nothing is returned")
        c = ChaCha20Poly1305(key) if alg == "chacha20-poly1305" else AESGCM(key)
        out = c.decrypt(nonce, ct, aad)
        _t(trace, "Tag verified", f"{len(out)} bytes recovered", )
        return out
    if alg == "aes-256-cbc-hmac":
        ek, mk = key[:32], key[32:]
        want = _hmac.new(mk, aad + nonce + ct, hashlib.sha256).digest()
        ok = mac is not None and _hmac.compare_digest(want, mac)
        _t(trace, "Check the HMAC before touching the ciphertext", "matches" if ok else "MISMATCH: the message was altered or the key is wrong, so decryption is refused")
        if not ok:
            raise InvalidTag()
        dec = Cipher(algorithms.AES(ek), modes.CBC(nonce)).decryptor()
        padded = dec.update(ct) + dec.finalize()
        un = sympadding.PKCS7(128).unpadder()
        out = un.update(padded) + un.finalize()
        _t(trace, "Decrypt with AES-256-CBC and remove the padding", f"{len(out)} bytes recovered")
        return out
    if alg == "aes-256-ctr":
        dec = Cipher(algorithms.AES(key), modes.CTR(nonce)).decryptor()
        out = dec.update(ct) + dec.finalize()
        _t(trace, "Decrypt with AES-256-CTR", "there is no tag to check, so this never fails: a wrong key or an altered message just yields different bytes")
        return out
    raise PkiError("Unknown cipher.")


# -------------------------------------------------------------------- hash
def digest(data: bytes, algo: str, key: bytes | None = None, trace=None) -> str:
    if algo not in ("sha256", "sha384", "sha512", "sha3_256", "md5", "sha1"):
        raise PkiError("Unknown algorithm.")
    if key is not None:
        _t(trace, f"HMAC-{algo.upper().replace('_', '-')}", f"mix a {len(key)}-byte secret key into the hash of {len(data)} bytes; without the key nobody can reproduce it")
        out = _hmac.new(key, data, getattr(hashlib, algo)).hexdigest()
    else:
        _t(trace, f"{algo.upper().replace('_', '-')} of {len(data)} bytes", "the data is processed in blocks and folded into a fixed-size fingerprint")
        out = hashlib.new(algo, data).hexdigest()
    _t(trace, "Digest", out)
    return out


# -------------------------------------------------------------------- sign
def sign(conn, serial: str, data: bytes, trace=None, user: dict | None = None) -> dict:
    if len(data) > MAX_PLAIN:
        raise PkiError("Too large (limit 5 MB).")
    r = get(conn, serial)
    if user is not None and not may_use(r, user):
        raise PkiError("That certificate was issued by someone else and not shared, so only they and administrators can sign with it.")
    st = _state(r)
    _t(trace, f"Look up certificate {r['cn']}", f"serial {r['serial'][:16]}…, state: {st}")
    if st != "valid":
        raise PkiError(f"This certificate is {st}, so it cannot sign.")
    chk = check_cert(conn, r["pem"], "signing")
    _t(trace, "Check it is allowed to sign", "yes" if chk["valid"] else "no")
    if not chk["valid"]:
        raise PkiError("This certificate is not allowed to sign: " + "; ".join(c["detail"] for c in chk["checks"] if not c["ok"]))
    h = hashlib.sha256(data).hexdigest()
    _t(trace, "Hash the data with SHA-256", h)
    key = _key_of(r)
    _t(trace, "Unseal the private key", "decrypted from the database with the master key; it is never sent anywhere")
    if isinstance(key, rsa.RSAPrivateKey):
        sig, alg = key.sign(data, padding.PSS(padding.MGF1(hashes.SHA256()), padding.PSS.MAX_LENGTH), hashes.SHA256()), "RSA-PSS-SHA256"
        _t(trace, "Sign with RSA-PSS", "the hash is padded with a random salt, then raised to the private exponent; PSS makes the signature different every time")
    else:
        sig, alg = key.sign(data, ec.ECDSA(hashes.SHA256())), "ECDSA-P256-SHA256"
        _t(trace, "Sign with ECDSA on curve P-256", "a fresh random number k is used once; the signature is the pair (r, s)")
    _t(trace, "Signature", f"{len(sig)} bytes: {sig.hex()[:48]}…")
    return {"algorithm": alg, "signature": _b64(sig), "sha256": h, "signer": r["cn"], "serial": r["serial"], "certificate": r["pem"], "signed_at": time.time()}


def verify(conn, data: bytes, signature_b64: str, cert_pem: str, trace=None) -> dict:
    """Two separate questions: does this signature match this data under this key, and should the key's certificate be trusted."""
    cert = _load_cert(cert_pem)
    sig = _unb64(signature_b64)
    pub = cert.public_key()
    _t(trace, "Hash the data you received with SHA-256", hashlib.sha256(data).hexdigest())
    ok, why = False, ""
    try:
        if isinstance(pub, rsa.RSAPublicKey):
            pub.verify(sig, data, padding.PSS(padding.MGF1(hashes.SHA256()), padding.PSS.MAX_LENGTH), hashes.SHA256())
        else:
            pub.verify(sig, data, ec.ECDSA(hashes.SHA256()))
        ok = True
        _t(trace, "Check the signature with the signer's public key", "MATCH: only the holder of the private key could have produced this for exactly this data")
    except InvalidSignature:
        why = "The signature does not match this data. Either the data was changed after signing, or a different key signed it."
        _t(trace, "Check the signature with the signer's public key", "NO MATCH: the data differs from what was signed, or another key signed it")
    trust = check_cert(conn, cert_pem, "signing")
    for c in trust["checks"]:
        _t(trace, c["name"], ("ok: " if c["ok"] else "FAILED: ") + c["detail"])
    return {"signature_valid": ok, "why": why, "certificate": trust, "trusted": ok and trust["valid"], "sha256": hashlib.sha256(data).hexdigest()}


# ----------------------------------------------------------------- encrypt
def _pick(alg: str, kdf: str):
    if alg not in CIPHERS:
        raise PkiError("Unknown cipher.")
    if kdf not in KDFS:
        raise PkiError("Unknown key derivation.")
    return CIPHERS[alg]


def encrypt_password(data: bytes, password: str, alg: str = "aes-256-gcm", kdf: str = "scrypt", trace=None) -> dict:
    c = _pick(alg, kdf)
    if len(data) > MAX_PLAIN:
        raise PkiError("Too large (limit 5 MB).")
    if len(password) < 8:
        raise PkiError("Use a password of at least 8 characters.")
    _t(trace, "Plan", f"cipher {c['label']} ({c['family']}), key from password with {KDFS[kdf]['label']}")
    salt, nonce = secrets.token_bytes(16), secrets.token_bytes(c["nonce"])
    _t(trace, "Draw a random salt and nonce", f"salt {salt.hex()} (so the same password gives a different key every time); nonce {nonce.hex()}")
    key, params = derive(kdf, password, salt, c["key"], trace=trace)
    ct, mac = _seal_with(alg, key, nonce, data, _aad(alg), trace)
    env = {"v": 2, "mode": "password", "alg": alg, "kdf": {"name": kdf, **params, "salt": _b64(salt)}, "nonce": _b64(nonce), "ct": _b64(ct)}
    if mac:
        env["mac"] = _b64(mac)
    if not c["safe"]:
        _t(trace, "Warning", "this cipher has no integrity protection; anyone who can edit the stored message can change the plaintext without being noticed")
    _t(trace, "Package", f"JSON envelope: algorithm, KDF settings, salt, nonce, ciphertext{', MAC' if mac else ''} ({len(json.dumps(env))} characters)")
    return env


def encrypt_cert(conn, data: bytes, cert_pem: str, alg: str = "aes-256-gcm", trace=None) -> dict:
    c = _pick(alg, "scrypt")
    if len(data) > MAX_PLAIN:
        raise PkiError("Too large (limit 5 MB).")
    chk = check_cert(conn, cert_pem, "encryption")
    _t(trace, f"Check the recipient's certificate ({chk['subject']})", "trusted, in date, not revoked, allowed to encrypt" if chk["valid"] else "REJECTED")
    if not chk["valid"]:
        raise PkiError("The recipient certificate is not trusted: " + "; ".join(x["detail"] for x in chk["checks"] if not x["ok"]))
    pub = _load_cert(cert_pem).public_key()
    cek, nonce = secrets.token_bytes(c["key"]), secrets.token_bytes(c["nonce"])
    _t(trace, f"Draw a fresh random {c['key'] * 8}-bit content key and nonce", f"key {_red(cek)}; nonce {nonce.hex()}")
    out = {"v": 2, "mode": "certificate", "alg": alg, "recipient": chk["serial"], "nonce": _b64(nonce)}
    if isinstance(pub, rsa.RSAPublicKey):
        out["wrap"] = {"name": "RSA-OAEP-SHA256", "key": _b64(pub.encrypt(cek, padding.OAEP(padding.MGF1(hashes.SHA256()), hashes.SHA256(), None)))}
        _t(trace, "Wrap the content key for the recipient with RSA-OAEP", f"only their private key can unwrap it; wrapped key is {len(out['wrap']['key']) * 3 // 4} bytes")
    else:
        eph = ec.generate_private_key(ec.SECP256R1())
        shared = eph.exchange(ec.ECDH(), pub)
        kek = HKDF(hashes.SHA256(), 32, None, b"aegis-ecies-v1").derive(shared)
        n2 = secrets.token_bytes(12)
        out["wrap"] = {"name": "ECDH-P256+HKDF+AES-GCM", "epk": _b64(eph.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)),
                       "nonce": _b64(n2), "key": _b64(AESGCM(kek).encrypt(n2, cek, b"aegis-wrap"))}
        _t(trace, "Agree a shared secret with ECDH", "a throwaway key pair is made; its public half goes in the message, so the recipient can compute the same secret with their private key")
        _t(trace, "Derive a wrapping key with HKDF and wrap the content key with AES-GCM", _red(kek))
    ct, mac = _seal_with(alg, cek, nonce, data, _aad(alg, chk["serial"]), trace)
    out["ct"] = _b64(ct)
    if mac:
        out["mac"] = _b64(mac)
    _t(trace, "Package", f"JSON envelope for certificate {chk['serial'][:12]}…")
    return out


def decrypt(conn, env: dict, password: str = "", serial: str = "", trace=None, user: dict | None = None) -> bytes:
    try:
        mode, alg = env["mode"], env["alg"]
        if alg not in CIPHERS:
            raise PkiError("This message uses a cipher this tool does not support.")
        c = CIPHERS[alg]
        nonce, ct = _unb64(env["nonce"]), _unb64(env["ct"])
        mac = _unb64(env["mac"]) if env.get("mac") else None
        _t(trace, "Read the envelope", f"mode {mode}, cipher {c['label']}, {len(ct)} bytes of ciphertext")
        if mode == "password":
            k = env["kdf"]
            name = k.get("name")
            params = _check_params(name, k)
            key, _ = derive(name, password, _unb64(k["salt"]), c["key"], params, trace)
            return _open_with(alg, key, nonce, ct, mac, _aad(alg), trace)
        if mode == "certificate":
            r = get(conn, serial or env["recipient"])
            if r["serial"] != env["recipient"]:
                raise PkiError("This message was encrypted for a different certificate.")
            if user is not None and not may_use(r, user):
                raise PkiError("This message is for a certificate issued by someone else and not shared, so only they and administrators can open it.")
            _t(trace, f"Find the recipient's private key ({r['cn']})", "unsealed from the database")
            key = _key_of(r)
            w = env["wrap"]
            if w["name"] == "RSA-OAEP-SHA256":
                cek = key.decrypt(_unb64(w["key"]), padding.OAEP(padding.MGF1(hashes.SHA256()), hashes.SHA256(), None))
                _t(trace, "Unwrap the content key with RSA-OAEP", _red(cek))
            else:
                epk = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), _unb64(w["epk"]))
                kek = HKDF(hashes.SHA256(), 32, None, b"aegis-ecies-v1").derive(key.exchange(ec.ECDH(), epk))
                cek = AESGCM(kek).decrypt(_unb64(w["nonce"]), _unb64(w["key"]), b"aegis-wrap")
                _t(trace, "Recompute the ECDH secret and unwrap the content key", _red(cek))
            return _open_with(alg, cek, nonce, ct, mac, _aad(alg, r["serial"]), trace)
    except PkiError:
        raise
    except InvalidTag as e:
        _t(trace, "Refused", "the password or key is wrong, or the message was altered")
        raise PkiError("Decryption failed: the password or key is wrong, or the message was altered. Authenticated encryption refuses to return anything in either case.") from e
    except (KeyError, TypeError, ValueError) as e:
        raise PkiError("That is not a message this tool produced, or it is damaged.") from e
    raise PkiError("Unknown message mode.")
