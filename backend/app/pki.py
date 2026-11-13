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
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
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


def _store(conn, cert, key, kind, cn, algo, usage):
    pem = cert.public_bytes(serialization.Encoding.PEM).decode()
    sealed = crypto.seal(_pem_key(key), b"pki:" + format(cert.serial_number, "x").encode()) if key is not None else ""
    conn.execute("INSERT INTO pki_certs (serial, kind, cn, algo, usage, pem, key_sealed, fp, not_before, not_after, issued, revoked, reason) VALUES (?,?,?,?,?,?,?,?,?,?,?,NULL,'')",
                 (format(cert.serial_number, "x"), kind, cn, algo, usage, pem, sealed, fingerprint(cert), cert.not_valid_before_utc.timestamp(), cert.not_valid_after_utc.timestamp(), time.time()))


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


def public(r: dict) -> dict:
    c = _load_cert(r["pem"])
    ext = {}
    try:
        ext["san"] = [str(x.value) for x in c.extensions.get_extension_for_class(x509.SubjectAlternativeName).value]
    except x509.ExtensionNotFound:
        ext["san"] = []
    return {"serial": r["serial"], "kind": r["kind"], "cn": r["cn"], "algo": r["algo"], "algo_label": ALGOS.get(r["algo"], r["algo"]), "usage": r["usage"], "usage_label": USAGES.get(r["usage"], "Certificate authority"),
            "fingerprint": r["fp"], "not_before": r["not_before"], "not_after": r["not_after"], "issued": r["issued"], "revoked": r["revoked"], "reason": r["reason"], "state": _state(r),
            "issuer": c.issuer.rfc4514_string(), "subject": c.subject.rfc4514_string(), "has_key": bool(r["key_sealed"]), "san": ext["san"], "signature_algorithm": c.signature_hash_algorithm.name if c.signature_hash_algorithm else "",
            "pem": r["pem"]}


def status(conn) -> dict:
    ca = _ca(conn)
    rows = [public(_row(r)) for r in conn.execute("SELECT * FROM pki_certs WHERE kind='leaf' ORDER BY issued DESC").fetchall()]
    return {"ca": public(ca), "certs": rows, "usages": USAGES, "algos": ALGOS}


# ----------------------------------------------------------------- issuing
def issue(conn, cn: str, usage: str, algo: str, days: int, san: list[str]) -> dict:
    """A new certificate with a new key pair. Returns the certificate row and the PEM private key, which is shown once."""
    if usage not in USAGES:
        raise PkiError("Unknown usage.")
    ca = _ca(conn)
    ca_cert, ca_key = _load_cert(ca["pem"]), _ca_key(conn, ca)
    key = _gen_key(algo)
    cert = _build(cn, key.public_key(), usage, algo, days, san, ca_cert, ca_key)
    _store(conn, cert, key, "leaf", cn, algo, usage)
    row = get(conn, format(cert.serial_number, "x"))
    return {"cert": public(row), "private_key_pem": _pem_key(key).decode()}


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


# -------------------------------------------------------------------- hash
def digest(data: bytes, algo: str, key: bytes | None = None) -> str:
    if algo not in ("sha256", "sha384", "sha512", "sha3_256", "md5", "sha1"):
        raise PkiError("Unknown algorithm.")
    if key is not None:
        return _hmac.new(key, data, getattr(hashlib, algo)).hexdigest()
    return hashlib.new(algo, data).hexdigest()


# -------------------------------------------------------------------- sign
def sign(conn, serial: str, data: bytes) -> dict:
    if len(data) > MAX_PLAIN:
        raise PkiError("Too large (limit 5 MB).")
    r = get(conn, serial)
    st = _state(r)
    if st != "valid":
        raise PkiError(f"This certificate is {st}, so it cannot sign.")
    chk = check_cert(conn, r["pem"], "signing")
    if not chk["valid"]:
        raise PkiError("This certificate is not allowed to sign: " + "; ".join(c["detail"] for c in chk["checks"] if not c["ok"]))
    key = _key_of(r)
    if isinstance(key, rsa.RSAPrivateKey):
        sig, alg = key.sign(data, padding.PSS(padding.MGF1(hashes.SHA256()), padding.PSS.MAX_LENGTH), hashes.SHA256()), "RSA-PSS-SHA256"
    else:
        sig, alg = key.sign(data, ec.ECDSA(hashes.SHA256())), "ECDSA-P256-SHA256"
    return {"algorithm": alg, "signature": _b64(sig), "sha256": hashlib.sha256(data).hexdigest(), "signer": r["cn"], "serial": r["serial"], "certificate": r["pem"], "signed_at": time.time()}


def verify(conn, data: bytes, signature_b64: str, cert_pem: str) -> dict:
    """Two separate questions: does this signature match this data under this key, and should the key's certificate be trusted."""
    cert = _load_cert(cert_pem)
    sig = _unb64(signature_b64)
    pub = cert.public_key()
    ok, why = False, ""
    try:
        if isinstance(pub, rsa.RSAPublicKey):
            pub.verify(sig, data, padding.PSS(padding.MGF1(hashes.SHA256()), padding.PSS.MAX_LENGTH), hashes.SHA256())
        else:
            pub.verify(sig, data, ec.ECDSA(hashes.SHA256()))
        ok = True
    except InvalidSignature:
        why = "The signature does not match this data. Either the data was changed after signing, or a different key signed it."
    trust = check_cert(conn, cert_pem, "signing")
    return {"signature_valid": ok, "why": why, "certificate": trust, "trusted": ok and trust["valid"], "sha256": hashlib.sha256(data).hexdigest()}


# ----------------------------------------------------------------- encrypt
def encrypt_password(data: bytes, password: str) -> dict:
    if len(data) > MAX_PLAIN:
        raise PkiError("Too large (limit 5 MB).")
    if len(password) < 8:
        raise PkiError("Use a password of at least 8 characters.")
    salt, nonce = secrets.token_bytes(16), secrets.token_bytes(12)
    key = Scrypt(salt=salt, length=32, n=SCRYPT_N, r=8, p=1).derive(password.encode())
    ct = AESGCM(key).encrypt(nonce, data, b"aegis-pw-v1")
    return {"v": 1, "mode": "password", "alg": "AES-256-GCM", "kdf": {"name": "scrypt", "n": SCRYPT_N, "r": 8, "p": 1, "salt": _b64(salt)}, "nonce": _b64(nonce), "ct": _b64(ct)}


def encrypt_cert(conn, data: bytes, cert_pem: str) -> dict:
    if len(data) > MAX_PLAIN:
        raise PkiError("Too large (limit 5 MB).")
    chk = check_cert(conn, cert_pem, "encryption")
    if not chk["valid"]:
        raise PkiError("The recipient certificate is not trusted: " + "; ".join(c["detail"] for c in chk["checks"] if not c["ok"]))
    pub = _load_cert(cert_pem).public_key()
    cek, nonce = secrets.token_bytes(32), secrets.token_bytes(12)
    out = {"v": 1, "mode": "certificate", "alg": "AES-256-GCM", "recipient": chk["serial"], "nonce": _b64(nonce)}
    if isinstance(pub, rsa.RSAPublicKey):
        out["wrap"] = {"name": "RSA-OAEP-SHA256", "key": _b64(pub.encrypt(cek, padding.OAEP(padding.MGF1(hashes.SHA256()), hashes.SHA256(), None)))}
    else:
        eph = ec.generate_private_key(ec.SECP256R1())
        shared = eph.exchange(ec.ECDH(), pub)
        kek = HKDF(hashes.SHA256(), 32, None, b"aegis-ecies-v1").derive(shared)
        n2 = secrets.token_bytes(12)
        out["wrap"] = {"name": "ECDH-P256+HKDF+AES-GCM", "epk": _b64(eph.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)),
                       "nonce": _b64(n2), "key": _b64(AESGCM(kek).encrypt(n2, cek, b"aegis-wrap"))}
    out["ct"] = _b64(AESGCM(cek).encrypt(nonce, data, b"aegis-cert-v1:" + chk["serial"].encode()))
    return out


def decrypt(conn, env: dict, password: str = "", serial: str = "") -> bytes:
    try:
        mode = env["mode"]
        nonce, ct = _unb64(env["nonce"]), _unb64(env["ct"])
        if mode == "password":
            k = env["kdf"]
            if k.get("name") != "scrypt" or int(k["n"]) > 2 ** 17:
                raise PkiError("Unsupported key derivation.")
            key = Scrypt(salt=_unb64(k["salt"]), length=32, n=int(k["n"]), r=int(k["r"]), p=int(k["p"])).derive(password.encode())
            return AESGCM(key).decrypt(nonce, ct, b"aegis-pw-v1")
        if mode == "certificate":
            r = get(conn, serial or env["recipient"])
            if r["serial"] != env["recipient"]:
                raise PkiError("This message was encrypted for a different certificate.")
            key = _key_of(r)
            w = env["wrap"]
            if w["name"] == "RSA-OAEP-SHA256":
                cek = key.decrypt(_unb64(w["key"]), padding.OAEP(padding.MGF1(hashes.SHA256()), hashes.SHA256(), None))
            else:
                epk = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), _unb64(w["epk"]))
                kek = HKDF(hashes.SHA256(), 32, None, b"aegis-ecies-v1").derive(key.exchange(ec.ECDH(), epk))
                cek = AESGCM(kek).decrypt(_unb64(w["nonce"]), _unb64(w["key"]), b"aegis-wrap")
            return AESGCM(cek).decrypt(nonce, ct, b"aegis-cert-v1:" + r["serial"].encode())
    except PkiError:
        raise
    except InvalidTag as e:
        raise PkiError("Decryption failed: the password or key is wrong, or the message was altered. AES-GCM refuses to return anything in either case.") from e
    except (KeyError, TypeError, ValueError) as e:
        raise PkiError("That is not a message this tool produced, or it is damaged.") from e
    raise PkiError("Unknown message mode.")
