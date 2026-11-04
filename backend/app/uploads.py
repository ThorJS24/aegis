"""Evidence file uploads: a strict allow-list, content checks, encryption at rest, a recorded SHA-256 and an optional ClamAV scan.

Nothing the uploader controls decides how a file is stored or served: the stored name is random, the type comes from the
content (not the file name or the browser's claim), downloads are always attachments with `nosniff`, and the bytes are
re-hashed on every download so tampering on disk is noticed.
"""
import hashlib
import io
import os
import re
import secrets
import socket
import struct
import zipfile

from . import config, crypto

MAX_BYTES = int(os.environ.get("SECUREAPP_MAX_UPLOAD_MB", "10")) * 1024 * 1024
OFFICE = {"docx", "xlsx", "pptx"}
TEXT = {"txt", "csv", "md", "log", "json"}
# extension -> (media type served on download, human label)
ALLOWED = {
    "pdf": ("application/pdf", "PDF"), "png": ("image/png", "PNG image"), "jpg": ("image/jpeg", "JPEG image"), "jpeg": ("image/jpeg", "JPEG image"),
    "txt": ("text/plain; charset=utf-8", "Text"), "csv": ("text/csv; charset=utf-8", "CSV"), "md": ("text/plain; charset=utf-8", "Markdown"),
    "log": ("text/plain; charset=utf-8", "Log"), "json": ("application/json", "JSON"),
    "docx": ("application/vnd.openxmlformats-officedocument.wordprocessingml.document", "Word"),
    "xlsx": ("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", "Excel"),
    "pptx": ("application/vnd.openxmlformats-officedocument.presentationml.presentation", "PowerPoint"),
}
MAGIC = {"pdf": b"%PDF-", "png": b"\x89PNG\r\n\x1a\n", "jpg": b"\xff\xd8\xff", "jpeg": b"\xff\xd8\xff"}
MAX_UNZIPPED = 100 * 1024 * 1024  # guards against zip bombs inside Office files


class Rejected(ValueError):
    pass


def clean_name(name: str) -> str:
    name = os.path.basename(name.replace("\\", "/"))
    name = re.sub(r"[\x00-\x1f\x7f<>:\"|?*]", "", name).strip(" .")
    if not name:
        raise Rejected("The file needs a name.")
    return name[:120]


def extension(name: str) -> str:
    ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
    if ext not in ALLOWED:
        raise Rejected("This file type is not accepted. Allowed: " + ", ".join(sorted(ALLOWED)) + ".")
    return ext


def check_content(ext: str, data: bytes) -> None:
    """The bytes must really be what the extension claims."""
    if not data:
        raise Rejected("The file is empty.")
    if len(data) > MAX_BYTES:
        raise Rejected(f"The file is larger than {MAX_BYTES // 1024 // 1024} MB.")
    if ext in MAGIC and not data.startswith(MAGIC[ext]):
        raise Rejected(f"This does not look like a real .{ext} file.")
    if ext in TEXT:
        if b"\x00" in data:
            raise Rejected("This does not look like a text file.")
        try:
            data.decode("utf-8")
        except UnicodeDecodeError:
            raise Rejected("Text files must be UTF-8.")
    if ext in OFFICE:
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                names = z.namelist()
                if "[Content_Types].xml" not in names:
                    raise Rejected(f"This does not look like a real .{ext} file.")
                if sum(i.file_size for i in z.infolist()) > MAX_UNZIPPED:
                    raise Rejected("The file expands to an unreasonable size.")
                if any(n.lower().endswith((".exe", ".dll", ".bat", ".cmd", ".scr")) for n in names) or "vbaProject.bin" in " ".join(names):
                    raise Rejected("Files with macros or embedded programs are not accepted.")
        except zipfile.BadZipFile:
            raise Rejected(f"This does not look like a real .{ext} file.")


def scanner() -> str:
    return "clamav" if os.environ.get("CLAMAV_HOST") else "none"


def scan(data: bytes) -> str:
    """Send the bytes to clamd if one is configured. Returns 'clean' or 'none' (no scanner); raises Rejected for a finding.
    A configured scanner that cannot be reached fails closed, because accepting unscanned files would defeat its purpose."""
    host = os.environ.get("CLAMAV_HOST")
    if not host:
        return "none"
    try:
        with socket.create_connection((host, int(os.environ.get("CLAMAV_PORT", "3310"))), timeout=10) as s:
            s.sendall(b"zINSTREAM\0")
            for i in range(0, len(data), 64 * 1024):
                chunk = data[i:i + 64 * 1024]
                s.sendall(struct.pack("!I", len(chunk)) + chunk)
            s.sendall(struct.pack("!I", 0))
            reply = b""
            while not reply.endswith(b"\0") and len(reply) < 4096:
                part = s.recv(1024)
                if not part:
                    break
                reply += part
    except OSError as e:
        raise Rejected("The malware scanner is unavailable, so the file was not accepted. Try again shortly.") from e
    text = reply.decode("utf-8", "replace").strip("\0 \n")
    if text.endswith("OK"):
        return "clean"
    if "FOUND" in text:
        raise Rejected("The malware scanner flagged this file, so it was not stored.")
    raise Rejected("The malware scanner returned an unexpected answer, so the file was not accepted.")


def _aes():
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    return AESGCM(crypto.master_key())


def write(data: bytes) -> tuple:
    config.UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
    stored = secrets.token_hex(16)
    nonce = secrets.token_bytes(12)
    blob = nonce + _aes().encrypt(nonce, data, stored.encode())  # the file name is bound in, so blobs cannot be swapped
    tmp = config.UPLOAD_DIR / (stored + ".tmp")
    tmp.write_bytes(blob)
    os.replace(tmp, config.UPLOAD_DIR / stored)
    return stored, hashlib.sha256(data).hexdigest()


def read(stored: str) -> bytes:
    if not re.fullmatch(r"[0-9a-f]{32}", stored):
        raise FileNotFoundError(stored)
    blob = (config.UPLOAD_DIR / stored).read_bytes()
    return _aes().decrypt(blob[:12], blob[12:], stored.encode())


def remove(stored: str) -> None:
    if re.fullmatch(r"[0-9a-f]{32}", stored):
        try:
            (config.UPLOAD_DIR / stored).unlink()
        except FileNotFoundError:
            pass
