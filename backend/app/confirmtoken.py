"""Single-use proof that someone just confirmed it is them, by any method.

Sensitive actions (a backup, an API key, deleting your data, changing how you sign in) used to ask for the account password and nothing else.
They now accept either the password or one of these tokens, which /api/auth/confirm hands out after a password, a passkey, an authenticator
code, an e-mail code or a phone code. A token belongs to one user, lives five minutes and works once, so it carries no more power than
typing the password at that moment would have.

It travels in the field the password used to travel in, prefixed, so no endpoint had to change shape. A real password that happens to start
with the prefix still works: if the text is not a live token for this user it is checked as a password like any other.
"""
import secrets
import time

from . import db

PREFIX = "aegis-confirm:"
TTL = 300
KIND = "confirm"


def issue(conn, user_id: int) -> str:
    token = secrets.token_urlsafe(24)
    now = time.time()
    conn.execute("DELETE FROM challenges WHERE exp < ?", (now,))
    conn.execute("INSERT INTO challenges (token, kind, user_id, challenge, exp) VALUES (?,?,?,?,?)", (token, KIND, user_id, "ok", now + TTL))
    conn.commit()
    return token


def consume(conn, user_id: int, text: str) -> bool:
    """True once for a live token that was issued to this user; the token is spent either way."""
    if not text or not text.startswith(PREFIX):
        return False
    token = text[len(PREFIX):][:100]
    row = db.one(conn, "SELECT * FROM challenges WHERE token=? AND kind=?", (token, KIND))
    if row:
        conn.execute("DELETE FROM challenges WHERE token=?", (token,))
        conn.commit()
    return bool(row and row["user_id"] == user_id and row["exp"] >= time.time())
