"""PostgreSQL backend that presents the small part of the sqlite3 connection API the application uses.

The application is written in portable SQL with a few SQLite habits (`?` placeholders, INSERT OR REPLACE / IGNORE, `lastrowid`,
`PRAGMA`). Rather than scatter dialect branches through every module, this adapter translates those habits at the boundary, so
the same code and the same tests run on either database. Anything it cannot translate raises instead of guessing.
"""
import re
import threading

import psycopg
from psycopg_pool import ConnectionPool

IntegrityError = psycopg.errors.IntegrityError

_pool: ConnectionPool | None = None
_pool_lock = threading.Lock()
_meta_lock = threading.Lock()
_PK: dict = {}      # table -> primary-key columns
_COLS: dict = {}    # table -> column order (for INSERT without a column list)
_SERIAL: set = set()  # tables whose `id` is generated, so INSERT can return it as lastrowid


def pool(url: str) -> ConnectionPool:
    global _pool
    with _pool_lock:
        if _pool is None:
            _pool = ConnectionPool(url, min_size=2, max_size=int(__import__("os").environ.get("PG_POOL_MAX", "80")), kwargs={"autocommit": False}, open=True, timeout=20)
        return _pool


# ---------------------------------------------------------------- schema
def schema(sql: str) -> list:
    """Translate the SQLite schema script into PostgreSQL statements."""
    out = []
    for stmt in (s.strip() for s in sql.split(";")):
        if not stmt:
            continue
        stmt = re.sub(r"\bINTEGER PRIMARY KEY CHECK", "INTEGER_FIXED_PK CHECK", stmt)
        stmt = re.sub(r"\bINTEGER PRIMARY KEY\b", "SERIAL PRIMARY KEY", stmt)
        stmt = stmt.replace("INTEGER_FIXED_PK", "INTEGER PRIMARY KEY")
        stmt = re.sub(r"\bREAL\b", "DOUBLE PRECISION", stmt)
        stmt = re.sub(r"TEXT NOT NULL UNIQUE COLLATE NOCASE", "CITEXT NOT NULL UNIQUE", stmt)
        out.append(stmt)
    return out


def _learn(stmt: str) -> None:
    m = re.match(r"CREATE TABLE IF NOT EXISTS (\w+) \((.*)\)\s*$", stmt, re.S)
    if not m:
        return
    table, body = m.group(1), m.group(2)
    cols, pks = [], []
    for part in re.split(r",\s*(?![^()]*\))", body):
        part = part.strip()
        if part.upper().startswith("PRIMARY KEY"):
            pks += [c.strip() for c in part[part.index("(") + 1:part.rindex(")")].split(",")]
            continue
        name = part.split()[0]
        cols.append(name)
        if "PRIMARY KEY" in part.upper():
            pks.append(name)
        if re.match(r"id SERIAL PRIMARY KEY", part):  # only a column called id is returned as lastrowid (audit_anchors keys on seq, which the caller supplies)
            _SERIAL.add(table)
    _COLS[table], _PK[table] = cols, pks


# ---------------------------------------------------------------- SQL translation
def _placeholders(sql: str, named: bool = False) -> str:
    """`?` -> `%s` (and `:name` -> `%(name)s` for dict parameters), leaving string literals alone and escaping literal percent signs."""
    out, i, quote = [], 0, False
    while i < len(sql):
        c = sql[i]
        m = re.match(r":(\w+)", sql[i:]) if (named and c == ":" and not quote and (i == 0 or sql[i - 1] != ":")) else None
        if m:
            out.append(f"%({m.group(1)})s")
            i += len(m.group(0))
            continue
        if c == "'":
            quote = not quote
            out.append(c)
        elif quote:
            out.append("%%" if c == "%" else c)
        elif c == "?":
            out.append("%s")
        elif c == "%":
            out.append("%%")
        else:
            out.append(c)
        i += 1
    return "".join(out)


_INS = re.compile(r"^\s*INSERT\s+OR\s+(REPLACE|IGNORE)\s+INTO\s+(\w+)\s*(\(([^)]*)\))?\s*(VALUES.*)$", re.S | re.I)


def translate(sql: str, named: bool = False):
    """Return (postgres_sql, wants_returning_id)."""
    s = sql.strip()
    if s.upper().startswith("PRAGMA"):
        return None, False
    m = _INS.match(s)
    if m:
        mode, table, _, collist, rest = m.groups()
        cols = [c.strip() for c in collist.split(",")] if collist else _COLS[table]
        head = f"INSERT INTO {table} ({', '.join(cols)}) {rest}"
        if mode.upper() == "IGNORE":
            return _placeholders(head + " ON CONFLICT DO NOTHING"), False
        pk = _PK[table]
        sets = ", ".join(f"{c}=EXCLUDED.{c}" for c in cols if c not in pk)
        return _placeholders(head + f" ON CONFLICT ({', '.join(pk)}) DO " + (f"UPDATE SET {sets}" if sets else "NOTHING")), False
    tm = re.match(r"^\s*INSERT\s+INTO\s+(\w+)", s, re.I)
    returning = bool(tm and tm.group(1) in _SERIAL and "ON CONFLICT" not in s.upper() and "RETURNING" not in s.upper())
    return _placeholders(s + (" RETURNING id" if returning else ""), named), returning


# ---------------------------------------------------------------- rows and cursor
class Row:
    """Behaves like sqlite3.Row: index by name or position, iterate values, dict(row)."""
    __slots__ = ("_names", "_vals", "_ix")

    def __init__(self, names, vals):
        self._names, self._vals = names, vals
        self._ix = None

    def __getitem__(self, k):
        if isinstance(k, (int, slice)):
            return self._vals[k]
        if self._ix is None:
            self._ix = {n: i for i, n in enumerate(self._names)}
        return self._vals[self._ix[k]]

    def keys(self):
        return list(self._names)

    def __iter__(self):
        return iter(self._vals)

    def __len__(self):
        return len(self._vals)


def _row_factory(cursor):
    names = [c.name for c in cursor.description] if cursor.description else []
    return lambda vals: Row(names, vals)


class Cursor:
    def __init__(self, cur, lastrowid=None):
        self._cur, self.lastrowid = cur, lastrowid

    @property
    def rowcount(self):
        return self._cur.rowcount

    def fetchone(self):
        return self._cur.fetchone() if self._cur.description else None

    def fetchall(self):
        return self._cur.fetchall() if self._cur.description else []

    def __iter__(self):
        return iter(self.fetchall())


class Conn:
    def __init__(self, raw, owner):
        self._raw, self._pool = raw, owner
        raw.row_factory = _row_factory
        self.row_factory = None

    def execute(self, sql, args=()):
        pg, returning = translate(sql, isinstance(args, dict))
        if pg is None:
            return Cursor(self._raw.cursor())
        cur = self._raw.execute(pg, args if isinstance(args, dict) else tuple(args))
        last = None
        if returning:
            r = cur.fetchone()
            last = r[0] if r else None
        return Cursor(cur, last)

    def executemany(self, sql, seq):
        for args in seq:
            self.execute(sql, args)

    def executescript(self, sql):
        for stmt in schema(sql):
            _learn(stmt)
            self._raw.execute(stmt)
        self._raw.commit()

    def commit(self):
        self._raw.commit()

    def rollback(self):
        self._raw.rollback()

    def close(self):
        try:
            self._raw.rollback()
        finally:
            self._pool.putconn(self._raw)

    def advisory(self, key: int):
        """Transaction-scoped advisory lock: serialises a check-then-write across processes until commit or rollback."""
        self._raw.execute("SELECT pg_advisory_xact_lock(%s)", (key,))

    def lock_chain(self):
        self.advisory(7461)

    def columns(self, table):
        return {r[0] for r in self._raw.execute("SELECT column_name FROM information_schema.columns WHERE table_name=%s", (table,))}

    def backup(self, _):
        raise NotImplementedError("Use pg_dump for PostgreSQL backups.")


def connect(url: str) -> Conn:
    p = pool(url)
    return Conn(p.getconn(), p)


class init_lock:
    """Held while creating the schema, so workers that start together take turns instead of racing on CREATE EXTENSION / CREATE TABLE."""

    def __init__(self, url: str):
        self.url = url

    def __enter__(self):
        self.c = psycopg.connect(self.url, autocommit=True)
        self.c.execute("SELECT pg_advisory_lock(7460)")
        self.c.execute("CREATE EXTENSION IF NOT EXISTS citext")
        return self

    def __exit__(self, *exc):
        try:
            self.c.execute("SELECT pg_advisory_unlock(7460)")
        finally:
            self.c.close()
