import sqlite3

from . import config
from .config import DB_PATH

IS_PG = config.DATABASE_URL.startswith(("postgres://", "postgresql://"))
if IS_PG:
    from . import dbpg
    IntegrityError = (sqlite3.IntegrityError, dbpg.IntegrityError)
else:
    IntegrityError = sqlite3.IntegrityError
BACKEND = "postgresql" if IS_PG else "sqlite"

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY, username TEXT NOT NULL UNIQUE COLLATE NOCASE, pw_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'viewer', totp_sealed TEXT, mfa_enabled INTEGER NOT NULL DEFAULT 0,
    last_totp_step INTEGER NOT NULL DEFAULT 0, failed INTEGER NOT NULL DEFAULT 0,
    locked_until REAL NOT NULL DEFAULT 0, created REAL NOT NULL);
CREATE TABLE IF NOT EXISTS sessions (
    sid_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    csrf TEXT NOT NULL, created REAL NOT NULL, last_seen REAL NOT NULL, pending_mfa INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS org (
    id INTEGER PRIMARY KEY CHECK (id = 1), name TEXT NOT NULL, kind TEXT NOT NULL, size TEXT NOT NULL,
    tags TEXT NOT NULL, created REAL NOT NULL);
CREATE TABLE IF NOT EXISTS answers (
    control_id TEXT PRIMARY KEY, level INTEGER NOT NULL, note TEXT NOT NULL DEFAULT '',
    updated REAL NOT NULL, updated_by TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS risk_overrides (
    risk_id TEXT PRIMARY KEY, likelihood INTEGER, impact INTEGER, status TEXT NOT NULL DEFAULT 'open',
    owner TEXT NOT NULL DEFAULT '', note TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY, ts REAL NOT NULL, source TEXT NOT NULL, kind TEXT NOT NULL, severity INTEGER NOT NULL,
    actor TEXT, ip TEXT, msg TEXT NOT NULL, data TEXT NOT NULL DEFAULT '{}', sim INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY, ts REAL NOT NULL, rule TEXT NOT NULL, title TEXT NOT NULL, severity INTEGER NOT NULL,
    tactic TEXT, technique TEXT, risk_id TEXT, status TEXT NOT NULL DEFAULT 'new', score REAL NOT NULL DEFAULT 0,
    event_ids TEXT NOT NULL DEFAULT '[]', summary TEXT NOT NULL, entity TEXT, incident_id INTEGER, sim INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY, ts_open REAL NOT NULL, ts_close REAL, title TEXT NOT NULL, severity INTEGER NOT NULL,
    status TEXT NOT NULL DEFAULT 'open', alert_ids TEXT NOT NULL DEFAULT '[]', personal_data INTEGER NOT NULL DEFAULT 0,
    certin_deadline REAL, dpdp_deadline REAL, certin_reported REAL, dpdp_reported REAL,
    checklist TEXT NOT NULL DEFAULT '[]', notes TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS devices (
    id TEXT PRIMARY KEY, name TEXT NOT NULL, kind TEXT NOT NULL, secret_sealed TEXT NOT NULL, created REAL NOT NULL,
    last_seen REAL, readings INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS nonces (nonce TEXT PRIMARY KEY, ts REAL NOT NULL);
CREATE TABLE IF NOT EXISTS blocked_ips (ip TEXT PRIMARY KEY, until REAL NOT NULL, reason TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS invites (
    id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, token_hash TEXT NOT NULL UNIQUE, email TEXT NOT NULL DEFAULT '',
    created REAL NOT NULL, expires REAL NOT NULL, used REAL, emailed INTEGER NOT NULL DEFAULT 0, by TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS access_reviews (
    id INTEGER PRIMARY KEY, started REAL NOT NULL, by TEXT NOT NULL DEFAULT '', due REAL NOT NULL, closed REAL, note TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS access_review_items (
    id INTEGER PRIMARY KEY, review_id INTEGER NOT NULL REFERENCES access_reviews(id) ON DELETE CASCADE, user_id INTEGER NOT NULL, username TEXT NOT NULL, role TEXT NOT NULL,
    last_sign_in REAL, decision TEXT NOT NULL DEFAULT '', decided_by TEXT NOT NULL DEFAULT '', decided_at REAL, note TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS privacy_requests (
    id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, kind TEXT NOT NULL, detail TEXT NOT NULL DEFAULT '', created REAL NOT NULL, status TEXT NOT NULL DEFAULT 'open',
    response TEXT NOT NULL DEFAULT '', resolved_by TEXT NOT NULL DEFAULT '', resolved_at REAL);
CREATE TABLE IF NOT EXISTS assets (
    id INTEGER PRIMARY KEY, name TEXT NOT NULL, kind TEXT NOT NULL, criticality INTEGER NOT NULL DEFAULT 3,
    data_class INTEGER NOT NULL DEFAULT 1, owner TEXT NOT NULL DEFAULT '', note TEXT NOT NULL DEFAULT '', created REAL NOT NULL);
CREATE TABLE IF NOT EXISTS incident_comments (
    id INTEGER PRIMARY KEY, incident_id INTEGER NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    ts REAL NOT NULL, author TEXT NOT NULL, body TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS backup_codes (
    id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code_hash TEXT NOT NULL, used INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS audit_state (
    id INTEGER PRIMARY KEY CHECK (id = 1), verified_id INTEGER NOT NULL, verified_hash TEXT NOT NULL,
    full_at REAL, full_ok INTEGER);
CREATE TABLE IF NOT EXISTS audit_anchors (
    seq INTEGER PRIMARY KEY, ts DOUBLE PRECISION NOT NULL, audit_id INTEGER NOT NULL, audit_hash TEXT NOT NULL, entries INTEGER NOT NULL,
    payload TEXT NOT NULL, sig TEXT NOT NULL, sinks TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS tasks (
    id INTEGER PRIMARY KEY, title TEXT NOT NULL, detail TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'todo', priority INTEGER NOT NULL DEFAULT 2,
    owner TEXT NOT NULL DEFAULT '', due REAL, source_kind TEXT NOT NULL DEFAULT '', source_id TEXT NOT NULL DEFAULT '', created REAL NOT NULL, done_at REAL);
CREATE TABLE IF NOT EXISTS vendors (
    id INTEGER PRIMARY KEY, name TEXT NOT NULL, service TEXT NOT NULL DEFAULT '', data_shared TEXT NOT NULL DEFAULT '', criticality INTEGER NOT NULL DEFAULT 3,
    personal_data INTEGER NOT NULL DEFAULT 0, breach_clause INTEGER NOT NULL DEFAULT 0, certs TEXT NOT NULL DEFAULT '', last_review REAL, next_review REAL,
    owner TEXT NOT NULL DEFAULT '', note TEXT NOT NULL DEFAULT '', created REAL NOT NULL);
CREATE TABLE IF NOT EXISTS software (
    id INTEGER PRIMARY KEY, asset_id INTEGER, vendor TEXT NOT NULL, product TEXT NOT NULL, version TEXT NOT NULL, label TEXT NOT NULL DEFAULT '', added REAL NOT NULL);
CREATE TABLE IF NOT EXISTS cve_cache (key TEXT PRIMARY KEY, ts REAL NOT NULL, payload TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS vuln_status (
    software_id INTEGER NOT NULL, cve_id TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'open', note TEXT NOT NULL DEFAULT '', PRIMARY KEY (software_id, cve_id));
CREATE TABLE IF NOT EXISTS ropa (
    id INTEGER PRIMARY KEY, name TEXT NOT NULL, purpose TEXT NOT NULL, categories TEXT NOT NULL DEFAULT '', principals TEXT NOT NULL DEFAULT '', basis TEXT NOT NULL DEFAULT 'consent',
    system TEXT NOT NULL DEFAULT '', processors TEXT NOT NULL DEFAULT '', retention TEXT NOT NULL DEFAULT '', cross_border INTEGER NOT NULL DEFAULT 0, children INTEGER NOT NULL DEFAULT 0,
    owner TEXT NOT NULL DEFAULT '', created REAL NOT NULL);
CREATE TABLE IF NOT EXISTS dsr (
    id INTEGER PRIMARY KEY, kind TEXT NOT NULL, requester TEXT NOT NULL, received REAL NOT NULL, due REAL NOT NULL, status TEXT NOT NULL DEFAULT 'open',
    note TEXT NOT NULL DEFAULT '', closed REAL, handler TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS policies (
    key TEXT PRIMARY KEY, title TEXT NOT NULL, body TEXT NOT NULL, version INTEGER NOT NULL DEFAULT 1, status TEXT NOT NULL DEFAULT 'draft', owner TEXT NOT NULL DEFAULT '',
    approved_at REAL, review_by REAL, updated REAL NOT NULL);
CREATE TABLE IF NOT EXISTS policy_acks (policy_key TEXT NOT NULL, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, version INTEGER NOT NULL, ts REAL NOT NULL, PRIMARY KEY (policy_key, user_id, version));
CREATE TABLE IF NOT EXISTS network_nodes (id TEXT PRIMARY KEY, label TEXT NOT NULL, kind TEXT NOT NULL, zone TEXT NOT NULL, x REAL NOT NULL DEFAULT 0, y REAL NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS pki_certs (
    serial TEXT PRIMARY KEY, kind TEXT NOT NULL, cn TEXT NOT NULL, algo TEXT NOT NULL, usage TEXT NOT NULL DEFAULT '', pem TEXT NOT NULL, key_sealed TEXT NOT NULL DEFAULT '', fp TEXT NOT NULL,
    not_before REAL NOT NULL, not_after REAL NOT NULL, issued REAL NOT NULL, revoked REAL, reason TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS mfa_challenges (
    id TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, kind TEXT NOT NULL, sid_hash TEXT NOT NULL DEFAULT '', secret TEXT NOT NULL DEFAULT '', number INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'pending', created REAL NOT NULL, expires REAL NOT NULL, attempts INTEGER NOT NULL DEFAULT 0, ip TEXT NOT NULL DEFAULT '', ua TEXT NOT NULL DEFAULT '', decided_by TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS sms_demo (id INTEGER PRIMARY KEY, created REAL NOT NULL, to_number TEXT NOT NULL, body TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS tg_contacts (phone TEXT PRIMARY KEY, chat_id TEXT NOT NULL, created REAL NOT NULL);
CREATE TABLE IF NOT EXISTS tg_links (user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE, chat_id TEXT NOT NULL UNIQUE, username TEXT NOT NULL DEFAULT '', created REAL NOT NULL);
CREATE TABLE IF NOT EXISTS tg_link_tokens (token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, expires REAL NOT NULL);
CREATE TABLE IF NOT EXISTS trusted_devices (
    id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, token_hash TEXT NOT NULL UNIQUE, label TEXT NOT NULL DEFAULT '', ip TEXT NOT NULL DEFAULT '',
    created REAL NOT NULL, last_used REAL NOT NULL, expires REAL NOT NULL);
CREATE TABLE IF NOT EXISTS login_history (
    id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, ts REAL NOT NULL, ip TEXT NOT NULL DEFAULT '', net TEXT NOT NULL DEFAULT '', device TEXT NOT NULL DEFAULT '',
    ua TEXT NOT NULL DEFAULT '', risk INTEGER NOT NULL DEFAULT 0, reasons TEXT NOT NULL DEFAULT '[]', outcome TEXT NOT NULL DEFAULT '', method TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS mfa_recovery (
    id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, requested REAL NOT NULL, reason TEXT NOT NULL DEFAULT '', ip TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'pending', decided_by TEXT NOT NULL DEFAULT '', decided REAL, code_hash TEXT NOT NULL DEFAULT '', expires REAL);
CREATE TABLE IF NOT EXISTS user_avatars (user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE, mime TEXT NOT NULL, data TEXT NOT NULL, updated REAL NOT NULL);
CREATE TABLE IF NOT EXISTS org_units (
    id INTEGER PRIMARY KEY, name TEXT NOT NULL, kind TEXT NOT NULL DEFAULT 'Unit', parent_id INTEGER, head_user_id INTEGER, headcount INTEGER NOT NULL DEFAULT 0, line TEXT NOT NULL DEFAULT '',
    description TEXT NOT NULL DEFAULT '', systems TEXT NOT NULL DEFAULT '[]', sort INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS node_owners (node_id TEXT PRIMARY KEY, unit_id INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS recon_domains (domain TEXT PRIMARY KEY, verified DOUBLE PRECISION, added DOUBLE PRECISION NOT NULL, by TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS recon_scans (id TEXT PRIMARY KEY, domain TEXT NOT NULL, mode TEXT NOT NULL, state TEXT NOT NULL, started DOUBLE PRECISION NOT NULL, finished DOUBLE PRECISION, by TEXT NOT NULL DEFAULT '', error TEXT NOT NULL DEFAULT '', result TEXT);
CREATE TABLE IF NOT EXISTS network_edges (id TEXT PRIMARY KEY, src TEXT NOT NULL, dst TEXT NOT NULL, proto TEXT NOT NULL DEFAULT 'any', port INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS snapshots (
    ts REAL PRIMARY KEY, posture INTEGER NOT NULL, residual INTEGER NOT NULL, live INTEGER NOT NULL, assessed INTEGER NOT NULL, risks_critical INTEGER NOT NULL, risks_high INTEGER NOT NULL,
    open_alerts INTEGER NOT NULL, open_incidents INTEGER NOT NULL, legal_met INTEGER NOT NULL, legal_total INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS briefings (
    id INTEGER PRIMARY KEY, name TEXT NOT NULL, audience TEXT NOT NULL DEFAULT 'registrar', token_hash TEXT NOT NULL DEFAULT '', enabled INTEGER NOT NULL DEFAULT 0,
    config TEXT NOT NULL DEFAULT '{}', expires REAL, created REAL NOT NULL, updated REAL NOT NULL, views INTEGER NOT NULL DEFAULT 0, last_view REAL);
CREATE TABLE IF NOT EXISTS briefing_points (id INTEGER PRIMARY KEY, label TEXT NOT NULL, ts REAL NOT NULL, data TEXT NOT NULL, by TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS checks (
    cset TEXT NOT NULL, ckey TEXT NOT NULL, status TEXT NOT NULL, note TEXT NOT NULL DEFAULT '',
    updated REAL NOT NULL, by TEXT NOT NULL DEFAULT '', PRIMARY KEY (cset, ckey));
CREATE TABLE IF NOT EXISTS treatments (
    risk_id TEXT PRIMARY KEY, decision TEXT NOT NULL, owner TEXT NOT NULL DEFAULT '', rationale TEXT NOT NULL DEFAULT '',
    expires REAL, approved_by TEXT NOT NULL DEFAULT '', updated REAL NOT NULL);
CREATE TABLE IF NOT EXISTS exceptions (
    id INTEGER PRIMARY KEY, title TEXT NOT NULL, policy TEXT NOT NULL DEFAULT '', justification TEXT NOT NULL DEFAULT '',
    compensating TEXT NOT NULL DEFAULT '', owner TEXT NOT NULL DEFAULT '', expires REAL, status TEXT NOT NULL DEFAULT 'pending',
    approved_by TEXT NOT NULL DEFAULT '', created REAL NOT NULL);
CREATE TABLE IF NOT EXISTS continuity (
    id INTEGER PRIMARY KEY, system TEXT NOT NULL, rto_h REAL NOT NULL, rpo_h REAL NOT NULL, strategy TEXT NOT NULL DEFAULT '',
    backup_last REAL, last_test REAL, test_result TEXT NOT NULL DEFAULT 'untested', owner TEXT NOT NULL DEFAULT '', note TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS awareness (
    id INTEGER PRIMARY KEY, kind TEXT NOT NULL, name TEXT NOT NULL, held REAL NOT NULL, audience INTEGER NOT NULL DEFAULT 0,
    clicked INTEGER NOT NULL DEFAULT 0, reported INTEGER NOT NULL DEFAULT 0, completed INTEGER NOT NULL DEFAULT 0, note TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS evidence (
    id INTEGER PRIMARY KEY, control_id TEXT NOT NULL, title TEXT NOT NULL, url TEXT NOT NULL DEFAULT '', note TEXT NOT NULL DEFAULT '',
    added REAL NOT NULL, by TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS report_schedules (
    id INTEGER PRIMARY KEY, name TEXT NOT NULL, cadence TEXT NOT NULL, weekday INTEGER NOT NULL DEFAULT 0, dom INTEGER NOT NULL DEFAULT 1, hour INTEGER NOT NULL DEFAULT 8,
    recipients TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1, next_run REAL NOT NULL, last_run REAL, last_status TEXT NOT NULL DEFAULT '', created REAL NOT NULL, by TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS report_log (id INTEGER PRIMARY KEY, schedule_id INTEGER NOT NULL, ts REAL NOT NULL, status TEXT NOT NULL, detail TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS api_tokens (
    id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, name TEXT NOT NULL, prefix TEXT NOT NULL, hash TEXT NOT NULL UNIQUE,
    role TEXT NOT NULL DEFAULT 'viewer', expires REAL NOT NULL, last_used REAL, created REAL NOT NULL);
CREATE TABLE IF NOT EXISTS webhooks (id INTEGER PRIMARY KEY, url TEXT NOT NULL, secret TEXT NOT NULL, events TEXT NOT NULL DEFAULT '*', enabled INTEGER NOT NULL DEFAULT 1, created REAL NOT NULL, by TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS webhook_log (id INTEGER PRIMARY KEY, hook_id INTEGER NOT NULL, ts REAL NOT NULL, event TEXT NOT NULL, ok INTEGER NOT NULL, detail TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS intel_ips (ip TEXT NOT NULL, source TEXT NOT NULL, added REAL NOT NULL, PRIMARY KEY (ip, source));
CREATE TABLE IF NOT EXISTS playbooks (
    id INTEGER PRIMARY KEY, name TEXT NOT NULL, rule TEXT NOT NULL DEFAULT '*', min_severity INTEGER NOT NULL DEFAULT 3, actions TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1, include_simulated INTEGER NOT NULL DEFAULT 0, created REAL NOT NULL, by TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS playbook_runs (id INTEGER PRIMARY KEY, playbook_id INTEGER NOT NULL, alert_id INTEGER, ts REAL NOT NULL, result TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS passkeys (
    id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, cred_id TEXT NOT NULL UNIQUE, public_key TEXT NOT NULL,
    sign_count INTEGER NOT NULL DEFAULT 0, name TEXT NOT NULL DEFAULT 'Passkey', backed_up INTEGER NOT NULL DEFAULT 0, created REAL NOT NULL, last_used REAL);
CREATE TABLE IF NOT EXISTS sso_identities (
    id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, issuer TEXT NOT NULL, subject TEXT NOT NULL, email TEXT NOT NULL DEFAULT '', created REAL NOT NULL,
    UNIQUE (issuer, subject));
CREATE TABLE IF NOT EXISTS challenges (token TEXT PRIMARY KEY, kind TEXT NOT NULL, user_id INTEGER, challenge TEXT NOT NULL, exp REAL NOT NULL);
CREATE TABLE IF NOT EXISTS files (
    id INTEGER PRIMARY KEY, evidence_id INTEGER NOT NULL REFERENCES evidence(id) ON DELETE CASCADE, name TEXT NOT NULL, size INTEGER NOT NULL,
    mime TEXT NOT NULL, sha256 TEXT NOT NULL, stored TEXT NOT NULL, scanned TEXT NOT NULL DEFAULT 'none', added REAL NOT NULL, by TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS custom_rules (
    id INTEGER PRIMARY KEY, name TEXT NOT NULL, source TEXT NOT NULL DEFAULT '', kind TEXT NOT NULL, contains TEXT NOT NULL DEFAULT '',
    threshold INTEGER NOT NULL DEFAULT 5, window_s INTEGER NOT NULL DEFAULT 60, group_by TEXT NOT NULL DEFAULT 'ip',
    severity INTEGER NOT NULL DEFAULT 2, tactic TEXT NOT NULL DEFAULT '', technique TEXT NOT NULL DEFAULT '', enabled INTEGER NOT NULL DEFAULT 1, created REAL NOT NULL);
CREATE TABLE IF NOT EXISTS audit (
    id INTEGER PRIMARY KEY, ts TEXT NOT NULL, actor TEXT NOT NULL, ip TEXT NOT NULL, category TEXT NOT NULL,
    event TEXT NOT NULL, severity TEXT NOT NULL, detail TEXT NOT NULL, prev_hash TEXT NOT NULL, hash TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS incident_files (
    id INTEGER PRIMARY KEY, incident_id INTEGER NOT NULL REFERENCES incidents(id) ON DELETE CASCADE, name TEXT NOT NULL, size INTEGER NOT NULL,
    mime TEXT NOT NULL, sha256 TEXT NOT NULL, stored TEXT NOT NULL, scanned TEXT NOT NULL DEFAULT 'none', note TEXT NOT NULL DEFAULT '', added REAL NOT NULL, by TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS cases (
    id INTEGER PRIMARY KEY, kind TEXT NOT NULL, title TEXT NOT NULL, incident_id INTEGER, host TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'open',
    created REAL NOT NULL, by TEXT NOT NULL DEFAULT '', notes TEXT NOT NULL DEFAULT '', lab TEXT NOT NULL DEFAULT '', objectives TEXT NOT NULL DEFAULT '{}', deleted DOUBLE PRECISION);
CREATE TABLE IF NOT EXISTS case_actions (
    id INTEGER PRIMARY KEY, case_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE, ts REAL NOT NULL, kind TEXT NOT NULL, text TEXT NOT NULL, sh TEXT NOT NULL DEFAULT '', by TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_case_actions ON case_actions(case_id, id);
CREATE TABLE IF NOT EXISTS blocked_uploads (
    id INTEGER PRIMARY KEY, incident_id INTEGER NOT NULL REFERENCES incidents(id) ON DELETE CASCADE, name TEXT NOT NULL, size INTEGER NOT NULL, sha256 TEXT NOT NULL, signature TEXT NOT NULL, ts REAL NOT NULL, by TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_blocked_uploads ON blocked_uploads(incident_id);
CREATE TABLE IF NOT EXISTS hash_lookups (hash TEXT PRIMARY KEY, ts REAL NOT NULL, payload TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS integration_calls (id INTEGER PRIMARY KEY, provider TEXT NOT NULL, ts REAL NOT NULL, ok INTEGER, ms INTEGER NOT NULL DEFAULT 0, kind TEXT NOT NULL DEFAULT 'lookup', detail TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_integration_calls ON integration_calls(provider, ts);
CREATE TABLE IF NOT EXISTS record_history (
    id INTEGER PRIMARY KEY, kind TEXT NOT NULL, rec_id INTEGER NOT NULL, ts REAL NOT NULL, actor TEXT NOT NULL DEFAULT '', action TEXT NOT NULL, changes TEXT NOT NULL DEFAULT '{}');
CREATE INDEX IF NOT EXISTS idx_history_rec ON record_history(kind, rec_id, id);
CREATE TABLE IF NOT EXISTS legal_reviews (
    id INTEGER PRIMARY KEY, item_kind TEXT NOT NULL, item_id TEXT NOT NULL, fingerprint TEXT NOT NULL, reviewer TEXT NOT NULL, outcome TEXT NOT NULL,
    note TEXT NOT NULL DEFAULT '', ts REAL NOT NULL, recorded_by TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_legal_reviews ON legal_reviews(item_kind, item_id, id);
CREATE TABLE IF NOT EXISTS live_events (id INTEGER PRIMARY KEY, ts REAL NOT NULL, kind TEXT NOT NULL, payload TEXT NOT NULL DEFAULT '{}');
CREATE TABLE IF NOT EXISTS presence (user_id INTEGER NOT NULL, resource TEXT NOT NULL, ts REAL NOT NULL, editing INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (user_id, resource));
CREATE TABLE IF NOT EXISTS selfchecks (id INTEGER PRIMARY KEY, ts REAL NOT NULL, check_id TEXT NOT NULL, status TEXT NOT NULL, detail TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_selfchecks ON selfchecks(check_id, id);
CREATE TABLE IF NOT EXISTS model_drift (
    id INTEGER PRIMARY KEY, ts REAL NOT NULL, model TEXT NOT NULL, n INTEGER NOT NULL, psi REAL NOT NULL, flag_rate REAL NOT NULL, base_flag_rate REAL NOT NULL, mean_score REAL NOT NULL, status TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS idx_drift_model ON model_drift(model, ts);
CREATE INDEX IF NOT EXISTS idx_events_source ON events(source, id);
CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status, id);
CREATE INDEX IF NOT EXISTS idx_alerts_rule_entity ON alerts(rule, entity, id);
CREATE INDEX IF NOT EXISTS idx_alerts_incident ON alerts(incident_id);
CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(ts);
CREATE INDEX IF NOT EXISTS idx_audit_category ON audit(category, id);
CREATE INDEX IF NOT EXISTS idx_audit_severity ON audit(severity, id);
CREATE INDEX IF NOT EXISTS idx_comments_incident ON incident_comments(incident_id);
CREATE INDEX IF NOT EXISTS idx_files_evidence ON files(evidence_id);
CREATE INDEX IF NOT EXISTS idx_incident_files ON incident_files(incident_id);
"""


def _register_ddl() -> str:
    from . import registers

    return registers.ddl() + "CREATE TABLE IF NOT EXISTS soa (ref TEXT PRIMARY KEY, applicable INTEGER NOT NULL DEFAULT 1, justification TEXT NOT NULL DEFAULT '', updated REAL NOT NULL, by TEXT NOT NULL DEFAULT '');\n"


def connect():
    if IS_PG:
        return dbpg.connect(config.DATABASE_URL)
    conn = sqlite3.connect(DB_PATH, timeout=15, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


# columns added after the first release: applied to existing databases on start-up
MIGRATIONS = [
    ("users", "base_role", "TEXT NOT NULL DEFAULT ''"),  # the role to go back to when a time-limited role ends
    ("users", "role_until", "REAL NOT NULL DEFAULT 0"),
    ("users", "break_glass", "INTEGER NOT NULL DEFAULT 0"),  # emergency account: every use raises a critical alert
    ("users", "break_glass_tested", "REAL NOT NULL DEFAULT 0"),
    ("users", "nominee", "TEXT NOT NULL DEFAULT ''"),  # JSON: who may exercise this person's data rights on their behalf
    ("api_tokens", "ip_allow", "TEXT NOT NULL DEFAULT ''"),
    ("users", "disabled", "INTEGER NOT NULL DEFAULT 0"),  # switched off by an administrator (not deleted): cannot sign in, sessions ended
    ("users", "disabled_until", "REAL NOT NULL DEFAULT 0"),  # 0 = until an administrator switches it back on
    ("users", "disabled_reason", "TEXT NOT NULL DEFAULT ''"),
    ("users", "expires", "REAL NOT NULL DEFAULT 0"),  # 0 = never; after this moment the account stops working by itself
    ("users", "must_change", "INTEGER NOT NULL DEFAULT 0"),
    ("answers", "evidence", "TEXT NOT NULL DEFAULT ''"),
    ("answers", "reviewed_by", "TEXT NOT NULL DEFAULT ''"),
    ("incidents", "assignee", "TEXT NOT NULL DEFAULT ''"),
    ("users", "sso", "INTEGER NOT NULL DEFAULT 0"),
    ("pki_certs", "owner", "INTEGER"),
    ("pki_certs", "shared", "INTEGER NOT NULL DEFAULT 1"),
    ("users", "full_name", "TEXT NOT NULL DEFAULT ''"),
    ("users", "job_title", "TEXT NOT NULL DEFAULT ''"),
    ("users", "department", "TEXT NOT NULL DEFAULT ''"),
    ("users", "phone", "TEXT NOT NULL DEFAULT ''"),
    ("users", "timezone", "TEXT NOT NULL DEFAULT ''"),
    ("users", "avatar_color", "TEXT NOT NULL DEFAULT ''"),
    ("users", "notice_signin", "INTEGER NOT NULL DEFAULT 1"),
    ("users", "unit_id", "INTEGER"),
    ("users", "manager_id", "INTEGER"),
    ("users", "pronouns", "TEXT NOT NULL DEFAULT ''"),
    ("users", "location", "TEXT NOT NULL DEFAULT ''"),
    ("users", "employee_id", "TEXT NOT NULL DEFAULT ''"),
    ("users", "bio", "TEXT NOT NULL DEFAULT ''"),
    ("users", "time_format", "TEXT NOT NULL DEFAULT ''"),
    ("users", "date_format", "TEXT NOT NULL DEFAULT ''"),
    ("users", "landing_page", "TEXT NOT NULL DEFAULT ''"),
    ("users", "availability", "TEXT NOT NULL DEFAULT 'available'"),
    ("users", "ooo_until", "DOUBLE PRECISION"),
    ("users", "delegate_id", "INTEGER"),
    ("users", "responsibilities", "TEXT NOT NULL DEFAULT '[]'"),
    ("users", "show_phone", "INTEGER NOT NULL DEFAULT 0"),
    ("users", "show_email", "INTEGER NOT NULL DEFAULT 1"),
    ("users", "directory_visible", "INTEGER NOT NULL DEFAULT 1"),
    ("sessions", "ip", "TEXT NOT NULL DEFAULT ''"),
    ("sessions", "ua", "TEXT NOT NULL DEFAULT ''"),
    ("users", "email", "TEXT NOT NULL DEFAULT ''"),
    ("users", "email_verified", "INTEGER NOT NULL DEFAULT 0"),
    ("users", "email_mfa", "INTEGER NOT NULL DEFAULT 0"),
    ("users", "push_enabled", "INTEGER NOT NULL DEFAULT 0"),
    ("users", "mfa_phone", "TEXT NOT NULL DEFAULT ''"),
    ("users", "tg_alerts", "INTEGER NOT NULL DEFAULT 1"),
    ("users", "phone_verified", "INTEGER NOT NULL DEFAULT 0"),
    ("users", "sms_mfa", "INTEGER NOT NULL DEFAULT 0"),
    ("alerts", "count", "INTEGER NOT NULL DEFAULT 1"),
    ("alerts", "last_ts", "DOUBLE PRECISION"),
    ("tasks", "deleted", "DOUBLE PRECISION"),
    ("vendors", "deleted", "DOUBLE PRECISION"),
    ("assets", "deleted", "DOUBLE PRECISION"),
    ("incidents", "deleted", "DOUBLE PRECISION"),
    ("evidence", "deleted", "DOUBLE PRECISION"),
    ("users", "deleted", "DOUBLE PRECISION"),
    ("incidents", "rev", "INTEGER NOT NULL DEFAULT 0"),
    ("vendors", "rev", "INTEGER NOT NULL DEFAULT 0"),
    ("assets", "rev", "INTEGER NOT NULL DEFAULT 0"),
    ("tasks", "rev", "INTEGER NOT NULL DEFAULT 0"),
    ("recon_domains", "method", "TEXT NOT NULL DEFAULT ''"),
]


def columns(conn, table) -> set:
    if IS_PG:
        return conn.columns(table)
    return {r["name"] for r in conn.execute(f"PRAGMA table_info({table})")}


def advisory(conn, key: int) -> None:
    """Cross-process mutual exclusion for check-then-write sequences (a no-op on SQLite, which is single-process here)."""
    if IS_PG:
        conn.advisory(key)


def chain_lock(conn) -> None:
    """Serialise audit-chain appends across processes. SQLite is single-process here, so the in-process lock is enough."""
    if IS_PG:
        conn.lock_chain()


def _init() -> None:
    conn = connect()
    try:
        conn.executescript(SCHEMA + _register_ddl())
        for table, col, ddl in MIGRATIONS:
            if col not in columns(conn, table):
                conn.execute(f"ALTER TABLE {table} ADD COLUMN {col} {ddl}")
        conn.commit()
    finally:
        conn.close()


def init() -> None:
    if IS_PG:
        with dbpg.init_lock(config.DATABASE_URL):
            _init()
    else:
        _init()


def get_conn():
    """FastAPI dependency: one connection per request."""
    conn = connect()
    try:
        yield conn
    finally:
        conn.close()


def rows(conn, sql, args=()):
    return [dict(r) for r in conn.execute(sql, args).fetchall()]


def one(conn, sql, args=()):
    r = conn.execute(sql, args).fetchone()
    return dict(r) if r else None
