import os
import time
import secrets
import ipaddress
import sqlite3
import json
from functools import lru_cache
from typing import List, Optional, Dict, Any, Tuple
from datetime import datetime, timezone, timedelta
from pathlib import Path
from honeygrid.config import settings
from honeygrid import db_backend
from honeygrid.models import Token, IncidentEvent, BrowserTelemetry, User
from honeygrid.core.auth import generate_session_token, generate_user_id, decode_password_hash, hash_session_token
from honeygrid.core.redact import redact_headers, headers_need_redaction

def get_db_path() -> str:
    """Returns database file path, auto-switching to /tmp if running in serverless environments like Vercel or on read-only filesystems."""
    if (
        os.environ.get("VERCEL")
        or os.environ.get("VERCEL_ENV")
        or os.environ.get("AWS_LAMBDA_FUNCTION_NAME")
        or os.environ.get("LAMBDA_TASK_ROOT")
    ):
        return "/tmp/honeygrid.db"
    
    return _writable_db_path(settings.HONEYGRID_DB_PATH)


@lru_cache(maxsize=None)
def _writable_db_path(configured: str) -> str:
    """Checked once per path: when every query did this, two threads could collide on the probe file and
    one of them would silently read or write the /tmp database instead, losing incidents."""
    try:
        p = Path(configured)
        p.parent.mkdir(parents=True, exist_ok=True)
        test_file = p.parent / ".perm_check"
        with open(test_file, "w") as f:
            f.write("1")
        test_file.unlink(missing_ok=True)
        return str(p)
    except Exception:
        return "/tmp/honeygrid.db"


def get_db_connection():
    """Postgres (pooled) when DATABASE_URL/POSTGRES_URL is configured, otherwise the local SQLite file."""
    if db_backend.is_postgres():
        try:
            return db_backend.pg_connection()
        except Exception as e:
            print(f"[!] Failed to acquire Postgres connection ({e}). Falling back to SQLite.")
            db_backend.disable_postgres(str(e))
    db_path = get_db_path()
    # Ensure parent directory exists
    Path(db_path).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    return conn

def _init_postgres() -> bool:
    try:
        # Serverless instances can cold-start together: create the schema in one transaction that holds
        # an advisory lock, so concurrent CREATE TABLE IF NOT EXISTS calls can't collide.
        with db_backend.get_pool().connection() as raw:
            with raw.transaction():
                raw.execute("SELECT pg_advisory_xact_lock(4281)")
                for statement in db_backend.PG_SCHEMA:
                    raw.execute(statement)
        cursor = get_db_connection().cursor()
        _redact_stored_credentials(cursor)
        _hash_stored_session_tokens(cursor)
        seed_admin_from_env()
        return True
    except Exception as e:
        print(f"[!] Failed to initialize Postgres database ({e}). Falling back to serverless SQLite.")
        db_backend.disable_postgres(str(e))
        return False

def init_db():
    if db_backend.is_postgres():
        if _init_postgres():
            return
        # If _init_postgres failed, Postgres was disabled. Fall through to SQLite init below.
    conn = get_db_connection()
    cursor = conn.cursor()
    
    # Table for registered users
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS users (
        id TEXT PRIMARY KEY,
        email TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        salt TEXT NOT NULL,
        role TEXT NOT NULL DEFAULT 'user',
        created_at TEXT NOT NULL
    )
    """)

    # Table for user sessions
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS sessions (
        session_token TEXT PRIMARY KEY,
        user_id TEXT NOT NULL,
        created_at TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        FOREIGN KEY(user_id) REFERENCES users(id)
    )
    """)

    # Table for registered tokens
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS tokens (
        id TEXT PRIMARY KEY,
        token_type TEXT NOT NULL,
        label TEXT NOT NULL,
        description TEXT,
        created_at TEXT NOT NULL,
        trigger_count INTEGER DEFAULT 0,
        is_active INTEGER DEFAULT 1,
        owner_id TEXT,
        owner_email TEXT,
        metadata TEXT
    )
    """)
    
    # Table for captured incident triggers
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS incidents (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        token_id TEXT NOT NULL,
        timestamp TEXT NOT NULL,
        attacker_ip TEXT NOT NULL,
        is_local_ip INTEGER DEFAULT 0,
        client_tool TEXT,
        user_agent TEXT,
        http_method TEXT,
        request_path TEXT,
        query_params TEXT,
        geo_country TEXT,
        geo_city TEXT,
        geo_region TEXT,
        geo_isp TEXT,
        geo_asn TEXT,
        geo_lat REAL,
        geo_lon REAL,
        threat_score INTEGER DEFAULT 15,
        connection_type TEXT DEFAULT 'Unknown',
        is_vpn_proxy INTEGER DEFAULT 0,
        is_tor INTEGER DEFAULT 0,
        gpu_renderer TEXT,
        screen_res TEXT,
        cpu_cores INTEGER,
        device_memory INTEGER,
        local_lan_ip TEXT,
        client_timezone TEXT,
        raw_headers TEXT,
        mitre_technique TEXT,
        FOREIGN KEY(token_id) REFERENCES tokens(id)
    )
    """)

    # Table for Operator Safe List (Allowlist)
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS safe_ips (
        ip TEXT PRIMARY KEY,
        label TEXT NOT NULL,
        added_at TEXT NOT NULL,
        added_by TEXT NOT NULL
    )
    """)

    # Tables for Persistent Rate Limiting
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS login_attempts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ip TEXT NOT NULL,
        attempt_time REAL NOT NULL
    )
    """)
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_login_attempts_ip_time ON login_attempts(ip, attempt_time)")

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS login_lockouts (
        ip TEXT PRIMARY KEY,
        locked_until REAL NOT NULL
    )
    """)

    # Table for Structured Security Audit Logs
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS audit_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp TEXT NOT NULL,
        actor TEXT NOT NULL,
        client_ip TEXT NOT NULL,
        action TEXT NOT NULL,
        target TEXT NOT NULL,
        outcome TEXT NOT NULL,
        metadata TEXT
    )
    """)
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_audit_logs_timestamp ON audit_logs(timestamp)")
    
    # Migration helper for users: forced password change after an admin reset
    cursor.execute("PRAGMA table_info(users)")
    if "must_change_password" not in {row["name"] for row in cursor.fetchall()}:
        cursor.execute("ALTER TABLE users ADD COLUMN must_change_password INTEGER NOT NULL DEFAULT 0")

    # Migration helper for tokens: ensure owner_id and owner_email exist
    cursor.execute("PRAGMA table_info(tokens)")
    existing_token_cols = {row["name"] for row in cursor.fetchall()}
    for col_name, col_type in [("owner_id", "TEXT"), ("owner_email", "TEXT")]:
        if col_name not in existing_token_cols:
            try:
                cursor.execute(f"ALTER TABLE tokens ADD COLUMN {col_name} {col_type}")
            except sqlite3.OperationalError:
                pass

    # Migration helper for incidents: ensure hardware/threat cols exist
    cursor.execute("PRAGMA table_info(incidents)")
    existing_cols = {row["name"] for row in cursor.fetchall()}
    
    new_cols = [
        ("threat_score", "INTEGER DEFAULT 15"),
        ("connection_type", "TEXT DEFAULT 'Unknown'"),
        ("is_vpn_proxy", "INTEGER DEFAULT 0"),
        ("is_tor", "INTEGER DEFAULT 0"),
        ("gpu_renderer", "TEXT"),
        ("screen_res", "TEXT"),
        ("cpu_cores", "INTEGER"),
        ("device_memory", "INTEGER"),
        ("local_lan_ip", "TEXT"),
        ("client_timezone", "TEXT"),
        ("client_platform", "TEXT")
    ]
    for col_name, col_type in new_cols:
        if col_name not in existing_cols:
            try:
                cursor.execute(f"ALTER TABLE incidents ADD COLUMN {col_name} {col_type}")
            except sqlite3.OperationalError:
                pass
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_incidents_ip ON incidents(attacker_ip)")

    # Browser telemetry that arrived before its incident row was written (GeoIP still resolving)
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS pending_telemetry (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        token_id TEXT NOT NULL,
        client_ip TEXT NOT NULL,
        is_local INTEGER DEFAULT 0,
        payload TEXT NOT NULL,
        created_at TEXT NOT NULL
    )
    """)

    # Password reset links: only a SHA-256 of each token is stored
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS password_resets (
        token_hash TEXT PRIMARY KEY,
        user_id TEXT NOT NULL,
        created_at TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        used INTEGER NOT NULL DEFAULT 0
    )
    """)

    # Solved or attempted captcha tokens, so each one works exactly once
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS used_captchas (
        sig TEXT PRIMARY KEY,
        expires_at REAL NOT NULL
    )
    """)

    _migrate_safe_ips_to_tenants(cursor)
    _redact_stored_credentials(cursor)
    _hash_stored_session_tokens(cursor)
    conn.commit()
    conn.close()
    seed_admin_from_env()

def _migrate_safe_ips_to_tenants(cursor: sqlite3.Cursor):
    """safe_ips was one global list keyed by IP; entries now belong to the operator who added them.
    Rows with no owner (legacy entries whose author can't be resolved) stay global and admin-managed."""
    cursor.execute("PRAGMA table_info(safe_ips)")
    cols = {row["name"] for row in cursor.fetchall()}
    if "owner_id" in cols:
        return
    cursor.execute("""
    CREATE TABLE safe_ips_v2 (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ip TEXT NOT NULL,
        owner_id TEXT,
        label TEXT NOT NULL,
        added_at TEXT NOT NULL,
        added_by TEXT NOT NULL,
        UNIQUE(ip, owner_id)
    )
    """)
    cursor.execute("""
        INSERT INTO safe_ips_v2 (ip, owner_id, label, added_at, added_by)
        SELECT s.ip, u.id, s.label, s.added_at, s.added_by
        FROM safe_ips s LEFT JOIN users u ON LOWER(u.email) = LOWER(s.added_by)
    """)
    cursor.execute("DROP TABLE safe_ips")
    cursor.execute("ALTER TABLE safe_ips_v2 RENAME TO safe_ips")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_safe_ips_ip ON safe_ips(ip)")

def _redact_stored_credentials(cursor: sqlite3.Cursor):
    """Scrubs cookies/authorization headers captured before redaction existed."""
    cursor.execute("SELECT id, raw_headers FROM incidents WHERE raw_headers LIKE '%cookie%' OR raw_headers LIKE '%authorization%' OR raw_headers LIKE '%x-api-key%'")
    for row in cursor.fetchall():
        try:
            headers = json.loads(row["raw_headers"])
        except Exception:
            continue
        if isinstance(headers, dict) and headers_need_redaction(headers):
            cursor.execute("UPDATE incidents SET raw_headers = ? WHERE id = ?", (json.dumps(redact_headers(headers)), row["id"]))

def _hash_stored_session_tokens(cursor: sqlite3.Cursor):
    """Replaces plaintext session tokens (hgs_...) from older versions with their SHA-256 digests."""
    cursor.execute("SELECT session_token FROM sessions WHERE session_token LIKE 'hgs_%'")
    for row in cursor.fetchall():
        cursor.execute("UPDATE sessions SET session_token = ? WHERE session_token = ?",
                       (hash_session_token(row["session_token"]), row["session_token"]))

def seed_admin_from_env():
    """Creates or updates the admin from ADMIN_EMAIL + ADMIN_PASSWORD_HASH. The environment is the
    source of truth, so this also re-creates the admin after a serverless /tmp database reset."""
    email = settings.ADMIN_EMAIL
    encoded = settings.ADMIN_PASSWORD_HASH
    if not email or not encoded:
        return
    try:
        pw_hash, salt = decode_password_hash(encoded)
    except ValueError as e:
        print(f"[!] Admin not seeded: {e}")
        return
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT id FROM users WHERE LOWER(email) = ?", (email,))
    row = cursor.fetchone()
    if row:
        cursor.execute("UPDATE users SET password_hash = ?, salt = ?, role = 'admin', must_change_password = 0 WHERE id = ?", (pw_hash, salt, row["id"]))
    else:
        cursor.execute(
            "INSERT INTO users (id, email, password_hash, salt, role, created_at) VALUES (?, ?, ?, ?, 'admin', ?)",
            (generate_user_id(), email, pw_hash, salt, datetime.now(timezone.utc).isoformat())
        )
    conn.commit()
    conn.close()

# -------------------------------------------------------------
# User & Session Authentication Helpers
# -------------------------------------------------------------

def create_user(email: str, password_hash: str, salt: str, role: str = "user") -> User:
    conn = get_db_connection()
    cursor = conn.cursor()
    user_id = generate_user_id()
    now_iso = datetime.now(timezone.utc).isoformat()
    cursor.execute(
        "INSERT INTO users (id, email, password_hash, salt, role, created_at) VALUES (?, ?, ?, ?, ?, ?)",
        (user_id, email.strip().lower(), password_hash, salt, role, now_iso)
    )
    conn.commit()
    conn.close()
    return User(id=user_id, email=email.strip().lower(), role=role, created_at=now_iso)

def get_user_by_email(email: str) -> Optional[User]:
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT id, email, role, created_at FROM users WHERE LOWER(email) = LOWER(?)", (email.strip(),))
    row = cursor.fetchone()
    conn.close()
    if not row:
        return None
    return User(id=row["id"], email=row["email"], role=row["role"], created_at=row["created_at"])

def get_user_auth_record_by_email(email: str) -> Optional[Dict[str, Any]]:
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT id, email, password_hash, salt, role, created_at, must_change_password FROM users WHERE LOWER(email) = LOWER(?)", (email.strip(),))
    row = cursor.fetchone()
    conn.close()
    if not row:
        return None
    return dict(row)

def get_user_by_id(user_id: str) -> Optional[User]:
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT id, email, role, created_at FROM users WHERE id = ?", (user_id,))
    row = cursor.fetchone()
    conn.close()
    if not row:
        return None
    return User(id=row["id"], email=row["email"], role=row["role"], created_at=row["created_at"])

def create_session(user_id: str, expire_hours: int = 168) -> str:
    conn = get_db_connection()
    cursor = conn.cursor()
    session_token = generate_session_token()
    now = datetime.now(timezone.utc)
    expires_at = (now + timedelta(hours=expire_hours)).isoformat()
    cursor.execute("DELETE FROM sessions WHERE expires_at < ?", (now.isoformat(),))
    cursor.execute(
        "INSERT INTO sessions (session_token, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)",
        (hash_session_token(session_token), user_id, now.isoformat(), expires_at)
    )
    conn.commit()
    conn.close()
    return session_token

def get_user_by_session(session_token: str) -> Optional[User]:
    conn = get_db_connection()
    cursor = conn.cursor()
    now_iso = datetime.now(timezone.utc).isoformat()
    cursor.execute("""
        SELECT users.id, users.email, users.role, users.created_at, sessions.expires_at
        FROM sessions
        JOIN users ON sessions.user_id = users.id
        WHERE sessions.session_token = ?
    """, (hash_session_token(session_token),))
    row = cursor.fetchone()
    if not row:
        conn.close()
        return None
    
    if row["expires_at"] < now_iso:
        cursor.execute("DELETE FROM sessions WHERE session_token = ?", (hash_session_token(session_token),))
        conn.commit()
        conn.close()
        return None
        
    conn.close()
    return User(id=row["id"], email=row["email"], role=row["role"], created_at=row["created_at"])

def delete_session(session_token: str):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("DELETE FROM sessions WHERE session_token = ?", (hash_session_token(session_token),))
    conn.commit()
    conn.close()

def delete_user_sessions(user_id: str, keep_token: Optional[str] = None) -> int:
    """Signs a user out everywhere, optionally keeping the session making the request."""
    conn = get_db_connection()
    cursor = conn.cursor()
    if keep_token:
        cursor.execute("DELETE FROM sessions WHERE user_id = ? AND session_token != ?", (user_id, hash_session_token(keep_token)))
    else:
        cursor.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))
    removed = cursor.rowcount
    conn.commit()
    conn.close()
    return removed

def get_user_auth_record_by_id(user_id: str) -> Optional[Dict[str, Any]]:
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT id, email, password_hash, salt, role, created_at, must_change_password FROM users WHERE id = ?", (user_id,))
    row = cursor.fetchone()
    conn.close()
    return dict(row) if row else None

def set_user_password(user_id: str, password_hash: str, salt: str, must_change: bool = False):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute(
        "UPDATE users SET password_hash = ?, salt = ?, must_change_password = ? WHERE id = ?",
        (password_hash, salt, 1 if must_change else 0, user_id)
    )
    conn.commit()
    conn.close()

def create_password_reset(user_id: str, minutes_valid: int) -> str:
    """Issues a single-use reset token (returned once; only its hash is stored). Any earlier
    unused links for the same account stop working."""
    token = secrets.token_urlsafe(32)
    now = datetime.now(timezone.utc)
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("DELETE FROM password_resets WHERE user_id = ? OR expires_at < ?", (user_id, now.isoformat()))
    cursor.execute(
        "INSERT INTO password_resets (token_hash, user_id, created_at, expires_at, used) VALUES (?, ?, ?, ?, 0)",
        (hash_session_token(token), user_id, now.isoformat(), (now + timedelta(minutes=minutes_valid)).isoformat())
    )
    conn.commit()
    conn.close()
    return token

def consume_password_reset(token: str) -> Optional[str]:
    """Atomically marks a valid, unexpired, unused token as used and returns its user id."""
    if not token or len(token) > 200:
        return None
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute(
        "UPDATE password_resets SET used = 1 WHERE token_hash = ? AND used = 0 AND expires_at >= ? RETURNING user_id",
        (hash_session_token(token), datetime.now(timezone.utc).isoformat())
    )
    row = cursor.fetchone()
    conn.commit()
    conn.close()
    return row[0] if row else None

def list_users() -> List[Dict[str, Any]]:
    """Operator directory for the admin panel (no credential fields)."""
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("""
        SELECT u.id, u.email, u.role, u.created_at, u.must_change_password,
               (SELECT COUNT(*) FROM tokens t WHERE t.owner_id = u.id) AS token_count,
               (SELECT MAX(s.created_at) FROM sessions s WHERE s.user_id = u.id) AS last_session
        FROM users u ORDER BY u.created_at DESC
    """)
    rows = cursor.fetchall()
    conn.close()
    return [dict(r) for r in rows]


# -------------------------------------------------------------
# Operator Safe List (Allowlist) Helpers
# -------------------------------------------------------------

def normalize_ip(ip: Any) -> Optional[str]:
    """Canonical form of a single IP address, or None when the value isn't one."""
    try:
        return str(ipaddress.ip_address(str(ip).strip()))
    except (ValueError, TypeError):
        return None

def add_safe_ip(ip: str, label: str = "Authorized Operator Workstation", added_by: str = "admin", owner_id: Optional[str] = None) -> bool:
    """Adds an entry to one operator's safe list (owner_id=None makes a global, admin-managed entry)."""
    clean_ip = normalize_ip(ip)
    if not clean_ip:
        return False
    conn = get_db_connection()
    cursor = conn.cursor()
    now_iso = datetime.now(timezone.utc).isoformat()
    if owner_id is None:
        cursor.execute("DELETE FROM safe_ips WHERE ip = ? AND owner_id IS NULL", (clean_ip,))
    cursor.execute("""
        INSERT INTO safe_ips (ip, owner_id, label, added_at, added_by)
        VALUES (?, ?, ?, ?, ?)
        ON CONFLICT (ip, owner_id) DO UPDATE SET label = excluded.label, added_at = excluded.added_at, added_by = excluded.added_by
    """, (clean_ip, owner_id, str(label)[:120], now_iso, added_by))
    conn.commit()
    conn.close()
    return True

def remove_safe_ip(ip: str, owner_id: Optional[str] = None, is_admin: bool = True) -> bool:
    """Admins remove the IP from every list; operators only from their own."""
    clean_ip = normalize_ip(ip) or str(ip).strip()
    conn = get_db_connection()
    cursor = conn.cursor()
    if is_admin:
        cursor.execute("DELETE FROM safe_ips WHERE ip = ?", (clean_ip,))
    else:
        cursor.execute("DELETE FROM safe_ips WHERE ip = ? AND owner_id = ?", (clean_ip, owner_id))
    deleted = cursor.rowcount > 0
    conn.commit()
    conn.close()
    return deleted

def list_safe_ips(owner_id: Optional[str] = None, is_admin: bool = True) -> List[Dict[str, Any]]:
    conn = get_db_connection()
    cursor = conn.cursor()
    if is_admin:
        cursor.execute("SELECT ip, owner_id, label, added_at, added_by FROM safe_ips ORDER BY added_at DESC")
    else:
        cursor.execute("SELECT ip, owner_id, label, added_at, added_by FROM safe_ips WHERE owner_id = ? ORDER BY added_at DESC", (owner_id,))
    rows = cursor.fetchall()
    conn.close()
    return [dict(r) for r in rows]

def _env_safe_ips() -> List[str]:
    if not settings.OPERATOR_SAFE_IPS:
        return []
    return [normalize_ip(x) or x.strip() for x in settings.OPERATOR_SAFE_IPS.split(",") if x.strip()]

def is_safe_ip(ip: str) -> bool:
    """True when ANY operator (or the environment) safe-lists this IP. Used to refuse containment,
    so no tenant can firewall-block another operator's workstation."""
    clean_ip = normalize_ip(ip) or str(ip).strip()
    if not clean_ip:
        return False
    if clean_ip in _env_safe_ips():
        return True
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT 1 FROM safe_ips WHERE ip = ? LIMIT 1", (clean_ip,))
    row = cursor.fetchone()
    conn.close()
    return row is not None

def is_safe_ip_for_owner(ip: str, owner_id: Optional[str]) -> bool:
    """True when the IP is safe-listed by the environment, globally, or by this operator.
    Used for scoring suppression, so one tenant can't silence alerts on another tenant's decoys."""
    clean_ip = normalize_ip(ip) or str(ip).strip()
    if not clean_ip:
        return False
    if clean_ip in _env_safe_ips():
        return True
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT 1 FROM safe_ips WHERE ip = ? AND (owner_id IS NULL OR owner_id = ?) LIMIT 1", (clean_ip, owner_id))
    row = cursor.fetchone()
    conn.close()
    return row is not None

def consume_captcha(sig: str, expires_at: float) -> bool:
    """Marks a captcha token as used. Returns False when it was already used (replay)."""
    if not sig:
        return False
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("DELETE FROM used_captchas WHERE expires_at < ?", (time.time(),))
    cursor.execute("INSERT INTO used_captchas (sig, expires_at) VALUES (?, ?) ON CONFLICT (sig) DO NOTHING", (sig, expires_at))
    first_use = cursor.rowcount == 1
    conn.commit()
    conn.close()
    return first_use


# -------------------------------------------------------------
# Persistent Rate Limiting Helpers
# -------------------------------------------------------------

def db_is_locked(ip: str, window_seconds: int = 600, max_attempts: int = 5, lockout_seconds: int = 600) -> Tuple[bool, int]:
    clean_ip = ip.strip()
    if not clean_ip:
        return False, 0
    now = time.time()
    conn = get_db_connection()
    cursor = conn.cursor()

    # 1. Check active lockout
    cursor.execute("SELECT locked_until FROM login_lockouts WHERE ip = ?", (clean_ip,))
    row = cursor.fetchone()
    if row:
        locked_until = row[0]
        if now < locked_until:
            conn.close()
            return True, max(1, int(locked_until - now))
        else:
            cursor.execute("DELETE FROM login_lockouts WHERE ip = ?", (clean_ip,))
            conn.commit()

    # 2. Prune old attempts
    cutoff = now - window_seconds
    cursor.execute("DELETE FROM login_attempts WHERE attempt_time < ?", (cutoff,))
    
    # 3. Check attempt count
    cursor.execute("SELECT COUNT(*) FROM login_attempts WHERE ip = ? AND attempt_time >= ?", (clean_ip, cutoff))
    count = cursor.fetchone()[0]
    if count >= max_attempts:
        locked_until = now + lockout_seconds
        cursor.execute("INSERT INTO login_lockouts (ip, locked_until) VALUES (?, ?) ON CONFLICT (ip) DO UPDATE SET locked_until = excluded.locked_until", (clean_ip, locked_until))
        cursor.execute("DELETE FROM login_attempts WHERE ip = ?", (clean_ip,))
        conn.commit()
        conn.close()
        return True, lockout_seconds

    conn.commit()
    conn.close()
    return False, 0

def db_record_failure(ip: str, window_seconds: int = 600, max_attempts: int = 5, lockout_seconds: int = 600) -> int:
    clean_ip = ip.strip()
    if not clean_ip:
        return 0
    now = time.time()
    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute("INSERT INTO login_attempts (ip, attempt_time) VALUES (?, ?)", (clean_ip, now))
    cutoff = now - window_seconds
    cursor.execute("DELETE FROM login_attempts WHERE attempt_time < ?", (cutoff,))
    cursor.execute("SELECT COUNT(*) FROM login_attempts WHERE ip = ? AND attempt_time >= ?", (clean_ip, cutoff))
    count = cursor.fetchone()[0]

    if count >= max_attempts:
        locked_until = now + lockout_seconds
        cursor.execute("INSERT INTO login_lockouts (ip, locked_until) VALUES (?, ?) ON CONFLICT (ip) DO UPDATE SET locked_until = excluded.locked_until", (clean_ip, locked_until))
        cursor.execute("DELETE FROM login_attempts WHERE ip = ?", (clean_ip,))
        conn.commit()
        conn.close()
        return max_attempts

    conn.commit()
    conn.close()
    return count

def db_record_success(ip: str):
    clean_ip = ip.strip()
    if not clean_ip:
        return
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("DELETE FROM login_attempts WHERE ip = ?", (clean_ip,))
    cursor.execute("DELETE FROM login_lockouts WHERE ip = ?", (clean_ip,))
    conn.commit()
    conn.close()

# -------------------------------------------------------------
# Structured Security Audit Logging Helpers
# -------------------------------------------------------------

def record_audit_log(
    action: str,
    outcome: str,
    actor: str = "system",
    client_ip: str = "127.0.0.1",
    target: str = "",
    metadata: Optional[Dict[str, Any]] = None
) -> int:
    conn = get_db_connection()
    cursor = conn.cursor()
    now_iso = datetime.now(timezone.utc).isoformat()
    meta_json = json.dumps(metadata or {})
    cursor.execute("""
        INSERT INTO audit_logs (timestamp, actor, client_ip, action, target, outcome, metadata)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        RETURNING id
    """, (now_iso, actor, client_ip, action, target, outcome, meta_json))
    log_id = cursor.fetchone()[0]
    conn.commit()
    conn.close()
    return log_id

def list_audit_logs(limit: int = 50, action: Optional[str] = None, actor: Optional[str] = None) -> List[Dict[str, Any]]:
    """Newest first. `actor` restricts rows to one operator's own events (non-admin view)."""
    limit = max(1, min(int(limit), 500))
    where, params = [], []
    if action:
        where.append("action = ?")
        params.append(action)
    if actor is not None:
        where.append("LOWER(actor) = LOWER(?)")
        params.append(actor)
    clause = ("WHERE " + " AND ".join(where)) if where else ""
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute(f"SELECT * FROM audit_logs {clause} ORDER BY id DESC LIMIT ?", (*params, limit))
    rows = cursor.fetchall()
    conn.close()
    return [dict(r) for r in rows]


# -------------------------------------------------------------
# Honeytoken & Incident Operations
# -------------------------------------------------------------

def save_token(token: Token) -> Token:
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("""
        INSERT INTO tokens (id, token_type, label, description, created_at, trigger_count, is_active, metadata, owner_id, owner_email)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT (id) DO UPDATE SET token_type = excluded.token_type, label = excluded.label,
            description = excluded.description, created_at = excluded.created_at, trigger_count = excluded.trigger_count,
            is_active = excluded.is_active, metadata = excluded.metadata, owner_id = excluded.owner_id,
            owner_email = excluded.owner_email
    """, (
        token.id,
        token.token_type,
        token.label,
        token.description,
        token.created_at,
        token.trigger_count,
        1 if token.is_active else 0,
        json.dumps(token.metadata),
        token.owner_id,
        token.owner_email
    ))
    conn.commit()
    conn.close()
    return token

def get_token(token_id: str) -> Optional[Token]:
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM tokens WHERE id = ?", (token_id,))
    row = cursor.fetchone()
    conn.close()
    if not row:
        return None
    row_keys = row.keys()
    return Token(
        id=row["id"],
        token_type=row["token_type"],
        label=row["label"],
        description=row["description"],
        created_at=row["created_at"],
        trigger_count=row["trigger_count"],
        is_active=bool(row["is_active"]),
        owner_id=row["owner_id"] if "owner_id" in row_keys else None,
        owner_email=row["owner_email"] if "owner_email" in row_keys else None,
        metadata=json.loads(row["metadata"] or "{}")
    )

def list_tokens(user_id: Optional[str] = None, is_admin: bool = False) -> List[Token]:
    conn = get_db_connection()
    cursor = conn.cursor()
    if is_admin or user_id is None:
        cursor.execute("SELECT * FROM tokens ORDER BY created_at DESC")
    else:
        cursor.execute("SELECT * FROM tokens WHERE owner_id = ? ORDER BY created_at DESC", (user_id,))
    rows = cursor.fetchall()
    conn.close()
    results = []
    for row in rows:
        row_keys = row.keys()
        results.append(Token(
            id=row["id"],
            token_type=row["token_type"],
            label=row["label"],
            description=row["description"],
            created_at=row["created_at"],
            trigger_count=row["trigger_count"],
            is_active=bool(row["is_active"]),
            owner_id=row["owner_id"] if "owner_id" in row_keys else None,
            owner_email=row["owner_email"] if "owner_email" in row_keys else None,
            metadata=json.loads(row["metadata"] or "{}")
        ))
    return results

def record_incident(event: IncidentEvent) -> int:
    conn = get_db_connection()
    cursor = conn.cursor()
    
    # Update token trigger count
    cursor.execute("UPDATE tokens SET trigger_count = trigger_count + 1 WHERE id = ?", (event.token_id,))
    
    # Insert incident record
    cursor.execute("""
        INSERT INTO incidents (
            token_id, timestamp, attacker_ip, is_local_ip, client_tool,
            user_agent, http_method, request_path, query_params,
            geo_country, geo_city, geo_region, geo_isp, geo_asn,
            geo_lat, geo_lon, threat_score, connection_type, is_vpn_proxy,
            is_tor, gpu_renderer, screen_res, cpu_cores, device_memory,
            local_lan_ip, client_timezone, raw_headers, mitre_technique
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        RETURNING id
    """, (
        event.token_id,
        event.timestamp,
        event.attacker_ip,
        1 if event.is_local_ip else 0,
        event.client_tool,
        event.user_agent,
        event.http_method,
        event.request_path,
        event.query_params,
        event.geo_country,
        event.geo_city,
        event.geo_region,
        event.geo_isp,
        event.geo_asn,
        event.geo_lat,
        event.geo_lon,
        event.threat_score,
        event.connection_type,
        1 if event.is_vpn_proxy else 0,
        1 if event.is_tor else 0,
        event.gpu_renderer,
        event.screen_res,
        event.cpu_cores,
        event.device_memory,
        event.local_lan_ip,
        event.client_timezone,
        json.dumps(event.raw_headers) if event.raw_headers else None,
        event.mitre_technique
    ))
    incident_id = cursor.fetchone()[0]

    # Merge browser telemetry that beat the incident row to the database
    cutoff = (datetime.now(timezone.utc) - timedelta(minutes=TELEMETRY_WINDOW_MINUTES)).isoformat()
    if event.is_local_ip:
        cursor.execute(
            "SELECT id, payload FROM pending_telemetry WHERE token_id = ? AND is_local = 1 AND created_at >= ? ORDER BY id DESC LIMIT 1",
            (event.token_id, cutoff)
        )
    else:
        cursor.execute(
            "SELECT id, payload FROM pending_telemetry WHERE token_id = ? AND client_ip = ? AND created_at >= ? ORDER BY id DESC LIMIT 1",
            (event.token_id, event.attacker_ip, cutoff)
        )
    pending = cursor.fetchone()
    if pending:
        try:
            _apply_telemetry(cursor, incident_id, BrowserTelemetry(**json.loads(pending["payload"])))
        except Exception:
            pass
        cursor.execute("DELETE FROM pending_telemetry WHERE id = ?", (pending["id"],))
    cursor.execute("DELETE FROM pending_telemetry WHERE created_at < ?", (cutoff,))

    conn.commit()
    conn.close()
    return incident_id

TELEMETRY_WINDOW_MINUTES = 10

def _apply_telemetry(cursor: sqlite3.Cursor, incident_id: int, telemetry: BrowserTelemetry):
    cursor.execute("""
        UPDATE incidents
        SET gpu_renderer = ?, screen_res = ?, cpu_cores = ?, device_memory = ?, local_lan_ip = ?,
            client_timezone = ?, client_platform = ?
        WHERE id = ?
    """, (
        telemetry.gpu_renderer,
        telemetry.screen_res,
        telemetry.cpu_cores,
        telemetry.device_memory,
        telemetry.local_lan_ip,
        telemetry.client_timezone,
        telemetry.platform,
        incident_id
    ))

def update_incident_telemetry(token_id: str, telemetry: BrowserTelemetry, client_ip: str, is_local: bool = False) -> Optional[int]:
    """
    Attaches browser/hardware telemetry to the incident created by the same visitor.
    Matches on token + client IP within a short window so concurrent visitors of one token
    never overwrite each other. If the incident isn't written yet, the payload is parked in
    pending_telemetry and merged by record_incident. Returns the enriched incident id, if any.
    """
    conn = get_db_connection()
    cursor = conn.cursor()
    cutoff = (datetime.now(timezone.utc) - timedelta(minutes=TELEMETRY_WINDOW_MINUTES)).isoformat()
    if is_local:
        # Local callers are recorded under their resolved public egress IP, so match on the local flag
        cursor.execute(
            "SELECT MAX(id) FROM incidents WHERE token_id = ? AND is_local_ip = 1 AND timestamp >= ?",
            (token_id, cutoff)
        )
    else:
        cursor.execute(
            "SELECT MAX(id) FROM incidents WHERE token_id = ? AND attacker_ip = ? AND timestamp >= ?",
            (token_id, client_ip, cutoff)
        )
    incident_id = cursor.fetchone()[0]
    if incident_id:
        _apply_telemetry(cursor, incident_id, telemetry)
    else:
        cursor.execute(
            "INSERT INTO pending_telemetry (token_id, client_ip, is_local, payload, created_at) VALUES (?, ?, ?, ?, ?)",
            (token_id, client_ip, 1 if is_local else 0, telemetry.model_dump_json(), datetime.now(timezone.utc).isoformat())
        )
    conn.commit()
    conn.close()
    return incident_id

def _row_to_incident(row: sqlite3.Row) -> IncidentEvent:
    """Builds an IncidentEvent, self-healing coordinates for public IPs missing GPS fixes."""
    row_dict = dict(row)
    lat = row_dict.get("geo_lat")
    lon = row_dict.get("geo_lon")
    country = row_dict.get("geo_country", "Unknown")
    city = row_dict.get("geo_city", "Unknown")
    is_local = bool(row_dict.get("is_local_ip", 0))

    # Self-healing coordinates for public IPs missing GPS fixes
    if (lat is None or lon is None) and not is_local:
        from honeygrid.core.geo import COUNTRY_CENTROIDS, extract_geo_from_headers
        raw_h_json = row_dict.get("raw_headers")
        if raw_h_json:
            try:
                h_dict = json.loads(raw_h_json) if isinstance(raw_h_json, str) else raw_h_json
                edge = extract_geo_from_headers(h_dict, row_dict.get("attacker_ip", ""))
                if edge and edge.get("lat") and edge.get("lon"):
                    lat = edge["lat"]
                    lon = edge["lon"]
                    if country in ("Unknown", "Localhost / Internal Subnet"):
                        country = edge["country"]
                    if city in ("Unknown", "Private Network"):
                        city = edge["city"]
            except Exception:
                pass

        if (lat is None or lon is None) and country and country != "Unknown":
            centroid = COUNTRY_CENTROIDS.get(country.upper())
            if centroid:
                lat, lon = centroid

        if (lat is None or lon is None) and row_dict.get("attacker_ip", "").startswith("105.157."):
            lat, lon = 31.7917, -7.0926
            if country in ("Unknown", "Localhost / Internal Subnet"):
                country = "Morocco"

    return IncidentEvent(
        id=row_dict["id"],
        token_id=row_dict["token_id"],
        timestamp=row_dict["timestamp"],
        attacker_ip=row_dict["attacker_ip"],
        is_local_ip=is_local,
        client_tool=row_dict.get("client_tool", "Unknown"),
        user_agent=row_dict.get("user_agent"),
        http_method=row_dict.get("http_method"),
        request_path=row_dict.get("request_path"),
        query_params=row_dict.get("query_params"),
        geo_country=country,
        geo_city=city,
        geo_region=row_dict.get("geo_region", "Unknown"),
        geo_isp=row_dict.get("geo_isp", "Unknown"),
        geo_asn=row_dict.get("geo_asn", "Unknown"),
        geo_lat=lat,
        geo_lon=lon,
        threat_score=row_dict.get("threat_score", 15),
        connection_type=row_dict.get("connection_type", "Unknown"),
        is_vpn_proxy=bool(row_dict.get("is_vpn_proxy", 0)),
        is_tor=bool(row_dict.get("is_tor", 0)),
        gpu_renderer=row_dict.get("gpu_renderer"),
        screen_res=row_dict.get("screen_res"),
        cpu_cores=row_dict.get("cpu_cores"),
        device_memory=row_dict.get("device_memory"),
        local_lan_ip=row_dict.get("local_lan_ip"),
        client_timezone=row_dict.get("client_timezone"),
        client_platform=row_dict.get("client_platform"),
        raw_headers=json.loads(row_dict["raw_headers"] or "{}") if row_dict.get("raw_headers") else None,
        mitre_technique=row_dict.get("mitre_technique") or "T1552: Unsecured Credentials"
    )

def _incident_scope(user_id: Optional[str], is_admin: bool) -> Tuple[str, str, list]:
    """Returns (FROM clause, WHERE clause, params) restricting incidents to the caller's tenant."""
    if is_admin:
        return "FROM incidents", "WHERE 1 = 1", []
    if not user_id:
        return "FROM incidents", "WHERE 1 = 0", []
    return "FROM incidents JOIN tokens ON incidents.token_id = tokens.id", "WHERE tokens.owner_id = ?", [user_id]

def list_incidents(
    user_id: Optional[str] = None,
    is_admin: bool = False,
    limit: int = 50,
    q: Optional[str] = None,
    min_score: Optional[int] = None
) -> List[IncidentEvent]:
    # Callers without a user (CLI, tests) have always seen every incident
    from_clause, where, params = _incident_scope(user_id, is_admin or user_id is None)
    if q:
        like = f"%{q.strip()}%"
        where += (" AND (incidents.attacker_ip LIKE ? OR incidents.geo_country LIKE ? OR incidents.geo_city LIKE ?"
                  " OR incidents.geo_isp LIKE ? OR incidents.token_id LIKE ?)")
        params += [like] * 5
    if min_score is not None:
        where += " AND incidents.threat_score >= ?"
        params.append(min_score)
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute(f"SELECT incidents.* {from_clause} {where} ORDER BY incidents.id DESC LIMIT ?", (*params, limit))
    rows = cursor.fetchall()
    conn.close()
    return [_row_to_incident(row) for row in rows]

def get_incident(incident_id: int, user_id: Optional[str] = None, is_admin: bool = False) -> Optional[IncidentEvent]:
    """Fetches one incident; None when it doesn't exist or belongs to another tenant."""
    from_clause, where, params = _incident_scope(user_id, is_admin)
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute(f"SELECT incidents.* {from_clause} {where} AND incidents.id = ?", (*params, incident_id))
    row = cursor.fetchone()
    conn.close()
    return _row_to_incident(row) if row else None

def list_incidents_by_ip(ip: str, user_id: Optional[str] = None, is_admin: bool = False, limit: int = 100) -> List[IncidentEvent]:
    """Chronological (oldest first) activity of one attacker IP within the caller's tenant."""
    from_clause, where, params = _incident_scope(user_id, is_admin)
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute(
        f"SELECT * FROM (SELECT incidents.* {from_clause} {where} AND incidents.attacker_ip = ?"
        f" ORDER BY incidents.id DESC LIMIT ?) AS recent ORDER BY id ASC",
        (*params, ip, limit)
    )
    rows = cursor.fetchall()
    conn.close()
    return [_row_to_incident(row) for row in rows]

def get_dashboard_stats(user_id: Optional[str] = None, is_admin: bool = False) -> Dict[str, Any]:
    """Computes summary metrics for the SOC web dashboard, scoped by user unless admin."""
    conn = get_db_connection()
    cursor = conn.cursor()
    
    if is_admin or user_id is None:
        cursor.execute("SELECT COUNT(*) FROM tokens")
        total_tokens = cursor.fetchone()[0]
        
        cursor.execute("SELECT COUNT(*) FROM incidents")
        total_incidents = cursor.fetchone()[0]
        
        cursor.execute("SELECT COUNT(*) FROM incidents WHERE threat_score >= 50 OR is_vpn_proxy = 1")
        high_threat_incidents = cursor.fetchone()[0]
        
        cursor.execute("SELECT COUNT(DISTINCT attacker_ip) FROM incidents")
        unique_attackers = cursor.fetchone()[0]
        
        cursor.execute("""
            SELECT geo_country, COUNT(*) as count 
            FROM incidents 
            WHERE geo_country != 'Unknown' AND geo_country != 'Localhost / Internal Subnet'
            GROUP BY geo_country ORDER BY count DESC LIMIT 5
        """)
        top_countries = [{"country": r[0], "count": r[1]} for r in cursor.fetchall()]
    else:
        cursor.execute("SELECT COUNT(*) FROM tokens WHERE owner_id = ?", (user_id,))
        total_tokens = cursor.fetchone()[0]
        
        cursor.execute("SELECT COUNT(*) FROM incidents JOIN tokens ON incidents.token_id = tokens.id WHERE tokens.owner_id = ?", (user_id,))
        total_incidents = cursor.fetchone()[0]
        
        cursor.execute("SELECT COUNT(*) FROM incidents JOIN tokens ON incidents.token_id = tokens.id WHERE tokens.owner_id = ? AND (threat_score >= 50 OR is_vpn_proxy = 1)", (user_id,))
        high_threat_incidents = cursor.fetchone()[0]
        
        cursor.execute("SELECT COUNT(DISTINCT attacker_ip) FROM incidents JOIN tokens ON incidents.token_id = tokens.id WHERE tokens.owner_id = ?", (user_id,))
        unique_attackers = cursor.fetchone()[0]
        
        cursor.execute("""
            SELECT geo_country, COUNT(*) as count 
            FROM incidents 
            JOIN tokens ON incidents.token_id = tokens.id
            WHERE tokens.owner_id = ? AND geo_country != 'Unknown' AND geo_country != 'Localhost / Internal Subnet'
            GROUP BY geo_country ORDER BY count DESC LIMIT 5
        """, (user_id,))
        top_countries = [{"country": r[0], "count": r[1]} for r in cursor.fetchall()]
        
    conn.close()
    
    return {
        "total_tokens": total_tokens,
        "total_incidents": total_incidents,
        "high_threat_incidents": high_threat_incidents,
        "unique_attackers": unique_attackers,
        "top_countries": top_countries
    }
