"""
UniversalQR Database Management Layer
Supports both MySQL and SQLite transparently with automatic fallback,
thread-local SQLite connection reuse, MySQL connection pooling, unified
parameter formatting (%s -> ?), composite indexes, and non-destructive migrations.
"""

import logging
import os
import re
import secrets
import sqlite3
import string
import threading
import uuid
from contextlib import contextmanager
from typing import Any, Dict, Iterator, List, Optional, Sequence, Tuple

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

logger = logging.getLogger("universal_qr.db")

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
DEFAULT_SQLITE_PATH = os.path.join(BASE_DIR, "database.db")

_ACTIVE_ENGINE: Optional[str] = None
_MYSQL_POOL = None
_INITIALIZED_MYSQL_CONNS: set = set()
_SQLITE_LOCAL = threading.local()

_SQLITE_PARAM_RE = re.compile(r"(?<!%)%s")

_USER_MIGRATIONS = {
    "mysql": {
        "user_code": "ALTER TABLE users ADD COLUMN user_code VARCHAR(20) UNIQUE NULL;",
        "avatar": "ALTER TABLE users ADD COLUMN avatar VARCHAR(500) NULL;",
        "avatar_color": "ALTER TABLE users ADD COLUMN avatar_color VARCHAR(20) DEFAULT '#5b5ce2';",
        "bio": "ALTER TABLE users ADD COLUMN bio TEXT NULL;",
        "phone": "ALTER TABLE users ADD COLUMN phone VARCHAR(255) NULL;",
        "role": "ALTER TABLE users ADD COLUMN role VARCHAR(20) DEFAULT 'user';",
        "is_active": "ALTER TABLE users ADD COLUMN is_active TINYINT(1) DEFAULT 1;",
        "session_version": "ALTER TABLE users ADD COLUMN session_version INT DEFAULT 1;",
        "failed_login_attempts": "ALTER TABLE users ADD COLUMN failed_login_attempts INT DEFAULT 0;",
        "locked_until": "ALTER TABLE users ADD COLUMN locked_until DOUBLE DEFAULT 0;",
        "totp_enabled": "ALTER TABLE users ADD COLUMN totp_enabled TINYINT(1) DEFAULT 0;",
        "totp_secret_enc": "ALTER TABLE users ADD COLUMN totp_secret_enc TEXT NULL;",
        "totp_last_step": "ALTER TABLE users ADD COLUMN totp_last_step BIGINT DEFAULT 0;",
        "backup_codes_hash": "ALTER TABLE users ADD COLUMN backup_codes_hash TEXT NULL;",
    },
    "sqlite": {
        "user_code": "ALTER TABLE users ADD COLUMN user_code TEXT;",
        "avatar": "ALTER TABLE users ADD COLUMN avatar TEXT;",
        "avatar_color": "ALTER TABLE users ADD COLUMN avatar_color TEXT DEFAULT '#5b5ce2';",
        "bio": "ALTER TABLE users ADD COLUMN bio TEXT;",
        "phone": "ALTER TABLE users ADD COLUMN phone TEXT;",
        "role": "ALTER TABLE users ADD COLUMN role TEXT DEFAULT 'user';",
        "is_active": "ALTER TABLE users ADD COLUMN is_active INTEGER DEFAULT 1;",
        "session_version": "ALTER TABLE users ADD COLUMN session_version INTEGER DEFAULT 1;",
        "failed_login_attempts": "ALTER TABLE users ADD COLUMN failed_login_attempts INTEGER DEFAULT 0;",
        "locked_until": "ALTER TABLE users ADD COLUMN locked_until REAL DEFAULT 0;",
        "totp_enabled": "ALTER TABLE users ADD COLUMN totp_enabled INTEGER DEFAULT 0;",
        "totp_secret_enc": "ALTER TABLE users ADD COLUMN totp_secret_enc TEXT;",
        "totp_last_step": "ALTER TABLE users ADD COLUMN totp_last_step INTEGER DEFAULT 0;",
        "backup_codes_hash": "ALTER TABLE users ADD COLUMN backup_codes_hash TEXT;",
    },
}

_PROFILE_MIGRATIONS = {
    "mysql": {
        "user_id": "ALTER TABLE universal_profiles ADD COLUMN user_id VARCHAR(36) NULL;",
        "updated_at": "ALTER TABLE universal_profiles ADD COLUMN updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP;",
        "visibility": "ALTER TABLE universal_profiles ADD COLUMN visibility VARCHAR(20) DEFAULT 'public';",
        "require_qr_sig": "ALTER TABLE universal_profiles ADD COLUMN require_qr_sig TINYINT(1) DEFAULT 0;",
        "qr_token": "ALTER TABLE universal_profiles ADD COLUMN qr_token VARCHAR(128) NULL;",
        "qr_version": "ALTER TABLE universal_profiles ADD COLUMN qr_version INT DEFAULT 1;",
        "qr_revoked": "ALTER TABLE universal_profiles ADD COLUMN qr_revoked TINYINT(1) DEFAULT 0;",
        "access_pin_hash": "ALTER TABLE universal_profiles ADD COLUMN access_pin_hash VARCHAR(255) NULL;",
    },
    "sqlite": {
        "user_id": "ALTER TABLE universal_profiles ADD COLUMN user_id TEXT;",
        "updated_at": "ALTER TABLE universal_profiles ADD COLUMN updated_at TIMESTAMP NULL;",
        "visibility": "ALTER TABLE universal_profiles ADD COLUMN visibility TEXT DEFAULT 'public';",
        "require_qr_sig": "ALTER TABLE universal_profiles ADD COLUMN require_qr_sig INTEGER DEFAULT 0;",
        "qr_token": "ALTER TABLE universal_profiles ADD COLUMN qr_token TEXT;",
        "qr_version": "ALTER TABLE universal_profiles ADD COLUMN qr_version INTEGER DEFAULT 1;",
        "qr_revoked": "ALTER TABLE universal_profiles ADD COLUMN qr_revoked INTEGER DEFAULT 0;",
        "access_pin_hash": "ALTER TABLE universal_profiles ADD COLUMN access_pin_hash TEXT;",
    },
}


def get_sqlite_path() -> str:
    """Return configured SQLite database file path."""
    return os.getenv("SQLITE_DB_PATH", DEFAULT_SQLITE_PATH)


def close_thread_connection() -> None:
    """Close cached thread-local SQLite connection if open."""
    conn = getattr(_SQLITE_LOCAL, "conn", None)
    if conn is not None:
        try:
            conn.close()
        except Exception:
            pass
        _SQLITE_LOCAL.conn = None
        _SQLITE_LOCAL.path = None


def reset_engine_cache() -> None:
    """Reset cached database engine, MySQL pool, and thread-local SQLite connection."""
    global _ACTIVE_ENGINE, _MYSQL_POOL
    _ACTIVE_ENGINE = None
    _MYSQL_POOL = None
    _INITIALIZED_MYSQL_CONNS.clear()
    close_thread_connection()


def _mysql_config() -> Dict[str, Any]:
    cfg: Dict[str, Any] = {
        "host": os.getenv("MYSQL_HOST", "localhost"),
        "user": os.getenv("MYSQL_USER", "root"),
        "password": os.getenv("MYSQL_PASSWORD", ""),
        "database": os.getenv("MYSQL_DATABASE", "universal_qr"),
        "port": int(os.getenv("MYSQL_PORT", "3306")),
    }
    ssl_ca = os.getenv("MYSQL_SSL_CA", "").strip()
    if ssl_ca:
        cfg["ssl_ca"] = ssl_ca
        cfg["ssl_verify_cert"] = os.getenv("MYSQL_SSL_VERIFY", "true").lower() == "true"
    elif os.getenv("MYSQL_REQUIRE_SSL", "false").lower() == "true":
        cfg["ssl_disabled"] = False
    return cfg


def detect_engine() -> str:
    """Detect and cache active database engine ('mysql' or 'sqlite')."""
    global _ACTIVE_ENGINE
    if _ACTIVE_ENGINE:
        return _ACTIVE_ENGINE

    db_pref = os.getenv("DB_TYPE", "").strip().lower()
    if db_pref == "sqlite":
        _ACTIVE_ENGINE = "sqlite"
        logger.info("Using SQLite database by explicit DB_TYPE preference: %s", get_sqlite_path())
        return _ACTIVE_ENGINE

    cfg = _mysql_config()
    try:
        import mysql.connector
        conn = mysql.connector.connect(**cfg, connection_timeout=3)
        conn.close()
        _ACTIVE_ENGINE = "mysql"
        logger.info(
            "Connected successfully to MySQL database '%s' at %s:%s",
            cfg["database"],
            cfg["host"],
            cfg["port"],
        )
        return _ACTIVE_ENGINE
    except Exception as exc:
        logger.warning("Could not connect to MySQL (%s). Falling back to SQLite.", type(exc).__name__)
        _ACTIVE_ENGINE = "sqlite"
        return _ACTIVE_ENGINE


class DatabaseSession:
    """Unified query wrapper across MySQL and SQLite connections."""

    __slots__ = ("engine", "connection")

    def __init__(self, engine: str, connection: Any) -> None:
        self.engine = engine
        self.connection = connection

    def _prepare_sql(self, sql: str) -> str:
        if self.engine == "sqlite":
            return _SQLITE_PARAM_RE.sub("?", sql)
        return sql

    def execute(self, sql: str, params: Optional[Sequence[Any]] = None) -> Any:
        """Execute parameterized SQL query and return the open cursor."""
        prepared_sql = self._prepare_sql(sql)
        params = params or ()
        if self.engine == "mysql":
            cursor = self.connection.cursor(dictionary=True, buffered=True)
        else:
            cursor = self.connection.cursor()
        cursor.execute(prepared_sql, params)
        return cursor

    def fetchall(self, sql: str, params: Optional[Sequence[Any]] = None) -> List[Dict[str, Any]]:
        """Execute query and return all rows as a list of dicts."""
        cursor = self.execute(sql, params)
        try:
            rows = cursor.fetchall() or []
            return [dict(row) for row in rows]
        finally:
            cursor.close()

    def fetchone(self, sql: str, params: Optional[Sequence[Any]] = None) -> Optional[Dict[str, Any]]:
        """Execute query and return single row dict or None."""
        cursor = self.execute(sql, params)
        try:
            row = cursor.fetchone()
            return dict(row) if row is not None else None
        finally:
            cursor.close()

    def commit(self) -> None:
        self.connection.commit()

    def rollback(self) -> None:
        self.connection.rollback()

    def close(self) -> None:
        self.connection.close()


def _get_mysql_connection() -> Any:
    """Obtain a MySQL connection from a lazy-initialized pool."""
    global _MYSQL_POOL
    from mysql.connector import pooling

    if _MYSQL_POOL is None:
        _MYSQL_POOL = pooling.MySQLConnectionPool(
            pool_name="uqr_pool",
            pool_size=int(os.getenv("MYSQL_POOL_SIZE", "10")),
            pool_reset_session=True,
            autocommit=False,
            **_mysql_config(),
        )
    conn = _MYSQL_POOL.get_connection()
    conn_id = getattr(conn, "connection_id", id(conn))
    if conn_id not in _INITIALIZED_MYSQL_CONNS:
        cur = conn.cursor()
        try:
            cur.execute(
                "SET SESSION sql_mode = "
                "'STRICT_TRANS_TABLES,ERROR_FOR_DIVISION_BY_ZERO,NO_ENGINE_SUBSTITUTION'"
            )
        finally:
            cur.close()
        _INITIALIZED_MYSQL_CONNS.add(conn_id)
    return conn


def _get_sqlite_connection() -> sqlite3.Connection:
    """Return a thread-local pooled SQLite connection tuned for high concurrency."""
    db_path = get_sqlite_path()
    cached_conn = getattr(_SQLITE_LOCAL, "conn", None)
    cached_path = getattr(_SQLITE_LOCAL, "path", None)

    if cached_conn is not None and cached_path == db_path:
        try:
            if os.path.exists(db_path):
                return cached_conn
        except Exception:
            pass
        close_thread_connection()

    db_dir = os.path.dirname(db_path)
    if db_dir:
        os.makedirs(db_dir, exist_ok=True)
    conn = sqlite3.connect(db_path, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute("PRAGMA synchronous = NORMAL;")
    conn.execute("PRAGMA temp_store = MEMORY;")
    conn.execute("PRAGMA cache_size = -16000;")
    conn.execute("PRAGMA mmap_size = 67108864;")
    conn.execute("PRAGMA busy_timeout = 5000;")
    _SQLITE_LOCAL.conn = conn
    _SQLITE_LOCAL.path = db_path
    return conn


@contextmanager
def get_db() -> Iterator[DatabaseSession]:
    """Provide a transactional DatabaseSession with automatic commit/rollback."""
    engine = detect_engine()
    if engine == "mysql":
        conn = _get_mysql_connection()
        close_on_exit = True
    else:
        conn = _get_sqlite_connection()
        close_on_exit = False

    session = DatabaseSession(engine, conn)
    try:
        yield session
        session.commit()
    except Exception:
        try:
            session.rollback()
        except Exception:
            pass
        if not close_on_exit:
            close_thread_connection()
        raise
    finally:
        if close_on_exit:
            session.close()


def get_active_engine() -> str:
    """Return the active database engine name ('mysql' or 'sqlite')."""
    return detect_engine()


def record_audit_event(
    event_type: str,
    user_id: Optional[str] = None,
    severity: str = "INFO",
    ip_address: str = "",
    user_agent: str = "",
    target_id: str = "",
    details: str = "",
) -> None:
    """Persist a security audit event safely without disrupting primary request flow."""
    try:
        with get_db() as s:
            s.execute(
                """
                INSERT INTO audit_logs (
                    id, user_id, event_type, severity, ip_address, user_agent, target_id, details
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    str(uuid.uuid4()),
                    user_id,
                    str(event_type)[:64],
                    str(severity)[:16],
                    str(ip_address or "")[:64],
                    str(user_agent or "")[:255],
                    str(target_id or "")[:64],
                    str(details or "")[:1000],
                ),
            )
    except Exception as exc:
        logger.warning("Could not write audit log (%s): %s", event_type, type(exc).__name__)


def _apply_missing_columns(
    db: DatabaseSession,
    existing_cols: set,
    migrations: Dict[str, str],
) -> None:
    """Execute non-destructive ALTER TABLE statements for any missing columns."""
    for col, stmt in migrations.items():
        if col not in existing_cols:
            db.execute(stmt)


def _ensure_mysql_schema(db: DatabaseSession, db_name: str) -> None:
    db.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id VARCHAR(36) PRIMARY KEY,
            user_code VARCHAR(20) UNIQUE,
            name VARCHAR(100) NOT NULL,
            email VARCHAR(255) NOT NULL UNIQUE,
            password VARCHAR(255) NOT NULL,
            avatar VARCHAR(500) NULL,
            avatar_color VARCHAR(20) DEFAULT '#5b5ce2',
            bio TEXT NULL,
            phone VARCHAR(255) NULL,
            role VARCHAR(20) DEFAULT 'user',
            is_active TINYINT(1) DEFAULT 1,
            session_version INT DEFAULT 1,
            failed_login_attempts INT DEFAULT 0,
            locked_until DOUBLE DEFAULT 0,
            totp_enabled TINYINT(1) DEFAULT 0,
            totp_secret_enc TEXT NULL,
            totp_last_step BIGINT DEFAULT 0,
            backup_codes_hash TEXT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
    """)

    db.execute("""
        CREATE TABLE IF NOT EXISTS universal_profiles (
            id VARCHAR(36) PRIMARY KEY,
            user_id VARCHAR(36) NULL,
            name VARCHAR(255) NOT NULL,
            category VARCHAR(100) NOT NULL,
            description TEXT,
            photo VARCHAR(500),
            custom_fields LONGTEXT,
            qr_code VARCHAR(500),
            visibility VARCHAR(20) DEFAULT 'public',
            require_qr_sig TINYINT(1) DEFAULT 0,
            qr_token VARCHAR(128) NULL,
            qr_version INT DEFAULT 1,
            qr_revoked TINYINT(1) DEFAULT 0,
            access_pin_hash VARCHAR(255) NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
    """)

    db.execute("""
        CREATE TABLE IF NOT EXISTS audit_logs (
            id VARCHAR(36) PRIMARY KEY,
            user_id VARCHAR(36) NULL,
            event_type VARCHAR(64) NOT NULL,
            severity VARCHAR(16) DEFAULT 'INFO',
            ip_address VARCHAR(64) DEFAULT '',
            user_agent VARCHAR(255) DEFAULT '',
            target_id VARCHAR(64) DEFAULT '',
            details TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
    """)

    col_sql = (
        "SELECT COLUMN_NAME FROM INFORMATION_SCHEMA.COLUMNS "
        "WHERE TABLE_SCHEMA = %s AND TABLE_NAME = %s"
    )
    cols_users = {row["COLUMN_NAME"] for row in db.fetchall(col_sql, (db_name, "users"))}
    _apply_missing_columns(db, cols_users, _USER_MIGRATIONS["mysql"])

    phone_len_row = db.fetchone(
        "SELECT CHARACTER_MAXIMUM_LENGTH FROM INFORMATION_SCHEMA.COLUMNS "
        "WHERE TABLE_SCHEMA = %s AND TABLE_NAME = 'users' AND COLUMN_NAME = 'phone'",
        (db_name,),
    )
    if phone_len_row and (phone_len_row.get("CHARACTER_MAXIMUM_LENGTH") or 0) < 255:
        db.execute("ALTER TABLE users MODIFY COLUMN phone VARCHAR(255) NULL;")

    cols_profiles = {row["COLUMN_NAME"] for row in db.fetchall(col_sql, (db_name, "universal_profiles"))}
    _apply_missing_columns(db, cols_profiles, _PROFILE_MIGRATIONS["mysql"])

    idx_sql = (
        "SELECT INDEX_NAME FROM INFORMATION_SCHEMA.STATISTICS "
        "WHERE TABLE_SCHEMA = %s AND TABLE_NAME = %s"
    )
    profile_indexes = {row["INDEX_NAME"] for row in db.fetchall(idx_sql, (db_name, "universal_profiles"))}
    mysql_profile_idx: List[Tuple[str, str]] = [
        (
            "idx_profiles_user_created",
            "CREATE INDEX idx_profiles_user_created ON universal_profiles (user_id, created_at);",
        ),
        (
            "idx_profiles_user_cat_created",
            "CREATE INDEX idx_profiles_user_cat_created ON universal_profiles (user_id, category, created_at);",
        ),
        ("idx_profiles_photo", "CREATE INDEX idx_profiles_photo ON universal_profiles (photo(191));"),
        ("idx_profiles_qrcode", "CREATE INDEX idx_profiles_qrcode ON universal_profiles (qr_code(191));"),
    ]
    for name, ddl in mysql_profile_idx:
        if name not in profile_indexes:
            db.execute(ddl)

    audit_indexes = {row["INDEX_NAME"] for row in db.fetchall(idx_sql, (db_name, "audit_logs"))}
    if "idx_audit_user_created" not in audit_indexes:
        db.execute("CREATE INDEX idx_audit_user_created ON audit_logs (user_id, created_at);")
    if "idx_audit_event_created" not in audit_indexes:
        db.execute("CREATE INDEX idx_audit_event_created ON audit_logs (event_type, created_at);")


def _ensure_sqlite_schema(db: DatabaseSession) -> None:
    db.execute("PRAGMA journal_mode = WAL;")
    db.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id TEXT PRIMARY KEY,
            user_code TEXT UNIQUE,
            name TEXT NOT NULL,
            email TEXT NOT NULL UNIQUE,
            password TEXT NOT NULL,
            avatar TEXT,
            avatar_color TEXT DEFAULT '#5b5ce2',
            bio TEXT,
            phone TEXT,
            role TEXT DEFAULT 'user',
            is_active INTEGER DEFAULT 1,
            session_version INTEGER DEFAULT 1,
            failed_login_attempts INTEGER DEFAULT 0,
            locked_until REAL DEFAULT 0,
            totp_enabled INTEGER DEFAULT 0,
            totp_secret_enc TEXT,
            totp_last_step INTEGER DEFAULT 0,
            backup_codes_hash TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
    """)

    db.execute("""
        CREATE TABLE IF NOT EXISTS universal_profiles (
            id TEXT PRIMARY KEY,
            user_id TEXT,
            name TEXT NOT NULL,
            category TEXT NOT NULL,
            description TEXT DEFAULT '',
            photo TEXT DEFAULT '',
            custom_fields TEXT DEFAULT '[]',
            qr_code TEXT DEFAULT '',
            visibility TEXT DEFAULT 'public',
            require_qr_sig INTEGER DEFAULT 0,
            qr_token TEXT,
            qr_version INTEGER DEFAULT 1,
            qr_revoked INTEGER DEFAULT 0,
            access_pin_hash TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
    """)

    db.execute("""
        CREATE TABLE IF NOT EXISTS audit_logs (
            id TEXT PRIMARY KEY,
            user_id TEXT,
            event_type TEXT NOT NULL,
            severity TEXT DEFAULT 'INFO',
            ip_address TEXT DEFAULT '',
            user_agent TEXT DEFAULT '',
            target_id TEXT DEFAULT '',
            details TEXT DEFAULT '',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
    """)

    cols_users = {row["name"] for row in db.fetchall("PRAGMA table_info(users)")}
    _apply_missing_columns(db, cols_users, _USER_MIGRATIONS["sqlite"])

    cols_profiles = {row["name"] for row in db.fetchall("PRAGMA table_info(universal_profiles)")}
    _apply_missing_columns(db, cols_profiles, _PROFILE_MIGRATIONS["sqlite"])

    sqlite_indexes = (
        "CREATE INDEX IF NOT EXISTS idx_profiles_user_created "
        "ON universal_profiles (user_id, created_at DESC);",
        "CREATE INDEX IF NOT EXISTS idx_profiles_user_cat_created "
        "ON universal_profiles (user_id, category, created_at DESC);",
        "CREATE INDEX IF NOT EXISTS idx_profiles_photo ON universal_profiles (photo);",
        "CREATE INDEX IF NOT EXISTS idx_profiles_qrcode ON universal_profiles (qr_code);",
        "CREATE INDEX IF NOT EXISTS idx_users_code ON users (user_code);",
        "CREATE INDEX IF NOT EXISTS idx_audit_user_created ON audit_logs (user_id, created_at DESC);",
        "CREATE INDEX IF NOT EXISTS idx_audit_event_created ON audit_logs (event_type, created_at DESC);",
    )
    for ddl in sqlite_indexes:
        db.execute(ddl)


def initialize_database() -> None:
    """Initialize tables, indexes, and non-destructive schema migrations."""
    engine = detect_engine()
    with get_db() as db:
        if engine == "mysql":
            _ensure_mysql_schema(db, _mysql_config()["database"])
        else:
            _ensure_sqlite_schema(db)

        users_without_code = db.fetchall("SELECT id FROM users WHERE user_code IS NULL OR user_code = ''")
        alphabet = string.ascii_uppercase + string.digits
        for user in users_without_code:
            code = "UQR-" + "".join(secrets.choice(alphabet) for _ in range(6))
            db.execute("UPDATE users SET user_code = %s WHERE id = %s", (code, user["id"]))

        db.execute("UPDATE users SET role = 'user' WHERE role IS NULL OR role = ''")
        db.execute("UPDATE users SET is_active = 1 WHERE is_active IS NULL")
        db.execute("UPDATE users SET session_version = 1 WHERE session_version IS NULL")

        first_user = db.fetchone("SELECT id FROM users ORDER BY created_at ASC LIMIT 1")
        if first_user:
            db.execute(
                "UPDATE universal_profiles SET user_id = %s WHERE user_id IS NULL OR user_id = ''",
                (first_user["id"],),
            )

        profiles_without_token = db.fetchall(
            "SELECT id FROM universal_profiles WHERE qr_token IS NULL OR qr_token = ''"
        )
        for prof in profiles_without_token:
            db.execute(
                "UPDATE universal_profiles SET qr_token = %s WHERE id = %s",
                (secrets.token_urlsafe(24), prof["id"]),
            )
        db.execute("UPDATE universal_profiles SET visibility = 'public' WHERE visibility IS NULL OR visibility = ''")
        db.execute("UPDATE universal_profiles SET qr_version = 1 WHERE qr_version IS NULL")
        db.execute("UPDATE universal_profiles SET qr_revoked = 0 WHERE qr_revoked IS NULL")
        db.execute("UPDATE universal_profiles SET require_qr_sig = 0 WHERE require_qr_sig IS NULL")

    logger.info("UniversalQR database initialized successfully using %s engine.", engine.upper())
