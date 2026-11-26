"""
UniversalQR Database Management Layer
Supports both MySQL and SQLite transparently with automatic fallback,
unified parameter formatting (%s -> ? for SQLite), dictionary-style results,
performance indexes, and non-destructive schema migrations.
"""

import logging
import os
import re
import secrets
import sqlite3
import string
from contextlib import contextmanager

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

logger = logging.getLogger("universal_qr.db")

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
DEFAULT_SQLITE_PATH = os.path.join(BASE_DIR, "database.db")

_ACTIVE_ENGINE = None  # Cached engine: "mysql" or "sqlite"
_MYSQL_POOL = None


def get_sqlite_path():
    """Return configured SQLite database file path."""
    return os.getenv("SQLITE_DB_PATH", DEFAULT_SQLITE_PATH)


def reset_engine_cache():
    """Reset cached database engine and connection pool."""
    global _ACTIVE_ENGINE, _MYSQL_POOL
    _ACTIVE_ENGINE = None
    _MYSQL_POOL = None


def _mysql_config():
    return {
        "host": os.getenv("MYSQL_HOST", "localhost"),
        "user": os.getenv("MYSQL_USER", "root"),
        "password": os.getenv("MYSQL_PASSWORD", ""),
        "database": os.getenv("MYSQL_DATABASE", "universal_qr"),
        "port": int(os.getenv("MYSQL_PORT", "3306")),
    }


def detect_engine():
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
        logger.warning("Could not connect to MySQL (%s). Falling back to SQLite.", exc)
        _ACTIVE_ENGINE = "sqlite"
        return _ACTIVE_ENGINE


class DatabaseSession:
    """Unified query wrapper across MySQL and SQLite connections."""

    def __init__(self, engine, connection):
        self.engine = engine
        self.connection = connection

    def _prepare_sql(self, sql):
        if self.engine == "sqlite":
            return re.sub(r"(?<!%)%s", "?", sql)
        return sql

    def execute(self, sql, params=None):
        prepared_sql = self._prepare_sql(sql)
        params = params or ()
        if self.engine == "mysql":
            cursor = self.connection.cursor(dictionary=True, buffered=True)
        else:
            cursor = self.connection.cursor()
        cursor.execute(prepared_sql, params)
        return cursor

    def fetchall(self, sql, params=None):
        cursor = self.execute(sql, params)
        try:
            rows = cursor.fetchall() or []
            return [dict(row) for row in rows]
        finally:
            cursor.close()

    def fetchone(self, sql, params=None):
        cursor = self.execute(sql, params)
        try:
            row = cursor.fetchone()
            return dict(row) if row is not None else None
        finally:
            cursor.close()

    def commit(self):
        self.connection.commit()

    def rollback(self):
        self.connection.rollback()

    def close(self):
        self.connection.close()


def _get_mysql_connection():
    """Obtain a MySQL connection from a lazy-initialized pool."""
    global _MYSQL_POOL
    import mysql.connector
    from mysql.connector import pooling

    if _MYSQL_POOL is None:
        _MYSQL_POOL = pooling.MySQLConnectionPool(
            pool_name="uqr_pool",
            pool_size=int(os.getenv("MYSQL_POOL_SIZE", "5")),
            pool_reset_session=True,
            autocommit=False,
            **_mysql_config(),
        )
    return _MYSQL_POOL.get_connection()


@contextmanager
def get_db():
    """Provide a transactional DatabaseSession with automatic commit/rollback."""
    engine = detect_engine()
    if engine == "mysql":
        conn = _get_mysql_connection()
    else:
        db_path = get_sqlite_path()
        db_dir = os.path.dirname(db_path)
        if db_dir:
            os.makedirs(db_dir, exist_ok=True)
        conn = sqlite3.connect(db_path, timeout=10)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute("PRAGMA journal_mode = WAL;")
        conn.execute("PRAGMA synchronous = NORMAL;")
        conn.execute("PRAGMA temp_store = MEMORY;")
        conn.execute("PRAGMA cache_size = -8000;")
        conn.execute("PRAGMA busy_timeout = 5000;")

    session = DatabaseSession(engine, conn)
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


def get_active_engine():
    """Return the active database engine name."""
    return detect_engine()


def _ensure_mysql_schema(db, db_name):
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
            phone VARCHAR(50) NULL,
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
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
    """)

    cols_users = {
        row["COLUMN_NAME"]
        for row in db.fetchall(
            "SELECT COLUMN_NAME FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA = %s AND TABLE_NAME = 'users'",
            (db_name,),
        )
    }
    user_migrations = {
        "user_code": "ALTER TABLE users ADD COLUMN user_code VARCHAR(20) UNIQUE NULL;",
        "avatar": "ALTER TABLE users ADD COLUMN avatar VARCHAR(500) NULL;",
        "avatar_color": "ALTER TABLE users ADD COLUMN avatar_color VARCHAR(20) DEFAULT '#5b5ce2';",
        "bio": "ALTER TABLE users ADD COLUMN bio TEXT NULL;",
        "phone": "ALTER TABLE users ADD COLUMN phone VARCHAR(50) NULL;",
    }
    for col, stmt in user_migrations.items():
        if col not in cols_users:
            db.execute(stmt)

    cols_profiles = {
        row["COLUMN_NAME"]
        for row in db.fetchall(
            "SELECT COLUMN_NAME FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA = %s AND TABLE_NAME = 'universal_profiles'",
            (db_name,),
        )
    }
    if "user_id" not in cols_profiles:
        db.execute("ALTER TABLE universal_profiles ADD COLUMN user_id VARCHAR(36) NULL;")
    if "updated_at" not in cols_profiles:
        db.execute("ALTER TABLE universal_profiles ADD COLUMN updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP;")

    existing_indexes = {
        row["INDEX_NAME"]
        for row in db.fetchall(
            "SELECT INDEX_NAME FROM INFORMATION_SCHEMA.STATISTICS WHERE TABLE_SCHEMA = %s AND TABLE_NAME = 'universal_profiles'",
            (db_name,),
        )
    }
    if "idx_profiles_user_created" not in existing_indexes:
        db.execute("CREATE INDEX idx_profiles_user_created ON universal_profiles (user_id, created_at);")


def _ensure_sqlite_schema(db):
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
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
    """)

    cols_users = {row["name"] for row in db.fetchall("PRAGMA table_info(users)")}
    user_migrations = {
        "user_code": "ALTER TABLE users ADD COLUMN user_code TEXT;",
        "avatar": "ALTER TABLE users ADD COLUMN avatar TEXT;",
        "avatar_color": "ALTER TABLE users ADD COLUMN avatar_color TEXT DEFAULT '#5b5ce2';",
        "bio": "ALTER TABLE users ADD COLUMN bio TEXT;",
        "phone": "ALTER TABLE users ADD COLUMN phone TEXT;",
    }
    for col, stmt in user_migrations.items():
        if col not in cols_users:
            db.execute(stmt)

    cols_profiles = {row["name"] for row in db.fetchall("PRAGMA table_info(universal_profiles)")}
    if "user_id" not in cols_profiles:
        db.execute("ALTER TABLE universal_profiles ADD COLUMN user_id TEXT;")
    if "updated_at" not in cols_profiles:
        db.execute("ALTER TABLE universal_profiles ADD COLUMN updated_at TIMESTAMP NULL;")

    db.execute("CREATE INDEX IF NOT EXISTS idx_profiles_user_created ON universal_profiles (user_id, created_at DESC);")
    db.execute("CREATE INDEX IF NOT EXISTS idx_users_code ON users (user_code);")


def initialize_database():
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

        first_user = db.fetchone("SELECT id FROM users ORDER BY created_at ASC LIMIT 1")
        if first_user:
            db.execute(
                "UPDATE universal_profiles SET user_id = %s WHERE user_id IS NULL OR user_id = ''",
                (first_user["id"],),
            )

    logger.info("UniversalQR database initialized successfully using %s engine.", engine.upper())
