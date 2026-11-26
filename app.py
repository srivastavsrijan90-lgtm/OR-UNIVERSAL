"""
UniversalQR - Universal QR Identity & Information System
Flask Application Controller, Middleware, & Route Handlers
"""

import hashlib
import hmac
import json
import logging
import math
import os
import re
import secrets
import string
import threading
import time
import uuid
import gzip
from collections import defaultdict, deque
from datetime import timedelta
from functools import wraps
from typing import Any, Dict, Optional, Tuple
from urllib.parse import urlsplit

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

from flask import (
    Flask,
    abort,
    flash,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    send_from_directory,
    session,
    url_for,
)
from werkzeug.middleware.proxy_fix import ProxyFix

import avatar
import db
import security
from services import media_service, validation_service

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("universal_qr")

BASE_DIR = os.path.abspath(os.path.dirname(__file__))

app = Flask(
    __name__,
    template_folder="template",
    static_folder="static",
)

# Trust reverse proxy headers ONLY when explicitly behind trusted proxies (e.g. Render)
_TRUSTED_PROXY_COUNT = int(os.getenv("TRUSTED_PROXY_COUNT", "1" if os.getenv("RENDER") else "0"))
if _TRUSTED_PROXY_COUNT > 0:
    app.wsgi_app = ProxyFix(
        app.wsgi_app,
        x_for=_TRUSTED_PROXY_COUNT,
        x_proto=_TRUSTED_PROXY_COUNT,
        x_host=_TRUSTED_PROXY_COUNT,
        x_prefix=_TRUSTED_PROXY_COUNT,
    )

app.secret_key = security.resolve_secret_key()
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024 * 1024
app.config["SEND_FILE_MAX_AGE_DEFAULT"] = 86400
app.config["SESSION_COOKIE_NAME"] = "uqr_session"
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = (
    os.getenv("SESSION_COOKIE_SECURE", "true" if security.is_production_env() else "false").lower() == "true"
)
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(hours=12)
app.config["SESSION_IDLE_TIMEOUT_SECONDS"] = int(os.getenv("SESSION_IDLE_TIMEOUT_SECONDS", "3600"))
app.config["SESSION_ABSOLUTE_TIMEOUT_SECONDS"] = int(os.getenv("SESSION_ABSOLUTE_TIMEOUT_SECONDS", "43200"))
app.config["CSRF_ENABLED"] = True
app.config["RATELIMIT_ENABLED"] = True
app.config["GZIP_MIN_SIZE"] = 1024

app.config["UPLOAD_FOLDER"] = os.path.join(BASE_DIR, "static", "uploads")
app.config["QR_FOLDER"] = os.path.join(BASE_DIR, "static", "qrcodes")
app.config["AVATAR_FOLDER"] = os.path.join(BASE_DIR, "static", "avatars")

for _folder in (app.config["UPLOAD_FOLDER"], app.config["QR_FOLDER"], app.config["AVATAR_FOLDER"]):
    os.makedirs(_folder, exist_ok=True)

ALLOWED_CATEGORIES = validation_service.ALLOWED_CATEGORIES
MAX_LOGIN_FAILURES_BEFORE_LOCK = 5
ACCOUNT_LOCKOUT_SECONDS = 900
PENDING_2FA_TTL_SECONDS = 300
DEFAULT_PAGE_SIZE = 24
MAX_PAGE_SIZE = 60

_SAFE_MEDIA_FILENAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_RATE_BUCKETS: Dict[str, deque] = defaultdict(deque)
_RATE_LOCK = threading.Lock()
_MAX_RATE_BUCKET_KEYS = 10000

_MEDIA_CACHE = media_service.MediaAccessCache(ttl_seconds=30.0, max_entries=4096)

_RECENT_CREATES: Dict[str, Tuple[float, str]] = {}
_RECENT_CREATES_LOCK = threading.Lock()
_DUPLICATE_SUBMIT_WINDOW = 2.5

_COMPRESSIBLE_MIMES = frozenset({
    "text/html",
    "text/css",
    "text/plain",
    "application/javascript",
    "text/javascript",
    "application/json",
    "image/svg+xml",
})
_STATIC_GZIP_CACHE: Dict[Tuple[str, str], bytes] = {}
_STATIC_GZIP_LOCK = threading.Lock()

_NO_STORE_ENDPOINTS = frozenset({
    "index",
    "login",
    "login_2fa",
    "signup",
    "create_profile",
    "edit_profile",
    "settings",
    "admin_audit",
})

db.initialize_database()


# --------------------------------------------------
# THIN BACKWARD-COMPATIBLE HELPERS & CORE UTILITIES
# --------------------------------------------------

def _save_validated_image_bytes(
    raw_bytes: bytes,
    base_filename: str,
    target_folder: Optional[str] = None,
    rel_prefix: str = "uploads",
) -> str:
    return media_service.save_validated_image_bytes(
        raw_bytes,
        base_filename,
        target_folder or app.config["UPLOAD_FOLDER"],
        rel_prefix=rel_prefix,
    )


def _generate_profile_qr(profile_id: str, qr_token: str, qr_version: int) -> str:
    sig = security.sign_qr_payload(profile_id, qr_token, qr_version, app.secret_key)
    profile_url = url_for(
        "view_profile",
        profile_id=profile_id,
        v=int(qr_version),
        sig=sig,
        _external=True,
    )
    return media_service.generate_profile_qr_png(profile_id, profile_url, app.config["QR_FOLDER"])


def delete_static_file(relative_path: Optional[str]) -> None:
    media_service.delete_static_file(app.static_folder, relative_path, cache=_MEDIA_CACHE)


def _is_csrf_enabled() -> bool:
    return bool(app.config.get("CSRF_ENABLED", True) and app.config.get("WTF_CSRF_ENABLED", True))


def _client_ip() -> str:
    return request.remote_addr or "unknown"


def _ua_fingerprint() -> str:
    ua = request.headers.get("User-Agent") or ""
    if not ua:
        return ""
    return hashlib.sha256(ua.encode("utf-8", errors="ignore")).hexdigest()[:16]


def _check_rate_limit(bucket_key: str, max_attempts: int = 20, window_seconds: int = 60) -> bool:
    """Thread-safe sliding-window rate limiter with bounded stale-entry eviction."""
    if not app.config.get("RATELIMIT_ENABLED", True):
        return True
    now = time.monotonic()
    cutoff = now - window_seconds
    with _RATE_LOCK:
        if len(_RATE_BUCKETS) >= _MAX_RATE_BUCKET_KEYS:
            stale = [k for k, dq in _RATE_BUCKETS.items() if not dq or dq[-1] < cutoff]
            for key in stale:
                del _RATE_BUCKETS[key]
            if len(_RATE_BUCKETS) >= _MAX_RATE_BUCKET_KEYS:
                oldest = sorted(_RATE_BUCKETS.items(), key=lambda item: item[1][-1] if item[1] else 0)
                for key, _ in oldest[: len(_RATE_BUCKETS) // 4]:
                    del _RATE_BUCKETS[key]

        bucket = _RATE_BUCKETS[bucket_key]
        while bucket and bucket[0] < cutoff:
            bucket.popleft()
        if len(bucket) >= max_attempts:
            return False
        bucket.append(now)
        return True


def _generate_unique_user_code() -> str:
    chars = string.ascii_uppercase + string.digits
    return "UQR-" + "".join(secrets.choice(chars) for _ in range(6))


# --------------------------------------------------
# SESSION, CSRF, RBAC & RESPONSE HEADERS
# --------------------------------------------------

def _issue_authenticated_session(user_row: Dict[str, Any]) -> None:
    """Regenerate session cleanly to prevent session fixation."""
    session.clear()
    session.permanent = True
    now = int(time.time())
    session["csrf_token"] = secrets.token_hex(32)
    session["user_id"] = user_row["id"]
    session["user_name"] = user_row["name"]
    session["user_email"] = user_row["email"]
    session["user_code"] = user_row.get("user_code") or "UQR"
    session["user_avatar"] = user_row.get("avatar") or ""
    session["user_role"] = user_row.get("role") or "user"
    session["session_version"] = int(user_row.get("session_version") or 1)
    session["issued_at"] = now
    session["last_active"] = now
    session["ua_fp"] = _ua_fingerprint()


def _verify_origin_header() -> bool:
    origin = request.headers.get("Origin")
    if origin:
        parsed_origin = urlsplit(origin)
        parsed_host = urlsplit(request.host_url)
        return (parsed_origin.scheme, parsed_origin.netloc) == (parsed_host.scheme, parsed_host.netloc)

    referer = request.headers.get("Referer")
    if referer:
        parsed_ref = urlsplit(referer)
        if parsed_ref.netloc and parsed_ref.netloc != request.host:
            return False
    return True


def verify_csrf() -> None:
    """Enforce constant-time CSRF token and same-origin validation on unsafe methods."""
    if request.method not in ("POST", "PUT", "PATCH", "DELETE") or not _is_csrf_enabled():
        return
    if not _verify_origin_header():
        logger.warning("Cross-origin request rejected for %s from %s", request.path, _client_ip())
        db.record_audit_event(
            "CSRF_ORIGIN_MISMATCH",
            user_id=session.get("user_id"),
            severity="WARNING",
            ip_address=_client_ip(),
            user_agent=request.headers.get("User-Agent", ""),
            details=f"path={request.path}",
        )
        abort(403)

    expected = session.get("csrf_token", "")
    token = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token") or ""
    if not expected or not token or not hmac.compare_digest(str(token), str(expected)):
        logger.warning("CSRF token validation failed for path %s from %s", request.path, _client_ip())
        db.record_audit_event(
            "CSRF_FAILURE",
            user_id=session.get("user_id"),
            severity="WARNING",
            ip_address=_client_ip(),
            user_agent=request.headers.get("User-Agent", ""),
            details=f"path={request.path}",
        )
        abort(403)


def _validate_active_user_session():
    """Validate session expiry, UA binding, account status, and session_version."""
    now = int(time.time())
    issued_at = int(session.get("issued_at") or now)
    last_active = int(session.get("last_active") or now)
    idle_limit = app.config["SESSION_IDLE_TIMEOUT_SECONDS"]
    abs_limit = app.config["SESSION_ABSOLUTE_TIMEOUT_SECONDS"]

    if (now - issued_at) > abs_limit or (now - last_active) > idle_limit:
        uid = session.get("user_id")
        session.clear()
        session["csrf_token"] = secrets.token_hex(32)
        db.record_audit_event("SESSION_EXPIRED", user_id=uid, ip_address=_client_ip())
        flash("Your session expired for your security. Please sign in again.", "warning")
        return redirect(url_for("login"))

    expected_ua = session.get("ua_fp", "")
    current_ua = _ua_fingerprint()
    if expected_ua and current_ua and not hmac.compare_digest(expected_ua, current_ua):
        uid = session.get("user_id")
        session.clear()
        session["csrf_token"] = secrets.token_hex(32)
        db.record_audit_event(
            "SESSION_UA_MISMATCH",
            user_id=uid,
            severity="WARNING",
            ip_address=_client_ip(),
            user_agent=request.headers.get("User-Agent", ""),
        )
        flash("Session security verification failed. Please sign in again.", "warning")
        return redirect(url_for("login"))

    with db.get_db() as s:
        user_row = s.fetchone(
            """
            SELECT id, user_code, name, email, avatar, role, is_active, session_version
            FROM users WHERE id = %s
            """,
            (session["user_id"],),
        )

    if (
        not user_row
        or int(user_row.get("is_active") or 0) != 1
        or int(user_row.get("session_version") or 1) != int(session.get("session_version") or 1)
    ):
        session.clear()
        session["csrf_token"] = secrets.token_hex(32)
        flash("Your session is no longer valid. Please sign in again.", "warning")
        return redirect(url_for("login"))

    if (now - last_active) >= 60:
        session["last_active"] = now

    g.current_user = {
        "id": user_row["id"],
        "name": user_row["name"],
        "email": user_row["email"],
        "code": user_row.get("user_code") or "UQR",
        "avatar": user_row.get("avatar") or "",
        "role": user_row.get("role") or "user",
    }
    return None


@app.before_request
def security_before_request():
    """Initialize CSRF token, block raw media static URLs, validate session, and enforce CSRF."""
    g.current_user = None
    g.csrf_verified = False
    g.media_public_cacheable = False

    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(32)

    if request.path.startswith("/static/uploads/") or request.path.startswith("/static/qrcodes/"):
        abort(403)

    if "pending_2fa_user_id" in session:
        if time.time() > float(session.get("pending_2fa_expires_at", 0)):
            session.pop("pending_2fa_user_id", None)
            session.pop("pending_2fa_expires_at", None)

    if "user_id" in session:
        redirect_resp = _validate_active_user_session()
        if redirect_resp is not None:
            return redirect_resp

    if request.method in ("POST", "PUT", "PATCH", "DELETE"):
        verify_csrf()
        g.csrf_verified = True


def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not g.get("current_user"):
            flash("Please sign in to access this page.", "warning")
            return redirect(url_for("login", next=request.path))
        return f(*args, **kwargs)
    return decorated_function


def admin_required(f):
    @wraps(f)
    @login_required
    def decorated_function(*args, **kwargs):
        if (g.current_user or {}).get("role") != "admin":
            db.record_audit_event(
                "UNAUTHORIZED_ADMIN_ACCESS",
                user_id=(g.current_user or {}).get("id"),
                severity="WARNING",
                ip_address=_client_ip(),
                details=f"path={request.path}",
            )
            abort(403)
        return f(*args, **kwargs)
    return decorated_function


def _apply_security_headers(response) -> None:
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault(
        "Permissions-Policy",
        "geolocation=(), microphone=(), camera=(self), payment=(), usb=()",
    )
    response.headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")
    response.headers.setdefault("Cross-Origin-Resource-Policy", "same-origin")
    response.headers.setdefault("X-Permitted-Cross-Domain-Policies", "none")

    if request.is_secure or app.config.get("SESSION_COOKIE_SECURE"):
        response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")

    if request.path.startswith("/static/avatars/") or response.mimetype == "image/svg+xml":
        response.headers["Content-Security-Policy"] = "default-src 'none'; style-src 'unsafe-inline'"
        return

    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
        "font-src 'self' https://fonts.gstatic.com; "
        "img-src 'self' data: blob:; "
        "media-src 'self' blob:; "
        "connect-src 'self'; "
        "object-src 'none'; "
        "frame-ancestors 'self'; "
        "base-uri 'self'; "
        "form-action 'self'",
    )


def _apply_cache_headers(response) -> None:
    if request.path.startswith("/media/"):
        if getattr(g, "media_public_cacheable", False) and response.status_code in (200, 304):
            response.headers["Cache-Control"] = "public, max-age=3600"
        else:
            response.headers["Cache-Control"] = "no-store, max-age=0"
            response.headers["Pragma"] = "no-cache"
    elif request.endpoint in _NO_STORE_ENDPOINTS:
        response.headers["Cache-Control"] = "no-store, max-age=0"
        response.headers["Pragma"] = "no-cache"


def _maybe_compress_response(response) -> None:
    if (
        response.status_code != 200
        or response.mimetype not in _COMPRESSIBLE_MIMES
        or "Content-Encoding" in response.headers
        or "gzip" not in request.headers.get("Accept-Encoding", "").lower()
    ):
        return

    etag = response.headers.get("ETag")
    if request.path.startswith("/static/") and etag:
        with _STATIC_GZIP_LOCK:
            cached_gz = _STATIC_GZIP_CACHE.get((request.path, etag))
        if cached_gz is not None:
            response.direct_passthrough = False
            response.set_data(cached_gz)
            response.headers["Content-Encoding"] = "gzip"
            response.headers["Content-Length"] = str(len(cached_gz))
            response.headers.add("Vary", "Accept-Encoding")
            return

    response.direct_passthrough = False
    raw_data = response.get_data()
    if len(raw_data) < app.config["GZIP_MIN_SIZE"]:
        return

    compressed = gzip.compress(raw_data, compresslevel=5)
    if len(compressed) < len(raw_data):
        if request.path.startswith("/static/") and etag:
            with _STATIC_GZIP_LOCK:
                if len(_STATIC_GZIP_CACHE) > 256:
                    _STATIC_GZIP_CACHE.clear()
                _STATIC_GZIP_CACHE[(request.path, etag)] = compressed
        response.set_data(compressed)
        response.headers["Content-Encoding"] = "gzip"
        response.headers["Content-Length"] = str(len(compressed))
        response.headers.add("Vary", "Accept-Encoding")


@app.after_request
def apply_security_and_perf_headers(response):
    """Attach HTTP security headers, cache directives, and gzip compression."""
    _apply_security_headers(response)
    _apply_cache_headers(response)
    _maybe_compress_response(response)
    return response


# --------------------------------------------------
# TEMPLATE FILTERS & CONTEXT PROCESSORS
# --------------------------------------------------

@app.template_filter("format_date")
def format_date_filter(val: Any) -> str:
    if not val:
        return "Recent"
    if hasattr(val, "strftime"):
        return val.strftime("%Y-%m-%d")
    return str(val)[:10]


@app.template_filter("format_datetime")
def format_datetime_filter(val: Any) -> str:
    if not val:
        return "Recent"
    if hasattr(val, "strftime"):
        return val.strftime("%Y-%m-%d %H:%M")
    return str(val)[:16]


@app.template_filter("safe_filename")
def safe_filename_filter(val: Any) -> str:
    return security.safe_download_filename(val)


def media_url(relative_path: Optional[str]) -> str:
    """Build access-controlled /media/ URL for uploads & qrcodes, or /static/ for avatars."""
    if not relative_path:
        return ""
    norm = str(relative_path).replace("\\", "/").lstrip("/")
    if norm.startswith("uploads/"):
        return url_for("serve_media", kind="uploads", filename=norm[len("uploads/"):])
    if norm.startswith("qrcodes/"):
        return url_for("serve_media", kind="qrcodes", filename=norm[len("qrcodes/"):])
    return url_for("static", filename=norm)


@app.context_processor
def inject_template_globals() -> Dict[str, Any]:
    return {
        "csrf_token": session.get("csrf_token", ""),
        "current_user": g.get("current_user"),
        "active_engine": db.get_active_engine(),
        "media_url": media_url,
    }


# --------------------------------------------------
# PROFILE ACCESS & QUERY HELPERS
# --------------------------------------------------

def _can_access_profile(profile_row: Dict[str, Any]) -> Tuple[bool, bool, bool]:
    """Return (allowed, is_owner, is_admin) for the given profile row."""
    current = g.get("current_user")
    is_owner = bool(current and profile_row.get("user_id") == current["id"])
    is_admin = bool(current and current.get("role") == "admin")
    if is_owner or is_admin:
        return True, is_owner, is_admin

    if int(profile_row.get("qr_revoked") or 0) == 1:
        return False, False, False

    if (profile_row.get("visibility") or "public") == "private":
        unlocked = session.get("unlocked_profiles") or []
        return (profile_row["id"] in unlocked), False, False

    return True, False, False


def _fetch_profile(profile_id: str, columns: str) -> Optional[Dict[str, Any]]:
    if not security.SAFE_ID_RE.match(profile_id):
        return None
    with db.get_db() as s:
        return s.fetchone(f"SELECT {columns} FROM universal_profiles WHERE id = %s", (profile_id,))


def _require_owned_profile(
    profile_id: str,
    columns: str,
    audit_event: str,
    denied_message: str,
) -> Tuple[Optional[Dict[str, Any]], Optional[Any]]:
    """
    Fetch a profile and enforce ownership by g.current_user.
    Returns (profile_dict, None) when authorized, or (None, response) on 404/redirect.
    """
    profile = _fetch_profile(profile_id, columns)
    if not profile:
        return None, (render_template("404.html"), 404)
    if profile.get("user_id") != g.current_user["id"]:
        db.record_audit_event(
            audit_event,
            user_id=g.current_user["id"],
            target_id=profile_id,
            severity="WARNING",
            ip_address=_client_ip(),
        )
        flash(denied_message, "error")
        return None, redirect(url_for("index"))
    return profile, None


def _decode_custom_fields(raw_json: Optional[str]) -> list:
    try:
        parsed = json.loads(raw_json or "[]")
        return parsed if isinstance(parsed, list) else []
    except (TypeError, ValueError):
        return []


# --------------------------------------------------
# HEALTH & PROTECTED MEDIA ROUTES
# --------------------------------------------------

@app.route("/health")
def health_check():
    """Lightweight liveness & database readiness endpoint."""
    return jsonify({"status": "ok", "engine": db.get_active_engine()}), 200


@app.route("/media/<kind>/<filename>")
def serve_media(kind: str, filename: str):
    """Access-controlled media route with TTL cache and conditional ETag/304 support."""
    if not _check_rate_limit(f"media:{_client_ip()}", max_attempts=180, window_seconds=60):
        abort(429)

    if kind not in ("uploads", "qrcodes") or not _SAFE_MEDIA_FILENAME_RE.match(filename):
        abort(404)

    rel_path = f"{kind}/{filename}"
    profile = _MEDIA_CACHE.get(rel_path)
    if profile is None:
        col = "photo" if kind == "uploads" else "qr_code"
        with db.get_db() as s:
            profile = s.fetchone(
                f"SELECT id, user_id, visibility, qr_revoked FROM universal_profiles WHERE {col} = %s",
                (rel_path,),
            )
        if profile:
            _MEDIA_CACHE.set(rel_path, profile)

    if not profile:
        abort(404)

    allowed, _, _ = _can_access_profile(profile)
    if not allowed:
        abort(403)

    target_dir = app.config["UPLOAD_FOLDER"] if kind == "uploads" else app.config["QR_FOLDER"]
    if not media_service.resolve_safe_path(target_dir, filename):
        abort(404)

    is_public_active = (
        (profile.get("visibility") or "public") == "public"
        and int(profile.get("qr_revoked") or 0) == 0
    )
    g.media_public_cacheable = is_public_active
    return send_from_directory(
        target_dir,
        filename,
        conditional=True,
        max_age=3600 if is_public_active else 0,
    )


# --------------------------------------------------
# AUTHENTICATION & 2FA ROUTES
# --------------------------------------------------

@app.route("/signup", methods=["GET", "POST"])
def signup():
    if g.get("current_user"):
        return redirect(url_for("index"))

    if request.method == "POST":
        if not _check_rate_limit(f"signup:{_client_ip()}", max_attempts=15, window_seconds=60):
            flash("Too many signup attempts. Please wait a minute and try again.", "error")
            return render_template("signup.html"), 429

        name = security.clean_text(request.form.get("name", ""), 100)
        email = security.clean_text(request.form.get("email", ""), 255).lower()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        if not name or not email or not password:
            flash("All fields marked with an asterisk are required.", "error")
            return render_template("signup.html")
        if len(name) < 2 or len(name) > 100:
            flash("Please enter a valid full name (2 to 100 characters).", "error")
            return render_template("signup.html")
        if not security.is_valid_email(email):
            flash("Please enter a valid email address.", "error")
            return render_template("signup.html")

        pw_err = validation_service.validate_password_pair(
            password, confirm_password, email=email, name=name
        )
        if pw_err:
            flash(pw_err, "error")
            return render_template("signup.html")

        user_id = str(uuid.uuid4())
        user_code = _generate_unique_user_code()
        hashed_password = security.hash_password(password)
        avatar_path = avatar.generate_user_avatar_svg(
            user_id, name, user_code, output_dir=app.config["AVATAR_FOLDER"]
        )

        try:
            with db.get_db() as s:
                if s.fetchone("SELECT id FROM users WHERE email = %s", (email,)):
                    delete_static_file(avatar_path)
                    flash("This email address is already registered. Please sign in instead.", "error")
                    return render_template("signup.html")

                s.execute(
                    """
                    INSERT INTO users (id, user_code, name, email, password, avatar, role, is_active, session_version)
                    VALUES (%s, %s, %s, %s, %s, %s, 'user', 1, 1)
                    """,
                    (user_id, user_code, name, email, hashed_password, avatar_path),
                )

            _issue_authenticated_session({
                "id": user_id,
                "name": name,
                "email": email,
                "user_code": user_code,
                "avatar": avatar_path,
                "role": "user",
                "session_version": 1,
            })
            db.record_audit_event(
                "SIGNUP",
                user_id=user_id,
                ip_address=_client_ip(),
                user_agent=request.headers.get("User-Agent", ""),
            )
            flash(f"Welcome to UniversalQR, {name}! Your unique digital identity is created.", "success")
            return redirect(url_for("index"))

        except Exception as error:
            delete_static_file(avatar_path)
            logger.exception("Signup error: %s", type(error).__name__)
            flash("An error occurred while creating your account. Please try again.", "error")

    return render_template("signup.html")


def _sync_login_user_metadata(user: Dict[str, Any], password: str, needs_rehash: bool) -> None:
    """Update legacy password hash, missing user_code/avatar, and reset failure counters."""
    user_code = user.get("user_code") or _generate_unique_user_code()
    avatar_path = user.get("avatar")
    avatar_full_path = (
        media_service.resolve_safe_path(app.static_folder, avatar_path) if avatar_path else None
    )
    if not avatar_path or not avatar_full_path or not os.path.exists(avatar_full_path):
        avatar_path = avatar.generate_user_avatar_svg(
            user["id"], user["name"], user_code, output_dir=app.config["AVATAR_FOLDER"]
        )

    updates = []
    params = []
    if needs_rehash:
        updates.append("password = %s")
        params.append(security.hash_password(password))
    if not user.get("user_code"):
        updates.append("user_code = %s")
        params.append(user_code)
    if avatar_path != user.get("avatar"):
        updates.append("avatar = %s")
        params.append(avatar_path)
    if int(user.get("failed_login_attempts") or 0) > 0 or float(user.get("locked_until") or 0) > 0:
        updates.extend(["failed_login_attempts = 0", "locked_until = 0"])

    if updates:
        params.append(user["id"])
        with db.get_db() as s:
            s.execute(f"UPDATE users SET {', '.join(updates)} WHERE id = %s", tuple(params))

    user["user_code"] = user_code
    user["avatar"] = avatar_path


@app.route("/login", methods=["GET", "POST"])
def login():
    if g.get("current_user"):
        return redirect(url_for("index"))

    if request.method == "POST":
        if not _check_rate_limit(f"login:{_client_ip()}", max_attempts=20, window_seconds=60):
            db.record_audit_event(
                "RATE_LIMIT_LOGIN_IP",
                severity="WARNING",
                ip_address=_client_ip(),
                user_agent=request.headers.get("User-Agent", ""),
            )
            flash("Too many sign-in attempts. Please wait a minute and try again.", "error")
            return render_template("login.html"), 429

        email = security.clean_text(request.form.get("email", ""), 255).lower()
        password = request.form.get("password", "")
        if not email or not password or len(password) > security.MAX_PASSWORD_LENGTH:
            flash("Please enter both email and password.", "error")
            return render_template("login.html")

        email_bucket = "login_acct:" + hashlib.sha256(email.encode("utf-8")).hexdigest()[:16]
        if not _check_rate_limit(email_bucket, max_attempts=12, window_seconds=60):
            db.record_audit_event(
                "RATE_LIMIT_LOGIN_ACCOUNT",
                severity="WARNING",
                ip_address=_client_ip(),
                details=f"email_hash={email_bucket}",
            )
            flash("Too many sign-in attempts for this account. Please wait and try again.", "error")
            return render_template("login.html"), 429

        with db.get_db() as s:
            user = s.fetchone(
                """
                SELECT id, user_code, name, email, password, avatar, role, is_active,
                       session_version, failed_login_attempts, locked_until, totp_enabled
                FROM users WHERE email = %s
                """,
                (email,),
            )

        now_ts = time.time()
        if user and float(user.get("locked_until") or 0) > now_ts:
            db.record_audit_event(
                "LOGIN_BLOCKED_LOCKED", user_id=user["id"], severity="WARNING", ip_address=_client_ip()
            )
            flash("Account temporarily locked due to repeated failed attempts. Please try again later.", "error")
            return render_template("login.html"), 429

        if user and int(user.get("is_active") or 0) != 1:
            security.verify_password(None, password)
            flash("Invalid email or password. Please check your credentials.", "error")
            return render_template("login.html")

        password_ok, needs_rehash = security.verify_password(user["password"] if user else None, password)
        if user and password_ok:
            _sync_login_user_metadata(user, password, needs_rehash)
            if int(user.get("totp_enabled") or 0) == 1:
                next_url = request.args.get("next", "")
                session.clear()
                session["csrf_token"] = secrets.token_hex(32)
                session["pending_2fa_user_id"] = user["id"]
                session["pending_2fa_expires_at"] = now_ts + PENDING_2FA_TTL_SECONDS
                if security.is_safe_redirect_url(next_url):
                    session["pending_2fa_next"] = next_url
                return redirect(url_for("login_2fa"))

            _issue_authenticated_session(user)
            db.record_audit_event(
                "LOGIN_SUCCESS",
                user_id=user["id"],
                ip_address=_client_ip(),
                user_agent=request.headers.get("User-Agent", ""),
            )
            flash(f"Welcome back, {user['name']}!", "success")
            next_url = request.args.get("next", "")
            return redirect(next_url if security.is_safe_redirect_url(next_url) else url_for("index"))

        if user:
            failures = int(user.get("failed_login_attempts") or 0) + 1
            lock_until = now_ts + ACCOUNT_LOCKOUT_SECONDS if failures >= MAX_LOGIN_FAILURES_BEFORE_LOCK else 0
            with db.get_db() as s:
                s.execute(
                    "UPDATE users SET failed_login_attempts = %s, locked_until = %s WHERE id = %s",
                    (failures, lock_until, user["id"]),
                )
            db.record_audit_event(
                "LOGIN_FAILED",
                user_id=user["id"],
                severity="WARNING",
                ip_address=_client_ip(),
                details=f"failures={failures}",
            )
            if lock_until:
                flash("Too many failed login attempts. Account locked for 15 minutes.", "error")
                return render_template("login.html"), 429
        else:
            db.record_audit_event("LOGIN_FAILED_UNKNOWN_EMAIL", severity="INFO", ip_address=_client_ip())

        flash("Invalid email or password. Please check your credentials.", "error")

    return render_template("login.html")


@app.route("/login/2fa", methods=["GET", "POST"])
def login_2fa():
    pending_uid = session.get("pending_2fa_user_id")
    if not pending_uid or time.time() > float(session.get("pending_2fa_expires_at", 0)):
        session.pop("pending_2fa_user_id", None)
        session.pop("pending_2fa_expires_at", None)
        flash("Two-factor authentication session expired. Please sign in again.", "warning")
        return redirect(url_for("login"))

    if request.method == "POST":
        if not _check_rate_limit(f"2fa:{_client_ip()}", max_attempts=6, window_seconds=60) or not _check_rate_limit(
            f"2fa_user:{pending_uid}", max_attempts=6, window_seconds=60
        ):
            db.record_audit_event("2FA_RATE_LIMIT", user_id=pending_uid, severity="WARNING", ip_address=_client_ip())
            flash("Too many verification attempts. Please wait a minute.", "error")
            return render_template("login_2fa.html"), 429

        code = security.clean_text(request.form.get("code", ""), 32)
        with db.get_db() as s:
            user = s.fetchone(
                """
                SELECT id, user_code, name, email, avatar, role, is_active, session_version,
                       totp_enabled, totp_secret_enc, totp_last_step, backup_codes_hash
                FROM users WHERE id = %s
                """,
                (pending_uid,),
            )

        if not user or int(user.get("totp_enabled") or 0) != 1 or int(user.get("is_active") or 0) != 1:
            session.clear()
            return redirect(url_for("login"))

        secret = security.decrypt_field(user.get("totp_secret_enc") or "", app.secret_key)
        totp_ok, matched_step = security.verify_totp_code(
            secret, code, last_used_step=user.get("totp_last_step") or 0
        )
        backup_ok = False
        updated_backup_json = None
        if not totp_ok:
            backup_ok, updated_backup_json = security.consume_backup_code(
                user.get("backup_codes_hash") or "[]", code, app.secret_key
            )

        if totp_ok or backup_ok:
            with db.get_db() as s:
                if totp_ok:
                    s.execute("UPDATE users SET totp_last_step = %s WHERE id = %s", (matched_step, user["id"]))
                else:
                    s.execute(
                        "UPDATE users SET backup_codes_hash = %s WHERE id = %s",
                        (updated_backup_json, user["id"]),
                    )

            next_url = session.get("pending_2fa_next", "")
            _issue_authenticated_session(user)
            db.record_audit_event(
                "LOGIN_2FA_SUCCESS",
                user_id=user["id"],
                ip_address=_client_ip(),
                details="backup_code" if backup_ok else "totp",
            )
            if backup_ok:
                flash("Signed in with a single-use backup code. Consider regenerating your backup codes.", "warning")
            else:
                flash(f"Welcome back, {user['name']}!", "success")
            return redirect(next_url if security.is_safe_redirect_url(next_url) else url_for("index"))

        db.record_audit_event("2FA_FAILED", user_id=pending_uid, severity="WARNING", ip_address=_client_ip())
        flash("Invalid authentication or backup code.", "error")

    return render_template("login_2fa.html")


@app.route("/logout", methods=["POST"])
def logout():
    uid = session.get("user_id")
    session.clear()
    session["csrf_token"] = secrets.token_hex(32)
    if uid:
        db.record_audit_event("LOGOUT", user_id=uid, ip_address=_client_ip())
    flash("You have been signed out safely. Come back soon!", "info")
    return redirect(url_for("login"))


# --------------------------------------------------
# DASHBOARD (HOME) WITH SCALABLE PAGINATION
# --------------------------------------------------

def _parse_pagination_args() -> Tuple[int, int]:
    try:
        page = max(1, int(request.args.get("page", "1")))
    except ValueError:
        page = 1
    try:
        per_page = min(MAX_PAGE_SIZE, max(6, int(request.args.get("per_page", str(DEFAULT_PAGE_SIZE)))))
    except ValueError:
        per_page = DEFAULT_PAGE_SIZE
    return page, per_page


@app.route("/")
@login_required
def index():
    user_id = g.current_user["id"]
    page, per_page = _parse_pagination_args()
    q = security.clean_text(request.args.get("q", ""), 100)
    category_filter = security.clean_text(request.args.get("category", ""), 100)

    where_clauses = ["user_id = %s"]
    params: list = [user_id]
    if category_filter and category_filter in ALLOWED_CATEGORIES:
        where_clauses.append("category = %s")
        params.append(category_filter)
    if q:
        like_q = f"%{q}%"
        where_clauses.append("(name LIKE %s OR description LIKE %s)")
        params.extend([like_q, like_q])
    where_sql = " AND ".join(where_clauses)

    with db.get_db() as s:
        stats_row = s.fetchone(
            "SELECT COUNT(*) AS total_all, COUNT(DISTINCT category) AS cat_count "
            "FROM universal_profiles WHERE user_id = %s",
            (user_id,),
        )
        total_all = int((stats_row or {}).get("total_all") or 0)
        categories_count = int((stats_row or {}).get("cat_count") or 0)

        if where_sql == "user_id = %s":
            filtered_total = total_all
        else:
            cnt_row = s.fetchone(f"SELECT COUNT(*) AS cnt FROM universal_profiles WHERE {where_sql}", tuple(params))
            filtered_total = int((cnt_row or {}).get("cnt") or 0)

        total_pages = max(1, math.ceil(filtered_total / per_page)) if filtered_total else 1
        page = min(page, total_pages)
        offset = (page - 1) * per_page

        profiles = s.fetchall(
            f"""
            SELECT id, user_id, name, category, description, photo, qr_code,
                   visibility, qr_revoked, qr_version, created_at
            FROM universal_profiles
            WHERE {where_sql}
            ORDER BY created_at DESC
            LIMIT %s OFFSET %s
            """,
            tuple(params + [per_page, offset]),
        )

    return render_template(
        "index.html",
        profiles=profiles,
        total_profiles=total_all,
        filtered_total=filtered_total,
        categories_count=categories_count,
        page=page,
        total_pages=total_pages,
        search_query=q,
        selected_category=category_filter,
    )


# --------------------------------------------------
# PROFILE MANAGEMENT (CREATE, VIEW, EDIT, DELETE, QR CONTROLS)
# --------------------------------------------------

@app.route("/create", methods=["GET", "POST"])
@login_required
def create_profile():
    if request.method != "POST":
        return render_template("create_profile.html")

    user_id = g.current_user["id"]
    if not _check_rate_limit(f"create:{user_id}", max_attempts=60, window_seconds=60):
        flash("Too many profile creation requests. Please slow down.", "error")
        return redirect(url_for("create_profile"))

    payload, form_err = validation_service.parse_profile_form(request.form)
    if form_err or payload is None:
        flash(form_err or "Invalid form data.", "error")
        return redirect(url_for("create_profile"))

    dedup_sig = hashlib.sha256(
        f"{user_id}|{payload.name}|{payload.category}|{payload.description}|"
        f"{payload.visibility}|{payload.custom_fields_json}".encode("utf-8")
    ).hexdigest()
    now_mono = time.monotonic()
    with _RECENT_CREATES_LOCK:
        stale_keys = [k for k, v in _RECENT_CREATES.items() if (now_mono - v[0]) > _DUPLICATE_SUBMIT_WINDOW]
        for key in stale_keys:
            del _RECENT_CREATES[key]
        existing_dup = _RECENT_CREATES.get(dedup_sig)
        if existing_dup:
            return redirect(url_for("view_profile", profile_id=existing_dup[1]))

    access_pin_hash = security.hash_password(payload.access_pin) if payload.access_pin else None
    profile_id = str(uuid.uuid4())
    qr_token = secrets.token_urlsafe(24)
    qr_version = 1
    photo_path = ""
    qr_path = ""

    try:
        photo_path, _ = media_service.process_profile_photo_input(
            profile_id,
            request.form.get("camera_photo", "").strip(),
            request.files.get("photo"),
            app.config["UPLOAD_FOLDER"],
        )
        qr_path = _generate_profile_qr(profile_id, qr_token, qr_version)

        with db.get_db() as s:
            s.execute(
                """
                INSERT INTO universal_profiles (
                    id, user_id, name, category, description,
                    photo, custom_fields, qr_code, visibility,
                    require_qr_sig, qr_token, qr_version, qr_revoked, access_pin_hash
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, 0, %s)
                """,
                (
                    profile_id,
                    user_id,
                    payload.name,
                    payload.category,
                    payload.description,
                    photo_path,
                    payload.custom_fields_json,
                    qr_path,
                    payload.visibility,
                    payload.require_qr_sig,
                    qr_token,
                    qr_version,
                    access_pin_hash,
                ),
            )

        with _RECENT_CREATES_LOCK:
            _RECENT_CREATES[dedup_sig] = (time.monotonic(), profile_id)

        db.record_audit_event(
            "PROFILE_CREATED",
            user_id=user_id,
            target_id=profile_id,
            ip_address=_client_ip(),
            details=f"visibility={payload.visibility}",
        )
        flash(f"Digital identity for '{payload.name}' and QR code generated successfully!", "success")
        return redirect(url_for("view_profile", profile_id=profile_id))

    except ValueError as val_err:
        delete_static_file(photo_path)
        delete_static_file(qr_path)
        db.record_audit_event(
            "INVALID_UPLOAD",
            user_id=user_id,
            severity="WARNING",
            ip_address=_client_ip(),
            details=str(val_err),
        )
        flash(str(val_err), "error")
        return redirect(url_for("create_profile"))
    except Exception as error:
        delete_static_file(photo_path)
        delete_static_file(qr_path)
        logger.exception("Profile creation failed: %s", type(error).__name__)
        flash("Failed to create profile. Please try again.", "error")
        return redirect(url_for("create_profile"))


@app.route("/profile/<profile_id>")
def view_profile(profile_id: str):
    """Public/private view of a digital identity profile with QR signature & revocation checks."""
    if not _check_rate_limit(f"view:{_client_ip()}", max_attempts=120, window_seconds=60):
        abort(429)

    profile = _fetch_profile(
        profile_id,
        """
        id, user_id, name, category, description, photo,
        custom_fields, qr_code, visibility, require_qr_sig,
        qr_token, qr_version, qr_revoked, access_pin_hash,
        created_at, updated_at
        """,
    )
    if not profile:
        return render_template("404.html"), 404

    current = g.get("current_user")
    is_owner = bool(current and profile.get("user_id") == current["id"])
    is_admin = bool(current and current.get("role") == "admin")

    if int(profile.get("qr_revoked") or 0) == 1 and not (is_owner or is_admin):
        return render_template("qr_revoked.html"), 410

    provided_sig = request.args.get("sig", "").strip()
    provided_v = request.args.get("v", "").strip()
    qr_verified = False

    if provided_sig:
        current_v = int(profile.get("qr_version") or 1)
        try:
            req_v = int(provided_v) if provided_v else current_v
        except ValueError:
            req_v = -1

        if req_v != current_v or not security.verify_qr_signature(
            profile_id, profile.get("qr_token") or "", current_v, provided_sig, app.secret_key
        ):
            db.record_audit_event(
                "QR_INVALID_SIGNATURE",
                user_id=(current or {}).get("id"),
                target_id=profile_id,
                severity="WARNING",
                ip_address=_client_ip(),
            )
            return render_template(
                "qr_invalid.html",
                reason="This QR signature is invalid, tampered with, or superseded by a newer QR code.",
            ), 403
        qr_verified = True
    elif int(profile.get("require_qr_sig") or 0) == 1 and not (is_owner or is_admin):
        return render_template(
            "qr_invalid.html",
            reason="This identity requires scanning its official signed QR code.",
        ), 403

    if (profile.get("visibility") or "public") == "private" and not (is_owner or is_admin):
        unlocked = session.get("unlocked_profiles") or []
        if profile_id not in unlocked:
            has_pin = bool(profile.get("access_pin_hash"))
            return render_template("private_profile_lock.html", profile_id=profile_id, has_pin=has_pin), 403

    profile["custom_fields"] = _decode_custom_fields(profile.get("custom_fields"))
    signed_qr_url = url_for(
        "view_profile",
        profile_id=profile_id,
        v=int(profile.get("qr_version") or 1),
        sig=security.sign_qr_payload(
            profile_id, profile.get("qr_token") or "", int(profile.get("qr_version") or 1), app.secret_key
        ),
        _external=True,
    )

    return render_template(
        "profile.html",
        profile=profile,
        qr_verified=qr_verified,
        signed_qr_url=signed_qr_url,
        is_owner=is_owner,
    )


@app.route("/profile/<profile_id>/unlock", methods=["POST"])
def unlock_private_profile(profile_id: str):
    """Verify optional Access PIN to view a private profile."""
    if not security.SAFE_ID_RE.match(profile_id):
        return render_template("404.html"), 404

    if not _check_rate_limit(f"pin:{_client_ip()}:{profile_id}", max_attempts=6, window_seconds=60):
        flash("Too many PIN attempts. Please wait a minute.", "error")
        return render_template("private_profile_lock.html", profile_id=profile_id, has_pin=True), 429

    pin = request.form.get("access_pin", "").strip()
    profile = _fetch_profile(profile_id, "id, visibility, qr_revoked, access_pin_hash")
    if not profile:
        return render_template("404.html"), 404
    if int(profile.get("qr_revoked") or 0) == 1:
        return render_template("qr_revoked.html"), 410
    if not profile.get("access_pin_hash"):
        abort(403)

    ok, _ = security.verify_password(profile["access_pin_hash"], pin)
    if ok:
        unlocked = list(session.get("unlocked_profiles") or [])
        if profile_id not in unlocked:
            unlocked.append(profile_id)
        session["unlocked_profiles"] = unlocked[-20:]
        db.record_audit_event("PRIVATE_PROFILE_UNLOCKED", target_id=profile_id, ip_address=_client_ip())
        return redirect(url_for("view_profile", profile_id=profile_id))

    db.record_audit_event(
        "PRIVATE_PROFILE_PIN_FAILED", target_id=profile_id, severity="WARNING", ip_address=_client_ip()
    )
    flash("Incorrect Access PIN.", "error")
    return render_template("private_profile_lock.html", profile_id=profile_id, has_pin=True), 403


@app.route("/profile/<profile_id>/edit", methods=["GET", "POST"])
@login_required
def edit_profile(profile_id: str):
    profile, denied = _require_owned_profile(
        profile_id,
        """
        id, user_id, name, category, description, photo,
        custom_fields, qr_code, visibility, require_qr_sig,
        qr_version, qr_revoked, access_pin_hash, created_at, updated_at
        """,
        "IDOR_EDIT_ATTEMPT",
        "You are not authorized to edit this profile.",
    )
    if denied is not None:
        return denied

    if request.method == "POST":
        if not _check_rate_limit(f"edit:{g.current_user['id']}", max_attempts=30, window_seconds=60):
            flash("Too many update requests. Please wait a minute.", "error")
            return redirect(url_for("edit_profile", profile_id=profile_id))

        payload, form_err = validation_service.parse_profile_form(
            request.form, default_visibility=profile.get("visibility") or "public"
        )
        if form_err or payload is None:
            flash(form_err or "Invalid form data.", "error")
            return redirect(url_for("edit_profile", profile_id=profile_id))

        clear_pin = request.form.get("clear_pin") == "1"
        access_pin_hash = profile.get("access_pin_hash")
        if clear_pin:
            access_pin_hash = None
        elif payload.access_pin:
            access_pin_hash = security.hash_password(payload.access_pin)

        existing_photo = profile.get("photo", "") or ""
        new_photo_created = ""
        stale_photo_to_delete: Optional[str] = None

        try:
            camera_photo = request.form.get("camera_photo", "").strip()
            uploaded_file = request.files.get("photo")
            remove_photo = request.form.get("remove_photo") == "1"

            if remove_photo and not camera_photo and not (uploaded_file and uploaded_file.filename):
                photo_path = ""
                stale_photo_to_delete = existing_photo or None
            else:
                photo_path, stale_photo_to_delete = media_service.process_profile_photo_input(
                    profile_id,
                    camera_photo,
                    uploaded_file,
                    app.config["UPLOAD_FOLDER"],
                    existing_photo=existing_photo,
                )
                if photo_path != existing_photo:
                    new_photo_created = photo_path

            with db.get_db() as s:
                s.execute(
                    """
                    UPDATE universal_profiles
                    SET name = %s, category = %s, description = %s,
                        photo = %s, custom_fields = %s, visibility = %s,
                        require_qr_sig = %s, access_pin_hash = %s, updated_at = CURRENT_TIMESTAMP
                    WHERE id = %s AND user_id = %s
                    """,
                    (
                        payload.name,
                        payload.category,
                        payload.description,
                        photo_path,
                        payload.custom_fields_json,
                        payload.visibility,
                        payload.require_qr_sig,
                        access_pin_hash,
                        profile_id,
                        g.current_user["id"],
                    ),
                )

            if stale_photo_to_delete:
                delete_static_file(stale_photo_to_delete)
            _MEDIA_CACHE.invalidate(existing_photo, photo_path, profile.get("qr_code"))

            db.record_audit_event(
                "PROFILE_UPDATED",
                user_id=g.current_user["id"],
                target_id=profile_id,
                ip_address=_client_ip(),
            )
            flash(f"Profile '{payload.name}' updated successfully!", "success")
            return redirect(url_for("view_profile", profile_id=profile_id))

        except ValueError as val_err:
            if new_photo_created:
                delete_static_file(new_photo_created)
            db.record_audit_event(
                "INVALID_UPLOAD",
                user_id=g.current_user["id"],
                target_id=profile_id,
                severity="WARNING",
                ip_address=_client_ip(),
                details=str(val_err),
            )
            flash(str(val_err), "error")
            return redirect(url_for("edit_profile", profile_id=profile_id))
        except Exception as error:
            if new_photo_created:
                delete_static_file(new_photo_created)
            logger.exception("Profile update error: %s", type(error).__name__)
            flash("Failed to update profile. Please try again.", "error")
            return redirect(url_for("edit_profile", profile_id=profile_id))

    profile["custom_fields"] = _decode_custom_fields(profile.get("custom_fields"))
    return render_template("edit_profile.html", profile=profile)


@app.route("/profile/<profile_id>/revoke-qr", methods=["POST"])
@login_required
def toggle_revoke_qr(profile_id: str):
    profile, denied = _require_owned_profile(
        profile_id,
        "id, user_id, name, photo, qr_code, qr_revoked",
        "IDOR_REVOKE_ATTEMPT",
        "You are not authorized to modify this QR code.",
    )
    if denied is not None:
        return denied

    new_state = 0 if int(profile.get("qr_revoked") or 0) == 1 else 1
    with db.get_db() as s:
        s.execute(
            "UPDATE universal_profiles SET qr_revoked = %s, updated_at = CURRENT_TIMESTAMP "
            "WHERE id = %s AND user_id = %s",
            (new_state, profile_id, g.current_user["id"]),
        )

    _MEDIA_CACHE.invalidate(profile.get("photo"), profile.get("qr_code"))
    db.record_audit_event(
        "QR_REVOKED" if new_state else "QR_RESTORED",
        user_id=g.current_user["id"],
        target_id=profile_id,
        ip_address=_client_ip(),
    )
    flash(
        "QR code revoked. Public scans are now blocked." if new_state else "QR code restored and active.",
        "info" if new_state else "success",
    )
    return redirect(url_for("view_profile", profile_id=profile_id))


@app.route("/profile/<profile_id>/rotate-qr", methods=["POST"])
@login_required
def rotate_qr_token(profile_id: str):
    """Rotate cryptographic QR token & version, invalidating all previously printed QR codes."""
    profile, denied = _require_owned_profile(
        profile_id,
        "id, user_id, photo, qr_code, qr_version",
        "IDOR_ROTATE_ATTEMPT",
        "You are not authorized to rotate this QR code.",
    )
    if denied is not None:
        return denied

    new_token = secrets.token_urlsafe(24)
    new_version = int(profile.get("qr_version") or 1) + 1
    new_qr_path = _generate_profile_qr(profile_id, new_token, new_version)
    with db.get_db() as s:
        s.execute(
            """
            UPDATE universal_profiles
            SET qr_token = %s, qr_version = %s, qr_code = %s, qr_revoked = 0, updated_at = CURRENT_TIMESTAMP
            WHERE id = %s AND user_id = %s
            """,
            (new_token, new_version, new_qr_path, profile_id, g.current_user["id"]),
        )

    _MEDIA_CACHE.invalidate(profile.get("photo"), profile.get("qr_code"), new_qr_path)
    db.record_audit_event(
        "QR_ROTATED",
        user_id=g.current_user["id"],
        target_id=profile_id,
        ip_address=_client_ip(),
        details=f"version={new_version}",
    )
    flash("New signed QR code generated. All previous QR signatures are now invalidated.", "success")
    return redirect(url_for("view_profile", profile_id=profile_id))


@app.route("/profile/<profile_id>/delete", methods=["POST"])
@login_required
def delete_profile(profile_id: str):
    profile, denied = _require_owned_profile(
        profile_id,
        "id, user_id, name, photo, qr_code",
        "IDOR_DELETE_ATTEMPT",
        "You do not have permission to delete this profile.",
    )
    if denied is not None:
        return denied

    try:
        delete_static_file(profile.get("photo"))
        delete_static_file(profile.get("qr_code"))

        with db.get_db() as s:
            s.execute(
                "DELETE FROM universal_profiles WHERE id = %s AND user_id = %s",
                (profile_id, g.current_user["id"]),
            )

        db.record_audit_event(
            "PROFILE_DELETED",
            user_id=g.current_user["id"],
            target_id=profile_id,
            ip_address=_client_ip(),
        )
        flash(f"Profile '{profile['name']}' has been permanently deleted.", "info")
    except Exception as error:
        logger.exception("Failed to delete profile: %s", type(error).__name__)
        flash("Could not delete profile. Please try again.", "error")

    return redirect(url_for("index"))


# --------------------------------------------------
# QR SCANNER & UTILITIES
# --------------------------------------------------

@app.route("/scan")
def scan_qr():
    """Interactive camera & file-based QR code scanner."""
    return render_template("scan.html")


# --------------------------------------------------
# USER SETTINGS, 2FA & SECURITY CENTER
# --------------------------------------------------

def _handle_settings_profile_update(user_id: str):
    name = security.clean_text(request.form.get("name", ""), 100)
    phone = security.clean_text(request.form.get("phone", ""), 50)
    bio = security.clean_text(request.form.get("bio", ""), 1000, allow_newlines=True)

    if len(name) < 2:
        flash("Full name must be at least 2 characters.", "error")
        return redirect(url_for("settings"))
    if not security.is_valid_phone(phone):
        flash("Please enter a valid phone number format.", "error")
        return redirect(url_for("settings"))

    old_avatar = g.current_user.get("avatar") or ""
    avatar_path = old_avatar
    new_avatar_created = ""
    avatar_file = request.files.get("avatar_file")

    if avatar_file and avatar_file.filename:
        if not media_service.allowed_image_filename(avatar_file.filename):
            flash("Please upload a PNG, JPG, JPEG, or WEBP image.", "error")
            return redirect(url_for("settings"))
        try:
            raw_bytes = avatar_file.read(media_service.MAX_IMAGE_BYTES + 1)
            avatar_path = media_service.save_validated_image_bytes(
                raw_bytes,
                f"avatar_{user_id}_{secrets.token_hex(4)}",
                app.config["AVATAR_FOLDER"],
                rel_prefix="avatars",
            )
            new_avatar_created = avatar_path
        except ValueError as val_err:
            flash(str(val_err), "error")
            return redirect(url_for("settings"))

    encrypted_phone = security.encrypt_field(phone, app.secret_key) if phone else ""
    try:
        with db.get_db() as s:
            s.execute(
                "UPDATE users SET name = %s, phone = %s, bio = %s, avatar = %s WHERE id = %s",
                (name, encrypted_phone, bio, avatar_path, user_id),
            )
    except Exception:
        if new_avatar_created:
            delete_static_file(new_avatar_created)
        raise

    if new_avatar_created and old_avatar and old_avatar != new_avatar_created:
        delete_static_file(old_avatar)

    session["user_name"] = name
    session["user_avatar"] = avatar_path
    db.record_audit_event("PROFILE_SETTINGS_UPDATED", user_id=user_id, ip_address=_client_ip())
    flash("Profile details updated successfully!", "success")
    return redirect(url_for("settings"))


def _handle_settings_password_change(user_id: str):
    current_password = request.form.get("current_password", "")
    new_password = request.form.get("new_password", "")
    confirm_new_password = request.form.get("confirm_new_password", "")

    with db.get_db() as s:
        user_row = s.fetchone(
            "SELECT id, user_code, name, email, avatar, role, password, session_version "
            "FROM users WHERE id = %s",
            (user_id,),
        )

    pw_ok, _ = security.verify_password(user_row["password"] if user_row else None, current_password)
    if not user_row or not pw_ok:
        db.record_audit_event(
            "PASSWORD_CHANGE_FAILED", user_id=user_id, severity="WARNING", ip_address=_client_ip()
        )
        flash("Current password entered is incorrect.", "error")
        return redirect(url_for("settings"))

    pw_err = validation_service.validate_password_pair(
        new_password,
        confirm_new_password,
        email=user_row["email"],
        name=user_row["name"],
        label_prefix="New password",
    )
    if pw_err:
        flash(pw_err, "error")
        return redirect(url_for("settings"))

    new_hash = security.hash_password(new_password)
    new_session_version = int(user_row.get("session_version") or 1) + 1
    with db.get_db() as s:
        s.execute(
            "UPDATE users SET password = %s, session_version = %s WHERE id = %s",
            (new_hash, new_session_version, user_id),
        )

    user_row["session_version"] = new_session_version
    _issue_authenticated_session(user_row)
    db.record_audit_event("PASSWORD_CHANGED", user_id=user_id, ip_address=_client_ip())
    flash("Password updated successfully and all other sessions signed out!", "success")
    return redirect(url_for("settings"))


@app.route("/settings", methods=["GET", "POST"])
@login_required
def settings():
    user_id = g.current_user["id"]

    if request.method == "POST":
        if not _check_rate_limit(f"settings:{user_id}", max_attempts=20, window_seconds=60):
            flash("Too many settings updates. Please wait a minute.", "error")
            return redirect(url_for("settings"))

        action = request.form.get("action")
        if action == "update_profile":
            return _handle_settings_profile_update(user_id)
        if action == "change_password":
            return _handle_settings_password_change(user_id)

    with db.get_db() as s:
        user = s.fetchone(
            """
            SELECT id, user_code, name, email, avatar, bio, phone, role, totp_enabled, created_at
            FROM users WHERE id = %s
            """,
            (user_id,),
        )
        audit_events = s.fetchall(
            """
            SELECT event_type, severity, ip_address, target_id, details, created_at
            FROM audit_logs
            WHERE user_id = %s
            ORDER BY created_at DESC
            LIMIT 15
            """,
            (user_id,),
        )

    if user and user.get("phone"):
        user["phone"] = security.decrypt_field(user["phone"], app.secret_key)

    pending_totp_secret = session.get("pending_totp_secret", "")
    pending_totp_qr = ""
    if pending_totp_secret and user:
        pending_totp_qr = media_service.qr_data_uri(
            security.build_otpauth_uri(user["email"], pending_totp_secret)
        )

    one_time_backup_codes = session.pop("new_backup_codes", None)
    return render_template(
        "settings.html",
        user=user,
        audit_events=audit_events,
        pending_totp_secret=pending_totp_secret,
        pending_totp_qr=pending_totp_qr,
        one_time_backup_codes=one_time_backup_codes,
    )


@app.route("/settings/2fa/setup", methods=["POST"])
@login_required
def setup_2fa():
    user_id = g.current_user["id"]
    current_password = request.form.get("current_password", "")
    with db.get_db() as s:
        user_row = s.fetchone("SELECT password FROM users WHERE id = %s", (user_id,))

    pw_ok, _ = security.verify_password(user_row["password"] if user_row else None, current_password)
    if not pw_ok:
        flash("Current password verification failed.", "error")
        return redirect(url_for("settings"))

    session["pending_totp_secret"] = security.generate_totp_secret()
    flash("Scan the QR code below with your authenticator app and enter a 6-digit code to activate 2FA.", "info")
    return redirect(url_for("settings"))


@app.route("/settings/2fa/verify", methods=["POST"])
@login_required
def verify_enable_2fa():
    user_id = g.current_user["id"]
    pending_secret = session.get("pending_totp_secret", "")
    code = security.clean_text(request.form.get("totp_code", ""), 16)

    if not pending_secret:
        flash("2FA setup session expired. Please start setup again.", "error")
        return redirect(url_for("settings"))

    ok, matched_step = security.verify_totp_code(pending_secret, code, last_used_step=0)
    if not ok:
        flash("Invalid 6-digit authenticator code. Please try again.", "error")
        return redirect(url_for("settings"))

    backup_codes = security.generate_backup_codes(8)
    backup_hashes = security.hash_backup_codes(backup_codes, app.secret_key)
    enc_secret = security.encrypt_field(pending_secret, app.secret_key)

    with db.get_db() as s:
        user_row = s.fetchone(
            "SELECT id, user_code, name, email, avatar, role, session_version FROM users WHERE id = %s",
            (user_id,),
        )
        new_ver = int(user_row.get("session_version") or 1) + 1
        s.execute(
            """
            UPDATE users
            SET totp_enabled = 1, totp_secret_enc = %s, totp_last_step = %s,
                backup_codes_hash = %s, session_version = %s
            WHERE id = %s
            """,
            (enc_secret, matched_step, backup_hashes, new_ver, user_id),
        )

    user_row["session_version"] = new_ver
    _issue_authenticated_session(user_row)
    session["new_backup_codes"] = backup_codes
    db.record_audit_event("2FA_ENABLED", user_id=user_id, ip_address=_client_ip())
    flash("Two-factor authentication is now enabled! Save your backup codes securely.", "success")
    return redirect(url_for("settings"))


@app.route("/settings/2fa/disable", methods=["POST"])
@login_required
def disable_2fa():
    user_id = g.current_user["id"]
    current_password = request.form.get("current_password", "")
    code = security.clean_text(request.form.get("totp_code", ""), 32)

    with db.get_db() as s:
        user_row = s.fetchone(
            """
            SELECT id, user_code, name, email, avatar, role, password, session_version,
                   totp_enabled, totp_secret_enc, totp_last_step, backup_codes_hash
            FROM users WHERE id = %s
            """,
            (user_id,),
        )

    pw_ok, _ = security.verify_password(user_row["password"] if user_row else None, current_password)
    if not user_row or not pw_ok:
        flash("Current password entered is incorrect.", "error")
        return redirect(url_for("settings"))

    secret = security.decrypt_field(user_row.get("totp_secret_enc") or "", app.secret_key)
    totp_ok, _ = security.verify_totp_code(secret, code, last_used_step=user_row.get("totp_last_step") or 0)
    backup_ok, _ = security.consume_backup_code(user_row.get("backup_codes_hash") or "[]", code, app.secret_key)
    if not (totp_ok or backup_ok):
        flash("Valid 2FA or backup code is required to disable two-factor authentication.", "error")
        return redirect(url_for("settings"))

    new_ver = int(user_row.get("session_version") or 1) + 1
    with db.get_db() as s:
        s.execute(
            """
            UPDATE users
            SET totp_enabled = 0, totp_secret_enc = NULL, totp_last_step = 0,
                backup_codes_hash = NULL, session_version = %s
            WHERE id = %s
            """,
            (new_ver, user_id),
        )

    user_row["session_version"] = new_ver
    _issue_authenticated_session(user_row)
    db.record_audit_event("2FA_DISABLED", user_id=user_id, severity="WARNING", ip_address=_client_ip())
    flash("Two-factor authentication has been disabled.", "warning")
    return redirect(url_for("settings"))


@app.route("/settings/logout-all", methods=["POST"])
@login_required
def logout_all_sessions():
    user_id = g.current_user["id"]
    with db.get_db() as s:
        s.execute("UPDATE users SET session_version = COALESCE(session_version, 1) + 1 WHERE id = %s", (user_id,))
    session.clear()
    session["csrf_token"] = secrets.token_hex(32)
    db.record_audit_event("LOGOUT_ALL_SESSIONS", user_id=user_id, ip_address=_client_ip())
    flash("All active sessions have been signed out.", "info")
    return redirect(url_for("login"))


@app.route("/settings/regenerate-avatar", methods=["POST"])
@login_required
def regenerate_avatar():
    user_id = g.current_user["id"]
    with db.get_db() as s:
        user = s.fetchone("SELECT name, user_code, avatar FROM users WHERE id = %s", (user_id,))

    if user:
        new_avatar_path = avatar.generate_user_avatar_svg(
            user_id, user["name"], user["user_code"], output_dir=app.config["AVATAR_FOLDER"]
        )
        old_avatar = user.get("avatar") or ""
        if old_avatar and old_avatar != new_avatar_path:
            delete_static_file(old_avatar)
        with db.get_db() as s:
            s.execute("UPDATE users SET avatar = %s WHERE id = %s", (new_avatar_path, user_id))
        session["user_avatar"] = new_avatar_path
        flash("Personalized brand logo regenerated successfully!", "success")

    return redirect(url_for("settings"))


@app.route("/admin/audit")
@admin_required
def admin_audit():
    """Admin-only RBAC security audit log console."""
    with db.get_db() as s:
        logs = s.fetchall(
            """
            SELECT id, user_id, event_type, severity, ip_address, target_id, details, created_at
            FROM audit_logs
            ORDER BY created_at DESC
            LIMIT 100
            """
        )
    return jsonify({"audit_logs": logs}), 200


# --------------------------------------------------
# ERROR HANDLERS
# --------------------------------------------------

@app.errorhandler(403)
def forbidden(e):
    return render_template("403.html"), 403


@app.errorhandler(404)
def not_found(e):
    return render_template("404.html"), 404


@app.errorhandler(405)
def method_not_allowed(e):
    return render_template("403.html"), 405


@app.errorhandler(413)
def payload_too_large(e):
    flash("Uploaded file exceeds the 16 MB request limit.", "error")
    return redirect(request.referrer or url_for("index"))


@app.errorhandler(500)
def server_error(e):
    logger.exception("Internal Server Error: %s", type(e).__name__)
    return render_template("500.html"), 500


# --------------------------------------------------
# MAIN RUNNER
# --------------------------------------------------

if __name__ == "__main__":
    port = int(os.getenv("PORT", 5000))
    debug_mode = not security.is_production_env() and os.getenv("FLASK_DEBUG", "false").lower() == "true"
    app.run(host="0.0.0.0", port=port, debug=debug_mode)
