"""
UniversalQR - Universal QR Identity & Information System
Main Application Controller & Routes
"""

import base64
import binascii
import hmac
import io
import json
import logging
import os
import re
import secrets
import string
import time
import uuid
from collections import defaultdict, deque
from datetime import timedelta
from functools import wraps
from urllib.parse import urlsplit

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

import qrcode
from flask import (
    Flask,
    abort,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from PIL import Image, ImageOps, UnidentifiedImageError
from werkzeug.security import check_password_hash, generate_password_hash

import avatar
import db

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

# Secret key: prefer configured environment variable; fallback to strong ephemeral key
_env_secret = os.getenv("FLASK_SECRET_KEY")
if not _env_secret:
    logger.warning("FLASK_SECRET_KEY not set; using an ephemeral secret key for this process.")
    _env_secret = secrets.token_hex(32)

app.secret_key = _env_secret
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024 * 1024  # 16 MB max upload
app.config["SEND_FILE_MAX_AGE_DEFAULT"] = 86400  # 24h cache for static assets
app.config["SESSION_COOKIE_NAME"] = "uqr_session"
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = os.getenv("SESSION_COOKIE_SECURE", "false").lower() == "true"
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(hours=12)
app.config["CSRF_ENABLED"] = True
app.config["RATELIMIT_ENABLED"] = True

app.config["UPLOAD_FOLDER"] = os.path.join(BASE_DIR, "static", "uploads")
app.config["QR_FOLDER"] = os.path.join(BASE_DIR, "static", "qrcodes")
app.config["AVATAR_FOLDER"] = os.path.join(BASE_DIR, "static", "avatars")

for _folder in (app.config["UPLOAD_FOLDER"], app.config["QR_FOLDER"], app.config["AVATAR_FOLDER"]):
    os.makedirs(_folder, exist_ok=True)

ALLOWED_EXTENSIONS = {"png", "jpg", "jpeg", "webp"}
IMAGE_FORMAT_MAP = {
    "PNG": ("png", "PNG"),
    "JPEG": ("jpg", "JPEG"),
    "WEBP": ("webp", "WEBP"),
}
ALLOWED_CATEGORIES = {"Human", "Animal", "Tree / Plant", "Vehicle", "Object", "Other"}
MAX_IMAGE_DIMENSION = 4096
MAX_OUTPUT_IMAGE_DIMENSION = 1600
MAX_CUSTOM_FIELDS = 30
MAX_PASSWORD_LENGTH = 128
Image.MAX_IMAGE_PIXELS = MAX_IMAGE_DIMENSION * MAX_IMAGE_DIMENSION

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_SAFE_PROFILE_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_DUMMY_PASSWORD_HASH = generate_password_hash("uqr-timing-guard-placeholder", method="pbkdf2:sha256")
_RATE_BUCKETS = defaultdict(deque)
_MAX_RATE_BUCKET_KEYS = 10000
_NO_STORE_ENDPOINTS = {"index", "login", "signup", "create_profile", "edit_profile", "settings"}

# Initialize database & migrations on startup
db.initialize_database()


# --------------------------------------------------
# SECURITY, AUTH & CONTEXT HELPERS
# --------------------------------------------------

def _is_csrf_enabled():
    return app.config.get("CSRF_ENABLED", True) and app.config.get("WTF_CSRF_ENABLED", True)


def _is_safe_redirect_url(target):
    """Ensure redirect targets stay on the local origin and cannot be protocol-relative."""
    if not target or not isinstance(target, str):
        return False
    if not target.startswith("/") or target.startswith("//") or target.startswith("/\\"):
        return False
    parsed = urlsplit(target)
    return not parsed.scheme and not parsed.netloc


def _check_rate_limit(bucket_key, max_attempts=20, window_seconds=60):
    """Lightweight sliding-window rate limiter per client IP and route."""
    if not app.config.get("RATELIMIT_ENABLED", True):
        return True
    now = time.monotonic()
    if len(_RATE_BUCKETS) > _MAX_RATE_BUCKET_KEYS:
        _RATE_BUCKETS.clear()
    bucket = _RATE_BUCKETS[bucket_key]
    cutoff = now - window_seconds
    while bucket and bucket[0] < cutoff:
        bucket.popleft()
    if len(bucket) >= max_attempts:
        return False
    bucket.append(now)
    return True


def _client_ip():
    forwarded = request.headers.get("X-Forwarded-For", "").split(",")[0].strip()
    return forwarded or request.remote_addr or "unknown"


def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if "user_id" not in session:
            flash("Please sign in to access this page.", "warning")
            return redirect(url_for("login", next=request.path))
        return f(*args, **kwargs)
    return decorated_function


@app.before_request
def setup_csrf():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(32)


@app.after_request
def apply_security_headers(response):
    """Attach baseline defensive HTTP security headers to all responses."""
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault("Permissions-Policy", "geolocation=(), microphone=(), camera=(self)")
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline' https://unpkg.com; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
        "font-src 'self' https://fonts.gstatic.com; "
        "img-src 'self' data: blob:; "
        "connect-src 'self'; "
        "frame-ancestors 'self'; "
        "base-uri 'self'; "
        "form-action 'self'",
    )
    if request.endpoint in _NO_STORE_ENDPOINTS:
        response.headers["Cache-Control"] = "no-store, max-age=0"
        response.headers["Pragma"] = "no-cache"
    return response


def verify_csrf():
    """Enforce constant-time CSRF token validation on state-changing POST requests."""
    if request.method != "POST" or not _is_csrf_enabled():
        return
    expected = session.get("csrf_token", "")
    token = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token") or ""
    if not expected or not token or not hmac.compare_digest(str(token), str(expected)):
        logger.warning("CSRF token validation failed for path %s from %s", request.path, _client_ip())
        abort(403)


@app.template_filter("format_date")
def format_date_filter(val):
    if not val:
        return "Recent"
    if hasattr(val, "strftime"):
        return val.strftime("%Y-%m-%d")
    return str(val)[:10]


@app.template_filter("format_datetime")
def format_datetime_filter(val):
    if not val:
        return "Recent"
    if hasattr(val, "strftime"):
        return val.strftime("%Y-%m-%d %H:%M")
    return str(val)[:16]


@app.context_processor
def inject_template_globals():
    current_user = None
    if "user_id" in session:
        current_user = {
            "id": session.get("user_id"),
            "name": session.get("user_name"),
            "email": session.get("user_email"),
            "code": session.get("user_code", "UQR"),
            "avatar": session.get("user_avatar"),
        }
    return {
        "csrf_token": session.get("csrf_token", ""),
        "current_user": current_user,
        "active_engine": db.get_active_engine(),
    }


def allowed_file(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS


def delete_static_file(relative_path):
    """Safely delete a file stored inside static folder, preventing directory traversal."""
    if not relative_path:
        return
    static_root = os.path.abspath(app.static_folder)
    target_path = os.path.abspath(os.path.join(static_root, relative_path))
    if target_path.startswith(static_root + os.sep) and os.path.isfile(target_path):
        try:
            os.remove(target_path)
        except OSError as exc:
            logger.warning("Could not delete file %s: %s", target_path, exc)


def generate_unique_user_code():
    chars = string.ascii_uppercase + string.digits
    return "UQR-" + "".join(secrets.choice(chars) for _ in range(6))


def _save_validated_image_bytes(raw_bytes, base_filename):
    """
    Verify image bytes with Pillow, normalize orientation, strip EXIF metadata,
    and save to UPLOAD_FOLDER. Returns relative static path 'uploads/<filename>'.
    """
    if not raw_bytes:
        raise ValueError("Empty image payload.")

    try:
        with Image.open(io.BytesIO(raw_bytes)) as probe:
            img_format = probe.format
            probe.verify()
    except (UnidentifiedImageError, OSError, Image.DecompressionBombError) as exc:
        raise ValueError("Invalid or unsupported image file.") from exc

    if img_format not in IMAGE_FORMAT_MAP:
        raise ValueError("Please upload PNG, JPG, JPEG or WEBP images only.")

    ext, save_format = IMAGE_FORMAT_MAP[img_format]
    upload_dir = app.config["UPLOAD_FOLDER"]
    os.makedirs(upload_dir, exist_ok=True)
    filename = f"{base_filename}.{ext}"
    full_path = os.path.abspath(os.path.join(upload_dir, filename))
    if not full_path.startswith(os.path.abspath(upload_dir) + os.sep):
        raise ValueError("Invalid upload destination path.")

    with Image.open(io.BytesIO(raw_bytes)) as img:
        if img.width > MAX_IMAGE_DIMENSION or img.height > MAX_IMAGE_DIMENSION:
            raise ValueError(f"Image dimensions must not exceed {MAX_IMAGE_DIMENSION}x{MAX_IMAGE_DIMENSION}px.")
        clean_img = ImageOps.exif_transpose(img)
        if clean_img.width > MAX_OUTPUT_IMAGE_DIMENSION or clean_img.height > MAX_OUTPUT_IMAGE_DIMENSION:
            clean_img.thumbnail((MAX_OUTPUT_IMAGE_DIMENSION, MAX_OUTPUT_IMAGE_DIMENSION), Image.Resampling.LANCZOS)
        if save_format == "JPEG" and clean_img.mode not in ("RGB", "L"):
            clean_img = clean_img.convert("RGB")
        save_kwargs = {"optimize": True}
        if save_format in ("JPEG", "WEBP"):
            save_kwargs["quality"] = 85
        clean_img.save(full_path, format=save_format, **save_kwargs)

    return f"uploads/{filename}"


def _save_profile_photo(profile_id, camera_photo, uploaded_file, existing_photo=""):
    """Handle camera base64 snapshot or file upload, cleaning up replaced files."""
    new_photo_path = ""
    if camera_photo:
        if not camera_photo.startswith("data:image/") or "," not in camera_photo:
            raise ValueError("Invalid camera snapshot format.")
        _, encoded = camera_photo.split(",", 1)
        try:
            raw_bytes = base64.b64decode(encoded, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise ValueError("Malformed camera snapshot data.") from exc
        new_photo_path = _save_validated_image_bytes(raw_bytes, profile_id)
    elif uploaded_file and uploaded_file.filename:
        if not allowed_file(uploaded_file.filename):
            raise ValueError("Please upload PNG, JPG, JPEG or WEBP images only.")
        raw_bytes = uploaded_file.read()
        new_photo_path = _save_validated_image_bytes(raw_bytes, profile_id)

    if new_photo_path:
        if existing_photo and existing_photo != new_photo_path:
            delete_static_file(existing_photo)
        return new_photo_path
    return existing_photo


def _parse_custom_fields(form):
    """Extract and sanitize dynamic key-value custom fields from submitted form."""
    field_names = form.getlist("field_name[]")
    field_values = form.getlist("field_value[]")
    custom_fields = []
    for f_name, f_val in zip(field_names[:MAX_CUSTOM_FIELDS], field_values[:MAX_CUSTOM_FIELDS]):
        clean_name = f_name.strip()[:100]
        clean_val = f_val.strip()[:1000]
        if clean_name and clean_val:
            custom_fields.append({"name": clean_name, "value": clean_val})
    return json.dumps(custom_fields)


def _generate_profile_qr(profile_id):
    """Generate and save a QR code PNG linking to the public profile page."""
    profile_url = url_for("view_profile", profile_id=profile_id, _external=True)
    qr_dir = app.config["QR_FOLDER"]
    os.makedirs(qr_dir, exist_ok=True)
    qr_filename = f"{profile_id}.png"
    qr_full_path = os.path.join(qr_dir, qr_filename)

    qr = qrcode.QRCode(
        version=None,
        error_correction=qrcode.constants.ERROR_CORRECT_M,
        box_size=10,
        border=4,
    )
    qr.add_data(profile_url)
    qr.make(fit=True)
    img = qr.make_image(fill_color="#0f172a", back_color="#ffffff")
    img.save(qr_full_path, format="PNG", optimize=True)
    return f"qrcodes/{qr_filename}"


# --------------------------------------------------
# HEALTH & UTILITY ROUTES
# --------------------------------------------------

@app.route("/health")
def health_check():
    """Lightweight liveness & database readiness endpoint."""
    return jsonify({"status": "ok", "engine": db.get_active_engine()}), 200


# --------------------------------------------------
# AUTHENTICATION ROUTES
# --------------------------------------------------

@app.route("/signup", methods=["GET", "POST"])
def signup():
    if "user_id" in session:
        return redirect(url_for("index"))

    if request.method == "POST":
        verify_csrf()
        if not _check_rate_limit(f"signup:{_client_ip()}", max_attempts=15, window_seconds=60):
            flash("Too many signup attempts. Please wait a minute and try again.", "error")
            return render_template("signup.html"), 429

        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        if not name or not email or not password:
            flash("All fields marked with an asterisk are required.", "error")
            return render_template("signup.html")

        if len(name) < 2 or len(name) > 100:
            flash("Please enter a valid full name (2 to 100 characters).", "error")
            return render_template("signup.html")

        if not EMAIL_RE.match(email) or len(email) > 255:
            flash("Please enter a valid email address.", "error")
            return render_template("signup.html")

        if len(password) < 8:
            flash("Password must contain at least 8 characters.", "error")
            return render_template("signup.html")

        if len(password) > MAX_PASSWORD_LENGTH:
            flash(f"Password must not exceed {MAX_PASSWORD_LENGTH} characters.", "error")
            return render_template("signup.html")

        if password != confirm_password:
            flash("Passwords do not match. Please re-enter.", "error")
            return render_template("signup.html")

        user_id = str(uuid.uuid4())
        user_code = generate_unique_user_code()
        hashed_password = generate_password_hash(password, method="pbkdf2:sha256")
        avatar_path = avatar.generate_user_avatar_svg(
            user_id, name, user_code, output_dir=app.config["AVATAR_FOLDER"]
        )

        try:
            with db.get_db() as s:
                existing = s.fetchone("SELECT id FROM users WHERE email = %s", (email,))
                if existing:
                    delete_static_file(avatar_path)
                    flash("This email address is already registered. Please sign in instead.", "error")
                    return render_template("signup.html")

                s.execute(
                    """
                    INSERT INTO users (id, user_code, name, email, password, avatar)
                    VALUES (%s, %s, %s, %s, %s, %s)
                    """,
                    (user_id, user_code, name, email, hashed_password, avatar_path),
                )

            session.clear()
            session.permanent = True
            session["csrf_token"] = secrets.token_hex(32)
            session["user_id"] = user_id
            session["user_name"] = name
            session["user_email"] = email
            session["user_code"] = user_code
            session["user_avatar"] = avatar_path

            flash(f"Welcome to UniversalQR, {name}! Your unique digital identity is created.", "success")
            return redirect(url_for("index"))

        except Exception as error:
            delete_static_file(avatar_path)
            logger.exception("Signup error: %s", error)
            flash("An error occurred while creating your account. Please try again.", "error")

    return render_template("signup.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if "user_id" in session:
        return redirect(url_for("index"))

    if request.method == "POST":
        verify_csrf()
        if not _check_rate_limit(f"login:{_client_ip()}", max_attempts=20, window_seconds=60):
            flash("Too many sign-in attempts. Please wait a minute and try again.", "error")
            return render_template("login.html"), 429

        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        if not email or not password or len(password) > MAX_PASSWORD_LENGTH:
            flash("Please enter both email and password.", "error")
            return render_template("login.html")

        with db.get_db() as s:
            user = s.fetchone(
                "SELECT id, user_code, name, email, password, avatar FROM users WHERE email = %s",
                (email,),
            )

        stored_hash = user["password"] if user else _DUMMY_PASSWORD_HASH
        password_ok = check_password_hash(stored_hash, password)

        if user and password_ok:
            session.clear()
            session.permanent = True
            session["csrf_token"] = secrets.token_hex(32)
            session["user_id"] = user["id"]
            session["user_name"] = user["name"]
            session["user_email"] = user["email"]

            user_code = user.get("user_code")
            avatar_path = user.get("avatar")

            if not user_code:
                user_code = generate_unique_user_code()
                with db.get_db() as s:
                    s.execute("UPDATE users SET user_code = %s WHERE id = %s", (user_code, user["id"]))

            avatar_full_path = os.path.join(app.static_folder, avatar_path) if avatar_path else ""
            if not avatar_path or not os.path.exists(avatar_full_path):
                avatar_path = avatar.generate_user_avatar_svg(
                    user["id"], user["name"], user_code, output_dir=app.config["AVATAR_FOLDER"]
                )
                with db.get_db() as s:
                    s.execute("UPDATE users SET avatar = %s WHERE id = %s", (avatar_path, user["id"]))

            session["user_code"] = user_code
            session["user_avatar"] = avatar_path

            flash(f"Welcome back, {user['name']}!", "success")
            next_url = request.args.get("next", "")
            if _is_safe_redirect_url(next_url):
                return redirect(next_url)
            return redirect(url_for("index"))

        flash("Invalid email or password. Please check your credentials.", "error")

    return render_template("login.html")


@app.route("/logout")
def logout():
    session.clear()
    flash("You have been signed out safely. Come back soon!", "info")
    return redirect(url_for("login"))


# --------------------------------------------------
# DASHBOARD (HOME)
# --------------------------------------------------

@app.route("/")
@login_required
def index():
    user_id = session["user_id"]
    with db.get_db() as s:
        profiles = s.fetchall(
            """
            SELECT id, user_id, name, category, description, photo, qr_code, created_at
            FROM universal_profiles
            WHERE user_id = %s
            ORDER BY created_at DESC
            """,
            (user_id,),
        )

    categories = {p["category"] for p in profiles if p.get("category")}
    return render_template(
        "index.html",
        profiles=profiles,
        categories_count=len(categories),
    )


# --------------------------------------------------
# PROFILE MANAGEMENT (CREATE, EDIT, DELETE)
# --------------------------------------------------

@app.route("/create", methods=["GET", "POST"])
@login_required
def create_profile():
    if request.method == "POST":
        verify_csrf()
        name = request.form.get("name", "").strip()[:255]
        category = request.form.get("category", "").strip()
        description = request.form.get("description", "").strip()[:2000]

        if not name or not category:
            flash("Entity Name and Category are required.", "error")
            return redirect(url_for("create_profile"))

        if category not in ALLOWED_CATEGORIES:
            flash("Please select a valid category.", "error")
            return redirect(url_for("create_profile"))

        profile_id = str(uuid.uuid4())
        photo_path = ""
        qr_path = ""

        try:
            camera_photo = request.form.get("camera_photo", "").strip()
            uploaded_file = request.files.get("photo")
            photo_path = _save_profile_photo(profile_id, camera_photo, uploaded_file)
            custom_fields_json = _parse_custom_fields(request.form)
            qr_path = _generate_profile_qr(profile_id)

            with db.get_db() as s:
                s.execute(
                    """
                    INSERT INTO universal_profiles (
                        id, user_id, name, category, description,
                        photo, custom_fields, qr_code
                    )
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                    """,
                    (
                        profile_id,
                        session["user_id"],
                        name,
                        category,
                        description,
                        photo_path,
                        custom_fields_json,
                        qr_path,
                    ),
                )

            flash(f"Digital identity for '{name}' and QR code generated successfully!", "success")
            return redirect(url_for("view_profile", profile_id=profile_id))

        except ValueError as val_err:
            delete_static_file(photo_path)
            delete_static_file(qr_path)
            flash(str(val_err), "error")
            return redirect(url_for("create_profile"))
        except Exception as error:
            delete_static_file(photo_path)
            delete_static_file(qr_path)
            logger.exception("Profile creation failed: %s", error)
            flash("Failed to create profile. Please try again.", "error")
            return redirect(url_for("create_profile"))

    return render_template("create_profile.html")


@app.route("/profile/<profile_id>")
def view_profile(profile_id):
    """Public view of a digital identity profile accessible via QR scan."""
    if not _SAFE_PROFILE_ID_RE.match(profile_id):
        return render_template("404.html"), 404

    with db.get_db() as s:
        profile = s.fetchone(
            """
            SELECT id, user_id, name, category, description, photo,
                   custom_fields, qr_code, created_at, updated_at
            FROM universal_profiles
            WHERE id = %s
            """,
            (profile_id,),
        )

    if not profile:
        return render_template("404.html"), 404

    try:
        profile["custom_fields"] = json.loads(profile.get("custom_fields") or "[]")
    except (TypeError, ValueError):
        profile["custom_fields"] = []

    return render_template("profile.html", profile=profile)


@app.route("/profile/<profile_id>/edit", methods=["GET", "POST"])
@login_required
def edit_profile(profile_id):
    if not _SAFE_PROFILE_ID_RE.match(profile_id):
        return render_template("404.html"), 404

    with db.get_db() as s:
        profile = s.fetchone(
            """
            SELECT id, user_id, name, category, description, photo,
                   custom_fields, qr_code, created_at, updated_at
            FROM universal_profiles
            WHERE id = %s
            """,
            (profile_id,),
        )

    if not profile:
        return render_template("404.html"), 404

    if profile.get("user_id") != session["user_id"]:
        flash("You are not authorized to edit this profile.", "error")
        return redirect(url_for("index"))

    if request.method == "POST":
        verify_csrf()
        name = request.form.get("name", "").strip()[:255]
        category = request.form.get("category", "").strip()
        description = request.form.get("description", "").strip()[:2000]

        if not name or not category:
            flash("Entity Name and Category are required.", "error")
            return redirect(url_for("edit_profile", profile_id=profile_id))

        if category not in ALLOWED_CATEGORIES:
            flash("Please select a valid category.", "error")
            return redirect(url_for("edit_profile", profile_id=profile_id))

        existing_photo = profile.get("photo", "") or ""
        try:
            camera_photo = request.form.get("camera_photo", "").strip()
            uploaded_file = request.files.get("photo")
            remove_photo = request.form.get("remove_photo") == "1"

            if remove_photo and not camera_photo and not (uploaded_file and uploaded_file.filename):
                delete_static_file(existing_photo)
                photo_path = ""
            else:
                photo_path = _save_profile_photo(profile_id, camera_photo, uploaded_file, existing_photo)

            custom_fields_json = _parse_custom_fields(request.form)

            with db.get_db() as s:
                s.execute(
                    """
                    UPDATE universal_profiles
                    SET name = %s, category = %s, description = %s,
                        photo = %s, custom_fields = %s, updated_at = CURRENT_TIMESTAMP
                    WHERE id = %s AND user_id = %s
                    """,
                    (name, category, description, photo_path, custom_fields_json, profile_id, session["user_id"]),
                )

            flash(f"Profile '{name}' updated successfully!", "success")
            return redirect(url_for("view_profile", profile_id=profile_id))

        except ValueError as val_err:
            flash(str(val_err), "error")
            return redirect(url_for("edit_profile", profile_id=profile_id))
        except Exception as error:
            logger.exception("Profile update error: %s", error)
            flash("Failed to update profile. Please try again.", "error")
            return redirect(url_for("edit_profile", profile_id=profile_id))

    try:
        profile["custom_fields"] = json.loads(profile.get("custom_fields") or "[]")
    except (TypeError, ValueError):
        profile["custom_fields"] = []

    return render_template("edit_profile.html", profile=profile)


@app.route("/profile/<profile_id>/delete", methods=["POST"])
@login_required
def delete_profile(profile_id):
    verify_csrf()
    if not _SAFE_PROFILE_ID_RE.match(profile_id):
        return render_template("404.html"), 404

    with db.get_db() as s:
        profile = s.fetchone(
            "SELECT id, user_id, name, photo, qr_code FROM universal_profiles WHERE id = %s",
            (profile_id,),
        )

    if not profile:
        return render_template("404.html"), 404

    if profile.get("user_id") != session["user_id"]:
        flash("You do not have permission to delete this profile.", "error")
        return redirect(url_for("index"))

    try:
        delete_static_file(profile.get("photo"))
        delete_static_file(profile.get("qr_code"))

        with db.get_db() as s:
            s.execute(
                "DELETE FROM universal_profiles WHERE id = %s AND user_id = %s",
                (profile_id, session["user_id"]),
            )

        flash(f"Profile '{profile['name']}' has been permanently deleted.", "info")
    except Exception as error:
        logger.exception("Failed to delete profile: %s", error)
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
# USER SETTINGS & ACCOUNT IDENTITY
# --------------------------------------------------

@app.route("/settings", methods=["GET", "POST"])
@login_required
def settings():
    user_id = session["user_id"]

    if request.method == "POST":
        verify_csrf()
        action = request.form.get("action")

        if action == "update_profile":
            name = request.form.get("name", "").strip()[:100]
            phone = request.form.get("phone", "").strip()[:50]
            bio = request.form.get("bio", "").strip()[:1000]

            if len(name) < 2:
                flash("Full name must be at least 2 characters.", "error")
                return redirect(url_for("settings"))

            old_avatar = session.get("user_avatar") or ""
            avatar_path = old_avatar

            avatar_file = request.files.get("avatar_file")
            if avatar_file and avatar_file.filename:
                if not allowed_file(avatar_file.filename):
                    flash("Please upload a PNG, JPG, JPEG, or WEBP image.", "error")
                    return redirect(url_for("settings"))
                try:
                    raw_bytes = avatar_file.read()
                    avatar_path = _save_validated_image_bytes(raw_bytes, f"avatar_{user_id}")
                    if old_avatar and old_avatar != avatar_path:
                        delete_static_file(old_avatar)
                except ValueError as val_err:
                    flash(str(val_err), "error")
                    return redirect(url_for("settings"))

            with db.get_db() as s:
                s.execute(
                    """
                    UPDATE users
                    SET name = %s, phone = %s, bio = %s, avatar = %s
                    WHERE id = %s
                    """,
                    (name, phone, bio, avatar_path, user_id),
                )

            session["user_name"] = name
            session["user_avatar"] = avatar_path
            flash("Profile details updated successfully!", "success")
            return redirect(url_for("settings"))

        elif action == "change_password":
            current_password = request.form.get("current_password", "")
            new_password = request.form.get("new_password", "")
            confirm_new_password = request.form.get("confirm_new_password", "")

            with db.get_db() as s:
                user_row = s.fetchone("SELECT password FROM users WHERE id = %s", (user_id,))

            if not user_row or not check_password_hash(user_row["password"], current_password):
                flash("Current password entered is incorrect.", "error")
                return redirect(url_for("settings"))

            if len(new_password) < 8:
                flash("New password must be at least 8 characters long.", "error")
                return redirect(url_for("settings"))

            if len(new_password) > MAX_PASSWORD_LENGTH:
                flash(f"New password must not exceed {MAX_PASSWORD_LENGTH} characters.", "error")
                return redirect(url_for("settings"))

            if new_password != confirm_new_password:
                flash("New passwords do not match.", "error")
                return redirect(url_for("settings"))

            new_hash = generate_password_hash(new_password, method="pbkdf2:sha256")
            with db.get_db() as s:
                s.execute("UPDATE users SET password = %s WHERE id = %s", (new_hash, user_id))

            flash("Password updated successfully!", "success")
            return redirect(url_for("settings"))

    with db.get_db() as s:
        user = s.fetchone(
            "SELECT id, user_code, name, email, avatar, bio, phone, created_at FROM users WHERE id = %s",
            (user_id,),
        )

    return render_template("settings.html", user=user)


@app.route("/settings/regenerate-avatar", methods=["POST"])
@login_required
def regenerate_avatar():
    verify_csrf()
    user_id = session["user_id"]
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


# --------------------------------------------------
# ERROR HANDLERS
# --------------------------------------------------

@app.errorhandler(403)
def forbidden(e):
    return render_template("403.html"), 403


@app.errorhandler(404)
def not_found(e):
    return render_template("404.html"), 404


@app.errorhandler(500)
def server_error(e):
    logger.exception("Internal Server Error: %s", e)
    return render_template("500.html"), 500


# --------------------------------------------------
# MAIN RUNNER
# --------------------------------------------------

if __name__ == "__main__":
    port = int(os.getenv("PORT", 5000))
    debug_mode = os.getenv("FLASK_DEBUG", "false").lower() == "true"
    app.run(host="0.0.0.0", port=port, debug=debug_mode)
