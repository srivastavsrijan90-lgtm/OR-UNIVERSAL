"""
UniversalQR - Cryptographic, Authentication & Input Security Primitives
Provides Argon2id password hashing (with legacy PBKDF2/scrypt migration),
authenticated field-level encryption (Fernet), HMAC-SHA256 QR signatures,
RFC 6238 TOTP 2FA with anti-replay & backup codes, and strict input sanitization.
"""

import base64
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import struct
import time
from functools import lru_cache
from urllib.parse import quote, urlsplit

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHash, VerificationError, VerifyMismatchError
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from werkzeug.security import check_password_hash

logger = logging.getLogger("universal_qr.security")

# Argon2id tuned for OWASP compliance while staying safe under 512MB cloud RAM limits
_PASSWORD_HASHER = PasswordHasher(
    time_cost=3,
    memory_cost=65536,
    parallelism=2,
    hash_len=32,
    salt_len=16,
)
_DUMMY_ARGON2_HASH = _PASSWORD_HASHER.hash("uqr-timing-guard-placeholder-v1")

MAX_PASSWORD_LENGTH = 128
MIN_PASSWORD_LENGTH = 8
_ENC_PREFIX = "enc:v1:"

# Strict RFC-aligned email & input patterns
EMAIL_RE = re.compile(
    r"^[a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]+@"
    r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?"
    r"(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$"
)
PHONE_RE = re.compile(r"^[0-9+\-\s().]{5,30}$")
SAFE_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
SAFE_SIG_RE = re.compile(r"^[0-9a-f]{32}$")
_CONTROL_CHARS_INLINE_RE = re.compile(r"[\x00-\x1f\x7f]")
_CONTROL_CHARS_MULTILINE_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

_COMMON_WEAK_PASSWORDS = frozenset({
    "password", "password1", "password123", "password123!", "p@ssword1",
    "12345678", "123456789", "1234567890", "qwerty123", "qwerty123!",
    "admin123", "admin123!", "letmein1!", "welcome1!", "iloveyou1!",
    "changeme1!", "universalqr", "universalqr1!", "abc12345!",
})

_KNOWN_PLACEHOLDER_SECRETS = frozenset({
    "uqr-change-this-to-a-random-secure-secret-key-32-chars",
    "change-me",
    "secret",
    "dev-secret",
})


def is_production_env():
    """Return True when running under a production deployment indicator."""
    return (
        os.getenv("FLASK_ENV", "").strip().lower() == "production"
        or os.getenv("ENV", "").strip().lower() == "production"
        or os.getenv("RENDER", "").strip().lower() == "true"
    )


def resolve_secret_key():
    """
    Resolve a cryptographically strong Flask secret key.
    In production, rejects known placeholder keys and overly short values.
    """
    env_secret = os.getenv("FLASK_SECRET_KEY", "").strip()
    if env_secret:
        if env_secret in _KNOWN_PLACEHOLDER_SECRETS or len(env_secret) < 32:
            msg = "FLASK_SECRET_KEY is weak or uses a placeholder value."
            if is_production_env() and os.getenv("ALLOW_INSECURE_SECRET", "false").lower() != "true":
                raise RuntimeError(msg + " Set a 32+ character random FLASK_SECRET_KEY.")
            logger.warning("%s Using it only because non-production mode is active.", msg)
        return env_secret

    logger.warning("FLASK_SECRET_KEY not set; using an ephemeral secret key for this process.")
    return secrets.token_hex(32)


@lru_cache(maxsize=16)
def _derive_key(master_secret: str, info: bytes, length: int = 32) -> bytes:
    """Derive and cache a domain-separated key via HKDF-SHA256."""
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=length,
        salt=b"UniversalQR-HKDF-Salt-2026",
        info=info,
    )
    return hkdf.derive(master_secret.encode("utf-8"))


@lru_cache(maxsize=8)
def _get_fernet_cached(master_secret: str, explicit_key: str) -> Fernet:
    """Construct and cache a Fernet cipher instance."""
    if explicit_key:
        try:
            return Fernet(explicit_key.encode("utf-8"))
        except Exception:
            derived = base64.urlsafe_b64encode(_derive_key(explicit_key, b"uqr-explicit-fernet-v1"))
            return Fernet(derived)

    derived = base64.urlsafe_b64encode(_derive_key(master_secret, b"universalqr-data-encryption-v1"))
    return Fernet(derived)


def _get_fernet(master_secret: str) -> Fernet:
    return _get_fernet_cached(master_secret, os.getenv("UQR_DATA_ENCRYPTION_KEY", "").strip())


def encrypt_field(plaintext: str, master_secret: str) -> str:
    """Encrypt a sensitive field value at rest using Fernet authenticated encryption."""
    if not plaintext:
        return ""
    if str(plaintext).startswith(_ENC_PREFIX):
        return plaintext
    token = _get_fernet(master_secret).encrypt(str(plaintext).encode("utf-8")).decode("ascii")
    return f"{_ENC_PREFIX}{token}"


def decrypt_field(ciphertext: str, master_secret: str) -> str:
    """
    Decrypt an encrypted field value.
    Legacy unencrypted rows (without 'enc:v1:' prefix) are returned unchanged
    to preserve existing database records non-destructively.
    """
    if not ciphertext:
        return ""
    text = str(ciphertext)
    if not text.startswith(_ENC_PREFIX):
        return text
    raw_token = text[len(_ENC_PREFIX):].encode("ascii")
    try:
        return _get_fernet(master_secret).decrypt(raw_token).decode("utf-8")
    except InvalidToken:
        logger.error("Failed to decrypt field: invalid encryption key or tampered ciphertext.")
        return ""


def hash_password(password: str) -> str:
    """Hash a password using Argon2id."""
    return _PASSWORD_HASHER.hash(password)


def verify_password(stored_hash: str, password: str):
    """
    Verify password against Argon2id or legacy Werkzeug hashes (pbkdf2/scrypt).
    Returns (is_valid: bool, needs_rehash: bool).
    """
    if not stored_hash or not password:
        # Constant-time work to reduce timing side channels
        try:
            _PASSWORD_HASHER.verify(_DUMMY_ARGON2_HASH, password or "invalid")
        except (VerifyMismatchError, VerificationError, InvalidHash):
            pass
        return False, False

    if stored_hash.startswith("$argon2"):
        try:
            _PASSWORD_HASHER.verify(stored_hash, password)
            return True, _PASSWORD_HASHER.check_needs_rehash(stored_hash)
        except (VerifyMismatchError, VerificationError, InvalidHash):
            return False, False

    # Legacy Werkzeug hash (e.g. pbkdf2:sha256) - verify and trigger seamless upgrade to Argon2id
    if check_password_hash(stored_hash, password):
        return True, True
    return False, False


def validate_password_strength(password: str, email: str = "", name: str = ""):
    """
    Enforce strong password policy. Returns error message string or None if valid.
    """
    if len(password) < MIN_PASSWORD_LENGTH:
        return f"Password must contain at least {MIN_PASSWORD_LENGTH} characters."
    if len(password) > MAX_PASSWORD_LENGTH:
        return f"Password must not exceed {MAX_PASSWORD_LENGTH} characters."

    lower_pw = password.lower()
    if lower_pw in _COMMON_WEAK_PASSWORDS:
        return "This password is too common. Please choose a stronger, unique password."

    has_upper = any(c.isupper() for c in password)
    has_lower = any(c.islower() for c in password)
    has_digit = any(c.isdigit() for c in password)
    has_special = any(not c.isalnum() and not c.isspace() for c in password)

    if not (has_upper and has_lower and has_digit and has_special):
        return "Password must include uppercase, lowercase, a number, and a special character."

    if email and "@" in email:
        local_part = email.split("@", 1)[0].strip().lower()
        if len(local_part) >= 3 and local_part in lower_pw:
            return "Password must not contain your email address."

    if name:
        for part in name.lower().split():
            if len(part) >= 3 and part in lower_pw:
                return "Password must not contain your name."

    return None


def sign_qr_payload(profile_id: str, qr_token: str, qr_version: int, master_secret: str) -> str:
    """Compute a 128-bit truncated HMAC-SHA256 signature binding profile ID, token, and version."""
    signing_key = _derive_key(master_secret, b"universalqr-qr-signing-v1")
    message = f"uqr:v1:{profile_id}:{int(qr_version)}:{qr_token}".encode("utf-8")
    return hmac.new(signing_key, message, hashlib.sha256).hexdigest()[:32]


def verify_qr_signature(profile_id: str, qr_token: str, qr_version: int, provided_sig: str, master_secret: str) -> bool:
    """Constant-time verification of a QR URL signature."""
    if not provided_sig or not qr_token or not SAFE_SIG_RE.match(provided_sig):
        return False
    expected = sign_qr_payload(profile_id, qr_token, qr_version, master_secret)
    return hmac.compare_digest(provided_sig, expected)


# --------------------------------------------------
# RFC 6238 TOTP TWO-FACTOR AUTHENTICATION
# --------------------------------------------------

def generate_totp_secret() -> str:
    """Generate a 160-bit Base32-encoded secret for TOTP authenticator apps."""
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def build_otpauth_uri(email: str, secret: str, issuer: str = "UniversalQR") -> str:
    """Build standard otpauth:// URI for authenticator app QR enrollment."""
    label = quote(f"{issuer}:{email}")
    issuer_q = quote(issuer)
    return f"otpauth://totp/{label}?secret={secret}&issuer={issuer_q}&algorithm=SHA1&digits=6&period=30"


def _totp_at_step(secret: str, counter: int) -> str:
    padded = secret.upper() + "=" * ((8 - len(secret) % 8) % 8)
    key = base64.b32decode(padded, casefold=True)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = (struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF) % 1000000
    return f"{code_int:06d}"


def verify_totp_code(secret: str, code: str, last_used_step: int = 0, window: int = 1):
    """
    Verify a 6-digit TOTP code with anti-replay protection.
    Returns (is_valid: bool, matched_step: int).
    """
    clean_code = re.sub(r"\s+", "", str(code or ""))
    if not re.fullmatch(r"\d{6}", clean_code) or not secret:
        return False, 0

    current_step = int(time.time()) // 30
    for delta in range(-window, window + 1):
        step = current_step + delta
        if step <= int(last_used_step or 0):
            continue
        try:
            expected = _totp_at_step(secret, step)
        except Exception:
            return False, 0
        if hmac.compare_digest(clean_code, expected):
            return True, step
    return False, 0


def generate_backup_codes(count: int = 8):
    """Generate single-use 8-character recovery codes (XXXX-XXXX)."""
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    codes = []
    for _ in range(count):
        raw = "".join(secrets.choice(alphabet) for _ in range(8))
        codes.append(f"{raw[:4]}-{raw[4:]}")
    return codes


def _hash_backup_code(code: str, master_secret: str) -> str:
    normalized = re.sub(r"[^A-Z0-9]", "", str(code or "").upper())
    key = _derive_key(master_secret, b"universalqr-backup-codes-v1")
    return hmac.new(key, normalized.encode("utf-8"), hashlib.sha256).hexdigest()


def hash_backup_codes(codes, master_secret: str) -> str:
    """Return JSON array of HMAC-hashed backup codes."""
    return json.dumps([_hash_backup_code(c, master_secret) for c in codes])


def consume_backup_code(stored_json: str, provided_code: str, master_secret: str):
    """
    Check if provided backup code matches an unused hash and consume it.
    Returns (matched: bool, updated_json: str).
    """
    if not stored_json or not provided_code:
        return False, stored_json or "[]"
    try:
        hashes_list = json.loads(stored_json)
        if not isinstance(hashes_list, list):
            return False, "[]"
    except (TypeError, ValueError):
        return False, "[]"

    candidate = _hash_backup_code(provided_code, master_secret)
    for idx, stored in enumerate(hashes_list):
        if isinstance(stored, str) and hmac.compare_digest(candidate, stored):
            remaining = hashes_list[:idx] + hashes_list[idx + 1:]
            return True, json.dumps(remaining)
    return False, stored_json


# --------------------------------------------------
# INPUT SANITIZATION & REDIRECT VALIDATION
# --------------------------------------------------

def clean_text(value, max_len: int, allow_newlines: bool = False) -> str:
    """Strip ASCII control characters, null bytes, and trim to max_len."""
    text = str(value or "")
    pattern = _CONTROL_CHARS_MULTILINE_RE if allow_newlines else _CONTROL_CHARS_INLINE_RE
    cleaned = pattern.sub("", text).strip()
    return cleaned[:max_len]


def is_valid_email(email: str) -> bool:
    if not email or len(email) > 255 or ".." in email:
        return False
    return bool(EMAIL_RE.match(email))


def is_valid_phone(phone: str) -> bool:
    if not phone:
        return True
    return bool(PHONE_RE.match(phone))


def safe_download_filename(name: str, suffix: str = "_QR.png") -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", str(name or "profile")).strip("._")
    cleaned = (cleaned or "profile")[:60]
    return f"{cleaned}{suffix}"


def is_safe_redirect_url(target: str) -> bool:
    """Ensure redirect target stays strictly on the local origin."""
    if not target or not isinstance(target, str):
        return False
    if any(ord(ch) < 32 or ch in ("\\", "\r", "\n") for ch in target):
        return False
    if not target.startswith("/") or target.startswith("//"):
        return False
    parsed = urlsplit(target)
    return not parsed.scheme and not parsed.netloc
