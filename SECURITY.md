# Security Policy & Architecture — UniversalQR

UniversalQR is designed with defense-in-depth across authentication, session lifecycle, cryptography, database access, file handling, QR integrity, and HTTP transport. **Note:** No web application can be guaranteed 100% secure; security requires ongoing dependency patching, proper secret management, and secure deployment configuration.

---

## Implemented Security Controls

### 1. Authentication, Password Security & 2FA
- **Argon2id Password Hashing:** All new passwords and updated passwords are hashed using `argon2-cffi` (`time_cost=3`, `memory_cost=65536`, `parallelism=2`). Legacy `pbkdf2:sha256` / `scrypt` hashes remain compatible and are automatically upgraded to Argon2id on successful login.
- **Password Policy:** Enforces 8–128 character passwords requiring uppercase, lowercase, digit, and special character, rejecting common breached passwords and personal identifiers (email/name).
- **Optional Two-Factor Authentication (RFC 6238 TOTP):** Users can enable TOTP authenticator apps in `/settings` with password re-authentication, anti-replay (`totp_last_step` tracking), encrypted TOTP secrets at rest, and 8 single-use HMAC-hashed backup recovery codes.
- **Brute-Force & Account Lockout Protection:** Thread-safe sliding-window rate limits per IP and per account email hash, plus progressive DB-backed lockout (5 consecutive failed logins trigger a 15-minute lockout with HTTP `429`).

### 2. Session & Cookie Security
- **Session Fixation & Hijacking Defense:** Sessions are cleared and regenerated on login, signup, 2FA verification, password change, and logout.
- **Global Session Revocation (`session_version`):** Changing passwords, toggling 2FA, or clicking **Sign Out All Devices & Sessions** increments `session_version` in the database, immediately invalidating all other active sessions.
- **Timeouts & UA Binding:** Enforces idle timeout (`3600s` default) and absolute session lifetime (`43200s` default), plus soft `User-Agent` fingerprint verification.
- **Cookie Flags:** `HttpOnly=True`, `SameSite=Lax`, and `Secure=True` automatically in production (`FLASK_ENV=production` or `RENDER=true`).

### 3. Access Control, RBAC, Privacy & QR Integrity
- **Ownership & RBAC Enforcement:** Strict server-side ownership checks (`user_id` match) on all profile edit, delete, QR revocation, and QR rotation routes, plus `role` support (`user` / `admin`) and `@admin_required` for `/admin/audit`.
- **Public / Private Profiles & Access PINs:** Owners can mark profiles `private` and optionally protect them with an Argon2id-hashed Access PIN (rate-limited at `/profile/<id>/unlock`).
- **Cryptographic QR Signing & Revocation:** Generated QR codes embed an HMAC-SHA256 signature (`?v=<version>&sig=<hmac>`) bound to `profile_id`, `qr_token`, and `qr_version`. Owners can revoke/restore QR access (`410 Gone` when revoked) or rotate the QR signature to invalidate all previously printed codes.
- **Gated Media Delivery (`/media/`):** Direct static access to `/static/uploads/` and `/static/qrcodes/` is blocked (`403`). Media is served exclusively via `/media/<kind>/<filename>`, enforcing profile privacy and QR revocation rules.

### 4. Injection, XSS, CSRF & Upload Hardening
- **SQL Injection Prevention:** 100% parameterized queries across both MySQL and SQLite with strict MySQL `sql_mode`.
- **XSS & Strict Content Security Policy:** Zero `'unsafe-inline'` in `script-src` and zero external script origins (`script-src 'self'`, locally vendored `html5-qrcode.min.js`). All inline JS handlers were removed and dynamic values are safely escaped (`|tojson`, `data-*` attributes, XML escaping with quote entities in SVG avatars, and `default-src 'none'` CSP on SVG responses).
- **Global CSRF & Origin Verification:** Every `POST`/`PUT`/`PATCH`/`DELETE` request (including `POST /logout`) is validated globally via constant-time CSRF tokens and `Origin`/`Referer` host checks.
- **File Upload Hardening:** Enforces 10 MB decoded image limits, Pillow verification, `MAX_IMAGE_PIXELS` bomb protection, dimension bounds (`<= 4096x4096`), downscaling (`<= 1600px`), and full pixel-buffer reconstruction (`Image.frombytes`) to strip 100% of EXIF/GPS/XMP/polyglot metadata.
- **Open Redirect & Path Traversal Prevention:** Strict local-origin redirect validation (`is_safe_redirect_url`), scanner regex validation (`^/profile/[A-Za-z0-9_-]{1,64}$`), external URL phishing warning, and canonical path containment (`_resolve_safe_path`).

### 5. Encryption at Rest & Audit Logging
- **Field-Level Encryption:** Sensitive fields (`totp_secret_enc`, user `phone`) are encrypted at rest via `cryptography.fernet.Fernet` using `UQR_DATA_ENCRYPTION_KEY` (or HKDF-SHA256 derived from `FLASK_SECRET_KEY`).
- **Audit Logging:** Security events (`LOGIN_SUCCESS`, `LOGIN_FAILED`, `2FA_ENABLED`, `PASSWORD_CHANGED`, `IDOR_*`, `CSRF_FAILURE`, `QR_INVALID_SIGNATURE`, `QR_REVOKED`, `QR_ROTATED`, `INVALID_UPLOAD`) are recorded in `audit_logs` and surfaced to account owners in `/settings`.

---

## Deployment Checklist

1. **Generate Secrets:** Set strong, unique `FLASK_SECRET_KEY` and `UQR_DATA_ENCRYPTION_KEY` environment variables (never reuse `.env.example` placeholders).
2. **Enforce HTTPS:** Ensure TLS termination is active (`SESSION_COOKIE_SECURE=true`, HSTS enabled automatically).
3. **Proxy Configuration:** Set `TRUSTED_PROXY_COUNT=1` only when running behind a trusted reverse proxy (e.g., Render, Nginx) so `X-Forwarded-For` cannot be spoofed directly by clients.
4. **Database Least Privilege (MySQL):** Use a dedicated non-`root` MySQL account with only `SELECT, INSERT, UPDATE, DELETE, CREATE, ALTER, INDEX` on `universal_qr`, and enable TLS (`MYSQL_SSL_CA` / `MYSQL_REQUIRE_SSL=true`) for remote DB connections.
5. **Keep Dependencies Updated:** Regularly audit `requirements.txt` with `pip-audit` or GitHub Dependabot.

---

## Residual Risks & Limitations

- **Single-Process In-Memory Rate Limiter:** Under multi-worker Gunicorn deployments, sliding-window rate limits are tracked per worker process rather than shared across workers (database-backed account lockout *is* shared across all workers). For large horizontal deployments, back `_check_rate_limit` with Redis.
- **Render Ephemeral Filesystem (Free Tier):** On Render's free tier without a persistent disk, local SQLite (`database.db`) and uploaded media files reset on redeploy; use managed MySQL/Postgres + object storage (S3/R2) for persistent production workloads.
- **Public Profile Data:** Profiles configured as `public` are intentionally accessible to anyone holding the profile URL/QR code; sensitive PII should only be placed in `private` profiles with an Access PIN or omitted.
- **Email Verification & Password Reset:** Self-service email verification and password reset flows require an external SMTP/transactional email provider and are not enabled by default.

---

## Reporting Vulnerabilities

If you discover a security issue, please report it privately to the repository maintainer with reproduction steps and impact details before public disclosure.
