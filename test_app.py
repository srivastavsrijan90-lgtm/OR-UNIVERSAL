"""
UniversalQR - Comprehensive Security & Regression Test Suite
Tests authentication, Argon2id hashing + legacy migration, 2FA TOTP + anti-replay,
CSRF + Origin checks + POST logout, rate-limit XFF resistance, open-redirect protection,
image upload EXIF stripping, SVG/HTML XSS escaping, strict CSP, private profiles + PIN,
gated /media/ delivery, QR HMAC signing + rotation + revocation, field encryption,
session_version revocation, RBAC, and audit logging.
"""

import io
import os
import re
import shutil
import sys
import tempfile
import time
import unittest

from PIL import Image
from werkzeug.security import generate_password_hash

# Configure isolated temporary SQLite database before importing app/db
_TEST_TMP_DIR = tempfile.mkdtemp(prefix="universalqr_tests_")
os.environ["DB_TYPE"] = "sqlite"
os.environ["SQLITE_DB_PATH"] = os.path.join(_TEST_TMP_DIR, "test_database.db")
os.environ["FLASK_SECRET_KEY"] = "test-suite-secret-key-at-least-32-bytes-long-012345"

sys.path.insert(0, os.path.abspath(os.path.dirname(__file__)))

from app import app, _RATE_BUCKETS  # noqa: E402
import avatar  # noqa: E402
import db  # noqa: E402
import security  # noqa: E402

_CSRF_RE = re.compile(r'name="csrf_token"\s+value="([0-9a-fA-F]+)"')


def _make_png_bytes(color=(79, 70, 229), size=(4, 4)):
    buf = io.BytesIO()
    img = Image.new("RGB", size, color=color)
    img.save(buf, format="PNG")
    return buf.getvalue()


def _make_jpeg_with_exif_bytes():
    buf = io.BytesIO()
    img = Image.new("RGB", (16, 16), color=(10, 120, 200))
    exif = Image.Exif()
    exif[0x010F] = "SecretCameraMake"
    exif[0x013B] = "SensitiveOwnerName"
    img.save(buf, format="JPEG", exif=exif.tobytes())
    return buf.getvalue()


class UniversalQRSecurityTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.static_dir = os.path.join(_TEST_TMP_DIR, "static")
        cls.upload_dir = os.path.join(cls.static_dir, "uploads")
        cls.qr_dir = os.path.join(cls.static_dir, "qrcodes")
        cls.avatar_dir = os.path.join(cls.static_dir, "avatars")
        for d in (cls.upload_dir, cls.qr_dir, cls.avatar_dir):
            os.makedirs(d, exist_ok=True)

        app.static_folder = cls.static_dir
        app.config["UPLOAD_FOLDER"] = cls.upload_dir
        app.config["QR_FOLDER"] = cls.qr_dir
        app.config["AVATAR_FOLDER"] = cls.avatar_dir
        app.config["TESTING"] = True
        app.config["CSRF_ENABLED"] = True
        app.config["WTF_CSRF_ENABLED"] = True

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(_TEST_TMP_DIR, ignore_errors=True)

    def setUp(self):
        _RATE_BUCKETS.clear()
        app.config["RATELIMIT_ENABLED"] = True
        self.client = app.test_client()

    def _get_csrf(self, client, path="/signup"):
        res = client.get(path)
        self.assertEqual(res.status_code, 200)
        match = _CSRF_RE.search(res.data.decode("utf-8"))
        self.assertIsNotNone(match, f"CSRF token missing on {path}")
        return match.group(1)

    def _signup(self, client, name, email, password="UqrStrongPass#2026"):
        token = self._get_csrf(client, "/signup")
        return client.post(
            "/signup",
            data={
                "csrf_token": token,
                "name": name,
                "email": email,
                "password": password,
                "confirm_password": password,
            },
            follow_redirects=True,
        )

    def _logout(self, client):
        token = self._get_csrf(client, "/")
        return client.post("/logout", data={"csrf_token": token}, follow_redirects=True)

    def test_01_database_engine_and_indexes(self):
        """Test isolated SQLite database connection, schema, and indexes."""
        engine = db.get_active_engine()
        self.assertEqual(engine, "sqlite")
        with db.get_db() as s:
            indexes = {
                row["name"]
                for row in s.fetchall("SELECT name FROM sqlite_master WHERE type='index'")
            }
            tables = {
                row["name"]
                for row in s.fetchall("SELECT name FROM sqlite_master WHERE type='table'")
            }
        self.assertIn("idx_profiles_user_created", indexes)
        self.assertIn("idx_users_code", indexes)
        self.assertIn("idx_audit_user_created", indexes)
        self.assertIn("audit_logs", tables)

    def test_02_health_and_security_headers(self):
        """Test /health endpoint and strict defensive HTTP security headers."""
        res = self.client.get("/health")
        self.assertEqual(res.status_code, 200)
        payload = res.get_json()
        self.assertEqual(payload["status"], "ok")
        self.assertEqual(payload["engine"], "sqlite")
        self.assertEqual(res.headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(res.headers.get("X-Frame-Options"), "SAMEORIGIN")
        self.assertEqual(res.headers.get("Cross-Origin-Opener-Policy"), "same-origin")
        self.assertEqual(res.headers.get("Cross-Origin-Resource-Policy"), "same-origin")
        csp = res.headers.get("Content-Security-Policy", "")
        self.assertIn("default-src 'self'", csp)
        self.assertIn("script-src 'self'", csp)
        self.assertIn("object-src 'none'", csp)
        self.assertNotIn("script-src 'self' 'unsafe-inline'", csp)

    def test_03_avatar_generator_and_xss_escaping(self):
        """Test SVG avatar generation, quote escaping, and strict SVG CSP."""
        avatar_path = avatar.generate_user_avatar_svg(
            "test-uid<script>",
            "<script>Alert</script> User",
            "UQR-'\"<XSS>",
            output_dir=self.avatar_dir,
        )
        full_path = os.path.join(self.static_dir, avatar_path)
        self.assertTrue(os.path.exists(full_path))
        with open(full_path, "r", encoding="utf-8") as f:
            content = f.read()
        self.assertNotIn("<script>", content)
        self.assertIn("&lt;XSS&gt;", content)
        self.assertIn("&apos;", content)
        self.assertIn("&quot;", content)

        with self.client.get(f"/static/{avatar_path}") as res_svg:
            self.assertEqual(res_svg.status_code, 200)
            self.assertIn("default-src 'none'", res_svg.headers.get("Content-Security-Policy", ""))

    def test_04_csrf_enforcement(self):
        """Verify POST requests without valid CSRF token are rejected with 403."""
        res_missing = self.client.post(
            "/signup",
            data={
                "name": "No Token",
                "email": "notoken@universalqr.org",
                "password": "Password123!",
                "confirm_password": "Password123!",
            },
        )
        self.assertEqual(res_missing.status_code, 403)
        self.assertIn(b"Security Verification Failed", res_missing.data)

    def test_05_signup_validation_and_duplicate(self):
        """Test registration validations and duplicate email rejection."""
        email = "signup_test@universalqr.org"
        token = self._get_csrf(self.client, "/signup")

        res_mismatch = self.client.post(
            "/signup",
            data={
                "csrf_token": token,
                "name": "Test User",
                "email": email,
                "password": "Password123!",
                "confirm_password": "DifferentPassword!",
            },
            follow_redirects=True,
        )
        self.assertIn(b"Passwords do not match", res_mismatch.data)

        res_short = self.client.post(
            "/signup",
            data={
                "csrf_token": token,
                "name": "Test User",
                "email": email,
                "password": "123",
                "confirm_password": "123",
            },
            follow_redirects=True,
        )
        self.assertIn(b"at least 8 characters", res_short.data)

        res_success = self._signup(self.client, "Test User", email)
        self.assertIn(b"Welcome to UniversalQR", res_success.data)
        self.assertIn(b"Welcome back, Test User!", res_success.data)

        self._logout(self.client)
        res_dup = self._signup(self.client, "Another User", email)
        self.assertIn(b"already registered", res_dup.data)

    def test_06_login_open_redirect_and_rate_limit(self):
        """Test login, open-redirect prevention, and rate limiting."""
        email = "auth_test@universalqr.org"
        self._signup(self.client, "Auth Tester", email, password="SecretPassword123!")
        res_logout = self._logout(self.client)
        self.assertIn(b"signed out safely", res_logout.data)

        token = self._get_csrf(self.client, "/login")
        res_invalid = self.client.post(
            "/login",
            data={"csrf_token": token, "email": email, "password": "WrongPassword!"},
            follow_redirects=True,
        )
        self.assertIn(b"Invalid email or password", res_invalid.data)

        # Attempt protocol-relative open redirect via ?next=//evil.com
        res_redirect = self.client.post(
            "/login?next=//evil.com",
            data={"csrf_token": token, "email": email, "password": "SecretPassword123!"},
            follow_redirects=False,
        )
        self.assertEqual(res_redirect.status_code, 302)
        self.assertTrue(res_redirect.location.endswith("/"))

        # Verify rate limiting / lockout kicks in (HTTP 429)
        self._logout(self.client)
        token = self._get_csrf(self.client, "/login")
        last_status = None
        for _ in range(25):
            r = self.client.post(
                "/login",
                data={"csrf_token": token, "email": email, "password": "WrongPassword!"},
            )
            last_status = r.status_code
        self.assertEqual(last_status, 429)

    def test_07_profile_crud_image_security_and_cleanup(self):
        """Test upload validation, camera snapshot, edit/remove photo, QR generation, and delete."""
        email = "crud_user@universalqr.org"
        self._signup(self.client, "CRUD Master", email)

        token = self._get_csrf(self.client, "/create")
        res_bad_img = self.client.post(
            "/create",
            data={
                "csrf_token": token,
                "name": "Bad Photo Entity",
                "category": "Object",
                "photo": (io.BytesIO(b"<script>alert(1)</script>"), "evil.png"),
            },
            content_type="multipart/form-data",
            follow_redirects=True,
        )
        self.assertIn(b"Invalid or unsupported image file", res_bad_img.data)

        dummy_pixel = (
            "data:image/png;base64,"
            "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg=="
        )
        token = self._get_csrf(self.client, "/create")
        res_create = self.client.post(
            "/create",
            data={
                "csrf_token": token,
                "name": "Tesla Model Y 2026",
                "category": "Vehicle",
                "description": "Electric autonomous vehicle with fleet tracking.",
                "camera_photo": dummy_pixel,
                "field_name[]": ["VIN Number", "Battery Pack", "Owner Contact"],
                "field_value[]": ["5YJ3E1EB8NF123456", "Long Range AWD", "+1 555-0199"],
            },
            follow_redirects=True,
        )
        self.assertIn(b"Tesla Model Y 2026", res_create.data)
        self.assertIn(b"OFFICIAL VERIFIED IDENTITY", res_create.data)
        self.assertIn(b"5YJ3E1EB8NF123456", res_create.data)

        with db.get_db() as s:
            prof = s.fetchone("SELECT * FROM universal_profiles WHERE name = %s", ("Tesla Model Y 2026",))
        self.assertIsNotNone(prof)
        prof_id = prof["id"]
        qr_file = os.path.join(self.static_dir, prof["qr_code"])
        photo_file = os.path.join(self.static_dir, prof["photo"])
        self.assertTrue(os.path.exists(qr_file))
        self.assertTrue(os.path.exists(photo_file))

        guest = app.test_client()
        res_public = guest.get(f"/profile/{prof_id}")
        self.assertEqual(res_public.status_code, 200)
        self.assertIn(b"Universal QR Code", res_public.data)

        res_missing = guest.get("/profile/non-existent-id")
        self.assertEqual(res_missing.status_code, 404)

        token = self._get_csrf(self.client, f"/profile/{prof_id}/edit")
        res_edit = self.client.post(
            f"/profile/{prof_id}/edit",
            data={
                "csrf_token": token,
                "name": "Tesla Model Y Performance 2026",
                "category": "Vehicle",
                "description": "Updated performance specs.",
                "photo": (io.BytesIO(_make_png_bytes()), "updated.png"),
                "field_name[]": ["VIN Number", "Top Speed"],
                "field_value[]": ["5YJ3E1EB8NF123456", "250 km/h"],
            },
            content_type="multipart/form-data",
            follow_redirects=True,
        )
        self.assertIn(b"Tesla Model Y Performance 2026", res_edit.data)
        self.assertIn(b"250 km/h", res_edit.data)

        token = self._get_csrf(self.client, f"/profile/{prof_id}/edit")
        self.client.post(
            f"/profile/{prof_id}/edit",
            data={
                "csrf_token": token,
                "name": "Tesla Model Y Performance 2026",
                "category": "Vehicle",
                "remove_photo": "1",
            },
            follow_redirects=True,
        )
        self.assertFalse(os.path.exists(photo_file))

        token = self._get_csrf(self.client, "/")
        res_del = self.client.post(
            f"/profile/{prof_id}/delete",
            data={"csrf_token": token},
            follow_redirects=True,
        )
        self.assertIn(b"permanently deleted", res_del.data)
        self.assertFalse(os.path.exists(qr_file))

    def test_08_multi_tenant_isolation(self):
        """Verify User B cannot edit, delete, revoke, or rotate User A's profile."""
        client_a = app.test_client()
        self._signup(client_a, "User A", "usera@test.com")
        token_a = self._get_csrf(client_a, "/create")
        client_a.post(
            "/create",
            data={
                "csrf_token": token_a,
                "name": "User A Private Tree",
                "category": "Tree / Plant",
                "description": "Strictly private",
            },
        )
        with db.get_db() as s:
            prof_a = s.fetchone("SELECT * FROM universal_profiles WHERE name = %s", ("User A Private Tree",))

        client_b = app.test_client()
        self._signup(client_b, "User B", "userb@test.com")
        token_b = self._get_csrf(client_b, "/settings")

        res_unauth_edit = client_b.post(
            f"/profile/{prof_a['id']}/edit",
            data={"csrf_token": token_b, "name": "Hacked Tree", "category": "Other"},
            follow_redirects=True,
        )
        self.assertIn(b"not authorized", res_unauth_edit.data)

        res_unauth_del = client_b.post(
            f"/profile/{prof_a['id']}/delete",
            data={"csrf_token": token_b},
            follow_redirects=True,
        )
        self.assertIn(b"do not have permission", res_unauth_del.data)

        res_unauth_rev = client_b.post(
            f"/profile/{prof_a['id']}/revoke-qr",
            data={"csrf_token": token_b},
            follow_redirects=True,
        )
        self.assertIn(b"not authorized", res_unauth_rev.data)

        with db.get_db() as s:
            check_prof = s.fetchone("SELECT * FROM universal_profiles WHERE id = %s", (prof_a["id"],))
        self.assertEqual(check_prof["name"], "User A Private Tree")

    def test_09_accessibility_markup_smoke_checks(self):
        """Verify skip links, landmarks, labels, ARIA attributes, and deferred scanner script."""
        res_login = self.client.get("/login")
        html_login = res_login.data.decode("utf-8")
        self.assertIn('class="skip-link" href="#main-content"', html_login)
        self.assertIn('id="main-content" tabindex="-1"', html_login)
        self.assertNotIn("html5-qrcode", html_login)

        res_scan = self.client.get("/scan")
        html_scan = res_scan.data.decode("utf-8")
        self.assertIn("html5-qrcode", html_scan)
        self.assertIn('role="tablist"', html_scan)
        self.assertIn('for="manualProfileId"', html_scan)

        self._signup(self.client, "A11y Tester", "a11y@universalqr.org")
        html_dash = self.client.get("/").data.decode("utf-8")
        self.assertIn('for="profileSearchInput"', html_dash)
        self.assertIn('<button type="button" class="id-pill"', html_dash)
        self.assertIn('aria-label="Account Settings"', html_dash)

        html_create = self.client.get("/create").data.decode("utf-8")
        self.assertIn('role="tablist"', html_create)
        self.assertIn('aria-live="polite"', html_create)

    def test_10_efficiency_and_hardening_guards(self):
        """Verify oversized image downscaling, password max-length guard, no-store cache, and malformed ID 404."""
        res_login = self.client.get("/login")
        self.assertIn("no-store", res_login.headers.get("Cache-Control", ""))

        token = self._get_csrf(self.client, "/signup")
        long_pw = "A" * 130
        res_long_pw = self.client.post(
            "/signup",
            data={
                "csrf_token": token,
                "name": "Long Password User",
                "email": "longpw@universalqr.org",
                "password": long_pw,
                "confirm_password": long_pw,
            },
            follow_redirects=True,
        )
        self.assertIn(b"must not exceed 128 characters", res_long_pw.data)

        res_bad_id = self.client.get("/profile/bad$id!@#")
        self.assertEqual(res_bad_id.status_code, 404)

        self._signup(self.client, "Img Optimizer", "imgopt@universalqr.org")
        token = self._get_csrf(self.client, "/create")
        big_png = _make_png_bytes(size=(2000, 2000))
        self.client.post(
            "/create",
            data={
                "csrf_token": token,
                "name": "HighRes Entity",
                "category": "Object",
                "photo": (io.BytesIO(big_png), "large.png"),
            },
            content_type="multipart/form-data",
            follow_redirects=True,
        )
        with db.get_db() as s:
            prof = s.fetchone("SELECT photo FROM universal_profiles WHERE name = %s", ("HighRes Entity",))
        self.assertIsNotNone(prof)
        saved_path = os.path.join(self.static_dir, prof["photo"])
        with Image.open(saved_path) as saved_img:
            self.assertLessEqual(saved_img.width, 1600)
            self.assertLessEqual(saved_img.height, 1600)

    def test_11_password_policy_argon2_and_legacy_rehash(self):
        """Verify strong password enforcement, Argon2id hashing, and legacy PBKDF2 automatic rehash."""
        token = self._get_csrf(self.client, "/signup")
        for weak_pw in ("12345678", "password123!", "NoSpecial123", "WeakNameTest1!"):
            res = self.client.post(
                "/signup",
                data={
                    "csrf_token": token,
                    "name": "WeakNameTest",
                    "email": "weak@universalqr.org",
                    "password": weak_pw,
                    "confirm_password": weak_pw,
                },
                follow_redirects=True,
            )
            self.assertNotIn(b"Welcome to UniversalQR", res.data)

        self._signup(self.client, "Argon User", "argon@universalqr.org", password="StrongPass99!")
        with db.get_db() as s:
            u = s.fetchone("SELECT id, password FROM users WHERE email = %s", ("argon@universalqr.org",))
        self.assertTrue(u["password"].startswith("$argon2id$"))

        # Simulate legacy pbkdf2:sha256 hash and verify login transparently upgrades to Argon2id
        legacy_hash = generate_password_hash("LegacyPass99!", method="pbkdf2:sha256")
        with db.get_db() as s:
            s.execute("UPDATE users SET password = %s WHERE id = %s", (legacy_hash, u["id"]))

        self._logout(self.client)
        token = self._get_csrf(self.client, "/login")
        res_login = self.client.post(
            "/login",
            data={"csrf_token": token, "email": "argon@universalqr.org", "password": "LegacyPass99!"},
            follow_redirects=True,
        )
        self.assertIn(b"Welcome back, Argon User!", res_login.data)

        with db.get_db() as s:
            u_upgraded = s.fetchone("SELECT password FROM users WHERE id = %s", (u["id"],))
        self.assertTrue(u_upgraded["password"].startswith("$argon2id$"))

    def test_12_xss_attribute_injection_prevented(self):
        """Verify stored XSS payload in profile name cannot inject inline JS event code."""
        self._signup(self.client, "XSS Tester", "xsstest@universalqr.org")
        token = self._get_csrf(self.client, "/create")
        payload_name = "Evil'); alert(1);//<script>alert(2)</script>"
        self.client.post(
            "/create",
            data={
                "csrf_token": token,
                "name": payload_name,
                "category": "Object",
                "description": "<img src=x onerror=alert(3)>",
            },
            follow_redirects=True,
        )
        dash_html = self.client.get("/").data.decode("utf-8")
        self.assertNotIn("onsubmit=\"return confirm(", dash_html)
        self.assertNotIn("<script>alert(2)</script>", dash_html)
        self.assertIn("data-confirm-delete=", dash_html)

    def test_13_logout_csrf_origin_and_xff_spoof_resistance(self):
        """Verify GET /logout blocked, cross-origin POST blocked, and XFF cannot bypass limits."""
        self._signup(self.client, "CSRF Guard", "csrfguard@universalqr.org")
        res_get_logout = self.client.get("/logout")
        self.assertEqual(res_get_logout.status_code, 405)
        # Session must still be authenticated after rejected GET /logout
        self.assertEqual(self.client.get("/").status_code, 200)

        # Cross-origin POST with Origin mismatch must fail 403 even with valid CSRF token
        token = self._get_csrf(self.client, "/")
        res_cross = self.client.post(
            "/logout",
            data={"csrf_token": token},
            headers={"Origin": "https://attacker.example"},
        )
        self.assertEqual(res_cross.status_code, 403)

        # X-Forwarded-For spoofing must NOT bypass IP rate limit
        self._logout(self.client)
        login_token = self._get_csrf(self.client, "/login")
        statuses = []
        for idx in range(22):
            r = self.client.post(
                "/login",
                data={"csrf_token": login_token, "email": f"nobody{idx}@test.com", "password": "BadPassword1!"},
                headers={"X-Forwarded-For": f"10.0.0.{idx + 1}"},
            )
            statuses.append(r.status_code)
        self.assertIn(429, statuses)

    def test_14_private_profile_pin_and_gated_media(self):
        """Verify private profiles hide content & media, and unlock cleanly with valid Access PIN."""
        self._signup(self.client, "Privacy Owner", "priv@universalqr.org")
        token = self._get_csrf(self.client, "/create")
        self.client.post(
            "/create",
            data={
                "csrf_token": token,
                "name": "Secret Vault Asset",
                "category": "Object",
                "visibility": "private",
                "access_pin": "9988",
                "photo": (io.BytesIO(_make_png_bytes()), "vault.png"),
            },
            content_type="multipart/form-data",
            follow_redirects=True,
        )
        with db.get_db() as s:
            prof = s.fetchone("SELECT * FROM universal_profiles WHERE name = %s", ("Secret Vault Asset",))

        # Direct static access to uploads/ and qrcodes/ must be blocked (403)
        self.assertEqual(self.client.get(f"/static/{prof['photo']}").status_code, 403)
        self.assertEqual(self.client.get(f"/static/{prof['qr_code']}").status_code, 403)

        # Owner can fetch via /media/
        photo_name = prof["photo"].split("/", 1)[1]
        with self.client.get(f"/media/uploads/{photo_name}") as res_owner_media:
            self.assertEqual(res_owner_media.status_code, 200)

        # Guest is blocked from private profile and private media
        guest = app.test_client()
        res_guest_prof = guest.get(f"/profile/{prof['id']}")
        self.assertEqual(res_guest_prof.status_code, 403)
        self.assertNotIn(b"Secret Vault Asset", res_guest_prof.data)
        self.assertEqual(guest.get(f"/media/uploads/{photo_name}").status_code, 403)

        # Wrong PIN rejected
        pin_token = self._get_csrf(guest, "/login")
        res_bad_pin = guest.post(
            f"/profile/{prof['id']}/unlock",
            data={"csrf_token": pin_token, "access_pin": "0000"},
        )
        self.assertEqual(res_bad_pin.status_code, 403)

        # Correct PIN unlocks profile and media
        res_good_pin = guest.post(
            f"/profile/{prof['id']}/unlock",
            data={"csrf_token": pin_token, "access_pin": "9988"},
            follow_redirects=True,
        )
        self.assertEqual(res_good_pin.status_code, 200)
        self.assertIn(b"Secret Vault Asset", res_good_pin.data)
        with guest.get(f"/media/uploads/{photo_name}") as res_guest_media:
            self.assertEqual(res_guest_media.status_code, 200)

    def test_15_qr_signing_rotation_and_revocation(self):
        """Verify QR HMAC signature verification, rotation invalidating old codes, and revocation."""
        self._signup(self.client, "QR Signer", "qrsign@universalqr.org")
        token = self._get_csrf(self.client, "/create")
        self.client.post(
            "/create",
            data={
                "csrf_token": token,
                "name": "Signed Vehicle",
                "category": "Vehicle",
                "require_qr_sig": "1",
            },
            follow_redirects=True,
        )
        with db.get_db() as s:
            prof = s.fetchone("SELECT * FROM universal_profiles WHERE name = %s", ("Signed Vehicle",))

        guest = app.test_client()
        # Unsigned UUID lookup blocked when require_qr_sig=1
        self.assertEqual(guest.get(f"/profile/{prof['id']}").status_code, 403)

        # Valid v1 signature succeeds
        sig_v1 = security.sign_qr_payload(prof["id"], prof["qr_token"], 1, app.secret_key)
        res_ok = guest.get(f"/profile/{prof['id']}?v=1&sig={sig_v1}")
        self.assertEqual(res_ok.status_code, 200)
        self.assertIn(b"CRYPTOGRAPHICALLY VERIFIED QR", res_ok.data)

        # Tampered signature fails 403
        res_tamper = guest.get(f"/profile/{prof['id']}?v=1&sig={'0' * 32}")
        self.assertEqual(res_tamper.status_code, 403)

        # Rotate QR signature -> old v1 signature must fail
        rot_token = self._get_csrf(self.client, f"/profile/{prof['id']}")
        self.client.post(f"/profile/{prof['id']}/rotate-qr", data={"csrf_token": rot_token}, follow_redirects=True)
        self.assertEqual(guest.get(f"/profile/{prof['id']}?v=1&sig={sig_v1}").status_code, 403)

        with db.get_db() as s:
            prof_v2 = s.fetchone("SELECT * FROM universal_profiles WHERE id = %s", (prof["id"],))
        sig_v2 = security.sign_qr_payload(prof_v2["id"], prof_v2["qr_token"], prof_v2["qr_version"], app.secret_key)
        self.assertEqual(guest.get(f"/profile/{prof['id']}?v={prof_v2['qr_version']}&sig={sig_v2}").status_code, 200)

        # Revoke QR -> returns 410 Gone for guest
        rev_token = self._get_csrf(self.client, f"/profile/{prof['id']}")
        self.client.post(f"/profile/{prof['id']}/revoke-qr", data={"csrf_token": rev_token}, follow_redirects=True)
        self.assertEqual(guest.get(f"/profile/{prof['id']}?v={prof_v2['qr_version']}&sig={sig_v2}").status_code, 410)

        # Restore QR -> returns 200 again
        self.client.post(f"/profile/{prof['id']}/revoke-qr", data={"csrf_token": rev_token}, follow_redirects=True)
        self.assertEqual(guest.get(f"/profile/{prof['id']}?v={prof_v2['qr_version']}&sig={sig_v2}").status_code, 200)

    def test_16_two_factor_totp_anti_replay_and_backup_codes(self):
        """Verify TOTP 2FA setup, login challenge, anti-replay, and single-use backup codes."""
        self._signup(self.client, "2FA User", "2fa@universalqr.org", password="TwoFactor99!")
        csrf_settings = self._get_csrf(self.client, "/settings")

        res_setup = self.client.post(
            "/settings/2fa/setup",
            data={"csrf_token": csrf_settings, "current_password": "TwoFactor99!"},
            follow_redirects=True,
        )
        self.assertEqual(res_setup.status_code, 200)
        with self.client.session_transaction() as sess:
            secret = sess.get("pending_totp_secret")
        self.assertTrue(secret)

        step = int(time.time()) // 30
        code_now = security._totp_at_step(secret, step)
        res_verify = self.client.post(
            "/settings/2fa/verify",
            data={"csrf_token": csrf_settings, "totp_code": code_now},
            follow_redirects=True,
        )
        self.assertIn(b"Two-factor authentication is now enabled", res_verify.data)
        backup_matches = re.findall(r"[A-Z0-9]{4}-[A-Z0-9]{4}", res_verify.data.decode("utf-8"))
        self.assertGreaterEqual(len(backup_matches), 8)
        backup_code = backup_matches[0]

        # Logout and login -> must prompt for 2FA without authenticating yet
        self._logout(self.client)
        login_csrf = self._get_csrf(self.client, "/login")
        res_pw = self.client.post(
            "/login",
            data={"csrf_token": login_csrf, "email": "2fa@universalqr.org", "password": "TwoFactor99!"},
            follow_redirects=False,
        )
        self.assertEqual(res_pw.status_code, 302)
        self.assertIn("/login/2fa", res_pw.location)
        # Dashboard still blocked before 2FA completion
        self.assertEqual(self.client.get("/", follow_redirects=False).status_code, 302)

        # Replay of the exact same TOTP code used during enrollment must be rejected
        tfa_csrf = self._get_csrf(self.client, "/login/2fa")
        res_replay = self.client.post(
            "/login/2fa",
            data={"csrf_token": tfa_csrf, "code": code_now},
            follow_redirects=True,
        )
        self.assertIn(b"Invalid authentication or backup code", res_replay.data)

        # Single-use backup code succeeds once, then fails if reused
        res_backup = self.client.post(
            "/login/2fa",
            data={"csrf_token": tfa_csrf, "code": backup_code},
            follow_redirects=True,
        )
        self.assertIn(b"signed in with a single-use backup code".lower(), res_backup.data.lower())

        self._logout(self.client)
        login_csrf = self._get_csrf(self.client, "/login")
        self.client.post(
            "/login",
            data={"csrf_token": login_csrf, "email": "2fa@universalqr.org", "password": "TwoFactor99!"},
        )
        tfa_csrf = self._get_csrf(self.client, "/login/2fa")
        res_reuse = self.client.post(
            "/login/2fa",
            data={"csrf_token": tfa_csrf, "code": backup_code},
            follow_redirects=True,
        )
        self.assertIn(b"Invalid authentication or backup code", res_reuse.data)

    def test_17_field_encryption_session_version_and_rbac(self):
        """Verify field-level encryption at rest, session invalidation on password change, and admin RBAC."""
        self._signup(self.client, "Enc Tester", "enc@universalqr.org", password="VaultKey#9876")

        # Second concurrent session for same user
        client2 = app.test_client()
        c2_csrf = self._get_csrf(client2, "/login")
        client2.post(
            "/login",
            data={"csrf_token": c2_csrf, "email": "enc@universalqr.org", "password": "VaultKey#9876"},
        )
        self.assertEqual(client2.get("/").status_code, 200)

        # Save encrypted phone in settings
        s_csrf = self._get_csrf(self.client, "/settings")
        self.client.post(
            "/settings",
            data={
                "csrf_token": s_csrf,
                "action": "update_profile",
                "name": "Enc Tester",
                "phone": "+1 555-0142",
                "bio": "Security Engineer",
            },
            follow_redirects=True,
        )
        with db.get_db() as s:
            row = s.fetchone("SELECT phone FROM users WHERE email = %s", ("enc@universalqr.org",))
        self.assertTrue(row["phone"].startswith("enc:v1:"))
        self.assertNotIn("555-0142", row["phone"])
        self.assertIn(b"+1 555-0142", self.client.get("/settings").data)

        # Password change invalidates client2 session immediately via session_version increment
        self.client.post(
            "/settings",
            data={
                "csrf_token": s_csrf,
                "action": "change_password",
                "current_password": "VaultKey#9876",
                "new_password": "VaultKey#5432",
                "confirm_new_password": "VaultKey#5432",
            },
            follow_redirects=True,
        )
        self.assertEqual(client2.get("/", follow_redirects=False).status_code, 302)

        # Regular user forbidden on /admin/audit, admin allowed
        self.assertEqual(self.client.get("/admin/audit").status_code, 403)
        with db.get_db() as s:
            s.execute("UPDATE users SET role = 'admin' WHERE email = %s", ("enc@universalqr.org",))
        res_admin = self.client.get("/admin/audit")
        self.assertEqual(res_admin.status_code, 200)
        self.assertIn("audit_logs", res_admin.get_json())

    def test_18_exif_stripping_and_path_traversal(self):
        """Verify EXIF metadata is stripped from uploaded images and path traversal is blocked."""
        self._signup(self.client, "Exif Tester", "exif@universalqr.org")
        token = self._get_csrf(self.client, "/create")
        self.client.post(
            "/create",
            data={
                "csrf_token": token,
                "name": "Clean Photo Entity",
                "category": "Object",
                "photo": (io.BytesIO(_make_jpeg_with_exif_bytes()), "camera.jpg"),
            },
            content_type="multipart/form-data",
            follow_redirects=True,
        )
        with db.get_db() as s:
            prof = s.fetchone("SELECT photo FROM universal_profiles WHERE name = %s", ("Clean Photo Entity",))
        saved_path = os.path.join(self.static_dir, prof["photo"])
        with Image.open(saved_path) as img:
            self.assertEqual(len(img.getexif()), 0)

        # Path traversal probes blocked
        self.assertEqual(self.client.get("/media/uploads/..%2Fapp.py").status_code, 404)
        self.assertEqual(self.client.get("/profile/..%2Fetc%2Fpasswd").status_code, 404)

    def test_19_performance_caching_pagination_and_webp(self):
        """Verify gzip compression, public media ETag/304 caching, WebP photo optimization, and dashboard pagination."""
        self._signup(self.client, "Perf Tester", "perf@universalqr.org")

        # Gzip compression active on static CSS/JS
        with self.client.get("/static/style.css", headers={"Accept-Encoding": "gzip"}) as res_css:
            # Test static folder may not contain style.css; verify gzip on HTML dashboard instead
            self.assertIn(res_css.status_code, (200, 404))

        res_dash = self.client.get("/", headers={"Accept-Encoding": "gzip"})
        self.assertEqual(res_dash.status_code, 200)
        self.assertEqual(res_dash.headers.get("Content-Encoding"), "gzip")

        # Large photo (>256px) auto-optimized to WebP and cached for public profiles
        token = self._get_csrf(self.client, "/create")
        big_png = _make_png_bytes(size=(600, 600))
        self.client.post(
            "/create",
            data={
                "csrf_token": token,
                "name": "Optimized WebP Entity",
                "category": "Object",
                "photo": (io.BytesIO(big_png), "big.png"),
            },
            content_type="multipart/form-data",
            follow_redirects=True,
        )
        with db.get_db() as s:
            prof = s.fetchone(
                "SELECT id, photo, qr_code FROM universal_profiles WHERE name = %s",
                ("Optimized WebP Entity",),
            )
        self.assertTrue(prof["photo"].endswith(".webp"))

        qr_name = prof["qr_code"].split("/", 1)[1]
        with self.client.get(f"/media/qrcodes/{qr_name}") as r1:
            self.assertEqual(r1.status_code, 200)
            self.assertIn("max-age=3600", r1.headers.get("Cache-Control", ""))
            etag = r1.headers.get("ETag")
            self.assertTrue(etag)
        with self.client.get(f"/media/qrcodes/{qr_name}", headers={"If-None-Match": etag}) as r2:
            self.assertEqual(r2.status_code, 304)

        # Pagination query parameter support
        res_page = self.client.get("/?page=1&per_page=6")
        self.assertEqual(res_page.status_code, 200)
        self.assertIn(b"Optimized WebP Entity", res_page.data)

    def test_20_services_unit_and_double_submit_guard(self):
        """Verify validation/media service units and duplicate profile POST idempotency."""
        from werkzeug.datastructures import MultiDict
        from services import media_service, validation_service

        bad_form = MultiDict([("name", "Valid"), ("category", "InvalidCategory")])
        payload, err = validation_service.parse_profile_form(bad_form)
        self.assertIsNone(payload)
        self.assertIn("valid category", err)

        cache = media_service.MediaAccessCache(ttl_seconds=5.0)
        cache.set("uploads/a.png", {"id": "1"})
        self.assertEqual(cache.get("uploads/a.png"), {"id": "1"})
        cache.invalidate("uploads/a.png")
        self.assertIsNone(cache.get("uploads/a.png"))

        # Rapid duplicate profile submission within window creates only 1 DB row
        self._signup(self.client, "Dedup Tester", "dedup@universalqr.org")
        token = self._get_csrf(self.client, "/create")
        data = {
            "csrf_token": token,
            "name": "Duplicate Guard Entity",
            "category": "Object",
            "description": "Same payload twice",
        }
        self.client.post("/create", data=data)
        self.client.post("/create", data=data)
        with db.get_db() as s:
            rows = s.fetchall(
                "SELECT id FROM universal_profiles WHERE name = %s",
                ("Duplicate Guard Entity",),
            )
        self.assertEqual(len(rows), 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
