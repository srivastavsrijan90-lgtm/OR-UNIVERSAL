"""
UniversalQR - Comprehensive Automated Test Suite
Tests authentication, CSRF enforcement, open-redirect protection, rate limiting,
image upload validation, SVG XSS escaping, CRUD operations, multi-tenant privacy,
accessibility markup, security headers, and isolated SQLite database integration.
"""

import io
import os
import re
import shutil
import sys
import tempfile
import unittest

from PIL import Image

# Configure isolated temporary SQLite database before importing app/db
_TEST_TMP_DIR = tempfile.mkdtemp(prefix="universalqr_tests_")
os.environ["DB_TYPE"] = "sqlite"
os.environ["SQLITE_DB_PATH"] = os.path.join(_TEST_TMP_DIR, "test_database.db")

sys.path.insert(0, os.path.abspath(os.path.dirname(__file__)))

from app import app, _RATE_BUCKETS  # noqa: E402
import avatar  # noqa: E402
import db  # noqa: E402

_CSRF_RE = re.compile(r'name="csrf_token"\s+value="([0-9a-fA-F]+)"')


def _make_png_bytes(color=(79, 70, 229), size=(4, 4)):
    buf = io.BytesIO()
    img = Image.new("RGB", size, color=color)
    img.save(buf, format="PNG")
    return buf.getvalue()


class UniversalQRTestCase(unittest.TestCase):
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

    def _signup(self, client, name, email, password="Password123!"):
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

    def test_01_database_engine_and_indexes(self):
        """Test isolated SQLite database connection, schema, and indexes."""
        engine = db.get_active_engine()
        self.assertEqual(engine, "sqlite")
        with db.get_db() as s:
            indexes = {
                row["name"]
                for row in s.fetchall("SELECT name FROM sqlite_master WHERE type='index'")
            }
        self.assertIn("idx_profiles_user_created", indexes)
        self.assertIn("idx_users_code", indexes)

    def test_02_health_and_security_headers(self):
        """Test /health endpoint and defensive HTTP security headers."""
        res = self.client.get("/health")
        self.assertEqual(res.status_code, 200)
        payload = res.get_json()
        self.assertEqual(payload["status"], "ok")
        self.assertEqual(payload["engine"], "sqlite")
        self.assertEqual(res.headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(res.headers.get("X-Frame-Options"), "SAMEORIGIN")
        self.assertIn("default-src 'self'", res.headers.get("Content-Security-Policy", ""))

    def test_03_avatar_generator_and_xss_escaping(self):
        """Test SVG avatar generation and strict XML escaping."""
        avatar_path = avatar.generate_user_avatar_svg(
            "test-uid<script>",
            "<script>Alert</script> User",
            "UQR-<XSS>",
            output_dir=self.avatar_dir,
        )
        full_path = os.path.join(self.static_dir, avatar_path)
        self.assertTrue(os.path.exists(full_path))
        with open(full_path, "r", encoding="utf-8") as f:
            content = f.read()
        self.assertNotIn("<script>", content)
        self.assertIn("&lt;XSS&gt;", content)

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

        self.client.get("/logout", follow_redirects=True)
        res_dup = self._signup(self.client, "Another User", email)
        self.assertIn(b"already registered", res_dup.data)

    def test_06_login_open_redirect_and_rate_limit(self):
        """Test login, open-redirect prevention, and rate limiting."""
        email = "auth_test@universalqr.org"
        self._signup(self.client, "Auth Tester", email, password="SecretPassword123!")
        res_logout = self.client.get("/logout", follow_redirects=True)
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

        # Verify rate limiting kicks in after max_attempts (20)
        self.client.get("/logout")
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

        # Spoofed PNG upload (HTML disguised as .png) must be rejected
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

        # Create profile with valid camera snapshot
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

        # Public view without login
        guest = app.test_client()
        res_public = guest.get(f"/profile/{prof_id}")
        self.assertEqual(res_public.status_code, 200)
        self.assertIn(b"Universal QR Code", res_public.data)

        # Missing profile returns 404
        res_missing = guest.get("/profile/non-existent-id")
        self.assertEqual(res_missing.status_code, 404)

        # Edit profile with real PNG upload and verify update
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

        # Remove photo via checkbox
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

        # Delete profile and verify QR cleanup
        token = self._get_csrf(self.client, "/")
        res_del = self.client.post(
            f"/profile/{prof_id}/delete",
            data={"csrf_token": token},
            follow_redirects=True,
        )
        self.assertIn(b"permanently deleted", res_del.data)
        self.assertFalse(os.path.exists(qr_file))

    def test_08_multi_tenant_isolation(self):
        """Verify User B cannot edit or delete User A's profile."""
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

        with db.get_db() as s:
            check_prof = s.fetchone("SELECT * FROM universal_profiles WHERE id = %s", (prof_a["id"],))
        self.assertEqual(check_prof["name"], "User A Private Tree")

    def test_09_accessibility_markup_smoke_checks(self):
        """Verify skip links, landmarks, labels, ARIA attributes, and deferred scanner script."""
        res_login = self.client.get("/login")
        html_login = res_login.data.decode("utf-8")
        self.assertIn('class="skip-link" href="#main-content"', html_login)
        self.assertIn('id="main-content" tabindex="-1"', html_login)
        self.assertNotIn("html5-qrcode", html_login)  # Loaded only on /scan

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
        # Sensitive auth page sets Cache-Control: no-store
        res_login = self.client.get("/login")
        self.assertIn("no-store", res_login.headers.get("Cache-Control", ""))

        # Oversized password (>128 chars) rejected on signup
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

        # Malformed profile_id returns 404 immediately
        res_bad_id = self.client.get("/profile/bad$id!@#")
        self.assertEqual(res_bad_id.status_code, 404)

        # Large 2000x2000 PNG is automatically downscaled <= 1600x1600 for efficiency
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


if __name__ == "__main__":
    unittest.main(verbosity=2)
