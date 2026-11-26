"""
UniversalQR Media, Image Sanitization & QR Generation Service
Handles safe path containment, Pillow image verification, EXIF/metadata stripping,
WebP optimization, 1-bit high-contrast QR PNG rendering, and TTL metadata caching.
"""

import base64
import binascii
import io
import logging
import os
import secrets
import threading
import time
from typing import Dict, Optional, Tuple

import qrcode
from PIL import Image, ImageOps, UnidentifiedImageError

import security

logger = logging.getLogger("universal_qr.media")

ALLOWED_EXTENSIONS = frozenset({"png", "jpg", "jpeg", "webp"})
IMAGE_FORMAT_MAP: Dict[str, Tuple[str, str]] = {
    "PNG": ("png", "PNG"),
    "JPEG": ("jpg", "JPEG"),
    "WEBP": ("webp", "WEBP"),
}
MAX_IMAGE_BYTES = 10 * 1024 * 1024  # 10 MB decoded image cap
MAX_IMAGE_DIMENSION = 4096
MAX_OUTPUT_IMAGE_DIMENSION = 1600
Image.MAX_IMAGE_PIXELS = MAX_IMAGE_DIMENSION * MAX_IMAGE_DIMENSION


class MediaAccessCache:
    """Thread-safe bounded TTL cache for profile media authorization metadata."""

    def __init__(self, ttl_seconds: float = 30.0, max_entries: int = 4096) -> None:
        self._ttl = ttl_seconds
        self._max_entries = max_entries
        self._entries: Dict[str, Tuple[float, dict]] = {}
        self._lock = threading.Lock()

    def get(self, rel_path: str) -> Optional[dict]:
        """Return cached profile metadata if fresh, otherwise None."""
        now = time.monotonic()
        with self._lock:
            entry = self._entries.get(rel_path)
            if entry and (now - entry[0]) < self._ttl:
                return entry[1]
        return None

    def set(self, rel_path: str, profile_meta: dict) -> None:
        """Store profile metadata with bounded pruning of expired entries."""
        now = time.monotonic()
        with self._lock:
            if len(self._entries) >= self._max_entries:
                expired = [k for k, v in self._entries.items() if (now - v[0]) >= self._ttl]
                for key in expired:
                    del self._entries[key]
                if len(self._entries) >= self._max_entries:
                    self._entries.clear()
            self._entries[rel_path] = (now, profile_meta)

    def invalidate(self, *rel_paths: Optional[str]) -> None:
        """Invalidate one or more media paths immediately after mutation."""
        with self._lock:
            for path in rel_paths:
                if path:
                    self._entries.pop(path, None)


def resolve_safe_path(root_dir: str, relative_path: Optional[str]) -> Optional[str]:
    """Resolve relative_path strictly inside root_dir, or return None on traversal."""
    if not relative_path or not isinstance(relative_path, str) or "\x00" in relative_path:
        return None
    abs_root = os.path.abspath(root_dir)
    target = os.path.abspath(os.path.join(abs_root, relative_path))
    if not target.startswith(abs_root + os.sep):
        return None
    return target


def allowed_image_filename(filename: str) -> bool:
    """Return True if filename has an allowed image extension."""
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS


def delete_static_file(
    static_root: str,
    relative_path: Optional[str],
    cache: Optional[MediaAccessCache] = None,
) -> None:
    """Safely delete a file stored inside static_root, preventing directory traversal."""
    if cache is not None:
        cache.invalidate(relative_path)
    target_path = resolve_safe_path(static_root, relative_path)
    if target_path and os.path.isfile(target_path):
        try:
            os.remove(target_path)
        except OSError as exc:
            logger.warning("Could not delete file %s: %s", target_path, exc)


def _atomic_save_image(image: Image.Image, full_path: str, save_format: str) -> None:
    """Save Pillow image atomically using temp file + os.replace."""
    tmp_path = f"{full_path}.{secrets.token_hex(4)}.tmp"
    if save_format == "WEBP":
        save_kwargs = {"quality": 82, "method": 1}
    elif save_format == "JPEG":
        save_kwargs = {"quality": 85, "optimize": True, "progressive": True}
    else:
        save_kwargs = {"compress_level": 6}

    try:
        image.save(tmp_path, format=save_format, **save_kwargs)
        os.replace(tmp_path, full_path)
    finally:
        if os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except OSError:
                pass


def save_validated_image_bytes(
    raw_bytes: bytes,
    base_filename: str,
    dest_dir: str,
    rel_prefix: str = "uploads",
) -> str:
    """
    Validate image bytes with Pillow, normalize orientation, reconstruct pixel buffer
    to strip 100% of EXIF/XMP/ICC/polyglot metadata, optimize format (WebP for >256px),
    and save atomically. Returns relative static path '<rel_prefix>/<filename>'.
    """
    if not raw_bytes:
        raise ValueError("Empty image payload.")
    if len(raw_bytes) > MAX_IMAGE_BYTES:
        raise ValueError("Image exceeds maximum allowed 10 MB size.")

    with io.BytesIO(raw_bytes) as probe_buf:
        try:
            with Image.open(probe_buf) as probe:
                img_format = probe.format
                probe_w, probe_h = probe.size
                probe.verify()
        except (UnidentifiedImageError, OSError, Image.DecompressionBombError) as exc:
            raise ValueError("Invalid or unsupported image file.") from exc

    if img_format not in IMAGE_FORMAT_MAP:
        raise ValueError("Please upload PNG, JPG, JPEG or WEBP images only.")
    if probe_w <= 0 or probe_h <= 0:
        raise ValueError("Invalid image dimensions.")
    if probe_w > MAX_IMAGE_DIMENSION or probe_h > MAX_IMAGE_DIMENSION:
        raise ValueError(
            f"Image dimensions must not exceed {MAX_IMAGE_DIMENSION}x{MAX_IMAGE_DIMENSION}px."
        )

    ext, save_format = IMAGE_FORMAT_MAP[img_format]
    os.makedirs(dest_dir, exist_ok=True)

    with io.BytesIO(raw_bytes) as img_buf:
        with Image.open(img_buf) as img:
            transposed = ImageOps.exif_transpose(img)
            if (
                transposed.width > MAX_OUTPUT_IMAGE_DIMENSION
                or transposed.height > MAX_OUTPUT_IMAGE_DIMENSION
            ):
                transposed.thumbnail(
                    (MAX_OUTPUT_IMAGE_DIMENSION, MAX_OUTPUT_IMAGE_DIMENSION),
                    Image.Resampling.LANCZOS,
                    reducing_gap=2.0,
                )

            if (transposed.width > 256 or transposed.height > 256) and img_format in (
                "PNG",
                "JPEG",
                "WEBP",
            ):
                ext, save_format = ("webp", "WEBP")

            if save_format == "JPEG" and transposed.mode not in ("RGB", "L"):
                transposed = transposed.convert("RGB")
            elif save_format in ("PNG", "WEBP") and transposed.mode not in (
                "RGB",
                "RGBA",
                "L",
                "LA",
            ):
                transposed = transposed.convert("RGBA")

            clean_img = Image.frombytes(transposed.mode, transposed.size, transposed.tobytes())

    filename = f"{base_filename}.{ext}"
    full_path = resolve_safe_path(dest_dir, filename)
    if not full_path:
        raise ValueError("Invalid upload destination path.")

    try:
        _atomic_save_image(clean_img, full_path, save_format)
    finally:
        clean_img.close()

    return f"{rel_prefix}/{filename}"


def decode_camera_data_url(camera_photo: str) -> bytes:
    """Decode and validate a base64 data:image/* snapshot payload."""
    if not camera_photo.startswith("data:image/") or "," not in camera_photo:
        raise ValueError("Invalid camera snapshot format.")
    if len(camera_photo) > int(MAX_IMAGE_BYTES * 1.4):
        raise ValueError("Camera snapshot exceeds allowed size.")
    _, encoded = camera_photo.split(",", 1)
    try:
        return base64.b64decode(encoded, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("Malformed camera snapshot data.") from exc


def process_profile_photo_input(
    profile_id: str,
    camera_photo: str,
    uploaded_file,
    upload_dir: str,
    existing_photo: str = "",
) -> Tuple[str, Optional[str]]:
    """
    Process camera snapshot or uploaded file for a profile.
    Returns (resulting_photo_path, old_photo_to_delete_after_commit).
    """
    new_photo_path = ""
    if camera_photo:
        raw_bytes = decode_camera_data_url(camera_photo)
        new_photo_path = save_validated_image_bytes(raw_bytes, profile_id, upload_dir)
    elif uploaded_file and uploaded_file.filename:
        if not allowed_image_filename(uploaded_file.filename):
            raise ValueError("Please upload PNG, JPG, JPEG or WEBP images only.")
        raw_bytes = uploaded_file.read(MAX_IMAGE_BYTES + 1)
        new_photo_path = save_validated_image_bytes(raw_bytes, profile_id, upload_dir)

    if new_photo_path:
        stale = existing_photo if (existing_photo and existing_photo != new_photo_path) else None
        return new_photo_path, stale
    return existing_photo, None


def generate_profile_qr_png(
    profile_id: str,
    profile_url: str,
    qr_dir: str,
) -> str:
    """Generate and atomically save a compact 1-bit high-contrast QR PNG."""
    if not security.SAFE_ID_RE.match(profile_id):
        raise ValueError("Invalid profile ID.")
    os.makedirs(qr_dir, exist_ok=True)
    qr_filename = f"{profile_id}.png"
    qr_full_path = resolve_safe_path(qr_dir, qr_filename)
    if not qr_full_path:
        raise ValueError("Invalid QR output path.")

    qr = qrcode.QRCode(
        version=None,
        error_correction=qrcode.constants.ERROR_CORRECT_M,
        box_size=8,
        border=4,
    )
    qr.add_data(profile_url)
    qr.make(fit=True)
    img = qr.make_image(fill_color="black", back_color="white")
    tmp_path = f"{qr_full_path}.{secrets.token_hex(4)}.tmp"
    try:
        img.save(tmp_path, format="PNG", compress_level=6)
        os.replace(tmp_path, qr_full_path)
    finally:
        if os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except OSError:
                pass
    return f"qrcodes/{qr_filename}"


def qr_data_uri(payload: str) -> str:
    """Render a compact 1-bit QR code directly to an in-memory base64 PNG data URI."""
    qr = qrcode.QRCode(
        version=None,
        error_correction=qrcode.constants.ERROR_CORRECT_M,
        box_size=6,
        border=2,
    )
    qr.add_data(payload)
    qr.make(fit=True)
    img = qr.make_image(fill_color="black", back_color="white")
    with io.BytesIO() as buf:
        img.save(buf, format="PNG")
        return "data:image/png;base64," + base64.b64encode(buf.getvalue()).decode("ascii")
