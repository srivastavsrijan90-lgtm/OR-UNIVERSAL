"""
UniversalQR Input & Form Validation Service
Centralizes validation rules for authentication, passwords, and profile forms
to eliminate duplication across route handlers.
"""

import json
from dataclasses import dataclass
from typing import Optional, Tuple

import security

ALLOWED_CATEGORIES = frozenset({"Human", "Animal", "Tree / Plant", "Vehicle", "Object", "Other"})
ALLOWED_VISIBILITIES = frozenset({"public", "private"})
MAX_CUSTOM_FIELDS = 30


@dataclass(frozen=True)
class ProfileFormPayload:
    """Validated and sanitized profile fields extracted from an HTTP POST form."""

    name: str
    category: str
    description: str
    visibility: str
    require_qr_sig: int
    access_pin: str
    custom_fields_json: str


def validate_password_pair(
    password: str,
    confirm_password: str,
    email: str = "",
    name: str = "",
    label_prefix: str = "Password",
) -> Optional[str]:
    """
    Validate length, match, and strength for password + confirmation inputs.
    Returns an error message string if invalid, or None if valid.
    """
    if len(password) < security.MIN_PASSWORD_LENGTH:
        return f"{label_prefix} must contain at least {security.MIN_PASSWORD_LENGTH} characters."
    if len(password) > security.MAX_PASSWORD_LENGTH:
        return f"{label_prefix} must not exceed {security.MAX_PASSWORD_LENGTH} characters."
    if password != confirm_password:
        if label_prefix == "New password":
            return "New passwords do not match."
        return "Passwords do not match. Please re-enter."
    return security.validate_password_strength(password, email=email, name=name)


def parse_custom_fields(form) -> str:
    """Extract and sanitize dynamic key-value custom fields from submitted form."""
    field_names = form.getlist("field_name[]")
    field_values = form.getlist("field_value[]")
    custom_fields = []
    for f_name, f_val in zip(field_names[:MAX_CUSTOM_FIELDS], field_values[:MAX_CUSTOM_FIELDS]):
        clean_name = security.clean_text(f_name, 100)
        clean_val = security.clean_text(f_val, 1000)
        if clean_name and clean_val:
            custom_fields.append({"name": clean_name, "value": clean_val})
    return json.dumps(custom_fields)


def parse_profile_form(
    form,
    default_visibility: str = "public",
) -> Tuple[Optional[ProfileFormPayload], Optional[str]]:
    """
    Validate and extract profile metadata from create/edit POST forms.
    Returns (ProfileFormPayload, None) on success or (None, error_message) on failure.
    """
    name = security.clean_text(form.get("name", ""), 255)
    category = security.clean_text(form.get("category", ""), 100)
    description = security.clean_text(form.get("description", ""), 2000, allow_newlines=True)
    visibility = security.clean_text(form.get("visibility", default_visibility), 20).lower()
    require_qr_sig = 1 if form.get("require_qr_sig") == "1" else 0
    access_pin = form.get("access_pin", "").strip()

    if not name or not category:
        return None, "Entity Name and Category are required."
    if category not in ALLOWED_CATEGORIES:
        return None, "Please select a valid category."
    if visibility not in ALLOWED_VISIBILITIES:
        visibility = "public"
    if access_pin and (len(access_pin) < 4 or len(access_pin) > 32):
        return None, "Optional Access PIN must be between 4 and 32 characters."

    payload = ProfileFormPayload(
        name=name,
        category=category,
        description=description,
        visibility=visibility,
        require_qr_sig=require_qr_sig,
        access_pin=access_pin,
        custom_fields_json=parse_custom_fields(form),
    )
    return payload, None
