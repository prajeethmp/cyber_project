"""Member 4: Password hashing, RFC 6238 TOTP 2FA, input validation, and sanitization."""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re
import struct
import time

EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,128}\.[A-Za-z]{2,24}$")
DISPLAY_NAME_RE = re.compile(r"^[A-Za-z0-9 ._-]{2,80}$")
STUDENT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{2,63}$")
HTML_TAG_RE = re.compile(r"[<>]")


class AuthSecurityError(Exception):
    """Safe validation/authentication error without sensitive internals."""

    def __init__(self, message: str, *, code: str = "AUTH_ERROR", status: int = 400) -> None:
        super().__init__(message)
        self.message = message
        self.code = code
        self.status = status


def hash_password(password: str) -> str:
    """Hash a password with scrypt and a 16-byte random salt (`scrypt$salt_b64$hash_b64`)."""
    if not isinstance(password, str) or not password:
        raise AuthSecurityError("Password must be a non-empty string.", code="INVALID_PASSWORD")
    salt = os.urandom(16)
    digest = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=16384,
        r=8,
        p=1,
        dklen=32,
    )
    return (
        "scrypt$"
        + base64.b64encode(salt).decode("ascii")
        + "$"
        + base64.b64encode(digest).decode("ascii")
    )


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a password against a stored scrypt hash in constant time."""
    if not isinstance(password, str) or not isinstance(stored_hash, str):
        return False
    parts = stored_hash.split("$")
    if len(parts) != 3 or parts[0] != "scrypt":
        return False
    try:
        salt = base64.b64decode(parts[1], validate=True)
        expected = base64.b64decode(parts[2], validate=True)
        derived = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=16384,
            r=8,
            p=1,
            dklen=len(expected),
        )
        return hmac.compare_digest(derived, expected)
    except Exception:
        return False


def validate_student_id(student_id: str) -> str:
    if not isinstance(student_id, str):
        raise AuthSecurityError("student_id is required.", code="VALIDATION_ERROR")
    cleaned = student_id.strip()
    if ".." in cleaned or not STUDENT_ID_RE.match(cleaned):
        raise AuthSecurityError(
            "student_id must be 3-64 alphanumeric, dot, underscore, or hyphen characters.",
            code="VALIDATION_ERROR",
        )
    return cleaned


def validate_email(email: str) -> str:
    if not isinstance(email, str):
        raise AuthSecurityError("Email is required.", code="VALIDATION_ERROR")
    cleaned = email.strip().lower()
    if not EMAIL_RE.match(cleaned):
        raise AuthSecurityError("Enter a valid synthetic email address.", code="VALIDATION_ERROR")
    return cleaned


def validate_display_name(name: str, field_label: str = "full_name") -> str:
    if not isinstance(name, str):
        raise AuthSecurityError(f"{field_label} is required.", code="VALIDATION_ERROR")
    cleaned = name.strip()
    if HTML_TAG_RE.search(cleaned) or not DISPLAY_NAME_RE.match(cleaned):
        raise AuthSecurityError(
            f"{field_label} must be 2-80 safe characters without script/HTML brackets.",
            code="VALIDATION_ERROR",
        )
    return cleaned


def sanitize_plain_text(value: str, *, max_len: int = 120) -> str:
    """Reject or strip unsafe script-like tokens for server-side input safety."""
    if not isinstance(value, str):
        raise AuthSecurityError("Input must be text.", code="VALIDATION_ERROR")
    cleaned = value.strip()
    if not cleaned or len(cleaned) > max_len:
        raise AuthSecurityError(f"Text must be 1-{max_len} characters.", code="VALIDATION_ERROR")
    if HTML_TAG_RE.search(cleaned):
        raise AuthSecurityError("Script-like or HTML bracket characters are rejected.", code="UNSAFE_INPUT")
    return cleaned


def validate_password_strength(password: str) -> None:
    if not isinstance(password, str) or len(password) < 8 or len(password) > 128:
        raise AuthSecurityError(
            "Password must be between 8 and 128 characters.", code="WEAK_PASSWORD"
        )
    has_letter = any(ch.isalpha() for ch in password)
    has_digit = any(ch.isdigit() for ch in password)
    if not (has_letter and has_digit):
        raise AuthSecurityError(
            "Password must contain at least one letter and one number.",
            code="WEAK_PASSWORD",
        )


def generate_totp_secret() -> str:
    """Generate a base32-encoded 160-bit TOTP shared secret (RFC 6238)."""
    raw = os.urandom(20)
    return base64.b32encode(raw).decode("ascii").rstrip("=")


def _normalize_b32(secret_b32: str) -> bytes:
    padded = secret_b32.strip().upper()
    rem = len(padded) % 8
    if rem:
        padded += "=" * (8 - rem)
    return base64.b32decode(padded, casefold=True)


def compute_totp(secret_b32: str, *, for_time: float | None = None, step: int = 30, digits: int = 6) -> str:
    """Compute a 6-digit RFC 6238 TOTP token using HMAC-SHA1."""
    key = _normalize_b32(secret_b32)
    counter = int((time.time() if for_time is None else for_time) // step)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(code_int % (10**digits)).zfill(digits)


def verify_totp(
    secret_b32: str,
    code: str,
    *,
    for_time: float | None = None,
    step: int = 30,
    window: int = 1,
) -> bool:
    """Verify a 6-digit TOTP code across +/- `window` time steps in constant time."""
    if not isinstance(code, str):
        return False
    cleaned = code.strip().replace(" ", "")
    if len(cleaned) != 6 or not cleaned.isdigit():
        return False
    now = time.time() if for_time is None else for_time
    for drift in range(-window, window + 1):
        expected = compute_totp(secret_b32, for_time=now + drift * step, step=step)
        if hmac.compare_digest(cleaned, expected):
            return True
    return False


def build_otpauth_uri(student_id: str, email: str, secret_b32: str, issuer: str = "StudentVault") -> str:
    from urllib.parse import quote

    del student_id
    label = quote(f"{issuer}:{email}")
    return f"otpauth://totp/{label}?secret={secret_b32}&issuer={quote(issuer)}&algorithm=SHA1&digits=6&period=30"


def generate_totp_qr_data_uri(otpauth_uri: str) -> str:
    """Render a scannable SVG QR code locally as a base64 data URI without external calls."""
    import qrcode
    import qrcode.image.svg

    qr = qrcode.QRCode(
        version=None,
        error_correction=qrcode.constants.ERROR_CORRECT_M,
        box_size=8,
        border=2,
    )
    qr.add_data(otpauth_uri)
    qr.make(fit=True)
    img = qr.make_image(image_factory=qrcode.image.svg.SvgPathImage)
    svg_bytes = img.to_string(encoding="unicode").encode("utf-8")
    return "data:image/svg+xml;base64," + base64.b64encode(svg_bytes).decode("ascii")
