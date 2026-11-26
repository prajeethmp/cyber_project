"""Member 4: Database, Security & Access Control module."""

from .auth_security import (
    AuthSecurityError,
    compute_totp,
    generate_totp_secret,
    hash_password,
    sanitize_plain_text,
    validate_email,
    validate_password_strength,
    verify_password,
    verify_totp,
)
from .student_store import StudentRecord, StudentStore, ThreatAlertRecord

__all__ = [
    "AuthSecurityError",
    "StudentRecord",
    "StudentStore",
    "ThreatAlertRecord",
    "compute_totp",
    "generate_totp_secret",
    "hash_password",
    "sanitize_plain_text",
    "validate_email",
    "validate_password_strength",
    "verify_password",
    "verify_totp",
]
