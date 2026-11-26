"""Member 4 security tests: scrypt hashing, TOTP 2FA gate, brute-force lockout, RBAC, XSS/SQLi safety."""

from __future__ import annotations

import base64
from pathlib import Path

from backend.app import create_app
from backup_recovery.config import VaultConfig
from backup_recovery.key_management import LocalEnvKeyProvider
from security_db.auth_security import compute_totp, generate_totp_secret, hash_password, verify_password, verify_totp


def _make_test_app(tmp_path: Path):
    cfg = VaultConfig.from_base_dir(tmp_path / "app_sec")
    return create_app(cfg, key_provider=LocalEnvKeyProvider.ephemeral())


def test_scrypt_password_hashing_and_rfc6238_totp():
    pw_hash = hash_password("CampusVault2026!")
    assert pw_hash.startswith("scrypt$")
    assert verify_password("CampusVault2026!", pw_hash) is True
    assert verify_password("WrongPassword99", pw_hash) is False

    secret = generate_totp_secret()
    token = compute_totp(secret, for_time=1700000000)
    assert len(token) == 6 and token.isdigit()
    assert verify_totp(secret, token, for_time=1700000005) is True
    assert verify_totp(secret, "000000", for_time=1700000005) is False


def test_2fa_gate_blocks_api_before_verification_and_enforces_lockout(tmp_path):
    app = _make_test_app(tmp_path)
    client = app.test_client()

    # Register synthetic student
    reg = client.post(
        "/api/auth/register",
        json={
            "student_id": "stu_sec_01",
            "email": "sec01@campus.test",
            "full_name": "Aarav Test",
            "department": "Cybersecurity",
            "password": "ValidPassword123",
        },
    )
    assert reg.status_code == 201
    reg_body = reg.get_json()
    secret = reg_body["data"]["totp_setup"]["secret_b32"]

    # Before 2FA verification completes, protected backup API must deny access (403)
    pre_2fa = client.get("/api/backup/files?student_id=stu_sec_01")
    assert pre_2fa.status_code == 403

    # Complete 2FA verification
    code = compute_totp(secret)
    v2fa = client.post("/api/auth/verify-2fa", json={"code": code})
    assert v2fa.status_code == 200
    assert v2fa.get_json()["data"]["two_factor_verified"] is True

    # Now protected API succeeds and includes security headers
    ok_files = client.get("/api/backup/files?student_id=stu_sec_01")
    assert ok_files.status_code == 200
    assert ok_files.headers["X-Content-Type-Options"] == "nosniff"
    assert ok_files.headers["X-Frame-Options"] == "DENY"
    assert ok_files.headers["Cache-Control"] == "no-store"

    # Logout and test 5 failed logins -> HTTP 429 lockout
    client.post("/api/auth/logout")
    for _ in range(5):
        bad = client.post("/api/auth/login", json={"identifier": "stu_sec_01", "password": "WrongPassword99"})
        assert bad.status_code == 401
    locked = client.post("/api/auth/login", json={"identifier": "stu_sec_01", "password": "ValidPassword123"})
    assert locked.status_code == 429
    assert locked.get_json()["error"]["code"] == "ACCOUNT_LOCKED"


def test_script_like_input_sqli_and_cross_student_isolation(tmp_path):
    app = _make_test_app(tmp_path)
    c1 = app.test_client()
    c2 = app.test_client()

    # Script-like XSS input in registration must be rejected cleanly
    xss = c1.post(
        "/api/auth/register",
        json={
            "student_id": "stu_xss_01",
            "email": "xss@campus.test",
            "full_name": "<script>alert(1)</script>",
            "department": "CS",
            "password": "ValidPassword123",
        },
    )
    assert xss.status_code == 400
    assert xss.get_json()["error"]["code"] == "VALIDATION_ERROR"

    # SQL injection payload in login identifier is treated as data (401, not error/bypass)
    sqli = c1.post("/api/auth/login", json={"identifier": "' OR '1'='1", "password": "ValidPassword123"})
    assert sqli.status_code == 401

    # Register and verify Student 1 & Student 2
    for client, sid in ((c1, "stu_iso_01"), (c2, "stu_iso_02")):
        r = client.post(
            "/api/auth/register",
            json={
                "student_id": sid,
                "email": f"{sid}@campus.test",
                "full_name": f"Student {sid}",
                "department": "CS",
                "password": "ValidPassword123",
            },
        )
        sec = r.get_json()["data"]["totp_setup"]["secret_b32"]
        assert client.post("/api/auth/verify-2fa", json={"code": compute_totp(sec)}).status_code == 200

    # Student 1 uploads a file
    up = c1.post(
        "/api/backup/upload",
        json={
            "student_id": "stu_iso_01",
            "filename": "secret_lab.txt",
            "file_id": "file_iso_01",
            "content_b64": base64.b64encode(b"Student 1 private synthetic data").decode("ascii"),
        },
    )
    assert up.status_code == 201

    # Student 2 unauthorized access attempts -> all denied (403)
    assert c2.get("/api/backup/files?student_id=stu_iso_01").status_code == 403
    assert c2.get("/api/backup/versions/file_iso_01").status_code == 403
    assert c2.post("/api/backup/verify/file_iso_01", json={}).status_code == 403
    assert c2.post("/api/backup/recover", json={"file_id": "file_iso_01"}).status_code == 403
    assert c2.post("/api/threats/simulate", json={"student_id": "stu_iso_01", "mode": "benign_tamper"}).status_code == 403
