"""Tests for QR code 2FA provisioning/rotation, 5-stage Kill-Chain telemetry, and external attack scan."""

from __future__ import annotations

import base64
import io
import os

import pytest

from backup_recovery.config import VaultConfig
from backup_recovery.exceptions import ThreatLockError
from backup_recovery.key_management import LocalEnvKeyProvider
from backend.app import create_app
from security_db.auth_security import build_otpauth_uri, compute_totp, generate_totp_qr_data_uri, generate_totp_secret


def test_qr_svg_generation_and_settings_rotation(tmp_path) -> None:
    secret = generate_totp_secret()
    uri = build_otpauth_uri("stu_qr_01", "qr.demo@campus.test", secret)
    qr_uri = generate_totp_qr_data_uri(uri)
    assert qr_uri.startswith("data:image/svg+xml;base64,")
    svg_text = base64.b64decode(qr_uri.split(",", 1)[1]).decode("utf-8")
    assert "<svg" in svg_text and "<path" in svg_text

    cfg = VaultConfig.from_base_dir(tmp_path / "qr_app")
    app = create_app(cfg, key_provider=LocalEnvKeyProvider.ephemeral())
    try:
        client = app.test_client()
        assert client.get("/favicon.ico").status_code == 200
        reg = client.post(
            "/api/auth/register",
            json={
                "student_id": "stu_qr_01",
                "email": "qr.demo@campus.test",
                "full_name": "QR Demo Student",
                "department": "Cybersecurity",
                "password": "StrongPassword2026!",
            },
        )
        assert reg.status_code == 201
        totp_setup = reg.get_json()["data"]["totp_setup"]
        assert totp_setup["qr_data_uri"].startswith("data:image/svg+xml;base64,")

        # Must complete 2FA before QR inspection or rotation
        assert client.get("/api/auth/2fa/qr").status_code == 401
        code = compute_totp(totp_setup["secret_b32"])
        assert client.post("/api/auth/verify-2fa", json={"code": code}).status_code == 200

        qr_get = client.get("/api/auth/2fa/qr")
        assert qr_get.status_code == 200
        assert qr_get.get_json()["data"]["qr_data_uri"] == totp_setup["qr_data_uri"]

        rot = client.post("/api/auth/2fa/rotate")
        assert rot.status_code == 200
        rot_data = rot.get_json()["data"]
        assert rot_data["secret_b32"] != totp_setup["secret_b32"]
        assert rot_data["qr_data_uri"].startswith("data:image/svg+xml;base64,")
    finally:
        app.close_resources()  # type: ignore[attr-defined]


def test_kill_chain_replay_and_external_ransom_note_scan(tmp_path) -> None:
    cfg = VaultConfig.from_base_dir(tmp_path / "kc_app")
    app = create_app(cfg, key_provider=LocalEnvKeyProvider.ephemeral())
    try:
        client = app.test_client()
        reg = client.post(
            "/api/auth/register",
            json={
                "student_id": "stu_kc_01",
                "email": "kc.demo@campus.test",
                "full_name": "Kill Chain Student",
                "department": "Cybersecurity",
                "password": "StrongPassword2026!",
            },
        )
        secret = reg.get_json()["data"]["totp_setup"]["secret_b32"]
        assert client.post("/api/auth/verify-2fa", json={"code": compute_totp(secret)}).status_code == 200

        up = client.post(
            "/api/backup/upload",
            data={
                "student_id": "stu_kc_01",
                "file": (io.BytesIO(b"Clean thesis chapter content.\n" * 4), "thesis.txt"),
            },
            content_type="multipart/form-data",
        )
        assert up.status_code == 201
        fid = up.get_json()["data"]["tracked_file"]["file_id"]

        # Safe simulation returns 5-stage kill chain and verifies Threat Lock refused backup overwrite
        sim = client.post(
            "/api/threats/simulate",
            json={"student_id": "stu_kc_01", "mode": "high_entropy_sim", "file_ids": [fid], "auto_recover": False},
        )
        assert sim.status_code == 200
        det = sim.get_json()["data"]["detection_response"]
        assert det["backup_poison_blocked"] is True
        assert det["poison_block_error_code"] == "THREAT_LOCK_ACTIVE"
        assert len(det["attack_timeline"]) == 5
        assert det["entropy_after"] > det["entropy_before"]

        # Subsequent manual backup while locked must return 409 THREAT_LOCK_ACTIVE
        poison_attempt = client.post("/api/backup/create", json={"file_id": fid, "trigger_reason": "manual"})
        assert poison_attempt.status_code == 409

        # Resolve alert and restore clean file
        aid = det["alert"]["alert_id"]
        assert client.post(f"/api/threats/alerts/{aid}/resolve", json={"recover_files": True}).status_code == 200

        # Simulate out-of-band terminal script attack inside student sandbox
        svc = app.extensions["backup_service"]
        live_path = svc.guard.resolve_sandbox_path("stu_kc_01", "thesis.txt")
        live_path.write_bytes(b"SVLT_EXTERNAL_RANSOM_ENC::" + os.urandom(512))
        note_path = svc.guard.resolve_sandbox_path("stu_kc_01", "README_RESTORE_NOTE_DEMO.txt")
        note_path.write_text("Synthetic ransom note demo", encoding="utf-8")

        scan = client.post("/api/threats/scan", json={"student_id": "stu_kc_01", "auto_recover": False})
        assert scan.status_code == 200
        scan_data = scan.get_json()["data"]
        assert scan_data["status"] == "CONTAINED"
        assert "README_RESTORE_NOTE_DEMO.txt" in scan_data["ransom_notes_detected"]
        assert scan_data["backup_poison_blocked"] is True
        assert len(scan_data["attack_timeline"]) == 5

        # Also verify ThreatLockError directly via service
        from backup_recovery.models import ActorContext

        with pytest.raises(ThreatLockError):
            svc.create_backup(ActorContext(actor_id="stu_kc_01", role="student", two_factor_verified=True), file_id=fid)
    finally:
        app.close_resources()  # type: ignore[attr-defined]
