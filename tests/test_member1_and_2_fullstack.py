"""Full-stack Flask end-to-end tests bridging Members 1, 2, 3, 4, and 5."""

from __future__ import annotations

import base64
import io

from backend.app import create_app
from backup_recovery.config import VaultConfig
from backup_recovery.key_management import LocalEnvKeyProvider
from security_db.auth_security import compute_totp


def test_full_stack_flask_ui_and_ransomware_recovery_lifecycle(tmp_path):
    cfg = VaultConfig.from_base_dir(tmp_path / "fullstack")
    app = create_app(cfg, key_provider=LocalEnvKeyProvider.ephemeral())
    client = app.test_client()

    # 1. Member 2 Frontend SPA and Apple stylesheet/JS serve cleanly
    home = client.get("/")
    assert home.status_code == 200
    assert b"Student Vault" in home.data
    assert client.get("/static/css/apple_vault.css").status_code == 200
    assert client.get("/static/js/app.js").status_code == 200

    # 2. Member 1 + 4 Register & Complete TOTP 2FA
    reg = client.post(
        "/api/auth/register",
        json={
            "student_id": "stu_e2e_01",
            "email": "e2e@campus.test",
            "full_name": "E2E Student",
            "department": "Computer Science",
            "password": "CampusPassword2026",
        },
    )
    assert reg.status_code == 201
    secret = reg.get_json()["data"]["totp_setup"]["secret_b32"]
    assert client.post("/api/auth/verify-2fa", json={"code": compute_totp(secret)}).status_code == 200

    # 3. Upload file via multipart/form-data -> auto backup v1
    up = client.post(
        "/api/backup/upload",
        data={
            "student_id": "stu_e2e_01",
            "file": (io.BytesIO(b"Version 1 academic notes\n"), "notes.txt"),
        },
        content_type="multipart/form-data",
    )
    assert up.status_code == 201
    file_id = up.get_json()["data"]["tracked_file"]["file_id"]

    # 4. Authorized edit via API -> creates v2 automatically
    v2_bytes = b"Version 2 updated academic notes\n"
    edit_res = client.put(
        f"/api/backup/files/{file_id}",
        json={"content_b64": base64.b64encode(v2_bytes).decode("ascii")},
    )
    assert edit_res.status_code == 200
    assert edit_res.get_json()["data"]["version"]["version_number"] == 2

    # 5. Member 5 Safe Ransomware Simulation -> triggers alert & Threat Lock
    sim = client.post(
        "/api/threats/simulate",
        json={
            "student_id": "stu_e2e_01",
            "mode": "benign_tamper",
            "file_ids": [file_id],
            "auto_recover": False,
        },
    )
    assert sim.status_code == 200
    sim_data = sim.get_json()["data"]
    assert sim_data["detection_response"]["status"] == "CONTAINED"
    alert_id = sim_data["detection_response"]["alert"]["alert_id"]

    # 6. Resolve alert via Recovery Center / Threat endpoint -> restores v2 & clears lock
    res = client.post(
        f"/api/threats/alerts/{alert_id}/resolve",
        json={"recover_files": True},
    )
    assert res.status_code == 200
    assert res.get_json()["data"]["alert"]["status"] == "RESOLVED"

    # 7. Preview live file confirms v2 exact text restored & Restoration History logged
    prev = client.get(f"/api/files/{file_id}/preview")
    assert prev.status_code == 200
    assert prev.get_json()["data"]["preview_text"] == v2_bytes.decode("utf-8")

    rest_hist = client.get("/api/backup/restorations?student_id=stu_e2e_01")
    assert rest_hist.status_code == 200
    assert len(rest_hist.get_json()["data"]["restorations"]) == 1

    # 8. Profile settings update works cleanly
    prefs = client.put(
        "/api/auth/settings",
        json={"auto_recover_on_threat": True, "department": "Information Security"},
    )
    assert prefs.status_code == 200
    assert prefs.get_json()["data"]["student"]["auto_recover_on_threat"] is True
