"""Member 5 tests: safe ransomware simulation, entropy spike, burst detection, and threat lock response."""

from __future__ import annotations

import pytest

from backup_recovery.config import VaultConfig
from backup_recovery.exceptions import ThreatLockError
from backup_recovery.key_management import LocalEnvKeyProvider
from backup_recovery.models import ActorContext
from backup_recovery.service import BackupRecoveryService
from ransomware_module.detector import RansomwareModule, shannon_entropy
from security_db.student_store import StudentRecord, StudentStore


def _setup_member5(tmp_path):
    cfg = VaultConfig.from_base_dir(tmp_path / "m5_vault")
    svc = BackupRecoveryService(cfg, key_provider=LocalEnvKeyProvider.ephemeral())
    store = StudentStore(cfg.metadata_db_path)
    store.create_student(
        StudentRecord(
            student_id="stu_m5_01",
            email="m5@campus.test",
            full_name="Ransom Test Student",
            department="Cyber",
            role="student",
            password_hash="scrypt$unused$unused",
            totp_secret="JBSWY3DPEHPK3PXP",
        )
    )
    monitor = RansomwareModule(svc, store)
    svc.change_validator = monitor.is_authorized_change
    actor = ActorContext(actor_id="stu_m5_01", role="student", two_factor_verified=True)
    return svc, store, monitor, actor


def test_shannon_entropy_and_high_entropy_simulation_detection(tmp_path):
    svc, store, monitor, actor = _setup_member5(tmp_path)
    try:
        clean_text = b"Student lab report paragraph repeated for normal English text entropy.\n" * 6
        assert shannon_entropy(clean_text) < 4.8

        svc.register_and_backup_upload(
            actor,
            student_id="stu_m5_01",
            filename="lab_notes.txt",
            content=clean_text,
            file_id="file_m5_1",
        )
        svc.register_and_backup_upload(
            actor,
            student_id="stu_m5_01",
            filename="untouched_sibling.txt",
            content=b"Sibling notes remain completely untouched.\n",
            file_id="file_m5_sib",
        )

        sim = monitor.run_safe_simulation(
            actor,
            student_id="stu_m5_01",
            mode="high_entropy_sim",
            file_ids=["file_m5_1"],
            auto_recover=False,
        )
        assert sim["simulated_targets"][0]["entropy_after"] > 5.75
        resp = sim["detection_response"]
        assert resp["status"] == "CONTAINED"
        assert resp["alert"]["affected_file_ids"] == ["file_m5_1"]
        assert "RULE_ENTROPY_SPIKE" in resp["findings"][0]["rules"]

        # Threat lock must block new backup attempts so encrypted garbage cannot poison clean v1
        with pytest.raises(ThreatLockError):
            svc.create_backup(actor, file_id="file_m5_1")

        # Resolve alert -> quarantines tampered copy & restores original clean text
        resolved = monitor.resolve_alert(actor, alert_id=resp["alert"]["alert_id"], recover_files=True)
        assert resolved["alert"]["status"] == "RESOLVED"
        live_path = svc.guard.resolve_sandbox_path("stu_m5_01", "lab_notes.txt")
        assert live_path.read_bytes() == clean_text
    finally:
        store.close()
        svc.close()


def test_mass_burst_simulation_and_auto_recovery(tmp_path):
    svc, store, monitor, actor = _setup_member5(tmp_path)
    try:
        for i in range(1, 4):
            svc.register_and_backup_upload(
                actor,
                student_id="stu_m5_01",
                filename=f"doc_{i}.txt",
                content=f"Clean synthetic content #{i}\n".encode("utf-8"),
                file_id=f"file_burst_{i}",
            )

        sim = monitor.run_safe_simulation(
            actor,
            student_id="stu_m5_01",
            mode="mass_burst_sim",
            auto_recover=True,
        )
        resp = sim["detection_response"]
        assert resp["status"] == "RESOLVED"
        assert resp["alert"]["rule_id"] == "RULE_BURST_VELOCITY"
        assert resp["alert"]["auto_recovered"] is True
        assert len(resp["backup_response"]["restorations"]) == 3

        # Confirm all 3 files match their original clean text after auto-recovery
        for i in range(1, 4):
            p = svc.guard.resolve_sandbox_path("stu_m5_01", f"doc_{i}.txt")
            assert p.read_bytes() == f"Clean synthetic content #{i}\n".encode("utf-8")
    finally:
        store.close()
        svc.close()
