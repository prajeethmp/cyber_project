"""Member 5: Safe ransomware simulations, anomaly detection, and response orchestration.

Strictly adheres to Project 04 Scope & Safety Rules:
- Operates exclusively on synthetic student files inside SandboxGuard boundaries.
- Uses harmless benign/synthetic test payloads (never live malware or OS-level harm).
- Connects directly to Member 3's `BackupRecoveryService.handle_ransomware_alert()`
  and Member 4's `StudentStore` threat alert records.
"""

from __future__ import annotations

import base64
import hashlib
import math
import time
from collections import defaultdict, deque
from pathlib import Path
from typing import Any

from backup_recovery.exceptions import AccessDeniedError, ResourceNotFoundError, ValidationError
from backup_recovery.hashing import constant_time_hash_equals, sha256_bytes
from backup_recovery.models import ActorContext, TrackedFile
from backup_recovery.service import BackupRecoveryService, new_id
from security_db.student_store import StudentStore, ThreatAlertRecord

SUSPICIOUS_MARKERS = (
    b"SIMULATED_RANSOM",
    b"RANSOM_DEMO_LOCKED",
    b"ENCRYPTED_RANSOM_GARBAGE",
    b"YOUR_SYNTHETIC_FILES_ARE_LOCKED",
)


def shannon_entropy(data: bytes) -> float:
    """Compute Shannon entropy in bits per byte (0.0 to 8.0)."""
    if not data:
        return 0.0
    counts = [0] * 256
    for byte in data:
        counts[byte] += 1
    total = len(data)
    entropy = 0.0
    for count in counts:
        if count:
            p = count / total
            entropy -= p * math.log2(p)
    return round(entropy, 4)


def _deterministic_high_entropy_payload(seed_label: str, length: int = 512) -> bytes:
    """Generate harmless deterministic high-entropy synthetic ASCII bytes for entropy testing."""
    blocks: list[bytes] = []
    counter = 0
    while sum(len(b) for b in blocks) < length:
        digest = hashlib.sha256(f"{seed_label}:{counter}".encode("utf-8")).digest()
        blocks.append(digest)
        counter += 1
    raw = b"".join(blocks)[:length]
    # Keep printable marker prefix + high-entropy base64/binary mix (~5.9-7.8 bits/byte)
    return b"SIMULATED_RANSOM_HIGH_ENTROPY|" + base64.b85encode(raw)


class RansomwareModule:
    """Safe simulator + behavioral anomaly monitor integrated with Backup & Recovery."""

    BURST_WINDOW_SECONDS = 15.0
    BURST_THRESHOLD = 3
    HIGH_ENTROPY_THRESHOLD = 5.75

    def __init__(
        self,
        backup_service: BackupRecoveryService,
        student_store: StudentStore,
    ) -> None:
        self.backup = backup_service
        self.store = student_store
        self._recent_mod_events: dict[str, deque[tuple[float, str]]] = defaultdict(deque)

    # ------------------------------------------------------------------
    # Hook plugged into Member 3's scheduled backup sweep
    # ------------------------------------------------------------------
    def is_authorized_change(self, tracked: TrackedFile, live_path: Path, live_sha256: str) -> bool:
        """Return False if live file exhibits suspicious ransomware indicators."""
        del live_sha256
        try:
            data = live_path.read_bytes()
        except OSError:
            return False

        if any(marker in data for marker in SUSPICIOUS_MARKERS):
            return False
        if live_path.suffix.lower() in {".txt", ".md", ".csv", ".json", ".py"}:
            if shannon_entropy(data) >= self.HIGH_ENTROPY_THRESHOLD and len(data) >= 64:
                return False
        return True

    # ------------------------------------------------------------------
    # Safe Ransomware Simulations (Sandbox-Confined Only)
    # ------------------------------------------------------------------
    def run_safe_simulation(
        self,
        actor: ActorContext,
        *,
        student_id: str,
        mode: str,
        file_ids: list[str] | None = None,
        auto_recover: bool = False,
        correlation_id: str | None = None,
    ) -> dict[str, Any]:
        """Run a harmless, non-destructive ransomware simulation inside student's sandbox."""
        corr_id = correlation_id or new_id("corr")
        self.backup._authorize_student_scope(  # noqa: SLF001
            actor, student_id, action="run_ransomware_simulation", correlation_id=corr_id
        )

        allowed_modes = {"benign_tamper", "high_entropy_sim", "mass_burst_sim"}
        if mode not in allowed_modes:
            raise ValidationError(f"Unsupported simulation mode '{mode}'. Choose from {sorted(allowed_modes)}.")

        tracked_files = self.backup.list_student_files(actor, student_id=student_id, correlation_id=corr_id)
        if not tracked_files:
            raise ResourceNotFoundError(
                "Upload at least one synthetic file before running a safe simulation.",
                correlation_id=corr_id,
            )

        if file_ids:
            id_set = set(file_ids)
            targets = [f for f in tracked_files if f.file_id in id_set]
            if not targets:
                raise ResourceNotFoundError("None of the specified file_ids belong to your vault.", correlation_id=corr_id)
        else:
            targets = tracked_files[:3] if mode == "mass_burst_sim" else [tracked_files[0]]

        modified_details: list[dict[str, Any]] = []
        now = time.time()
        for target in targets:
            sandbox_path = self.backup.guard.resolve_sandbox_path(student_id, target.relative_path)
            before_bytes = sandbox_path.read_bytes() if sandbox_path.is_file() else b""
            entropy_before = shannon_entropy(before_bytes)

            if mode == "benign_tamper":
                simulated_payload = (
                    f"SIMULATED_RANSOM_NOTE_DEMO|file_id={target.file_id}|"
                    f"corr={corr_id}|note=Harmless test modification inside sandbox.\n"
                ).encode("utf-8")
            elif mode == "high_entropy_sim":
                simulated_payload = _deterministic_high_entropy_payload(f"{target.file_id}:{corr_id}", length=512)
            else:
                simulated_payload = (
                    f"SIMULATED_RANSOM_BURST|file_id={target.file_id}|"
                    f"corr={corr_id}|burst=true\n"
                ).encode("utf-8") + _deterministic_high_entropy_payload(f"burst:{target.file_id}", length=256)

            self.backup._atomic_write_bytes(sandbox_path, simulated_payload)  # noqa: SLF001
            entropy_after = shannon_entropy(simulated_payload)
            self._recent_mod_events[student_id].append((now, target.file_id))

            modified_details.append(
                {
                    "file_id": target.file_id,
                    "filename": target.filename,
                    "entropy_before": entropy_before,
                    "entropy_after": entropy_after,
                    "observed_sha256": sha256_bytes(simulated_payload),
                }
            )

        self.backup.logger.log_event(
            event_type="RANSOMWARE_SIMULATION_EXECUTED",
            outcome="SIMULATED",
            correlation_id=corr_id,
            actor_id=actor.actor_id,
            student_id=student_id,
            details={"mode": mode, "target_count": len(modified_details)},
        )

        # Immediately trigger detection & response pipeline
        scan_result = self.scan_and_respond(
            actor,
            student_id=student_id,
            auto_recover=auto_recover,
            correlation_id=corr_id,
        )
        return {
            "correlation_id": corr_id,
            "simulation_mode": mode,
            "simulated_targets": modified_details,
            "detection_response": scan_result,
        }

    # ------------------------------------------------------------------
    # Behavioral Monitoring, Anomaly Detection & Threat Alerting
    # ------------------------------------------------------------------
    def _prune_velocity_window(self, student_id: str, now: float) -> list[str]:
        dq = self._recent_mod_events[student_id]
        while dq and (now - dq[0][0]) > self.BURST_WINDOW_SECONDS:
            dq.popleft()
        return [fid for _, fid in dq]

    def scan_and_respond(
        self,
        actor: ActorContext,
        *,
        student_id: str,
        auto_recover: bool = False,
        correlation_id: str | None = None,
    ) -> dict[str, Any]:
        """Inspect student sandbox files for unusual activity, generate ThreatAlert, and notify Member 3."""
        corr_id = correlation_id or new_id("corr")
        self.backup._authorize_student_scope(  # noqa: SLF001
            actor, student_id, action="ransomware_scan", correlation_id=corr_id, allow_system=True
        )

        files = self.backup.metadata.list_tracked_files(student_id)
        now = time.time()
        findings: list[dict[str, Any]] = []
        affected_ids: list[str] = []

        for tracked in files:
            sandbox_path = self.backup.guard.resolve_sandbox_path(student_id, tracked.relative_path)
            if not sandbox_path.is_file():
                findings.append(
                    {
                        "file_id": tracked.file_id,
                        "filename": tracked.filename,
                        "rule_id": "RULE_MISSING_FILE",
                        "severity": "HIGH",
                        "entropy": 0.0,
                        "details": "Tracked file is missing from sandbox.",
                    }
                )
                affected_ids.append(tracked.file_id)
                continue

            data = sandbox_path.read_bytes()
            live_sha = sha256_bytes(data)
            ent = shannon_entropy(data)

            triggered_rules: list[str] = []
            if any(marker in data for marker in SUSPICIOUS_MARKERS):
                triggered_rules.append("RULE_SUSPICIOUS_MARKER")
            if ent >= self.HIGH_ENTROPY_THRESHOLD and sandbox_path.suffix.lower() in {
                ".txt",
                ".md",
                ".csv",
                ".json",
                ".py",
                ".c",
                ".cpp",
                ".java",
            }:
                triggered_rules.append("RULE_ENTROPY_SPIKE")
            if tracked.last_known_good_sha256 and not constant_time_hash_equals(
                tracked.last_known_good_sha256, live_sha
            ):
                if triggered_rules or tracked.threat_locked:
                    triggered_rules.append("RULE_UNPLANNED_HASH_DRIFT")

            if triggered_rules:
                affected_ids.append(tracked.file_id)
                findings.append(
                    {
                        "file_id": tracked.file_id,
                        "filename": tracked.filename,
                        "rules": triggered_rules,
                        "severity": "HIGH",
                        "entropy": ent,
                        "live_sha256": live_sha,
                        "expected_sha256": tracked.last_known_good_sha256,
                    }
                )

        recent_burst_ids = self._prune_velocity_window(student_id, now)
        burst_detected = len(recent_burst_ids) >= self.BURST_THRESHOLD

        if not affected_ids:
            self.backup.logger.log_event(
                event_type="RANSOMWARE_SCAN_CLEAN",
                outcome="CLEAN",
                correlation_id=corr_id,
                actor_id=actor.actor_id,
                student_id=student_id,
                details={"files_scanned": len(files)},
            )
            return {
                "correlation_id": corr_id,
                "student_id": student_id,
                "status": "CLEAN",
                "files_scanned": len(files),
                "alert": None,
                "findings": [],
            }

        rule_id = "RULE_BURST_VELOCITY" if burst_detected else findings[0].get("rules", ["RULE_ANOMALY"])[0]
        alert_id = new_id("alert")
        reason = (
            f"Suspicious activity detected ({rule_id}) across {len(affected_ids)} file(s)"
            + (f"; {len(recent_burst_ids)} rapid edits in {int(self.BURST_WINDOW_SECONDS)}s window" if burst_detected else "")
        )

        # Call Member 3's Backup & Recovery alert handler to lock backups & optionally auto-recover
        system_actor = ActorContext(
            actor_id=actor.actor_id if actor.is_admin() or actor.is_system() else "ransomware_monitor",
            role="system_scheduler",
            two_factor_verified=True,
        )
        backup_response = self.backup.handle_ransomware_alert(
            system_actor,
            student_id=student_id,
            affected_file_ids=affected_ids,
            alert_id=alert_id,
            reason=reason,
            auto_recover=auto_recover,
            correlation_id=corr_id,
        )

        recovered_count = len(backup_response.get("restorations", []))
        alert_status = "RESOLVED" if auto_recover and recovered_count == len(affected_ids) else "CONTAINED"

        alert = ThreatAlertRecord(
            alert_id=alert_id,
            correlation_id=corr_id,
            student_id=student_id,
            rule_id=rule_id,
            severity="HIGH",
            title="Suspicious File Modification Detected" if not burst_detected else "Rapid Burst Ransomware Activity Detected",
            summary=reason,
            affected_file_ids=affected_ids,
            metrics={
                "files_scanned": len(files),
                "affected_count": len(affected_ids),
                "burst_count": len(recent_burst_ids),
                "findings": findings,
                "auto_recovered_count": recovered_count,
            },
            status=alert_status,
            auto_recovered=(alert_status == "RESOLVED"),
        )
        self.store.add_threat_alert(alert)

        self.backup.logger.log_event(
            event_type="THREAT_ALERT_GENERATED",
            outcome=alert_status,
            correlation_id=corr_id,
            actor_id=actor.actor_id,
            student_id=student_id,
            details={
                "alert_id": alert_id,
                "rule_id": rule_id,
                "affected_count": len(affected_ids),
                "auto_recovered": alert.auto_recovered,
            },
        )
        return {
            "correlation_id": corr_id,
            "student_id": student_id,
            "status": alert_status,
            "files_scanned": len(files),
            "alert": alert.to_dict(),
            "findings": findings,
            "backup_response": backup_response,
        }

    def resolve_alert(
        self,
        actor: ActorContext,
        *,
        alert_id: str,
        recover_files: bool = True,
        correlation_id: str | None = None,
    ) -> dict[str, Any]:
        """Resolve an active ThreatAlert by recovering affected files via Member 3."""
        corr_id = correlation_id or new_id("corr")
        alert = self.store.get_threat_alert(alert_id)
        if not alert:
            raise ResourceNotFoundError("Threat alert not found.", correlation_id=corr_id)

        self.backup._authorize_student_scope(  # noqa: SLF001
            actor,
            alert.student_id,
            action="resolve_threat_alert",
            correlation_id=corr_id,
            require_2fa=recover_files,
        )

        restorations: list[dict[str, Any]] = []
        if recover_files:
            for fid in alert.affected_file_ids:
                rec = self.backup.recover_version(
                    actor,
                    file_id=fid,
                    version_id="latest_verified",
                    quarantine_corrupted=True,
                    trigger_source="threat_alert_recovery",
                    clear_threat_lock=True,
                    correlation_id=corr_id,
                )
                restorations.append(rec.to_dict())
        else:
            for fid in alert.affected_file_ids:
                self.backup.release_threat_lock(actor, file_id=fid, correlation_id=corr_id)

        updated = self.store.update_threat_alert_status(
            alert_id, status="RESOLVED", auto_recovered=recover_files
        )
        return {
            "correlation_id": corr_id,
            "alert": updated.to_dict() if updated else alert.to_dict(),
            "restorations": restorations,
        }

    def list_alerts(self, actor: ActorContext, *, student_id: str) -> list[dict[str, Any]]:
        corr_id = new_id("corr")
        try:
            self.backup._authorize_student_scope(  # noqa: SLF001
                actor, student_id, action="list_threat_alerts", correlation_id=corr_id
            )
        except AccessDeniedError:
            raise
        return [a.to_dict() for a in self.store.list_threat_alerts(student_id)]
