"""Member 4: Parameterized SQLite store for students, 2FA state, preferences, and threat alerts."""

from __future__ import annotations

import json
import sqlite3
import threading
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


@dataclass
class StudentRecord:
    student_id: str
    email: str
    full_name: str
    department: str
    role: str
    password_hash: str
    totp_secret: str
    two_factor_enabled: bool = True
    auto_backup_on_upload: bool = True
    auto_backup_on_edit: bool = True
    auto_recover_on_threat: bool = False
    failed_login_attempts: int = 0
    locked_until_epoch: float = 0.0
    created_at: str = field(default_factory=utc_now_iso)
    updated_at: str = field(default_factory=utc_now_iso)

    def to_public_dict(self) -> dict[str, Any]:
        """Return safe profile dictionary — NEVER includes password_hash or totp_secret."""
        return {
            "student_id": self.student_id,
            "email": self.email,
            "full_name": self.full_name,
            "department": self.department,
            "role": self.role,
            "two_factor_enabled": self.two_factor_enabled,
            "auto_backup_on_upload": self.auto_backup_on_upload,
            "auto_backup_on_edit": self.auto_backup_on_edit,
            "auto_recover_on_threat": self.auto_recover_on_threat,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }


@dataclass
class ThreatAlertRecord:
    alert_id: str
    correlation_id: str
    student_id: str
    rule_id: str
    severity: str
    title: str
    summary: str
    affected_file_ids: list[str]
    metrics: dict[str, Any]
    status: str = "OPEN"  # OPEN, CONTAINED, RESOLVED
    auto_recovered: bool = False
    created_at: str = field(default_factory=utc_now_iso)
    resolved_at: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


STUDENT_DB_SCHEMA = """
CREATE TABLE IF NOT EXISTS students (
    student_id TEXT PRIMARY KEY,
    email TEXT NOT NULL UNIQUE,
    full_name TEXT NOT NULL,
    department TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'student',
    password_hash TEXT NOT NULL,
    totp_secret TEXT NOT NULL,
    two_factor_enabled INTEGER NOT NULL DEFAULT 1,
    auto_backup_on_upload INTEGER NOT NULL DEFAULT 1,
    auto_backup_on_edit INTEGER NOT NULL DEFAULT 1,
    auto_recover_on_threat INTEGER NOT NULL DEFAULT 0,
    failed_login_attempts INTEGER NOT NULL DEFAULT 0,
    locked_until_epoch REAL NOT NULL DEFAULT 0.0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS threat_alerts (
    alert_id TEXT PRIMARY KEY,
    correlation_id TEXT NOT NULL,
    student_id TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    severity TEXT NOT NULL,
    title TEXT NOT NULL,
    summary TEXT NOT NULL,
    affected_file_ids_json TEXT NOT NULL,
    metrics_json TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'OPEN',
    auto_recovered INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    resolved_at TEXT,
    FOREIGN KEY(student_id) REFERENCES students(student_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_threat_alerts_student
    ON threat_alerts(student_id, created_at DESC);
"""


class StudentStore:
    """Thread-safe parameterized SQLite persistence for Member 4 & Member 5."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path.resolve()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA foreign_keys = ON")
            self._conn.execute("PRAGMA journal_mode = WAL")
            self._conn.executescript(STUDENT_DB_SCHEMA)
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    @staticmethod
    def _row_to_student(row: sqlite3.Row) -> StudentRecord:
        return StudentRecord(
            student_id=row["student_id"],
            email=row["email"],
            full_name=row["full_name"],
            department=row["department"],
            role=row["role"],
            password_hash=row["password_hash"],
            totp_secret=row["totp_secret"],
            two_factor_enabled=bool(row["two_factor_enabled"]),
            auto_backup_on_upload=bool(row["auto_backup_on_upload"]),
            auto_backup_on_edit=bool(row["auto_backup_on_edit"]),
            auto_recover_on_threat=bool(row["auto_recover_on_threat"]),
            failed_login_attempts=int(row["failed_login_attempts"]),
            locked_until_epoch=float(row["locked_until_epoch"]),
            created_at=row["created_at"],
            updated_at=row["updated_at"],
        )

    @staticmethod
    def _row_to_alert(row: sqlite3.Row) -> ThreatAlertRecord:
        return ThreatAlertRecord(
            alert_id=row["alert_id"],
            correlation_id=row["correlation_id"],
            student_id=row["student_id"],
            rule_id=row["rule_id"],
            severity=row["severity"],
            title=row["title"],
            summary=row["summary"],
            affected_file_ids=json.loads(row["affected_file_ids_json"]),
            metrics=json.loads(row["metrics_json"]),
            status=row["status"],
            auto_recovered=bool(row["auto_recovered"]),
            created_at=row["created_at"],
            resolved_at=row["resolved_at"],
        )

    def create_student(self, student: StudentRecord) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO students (
                    student_id, email, full_name, department, role,
                    password_hash, totp_secret, two_factor_enabled,
                    auto_backup_on_upload, auto_backup_on_edit, auto_recover_on_threat,
                    failed_login_attempts, locked_until_epoch, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    student.student_id,
                    student.email,
                    student.full_name,
                    student.department,
                    student.role,
                    student.password_hash,
                    student.totp_secret,
                    int(student.two_factor_enabled),
                    int(student.auto_backup_on_upload),
                    int(student.auto_backup_on_edit),
                    int(student.auto_recover_on_threat),
                    student.failed_login_attempts,
                    student.locked_until_epoch,
                    student.created_at,
                    student.updated_at,
                ),
            )
            self._conn.commit()

    def get_student_by_id(self, student_id: str) -> StudentRecord | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM students WHERE student_id = ?",
                (student_id,),
            ).fetchone()
            return self._row_to_student(row) if row else None

    def get_student_by_email(self, email: str) -> StudentRecord | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM students WHERE email = ?",
                (email.strip().lower(),),
            ).fetchone()
            return self._row_to_student(row) if row else None

    def update_login_attempts(
        self, student_id: str, *, failed_attempts: int, locked_until_epoch: float
    ) -> None:
        with self._lock:
            self._conn.execute(
                """
                UPDATE students
                SET failed_login_attempts = ?, locked_until_epoch = ?, updated_at = ?
                WHERE student_id = ?
                """,
                (failed_attempts, locked_until_epoch, utc_now_iso(), student_id),
            )
            self._conn.commit()

    def update_totp_secret(self, student_id: str, totp_secret: str) -> StudentRecord | None:
        with self._lock:
            self._conn.execute(
                """
                UPDATE students
                SET totp_secret = ?, two_factor_enabled = 1, updated_at = ?
                WHERE student_id = ?
                """,
                (totp_secret, utc_now_iso(), student_id),
            )
            self._conn.commit()
        return self.get_student_by_id(student_id)

    def update_preferences(
        self,
        student_id: str,
        *,
        full_name: str | None = None,
        department: str | None = None,
        auto_backup_on_upload: bool | None = None,
        auto_backup_on_edit: bool | None = None,
        auto_recover_on_threat: bool | None = None,
        two_factor_enabled: bool | None = None,
    ) -> StudentRecord | None:
        current = self.get_student_by_id(student_id)
        if not current:
            return None
        with self._lock:
            self._conn.execute(
                """
                UPDATE students
                SET full_name = ?, department = ?,
                    auto_backup_on_upload = ?, auto_backup_on_edit = ?,
                    auto_recover_on_threat = ?, two_factor_enabled = ?,
                    updated_at = ?
                WHERE student_id = ?
                """,
                (
                    full_name if full_name is not None else current.full_name,
                    department if department is not None else current.department,
                    int(auto_backup_on_upload if auto_backup_on_upload is not None else current.auto_backup_on_upload),
                    int(auto_backup_on_edit if auto_backup_on_edit is not None else current.auto_backup_on_edit),
                    int(auto_recover_on_threat if auto_recover_on_threat is not None else current.auto_recover_on_threat),
                    int(two_factor_enabled if two_factor_enabled is not None else current.two_factor_enabled),
                    utc_now_iso(),
                    student_id,
                ),
            )
            self._conn.commit()
        return self.get_student_by_id(student_id)

    def add_threat_alert(self, alert: ThreatAlertRecord) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO threat_alerts (
                    alert_id, correlation_id, student_id, rule_id, severity,
                    title, summary, affected_file_ids_json, metrics_json,
                    status, auto_recovered, created_at, resolved_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    alert.alert_id,
                    alert.correlation_id,
                    alert.student_id,
                    alert.rule_id,
                    alert.severity,
                    alert.title,
                    alert.summary,
                    json.dumps(alert.affected_file_ids),
                    json.dumps(alert.metrics),
                    alert.status,
                    int(alert.auto_recovered),
                    alert.created_at,
                    alert.resolved_at,
                ),
            )
            self._conn.commit()

    def get_threat_alert(self, alert_id: str) -> ThreatAlertRecord | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM threat_alerts WHERE alert_id = ?",
                (alert_id,),
            ).fetchone()
            return self._row_to_alert(row) if row else None

    def list_threat_alerts(self, student_id: str, *, limit: int = 50) -> list[ThreatAlertRecord]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT * FROM threat_alerts
                WHERE student_id = ?
                ORDER BY created_at DESC, rowid DESC
                LIMIT ?
                """,
                (student_id, limit),
            ).fetchall()
            return [self._row_to_alert(r) for r in rows]

    def update_threat_alert_status(
        self, alert_id: str, *, status: str, auto_recovered: bool | None = None
    ) -> ThreatAlertRecord | None:
        existing = self.get_threat_alert(alert_id)
        if not existing:
            return None
        resolved_at = utc_now_iso() if status == "RESOLVED" else existing.resolved_at
        with self._lock:
            self._conn.execute(
                """
                UPDATE threat_alerts
                SET status = ?, auto_recovered = ?, resolved_at = ?
                WHERE alert_id = ?
                """,
                (
                    status,
                    int(auto_recovered if auto_recovered is not None else existing.auto_recovered),
                    resolved_at,
                    alert_id,
                ),
            )
            self._conn.commit()
        return self.get_threat_alert(alert_id)
