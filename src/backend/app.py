"""Member 1: Main Flask application integrating all 5 team modules.

Connects:
- Member 2 (Frontend): Apple-inspired SPA templates & static assets.
- Member 3 (Backup & Recovery): `/api/backup/*` blueprint + AES-256-GCM encrypted vault.
- Member 4 (DB & Security): `StudentStore`, `scrypt` password hashing, TOTP 2FA, RBAC, input validation.
- Member 5 (Ransomware Module): `/api/threats/*` simulation, anomaly scanning, and threat-lock hooks.
"""

from __future__ import annotations

import os
import secrets
import sqlite3
import time
from pathlib import Path
from typing import Any

from flask import Flask, Response, g, jsonify, render_template, request, session

from backup_recovery.api_adapter import create_backup_blueprint
from backup_recovery.config import VaultConfig
from backup_recovery.exceptions import BackupRecoveryError
from backup_recovery.key_management import KeyProvider, LocalEnvKeyProvider
from backup_recovery.models import ActorContext
from backup_recovery.service import BackupRecoveryService, new_id
from ransomware_module.detector import RansomwareModule
from security_db.auth_security import (
    AuthSecurityError,
    build_otpauth_uri,
    generate_totp_qr_data_uri,
    generate_totp_secret,
    hash_password,
    sanitize_plain_text,
    validate_display_name,
    validate_email,
    validate_password_strength,
    validate_student_id,
    verify_password,
    verify_totp,
)
from security_db.student_store import StudentRecord, StudentStore

FRONTEND_DIR = Path(__file__).resolve().parent.parent / "frontend"
MAX_FAILED_LOGINS = 5
LOCKOUT_SECONDS = 60.0


def create_app(
    config: VaultConfig | None = None,
    *,
    key_provider: KeyProvider | None = None,
    secret_key: str | None = None,
    require_2fa_for_recovery: bool = True,
) -> Flask:
    """Create and wire the full integrated Student Vault Flask application."""
    cfg = config or VaultConfig.from_env("./runtime_vault")
    cfg.ensure_directories()

    # Use explicit provider, env KEK if set, or fail-safe local ephemeral key for localhost dev
    if key_provider is not None:
        active_key_provider = key_provider
    elif os.environ.get("STUDENT_VAULT_KEK_B64", "").strip():
        active_key_provider = LocalEnvKeyProvider.from_env()
    else:
        active_key_provider = LocalEnvKeyProvider.ephemeral(key_id="local-session-kek-v1")

    student_store = StudentStore(cfg.metadata_db_path)
    backup_service = BackupRecoveryService(
        cfg,
        key_provider=active_key_provider,
        require_2fa_for_recovery=require_2fa_for_recovery,
    )
    ransomware_module = RansomwareModule(backup_service, student_store)
    backup_service.change_validator = ransomware_module.is_authorized_change

    app = Flask(
        __name__,
        template_folder=str(FRONTEND_DIR / "templates"),
        static_folder=str(FRONTEND_DIR / "static"),
        static_url_path="/static",
    )

    flask_secret = secret_key or os.environ.get("FLASK_SECRET_KEY") or secrets.token_hex(32)
    app.config.update(
        SECRET_KEY=flask_secret,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        MAX_CONTENT_LENGTH=cfg.max_file_size_bytes + 1024 * 64,
    )

    app.extensions["vault_config"] = cfg
    app.extensions["student_store"] = student_store
    app.extensions["backup_service"] = backup_service
    app.extensions["ransomware_module"] = ransomware_module

    def close_resources() -> None:
        student_store.close()
        backup_service.close()

    app.close_resources = close_resources  # type: ignore[attr-defined]

    def _corr_id() -> str:
        if not getattr(g, "correlation_id", None):
            g.correlation_id = request.headers.get("X-Correlation-ID") or new_id("corr")
        return str(g.correlation_id)

    def get_current_actor() -> ActorContext:
        uid = session.get("user_id")
        role = session.get("role")
        two_fa = bool(session.get("two_factor_verified", False))
        # Fail closed until 2FA verification completes when pending_2fa_user_id is active
        if not uid or not role or session.get("pending_2fa_user_id"):
            return ActorContext(actor_id="", role="", two_factor_verified=False)
        return ActorContext(actor_id=str(uid), role=str(role), two_factor_verified=two_fa)

    def _ok(data: Any, status: int = 200) -> tuple[Any, int]:
        return jsonify({"ok": True, "correlation_id": _corr_id(), "data": data}), status

    def _err(code: str, message: str, status: int) -> tuple[Any, int]:
        return (
            jsonify(
                {
                    "ok": False,
                    "correlation_id": _corr_id(),
                    "error": {"code": code, "message": message},
                }
            ),
            status,
        )

    @app.before_request
    def _attach_correlation() -> None:
        g.correlation_id = request.headers.get("X-Correlation-ID") or new_id("corr")

    @app.after_request
    def _security_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "same-origin"
        if request.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    # Mount Member 3's Backup & Recovery Blueprint
    app.register_blueprint(create_backup_blueprint(backup_service, get_current_actor))

    # ------------------------------------------------------------------
    # Frontend SPA Entry (Member 2)
    # ------------------------------------------------------------------
    @app.get("/")
    def index_page():
        return render_template("index.html")

    @app.get("/favicon.ico")
    def favicon():
        svg = (
            '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">'
            '<rect width="64" height="64" rx="16" fill="#0071e3"/>'
            '<path d="M32 13L17 19.5V31c0 10.6 6.4 18.4 15 21 8.6-2.6 15-10.4 15-21V19.5L32 13z" '
            'fill="none" stroke="#ffffff" stroke-width="4" stroke-linejoin="round"/>'
            '<rect x="26" y="29" width="12" height="10" rx="2.5" fill="#ffffff"/>'
            '<path d="M28.5 29v-3a3.5 3.5 0 0 1 7 0v3" fill="none" stroke="#ffffff" stroke-width="2.5"/>'
            "</svg>"
        )
        return Response(svg, mimetype="image/svg+xml")

    # ------------------------------------------------------------------
    # Auth, Registration & 2FA Routes (Member 1 + Member 4)
    # ------------------------------------------------------------------
    @app.post("/api/auth/register")
    def register_route():
        payload = request.get_json(silent=True) or {}
        corr = _corr_id()
        try:
            student_id = validate_student_id(str(payload.get("student_id", "")))
            email = validate_email(str(payload.get("email", "")))
            full_name = validate_display_name(str(payload.get("full_name", "")), "full_name")
            department = sanitize_plain_text(str(payload.get("department", "Cybersecurity")), max_len=64)
            password = str(payload.get("password", ""))
            validate_password_strength(password)
        except AuthSecurityError as exc:
            backup_service.logger.log_event(
                event_type="REGISTRATION_REJECTED",
                outcome="REJECTED",
                correlation_id=corr,
                student_id=str(payload.get("student_id", ""))[:32] or None,
                details={"reason": exc.code},
            )
            return _err(exc.code, exc.message, exc.status)

        if student_store.get_student_by_id(student_id) or student_store.get_student_by_email(email):
            return _err("ACCOUNT_EXISTS", "A student account with this ID or email already exists.", 409)

        totp_secret = generate_totp_secret()
        pw_hash = hash_password(password)
        two_fa_enabled = bool(payload.get("two_factor_enabled", True))
        student = StudentRecord(
            student_id=student_id,
            email=email,
            full_name=full_name,
            department=department,
            role="student",
            password_hash=pw_hash,
            totp_secret=totp_secret,
            two_factor_enabled=two_fa_enabled,
        )
        try:
            student_store.create_student(student)
        except sqlite3.IntegrityError:
            return _err("ACCOUNT_EXISTS", "A student account with this ID or email already exists.", 409)

        session.clear()
        if two_fa_enabled:
            session["pending_2fa_user_id"] = student.student_id
            session["pending_2fa_role"] = student.role
            session["two_factor_verified"] = False
        else:
            session["user_id"] = student.student_id
            session["role"] = student.role
            session["two_factor_verified"] = False

        otpauth_uri = build_otpauth_uri(student.student_id, student.email, totp_secret)
        qr_data_uri = generate_totp_qr_data_uri(otpauth_uri)

        backup_service.logger.log_event(
            event_type="STUDENT_REGISTERED",
            outcome="PENDING_2FA" if two_fa_enabled else "SUCCESS",
            correlation_id=corr,
            actor_id=student.student_id,
            student_id=student.student_id,
            details={"department": department, "two_factor_enabled": two_fa_enabled},
        )
        return _ok(
            {
                "student": student.to_public_dict(),
                "requires_2fa": two_fa_enabled,
                "two_factor_verified": False,
                "totp_setup": {
                    "secret_b32": totp_secret,
                    "otpauth_uri": otpauth_uri,
                    "qr_data_uri": qr_data_uri,
                },
            },
            status=201,
        )

    @app.post("/api/auth/login")
    def login_route():
        payload = request.get_json(silent=True) or {}
        corr = _corr_id()
        identifier = str(payload.get("identifier") or payload.get("email") or payload.get("student_id") or "").strip()
        password = str(payload.get("password") or "")
        if not identifier or not password:
            return _err("VALIDATION_ERROR", "Identifier and password are required.", 400)

        student = (
            student_store.get_student_by_email(identifier)
            if "@" in identifier
            else student_store.get_student_by_id(identifier)
        )
        if not student:
            backup_service.logger.log_event(
                event_type="LOGIN_FAILED",
                outcome="DENIED",
                correlation_id=corr,
                details={"reason": "unknown_account"},
            )
            return _err("INVALID_CREDENTIALS", "Invalid credentials.", 401)

        now = time.time()
        if student.locked_until_epoch > now:
            remaining = int(student.locked_until_epoch - now) + 1
            backup_service.logger.log_event(
                event_type="LOGIN_LOCKED",
                outcome="BLOCKED",
                correlation_id=corr,
                actor_id=student.student_id,
                student_id=student.student_id,
                details={"remaining_seconds": remaining},
            )
            return _err(
                "ACCOUNT_LOCKED",
                f"Too many failed login attempts. Try again in {remaining}s.",
                429,
            )

        if not verify_password(password, student.password_hash):
            attempts = student.failed_login_attempts + 1
            locked_until = now + LOCKOUT_SECONDS if attempts >= MAX_FAILED_LOGINS else 0.0
            student_store.update_login_attempts(
                student.student_id,
                failed_attempts=0 if locked_until else attempts,
                locked_until_epoch=locked_until,
            )
            backup_service.logger.log_event(
                event_type="LOGIN_FAILED",
                outcome="DENIED",
                correlation_id=corr,
                actor_id=student.student_id,
                student_id=student.student_id,
                details={"attempt": attempts, "locked": locked_until > 0},
            )
            return _err("INVALID_CREDENTIALS", "Invalid credentials.", 401)

        student_store.update_login_attempts(student.student_id, failed_attempts=0, locked_until_epoch=0.0)
        session.clear()

        if student.two_factor_enabled:
            session["pending_2fa_user_id"] = student.student_id
            session["pending_2fa_role"] = student.role
            session["two_factor_verified"] = False
            backup_service.logger.log_event(
                event_type="LOGIN_PASSWORD_VERIFIED",
                outcome="PENDING_2FA",
                correlation_id=corr,
                actor_id=student.student_id,
                student_id=student.student_id,
            )
            return _ok(
                {
                    "student": student.to_public_dict(),
                    "requires_2fa": True,
                    "two_factor_verified": False,
                }
            )

        session["user_id"] = student.student_id
        session["role"] = student.role
        session["two_factor_verified"] = True
        backup_service.logger.log_event(
            event_type="LOGIN_SUCCESS",
            outcome="SUCCESS",
            correlation_id=corr,
            actor_id=student.student_id,
            student_id=student.student_id,
        )
        return _ok(
            {
                "student": student.to_public_dict(),
                "requires_2fa": False,
                "two_factor_verified": True,
            }
        )

    @app.post("/api/auth/verify-2fa")
    def verify_2fa_route():
        payload = request.get_json(silent=True) or {}
        corr = _corr_id()
        uid = session.get("pending_2fa_user_id") or session.get("user_id")
        if not uid:
            return _err("UNAUTHENTICATED", "Log in before verifying 2FA.", 401)

        student = student_store.get_student_by_id(str(uid))
        if not student:
            return _err("UNAUTHENTICATED", "Session account not found.", 401)

        code = str(payload.get("code") or "")
        if not verify_totp(student.totp_secret, code):
            backup_service.logger.log_event(
                event_type="TWO_FACTOR_FAILED",
                outcome="DENIED",
                correlation_id=corr,
                actor_id=student.student_id,
                student_id=student.student_id,
            )
            return _err("INVALID_2FA_CODE", "Invalid or expired 6-digit verification code.", 401)

        session.pop("pending_2fa_user_id", None)
        session.pop("pending_2fa_role", None)
        session["user_id"] = student.student_id
        session["role"] = student.role
        session["two_factor_verified"] = True

        backup_service.logger.log_event(
            event_type="TWO_FACTOR_VERIFIED",
            outcome="SUCCESS",
            correlation_id=corr,
            actor_id=student.student_id,
            student_id=student.student_id,
        )
        return _ok(
            {
                "student": student.to_public_dict(),
                "two_factor_verified": True,
            }
        )

    @app.post("/api/auth/logout")
    def logout_route():
        uid = session.get("user_id")
        corr = _corr_id()
        session.clear()
        if uid:
            backup_service.logger.log_event(
                event_type="LOGOUT",
                outcome="SUCCESS",
                correlation_id=corr,
                actor_id=str(uid),
                student_id=str(uid),
            )
        return _ok({"logged_out": True})

    @app.get("/api/auth/me")
    def me_route():
        uid = session.get("user_id")
        pending_uid = session.get("pending_2fa_user_id")
        if not uid and pending_uid:
            pending_student = student_store.get_student_by_id(str(pending_uid))
            if not pending_student:
                session.clear()
                return _err("UNAUTHENTICATED", "Account no longer exists.", 401)
            return _ok(
                {
                    "authenticated": False,
                    "requires_2fa": True,
                    "two_factor_verified": False,
                    "student": pending_student.to_public_dict(),
                }
            )
        if not uid:
            return _ok(
                {
                    "authenticated": False,
                    "requires_2fa": False,
                    "two_factor_verified": False,
                    "student": None,
                }
            )
        student = student_store.get_student_by_id(str(uid))
        if not student:
            session.clear()
            return _err("UNAUTHENTICATED", "Account no longer exists.", 401)
        return _ok(
            {
                "authenticated": True,
                "student": student.to_public_dict(),
                "two_factor_verified": bool(session.get("two_factor_verified", False)),
                "requires_2fa": False,
            }
        )

    @app.put("/api/auth/settings")
    def update_settings_route():
        uid = session.get("user_id")
        if not uid:
            return _err("UNAUTHENTICATED", "Sign in required.", 401)
        if not session.get("two_factor_verified", False):
            return _err("TWO_FACTOR_REQUIRED", "Complete 2FA verification before changing security settings.", 403)

        payload = request.get_json(silent=True) or {}
        try:
            full_name = (
                validate_display_name(str(payload["full_name"]), "full_name")
                if "full_name" in payload
                else None
            )
            department = (
                sanitize_plain_text(str(payload["department"]), max_len=64)
                if "department" in payload
                else None
            )
        except AuthSecurityError as exc:
            return _err(exc.code, exc.message, exc.status)

        updated = student_store.update_preferences(
            str(uid),
            full_name=full_name,
            department=department,
            auto_backup_on_upload=payload.get("auto_backup_on_upload"),
            auto_backup_on_edit=payload.get("auto_backup_on_edit"),
            auto_recover_on_threat=payload.get("auto_recover_on_threat"),
            two_factor_enabled=payload.get("two_factor_enabled"),
        )
        if not updated:
            return _err("NOT_FOUND", "Student not found.", 404)
        backup_service.logger.log_event(
            event_type="SETTINGS_UPDATED",
            outcome="SUCCESS",
            correlation_id=_corr_id(),
            actor_id=updated.student_id,
            student_id=updated.student_id,
        )
        return _ok({"student": updated.to_public_dict()})

    @app.get("/api/auth/2fa/qr")
    def get_2fa_qr_route():
        uid = session.get("user_id")
        if not uid:
            return _err("UNAUTHENTICATED", "Sign in required.", 401)
        if not session.get("two_factor_verified", False):
            return _err("TWO_FACTOR_REQUIRED", "Complete 2FA verification first.", 403)
        student = student_store.get_student_by_id(str(uid))
        if not student:
            return _err("NOT_FOUND", "Student not found.", 404)
        otpauth_uri = build_otpauth_uri(student.student_id, student.email, student.totp_secret)
        return _ok(
            {
                "qr_data_uri": generate_totp_qr_data_uri(otpauth_uri),
                "otpauth_uri": otpauth_uri,
                "secret_b32": student.totp_secret,
            }
        )

    @app.post("/api/auth/2fa/rotate")
    def rotate_2fa_qr_route():
        uid = session.get("user_id")
        if not uid:
            return _err("UNAUTHENTICATED", "Sign in required.", 401)
        if not session.get("two_factor_verified", False):
            return _err("TWO_FACTOR_REQUIRED", "Complete 2FA verification before rotating 2FA secret.", 403)
        new_secret = generate_totp_secret()
        updated = student_store.update_totp_secret(str(uid), new_secret)
        if not updated:
            return _err("NOT_FOUND", "Student not found.", 404)
        otpauth_uri = build_otpauth_uri(updated.student_id, updated.email, new_secret)
        backup_service.logger.log_event(
            event_type="TWO_FACTOR_ROTATED",
            outcome="SUCCESS",
            correlation_id=_corr_id(),
            actor_id=updated.student_id,
            student_id=updated.student_id,
        )
        return _ok(
            {
                "student": updated.to_public_dict(),
                "qr_data_uri": generate_totp_qr_data_uri(otpauth_uri),
                "otpauth_uri": otpauth_uri,
                "secret_b32": new_secret,
            }
        )

    # ------------------------------------------------------------------
    # Safe File Preview Route for Member 2 UI (Sandbox + Owner Confined)
    # ------------------------------------------------------------------
    @app.get("/api/files/<file_id>/preview")
    def preview_file_route(file_id: str):
        actor = get_current_actor()
        corr = _corr_id()
        try:
            tracked = backup_service.metadata.get_tracked_file(file_id)
            if not tracked:
                return _err("NOT_FOUND", "File not found.", 404)
            backup_service._authorize_student_scope(  # noqa: SLF001
                actor, tracked.student_id, action="preview_file", correlation_id=corr, file_id=file_id
            )
            sandbox_path = backup_service.guard.resolve_sandbox_path(tracked.student_id, tracked.relative_path)
            if not sandbox_path.is_file():
                return _err("NOT_FOUND", "Live file missing in sandbox.", 404)
            raw = sandbox_path.read_bytes()[:16384]
            try:
                text = raw.decode("utf-8")
                is_text = True
            except UnicodeDecodeError:
                text = "[Binary file preview omitted]"
                is_text = False
            return _ok(
                {
                    "file_id": tracked.file_id,
                    "filename": tracked.filename,
                    "is_text": is_text,
                    "preview_text": text,
                }
            )
        except BackupRecoveryError as exc:
            return _err(exc.error_code, exc.safe_message, exc.http_status)

    # ------------------------------------------------------------------
    # Ransomware Simulation & Threat Monitoring Routes (Member 5)
    # ------------------------------------------------------------------
    @app.get("/api/threats/alerts")
    def list_threat_alerts_route():
        actor = get_current_actor()
        if not actor.actor_id:
            return _err("UNAUTHENTICATED", "Sign in required.", 401)
        student_id = request.args.get("student_id", actor.actor_id)
        try:
            alerts = ransomware_module.list_alerts(actor, student_id=student_id)
            return _ok({"alerts": alerts})
        except BackupRecoveryError as exc:
            return _err(exc.error_code, exc.safe_message, exc.http_status)

    @app.post("/api/threats/scan")
    def scan_threats_route():
        actor = get_current_actor()
        if not actor.actor_id:
            return _err("UNAUTHENTICATED", "Sign in required.", 401)
        payload = request.get_json(silent=True) or {}
        student_id = str(payload.get("student_id") or actor.actor_id)
        student = student_store.get_student_by_id(student_id)
        auto_recover = bool(
            payload.get("auto_recover", student.auto_recover_on_threat if student else False)
        )
        try:
            res = ransomware_module.scan_and_respond(
                actor,
                student_id=student_id,
                auto_recover=auto_recover,
                correlation_id=_corr_id(),
            )
            return _ok(res)
        except BackupRecoveryError as exc:
            return _err(exc.error_code, exc.safe_message, exc.http_status)

    @app.post("/api/threats/simulate")
    def simulate_ransomware_route():
        actor = get_current_actor()
        if not actor.actor_id:
            return _err("UNAUTHENTICATED", "Sign in required.", 401)
        payload = request.get_json(silent=True) or {}
        student_id = str(payload.get("student_id") or actor.actor_id)
        mode = str(payload.get("mode") or "benign_tamper")
        file_ids = payload.get("file_ids")
        student = student_store.get_student_by_id(student_id)
        auto_recover = bool(
            payload.get("auto_recover", student.auto_recover_on_threat if student else False)
        )
        try:
            res = ransomware_module.run_safe_simulation(
                actor,
                student_id=student_id,
                mode=mode,
                file_ids=[str(f) for f in file_ids] if isinstance(file_ids, list) else None,
                auto_recover=auto_recover,
                correlation_id=_corr_id(),
            )
            return _ok(res)
        except BackupRecoveryError as exc:
            return _err(exc.error_code, exc.safe_message, exc.http_status)

    @app.post("/api/threats/alerts/<alert_id>/resolve")
    def resolve_alert_route(alert_id: str):
        actor = get_current_actor()
        if not actor.actor_id:
            return _err("UNAUTHENTICATED", "Sign in required.", 401)
        payload = request.get_json(silent=True) or {}
        recover_files = bool(payload.get("recover_files", True))
        try:
            res = ransomware_module.resolve_alert(
                actor,
                alert_id=alert_id,
                recover_files=recover_files,
                correlation_id=_corr_id(),
            )
            return _ok(res)
        except BackupRecoveryError as exc:
            return _err(exc.error_code, exc.safe_message, exc.http_status)

    # ------------------------------------------------------------------
    # Controlled Safe Error Handlers (Project 04 T06)
    # ------------------------------------------------------------------
    @app.errorhandler(404)
    def handle_404(exc):
        del exc
        if request.path.startswith("/api/"):
            return _err("NOT_FOUND", "Requested API endpoint was not found.", 404)
        return render_template("index.html"), 404

    @app.errorhandler(500)
    def handle_500(exc):
        corr = _corr_id()
        backup_service.logger.log_event(
            event_type="UNEXPECTED_ERROR",
            outcome="ERROR",
            correlation_id=corr,
            actor_id=session.get("user_id") or "anonymous",
            details={"exception_class": type(exc).__name__, "path": request.path},
        )
        return _err(
            "INTERNAL_ERROR",
            "An unexpected internal error occurred. Reference correlation_id for support.",
            500,
        )

    return app
