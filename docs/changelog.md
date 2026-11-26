# Project Change Log (Infrastructure Setup Guide Sec. 5)

| Date | Team Member | Change Made | Test Performed & Result |
|---|---|---|---|
| 2026-11-25 | Member 3 (Backup & Recovery) | Built core `src/backup_recovery/` package (AES-256-GCM envelope crypto, SHA-256 hashing, multi-versioning, retention, sandbox confinement, SQLite metadata store, JSONL sanitized logger, Flask blueprint & API controller) + Project 04 evidence scripts. | Executed `setup_check.py`, `pytest -v` (15 passed), `run_project04_evidence.py` (`T01`–`T08` true), and `secret_scan.py` (0 findings). |
| 2026-11-25 | Members 1, 2, 4 & 5 (Full Integration) | Built Member 4 (`src/security_db/` `scrypt` hashing, RFC 6238 TOTP 2FA, brute-force lockout, parameterized student/alert store), Member 5 (`src/ransomware_module/` safe sandbox simulations, Shannon entropy & velocity anomaly monitor), Member 1 (`src/backend/` Flask server & security headers), Member 2 (`src/frontend/` Apple-style SPA across all 7 pages), plus lab execution & demo guide and security assessment report. | Executed `setup_check.py`, full `pytest -v`, `run_project04_evidence.py`, `secret_scan.py`, and live Flask server startup check. |
