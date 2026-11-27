# Lab Execution, Floci Verification & Final Demo Guide

Follow this step-by-step guide inside your workspace (`d:\cyber_complete_project`) for setup verification, automated testing, live demonstrations, and optional Floci integration.

---

## Phase 1 — Infrastructure & Dependency Check

1. **Install dependencies and verify environment:**
   ```powershell
   python -m pip install -r requirements.txt
   python scripts/setup_check.py
   ```
   Confirm `evidence/setup-check.txt` reports `Pass` for Python 3.11+, `Flask`, `cryptography`, `qrcode`, `pytest`, workspace folders, and `evidence/`.
2. **Keep secrets and runtime state untracked:** `.gitignore` excludes `runtime_vault/`, `.pytest_cache/`, `.env`, and local keys.

---

## Phase 2 — Run Full Automated Verification

Execute all checks in one command:
```powershell
python run.py --verify
```
Confirm:
- Full `pytest -v` test suite passes (all Member 1–5 + Project 04 T01–T08 + QR/Kill-Chain tests),
- `evidence/T08-test-matrix-summary.json` reports all checks passing,
- `evidence/T07-sensitive-data-scan.json` reports `"findings_count": 0`.

---

## Phase 3 — Launch the Live Web Portal

Start Student Vault locally (`http://127.0.0.1:5000`, auto-opens browser):
```powershell
python run.py --open
```
*(Optional persistent key mode: set `$env:STUDENT_VAULT_KEK_B64` and `$env:FLASK_SECRET_KEY` beforehand to keep backups decryptable across server restarts.)*

---

## Phase 4 — Optional Floci Emulator Check (Environment Caveat)

If your college lab runs a local Floci AWS emulator (`http://localhost:4566`):
```powershell
python scripts/floci_smoke_check.py
```
- **Honest Reporting Rule:** If Docker/Floci is offline or `boto3` is not installed, leave the application on `LocalVaultStorageAdapter` + `LocalEnvKeyProvider` and report this Environment Caveat transparently in your demo. Unverified `FlociS3StorageAdapter` and `CloudKMSKeyProvider` adapters fail closed by design.

---

## Phase 5 — Live 7–10 Minute Final Presentation Script

See [live-attack-demo-playbook.md](live-attack-demo-playbook.md) for full split-screen terminal attack steps. Recommended demo flow:

| Time | Screen / Module | What to Demonstrate Live |
|---|---|---|
| **0:00–1:30** | Architecture & Baseline Weakness | Show [evidence/baseline-unprotected-run.json](../evidence/baseline-unprotected-run.json): unprotected files fail silently (`hash_drift` undetected, unrecoverable) vs. Student Vault's 5-module defense. |
| **1:30–3:00** | Auth & Scannable QR 2FA | Open `http://127.0.0.1:5000` -> **Create Account** -> display the centered **SVG QR Code** (scan with Authenticator App or expand *Manual key & Lab Virtual Authenticator*) -> unlock with the 6-digit TOTP code. |
| **3:00–4:30** | Encrypted Versioning (`My Files` & `Backup History`) | Upload a synthetic `.txt` document -> inspect SHA-256 digest -> make an authorized edit (`v2`) -> **Pin** a snapshot in **Backup History**. |
| **4:30–7:00** | Malware Attack Reality & Prevention (`Threat Monitoring`) | Run either **Run Safe Simulation** (`High-Entropy Payload Spike`) OR run `python scripts/simulate_external_attack.py --student-id <id>` in a side terminal and click **Scan Sandbox Now**. Walk through Stages 1–5 on the Kill-Chain Replay card and highlight **Backup Poison Blocked (`THREAT_LOCK_ACTIVE`)**. |
| **7:00–8:30** | Forensic Recovery (`Recovery Center`) | Click **Quarantine & Recover Clean File** -> inspect restored text, matching SHA-256 baseline, and `quarantine/` evidence path in **Restoration History**. |
| **8:30–10:00** | Settings, QR Rotation & Evidence | Open **Profile & Settings** -> show security switches, **Rotate 2FA Secret & Refresh QR**, sanitized logs ([evidence/T05-security-logs.jsonl](../evidence/T05-security-logs.jsonl)), `T07`/`T08` results, and Environment Caveat. |
