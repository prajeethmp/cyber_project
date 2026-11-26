# Lab Execution, Floci Verification & Final Demo Guide

Follow this checklist step-by-step inside your **MindMatrix / BMSCE Skill Lab** environment until your team completes live execution, verification, and the 7–10 minute final demonstration.

---

## Phase 1 — Infrastructure & First-Run Gate (PDF 2 Sec. 6 & Sec. 9)

1. **Open the approved Floci Lab Workspace** in Chrome/Edge and confirm your assigned team project and authorized local/sandbox boundary.
2. **Verify dependencies & workspace folders** in your terminal inside `d:\cyber_backup_project`:
   ```powershell
   python scripts/setup_check.py
   ```
   Confirm `evidence/setup-check.txt` shows `Pass` for OS, Python, Git, Flask, `cryptography`, `pytest`, workspace folders, and `evidence/`.
3. **Never commit secrets or real student data:** Keep `.env`, `.local_keys/`, and `runtime_vault/` untracked (`.gitignore` already excludes them).

---

## Phase 2 — Run Automated Verification & Evidence Collection (PDF 1 Tasks B–E)

Run all checks with a single command inside `d:\cyber_backup_project`:
```powershell
python run.py --verify
```
Confirm `evidence/T08-test-matrix-summary.json` shows `T01`–`T08: true` and `evidence/T07-sensitive-data-scan.json` reports `"findings_count": 0`.

---

## Phase 3 — Launch the Live Web Portal Locally (Members 1–5 Integrated)

Launch with one command (localhost-only `127.0.0.1:5000`, auto-opens browser):
```powershell
python run.py --open
```
*(Optional: set `$env:STUDENT_VAULT_KEK_B64` and `$env:FLASK_SECRET_KEY` beforehand if you want persistent encrypted backups across server restarts.)*

---

## Phase 4 — Floci Emulator Lab Setup & Smoke Verification (Environment Caveat)

Your workspace includes the **Floci** local AWS emulator under `floci/floci` (`http://localhost:4566`, Console UI at `http://localhost:4566/_floci/ui`).

1. **Start Docker Desktop** on Windows (or open your assigned college Floci lab URL).
2. **Start Floci locally (if running on your laptop):**
   ```powershell
   cd d:\cyber_backup_project\floci\floci
   docker compose up -d
   ```
3. **Run our non-destructive Floci smoke check (optional `pip install boto3` first):**
   ```powershell
   cd d:\cyber_backup_project
   $env:AWS_ENDPOINT_URL = "http://localhost:4566"
   $env:AWS_DEFAULT_REGION = "us-east-1"
   $env:AWS_ACCESS_KEY_ID = "test"
   $env:AWS_SECRET_ACCESS_KEY = "test"
   python scripts/floci_smoke_check.py
   ```
   This saves honest verification output (`reachable`, `s3_verified`, `kms_verified`) into `evidence/floci-smoke-check.json`.
4. **Honest Reporting Rule:** If Docker/Floci is unavailable or `boto3` is not installed in the lab machine, **leave the app on `LocalVaultStorageAdapter` + `LocalEnvKeyProvider`** and explicitly explain this Environment Caveat in your demo and Security Assessment Report (Project 04 Sec. 7 & Sec. 9).

---

## Phase 5 — Live 7–10 Minute Final Demonstration Script (Project 04 Sec. 10)

| Time | Presenter / Screen | Exact Actions to Show in Live Demo |
|---|---|---|
| **0:00–1:00** | Architecture & Scope | Explain protected assets (synthetic student files, encrypted multi-version vault, KEK custody) and trust boundaries. |
| **1:00–3:00** | Baseline Weakness (`evidence/baseline-unprotected-run.json`) | Show how an unprotected file changes SHA-256 silently (`53a2e690...` → `f8a93894...`) with zero detection or recovery. |
| **3:00–5:00** | Live App Controls (`http://127.0.0.1:5000`) | 1. Register synthetic account (`stu_demo_001`) + verify RFC 6238 **2FA** (using the Setup Helper or Authenticator).<br>2. Upload a synthetic `.txt` file (`v1` encrypted & pinned) and edit it (`v2`).<br>3. Open **Threat Monitoring** $\rightarrow$ run **Benign Ransom Marker** or **High-Entropy Simulation**.<br>4. Show Member 5's alert + Member 3's **Threat Lock** blocking poisoned backups.<br>5. Click **Quarantine & Recover** (or use **Recovery Center**), verify restored SHA-256 matches `v2`, and inspect **Restoration History**. |
| **5:00–6:30** | Key/Storage & Environment Caveat | Open **Profile & Settings** $\rightarrow$ point out `local_vault_adapter` vs fail-closed `FlociS3StorageAdapter` / `CloudKMSKeyProvider`, plus `STUDENT_VAULT_KEK_B64` env custody. |
| **6:30–7:30** | Redacted Logs & T06/T07 | Show `evidence/T05-security-logs.jsonl` (`correlation_id`, SHA-256 digests, zero secrets) and `evidence/T06-controlled-error-safe-response.json` + `secret_scan.py` (0 findings). |
| **7:30–9:00** | Test Matrix & Release Decision | Show `pytest -v` passing and `evidence/T08-test-matrix-summary.json`; present release recommendation from `report/security-assessment-report.md`. |

---

## Phase 6 — Mentor Checkpoints & Submission Checklist (PDF 1 Sec. 12 & 14)

- **Checkpoint 1 (Scope):** Synthetic records only (`stu_demo_001`), localhost sandbox only.
- **Checkpoint 2 (Baseline):** Baseline script reproducible by any teammate (`baseline-unprotected-run.json`).
- **Checkpoint 3 (Remediation):** Explain AES-256-GCM + AAD, Threat Lock anti-poisoning, 2FA gate, and `SandboxGuard`.
- **Checkpoint 4 (Verification):** All tests re-run after final edit (`pytest -v`, `run_project04_evidence.py`, `secret_scan.py`).
- **Checkpoint 5 (Release Review):** Limitations honestly documented in `report/security-assessment-report.md`.
