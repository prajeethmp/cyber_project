# Student Vault — Encrypted Academic Backup & Ransomware Rescue

**Reference:** MindMatrix Project 04 (*Ransomware Rescue — Recover the Student Vault*) & *Infrastructure Setup Guide*.

Student Vault is an integrated 5-member cybersecurity web platform that protects student academic files using envelope-encrypted versioned backups, blocks ransomware from poisoning clean backup history, and recovers verified clean snapshots through 2FA-gated forensic quarantine.

---

## 1. Team Module Architecture

| Member / Role | Package / Folder | Core Responsibilities |
|---|---|---|
| **Member 1 — Backend API** | `src/backend/` | Flask app factory (`create_app`), session + 2FA enforcement, blueprint routing, safe preview, security headers |
| **Member 2 — Frontend UI** | `src/frontend/` | Apple-inspired single-page portal (Overview, My Files, Backup History, Threat Monitoring, Recovery Center, Profile & Settings) |
| **Member 3 — Backup & Recovery** | `src/backup_recovery/` | `BackupRecoveryService`, envelope AES-256-GCM encryption (`DEK` wrapped by `KEK`), SHA-256 integrity checks, `SandboxGuard`, version pinning & quarantine recovery |
| **Member 4 — Security & DB** | `src/security_db/` | Parameterized SQLite store (`StudentStore`), scrypt password hashing, RFC 6238 TOTP & local SVG QR pairing, brute-force lockout |
| **Member 5 — Ransomware Module** | `src/ransomware_module/` | Safe sandbox simulations (`benign_tamper`, `high_entropy_sim`, `mass_burst_sim`), out-of-band `scan_and_respond()`, 5-stage kill-chain telemetry |

---

## 2. Repository Layout

```text
cyber_complete_project/
├── run.py                             # Unified launcher (`--open`, `--port`, `--verify`)
├── pytest.ini                         # Pytest configuration
├── requirements.txt                   # Flask, cryptography, qrcode, pytest
├── README.md
├── src/
│   ├── backend/                       # Member 1: Flask server & API integration
│   ├── frontend/                      # Member 2: HTML/CSS/JS Apple-style portal + QR 2FA + Kill-Chain UI
│   ├── backup_recovery/               # Member 3: Encrypted backup & recovery engine
│   ├── security_db/                   # Member 4: SQLite store, scrypt, TOTP & SVG QR generator
│   └── ransomware_module/             # Member 5: Entropy/burst detection, poison-block probe & kill-chain
├── scripts/
│   ├── setup_check.py                 # Validates Python, Flask, cryptography, qrcode, pytest & dirs
│   ├── run_project04_evidence.py      # Generates Baseline + Project 04 T01..T08 verification evidence
│   ├── secret_scan.py                 # T07 scanner across src/, tests/, docs/, report/, evidence/
│   ├── simulate_external_attack.py    # Safe sandbox-only terminal script for split-screen live demos
│   └── floci_smoke_check.py           # Optional non-destructive check for local Floci S3/KMS emulator
├── tests/                             # Automated pytest suite across Members 1–5 + T01..T08 + QR/Kill-Chain
├── docs/                              # Architecture, live-attack playbook, lab guide & changelog
├── report/                            # Backup & Security assessment reports
└── evidence/                          # Verification outputs & audit artifacts
```

---

## 3. How to Setup & Run

### Prerequisites
- **Python 3.11+**
- Dependencies in `requirements.txt` (`Flask`, `cryptography`, `qrcode`, `pytest`)

### Step-by-Step Commands

1. **Install dependencies:**
   ```powershell
   python -m pip install -r requirements.txt
   ```

2. **Verify everything (setup check + full pytest suite + Project 04 evidence + secret scan):**
   ```powershell
   python run.py --verify
   ```

3. **Launch the integrated web portal:**
   ```powershell
   python run.py --open
   ```
   Opens **Student Vault** in your default browser at `http://127.0.0.1:5000` (override with `--port 5050` if needed).

4. **Optional — Run the split-screen external ransomware attack demo during presentations:**
   *(After signing into Student Vault and uploading a file for e.g. `stu_demo_001`)*
   ```powershell
   python scripts/simulate_external_attack.py --student-id stu_demo_001
   ```
   Then click **Threat Monitoring -> Scan Sandbox Now** in the browser.

*(Optional persistent key mode: set `$env:STUDENT_VAULT_KEK_B64` and `$env:FLASK_SECRET_KEY` before running `python run.py`. Never commit secrets or `runtime_vault/` user data.)*

---

## 4. End-to-End Application Workflow

```text
[1. Registration & Login]
   ├── Password salted + hashed with scrypt; 5 failed logins trigger lockout (HTTP 429)
   └── Pending session stays locked (`pending_2fa_user_id`) until 2FA completes
           │
           ▼
[2. QR Code Two-Factor Authentication]
   ├── Register creates TOTP secret & renders local SVG QR (`data:image/svg+xml;base64,...`)
   ├── Scan QR in Google Authenticator / Apple Passwords (or expand Lab Virtual Authenticator)
   └── POST /api/auth/verify-2fa unlocks full session (`two_factor_verified = True`)
           │
           ▼
[3. File Upload, Sandbox Isolation & Encrypted Versioning]
   ├── Live files saved inside `runtime_vault/sandbox/<student_id>/` via SandboxGuard
   ├── Envelope encryption generates per-version 256-bit DEK wrapped by KEK (`AES-256-GCM + AAD`)
   └── SHA-256 digests stored in SQLite; versions can be inspected or Pinned in Backup History
           │
           ▼
[4. Ransomware Attack Detection & Backup-Poison Defense]
   ├── Simulation (`Run Safe Simulation`) OR `simulate_external_attack.py` alters sandbox bytes
   ├── RansomwareModule flags SHA-256 drift, entropy spike, burst velocity, or ransom notes
   ├── Files are Threat Locked -> backup creation probes FAIL (`409 THREAT_LOCK_ACTIVE`)
   └── Threat Monitoring displays the 5-Stage Kill-Chain Replay & Before/During diff
           │
           ▼
[5. Forensic Quarantine & 2FA Verified Recovery]
   ├── Recovery Center / Alert Resolution verifies active 2FA + student ownership
   ├── Corrupted live artifact moves to `runtime_vault/quarantine/<student_id>/`
   └── Verified clean snapshot is decrypted, SHA-256 verified, restored, and Threat Lock cleared
```

---

## 5. Environment Caveat & Further Guides

- **Verified Locally:** `LocalVaultStorageAdapter`, `LocalEnvKeyProvider`, `SQLiteMetadataStore`, `StudentStore`, sanitized `SecurityEventLogger`, Flask backend, and Apple-inspired SPA are verified in automated tests.
- **Unverified / Fail-Closed Cloud Path:** `FlociS3StorageAdapter` and `CloudKMSKeyProvider` fail closed unless a live, smoke-tested Floci or cloud endpoint (`python scripts/floci_smoke_check.py`) is active.
- **Documentation & Guides:**
  - [docs/live-attack-demo-playbook.md](docs/live-attack-demo-playbook.md) — Speaker walkthrough for demonstrating real-world ransomware & prevention
  - [docs/lab-execution-and-demo-guide.md](docs/lab-execution-and-demo-guide.md) — Lab execution checklist & 7–10 minute presentation script
  - [docs/architecture-and-integration.md](docs/architecture-and-integration.md) — Technical module breakdown & trust boundaries
  - [report/security-assessment-report.md](report/security-assessment-report.md) — Security findings & remediation status
