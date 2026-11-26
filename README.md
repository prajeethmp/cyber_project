# Student Vault — Cyber Backup & Ransomware Rescue

**Reference:** MindMatrix Project 04 (*Ransomware Rescue — Recover the Student Vault*) & *Infrastructure Setup Guide*.

---

## 1. Repository Structure

```text
cyber_backup_project/
├── run.py                         # One-command launcher (`python run.py` / `python run.py --verify`)
├── pytest.ini                     # Pytest configuration
├── requirements.txt               # Flask, cryptography, pytest
├── README.md
├── docs/
│   ├── architecture-and-integration.md
│   ├── lab-execution-and-demo-guide.md
│   ├── project04-baseline-vs-remediated.md
│   └── changelog.md
├── src/
│   ├── backend/                   # Member 1: Flask server, auth/2FA routes, API bridge
│   ├── frontend/                  # Member 2: Apple-inspired SPA (Dashboard, Files, History, Threats, Recovery, Settings)
│   ├── backup_recovery/           # Member 3: Auto-backups, versioning, AES-256-GCM vault, SHA-256 checks, recovery, history
│   ├── security_db/               # Member 4: Parameterized SQLite store, scrypt hashing, TOTP 2FA, RBAC, input sanitization
│   └── ransomware_module/         # Member 5: Safe sandbox simulations, entropy/velocity monitor, threat alerts
├── scripts/
│   ├── setup_check.py             # First-run workspace verification
│   ├── run_project04_evidence.py  # Generates sanitized Baseline + T01..T08 evidence
│   ├── secret_scan.py             # T07 source/log/evidence sensitive-data scanner
│   └── floci_smoke_check.py       # Optional local Floci emulator S3/KMS check
├── tests/                         # Full-stack, security, ransomware, backup, and T01-T08 test suites
├── evidence/                      # Sanitized verification outputs
└── report/
    ├── backup-recovery-assessment-notes.md
    └── security-assessment-report.md
```

---

## 2. Quickstart (Easy Run)

1. **Install dependencies:**
   ```powershell
   pip install -r requirements.txt
   ```
2. **Start the full web application in one command:**
   ```powershell
   python run.py --open
   ```
   Opens the Apple-style **Student Vault** portal at `http://127.0.0.1:5000`.
3. **Run all tests, evidence checks, and secret scan in one command:**
   ```powershell
   python run.py --verify
   ```

*(Optional persistent KEK mode: set `$env:STUDENT_VAULT_KEK_B64` and `$env:FLASK_SECRET_KEY` in your shell before running `python run.py`. Never commit keys or `.env` files.)*

---

## 3. Environment Caveat & Guides

- **Verified locally:** `LocalVaultStorageAdapter`, `LocalEnvKeyProvider`, `SQLiteMetadataStore`, `SecurityEventLogger`, Flask backend (`127.0.0.1`), and browser SPA.
- **Unverified / Fail-Closed Adapters:** `FlociS3StorageAdapter` and `CloudKMSKeyProvider` require a running, smoke-tested Floci/cloud endpoint before enabling (`scripts/floci_smoke_check.py`).
- **Lab & Demo Instructions:** See [docs/lab-execution-and-demo-guide.md](docs/lab-execution-and-demo-guide.md) and [report/security-assessment-report.md](report/security-assessment-report.md).
