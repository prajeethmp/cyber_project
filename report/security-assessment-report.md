# Security Assessment Report — Student Vault (Project 04: Ransomware Rescue)

**Team:** Members 1–5 (Backend, Frontend, Backup & Recovery, DB/Security/Testing, Ransomware Module)  
**Reference Standard:** MindMatrix Project 04 (*Ransomware Rescue — Recover the Student Vault*) & *Infrastructure Setup Guide*

---

## 1. Executive Summary
The **Student Vault** prototype demonstrates end-to-end protection and verified recovery of synthetic student documents against simulated ransomware modification. Using `scrypt` password hashing, RFC 6238 TOTP 2FA, deny-by-default ownership checks, AES-256-GCM envelope encryption, SHA-256 integrity verification, behavioral threat locking, and atomic quarantined recovery, all 8 required verification checks (**T01–T08**) and the full automated `pytest` suite pass in the local sandbox environment.  
**Release Recommendation:** **Release for local/lab sandbox demonstration with documented conditions** (cloud/Floci adapters remain fail-closed until verified against an assigned live lab endpoint).

---

## 2. System Overview & Trust Boundaries
- **Data Flow:** `Synthetic input/event → Validate → Apply security control → Store/process safely → Verify outcome → Record evidence`
- **Core Components:**
  - **Member 2 Frontend (`src/frontend/`):** Minimal Apple-style SPA serving Login/Register/2FA, Dashboard, My Files, Backup History, Threat Monitoring, Recovery Center, and Profile & Settings.
  - **Member 1 Flask Backend (`src/backend/app.py`):** Session/2FA authentication bridge, security headers, safe error handlers, and API routing.
  - **Member 3 Backup & Recovery (`src/backup_recovery/`):** Automatic multi-version encrypted vault (`SVBK1`), SHA-256 verification, `SandboxGuard`, integrity-gated recovery, and restoration history.
  - **Member 4 Security & DB (`src/security_db/`):** Parameterized SQLite persistence, `scrypt` password hashing, TOTP 2FA, RBAC/ownership checks, brute-force lockout, and input sanitization.
  - **Member 5 Ransomware Module (`src/ransomware_module/`):** Sandbox-confined non-destructive simulations (`benign_tamper`, `high_entropy_sim`, `mass_burst_sim`), Shannon entropy + velocity monitoring, and threat alert locking.

---

## 3. Findings Register (Baseline → Remediation → Retest)

| ID | Description | Severity | Evidence (Before) | Impact | Remediation | Retest Result |
|---|---|---|---|---|---|---|
| **F01** | No pre-incident SHA-256 hash recorded for student documents. | **High** | `evidence/baseline-unprotected-run.json` | File modification goes undetected. | Streaming SHA-256 recorded on upload & every edit in `backup_versions`. | **Closed (T01, T02 Pass)** |
| **F02** | No isolated encrypted multi-version backup or recovery mechanism. | **High** | `evidence/baseline-unprotected-run.json` | Simulated ransomware causes permanent data loss. | AES-256-GCM envelope encryption (`SVBK1`), Threat Lock anti-poisoning, integrity-gated atomic restore + quarantine copy. | **Closed (T03 Pass)** |
| **F03** | Risk of unauthenticated or cross-student access & path traversal. | **High** | Baseline design review | Unauthorized users could read/overwrite other students' files or escape sandbox. | Deny-by-default `ActorContext`, 2FA step-up gate, `SandboxGuard` path confinement, brute-force lockout. | **Closed (T04 + Security Tests Pass)** |
| **F04** | Missing structured audit trail or potential leakage in unexpected errors/logs. | **Medium** | `evidence/baseline-unprotected-run.json` | Slow investigation or exposure of secrets/tracebacks. | `SecurityEventLogger` with `correlation_id` & active secret redaction + safe HTTP 500 `INTERNAL_ERROR`. | **Closed (T05, T06, T07 Pass)** |

---

## 4. Controls Implemented
- **Cryptographic Confidentiality & Integrity:** Per-backup random 256-bit DEK wrapped by `LocalEnvKeyProvider` (KEK from `STUDENT_VAULT_KEK_B64` or ephemeral session key); canonical header bound as AES-256-GCM AAD.
- **Authentication & Access Control:** `scrypt` password hashing, 5-attempt login lockout, mandatory RFC 6238 6-digit TOTP 2FA before accessing protected APIs, and strict owner-scoped authorization.
- **Ransomware Resilience:** Member 5 anomaly detection triggers Member 3's `threat_locked` flag so tampered live files cannot overwrite clean backup versions; tampered live copies are preserved in `quarantine/` during restoration.
- **Logging & Input Validation:** Rejects `<script>`/HTML brackets and disallowed extensions, uses 100% parameterized SQLite queries, and redacts keys/passwords/tokens/payloads from JSONL logs.

---

## 5. Test Results Summary (`T01`–`T08`)

| Test ID | Verification Check | Result | Evidence File |
|---|---|---|---|
| **T01** | Original SHA-256 hash recorded before modification | **PASS** | `evidence/T01-original-hash-recorded.json` |
| **T02** | Benign modification causes integrity comparison to fail | **PASS** | `evidence/T02-integrity-mismatch-detected.json` |
| **T03** | Recovered file matches known-good SHA-256 + quarantine preserved | **PASS** | `evidence/T03-recovery-hash-verified.json` |
| **T04** | Only designated test data changed; sibling untouched; `../` blocked | **PASS** | `evidence/T04-sandbox-isolation-verified.json` |
| **T05** | Structured logs document detection & recovery without secrets | **PASS** | `evidence/T05-security-logs.jsonl` |
| **T06** | Controlled unexpected error returns safe HTTP 500 + correlation ID | **PASS** | `evidence/T06-controlled-error-safe-response.json` |
| **T07** | Source, tests, docs, report, and evidence clean of sensitive data | **PASS** | `evidence/T07-sensitive-data-scan.json` |
| **T08** | Complete test suite reproducible and limitations documented | **PASS** | `evidence/T08-test-matrix-summary.json` |

---

## 6. Limitations & Environment Caveat
- **Verified Adapters:** `LocalVaultStorageAdapter`, `LocalEnvKeyProvider`, `SQLiteMetadataStore`, `SecurityEventLogger`, Flask local backend (`127.0.0.1`), and browser SPA.
- **Unverified Cloud Adapters:** `FlociS3StorageAdapter` and `CloudKMSKeyProvider` fail closed until connected to and smoke-tested against a live Floci / GCP Cloud Storage / Cloud KMS endpoint.
- **Single-Host Scope:** Local vault isolation relies on application-level `SandboxGuard`; production deployments must add OS-level user separation or remote immutable cloud buckets with IAM separation.

---

## 7. Conclusion
The integrated Student Vault system satisfies Project 04's core defensive requirements and demonstrates safe baseline failure, controlled remediation, repeatable testing, and honest reporting of cloud vs. local verification boundaries. **Recommended action:** Proceed with **lab sandbox demonstration**.
