# Live Presentation Playbook: Demonstrating Real Malware Attacks & Prevention

Use these two safe live-demo modes during your team presentation so evaluators immediately understand how ransomware attacks work in reality and how Student Vault detects, contains, and recovers from them.

---

## Mode A — Split-Screen "Real Rogue Script Attack" (Recommended for Live Demo)

Run your browser side-by-side with a terminal window on screen:

1. **Enroll with QR 2FA & Protect a File (30 sec):**
   - Start Student Vault: `python run.py --open` (`http://127.0.0.1:5000`).
   - Click **Create Account** and register a synthetic student (e.g., `stu_demo_001`).
   - Show the **scannable SVG QR code** (scan live with Google Authenticator / Apple Passwords, or expand *Can't scan right now? Manual key & Lab Virtual Authenticator*) and verify your 6-digit code.
   - Go to **My Files**, upload a clean `.txt` document (`v1` encrypted with AES-256-GCM + SHA-256).

2. **Launch the Rogue Process Simulator in Terminal (30 sec):**
   ```powershell
   python scripts/simulate_external_attack.py --student-id stu_demo_001
   ```
   - Point out the terminal log: the external process scrambled the student's sandbox file(s) into high-entropy ciphertext and dropped `README_RESTORE_NOTE_DEMO.txt`.

3. **Catch the Attack & Prove Backup Poisoning Was Prevented (45 sec):**
   - Open **Threat Monitoring** and click **Scan Sandbox Now**.
   - Walk through the **Live 5-Stage Kill-Chain Replay Card**:
     - *Stages 1–2 (Attack Reality):* Live file scrambled (`Entropy` jumped from ~4.3 to >7.5 bits/byte; inspect side-by-side **Before vs. During Attack** boxes).
     - *Stage 3 (Detection):* `RULE_SUSPICIOUS_MARKER` / `RULE_ENTROPY_SPIKE` + rogue ransom note detected.
     - *Stage 4 (Why Traditional Backups Fail):* In naive systems, auto-sync overwrites clean history with ransomware ciphertext. Point out the green badge **`Backup Poison Blocked (THREAT_LOCK_ACTIVE)`** — Student Vault froze backups immediately (`409 Conflict`).
     - *Stage 5 (Rescue):* Click **Quarantine & Recover Clean File** -> moves compromised artifact to `quarantine/` and restores the bit-for-bit original via SHA-256 + AES-256-GCM verification.

---

## Mode B — Built-In Single-Screen Attack Simulator

Inside **Threat Monitoring -> Ransomware Detection & Response Simulator**:
1. Choose **High-Entropy Payload Spike** or **Mass Burst Multi-File Modification** and click **Run Safe Simulation**.
2. Walk through the **5-Stage Kill-Chain Replay Card** (`Before vs. During` bytes + `Backup Poison Blocked` proof).
3. Click **Quarantine & Recover Clean File** (or go to **My Files -> Backup Now** beforehand to show live `409 THREAT_LOCK_ACTIVE` refusal!).
