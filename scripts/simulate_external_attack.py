"""Safe, sandbox-confined split-screen ransomware simulator for live project presentations.

Demonstrates how an external process corrupts user files and drops a ransom note,
targeting ONLY files inside runtime_vault/sandbox/<student_id>/ via SandboxGuard.
Never touches host files outside the student sandbox.
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from backup_recovery.config import VaultConfig
from backup_recovery.path_guard import SandboxGuard, validate_identifier


def main() -> int:
    parser = argparse.ArgumentParser(description="Safe split-screen external ransomware attack simulator.")
    parser.add_argument("--student-id", required=True, help="Target student_id inside runtime_vault/sandbox/")
    args = parser.parse_args()

    safe_student = validate_identifier(args.student_id, "student_id")
    cfg = VaultConfig.from_env(ROOT / "runtime_vault")
    guard = SandboxGuard(
        sandbox_root=cfg.sandbox_root,
        vault_root=cfg.vault_root,
        quarantine_root=cfg.quarantine_root,
    )
    student_dir = (cfg.sandbox_root / safe_student).resolve()
    if not student_dir.is_dir():
        print(f"No sandbox directory found yet for '{safe_student}' at {student_dir}.")
        print("Sign into Student Vault in the browser and upload at least one synthetic file first.")
        return 1

    print(f"[ROGUE PROCESS SIMULATOR] Targeting isolated sandbox: {student_dir}")
    modified = 0
    for item in sorted(student_dir.iterdir()):
        if not item.is_file() or "RESTORE_NOTE" in item.name.upper():
            continue
        safe_path = guard.resolve_sandbox_path(safe_student, item.name)
        original_len = len(safe_path.read_bytes())
        scrambled = b"SVLT_EXTERNAL_RANSOM_ENC::" + os.urandom(max(512, original_len))
        safe_path.write_bytes(scrambled)
        modified += 1
        print(f"  [!] Encrypted live sandbox file: {item.name} ({original_len} B -> {len(scrambled)} B ciphertext)")

    note_path = guard.resolve_sandbox_path(safe_student, "README_RESTORE_NOTE_DEMO.txt")
    note_path.write_text(
        "=== SYNTHETIC EDUCATIONAL RANSOMWARE NOTE (SAFE DEMO) ===\n"
        f"Student sandbox affected: {safe_student}\n"
        "In a real attack, local files are scrambled and shadow copies are wiped.\n"
        "Next step in presentation: Click 'Scan Sandbox Now' in Student Vault Threat Monitoring!\n",
        encoding="utf-8",
    )
    print(f"  [!] Dropped synthetic ransom note: {note_path.name}")
    print(f"\nAttack simulation finished ({modified} file(s) scrambled). Switch to the browser UI now!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
