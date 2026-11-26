"""One-command launcher for Student Vault (Members 1-5 Integrated App).

Usage:
  python run.py            # Launch localhost web app on http://127.0.0.1:5000
  python run.py --open     # Launch server and open browser automatically
  python run.py --port 5050
  python run.py --verify   # Run setup check, full pytest suite, Project 04 evidence, and secret scan
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
import threading
import webbrowser
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SRC_DIR = ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))


def run_verification_suite() -> int:
    """Run PDF 2 setup check, pytest suite, Project 04 evidence, and T07 secret scan."""
    steps = [
        ("First-Run Setup Check", [sys.executable, str(ROOT / "scripts" / "setup_check.py")]),
        ("Full Automated Test Suite", [sys.executable, "-m", "pytest", "-v"]),
        ("Project 04 Evidence Generator", [sys.executable, str(ROOT / "scripts" / "run_project04_evidence.py")]),
        ("Sensitive Data / Secret Scan", [sys.executable, str(ROOT / "scripts" / "secret_scan.py")]),
    ]
    for label, cmd in steps:
        print(f"\n==> {label}...")
        proc = subprocess.run(cmd, cwd=str(ROOT))
        if proc.returncode != 0:
            print(f"[FAILED] {label} exited with code {proc.returncode}")
            return proc.returncode
    print("\n[OK] All verification checks passed cleanly.")
    return 0


def launch_server(*, host: str, port: int, open_browser: bool) -> int:
    from backend.app import create_app
    from backup_recovery.config import VaultConfig

    os.environ.setdefault("VAULT_BASE_DIR", str(ROOT / "runtime_vault"))
    cfg = VaultConfig.from_env(ROOT / "runtime_vault")
    app = create_app(cfg)

    url = f"http://{host}:{port}"
    print("=" * 62)
    print("  Student Vault — Cyber Backup & Ransomware Rescue")
    print(f"  Running locally at : {url}")
    print(f"  Sandbox storage    : {cfg.vault_root.parent}")
    print("  Press CTRL+C to stop the server.")
    print("=" * 62)

    if open_browser:
        threading.Timer(1.0, lambda: webbrowser.open(url)).start()

    try:
        app.run(host=host, port=port, debug=False)
    finally:
        app.close_resources()  # type: ignore[attr-defined]
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Student Vault runner & verification launcher")
    parser.add_argument("--verify", action="store_true", help="Run setup, pytest, evidence, and secret scan")
    parser.add_argument("--open", action="store_true", help="Open web browser automatically")
    parser.add_argument("--host", default=os.environ.get("VAULT_HOST", "127.0.0.1"), help="Bind host (default 127.0.0.1)")
    parser.add_argument("--port", type=int, default=int(os.environ.get("VAULT_PORT", "5000")), help="Bind port (default 5000)")
    args = parser.parse_args()

    if args.verify:
        return run_verification_suite()
    return launch_server(host=args.host, port=args.port, open_browser=args.open)


if __name__ == "__main__":
    raise SystemExit(main())
