"""Localhost server launcher for the integrated Student Vault web application.

Restricted to 127.0.0.1 by default (Project 04 & PDF 2 safety rules).
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

SRC_DIR = Path(__file__).resolve().parent.parent
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from backend.app import create_app  # noqa: E402
from backup_recovery.config import VaultConfig  # noqa: E402


def main() -> None:
    host = os.environ.get("VAULT_HOST", "127.0.0.1")
    port = int(os.environ.get("VAULT_PORT", "5000"))
    cfg = VaultConfig.from_env("./runtime_vault")
    app = create_app(cfg)
    print(f"Student Vault server running on http://{host}:{port} (localhost sandbox mode)")
    app.run(host=host, port=port, debug=False)


if __name__ == "__main__":
    main()
