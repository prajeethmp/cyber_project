"""Live localhost HTTP server smoke test using Werkzeug make_server."""

from __future__ import annotations

import json
import threading
import urllib.request

from werkzeug.serving import make_server

from backend.app import create_app
from backup_recovery.config import VaultConfig
from backup_recovery.key_management import LocalEnvKeyProvider


def test_live_http_server_serves_apple_ui_and_api(tmp_path):
    cfg = VaultConfig.from_base_dir(tmp_path / "live_http")
    app = create_app(cfg, key_provider=LocalEnvKeyProvider.ephemeral())

    server = make_server("127.0.0.1", 0, app)
    port = server.server_port
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=5) as resp:
            assert resp.status == 200
            html = resp.read().decode("utf-8")
            assert "Student Vault" in html
            assert "apple_vault.css" in html

        with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/backup/status", timeout=5) as resp:
            assert resp.status == 200
            payload = json.loads(resp.read().decode("utf-8"))
            assert payload["ok"] is True
            assert payload["data"]["storage"]["backend"] == "local_vault_adapter"
    finally:
        server.shutdown()
        server.server_close()
        app.close_resources()  # type: ignore[attr-defined]
