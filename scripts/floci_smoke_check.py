"""Optional Floci local AWS emulator smoke check (S3 + KMS at http://localhost:4566).

Follows Project 04 Environment Caveat & PDF 2 guidelines:
- Probes only localhost:4566 (or explicitly set AWS_ENDPOINT_URL).
- Uses synthetic test credentials ('test'/'test') only against the local emulator.
- Reports honest 'Verified' vs 'Unavailable/Unverified' status into evidence/floci-smoke-check.json.
"""

from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def run_floci_smoke_check() -> dict[str, object]:
    endpoint = os.environ.get("AWS_ENDPOINT_URL", "http://localhost:4566").rstrip("/")
    result: dict[str, object] = {
        "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "endpoint": endpoint,
        "reachable": False,
        "boto3_installed": False,
        "s3_verified": False,
        "kms_verified": False,
        "notes": "",
    }

    # 1. Check endpoint reachability safely on localhost
    try:
        req = urllib.request.Request(f"{endpoint}/_floci/health", method="GET")
        with urllib.request.urlopen(req, timeout=2.0) as resp:
            result["reachable"] = resp.status < 500
    except urllib.error.HTTPError as exc:
        result["reachable"] = exc.code < 500
    except Exception as exc:
        result["notes"] = (
            f"Floci emulator is not reachable at {endpoint} ({type(exc).__name__}). "
            "Start Docker Desktop and run 'docker compose up' inside floci/floci, or use local_vault_adapter."
        )
        return result

    # 2. Check optional boto3 operations if installed
    try:
        import boto3  # type: ignore
        result["boto3_installed"] = True
    except ImportError:
        result["notes"] = "Floci endpoint responded, but 'boto3' is not installed (pip install boto3 to test S3/KMS APIs)."
        return result

    try:
        s3 = boto3.client(
            "s3",
            endpoint_url=endpoint,
            region_name=os.environ.get("AWS_DEFAULT_REGION", "us-east-1"),
            aws_access_key_id=os.environ.get("AWS_ACCESS_KEY_ID", "test"),
            aws_secret_access_key=os.environ.get("AWS_SECRET_ACCESS_KEY", "test"),
        )
        bucket = "student-vault-smoke-check"
        s3.create_bucket(Bucket=bucket)
        s3.put_object(Bucket=bucket, Key="smoke/test.txt", Body=b"floci-smoke-ok")
        got = s3.get_object(Bucket=bucket, Key="smoke/test.txt")["Body"].read()
        result["s3_verified"] = (got == b"floci-smoke-ok")
    except Exception as exc:
        result["s3_error"] = type(exc).__name__

    try:
        kms = boto3.client(
            "kms",
            endpoint_url=endpoint,
            region_name=os.environ.get("AWS_DEFAULT_REGION", "us-east-1"),
            aws_access_key_id=os.environ.get("AWS_ACCESS_KEY_ID", "test"),
            aws_secret_access_key=os.environ.get("AWS_SECRET_ACCESS_KEY", "test"),
        )
        key_meta = kms.create_key(Description="StudentVault Smoke Key")
        key_id = key_meta["KeyMetadata"]["KeyId"]
        enc = kms.encrypt(KeyId=key_id, Plaintext=b"smoke-dek-32-bytes-placeholder!!")
        dec = kms.decrypt(CiphertextBlob=enc["CiphertextBlob"])
        result["kms_verified"] = (dec["Plaintext"] == b"smoke-dek-32-bytes-placeholder!!")
    except Exception as exc:
        result["kms_error"] = type(exc).__name__

    result["notes"] = (
        "Floci S3/KMS operations verified on local emulator."
        if result["s3_verified"] and result["kms_verified"]
        else "Partial or failed Floci SDK check; inspect s3_verified / kms_verified fields."
    )
    return result


def main() -> int:
    res = run_floci_smoke_check()
    out = ROOT / "evidence" / "floci-smoke-check.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(res, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(res, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
