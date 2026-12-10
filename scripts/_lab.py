"""Small helpers shared by the scripts in this folder (not part of the package)."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import boto3

ROOT = Path(__file__).resolve().parents[1]
REPORTS = ROOT / "reports"


def now() -> datetime:
    return datetime.now(UTC)


def iso(ts: datetime) -> str:
    return ts.astimezone(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def terraform_bin() -> str:
    for candidate in (os.environ.get("TERRAFORM"), str(ROOT / ".tools" / "bin" / "terraform"), "terraform"):
        if candidate and (Path(candidate).is_file() or shutil.which(candidate)):
            return candidate
    sys.exit("terraform not found (set TERRAFORM=/path/to/terraform)")


def tf_outputs(stack: str, *, required: bool = True) -> dict[str, Any]:
    """`terraform output -json` for terraform/<stack>, as plain values."""
    result = subprocess.run(
        [terraform_bin(), f"-chdir={ROOT / 'terraform' / stack}", "output", "-json"],
        capture_output=True,
        text=True,
        check=False,
    )
    data = json.loads(result.stdout or "{}") if result.returncode == 0 else {}
    if required and not data:
        sys.exit(
            f"No Terraform outputs for terraform/{stack}. Is the stack applied?\n{result.stderr.strip()}"
        )
    return {k: v["value"] for k, v in data.items()}


def session(profile: str | None, region: str) -> boto3.Session:
    return boto3.Session(profile_name=profile or None, region_name=region)


def require_account(sess: boto3.Session, expected: str | None) -> str:
    actual = sess.client("sts").get_caller_identity()["Account"]
    if not expected:
        sys.exit(f"Refusing to run without --expect-account (credentials are for {actual}).")
    if actual != expected:
        sys.exit(f"Credentials are for account {actual}, but --expect-account is {expected}. Stopping.")
    return actual


def error_code(exc: BaseException) -> str:
    return str(getattr(exc, "response", {}).get("Error", {}).get("Code", ""))
