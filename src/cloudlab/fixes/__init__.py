"""Idempotent fixes shared by the scanner (`cloudlab-scan remediate`) and the Lambda.

Rules every fix follows:
  * read current state first; if it is already safe, return changed=False (idempotent),
  * change only what is unsafe (surgical: remove the bad statement, not the whole policy),
  * in dry-run mode, compute and report the change but never call a mutating API,
  * standard library + boto3 only, so the Lambda bundle stays tiny.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass(frozen=True, slots=True)
class FixResult:
    changed: bool  # True if something was (or, in dry-run, would be) changed
    action: str  # IAM action(s) used, e.g. "s3:PutBucketPublicAccessBlock"
    resource: str
    detail: str = ""
    dry_run: bool = False
    extra: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def client_error_code(exc: BaseException) -> str:
    response = getattr(exc, "response", None)
    if isinstance(response, dict):
        return str(response.get("Error", {}).get("Code", ""))
    return ""
