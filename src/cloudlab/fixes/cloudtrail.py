"""CloudTrail fixes."""

from __future__ import annotations

from typing import Any

from cloudlab.fixes import FixResult


def enable_log_file_validation(cloudtrail: Any, trail: str, *, dry_run: bool = False) -> FixResult:
    action = "cloudtrail:UpdateTrail"
    current = cloudtrail.get_trail(Name=trail)["Trail"]
    if current.get("LogFileValidationEnabled"):
        return FixResult(False, action, trail, "Log file validation already on", dry_run)
    if not dry_run:
        cloudtrail.update_trail(Name=trail, EnableLogFileValidation=True)
    return FixResult(True, action, trail, "Enabled log file validation", dry_run)
