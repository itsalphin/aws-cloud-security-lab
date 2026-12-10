"""Structured audit records.

One JSON line per decision, printed to stdout, which Lambda ships to CloudWatch Logs.
Skips are logged too: "why didn't it fix X?" must be answerable from the log alone.
scripts/measure_ttr.py finds records by ``record_type``.

Records never contain secrets: CloudTrail does not include secret access keys, and
we copy only identifiers, decisions and fix results.
"""

from __future__ import annotations

import json
import sys
from datetime import UTC, datetime
from typing import Any, TextIO

RECORD_TYPE = "cloudlab.remediation/v1"

# Outcomes a human should hear about by email.
ALERT_OUTCOMES = frozenset({"remediated", "would-remediate", "failed", "not-implemented", "scope-unverified"})


def iso(dt: datetime | None) -> str | None:
    return dt.astimezone(UTC).isoformat().replace("+00:00", "Z") if dt else None


def parse_event_time(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(UTC)
    except ValueError:
        return None


def build(
    *,
    detail: dict[str, Any],
    outcome: str,
    reason: str,
    mode: str,
    received_at: datetime,
    finished_at: datetime,
    request_id: str | None = None,
    route: str | None = None,
    resource_id: str | None = None,
    region: str | None = None,
    fix: dict[str, Any] | None = None,
    exception_until: str | None = None,
    invalid_exception: str | None = None,
) -> dict[str, Any]:
    event_time = parse_event_time(detail.get("eventTime"))
    identity = detail.get("userIdentity") or {}
    record: dict[str, Any] = {
        "record_type": RECORD_TYPE,
        "outcome": outcome,
        "reason": reason,
        "mode": mode,
        "route": route,
        "resource_id": resource_id,
        "region": region or detail.get("awsRegion"),
        "event": {
            "id": detail.get("eventID"),
            "name": detail.get("eventName"),
            "source": detail.get("eventSource"),
            "time": iso(event_time),
            "actor": identity.get("arn"),
            "actor_type": identity.get("type"),
        },
        "fix": fix,
        "exception_until": exception_until,
        "invalid_exception": invalid_exception,
        "received_at": iso(received_at),
        "finished_at": iso(finished_at),
        "lambda_request_id": request_id,
    }
    if event_time:
        # delivery = CloudTrail -> EventBridge -> Lambda start; ttr = API call -> fix done
        record["delivery_seconds"] = round((received_at - event_time).total_seconds(), 3)
        record["ttr_seconds"] = round((finished_at - event_time).total_seconds(), 3)
    return record


def emit(record: dict[str, Any], stream: TextIO | None = None) -> None:
    print(json.dumps(record, default=str, sort_keys=True), file=stream or sys.stdout, flush=True)
