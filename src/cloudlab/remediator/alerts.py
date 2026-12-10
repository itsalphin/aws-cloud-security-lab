"""SNS email alerts. Email is plain text: keep it short and readable on a phone."""

from __future__ import annotations

import json
from typing import Any

HEADLINE = {
    "remediated": "Auto-remediated",
    "would-remediate": "DRY-RUN would remediate",
    "failed": "Remediation FAILED",
    "not-implemented": "No fix implemented",
    "scope-unverified": "Could not verify scope",
}


def subject(record: dict[str, Any]) -> str:
    head = HEADLINE.get(record["outcome"], record["outcome"])
    what = record.get("route") or record["event"].get("name")
    text = f"[cloudlab] {head}: {what} {record.get('resource_id') or ''}"
    # SNS subjects: ASCII, no newlines, at most 100 characters.
    text = text.encode("ascii", "replace").decode().replace("\n", " ").strip()
    return text[:100]


def body(record: dict[str, Any]) -> str:
    event = record["event"]
    fix = record.get("fix") or {}
    lines = [
        f"Outcome : {record['outcome']} ({record['mode']})",
        f"Reason  : {record['reason']}",
        f"Event   : {event.get('name')} by {event.get('actor')} at {event.get('time')}",
        f"Resource: {record.get('resource_id')} in {record.get('region')}",
    ]
    if fix:
        lines.append(f"Fix     : {fix.get('action')} - {fix.get('detail')}")
    if record.get("ttr_seconds") is not None:
        lines.append(f"Time from API call to decision: {record['ttr_seconds']} s")
    if record.get("invalid_exception"):
        lines.append(f"Ignored exception tag: {record['invalid_exception']}")
    lines += ["", "Full audit record:", json.dumps(record, indent=2, default=str, sort_keys=True)]
    return "\n".join(lines)


def notify(sns: Any, topic_arn: str | None, record: dict[str, Any]) -> bool:
    if not topic_arn:
        return False
    sns.publish(TopicArn=topic_arn, Subject=subject(record), Message=body(record))
    return True
