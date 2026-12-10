"""Scope and exception rules - the only place that decides whether we may act.

* Scope: act only on resources tagged ``lab=true`` (configurable). If the tags cannot
  be read, do NOT act: touching something outside the lab is worse than a missed fix.
* Exceptions: ``cloudlab:exception-until`` (a date or ISO timestamp) plus a non-empty
  ``cloudlab:exception-reason`` pause remediation until that time. An exception that is
  expired, malformed, missing its reason, or longer than ``max_exception_days`` is
  ignored - we remediate and the audit record says why (fail closed).
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, date, datetime, time, timedelta

from cloudlab.remediator.settings import Settings


@dataclass(frozen=True)
class Decision:
    act: bool
    reason: str
    exception_until: str | None = None
    invalid_exception: str | None = None  # set when an exception tag was present but rejected


def parse_until(raw: str) -> datetime:
    """'2026-12-12' means until the end of that day (UTC); timestamps need a timezone."""
    text = raw.strip()
    if len(text) == 10:
        return datetime.combine(date.fromisoformat(text), time.max, tzinfo=UTC)
    parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError("timestamp needs a timezone, e.g. 2026-12-12T18:00:00Z")
    return parsed.astimezone(UTC)


def evaluate(tags: dict[str, str] | None, settings: Settings, now: datetime) -> Decision:
    if tags is None:
        return Decision(False, "tags could not be read, so scope is unverified: not acting")
    key, want = settings.required_tag_key, settings.required_tag_value
    if tags.get(key) != want:
        return Decision(False, f"out of scope: resource is not tagged {key}={want}")

    raw = tags.get(settings.exception_until_tag)
    if raw is None:
        return Decision(True, f"in scope ({key}={want}), no exception")

    problem = None
    try:
        until = parse_until(raw)
    except ValueError as exc:
        until, problem = None, f"malformed {settings.exception_until_tag}={raw!r} ({exc})"
    if until is not None:
        if until <= now:
            problem = f"exception expired at {until.isoformat()}"
        elif until - now > timedelta(days=settings.max_exception_days):
            problem = (
                f"exception until {until.isoformat()} exceeds the {settings.max_exception_days}-day maximum"
            )
        elif not tags.get(settings.exception_reason_tag, "").strip():
            problem = f"exception has no {settings.exception_reason_tag} tag"
    if problem or until is None:
        problem = problem or "unparsable exception"
        return Decision(True, f"in scope; exception ignored: {problem}", invalid_exception=problem)
    return Decision(
        False,
        f"exception active until {until.isoformat()}: {tags[settings.exception_reason_tag].strip()}",
        exception_until=until.isoformat(),
    )
