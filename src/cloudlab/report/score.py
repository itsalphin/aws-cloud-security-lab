"""Posture score: control-based and severity-weighted.

Modelled on AWS Security Hub's security score (passed controls / controls with data),
but weighted, so one critical failure outweighs several low ones:

    score = 100 * sum(weight of PASSING checks) / sum(weight of PASSING + FAILING checks)

weights: critical 10, high 5, medium 3, low 1. A check is FAILING if any resource
fails. Checks that ERROR or have nothing to evaluate are excluded and reported, so a
permission problem can neither raise nor lower the score silently.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import asdict, dataclass
from typing import Any

from cloudlab.core.models import Severity, Status
from cloudlab.scanner import CheckRun


@dataclass(frozen=True)
class PostureScore:
    score: float | None
    passing_checks: int
    failing_checks: int
    errored_checks: int
    not_applicable_checks: int
    failing_checks_by_severity: dict[str, int]
    failed_findings_by_severity: dict[str, int]
    weights: dict[str, int]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def posture_score(runs: Iterable[CheckRun]) -> PostureScore:
    runs = list(runs)
    weights = {s.value: s.weight for s in Severity}
    passing = [r for r in runs if r.status == "PASS"]
    failing = [r for r in runs if r.status == "FAIL"]
    total = sum(r.check.severity.weight for r in passing + failing)
    score = round(100 * sum(r.check.severity.weight for r in passing) / total, 1) if total else None
    failing_by_sev = {s.value: sum(1 for r in failing if r.check.severity is s) for s in Severity}
    findings_by_sev = {
        s.value: sum(r.count(Status.FAIL) for r in runs if r.check.severity is s) for s in Severity
    }
    return PostureScore(
        score=score,
        passing_checks=len(passing),
        failing_checks=len(failing),
        errored_checks=sum(1 for r in runs if r.status == "ERROR"),
        not_applicable_checks=sum(1 for r in runs if r.status == "N/A"),
        failing_checks_by_severity=failing_by_sev,
        failed_findings_by_severity=findings_by_sev,
        weights=weights,
    )
