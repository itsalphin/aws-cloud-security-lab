"""Run checks against an account and collect results.

One failing check never stops the scan: unexpected exceptions become ERROR findings,
so a missing permission shows up as "could not evaluate" - never as a false PASS.
"""

from __future__ import annotations

import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime

from cloudlab import __version__
from cloudlab.core.check import Check
from cloudlab.core.context import ScanContext
from cloudlab.core.models import GLOBAL_REGION, Finding, Status


@dataclass
class CheckRun:
    check: Check
    findings: list[Finding]
    duration_ms: int

    @property
    def status(self) -> str:
        """FAIL beats ERROR beats PASS: a check that errored on some resources cannot claim PASS."""
        statuses = {f.status for f in self.findings}
        if Status.FAIL in statuses:
            return "FAIL"
        if Status.ERROR in statuses:
            return "ERROR"
        if Status.PASS in statuses:
            return "PASS"
        return "N/A"  # nothing to evaluate (e.g. no Lambda functions)

    def count(self, status: Status | str) -> int:
        return sum(1 for f in self.findings if f.status == status)


@dataclass
class ScanResult:
    account_id: str
    partition: str
    regions: list[str]
    started_at: datetime
    finished_at: datetime
    runs: list[CheckRun] = field(default_factory=list)
    tool_version: str = __version__

    @property
    def findings(self) -> list[Finding]:
        return [f for run in self.runs for f in run.findings]

    @property
    def duration_seconds(self) -> float:
        return round((self.finished_at - self.started_at).total_seconds(), 2)


def run_check(ctx: ScanContext, check: Check) -> CheckRun:
    started = time.perf_counter()
    try:
        findings = list(check.detect(ctx))
    except NotImplementedError as exc:
        findings = [_error(check, f"Not implemented yet: {exc}")]
    except Exception as exc:  # one broken check must not kill the scan
        findings = [_error(check, f"{type(exc).__name__}: {exc}")]
    return CheckRun(check, findings, int((time.perf_counter() - started) * 1000))


def run_scan(
    ctx: ScanContext,
    checks: Iterable[Check],
    progress: Callable[[Check], None] | None = None,
) -> ScanResult:
    started = datetime.now(UTC)
    runs = []
    for check in checks:
        if progress:
            progress(check)
        runs.append(run_check(ctx, check))
    return ScanResult(
        account_id=ctx.account_id,
        partition=ctx.partition,
        regions=list(ctx.regions),
        started_at=started,
        finished_at=datetime.now(UTC),
        runs=runs,
    )


def _error(check: Check, message: str) -> Finding:
    return Finding(
        check_id=check.id,
        status=Status.ERROR,
        resource_type=check.resource_type,
        resource_id="-",
        region=GLOBAL_REGION,
        message=message,
    )
