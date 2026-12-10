"""Terminal output with rich."""

from __future__ import annotations

from rich.console import Console
from rich.markup import escape
from rich.table import Table

from cloudlab.core.models import Status
from cloudlab.report.score import posture_score
from cloudlab.scanner import ScanResult

SEV_STYLE = {"critical": "bold red", "high": "bold dark_orange", "medium": "yellow", "low": "cyan"}
STATUS_STYLE = {"PASS": "green", "FAIL": "bold red", "ERROR": "dark_orange", "N/A": "dim"}


def render(result: ScanResult, console: Console | None = None, show_passing: bool = False) -> None:
    console = console or Console()
    score = posture_score(result.runs)
    by_check = {r.check.id: r.check for r in result.runs}

    checks = Table(title="Checks", show_lines=False, header_style="bold")
    for col in ("Status", "Severity", "Check", "CIS", "Fail/Total"):
        checks.add_column(col)
    for run in sorted(result.runs, key=lambda r: (r.check.severity.order, r.check.id)):
        if run.status == "PASS" and not show_passing:
            continue
        checks.add_row(
            f"[{STATUS_STYLE[run.status]}]{run.status}[/]",
            f"[{SEV_STYLE[run.check.severity.value]}]{run.check.severity.value}[/]",
            run.check.id,
            ", ".join(run.check.cis) or "-",
            f"{run.count(Status.FAIL)}/{len(run.findings)}",
        )
    console.print(checks)

    failed = Table(title="Failed findings", header_style="bold")
    for col in ("Severity", "Check", "Resource", "Region", "Detail"):
        failed.add_column(col, overflow="fold")
    rows = [f for f in result.findings if f.status is Status.FAIL]
    for f in sorted(rows, key=lambda f: (by_check[f.check_id].severity.order, f.check_id)):
        sev = by_check[f.check_id].severity.value
        # Resource names and messages come from AWS and may contain "[...]": escape rich markup.
        failed.add_row(
            f"[{SEV_STYLE[sev]}]{sev}[/]", f.check_id, escape(f.display_name), f.region, escape(f.message)
        )
    if rows:
        console.print(failed)

    errors = [f for f in result.findings if f.status is Status.ERROR]
    for f in errors:
        console.print(
            f"[dark_orange]could not evaluate[/] {f.check_id} {escape(f.display_name)}: {escape(f.message)}"
        )

    value = "n/a" if score.score is None else f"{score.score}/100"
    console.print(
        f"\n[bold]Posture score: {value}[/]  "
        f"passing {score.passing_checks} | failing {score.failing_checks} | "
        f"errored {score.errored_checks} | n/a {score.not_applicable_checks}  "
        f"(account {result.account_id}, {', '.join(result.regions)}, {result.duration_seconds}s)"
    )
