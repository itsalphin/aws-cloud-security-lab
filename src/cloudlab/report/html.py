"""Self-contained HTML report (one file, inline CSS, no JavaScript, no external assets).

Autoescaping is ON: resource names and tag values are attacker-controllable strings,
and a security report must not become an XSS vector.
"""

from __future__ import annotations

from collections import defaultdict
from pathlib import Path
from typing import Any

from jinja2 import Environment, PackageLoader, select_autoescape

from cloudlab.core.check import CIS_VERSION
from cloudlab.core.models import Severity, Status
from cloudlab.report.score import posture_score
from cloudlab.scanner import ScanResult


def _env() -> Environment:
    return Environment(
        loader=PackageLoader("cloudlab.report", "templates"),
        autoescape=select_autoescape(["html", "j2"], default=True),
        trim_blocks=True,
        lstrip_blocks=True,
    )


def render(result: ScanResult) -> str:
    score = posture_score(result.runs)
    by_check = {run.check.id: run.check for run in result.runs}
    failed: dict[str, list[dict[str, Any]]] = {s.value: [] for s in Severity}
    for finding in result.findings:
        if finding.status is Status.FAIL:
            check = by_check[finding.check_id]
            failed[check.severity.value].append(
                {"finding": finding, "check": check, "explanation": check.explain(finding)}
            )
    cis_rows: dict[str, list[Any]] = defaultdict(list)
    for run in result.runs:
        for control in run.check.cis:
            cis_rows[control].append(run)
    cis_sorted = sorted(cis_rows.items(), key=lambda kv: [int(p) for p in kv[0].split(".")])
    errors = [f for f in result.findings if f.status is Status.ERROR]
    return (
        _env()
        .get_template("report.html.j2")
        .render(
            result=result,
            score=score,
            failed=failed,
            severities=[s.value for s in Severity],
            runs=sorted(result.runs, key=lambda r: (r.check.severity.order, r.check.id)),
            cis_rows=cis_sorted,
            cis_version=CIS_VERSION,
            errors=errors,
        )
    )


def write(result: ScanResult, path: Path) -> Path:
    path.write_text(render(result), encoding="utf-8")
    return path
