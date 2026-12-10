"""Machine-readable scan output (the input for scoring, remediation and comparisons)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from cloudlab.core.models import Finding
from cloudlab.report.score import posture_score
from cloudlab.scanner import ScanResult

SCHEMA = "cloudlab.scan/v1"


def to_dict(result: ScanResult) -> dict[str, Any]:
    return {
        "schema": SCHEMA,
        "tool": {"name": "cloudlab", "version": result.tool_version},
        "account_id": result.account_id,
        "partition": result.partition,
        "regions": result.regions,
        "started_at": result.started_at.isoformat(),
        "finished_at": result.finished_at.isoformat(),
        "duration_seconds": result.duration_seconds,
        "score": posture_score(result.runs).to_dict(),
        "checks": [
            {
                **run.check.metadata(),
                "status": run.status,
                "duration_ms": run.duration_ms,
                "counts": {
                    s: run.count(st) for s, st in (("pass", "PASS"), ("fail", "FAIL"), ("error", "ERROR"))
                },
            }
            for run in result.runs
        ],
        "findings": [f.to_dict() for f in result.findings],
    }


def write(result: ScanResult, path: Path) -> Path:
    path.write_text(json.dumps(to_dict(result), indent=2, default=str) + "\n", encoding="utf-8")
    return path


def load(path: Path) -> tuple[dict[str, Any], list[Finding]]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if data.get("schema") != SCHEMA:
        raise ValueError(f"{path} is not a {SCHEMA} file")
    return data, [Finding.from_dict(f) for f in data["findings"]]
