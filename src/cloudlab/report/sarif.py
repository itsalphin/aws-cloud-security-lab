"""SARIF 2.1.0 output.

Cloud resources have no file/line, so results carry a *logical* location (the resource
ARN). That is valid SARIF and opens in SARIF viewers; GitHub code scanning, however,
expects physical (file) locations, which is why CI uploads Checkov's IaC SARIF - not
this one - to the Security tab.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from cloudlab.core.check import CIS_VERSION
from cloudlab.core.models import Status
from cloudlab.scanner import ScanResult

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"


def to_sarif(result: ScanResult) -> dict[str, Any]:
    checks = [run.check for run in result.runs]
    index = {c.id: i for i, c in enumerate(checks)}
    rules = [
        {
            "id": c.id,
            "name": "".join(part.title() for part in c.id.split("_")),
            "shortDescription": {"text": c.title},
            "fullDescription": {"text": c.rationale},
            "help": {
                "text": c.recommendation,
                "markdown": f"**Fix:** {c.recommendation}\n\n"
                f"**{CIS_VERSION}:** {', '.join(c.cis) or 'not covered (custom check)'}",
            },
            "defaultConfiguration": {"level": c.severity.sarif_level},
            "properties": {
                "security-severity": c.severity.security_severity,
                "tags": ["security", "aws", c.service, *[f"CIS-{x}" for x in c.cis]],
                "precision": "high",
            },
        }
        for c in checks
    ]
    by_id = {c.id: c for c in checks}
    results = []
    for finding in result.findings:
        if finding.status is not Status.FAIL:
            continue
        check = by_id[finding.check_id]
        fqn = finding.resource_arn or finding.resource_id
        results.append(
            {
                "ruleId": finding.check_id,
                "ruleIndex": index[finding.check_id],
                "level": check.severity.sarif_level,
                "message": {"text": f"{finding.display_name}: {finding.message}"},
                "locations": [
                    {
                        "logicalLocations": [
                            {"name": finding.display_name, "fullyQualifiedName": fqn, "kind": "resource"}
                        ]
                    }
                ],
                "partialFingerprints": {
                    "cloudlabFindingKey/v1": hashlib.sha256(finding.key.encode()).hexdigest()
                },
                "properties": {
                    "region": finding.region,
                    "resourceType": finding.resource_type,
                    "severity": check.severity.value,
                },
            }
        )
    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "cloudlab", "version": result.tool_version, "rules": rules}},
                "automationDetails": {
                    "id": f"cloudlab/{result.account_id}/{result.started_at:%Y%m%dT%H%M%SZ}"
                },
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "startTimeUtc": result.started_at.isoformat(),
                        "endTimeUtc": result.finished_at.isoformat(),
                    }
                ],
                "results": results,
            }
        ],
    }


def write(result: ScanResult, path: Path) -> Path:
    path.write_text(json.dumps(to_sarif(result), indent=2) + "\n", encoding="utf-8")
    return path
