"""Compare cloudlab with Prowler on the same account and the same ground truth.

Reads Prowler's JSON-OCSF output (Prowler 5.x). Field names were taken from Prowler's
source (prowler/lib/outputs/ocsf/ocsf.py): ``status_code`` (PASS/FAIL/MANUAL),
``metadata.event_code`` (the check id) and ``resources[].uid`` / ``resources[].name``.

benchmarks/prowler-mapping.yaml says which Prowler checks count as detecting each
ground-truth issue (and, for account-level settings, which resource to accept).
"""

from __future__ import annotations

import fnmatch
import json
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from cloudlab.core.models import Finding
from cloudlab.groundtruth.scoring import GroundTruth, ScoreReport, matches


@dataclass(frozen=True)
class ProwlerFinding:
    check_id: str
    status: str
    severity: str
    resource_uid: str
    resource_name: str
    resource_type: str
    region: str
    message: str

    @property
    def values(self) -> list[str]:
        return [v for v in (self.resource_uid, self.resource_name) if v]


def load_ocsf(paths: Iterable[Path | str]) -> list[ProwlerFinding]:
    out: list[ProwlerFinding] = []
    for path in paths:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        for item in data if isinstance(data, list) else [data]:
            resources = item.get("resources") or [{}]
            for res in resources:
                out.append(
                    ProwlerFinding(
                        check_id=str((item.get("metadata") or {}).get("event_code", "")),
                        status=str(item.get("status_code", "")),
                        severity=str(item.get("severity", "")).lower(),
                        resource_uid=str(res.get("uid", "")),
                        resource_name=str(res.get("name", "")),
                        resource_type=str(res.get("type", "")),
                        region=str(res.get("region", "")),
                        message=str(item.get("status_detail") or item.get("message") or ""),
                    )
                )
    return out


def load_mapping(path: Path | str) -> dict[str, dict[str, Any]]:
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    return {
        k: {"checks": list(v.get("checks") or []), "resource": v.get("resource")} for k, v in data.items()
    }


@dataclass
class IssueComparison:
    issue_id: str
    title: str
    category: str
    cloudlab: bool
    prowler: bool
    prowler_checks: list[str] = field(default_factory=list)
    mapped: bool = True


@dataclass
class Comparison:
    rows: list[IssueComparison]
    prowler_only_candidates: list[ProwlerFinding]

    def to_dict(self) -> dict[str, Any]:
        return {
            "summary": self.summary(),
            "issues": [
                {
                    "id": r.issue_id,
                    "title": r.title,
                    "category": r.category,
                    "cloudlab": r.cloudlab,
                    "prowler": r.prowler,
                    "prowler_checks": r.prowler_checks,
                    "mapped": r.mapped,
                }
                for r in self.rows
            ],
            "prowler_only_candidates": sorted(
                {
                    (p.check_id, p.resource_name or p.resource_uid, p.severity)
                    for p in self.prowler_only_candidates
                }
            ),
        }

    def summary(self) -> dict[str, Any]:
        both = sum(1 for r in self.rows if r.cloudlab and r.prowler)
        only_us = [r.issue_id for r in self.rows if r.cloudlab and not r.prowler]
        only_them = [r.issue_id for r in self.rows if r.prowler and not r.cloudlab]
        neither = [r.issue_id for r in self.rows if not r.prowler and not r.cloudlab]
        return {
            "issues": len(self.rows),
            "cloudlab_detected": sum(r.cloudlab for r in self.rows),
            "prowler_detected": sum(r.prowler for r in self.rows),
            "both": both,
            "only_cloudlab": only_us,
            "only_prowler": only_them,
            "neither": neither,
            "unmapped_issues": [r.issue_id for r in self.rows if not r.mapped],
            "prowler_fails_on_lab_resources_not_in_ground_truth": len(self.prowler_only_candidates),
        }


def identities(
    issue_resource_type: str, pattern: str, findings: Iterable[Finding], account_id: str
) -> set[str]:
    """Every id, name and ARN our scan saw for the resources an issue points at.

    Prowler names a security group by its id (sg-...) while ground truth names it by
    its group name; resolving through our own inventory lets both tools be matched on
    the same physical resource. Status does not matter here - only identity.
    """
    out: set[str] = set()
    for f in findings:
        if matches(f, issue_resource_type, pattern, account_id):
            out.update(v for v in (f.resource_id, f.resource_arn, f.resource_name) if v)
    return out


def compare(
    truth: GroundTruth,
    ours: ScoreReport,
    prowler: list[ProwlerFinding],
    mapping: dict[str, dict[str, Any]],
    account_id: str,
    our_findings: Iterable[Finding] = (),
    lab_marker: str = "cloudlab",
) -> Comparison:
    fails = [p for p in prowler if p.status == "FAIL"]
    known = list(our_findings)
    detected_by_us = {r.issue.id: r.detected for r in ours.issues}
    skipped = {r.issue.id for r in ours.skipped}
    used: set[int] = set()
    rows = []
    for issue in truth.issues:
        entry = mapping.get(issue.id)
        if issue.id in skipped and (not entry or not entry["checks"]):
            continue
        if not entry or not entry["checks"]:
            rows.append(
                IssueComparison(
                    issue.id, issue.title, issue.category, detected_by_us[issue.id], False, mapped=False
                )
            )
            continue
        pattern = (entry.get("resource") or issue.resource).replace("{account_id}", account_id)
        ids = (
            identities(issue.resource_type, issue.resource, known, account_id)
            if not entry.get("resource")
            else set()
        )
        hits = [
            (i, p)
            for i, p in enumerate(fails)
            if p.check_id in entry["checks"]
            and any(v in ids or fnmatch.fnmatchcase(v, pattern) for v in p.values)
        ]
        used.update(i for i, _ in hits)  # a skipped issue's Prowler hits are set aside too
        if issue.id in skipped:
            continue
        rows.append(
            IssueComparison(
                issue.id,
                issue.title,
                issue.category,
                detected_by_us[issue.id],
                bool(hits),
                sorted({p.check_id for _, p in hits}),
            )
        )
    candidates = [p for i, p in enumerate(fails) if i not in used and any(lab_marker in v for v in p.values)]
    return Comparison(rows, candidates)


def to_markdown(comparison: Comparison) -> str:
    s = comparison.summary()
    lines = [
        f"cloudlab detected **{s['cloudlab_detected']}/{s['issues']}**, "
        f"Prowler detected **{s['prowler_detected']}/{s['issues']}** ground-truth issues "
        f"(both: {s['both']}).",
        "",
        "| Issue | cloudlab | Prowler | Prowler check(s) |",
        "|---|---|---|---|",
    ]
    for r in comparison.rows:
        prowler = "yes" if r.prowler else ("unmapped" if not r.mapped else "no")
        lines.append(
            f"| {r.issue_id} {r.title} | {'yes' if r.cloudlab else 'no'} | {prowler} | "
            f"{', '.join(r.prowler_checks) or '-'} |"
        )
    if comparison.prowler_only_candidates:
        lines += [
            "",
            "Prowler FAILs on lab resources that match no ground-truth issue "
            "(review: real gaps in cloudlab, or noise?):",
            "",
        ]
        seen = set()
        for p in comparison.prowler_only_candidates:
            key = (p.check_id, p.resource_name or p.resource_uid)
            if key in seen:
                continue
            seen.add(key)
            lines.append(f"- `{p.check_id}` ({p.severity}) {p.resource_name or p.resource_uid}")
    return "\n".join(lines) + "\n"
