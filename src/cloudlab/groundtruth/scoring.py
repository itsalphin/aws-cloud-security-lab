"""Score scanner output against ground-truth.yaml.

Definitions (also in docs/scanner.md):
  detection rate   = ground-truth issues with >= 1 matching FAIL finding / issues in scope
  false positive   = a FAIL on a *negative control* (a resource deliberately built secure)
                     for a check it must pass, or an unlabeled FAIL triaged as false_positive
  unlabeled        = a FAIL that matches no issue and no negative control; it must be
                     triaged by a human in benchmarks/triage.yaml before numbers are final
  precision        = true-positive FAIL findings / (true positives + false positives)
  skipped          = issues not planted in this run (existing-account mode leaves account-wide
                     settings alone); their findings are set aside, not scored, not unlabeled

Resource patterns support {account_id} and shell-style globs, matched against the
finding's resource name, id and ARN.
"""

from __future__ import annotations

import fnmatch
from collections.abc import Collection, Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from cloudlab.core.models import Finding, Status

CATEGORIES = ("planted", "incidental", "accepted-risk")


@dataclass(frozen=True)
class Issue:
    id: str
    title: str
    category: str
    area: str
    resource_type: str
    resource: str
    detected_by: tuple[str, ...]
    severity: str
    cis: tuple[str, ...] = ()
    planted_in: str = ""
    notes: str = ""
    dedicated_account_only: bool = False  # not planted when existing_account_mode = true


@dataclass(frozen=True)
class NegativeControl:
    id: str
    title: str
    resource_type: str
    resource: str
    must_pass: tuple[str, ...]


@dataclass(frozen=True)
class TriageRule:
    check: str
    resource: str
    verdict: str  # true_positive | false_positive
    reason: str


@dataclass(frozen=True)
class GroundTruth:
    issues: tuple[Issue, ...]
    negatives: tuple[NegativeControl, ...]

    @classmethod
    def load(cls, path: Path | str) -> GroundTruth:
        data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
        issues = tuple(
            Issue(
                id=i["id"],
                title=i["title"],
                category=i["category"],
                area=i["area"],
                resource_type=i["resource"]["type"],
                resource=i["resource"]["name"],
                detected_by=tuple(i["detected_by"]),
                severity=i["severity"],
                cis=tuple(str(c) for c in i.get("cis") or ()),
                planted_in=i.get("planted_in", ""),
                notes=i.get("notes", ""),
                dedicated_account_only=bool(i.get("dedicated_account_only", False)),
            )
            for i in data["issues"]
        )
        bad = [i.id for i in issues if i.category not in CATEGORIES]
        if bad:
            raise ValueError(f"unknown category in {bad}; expected one of {CATEGORIES}")
        negatives = tuple(
            NegativeControl(
                id=n["id"],
                title=n["title"],
                resource_type=n["resource"]["type"],
                resource=n["resource"]["name"],
                must_pass=tuple(n["must_pass"]),
            )
            for n in data.get("negatives") or []
        )
        return cls(issues, negatives)

    def existing_account_skips(self) -> frozenset[str]:
        """Issue ids that the vulnerable stack does not plant in existing-account mode."""
        return frozenset(i.id for i in self.issues if i.dedicated_account_only)


def load_triage(path: Path | str | None) -> list[TriageRule]:
    if not path or not Path(path).exists():
        return []
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or []
    return [TriageRule(r["check"], r["resource"], r["verdict"], r.get("reason", "")) for r in data]


def matches(finding: Finding, resource_type: str, pattern: str, account_id: str) -> bool:
    if finding.resource_type != resource_type:
        return False
    resolved = pattern.replace("{account_id}", account_id)
    values = [v for v in (finding.resource_name, finding.resource_id, finding.resource_arn) if v]
    return any(fnmatch.fnmatchcase(v, resolved) for v in values)


@dataclass
class IssueResult:
    issue: Issue
    detected: bool
    matched: list[Finding] = field(default_factory=list)
    not_evaluated: list[str] = field(default_factory=list)  # expected checks that ERRORed


@dataclass
class ScoreReport:
    account_id: str
    issues: list[IssueResult]
    negative_false_positives: list[tuple[NegativeControl, Finding]]
    unlabeled: list[Finding]
    triaged: list[tuple[Finding, TriageRule]]
    skipped: list[IssueResult] = field(default_factory=list)

    def _rate(self, results: list[IssueResult]) -> dict[str, Any]:
        detected = sum(1 for r in results if r.detected)
        total = len(results)
        return {
            "detected": detected,
            "total": total,
            "rate": round(detected / total, 4) if total else None,
        }

    @property
    def metrics(self) -> dict[str, Any]:
        planted = [r for r in self.issues if r.issue.category == "planted"]
        triaged_fp = [f for f, t in self.triaged if t.verdict == "false_positive"]
        triaged_tp = [f for f, t in self.triaged if t.verdict == "true_positive"]
        matched_tp = {f.key for r in self.issues for f in r.matched}
        tp = len(matched_tp) + len(triaged_tp)
        fp = len(self.negative_false_positives) + len(triaged_fp)
        return {
            "detection_planted": self._rate(planted),
            "detection_all": self._rate(self.issues),
            "true_positive_findings": tp,
            "false_positive_findings": fp,
            "false_positives_on_negative_controls": len(self.negative_false_positives),
            "false_positives_from_triage": len(triaged_fp),
            "untriaged_unlabeled_findings": len(self.unlabeled),
            "precision": round(tp / (tp + fp), 4) if (tp + fp) else None,
            "final": not self.unlabeled,
        }


def score(
    findings: Iterable[Finding],
    truth: GroundTruth,
    account_id: str,
    triage: Iterable[TriageRule] = (),
    skip: Collection[str] = (),
) -> ScoreReport:
    findings = list(findings)
    fails = [f for f in findings if f.status is Status.FAIL]
    errors = {f.check_id for f in findings if f.status is Status.ERROR}
    claimed: set[str] = set()

    results, skipped = [], []
    for issue in truth.issues:
        hit = [
            f
            for f in fails
            if f.check_id in issue.detected_by and matches(f, issue.resource_type, issue.resource, account_id)
        ]
        claimed.update(f.key for f in hit)
        (skipped if issue.id in skip else results).append(
            IssueResult(
                issue=issue,
                detected=bool(hit),
                matched=hit,
                not_evaluated=sorted(c for c in issue.detected_by if c in errors) if not hit else [],
            )
        )

    negative_fps = []
    for control in truth.negatives:
        for f in fails:
            if f.check_id in control.must_pass and matches(
                f, control.resource_type, control.resource, account_id
            ):
                negative_fps.append((control, f))
                claimed.add(f.key)

    rules = list(triage)
    triaged, unlabeled = [], []
    for f in fails:
        if f.key in claimed:
            continue
        rule = next(
            (
                r
                for r in rules
                if r.check == f.check_id
                and any(
                    fnmatch.fnmatchcase(v, r.resource.replace("{account_id}", account_id))
                    for v in (f.resource_name, f.resource_id, f.resource_arn)
                    if v
                )
            ),
            None,
        )
        if rule:
            triaged.append((f, rule))
        else:
            unlabeled.append(f)
    return ScoreReport(account_id, results, negative_fps, unlabeled, triaged, skipped)


def to_dict(report: ScoreReport) -> dict[str, Any]:
    return {
        "schema": "cloudlab.score/v1",
        "account_id": report.account_id,
        "metrics": report.metrics,
        "issues": [
            {
                "id": r.issue.id,
                "title": r.issue.title,
                "category": r.issue.category,
                "severity": r.issue.severity,
                "detected": r.detected,
                "detected_by": sorted({f.check_id for f in r.matched}),
                "not_evaluated": r.not_evaluated,
            }
            for r in report.issues
        ],
        "false_positives": [
            {"control": c.id, "check": f.check_id, "resource": f.display_name, "message": f.message}
            for c, f in report.negative_false_positives
        ]
        + [
            {"triage": t.reason, "check": f.check_id, "resource": f.display_name, "message": f.message}
            for f, t in report.triaged
            if t.verdict == "false_positive"
        ],
        "unlabeled": [f.to_dict() for f in report.unlabeled],
        "skipped": [{"id": r.issue.id, "title": r.issue.title} for r in report.skipped],
    }


def to_markdown(report: ScoreReport) -> str:
    m = report.metrics
    dp, da = m["detection_planted"], m["detection_all"]

    def pct(x: float | None) -> str:
        return "n/a" if x is None else f"{x * 100:.1f}%"

    lines = [
        "| Metric | Value |",
        "|---|---|",
        f"| Detection rate (planted issues) | {dp['detected']}/{dp['total']} = {pct(dp['rate'])} |",
        f"| Detection rate (all expected issues) | {da['detected']}/{da['total']} = {pct(da['rate'])} |",
        f"| False positives | {m['false_positive_findings']} "
        f"({m['false_positives_on_negative_controls']} on negative controls, "
        f"{m['false_positives_from_triage']} from triage) |",
        f"| Precision | {pct(m['precision'])} |",
        f"| Untriaged unlabeled FAILs | {m['untriaged_unlabeled_findings']} |",
        "",
        "| Issue | Category | Severity | Detected | By |",
        "|---|---|---|---|---|",
    ]
    for r in report.issues:
        by = ", ".join(sorted({f.check_id for f in r.matched})) or (
            f"not evaluated: {', '.join(r.not_evaluated)}" if r.not_evaluated else "-"
        )
        lines.append(
            f"| {r.issue.id} {r.issue.title} | {r.issue.category} | {r.issue.severity} | "
            f"{'yes' if r.detected else '**MISSED**'} | {by} |"
        )
    if report.skipped:
        lines += [
            "",
            "Not planted in this run (existing-account mode), excluded from every number above: "
            + ", ".join(f"{r.issue.id} {r.issue.title}" for r in report.skipped),
        ]
    if report.unlabeled:
        lines += ["", "Unlabeled FAIL findings (triage these in benchmarks/triage.yaml):", ""]
        lines += [
            f"- `{f.check_id}` {f.resource_type} {f.display_name}: {f.message}" for f in report.unlabeled
        ]
    return "\n".join(lines) + "\n"
