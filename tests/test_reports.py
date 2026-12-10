"""Report formats, posture score and output safety."""

from __future__ import annotations

import json
from datetime import UTC, datetime

import pytest
from rich.console import Console

from cloudlab.core.models import Finding, Status
from cloudlab.report import html, json_report, sarif, terminal
from cloudlab.report.score import posture_score
from cloudlab.scanner import CheckRun, ScanResult

XSS = '<img src=x onerror="alert(1)">'
T0 = datetime(2026, 12, 10, 10, 0, tzinfo=UTC)


def finding(check_id: str, status: Status, name: str = "cloudlab-demo", message: str = "m") -> Finding:
    return Finding(
        check_id, status, "AWS::S3::Bucket", name, "us-east-1", message, f"arn:aws:s3:::{name}", name
    )


@pytest.fixture
def result(checks) -> ScanResult:
    runs = [
        CheckRun(
            checks["s3_bucket_policy_public"], [finding("s3_bucket_policy_public", Status.FAIL, XSS, XSS)], 5
        ),
        CheckRun(checks["s3_bucket_versioning"], [finding("s3_bucket_versioning", Status.PASS)], 3),
        CheckRun(
            checks["s3_bucket_tls_only"],
            [finding("s3_bucket_tls_only", Status.ERROR, message="AccessDenied")],
            1,
        ),
        CheckRun(checks["lambda_env_secrets"], [], 1),  # nothing to evaluate
        CheckRun(
            checks["ec2_imdsv2_required"],
            [
                Finding(
                    "ec2_imdsv2_required", Status.FAIL, "AWS::EC2::Instance", "i-1", "us-east-1", "[bold]x[/]"
                )
            ],
            2,
        ),
    ]
    return ScanResult("123456789012", "aws", ["us-east-1"], T0, T0, runs)


def test_posture_score_is_weighted_and_excludes_errors(result):
    score = posture_score(result.runs)
    # passing: versioning (low=1); failing: policy (critical=10) + imds (high=5)
    assert score.score == round(100 * 1 / 16, 1)
    assert (
        score.passing_checks,
        score.failing_checks,
        score.errored_checks,
        score.not_applicable_checks,
    ) == (1, 2, 1, 1)
    assert score.failed_findings_by_severity["critical"] == 1


def test_score_is_none_without_data(checks):
    assert posture_score([CheckRun(checks["lambda_env_secrets"], [], 1)]).score is None


def test_json_round_trip(result, tmp_path):
    path = json_report.write(result, tmp_path / "scan.json")
    data, findings = json_report.load(path)
    assert data["schema"] == "cloudlab.scan/v1"
    assert findings == result.findings
    counts = {c["id"]: c["counts"] for c in data["checks"]}
    assert counts["s3_bucket_policy_public"] == {"pass": 0, "fail": 1, "error": 0}
    assert counts["s3_bucket_tls_only"]["error"] == 1


def test_json_load_rejects_other_files(tmp_path):
    path = tmp_path / "other.json"
    path.write_text(json.dumps({"schema": "nope"}))
    with pytest.raises(ValueError, match=r"cloudlab\.scan/v1"):
        json_report.load(path)


def test_sarif_has_rules_and_only_fail_results(result):
    doc = sarif.to_sarif(result)
    assert doc["version"] == "2.1.0"
    run = doc["runs"][0]
    assert len(run["tool"]["driver"]["rules"]) == 5
    assert {r["ruleId"] for r in run["results"]} == {"s3_bucket_policy_public", "ec2_imdsv2_required"}
    critical = next(r for r in run["results"] if r["ruleId"] == "s3_bucket_policy_public")
    assert critical["level"] == "error"
    assert critical["locations"][0]["logicalLocations"][0]["fullyQualifiedName"].startswith("arn:aws:s3:::")
    rule = run["tool"]["driver"]["rules"][critical["ruleIndex"]]
    assert rule["id"] == "s3_bucket_policy_public"
    assert rule["properties"]["security-severity"] == "9.5"


def test_html_escapes_attacker_controlled_strings(result):
    page = html.render(result)
    assert XSS not in page
    assert "&lt;img src=x onerror=" in page
    assert "Content-Security-Policy" in page
    assert "<script" not in page.lower()


def test_html_shows_counts(result):
    page = html.render(result)
    assert "0 / 1 / 0" in page  # pass / fail / error for the failing check


def test_terminal_handles_markup_in_resource_data(result):
    console = Console(record=True, width=200)
    terminal.render(result, console)
    text = console.export_text()
    assert "[bold]x[/]" in text  # printed literally, not interpreted
    assert "Posture score: 6.2/100" in text
