"""CLI behaviour, including the safety rails on `remediate`."""

from __future__ import annotations

import json
from datetime import UTC, datetime

import pytest

from cloudlab.cli import main
from cloudlab.core.models import Finding, Status
from cloudlab.report import json_report
from cloudlab.scanner import CheckRun, ScanResult
from tests.conftest import ACCOUNT, client

T0 = datetime(2026, 12, 10, 10, 0, tzinfo=UTC)
BUCKET = f"cloudlab-demo-{ACCOUNT}"


def test_list_checks_markdown(capsys):
    assert main(["list-checks", "--format", "markdown"]) == 0
    out = capsys.readouterr().out
    assert "| `s3_bucket_policy_public` | critical |" in out


def test_list_checks_json(capsys):
    assert main(["list-checks", "--format", "json"]) == 0
    assert len(json.loads(capsys.readouterr().out)) >= 30


def test_explain(capsys):
    assert main(["explain", "ec2_imdsv2_required"]) == 0
    assert "5.6" in capsys.readouterr().out


def test_unknown_check_is_an_error():
    with pytest.raises(SystemExit, match="unknown check"):
        main(["explain", "no_such_check"])


def write_scan(tmp_path, checks, account=ACCOUNT, findings=None):
    findings = findings or [
        Finding(
            "s3_bucket_policy_public",
            Status.FAIL,
            "AWS::S3::Bucket",
            BUCKET,
            "us-east-1",
            "public",
            f"arn:aws:s3:::{BUCKET}",
            BUCKET,
        )
    ]
    result = ScanResult(
        account, "aws", ["us-east-1"], T0, T0, [CheckRun(checks["s3_bucket_policy_public"], findings, 1)]
    )
    return str(json_report.write(result, tmp_path / "scan.json"))


def public_bucket(tagged: bool = True):
    s3 = client("s3")
    s3.create_bucket(Bucket=BUCKET)
    if tagged:
        s3.put_bucket_tagging(Bucket=BUCKET, Tagging={"TagSet": [{"Key": "lab", "Value": "true"}]})
    s3.put_bucket_policy(
        Bucket=BUCKET,
        Policy=json.dumps(
            {
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": "*",
                        "Action": "s3:GetObject",
                        "Resource": f"arn:aws:s3:::{BUCKET}/*",
                    }
                ]
            }
        ),
    )
    return s3


def test_remediate_is_dry_run_by_default(aws, checks, tmp_path, capsys):
    s3 = public_bucket()
    log = tmp_path / "rem.jsonl"
    assert main(["remediate", "--scan", write_scan(tmp_path, checks), "--log", str(log)]) == 0
    assert s3.get_bucket_policy(Bucket=BUCKET)  # unchanged
    record = json.loads(log.read_text().splitlines()[0])
    assert record["outcome"] == "would-remediate"


def test_apply_requires_expect_account(aws, checks, tmp_path):
    public_bucket()
    assert main(["remediate", "--scan", write_scan(tmp_path, checks), "--apply"]) == 1
    assert (
        main(
            [
                "remediate",
                "--scan",
                write_scan(tmp_path, checks),
                "--apply",
                "--expect-account",
                "999999999999",
            ]
        )
        == 1
    )


def test_refuses_scan_from_another_account(aws, checks, tmp_path):
    public_bucket()
    scan = write_scan(tmp_path, checks, account="999999999999")
    assert main(["remediate", "--scan", scan, "--apply", "--expect-account", ACCOUNT]) == 1


def test_apply_fixes_tagged_and_skips_untagged(aws, checks, tmp_path):
    s3 = public_bucket(tagged=False)
    log = tmp_path / "rem.jsonl"
    scan = write_scan(tmp_path, checks)
    assert main(["remediate", "--scan", scan, "--apply", "--expect-account", ACCOUNT, "--log", str(log)]) == 0
    assert json.loads(log.read_text().splitlines()[-1])["outcome"] == "skipped"
    s3.put_bucket_tagging(Bucket=BUCKET, Tagging={"TagSet": [{"Key": "lab", "Value": "true"}]})
    assert main(["remediate", "--scan", scan, "--apply", "--expect-account", ACCOUNT, "--log", str(log)]) == 0
    assert json.loads(log.read_text().splitlines()[-1])["outcome"] == "remediated"
    with pytest.raises(Exception, match="NoSuchBucketPolicy"):
        s3.get_bucket_policy(Bucket=BUCKET)


def test_scan_command_writes_all_formats(aws, tmp_path, capsys):
    prefix = tmp_path / "out" / "scan"
    code = main(
        ["scan", "--check", "s3_bucket_versioning", "--out", str(prefix), "--format", "json", "sarif", "html"]
    )
    assert code == 0
    for suffix in (".json", ".sarif", ".html"):
        assert prefix.with_suffix(suffix).exists()


def test_fail_on_threshold(aws, tmp_path):
    client("s3").create_bucket(Bucket="cloudlab-unversioned")
    args = ["scan", "--check", "s3_bucket_versioning", "--out", str(tmp_path / "s"), "--format", "json"]
    assert main([*args, "--fail-on", "high"]) == 0  # versioning is low severity
    assert main([*args, "--fail-on", "low"]) == 2


def test_score_command(tmp_path, checks, capsys, monkeypatch):
    scan = write_scan(tmp_path, checks)
    gt = tmp_path / "gt.yaml"
    gt.write_text(
        "issues:\n"
        "  - id: GT-01\n    title: Public bucket\n    category: planted\n    area: s3\n"
        "    resource: {type: 'AWS::S3::Bucket', name: 'cloudlab-demo-{account_id}'}\n"
        "    detected_by: [s3_bucket_policy_public]\n    severity: critical\n"
    )
    out = tmp_path / "score.json"
    assert (
        main(
            [
                "score",
                "--scan",
                scan,
                "--ground-truth",
                str(gt),
                "--triage",
                str(tmp_path / "none.yaml"),
                "--json",
                str(out),
            ]
        )
        == 0
    )
    assert json.loads(out.read_text())["metrics"]["detection_planted"]["rate"] == 1.0


def test_score_existing_account_flag(tmp_path, checks):
    scan = write_scan(tmp_path, checks)
    gt = tmp_path / "gt.yaml"
    gt.write_text(
        "issues:\n"
        "  - id: GT-01\n    title: Public bucket\n    category: planted\n    area: s3\n"
        "    resource: {type: 'AWS::S3::Bucket', name: 'cloudlab-demo-{account_id}'}\n"
        "    detected_by: [s3_bucket_policy_public]\n    severity: critical\n"
        "    dedicated_account_only: true\n"
    )
    out = tmp_path / "score.json"
    args = ["score", "--scan", scan, "--ground-truth", str(gt), "--triage", str(tmp_path / "none.yaml")]
    assert main([*args, "--json", str(out), "--existing-account"]) == 0
    data = json.loads(out.read_text())
    assert data["metrics"]["detection_planted"]["total"] == 0
    assert data["skipped"] == [{"id": "GT-01", "title": "Public bucket"}]
    assert data["unlabeled"] == []


def test_exception_tag_blocks_fix_unless_overridden(aws, checks, tmp_path):
    s3 = public_bucket(tagged=True)
    s3.put_bucket_tagging(
        Bucket=BUCKET,
        Tagging={
            "TagSet": [
                {"Key": "lab", "Value": "true"},
                {"Key": "cloudlab:exception-until", "Value": "2099-01-01"},
                {"Key": "cloudlab:exception-reason", "Value": "planted for scanner ground truth"},
            ]
        },
    )
    log = tmp_path / "rem.jsonl"
    scan = write_scan(tmp_path, checks)
    base = ["remediate", "--scan", scan, "--apply", "--expect-account", ACCOUNT, "--log", str(log)]
    # 2099 is far beyond the 30-day maximum, so this exception is invalid and ignored
    assert main(base) == 0
    assert json.loads(log.read_text().splitlines()[-1])["outcome"] == "remediated"


def test_live_exception_needs_ignore_exceptions(aws, checks, tmp_path):
    from datetime import UTC, datetime, timedelta

    s3 = public_bucket(tagged=True)
    until = (datetime.now(UTC) + timedelta(days=3)).strftime("%Y-%m-%d")
    s3.put_bucket_tagging(
        Bucket=BUCKET,
        Tagging={
            "TagSet": [
                {"Key": "lab", "Value": "true"},
                {"Key": "cloudlab:exception-until", "Value": until},
                {"Key": "cloudlab:exception-reason", "Value": "planted for scanner ground truth"},
            ]
        },
    )
    log = tmp_path / "rem.jsonl"
    scan = write_scan(tmp_path, checks)
    base = ["remediate", "--scan", scan, "--apply", "--expect-account", ACCOUNT, "--log", str(log)]
    assert main(base) == 0
    first = json.loads(log.read_text().splitlines()[-1])
    assert first["outcome"] == "skipped"
    assert "exception active" in first["reason"]
    s3.get_bucket_policy(Bucket=BUCKET)  # still there

    assert main([*base, "--ignore-exceptions"]) == 0
    second = json.loads(log.read_text().splitlines()[-1])
    assert second["outcome"] == "remediated"
    assert second["exception_overridden"] is True
    with pytest.raises(Exception, match="NoSuchBucketPolicy"):
        s3.get_bucket_policy(Bucket=BUCKET)


def test_ignore_exceptions_never_widens_scope(aws, checks, tmp_path):
    public_bucket(tagged=False)
    log = tmp_path / "rem.jsonl"
    scan = write_scan(tmp_path, checks)
    args = ["remediate", "--scan", scan, "--apply", "--expect-account", ACCOUNT, "--log", str(log)]
    assert main([*args, "--ignore-exceptions"]) == 0
    record = json.loads(log.read_text().splitlines()[-1])
    assert record["outcome"] == "skipped"
    assert "out of scope" in record["reason"]
