"""Pure parts of scripts/: suppression audit, TTR maths, IaC coverage, results collector."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import collect_results  # noqa: E402
import iac_coverage  # noqa: E402
import list_suppressions  # noqa: E402
import measure_ttr  # noqa: E402


def test_every_checkov_suppression_in_the_repo_is_documented():
    rows = list_suppressions.find(ROOT / "terraform")
    assert rows, "expected documented suppressions in the hardened stacks"
    assert list_suppressions.problems(rows) == []


def test_suppression_rules():
    rows = [
        ("terraform/secure/a.tf", 1, "CKV_AWS_1", "short"),
        ("terraform/vulnerable/b.tf", 2, "CKV_AWS_2", "a long enough reason for the rule here"),
    ]
    msgs = list_suppressions.problems(rows)
    assert any("too short" in m for m in msgs)
    assert any("vulnerable" in m for m in msgs)


def record(name: str, outcome: str, ttr: float | None, delivery: float | None = None) -> dict:
    return {
        "record_type": "cloudlab.remediation/v1",
        "outcome": outcome,
        "event": {"name": name},
        "ttr_seconds": ttr,
        "delivery_seconds": delivery,
    }


def test_ttr_summary_uses_only_remediated_records():
    records = [
        record("PutBucketPolicy", "remediated", 10.0, 7.0),
        record("PutBucketPolicy", "remediated", 20.0, 9.0),
        record("PutBucketPolicy", "no-op", 1.0),
        record("ModifyInstanceMetadataOptions", "not-implemented", 3.0),
        {"record_type": "something-else", "event": {"name": "PutBucketPolicy"}},
    ]
    attacks = [{"scenario": "s3-public", "observed_seconds": 12.5}]
    rows = {r["scenario"]: r for r in measure_ttr.summarize(records, attacks)["rows"]}
    s3 = rows["s3-public"]
    assert s3["ttr_seconds"] == {"n": 2, "median": 15.0, "min": 10.0, "max": 20.0}
    assert s3["delivery_seconds"]["median"] == 8.0
    assert s3["observed_seconds"]["n"] == 1
    assert s3["outcomes"] == ["no-op", "remediated"]
    assert rows["imds"]["ttr_seconds"]["n"] == 0
    assert rows["imds"]["outcomes"] == ["not-implemented"]
    assert "not-implemented" in measure_ttr.to_markdown(measure_ttr.summarize(records, attacks))


def test_ttr_summary_reports_exposure_only_where_measured():
    attacks = [
        {"scenario": "s3-public", "observed_seconds": 11.0, "exposed_seconds": 9.0},
        {"scenario": "s3-public", "observed_seconds": 12.0, "exposed_seconds": None},
        {"scenario": "sg-world", "observed_seconds": 4.0},
    ]
    summary = measure_ttr.summarize([], attacks)
    rows = {r["scenario"]: r for r in summary["rows"]}
    assert rows["s3-public"]["exposed_seconds"] == {"n": 1, "median": 9.0, "min": 9.0, "max": 9.0}
    assert rows["s3-public"]["observed_seconds"]["n"] == 2
    assert rows["sg-world"]["exposed_seconds"]["n"] == 0
    table = collect_results.ttr(summary)
    assert "| s3-public | 0 | - | - | 11.5 (n=2) | 9.0 (n=1) |" in table
    assert "| sg-world | 0 | - | - | 4.0 (n=1) | - |" in table


def test_iac_coverage_joins_on_resource_and_check():
    truth = {
        "issues": [
            {
                "id": "GT-A",
                "title": "a",
                "category": "planted",
                "iac": {"resource": "aws_x.a", "checkov": ["CKV_1"]},
            },
            {
                "id": "GT-B",
                "title": "b",
                "category": "planted",
                "iac": {"resource": "aws_x.b", "checkov": ["CKV_2"]},
            },
            {"id": "GT-C", "title": "c", "category": "planted"},
        ]
    }
    checkov = [
        {
            "check_type": "terraform",
            "results": {
                "failed_checks": [
                    {"resource": "aws_x.a", "check_id": "CKV_1"},
                    {
                        "resource": "aws_x.b",
                        "check_id": "CKV_9",
                    },  # a failure, but not the one that describes GT-B
                ]
            },
        }
    ]
    rows = {r["id"]: r for r in iac_coverage.coverage(truth, iac_coverage.failed_by_resource(checkov))}
    assert rows["GT-A"]["caught"] is True
    assert rows["GT-B"]["caught"] is False
    assert rows["GT-C"]["caught"] is None


def test_iac_coverage_matches_count_and_for_each_instances():
    checkov = {
        "check_type": "terraform",
        "results": {
            "failed_checks": [
                {"resource": "aws_x.a[0]", "check_id": "CKV_1"},
                {"resource": 'aws_x.b["key"]', "check_id": "CKV_2"},
            ]
        },
    }
    failed = iac_coverage.failed_by_resource(checkov)
    assert failed == {"aws_x.a": {"CKV_1"}, "aws_x.b": {"CKV_2"}}


def test_results_collector_never_invents_numbers(tmp_path, monkeypatch):
    monkeypatch.setattr(collect_results, "REPORTS", tmp_path)
    blocks = collect_results.blocks()
    assert set(blocks.values()) == {collect_results.NOT_YET}

    (tmp_path / "score.json").write_text(
        json.dumps(
            {
                "metrics": {
                    "detection_planted": {"detected": 24, "total": 25},
                    "detection_all": {"detected": 32, "total": 34},
                    "false_positives_on_negative_controls": 0,
                    "false_positives_from_triage": 0,
                    "precision": 1.0,
                    "untriaged_unlabeled_findings": 0,
                },
                "issues": [
                    {"id": "GT-11", "title": "Public snapshot", "category": "planted", "detected": False}
                ],
            }
        )
    )
    text = collect_results.blocks()["detection"]
    assert "24/25 (96.0%)" in text
    assert "GT-11" in text


def test_write_docs_replaces_only_marked_blocks(tmp_path):
    doc = tmp_path / "results.md"
    doc.write_text("intro\n<!-- results:ttr -->\nold\n<!-- /results:ttr -->\noutro\n")
    collect_results.write_docs(doc, {"ttr": "new table"})
    assert doc.read_text() == "intro\n<!-- results:ttr -->\nnew table\n<!-- /results:ttr -->\noutro\n"


@pytest.mark.parametrize(
    "script", sorted(p.name for p in (ROOT / "scripts").glob("*.py") if not p.name.startswith("_"))
)
def test_scripts_have_help(script):
    import subprocess

    result = subprocess.run(  # noqa: S603
        [sys.executable, str(ROOT / "scripts" / script), "--help"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert "usage" in result.stdout.lower()
