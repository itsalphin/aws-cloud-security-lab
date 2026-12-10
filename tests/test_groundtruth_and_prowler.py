"""Ground-truth scoring and the Prowler comparison, on synthetic findings."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml

from cloudlab.benchmark import prowler
from cloudlab.core.models import Finding, Status
from cloudlab.groundtruth import scoring

ACCOUNT = "123456789012"
ROOT = Path(__file__).parents[1]

TRUTH = {
    "issues": [
        {
            "id": "GT-01",
            "title": "Public bucket policy",
            "category": "planted",
            "area": "s3",
            "resource": {"type": "AWS::S3::Bucket", "name": "cloudlab-public-{account_id}"},
            "detected_by": ["s3_bucket_policy_public"],
            "severity": "critical",
        },
        {
            "id": "GT-02",
            "title": "SSH open to the world",
            "category": "planted",
            "area": "network",
            "resource": {"type": "AWS::EC2::SecurityGroup", "name": "cloudlab-open-admin"},
            "detected_by": ["ec2_sg_admin_ports_open"],
            "severity": "high",
        },
        {
            "id": "GT-03",
            "title": "Public snapshot",
            "category": "planted",
            "area": "ec2",
            "resource": {"type": "AWS::EC2::Snapshot", "name": "cloudlab-public-snapshot"},
            "detected_by": ["ebs_snapshot_public"],
            "severity": "critical",
        },
        {
            "id": "GT-04",
            "title": "No Config recorder",
            "category": "accepted-risk",
            "area": "logging",
            "resource": {"type": "AWS::::Account", "name": "config-recorder/*"},
            "detected_by": ["config_recorder_enabled"],
            "severity": "medium",
        },
    ],
    "negatives": [
        {
            "id": "NEG-01",
            "title": "Demo bucket starts private",
            "resource": {"type": "AWS::S3::Bucket", "name": "cloudlab-demo-{account_id}"},
            "must_pass": ["s3_bucket_policy_public", "s3_bucket_public_access_block"],
        }
    ],
}


def f(check, status, rtype, rid, name=None, arn=None, region="us-east-1") -> Finding:
    return Finding(check, status, rtype, rid, region, "msg", arn, name)


FINDINGS = [
    f(
        "s3_bucket_policy_public",
        Status.FAIL,
        "AWS::S3::Bucket",
        f"cloudlab-public-{ACCOUNT}",
        f"cloudlab-public-{ACCOUNT}",
        f"arn:aws:s3:::cloudlab-public-{ACCOUNT}",
    ),
    f(
        "ec2_sg_admin_ports_open",
        Status.FAIL,
        "AWS::EC2::SecurityGroup",
        "sg-0aaa",
        "cloudlab-open-admin",
        f"arn:aws:ec2:us-east-1:{ACCOUNT}:security-group/sg-0aaa",
    ),
    f("ebs_snapshot_public", Status.ERROR, "AWS::EC2::Snapshot", "-"),
    f("config_recorder_enabled", Status.FAIL, "AWS::::Account", ACCOUNT, "config-recorder/us-east-1"),
    # a false positive on the negative control
    f(
        "s3_bucket_public_access_block",
        Status.FAIL,
        "AWS::S3::Bucket",
        f"cloudlab-demo-{ACCOUNT}",
        f"cloudlab-demo-{ACCOUNT}",
    ),
    # an unlabeled failure
    f("vpc_flow_logs_enabled", Status.FAIL, "AWS::EC2::VPC", "vpc-default", "default"),
]


@pytest.fixture
def truth(tmp_path) -> scoring.GroundTruth:
    path = tmp_path / "gt.yaml"
    path.write_text(yaml.safe_dump(TRUTH))
    return scoring.GroundTruth.load(path)


def test_detection_rates(truth):
    report = scoring.score(FINDINGS, truth, ACCOUNT)
    m = report.metrics
    assert m["detection_planted"] == {"detected": 2, "total": 3, "rate": 0.6667}
    assert m["detection_all"]["detected"] == 3
    gt3 = next(r for r in report.issues if r.issue.id == "GT-03")
    assert not gt3.detected
    assert gt3.not_evaluated == ["ebs_snapshot_public"]  # errored, so "not evaluated", not "clean"


def test_negative_control_false_positive_and_unlabeled(truth):
    report = scoring.score(FINDINGS, truth, ACCOUNT)
    assert [(c.id, x.check_id) for c, x in report.negative_false_positives] == [
        ("NEG-01", "s3_bucket_public_access_block")
    ]
    assert [x.check_id for x in report.unlabeled] == ["vpc_flow_logs_enabled"]
    assert report.metrics["final"] is False
    assert report.metrics["precision"] == round(3 / 4, 4)


def test_triage_resolves_unlabeled(truth):
    rules = [
        scoring.TriageRule(
            "vpc_flow_logs_enabled", "default", "true_positive", "default VPC, account default"
        )
    ]
    report = scoring.score(FINDINGS, truth, ACCOUNT, rules)
    assert report.unlabeled == []
    assert report.metrics["final"] is True
    assert report.metrics["true_positive_findings"] == 4


def test_markdown_flags_misses(truth):
    text = scoring.to_markdown(scoring.score(FINDINGS, truth, ACCOUNT))
    assert "**MISSED**" in text
    assert "not evaluated: ebs_snapshot_public" in text
    assert "2/3 = 66.7%" in text


def test_unknown_category_is_rejected(tmp_path):
    bad = json.loads(json.dumps(TRUTH))
    bad["issues"][0]["category"] = "oops"
    path = tmp_path / "bad.yaml"
    path.write_text(yaml.safe_dump(bad))
    with pytest.raises(ValueError, match="unknown category"):
        scoring.GroundTruth.load(path)


def test_repository_ground_truth_is_consistent(checks):
    """The real ground-truth.yaml: valid categories, known checks, >= 15 planted issues."""
    path = ROOT / "ground-truth.yaml"
    if not path.exists():
        pytest.skip("ground-truth.yaml not written yet")
    truth = scoring.GroundTruth.load(path)
    ids = [i.id for i in truth.issues] + [n.id for n in truth.negatives]
    assert len(ids) == len(set(ids))
    assert sum(1 for i in truth.issues if i.category == "planted") >= 15
    for issue in truth.issues:
        assert set(issue.detected_by) <= set(checks), issue.id
    for neg in truth.negatives:
        assert set(neg.must_pass) <= set(checks), neg.id


# ------------------------------------------------------------------------- Prowler
def ocsf(check: str, status: str, uid: str, name: str) -> dict:
    return {
        "status_code": status,
        "severity": "High",
        "status_detail": "detail",
        "metadata": {"event_code": check},
        "resources": [{"uid": uid, "name": name, "type": "AwsResource", "region": "us-east-1"}],
    }


def test_prowler_compare_resolves_sg_ids_through_our_inventory(truth, tmp_path):
    out = tmp_path / "prowler.ocsf.json"
    out.write_text(
        json.dumps(
            [
                ocsf(
                    "s3_bucket_public_access",
                    "FAIL",
                    f"arn:aws:s3:::cloudlab-public-{ACCOUNT}",
                    f"cloudlab-public-{ACCOUNT}",
                ),
                # Prowler names the SG by id; ground truth by name
                ocsf(
                    "ec2_securitygroup_allow_ingress_from_internet_to_tcp_port_22",
                    "FAIL",
                    f"arn:aws:ec2:us-east-1:{ACCOUNT}:security-group/sg-0aaa",
                    "sg-0aaa",
                ),
                ocsf(
                    "ec2_ebs_public_snapshot",
                    "FAIL",
                    f"arn:aws:ec2:us-east-1:{ACCOUNT}:snapshot/snap-1",
                    "snap-1",
                ),
                ocsf(
                    "s3_bucket_secure_transport_policy", "FAIL", "arn:aws:s3:::cloudlab-logs", "cloudlab-logs"
                ),
                ocsf("s3_bucket_public_access", "PASS", "arn:aws:s3:::other", "other"),
            ]
        )
    )
    mapping = {
        "GT-01": {
            "checks": ["s3_bucket_public_access", "s3_bucket_policy_public_write_access"],
            "resource": None,
        },
        "GT-02": {
            "checks": ["ec2_securitygroup_allow_ingress_from_internet_to_tcp_port_22"],
            "resource": None,
        },
        "GT-03": {"checks": ["ec2_ebs_public_snapshot"], "resource": "*"},
        "GT-04": {"checks": [], "resource": None},
    }
    ours = scoring.score(FINDINGS, truth, ACCOUNT)
    comparison = prowler.compare(
        truth, ours, prowler.load_ocsf([out]), mapping, ACCOUNT, our_findings=FINDINGS
    )
    rows = {r.issue_id: r for r in comparison.rows}
    assert rows["GT-01"].prowler and rows["GT-01"].cloudlab
    assert rows["GT-02"].prowler
    assert rows["GT-03"].prowler and not rows["GT-03"].cloudlab
    assert not rows["GT-04"].mapped
    summary = comparison.summary()
    assert summary["only_prowler"] == ["GT-03"]
    assert summary["prowler_fails_on_lab_resources_not_in_ground_truth"] == 1
    assert "s3_bucket_secure_transport_policy" in prowler.to_markdown(comparison)


def test_repository_prowler_mapping_covers_ground_truth():
    gt, mp = ROOT / "ground-truth.yaml", ROOT / "benchmarks" / "prowler-mapping.yaml"
    if not (gt.exists() and mp.exists()):
        pytest.skip("ground truth / mapping not written yet")
    truth = scoring.GroundTruth.load(gt)
    mapping = prowler.load_mapping(mp)
    assert {i.id for i in truth.issues} == set(mapping)
    known = set((ROOT / "benchmarks" / "prowler-checks.txt").read_text().split())
    for issue_id, entry in mapping.items():
        assert set(entry["checks"]) <= known, issue_id


def test_existing_account_mode_sets_skipped_issues_aside(tmp_path):
    data = json.loads(json.dumps(TRUTH))
    data["issues"][0]["dedicated_account_only"] = True  # GT-01, the public bucket policy
    path = tmp_path / "gt.yaml"
    path.write_text(yaml.safe_dump(data))
    truth = scoring.GroundTruth.load(path)
    assert truth.existing_account_skips() == {"GT-01"}

    report = scoring.score(FINDINGS, truth, ACCOUNT, skip=truth.existing_account_skips())
    assert [r.issue.id for r in report.skipped] == ["GT-01"]
    assert "GT-01" not in {r.issue.id for r in report.issues}
    assert report.metrics["detection_planted"]["total"] == 2
    # its finding is set aside: not a true positive, and not "unlabeled" either
    assert all(x.check_id != "s3_bucket_policy_public" for x in report.unlabeled)
    assert report.metrics["true_positive_findings"] == 2
    assert scoring.to_dict(report)["skipped"] == [{"id": "GT-01", "title": "Public bucket policy"}]
    assert "existing-account mode" in scoring.to_markdown(report)


def test_prowler_compare_leaves_out_skipped_issues(truth, tmp_path):
    out = tmp_path / "prowler.ocsf.json"
    out.write_text(
        json.dumps(
            [
                ocsf(
                    "s3_bucket_public_access",
                    "FAIL",
                    f"arn:aws:s3:::cloudlab-public-{ACCOUNT}",
                    f"cloudlab-public-{ACCOUNT}",
                ),
            ]
        )
    )
    mapping = {
        "GT-01": {"checks": ["s3_bucket_public_access"], "resource": None},
        "GT-02": {"checks": [], "resource": None},
        "GT-03": {"checks": [], "resource": None},
        "GT-04": {"checks": [], "resource": None},
    }
    ours = scoring.score(FINDINGS, truth, ACCOUNT, skip={"GT-01"})
    comparison = prowler.compare(
        truth, ours, prowler.load_ocsf([out]), mapping, ACCOUNT, our_findings=FINDINGS
    )
    assert "GT-01" not in {r.issue_id for r in comparison.rows}
    # Prowler's hit on the skipped issue is not reported as "outside ground truth" either
    assert comparison.summary()["prowler_fails_on_lab_resources_not_in_ground_truth"] == 0


def test_existing_account_mode_matches_terraform():
    """Issues marked dedicated_account_only are exactly the resources the stack skips."""
    import re

    data = yaml.safe_load((ROOT / "ground-truth.yaml").read_text())
    marked = {i["iac"]["resource"] for i in data["issues"] if i.get("dedicated_account_only")}
    tf = "\n".join(p.read_text() for p in sorted((ROOT / "terraform" / "vulnerable").glob("*.tf")))
    conditional = {
        f"{m.group(1)}.{m.group(2)}"
        for m in re.finditer(r'^resource "([a-z0-9_]+)" "([a-z0-9_]+)" \{\n(.*?)^\}', tf, re.M | re.S)
        if re.search(r"count\s*=\s*var\.existing_account_mode \? 0 : 1", m.group(3))
    }
    assert marked
    assert marked == conditional
