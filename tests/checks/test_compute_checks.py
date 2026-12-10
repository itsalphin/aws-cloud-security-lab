"""EC2 / EBS checks on moto, including the EXERCISE check (ebs_snapshot_public)."""

from __future__ import annotations

import pytest

from cloudlab.core.models import Status
from tests.conftest import client, run


def instance(tokens: str = "optional", stopped: bool = False) -> str:
    ec2 = client("ec2")
    image = ec2.describe_images()["Images"][0]["ImageId"]
    iid = ec2.run_instances(
        ImageId=image,
        MinCount=1,
        MaxCount=1,
        InstanceType="t3.micro",
        MetadataOptions={"HttpTokens": tokens, "HttpEndpoint": "enabled"},
    )["Instances"][0]["InstanceId"]
    if stopped:
        ec2.stop_instances(InstanceIds=[iid])
    return iid


def test_imdsv1_fails_imdsv2_passes(ctx, checks):
    v1 = instance("optional")
    v2 = instance("required")
    found = {f.resource_id: f for f in run(checks, "ec2_imdsv2_required", ctx)}
    assert found[v1].status is Status.FAIL
    assert found[v2].status is Status.PASS


def test_stopped_instances_are_still_evaluated(ctx, checks):
    iid = instance("optional", stopped=True)
    [finding] = run(checks, "ec2_imdsv2_required", ctx)
    assert (finding.resource_id, finding.status) == (iid, Status.FAIL)
    assert finding.details["state"] == "stopped"


def test_volume_encryption(ctx, checks):
    ec2 = client("ec2")
    plain = ec2.create_volume(AvailabilityZone="us-east-1a", Size=1, Encrypted=False)["VolumeId"]
    secret = ec2.create_volume(AvailabilityZone="us-east-1a", Size=1, Encrypted=True)["VolumeId"]
    found = {f.resource_id: f for f in run(checks, "ebs_volume_encrypted", ctx)}
    assert found[plain].status is Status.FAIL
    assert found[secret].status is Status.PASS


def test_ebs_default_encryption(ctx, checks):
    assert run(checks, "ebs_default_encryption", ctx)[0].status is Status.FAIL
    client("ec2").enable_ebs_encryption_by_default()
    ctx._memo.clear()
    assert run(checks, "ebs_default_encryption", ctx)[0].status is Status.PASS


# ------------------------------------------------------------------------ EXERCISE
def snapshots(public: bool) -> str:
    ec2 = client("ec2")
    vol = ec2.create_volume(AvailabilityZone="us-east-1a", Size=1)["VolumeId"]
    snap = ec2.create_snapshot(VolumeId=vol)["SnapshotId"]
    if public:
        ec2.modify_snapshot_attribute(
            SnapshotId=snap, Attribute="createVolumePermission", OperationType="add", GroupNames=["all"]
        )
    return snap


@pytest.mark.exercise
@pytest.mark.xfail(raises=NotImplementedError, strict=True, reason="EXERCISE: docs/exercises.md #1")
def test_exercise_public_snapshot_fails(ctx, checks):
    public = snapshots(public=True)
    found = {f.resource_id: f for f in checks["ebs_snapshot_public"].detect(ctx)}
    assert found[public].status is Status.FAIL
    assert found[public].resource_arn == f"arn:aws:ec2:us-east-1::snapshot/{public}"


@pytest.mark.exercise
@pytest.mark.xfail(raises=NotImplementedError, strict=True, reason="EXERCISE: docs/exercises.md #1")
def test_exercise_private_snapshot_passes(ctx, checks):
    private = snapshots(public=False)
    found = {f.resource_id: f for f in checks["ebs_snapshot_public"].detect(ctx)}
    assert found[private].status is Status.PASS


def test_unimplemented_exercise_check_reports_error_not_pass(ctx, checks):
    """Until the exercise is done, the scanner must say "could not evaluate", never PASS."""
    from cloudlab.scanner import run_check

    snapshots(public=True)
    run_result = run_check(ctx, checks["ebs_snapshot_public"])
    if run_result.status == "ERROR":
        assert "Not implemented" in run_result.findings[0].message
    else:  # exercise completed
        assert run_result.status == "FAIL"
