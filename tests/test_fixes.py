"""Shared fixes: idempotent, surgical, and dry-run never mutates."""

from __future__ import annotations

import json

import pytest

from cloudlab.fixes import cloudtrail as ct_fixes
from cloudlab.fixes import ec2 as ec2_fixes
from cloudlab.fixes import iam as iam_fixes
from cloudlab.fixes import s3 as s3_fixes
from tests.conftest import client


def test_enable_pab_idempotent(aws):
    s3 = client("s3")
    s3.create_bucket(Bucket="cloudlab-b")
    dry = s3_fixes.enable_bucket_public_access_block(s3, "cloudlab-b", dry_run=True)
    assert dry.changed and dry.dry_run
    with pytest.raises(Exception, match="NoSuchPublicAccessBlockConfiguration"):
        s3.get_public_access_block(Bucket="cloudlab-b")
    assert s3_fixes.enable_bucket_public_access_block(s3, "cloudlab-b").changed
    assert not s3_fixes.enable_bucket_public_access_block(s3, "cloudlab-b").changed


def test_remove_public_statements_deletes_policy_when_nothing_left(aws):
    s3 = client("s3")
    s3.create_bucket(Bucket="cloudlab-b")
    policy = {
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"AWS": "*"},
                "Action": "s3:GetObject",
                "Resource": "arn:aws:s3:::cloudlab-b/*",
            }
        ]
    }
    s3.put_bucket_policy(Bucket="cloudlab-b", Policy=json.dumps(policy))
    result = s3_fixes.remove_public_policy_statements(s3, "cloudlab-b")
    assert result.action == "s3:DeleteBucketPolicy"
    assert result.extra["removed_statements"] == policy["Statement"]
    assert not s3_fixes.remove_public_policy_statements(s3, "cloudlab-b").changed


def test_versioning_fix(aws):
    s3 = client("s3")
    s3.create_bucket(Bucket="cloudlab-b")
    assert s3_fixes.enable_versioning(s3, "cloudlab-b", dry_run=True).changed
    assert "Status" not in s3.get_bucket_versioning(Bucket="cloudlab-b")
    assert s3_fixes.enable_versioning(s3, "cloudlab-b").changed
    assert not s3_fixes.enable_versioning(s3, "cloudlab-b").changed


def _sg(*perms):
    ec2 = client("ec2")
    vpc = ec2.create_vpc(CidrBlock="10.42.0.0/16")["Vpc"]["VpcId"]
    gid = ec2.create_security_group(GroupName="g", Description="g", VpcId=vpc)["GroupId"]
    ec2.authorize_security_group_ingress(GroupId=gid, IpPermissions=list(perms))
    return ec2, gid


def test_revoke_world_ingress_ipv4_and_ipv6(aws):
    ec2, gid = _sg(
        {
            "IpProtocol": "tcp",
            "FromPort": 22,
            "ToPort": 22,
            "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
            "Ipv6Ranges": [{"CidrIpv6": "::/0"}],
        },
        {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "10.0.0.0/8"}]},
    )
    dry = ec2_fixes.revoke_world_ingress(ec2, gid, dry_run=True)
    assert dry.changed and len(dry.extra["revoked"]) == 1
    result = ec2_fixes.revoke_world_ingress(ec2, gid)
    assert result.changed
    perms = ec2.describe_security_groups(GroupIds=[gid])["SecurityGroups"][0]["IpPermissions"]
    assert [r["CidrIp"] for p in perms for r in p.get("IpRanges", [])] == ["10.0.0.0/8"]
    assert not any(p.get("Ipv6Ranges") for p in perms)
    assert not ec2_fixes.revoke_world_ingress(ec2, gid).changed


def test_revoke_respects_allowed_ports_but_not_port_ranges(aws):
    ec2, gid = _sg(
        {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
        {"IpProtocol": "tcp", "FromPort": 80, "ToPort": 443, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
    )
    result = ec2_fixes.revoke_world_ingress(ec2, gid, allowed_public_ports=(443,))
    assert [r["FromPort"] for r in result.extra["revoked"]] == [80]


def test_make_snapshot_private(aws):
    ec2 = client("ec2")
    vol = ec2.create_volume(AvailabilityZone="us-east-1a", Size=1)["VolumeId"]
    snap = ec2.create_snapshot(VolumeId=vol)["SnapshotId"]
    assert not ec2_fixes.make_snapshot_private(ec2, snap).changed
    ec2.modify_snapshot_attribute(
        SnapshotId=snap, Attribute="createVolumePermission", OperationType="add", GroupNames=["all"]
    )
    assert ec2_fixes.make_snapshot_private(ec2, snap).changed
    assert not ec2_fixes.make_snapshot_private(ec2, snap).changed


def test_access_key_deactivation(aws):
    iam = client("iam")
    iam.create_user(UserName="u")
    key = iam.create_access_key(UserName="u")["AccessKey"]["AccessKeyId"]
    assert iam_fixes.deactivate_access_key(iam, "u", key, dry_run=True).changed
    assert iam.list_access_keys(UserName="u")["AccessKeyMetadata"][0]["Status"] == "Active"
    assert iam_fixes.deactivate_access_key(iam, "u", key).changed
    assert not iam_fixes.deactivate_access_key(iam, "u", key).changed
    assert not iam_fixes.deactivate_access_key(iam, "u", "AKIAIOSFODNN7EXAMPLE").changed


def test_detach_customer_admin_policy(aws):
    iam = client("iam")
    iam.create_user(UserName="u")
    doc = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}
    arn = iam.create_policy(PolicyName="custom-admin", PolicyDocument=json.dumps(doc))["Policy"]["Arn"]
    iam.attach_user_policy(UserName="u", PolicyArn=arn)
    assert (
        iam_fixes.detach_admin_user_policies(iam, "u", only_arns=["arn:aws:iam::aws:policy/Other"]).changed
        is False
    )
    assert iam_fixes.detach_admin_user_policies(iam, "u").extra["detached"] == [arn]


def test_log_file_validation_fix(aws):
    client("s3").create_bucket(Bucket="trail-logs")
    ct = client("cloudtrail")
    ct.create_trail(Name="cloudlab-trail", S3BucketName="trail-logs")
    assert ct_fixes.enable_log_file_validation(ct, "cloudlab-trail").changed
    assert not ct_fixes.enable_log_file_validation(ct, "cloudlab-trail").changed


# ------------------------------------------------------------------------ EXERCISE
def _instance(tokens: str) -> tuple:
    ec2 = client("ec2")
    image = ec2.describe_images()["Images"][0]["ImageId"]
    iid = ec2.run_instances(
        ImageId=image, MinCount=1, MaxCount=1, InstanceType="t3.micro", MetadataOptions={"HttpTokens": tokens}
    )["Instances"][0]["InstanceId"]
    return ec2, iid


def _tokens(ec2, iid) -> str:
    return ec2.describe_instances(InstanceIds=[iid])["Reservations"][0]["Instances"][0]["MetadataOptions"][
        "HttpTokens"
    ]


@pytest.mark.exercise
@pytest.mark.xfail(raises=NotImplementedError, strict=True, reason="EXERCISE: docs/exercises.md #2")
def test_require_imdsv2_fixes_and_is_idempotent(aws):
    ec2, iid = _instance("optional")
    first = ec2_fixes.require_imdsv2(ec2, iid)
    assert first.changed and first.action == "ec2:ModifyInstanceMetadataOptions"
    assert _tokens(ec2, iid) == "required"
    assert not ec2_fixes.require_imdsv2(ec2, iid).changed


@pytest.mark.exercise
@pytest.mark.xfail(raises=NotImplementedError, strict=True, reason="EXERCISE: docs/exercises.md #2")
def test_require_imdsv2_dry_run_changes_nothing(aws):
    ec2, iid = _instance("optional")
    result = ec2_fixes.require_imdsv2(ec2, iid, dry_run=True)
    assert result.changed and result.dry_run
    assert _tokens(ec2, iid) == "optional"
