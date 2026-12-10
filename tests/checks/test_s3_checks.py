"""S3 checks on moto. Each check gets a failing and a passing resource."""

from __future__ import annotations

import json

import pytest

from cloudlab.core.models import Status
from tests.conftest import ACCOUNT, by_name, client, run

PAB_ON = {
    "BlockPublicAcls": True,
    "IgnorePublicAcls": True,
    "BlockPublicPolicy": True,
    "RestrictPublicBuckets": True,
}


def bucket(name: str, policy: dict | None = None, pab: dict | None = None):
    s3 = client("s3")
    s3.create_bucket(Bucket=name)
    if pab is not None:
        s3.put_public_access_block(Bucket=name, PublicAccessBlockConfiguration=pab)
    if policy is not None:
        s3.put_bucket_policy(Bucket=name, Policy=json.dumps(policy))
    return s3


def public_read(name: str, **extra) -> dict:
    statement = {
        "Sid": "PublicRead",
        "Effect": "Allow",
        "Principal": "*",
        "Action": "s3:GetObject",
        "Resource": f"arn:aws:s3:::{name}/*",
        **extra,
    }
    return {"Version": "2012-10-17", "Statement": [statement]}


def tls_only(name: str) -> dict:
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "DenyInsecureTransport",
                "Effect": "Deny",
                "Principal": "*",
                "Action": "s3:*",
                "Resource": [f"arn:aws:s3:::{name}", f"arn:aws:s3:::{name}/*"],
                "Condition": {"Bool": {"aws:SecureTransport": "false"}},
            }
        ],
    }


# ------------------------------------------------------------------- bucket policy
def test_public_policy_fails_private_passes(ctx, checks):
    bucket("cloudlab-public", public_read("cloudlab-public"))
    bucket("cloudlab-nopolicy")
    vpce = public_read("cloudlab-vpce", Condition={"StringEquals": {"aws:SourceVpce": "vpce-0abc"}})
    bucket("cloudlab-vpce", vpce)
    found = by_name(run(checks, "s3_bucket_policy_public", ctx))
    assert found["cloudlab-public"].status is Status.FAIL
    assert found["cloudlab-public"].details["public_statements"] == ["PublicRead"]
    assert found["cloudlab-nopolicy"].status is Status.PASS
    assert found["cloudlab-vpce"].status is Status.PASS  # negative control: pinned to a VPC endpoint


def test_public_policy_neutralised_by_restrict_public_buckets_is_latent(ctx, checks):
    s3 = bucket("cloudlab-latent", public_read("cloudlab-latent"))
    s3.put_public_access_block(Bucket="cloudlab-latent", PublicAccessBlockConfiguration=PAB_ON)
    finding = by_name(run(checks, "s3_bucket_policy_public", ctx))["cloudlab-latent"]
    assert finding.status is Status.PASS
    assert finding.details["latent_public_statements"] == ["PublicRead"]


def test_public_policy_remediation_is_idempotent(ctx, checks):
    s3 = bucket("cloudlab-public", public_read("cloudlab-public"))
    check = checks["s3_bucket_policy_public"]
    [finding] = run(checks, "s3_bucket_policy_public", ctx)
    assert check.remediate(ctx, finding, dry_run=True).changed
    assert s3.get_bucket_policy(Bucket="cloudlab-public")  # dry-run changed nothing
    assert check.remediate(ctx, finding, dry_run=False).changed
    assert not check.remediate(ctx, finding, dry_run=False).changed


# --------------------------------------------------------------- public access block
def test_bucket_pab(ctx, checks):
    bucket("cloudlab-open")
    bucket("cloudlab-blocked", pab=PAB_ON)
    found = by_name(run(checks, "s3_bucket_public_access_block", ctx))
    assert found["cloudlab-open"].status is Status.FAIL
    assert len(found["cloudlab-open"].details["flags_off"]) == 4
    assert found["cloudlab-blocked"].status is Status.PASS


def test_account_pab_makes_bucket_flags_effective(ctx, checks):
    bucket("cloudlab-open")
    assert run(checks, "s3_account_public_access_block", ctx)[0].status is Status.FAIL
    client("s3control").put_public_access_block(AccountId=ACCOUNT, PublicAccessBlockConfiguration=PAB_ON)
    ctx._memo.clear()
    assert run(checks, "s3_account_public_access_block", ctx)[0].status is Status.PASS
    assert run(checks, "s3_bucket_public_access_block", ctx)[0].status is Status.PASS


# ----------------------------------------------------------------------- TLS only
def test_tls_only(ctx, checks):
    bucket("cloudlab-tls", tls_only("cloudlab-tls"))
    bucket("cloudlab-plain")
    found = by_name(run(checks, "s3_bucket_tls_only", ctx))
    assert found["cloudlab-tls"].status is Status.PASS
    assert found["cloudlab-plain"].status is Status.FAIL


# ---------------------------------------------------------------------- versioning
def test_versioning_and_fix(ctx, checks):
    s3 = bucket("cloudlab-versioned")
    s3.put_bucket_versioning(Bucket="cloudlab-versioned", VersioningConfiguration={"Status": "Enabled"})
    bucket("cloudlab-unversioned")
    found = by_name(run(checks, "s3_bucket_versioning", ctx))
    assert found["cloudlab-versioned"].status is Status.PASS
    assert found["cloudlab-unversioned"].status is Status.FAIL
    fix = checks["s3_bucket_versioning"].remediate(ctx, found["cloudlab-unversioned"], dry_run=False)
    assert fix.changed
    assert s3.get_bucket_versioning(Bucket="cloudlab-unversioned")["Status"] == "Enabled"


# ------------------------------------------------------------------------- ACLs
def test_public_object_acl(ctx, checks):
    s3 = bucket("cloudlab-acl")
    s3.put_bucket_ownership_controls(
        Bucket="cloudlab-acl", OwnershipControls={"Rules": [{"ObjectOwnership": "ObjectWriter"}]}
    )
    s3.put_object(Bucket="cloudlab-acl", Key="private.txt", Body=b"dummy")
    s3.put_object(Bucket="cloudlab-acl", Key="public.txt", Body=b"dummy", ACL="public-read")
    s3e = bucket("cloudlab-enforced")
    s3e.put_bucket_ownership_controls(
        Bucket="cloudlab-enforced", OwnershipControls={"Rules": [{"ObjectOwnership": "BucketOwnerEnforced"}]}
    )
    found = by_name(run(checks, "s3_object_public_acl", ctx))
    assert found["cloudlab-acl"].status is Status.FAIL
    assert found["cloudlab-acl"].details["public_objects"] == ["public.txt"]
    assert found["cloudlab-enforced"].status is Status.PASS


def test_disable_acls_fix(ctx, checks):
    s3 = bucket("cloudlab-acl")
    s3.put_object(Bucket="cloudlab-acl", Key="public.txt", Body=b"dummy", ACL="public-read")
    [finding] = run(checks, "s3_object_public_acl", ctx)
    assert finding.status is Status.FAIL
    fix = checks["s3_object_public_acl"].remediate(ctx, finding, dry_run=False)
    assert fix.changed
    rules = s3.get_bucket_ownership_controls(Bucket="cloudlab-acl")["OwnershipControls"]["Rules"]
    assert rules[0]["ObjectOwnership"] == "BucketOwnerEnforced"


# ------------------------------------------------------------------ access logging
def test_access_logging_and_log_sink_exemption(ctx, checks):
    s3 = bucket("cloudlab-logs")
    s3.put_bucket_acl(Bucket="cloudlab-logs", ACL="log-delivery-write")
    bucket("cloudlab-app")
    s3.put_bucket_logging(
        Bucket="cloudlab-app",
        BucketLoggingStatus={"LoggingEnabled": {"TargetBucket": "cloudlab-logs", "TargetPrefix": "app/"}},
    )
    bucket("cloudlab-nolog")
    found = by_name(run(checks, "s3_bucket_access_logging", ctx))
    assert found["cloudlab-app"].status is Status.PASS
    assert found["cloudlab-logs"].status is Status.PASS
    assert found["cloudlab-logs"].details["exempt"] is True
    assert found["cloudlab-nolog"].status is Status.FAIL


@pytest.mark.parametrize(
    "check_id", ["s3_bucket_policy_public", "s3_bucket_tls_only", "s3_object_public_acl"]
)
def test_no_buckets_no_findings(ctx, checks, check_id):
    assert run(checks, check_id, ctx) == []
