"""S3 fixes. Every function is idempotent and supports dry-run."""

from __future__ import annotations

import json
from typing import Any

from cloudlab import iam_policy
from cloudlab.fixes import FixResult, client_error_code

PAB_ALL_ON = {
    "BlockPublicAcls": True,
    "IgnorePublicAcls": True,
    "BlockPublicPolicy": True,
    "RestrictPublicBuckets": True,
}


def enable_bucket_public_access_block(s3: Any, bucket: str, *, dry_run: bool = False) -> FixResult:
    action = "s3:PutBucketPublicAccessBlock"
    try:
        current = s3.get_public_access_block(Bucket=bucket)["PublicAccessBlockConfiguration"]
    except Exception as exc:
        if client_error_code(exc) != "NoSuchPublicAccessBlockConfiguration":
            raise
        current = {}
    off = [k for k in PAB_ALL_ON if not current.get(k)]
    if not off:
        return FixResult(False, action, bucket, "Block Public Access already fully on", dry_run)
    if not dry_run:
        s3.put_public_access_block(Bucket=bucket, PublicAccessBlockConfiguration=PAB_ALL_ON)
    return FixResult(True, action, bucket, f"Turned on {', '.join(off)}", dry_run, {"flags_enabled": off})


def remove_public_policy_statements(s3: Any, bucket: str, *, dry_run: bool = False) -> FixResult:
    """Surgically remove statements that grant Principal "*" without a restricting
    condition. Other statements stay. The removed statements are returned in
    ``extra`` so the audit log holds everything needed to restore them."""
    try:
        policy = json.loads(s3.get_bucket_policy(Bucket=bucket)["Policy"])
    except Exception as exc:
        if client_error_code(exc) == "NoSuchBucketPolicy":
            return FixResult(False, "s3:PutBucketPolicy", bucket, "No bucket policy", dry_run)
        raise
    keep: list[Any] = []
    removed: list[tuple[int, Any]] = []
    for index, statement in enumerate(iam_policy.statements(policy)):
        if iam_policy.statement_is_public(statement):
            removed.append((index, statement))
        else:
            keep.append(statement)
    if not removed:
        return FixResult(False, "s3:PutBucketPolicy", bucket, "No public statements", dry_run)
    labels = [iam_policy.statement_label(s, i) for i, s in removed]
    action = "s3:PutBucketPolicy" if keep else "s3:DeleteBucketPolicy"
    if not dry_run:
        if keep:
            s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({**policy, "Statement": keep}))
        else:
            s3.delete_bucket_policy(Bucket=bucket)
    return FixResult(
        True,
        action,
        bucket,
        f"Removed public statement(s): {', '.join(labels)}",
        dry_run,
        {"removed_statements": [dict(s) for _, s in removed]},
    )


def enable_versioning(s3: Any, bucket: str, *, dry_run: bool = False) -> FixResult:
    action = "s3:PutBucketVersioning"
    status = s3.get_bucket_versioning(Bucket=bucket).get("Status")
    if status == "Enabled":
        return FixResult(False, action, bucket, "Versioning already enabled", dry_run)
    if not dry_run:
        s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    return FixResult(True, action, bucket, f"Versioning {status or 'never enabled'} -> Enabled", dry_run)


def disable_acls(s3: Any, bucket: str, *, dry_run: bool = False) -> FixResult:
    """Modern fix for ACL exposure: reset the bucket ACL to private, then set Object
    Ownership to BucketOwnerEnforced so *no* ACL (bucket or object) grants access."""
    action = "s3:PutBucketAcl+s3:PutBucketOwnershipControls"
    try:
        rules = s3.get_bucket_ownership_controls(Bucket=bucket)["OwnershipControls"]["Rules"]
        ownership = rules[0]["ObjectOwnership"] if rules else "ObjectWriter"
    except Exception as exc:
        if client_error_code(exc) != "OwnershipControlsNotFoundError":
            raise
        ownership = "ObjectWriter"
    if ownership == "BucketOwnerEnforced":
        return FixResult(False, action, bucket, "ACLs already disabled", dry_run)
    if not dry_run:
        s3.put_bucket_acl(Bucket=bucket, ACL="private")
        s3.put_bucket_ownership_controls(
            Bucket=bucket,
            OwnershipControls={"Rules": [{"ObjectOwnership": "BucketOwnerEnforced"}]},
        )
    return FixResult(True, action, bucket, f"Object Ownership {ownership} -> BucketOwnerEnforced", dry_run)
