"""IAM fixes. Prefer reversible actions: deactivate (not delete) keys, and record
removed policy documents in ``extra`` so the audit log can restore them."""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from cloudlab import iam_policy
from cloudlab.fixes import FixResult


def deactivate_access_key(iam: Any, user: str, key_id: str, *, dry_run: bool = False) -> FixResult:
    action = "iam:UpdateAccessKey"
    keys = iam.list_access_keys(UserName=user).get("AccessKeyMetadata", [])
    key = next((k for k in keys if k["AccessKeyId"] == key_id), None)
    if key is None:
        return FixResult(False, action, key_id, f"Key no longer exists on {user}", dry_run)
    if key.get("Status") == "Inactive":
        return FixResult(False, action, key_id, "Key already inactive", dry_run)
    if not dry_run:
        iam.update_access_key(UserName=user, AccessKeyId=key_id, Status="Inactive")
    return FixResult(True, action, key_id, f"Deactivated key of {user} (kept for investigation)", dry_run)


def managed_policy_is_admin(iam: Any, policy_arn: str) -> bool:
    if iam_policy.is_admin_managed_policy_arn(policy_arn):
        return True
    policy = iam.get_policy(PolicyArn=policy_arn)["Policy"]
    version = iam.get_policy_version(PolicyArn=policy_arn, VersionId=policy["DefaultVersionId"])
    return iam_policy.is_full_admin(iam_policy.load_document(version["PolicyVersion"]["Document"]))


def detach_admin_user_policies(
    iam: Any, user: str, *, only_arns: Iterable[str] | None = None, dry_run: bool = False
) -> FixResult:
    action = "iam:DetachUserPolicy"
    wanted = set(only_arns) if only_arns is not None else None
    attached = iam.list_attached_user_policies(UserName=user).get("AttachedPolicies", [])
    targets = [
        p["PolicyArn"]
        for p in attached
        if (wanted is None or p["PolicyArn"] in wanted) and managed_policy_is_admin(iam, p["PolicyArn"])
    ]
    if not targets:
        return FixResult(False, action, user, "No admin managed policies attached", dry_run)
    if not dry_run:
        for arn in targets:
            iam.detach_user_policy(UserName=user, PolicyArn=arn)
    return FixResult(True, action, user, f"Detached {', '.join(targets)}", dry_run, {"detached": targets})


def delete_admin_inline_user_policies(
    iam: Any, user: str, *, only_names: Iterable[str] | None = None, dry_run: bool = False
) -> FixResult:
    action = "iam:DeleteUserPolicy"
    wanted = set(only_names) if only_names is not None else None
    removed: dict[str, Any] = {}
    for name in iam.list_user_policies(UserName=user).get("PolicyNames", []):
        if wanted is not None and name not in wanted:
            continue
        doc = iam_policy.load_document(iam.get_user_policy(UserName=user, PolicyName=name)["PolicyDocument"])
        if iam_policy.is_full_admin(doc):
            removed[name] = doc
    if not removed:
        return FixResult(False, action, user, "No admin inline policies", dry_run)
    if not dry_run:
        for name in removed:
            iam.delete_user_policy(UserName=user, PolicyName=name)
    return FixResult(
        True, action, user, f"Deleted inline {', '.join(removed)}", dry_run, {"deleted": removed}
    )
