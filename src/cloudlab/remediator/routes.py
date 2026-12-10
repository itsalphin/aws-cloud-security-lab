"""Turn a CloudTrail event (as delivered by EventBridge) into remediation actions.

The EventBridge rule only matches on eventSource/eventName (see
terraform/remediation/event-pattern.json). Everything finer - "is this rule world-open?",
"is this policy admin?" - is decided here and in the fixes, where it is unit-tested,
instead of in event patterns that are hard to test.

CloudTrail request shapes differ between APIs (EC2 uses ``groupId``,
``ipPermissions.items[]``; newer APIs wrap parameters in ``...Request`` objects), so
identifiers are looked up by key name anywhere inside requestParameters.
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any

from cloudlab.remediator.settings import Settings

WORLD = {"0.0.0.0/0", "::/0"}


@dataclass(frozen=True)
class Action:
    route: str  # stable name used in audit records and docs
    tag_kind: str  # see tags.fetch
    resource_id: str
    region: str
    fix: str  # key in handler.FIXES
    params: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class Routing:
    actions: list[Action]
    skip_reason: str | None = None


def walk(obj: Any) -> Iterator[tuple[str, Any]]:
    """Yield every (key, value) pair in a nested dict/list structure."""
    if isinstance(obj, dict):
        for key, value in obj.items():
            yield str(key), value
            yield from walk(value)
    elif isinstance(obj, list):
        for item in obj:
            yield from walk(item)


def find(obj: Any, *names: str) -> str | None:
    wanted = {n.lower() for n in names}
    for key, value in walk(obj):
        if key.lower() in wanted and isinstance(value, str) and value:
            return value
    return None


def world_open(request: Any) -> bool:
    return any(isinstance(v, str) and v.strip() in WORLD for _, v in walk(request))


def is_self(detail: dict[str, Any], settings: Settings) -> bool:
    arn = str((detail.get("userIdentity") or {}).get("arn", ""))
    return bool(settings.self_role_name) and f":assumed-role/{settings.self_role_name}/" in arn


def route(detail: dict[str, Any], settings: Settings) -> Routing:
    source = detail.get("eventSource", "")
    name = detail.get("eventName", "")
    region = detail.get("awsRegion") or "us-east-1"
    request = detail.get("requestParameters") or {}
    response = detail.get("responseElements") or {}

    if detail.get("errorCode"):
        return Routing([], f"API call failed ({detail['errorCode']}), nothing changed")
    if is_self(detail, settings):
        return Routing([], "event caused by the remediator itself")

    # CloudTrail names Block Public Access calls after the IAM actions, not the S3 API
    # operations: DeletePublicAccessBlock is recorded as DeleteBucketPublicAccessBlock, and the
    # account-level setting as PutAccountPublicAccessBlock, which has no route (out of scope).
    # Checked against real CloudTrail records on 2026-12-10.
    if source == "s3.amazonaws.com" and name in (
        "PutBucketPolicy",
        "DeleteBucketPublicAccessBlock",
        "PutBucketPublicAccessBlock",
    ):
        bucket = find(request, "bucketName")
        if not bucket:
            return Routing([], f"{name} without a bucket name: out of scope")
        if name == "PutBucketPolicy":
            return Routing(
                [Action("s3-public-policy", "s3-bucket", bucket, region, "s3_remove_public_policy")]
            )
        return Routing([Action("s3-public-access-block", "s3-bucket", bucket, region, "s3_enable_pab")])

    if source == "ec2.amazonaws.com" and name == "AuthorizeSecurityGroupIngress":
        if not world_open(request):
            return Routing([], "new ingress rule is not open to 0.0.0.0/0 or ::/0")
        group = find(request, "groupId") or find(response, "groupId")
        if not group:
            return Routing([], "could not find the security group id in the event")
        params = {"allowed_public_ports": settings.allowed_public_ports}
        return Routing(
            [Action("ec2-world-ingress", "ec2", group, region, "ec2_revoke_world_ingress", params)]
        )

    if source == "ec2.amazonaws.com" and name == "ModifyInstanceMetadataOptions":
        if (find(request, "httpTokens") or "").lower() == "required":
            return Routing([], "request requires IMDSv2 (makes the instance stricter)")
        instance = find(request, "instanceId")
        if not instance:
            return Routing([], "could not find the instance id in the event")
        return Routing([Action("ec2-imdsv1", "ec2", instance, region, "ec2_require_imdsv2")])

    if source == "iam.amazonaws.com" and name in ("CreateAccessKey", "AttachUserPolicy", "PutUserPolicy"):
        identity = detail.get("userIdentity") or {}
        user = find(request, "userName") or (
            identity.get("userName") if identity.get("type") == "IAMUser" else None
        )
        if not user:
            return Routing([], f"{name} without a user name")
        if name == "CreateAccessKey":
            key_id = find(response, "accessKeyId")
            if not key_id:
                return Routing([], "CreateAccessKey event has no access key id")
            return Routing(
                [
                    Action(
                        "iam-new-access-key",
                        "iam-user",
                        user,
                        region,
                        "iam_deactivate_key",
                        {"key_id": key_id},
                    )
                ]
            )
        if name == "AttachUserPolicy":
            arn = find(request, "policyArn")
            if not arn:
                return Routing([], "AttachUserPolicy without a policy ARN")
            return Routing(
                [
                    Action(
                        "iam-admin-attach", "iam-user", user, region, "iam_detach_admin", {"only_arns": [arn]}
                    )
                ]
            )
        policy_name = find(request, "policyName")
        if not policy_name:
            return Routing([], "PutUserPolicy without a policy name")
        return Routing(
            [
                Action(
                    "iam-admin-inline",
                    "iam-user",
                    user,
                    region,
                    "iam_delete_admin_inline",
                    {"only_names": [policy_name]},
                )
            ]
        )

    return Routing([], f"no route for {source} {name}")
