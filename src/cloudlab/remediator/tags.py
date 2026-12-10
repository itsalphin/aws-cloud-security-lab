"""Read tags for the resource kinds the remediator and `cloudlab-scan remediate` touch."""

from __future__ import annotations

from typing import Any

from cloudlab.fixes import client_error_code

# Finding resource types (scanner) -> tag-lookup kind
KIND_BY_RESOURCE_TYPE = {
    "AWS::S3::Bucket": "s3-bucket",
    "AWS::EC2::SecurityGroup": "ec2",
    "AWS::EC2::Instance": "ec2",
    "AWS::EC2::Snapshot": "ec2",
    "AWS::EC2::Volume": "ec2",
    "AWS::IAM::User": "iam-user",
    "AWS::CloudTrail::Trail": "cloudtrail-trail",
}


def _pairs(items: list[dict[str, Any]]) -> dict[str, str]:
    return {str(t["Key"]): str(t.get("Value", "")) for t in items if "Key" in t}


def bucket_tags(s3: Any, bucket: str) -> dict[str, str]:
    try:
        return _pairs(s3.get_bucket_tagging(Bucket=bucket).get("TagSet", []))
    except Exception as exc:
        if client_error_code(exc) == "NoSuchTagSet":
            return {}
        raise


def ec2_tags(ec2: Any, resource_id: str) -> dict[str, str]:
    tags: list[dict[str, Any]] = []
    for page in ec2.get_paginator("describe_tags").paginate(
        Filters=[{"Name": "resource-id", "Values": [resource_id]}]
    ):
        tags.extend(page.get("Tags", []))
    return _pairs(tags)


def iam_user_tags(iam: Any, user: str) -> dict[str, str]:
    tags: list[dict[str, Any]] = []
    for page in iam.get_paginator("list_user_tags").paginate(UserName=user):
        tags.extend(page.get("Tags", []))
    return _pairs(tags)


def trail_tags(cloudtrail: Any, trail_arn: str) -> dict[str, str]:
    lists = cloudtrail.list_tags(ResourceIdList=[trail_arn]).get("ResourceTagList", [])
    return _pairs(lists[0].get("TagsList", [])) if lists else {}


def fetch(kind: str, client: Any, resource: str) -> dict[str, str]:
    if kind == "s3-bucket":
        return bucket_tags(client, resource)
    if kind == "ec2":
        return ec2_tags(client, resource)
    if kind == "iam-user":
        return iam_user_tags(client, resource)
    if kind == "cloudtrail-trail":
        return trail_tags(client, resource)
    raise ValueError(f"unknown tag kind {kind!r}")


SERVICE_FOR_KIND = {"s3-bucket": "s3", "ec2": "ec2", "iam-user": "iam", "cloudtrail-trail": "cloudtrail"}
