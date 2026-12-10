"""Memoised, read-only AWS lookups shared by checks.

Every function caches its result on the ScanContext, so a resource is fetched once
per scan no matter how many checks look at it. Nothing here mutates AWS.
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from datetime import datetime
from typing import Any

from botocore.exceptions import ClientError

from cloudlab import iam_policy
from cloudlab.core.context import ScanContext

PAB_KEYS = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")
PUBLIC_GRANTEE_URIS = {
    "http://acs.amazonaws.com/groups/global/AllUsers": "AllUsers",
    "http://acs.amazonaws.com/groups/global/AuthenticatedUsers": "AuthenticatedUsers",
}


def error_code(exc: BaseException) -> str:
    if isinstance(exc, ClientError):
        return str(exc.response.get("Error", {}).get("Code", ""))
    return ""


def name_tag(tags: Iterable[dict[str, str]] | None) -> str | None:
    for tag in tags or []:
        if tag.get("Key") == "Name":
            return tag.get("Value")
    return None


def tags_dict(tags: Iterable[dict[str, str]] | None) -> dict[str, str]:
    return {t["Key"]: t.get("Value", "") for t in tags or [] if "Key" in t}


# ------------------------------------------------------------------------------- S3


def buckets(ctx: ScanContext) -> list[dict[str, str]]:
    """Buckets in the scanned regions: [{"Name": ..., "Region": ...}]."""

    def load() -> list[dict[str, str]]:
        s3 = ctx.client("s3")
        listed: list[dict[str, Any]] = []
        if s3.can_paginate("list_buckets"):
            for page in s3.get_paginator("list_buckets").paginate():
                listed.extend(page.get("Buckets", []))
        else:
            listed = s3.list_buckets().get("Buckets", [])
        out = []
        for bucket in listed:
            region = bucket.get("BucketRegion") or _bucket_location(ctx, bucket["Name"])
            if region in ctx.regions:
                out.append({"Name": bucket["Name"], "Region": region})
        return sorted(out, key=lambda b: b["Name"])

    return ctx.memo(("s3", "buckets"), load)


def _bucket_location(ctx: ScanContext, name: str) -> str:
    loc = ctx.client("s3").get_bucket_location(Bucket=name).get("LocationConstraint")
    if loc in (None, ""):
        return "us-east-1"
    return "eu-west-1" if loc == "EU" else str(loc)


def bucket_arn(ctx: ScanContext, name: str) -> str:
    return f"arn:{ctx.partition}:s3:::{name}"


def bucket_policy(ctx: ScanContext, name: str, region: str) -> dict[str, Any] | None:
    def load() -> dict[str, Any] | None:
        try:
            raw = ctx.client("s3", region).get_bucket_policy(Bucket=name)["Policy"]
        except ClientError as exc:
            if error_code(exc) == "NoSuchBucketPolicy":
                return None
            raise
        return json.loads(raw)

    return ctx.memo(("s3", "policy", name), load)


def bucket_policy_is_public_per_aws(ctx: ScanContext, name: str, region: str) -> bool | None:
    """AWS's own verdict (GetBucketPolicyStatus). None if the API is unavailable."""

    def load() -> bool | None:
        try:
            status = ctx.client("s3", region).get_bucket_policy_status(Bucket=name)
            return bool(status["PolicyStatus"]["IsPublic"])
        except ClientError as exc:
            if error_code(exc) == "NoSuchBucketPolicy":
                return False
            return None

    return ctx.memo(("s3", "policy-status", name), load)


def bucket_public_access_block(ctx: ScanContext, name: str, region: str) -> dict[str, bool]:
    def load() -> dict[str, bool]:
        try:
            cfg = ctx.client("s3", region).get_public_access_block(Bucket=name)[
                "PublicAccessBlockConfiguration"
            ]
        except ClientError as exc:
            if error_code(exc) != "NoSuchPublicAccessBlockConfiguration":
                raise
            cfg = {}
        return {k: bool(cfg.get(k, False)) for k in PAB_KEYS}

    return ctx.memo(("s3", "pab", name), load)


def account_public_access_block(ctx: ScanContext) -> dict[str, bool]:
    def load() -> dict[str, bool]:
        try:
            cfg = ctx.client("s3control").get_public_access_block(AccountId=ctx.account_id)[
                "PublicAccessBlockConfiguration"
            ]
        except ClientError as exc:
            if error_code(exc) != "NoSuchPublicAccessBlockConfiguration":
                raise
            cfg = {}
        return {k: bool(cfg.get(k, False)) for k in PAB_KEYS}

    return ctx.memo(("s3", "account-pab"), load)


def effective_public_access_block(ctx: ScanContext, name: str, region: str) -> dict[str, bool]:
    """A flag is effective if it is on at the account level OR on the bucket."""
    account = account_public_access_block(ctx)
    bucket = bucket_public_access_block(ctx, name, region)
    return {k: account[k] or bucket[k] for k in PAB_KEYS}


def bucket_object_ownership(ctx: ScanContext, name: str, region: str) -> str:
    """BucketOwnerEnforced means ACLs are disabled and cannot grant access."""

    def load() -> str:
        try:
            rules = ctx.client("s3", region).get_bucket_ownership_controls(Bucket=name)["OwnershipControls"][
                "Rules"
            ]
        except ClientError as exc:
            if error_code(exc) == "OwnershipControlsNotFoundError":
                return "ObjectWriter"  # no controls = legacy behaviour, ACLs honoured
            raise
        return str(rules[0]["ObjectOwnership"]) if rules else "ObjectWriter"

    return ctx.memo(("s3", "ownership", name), load)


def bucket_logging(ctx: ScanContext, name: str, region: str) -> dict[str, Any] | None:
    return ctx.memo(
        ("s3", "logging", name),
        lambda: ctx.client("s3", region).get_bucket_logging(Bucket=name).get("LoggingEnabled"),
    )


def bucket_versioning_status(ctx: ScanContext, name: str, region: str) -> str:
    return ctx.memo(
        ("s3", "versioning", name),
        lambda: str(ctx.client("s3", region).get_bucket_versioning(Bucket=name).get("Status") or "Disabled"),
    )


def access_log_target_buckets(ctx: ScanContext) -> set[str]:
    """Buckets that receive server access logs from another bucket (log sinks)."""

    def load() -> set[str]:
        targets: set[str] = set()
        for bucket in buckets(ctx):
            try:
                cfg = bucket_logging(ctx, bucket["Name"], bucket["Region"])
            except ClientError:
                continue
            if cfg and cfg.get("TargetBucket"):
                targets.add(str(cfg["TargetBucket"]))
        return targets

    return ctx.memo(("s3", "log-targets"), load)


def public_grants(grants: Iterable[dict[str, Any]]) -> list[str]:
    found = []
    for grant in grants:
        uri = (grant.get("Grantee") or {}).get("URI")
        if uri in PUBLIC_GRANTEE_URIS:
            found.append(f"{PUBLIC_GRANTEE_URIS[uri]}:{grant.get('Permission')}")
    return found


# ------------------------------------------------------------------------------ EC2


def security_groups(ctx: ScanContext, region: str) -> list[dict[str, Any]]:
    return ctx.memo(
        ("ec2", "sgs", region),
        lambda: ctx.paginate(ctx.client("ec2", region), "describe_security_groups", "SecurityGroups"),
    )


def vpcs(ctx: ScanContext, region: str) -> list[dict[str, Any]]:
    return ctx.memo(
        ("ec2", "vpcs", region),
        lambda: ctx.paginate(ctx.client("ec2", region), "describe_vpcs", "Vpcs"),
    )


def instances(ctx: ScanContext, region: str) -> list[dict[str, Any]]:
    def load() -> list[dict[str, Any]]:
        reservations = ctx.paginate(ctx.client("ec2", region), "describe_instances", "Reservations")
        return [
            inst
            for r in reservations
            for inst in r.get("Instances", [])
            if inst.get("State", {}).get("Name") not in ("terminated", "shutting-down")
        ]

    return ctx.memo(("ec2", "instances", region), load)


def volumes(ctx: ScanContext, region: str) -> list[dict[str, Any]]:
    return ctx.memo(
        ("ec2", "volumes", region),
        lambda: ctx.paginate(ctx.client("ec2", region), "describe_volumes", "Volumes"),
    )


def own_snapshots(ctx: ScanContext, region: str) -> list[dict[str, Any]]:
    return ctx.memo(
        ("ec2", "snapshots", region),
        lambda: ctx.paginate(ctx.client("ec2", region), "describe_snapshots", "Snapshots", OwnerIds=["self"]),
    )


def network_interfaces_in_vpc(ctx: ScanContext, region: str, vpc_id: str) -> list[dict[str, Any]]:
    return ctx.memo(
        ("ec2", "enis", region, vpc_id),
        lambda: ctx.paginate(
            ctx.client("ec2", region),
            "describe_network_interfaces",
            "NetworkInterfaces",
            Filters=[{"Name": "vpc-id", "Values": [vpc_id]}],
        ),
    )


def flow_logs(ctx: ScanContext, region: str) -> list[dict[str, Any]]:
    return ctx.memo(
        ("ec2", "flow-logs", region),
        lambda: ctx.paginate(ctx.client("ec2", region), "describe_flow_logs", "FlowLogs"),
    )


def world_open_ingress(sg: dict[str, Any], ports: Iterable[int]) -> list[dict[str, Any]]:
    """Ingress rules open to 0.0.0.0/0 or ::/0 that cover any of ``ports`` (TCP or all)."""
    wanted = set(ports)
    hits = []
    for perm in sg.get("IpPermissions", []):
        proto = str(perm.get("IpProtocol", ""))
        if proto not in ("-1", "tcp", "6"):
            continue
        if proto == "-1":
            covered = sorted(wanted)
        else:
            lo, hi = int(perm.get("FromPort", 0)), int(perm.get("ToPort", 65535))
            covered = sorted(p for p in wanted if lo <= p <= hi)
        if not covered:
            continue
        cidrs = [r.get("CidrIp") for r in perm.get("IpRanges", []) if r.get("CidrIp") == "0.0.0.0/0"]
        cidrs += [r.get("CidrIpv6") for r in perm.get("Ipv6Ranges", []) if r.get("CidrIpv6") == "::/0"]
        for cidr in cidrs:
            hits.append({"protocol": "all" if proto == "-1" else "tcp", "ports": covered, "cidr": cidr})
    return hits


# ------------------------------------------------------------------------------ IAM


def iam(ctx: ScanContext) -> Any:
    return ctx.client("iam")


def users(ctx: ScanContext) -> list[dict[str, Any]]:
    return ctx.memo(("iam", "users"), lambda: ctx.paginate(iam(ctx), "list_users", "Users"))


def roles(ctx: ScanContext) -> list[dict[str, Any]]:
    return ctx.memo(("iam", "roles"), lambda: ctx.paginate(iam(ctx), "list_roles", "Roles"))


def is_service_linked_role(role: dict[str, Any]) -> bool:
    return str(role.get("Path", "")).startswith("/aws-service-role/")


def role_trust_policy(ctx: ScanContext, role: dict[str, Any]) -> dict[str, Any]:
    doc = role.get("AssumeRolePolicyDocument")
    if doc is None:
        doc = iam(ctx).get_role(RoleName=role["RoleName"])["Role"]["AssumeRolePolicyDocument"]
    return iam_policy.load_document(doc)


def managed_policy_document(ctx: ScanContext, arn: str) -> dict[str, Any]:
    def load() -> dict[str, Any]:
        policy = iam(ctx).get_policy(PolicyArn=arn)["Policy"]
        version = iam(ctx).get_policy_version(PolicyArn=arn, VersionId=policy["DefaultVersionId"])
        return iam_policy.load_document(version["PolicyVersion"]["Document"])

    return ctx.memo(("iam", "managed-doc", arn), load)


def _inline(ctx: ScanContext, kind: str, name: str) -> list[tuple[str, dict[str, Any]]]:
    client = iam(ctx)
    arg = {"user": "UserName", "role": "RoleName", "group": "GroupName"}[kind]
    names = ctx.paginate(client, f"list_{kind}_policies", "PolicyNames", **{arg: name})
    out = []
    for policy_name in names:
        doc = getattr(client, f"get_{kind}_policy")(**{arg: name, "PolicyName": policy_name})
        out.append((policy_name, iam_policy.load_document(doc["PolicyDocument"])))
    return out


def inline_policies(ctx: ScanContext, kind: str, name: str) -> list[tuple[str, dict[str, Any]]]:
    return ctx.memo(("iam", "inline", kind, name), lambda: _inline(ctx, kind, name))


def attached_policies(ctx: ScanContext, kind: str, name: str) -> list[dict[str, str]]:
    arg = {"user": "UserName", "role": "RoleName", "group": "GroupName"}[kind]
    return ctx.memo(
        ("iam", "attached", kind, name),
        lambda: ctx.paginate(iam(ctx), f"list_attached_{kind}_policies", "AttachedPolicies", **{arg: name}),
    )


def groups_for_user(ctx: ScanContext, user: str) -> list[str]:
    return ctx.memo(
        ("iam", "user-groups", user),
        lambda: [
            g["GroupName"] for g in ctx.paginate(iam(ctx), "list_groups_for_user", "Groups", UserName=user)
        ],
    )


def effective_documents(ctx: ScanContext, kind: str, name: str) -> list[tuple[str, dict[str, Any]]]:
    """(label, document) for every identity policy that applies to the principal.

    Users inherit their groups' policies. Permission boundaries and SCPs are not
    modelled (documented limitation).
    """
    principals = [(kind, name)]
    if kind == "user":
        principals += [("group", g) for g in groups_for_user(ctx, name)]
    docs: list[tuple[str, dict[str, Any]]] = []
    for p_kind, p_name in principals:
        for policy_name, doc in inline_policies(ctx, p_kind, p_name):
            docs.append((f"{p_kind}:{p_name} inline:{policy_name}", doc))
        for attached in attached_policies(ctx, p_kind, p_name):
            arn = attached["PolicyArn"]
            docs.append((f"{p_kind}:{p_name} managed:{arn}", managed_policy_document(ctx, arn)))
    return docs


def is_principal_admin(ctx: ScanContext, kind: str, name: str) -> bool:
    return any(iam_policy.is_full_admin(doc) for _, doc in effective_documents(ctx, kind, name))


def login_profile(ctx: ScanContext, user: str) -> dict[str, Any] | None:
    def load() -> dict[str, Any] | None:
        try:
            return iam(ctx).get_login_profile(UserName=user)["LoginProfile"]
        except ClientError as exc:
            if error_code(exc) == "NoSuchEntity":
                return None
            raise

    return ctx.memo(("iam", "login-profile", user), load)


def mfa_devices(ctx: ScanContext, user: str) -> list[dict[str, Any]]:
    return ctx.memo(
        ("iam", "mfa", user),
        lambda: ctx.paginate(iam(ctx), "list_mfa_devices", "MFADevices", UserName=user),
    )


def access_keys(ctx: ScanContext, user: str) -> list[dict[str, Any]]:
    return ctx.memo(
        ("iam", "keys", user),
        lambda: ctx.paginate(iam(ctx), "list_access_keys", "AccessKeyMetadata", UserName=user),
    )


def access_key_last_used(ctx: ScanContext, key_id: str) -> datetime | None:
    def load() -> datetime | None:
        info = iam(ctx).get_access_key_last_used(AccessKeyId=key_id).get("AccessKeyLastUsed", {})
        value = info.get("LastUsedDate")
        return value if isinstance(value, datetime) else None

    return ctx.memo(("iam", "key-last-used", key_id), load)


# ------------------------------------------------------------- CloudTrail / Lambda


def trails(ctx: ScanContext) -> list[dict[str, Any]]:
    def load() -> list[dict[str, Any]]:
        seen: dict[str, dict[str, Any]] = {}
        for region in ctx.regions:
            resp = ctx.client("cloudtrail", region).describe_trails(includeShadowTrails=True)
            for trail in resp.get("trailList", []):
                seen.setdefault(trail["TrailARN"], trail)
        return sorted(seen.values(), key=lambda t: t["TrailARN"])

    return ctx.memo(("cloudtrail", "trails"), load)


def trail_status(ctx: ScanContext, trail: dict[str, Any]) -> dict[str, Any]:
    region = trail.get("HomeRegion") or ctx.home_region
    return ctx.memo(
        ("cloudtrail", "status", trail["TrailARN"]),
        lambda: ctx.client("cloudtrail", region).get_trail_status(Name=trail["TrailARN"]),
    )


def trail_logs_management_events(ctx: ScanContext, trail: dict[str, Any]) -> bool:
    region = trail.get("HomeRegion") or ctx.home_region
    resp = ctx.memo(
        ("cloudtrail", "selectors", trail["TrailARN"]),
        lambda: ctx.client("cloudtrail", region).get_event_selectors(TrailName=trail["TrailARN"]),
    )
    for selector in resp.get("EventSelectors") or []:
        if selector.get("IncludeManagementEvents", True) and selector.get("ReadWriteType", "All") == "All":
            return True
    for selector in resp.get("AdvancedEventSelectors") or []:
        for field in selector.get("FieldSelectors", []):
            if field.get("Field") == "eventCategory" and "Management" in field.get("Equals", []):
                has_readonly_filter = any(
                    f.get("Field") == "readOnly" for f in selector.get("FieldSelectors", [])
                )
                if not has_readonly_filter:
                    return True
    # A trail with no selectors at all logs all management events (AWS default).
    return not resp.get("EventSelectors") and not resp.get("AdvancedEventSelectors")


def functions(ctx: ScanContext, region: str) -> list[dict[str, Any]]:
    return ctx.memo(
        ("lambda", "functions", region),
        lambda: ctx.paginate(ctx.client("lambda", region), "list_functions", "Functions"),
    )
