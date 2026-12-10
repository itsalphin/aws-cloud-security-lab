"""EC2 fixes. Every function is idempotent and supports dry-run."""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from cloudlab.fixes import FixResult

WORLD_V4 = "0.0.0.0/0"
WORLD_V6 = "::/0"


def revoke_world_ingress(
    ec2: Any,
    group_id: str,
    *,
    allowed_public_ports: Iterable[int] = (80, 443),
    dry_run: bool = False,
) -> FixResult:
    """Revoke every 0.0.0.0/0 or ::/0 ingress rule except single-port TCP rules on an
    explicitly allowed public port (80/443 by default). Narrower rules are untouched."""
    allowed = set(allowed_public_ports)
    group = ec2.describe_security_groups(GroupIds=[group_id])["SecurityGroups"][0]
    to_revoke: list[dict[str, Any]] = []
    for perm in group.get("IpPermissions", []):
        proto = str(perm.get("IpProtocol"))
        lo, hi = perm.get("FromPort"), perm.get("ToPort")
        if proto in ("tcp", "6") and lo is not None and lo == hi and lo in allowed:
            continue
        v4 = any(r.get("CidrIp") == WORLD_V4 for r in perm.get("IpRanges", []))
        v6 = any(r.get("CidrIpv6") == WORLD_V6 for r in perm.get("Ipv6Ranges", []))
        if not (v4 or v6):
            continue
        item: dict[str, Any] = {"IpProtocol": perm["IpProtocol"]}
        if lo is not None:
            item["FromPort"], item["ToPort"] = lo, hi
        if v4:
            item["IpRanges"] = [{"CidrIp": WORLD_V4}]
        if v6:
            item["Ipv6Ranges"] = [{"CidrIpv6": WORLD_V6}]
        to_revoke.append(item)
    action = "ec2:RevokeSecurityGroupIngress"
    if not to_revoke:
        return FixResult(False, action, group_id, "No world-open ingress rules", dry_run)
    if not dry_run:
        ec2.revoke_security_group_ingress(GroupId=group_id, IpPermissions=to_revoke)
    return FixResult(
        True,
        action,
        group_id,
        f"Revoked {len(to_revoke)} world-open ingress rule(s)",
        dry_run,
        {"revoked": to_revoke},
    )


def require_imdsv2(ec2: Any, instance_id: str, *, dry_run: bool = False) -> FixResult:
    """EXERCISE (yours to write - see docs/exercises.md).

    Goal: make the instance accept only IMDSv2 (session tokens), idempotently.
      1. Read the instance's MetadataOptions with ec2.describe_instances(InstanceIds=[...]).
      2. If HttpTokens is already "required" (or HttpEndpoint is "disabled"), return
         FixResult(changed=False, ...) - nothing to do.
      3. Otherwise, unless dry_run, call ec2.modify_instance_metadata_options(
         InstanceId=..., HttpTokens="required", HttpEndpoint="enabled").
      4. Return FixResult(changed=True, action="ec2:ModifyInstanceMetadataOptions", ...).
    The tests in tests/test_fixes.py::test_require_imdsv2_* tell you when you're done.
    """
    raise NotImplementedError("EXERCISE: implement require_imdsv2 (docs/exercises.md)")


def make_snapshot_private(ec2: Any, snapshot_id: str, *, dry_run: bool = False) -> FixResult:
    action = "ec2:ModifySnapshotAttribute"
    attr = ec2.describe_snapshot_attribute(SnapshotId=snapshot_id, Attribute="createVolumePermission")
    public = any(p.get("Group") == "all" for p in attr.get("CreateVolumePermissions", []))
    if not public:
        return FixResult(False, action, snapshot_id, "Snapshot is not public", dry_run)
    if not dry_run:
        ec2.modify_snapshot_attribute(
            SnapshotId=snapshot_id,
            Attribute="createVolumePermission",
            OperationType="remove",
            GroupNames=["all"],
        )
    return FixResult(True, action, snapshot_id, "Removed public (group 'all') volume permission", dry_run)
