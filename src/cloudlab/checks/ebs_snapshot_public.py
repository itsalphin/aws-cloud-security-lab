from __future__ import annotations

from collections.abc import Iterator

from cloudlab.core.check import Check
from cloudlab.core.context import ScanContext
from cloudlab.core.models import Finding, Severity
from cloudlab.fixes import FixResult
from cloudlab.fixes import ec2 as ec2_fixes


class EbsSnapshotPublic(Check):
    id = "ebs_snapshot_public"
    title = "EBS snapshots must not be public"
    service = "ec2"
    resource_type = "AWS::EC2::Snapshot"
    severity = Severity.CRITICAL
    references = ("AWS FSBP EC2.1",)
    rationale = (
        "A public snapshot can be copied by any AWS account and mounted as a disk: every "
        "file, database and credential that was on the volume is readable. Researchers "
        "routinely find secrets in public snapshots."
    )
    recommendation = (
        "Remove the 'all' group from the snapshot's createVolumePermission, share with "
        "specific account IDs if needed, and turn on EBS snapshot Block Public Access."
    )
    auto_remediation = True

    def detect(self, ctx: ScanContext) -> Iterator[Finding]:
        """EXERCISE (yours to write - see docs/exercises.md).

        For each region in ctx.regions:
          1. List snapshots you own:   inventory.own_snapshots(ctx, region)
          2. For each snapshot, ask who may create volumes from it:
               ctx.client("ec2", region).describe_snapshot_attribute(
                   SnapshotId=snap["SnapshotId"], Attribute="createVolumePermission")
             A permission entry {"Group": "all"} means PUBLIC.
          3. yield self.failed(snapshot_id, "Snapshot is public", region=..., arn=..., name=...)
             or   self.passed(snapshot_id, "Snapshot is private", ...)
             The ARN format is arn:{partition}:ec2:{region}::snapshot/{snapshot_id}
             (note: no account ID). Use inventory.name_tag(snap.get("Tags")) for the name.
          4. Wrap the per-region work in try/except ClientError and yield self.errored(...).

        tests/checks/test_compute_checks.py has two tests marked `exercise` that pass once
        this works. Remove their xfail markers when you're done.
        """
        raise NotImplementedError("EXERCISE: implement ebs_snapshot_public.detect (docs/exercises.md)")

    def remediate(self, ctx: ScanContext, finding: Finding, *, dry_run: bool = True) -> FixResult:
        ec2 = ctx.client("ec2", finding.region)
        return ec2_fixes.make_snapshot_private(ec2, finding.resource_id, dry_run=dry_run)
