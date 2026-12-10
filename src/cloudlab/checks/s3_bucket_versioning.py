from __future__ import annotations

from collections.abc import Iterator

from botocore.exceptions import ClientError

from cloudlab.core import inventory as inv
from cloudlab.core.check import Check
from cloudlab.core.context import ScanContext
from cloudlab.core.models import Finding, Severity
from cloudlab.fixes import FixResult
from cloudlab.fixes import s3 as s3_fixes


class S3BucketVersioning(Check):
    id = "s3_bucket_versioning"
    title = "S3 buckets should have versioning enabled"
    service = "s3"
    resource_type = "AWS::S3::Bucket"
    severity = Severity.LOW
    references = ("AWS FSBP S3.14", "prerequisite for CIS 2.1.2 (MFA Delete)")
    rationale = (
        "Without versioning, an overwrite or delete is permanent: ransomware that encrypts "
        "or deletes objects, or a buggy job, destroys the only copy."
    )
    recommendation = (
        "Enable versioning and add a lifecycle rule that expires noncurrent versions so "
        "storage costs stay bounded."
    )
    auto_remediation = True

    def detect(self, ctx: ScanContext) -> Iterator[Finding]:
        for bucket in inv.buckets(ctx):
            name, region = bucket["Name"], bucket["Region"]
            common = {"region": region, "arn": inv.bucket_arn(ctx, name), "name": name}
            try:
                status = inv.bucket_versioning_status(ctx, name, region)
            except ClientError as exc:
                yield self.errored(name, exc, **common)
                continue
            if status == "Enabled":
                yield self.passed(name, "Versioning enabled", **common)
            else:
                yield self.failed(name, f"Versioning is {status}", versioning=status, **common)

    def remediate(self, ctx: ScanContext, finding: Finding, *, dry_run: bool = True) -> FixResult:
        s3 = ctx.client("s3", finding.region)
        return s3_fixes.enable_versioning(s3, finding.resource_id, dry_run=dry_run)
