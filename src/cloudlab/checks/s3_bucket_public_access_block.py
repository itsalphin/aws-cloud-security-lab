from __future__ import annotations

from collections.abc import Iterator

from botocore.exceptions import ClientError

from cloudlab.core import inventory as inv
from cloudlab.core.check import Check
from cloudlab.core.context import ScanContext
from cloudlab.core.models import Finding, Severity
from cloudlab.fixes import FixResult
from cloudlab.fixes import s3 as s3_fixes


class S3BucketPublicAccessBlock(Check):
    id = "s3_bucket_public_access_block"
    title = "S3 Block Public Access must be fully on for every bucket"
    service = "s3"
    resource_type = "AWS::S3::Bucket"
    severity = Severity.HIGH
    cis = ("2.1.4",)
    references = ("AWS FSBP S3.8",)
    rationale = (
        "Block Public Access is the guardrail that overrides public ACLs and public bucket "
        "policies. With any of its four flags off, a single bad policy or ACL is enough to "
        "expose data. A flag counts as on if it is set on the bucket or at the account level."
    )
    recommendation = (
        "Turn on BlockPublicAcls, IgnorePublicAcls, BlockPublicPolicy and RestrictPublicBuckets "
        "on the bucket (and at the account level unless a bucket must genuinely be public)."
    )
    auto_remediation = True

    def detect(self, ctx: ScanContext) -> Iterator[Finding]:
        for bucket in inv.buckets(ctx):
            name, region = bucket["Name"], bucket["Region"]
            common = {"region": region, "arn": inv.bucket_arn(ctx, name), "name": name}
            try:
                effective = inv.effective_public_access_block(ctx, name, region)
            except ClientError as exc:
                yield self.errored(name, exc, **common)
                continue
            off = [flag for flag, on in effective.items() if not on]
            if off:
                yield self.failed(name, f"Not blocked: {', '.join(off)}", flags_off=off, **common)
            else:
                yield self.passed(name, "All four Block Public Access flags are effective", **common)

    def remediate(self, ctx: ScanContext, finding: Finding, *, dry_run: bool = True) -> FixResult:
        s3 = ctx.client("s3", finding.region)
        return s3_fixes.enable_bucket_public_access_block(s3, finding.resource_id, dry_run=dry_run)
