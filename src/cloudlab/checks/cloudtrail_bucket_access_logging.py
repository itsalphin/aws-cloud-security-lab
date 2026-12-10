from __future__ import annotations

from collections.abc import Iterator

from botocore.exceptions import ClientError

from cloudlab.core import inventory as inv
from cloudlab.core.check import Check
from cloudlab.core.context import ScanContext
from cloudlab.core.models import GLOBAL_REGION, Finding, Severity


class CloudtrailBucketAccessLogging(Check):
    id = "cloudtrail_bucket_access_logging"
    title = "The CloudTrail S3 bucket must have server access logging enabled"
    service = "cloudtrail"
    resource_type = "AWS::S3::Bucket"
    severity = Severity.LOW
    cis = ("3.4",)
    references = ("AWS FSBP CloudTrail.7",)
    rationale = (
        "The audit log bucket is a prime target: whoever reads it learns your environment, "
        "and whoever deletes from it hides their tracks. Access logs record who touched it."
    )
    recommendation = "Enable server access logging on the trail's bucket, targeting a separate log bucket."

    def detect(self, ctx: ScanContext) -> Iterator[Finding]:
        try:
            trails = inv.trails(ctx)
            regions = {b["Name"]: b["Region"] for b in inv.buckets(ctx)}
        except ClientError as exc:
            yield self.errored("trails", exc, region=GLOBAL_REGION)
            return
        for bucket in sorted({t["S3BucketName"] for t in trails if t.get("S3BucketName")}):
            region = regions.get(bucket, ctx.home_region)
            common = {"region": region, "arn": inv.bucket_arn(ctx, bucket), "name": bucket}
            try:
                cfg = inv.bucket_logging(ctx, bucket, region)
            except ClientError as exc:
                yield self.errored(bucket, exc, **common)
                continue
            if cfg:
                yield self.passed(bucket, f"Logging to {cfg.get('TargetBucket')}", **common)
            else:
                yield self.failed(bucket, "CloudTrail bucket has no server access logging", **common)
