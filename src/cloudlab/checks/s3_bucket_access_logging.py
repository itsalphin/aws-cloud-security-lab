from __future__ import annotations

from collections.abc import Iterator

from botocore.exceptions import ClientError

from cloudlab.core import inventory as inv
from cloudlab.core.check import Check
from cloudlab.core.context import ScanContext
from cloudlab.core.models import Finding, Severity


class S3BucketAccessLogging(Check):
    id = "s3_bucket_access_logging"
    title = "S3 buckets should have server access logging enabled"
    service = "s3"
    resource_type = "AWS::S3::Bucket"
    severity = Severity.MEDIUM
    references = ("AWS FSBP S3.9",)
    rationale = (
        "CloudTrail records bucket configuration changes, but not who read which object. "
        "Without access logs (or CloudTrail data events), you cannot answer 'what was "
        "downloaded?' after a leak."
    )
    recommendation = (
        "Enable server access logging to a dedicated, private log bucket. Buckets that are "
        "themselves log destinations are exempt (logging them creates a chain of log buckets)."
    )

    def detect(self, ctx: ScanContext) -> Iterator[Finding]:
        sinks = inv.access_log_target_buckets(ctx)
        for bucket in inv.buckets(ctx):
            name, region = bucket["Name"], bucket["Region"]
            common = {"region": region, "arn": inv.bucket_arn(ctx, name), "name": name}
            try:
                logging_cfg = inv.bucket_logging(ctx, name, region)
            except ClientError as exc:
                yield self.errored(name, exc, **common)
                continue
            if logging_cfg:
                target = f"{logging_cfg.get('TargetBucket')}/{logging_cfg.get('TargetPrefix', '')}"
                yield self.passed(name, f"Logging to {target}", **common)
            elif name in sinks:
                yield self.passed(
                    name, "Exempt: this bucket is an access-log destination", exempt=True, **common
                )
            else:
                yield self.failed(name, "Server access logging is disabled", **common)
