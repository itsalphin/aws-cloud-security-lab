from __future__ import annotations

from collections.abc import Iterator

from botocore.exceptions import ClientError

from cloudlab import iam_policy
from cloudlab.core import inventory as inv
from cloudlab.core.check import Check
from cloudlab.core.context import ScanContext
from cloudlab.core.models import Finding, Severity


class S3BucketTlsOnly(Check):
    id = "s3_bucket_tls_only"
    title = "S3 bucket policy must deny requests that do not use TLS"
    service = "s3"
    resource_type = "AWS::S3::Bucket"
    severity = Severity.MEDIUM
    cis = ("2.1.1",)
    references = ("AWS FSBP S3.5",)
    rationale = (
        "S3 still accepts plain HTTP. Without an explicit Deny on aws:SecureTransport=false, "
        "a misconfigured client can send data and credentials-bearing requests in clear text."
    )
    recommendation = (
        'Add a Deny statement for Principal "*", Action "s3:*", Resource the bucket and '
        "bucket/*, with Condition Bool aws:SecureTransport = false."
    )

    def detect(self, ctx: ScanContext) -> Iterator[Finding]:
        for bucket in inv.buckets(ctx):
            name, region = bucket["Name"], bucket["Region"]
            arn = inv.bucket_arn(ctx, name)
            common = {"region": region, "arn": arn, "name": name}
            try:
                policy = inv.bucket_policy(ctx, name, region)
            except ClientError as exc:
                yield self.errored(name, exc, **common)
                continue
            if iam_policy.denies_insecure_transport(policy, arn):
                yield self.passed(name, "Policy denies aws:SecureTransport=false", **common)
            else:
                reason = "No bucket policy" if policy is None else "Policy has no TLS-only deny"
                yield self.failed(name, f"{reason}: HTTP requests are not refused", **common)
