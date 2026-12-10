from __future__ import annotations

from collections.abc import Iterator

from botocore.exceptions import ClientError

from cloudlab.core import inventory as inv
from cloudlab.core.check import Check
from cloudlab.core.context import ScanContext
from cloudlab.core.models import GLOBAL_REGION, Finding, Severity


class CloudtrailKmsEncryption(Check):
    id = "cloudtrail_kms_encryption"
    title = "CloudTrail logs must be encrypted with a KMS customer managed key"
    service = "cloudtrail"
    resource_type = "AWS::CloudTrail::Trail"
    severity = Severity.MEDIUM
    cis = ("3.5",)
    references = ("AWS FSBP CloudTrail.2",)
    rationale = (
        "Since January 2023 S3 encrypts every new object with SSE-S3, so the logs are never "
        "stored in plaintext. CIS asks for SSE-KMS with your own key because it adds a second "
        "permission check: reading the logs then also needs kms:Decrypt on that key, and "
        "every decrypt is itself logged."
    )
    recommendation = (
        "Create a KMS customer managed key whose policy allows CloudTrail to encrypt and "
        "only your security team to decrypt, and set it as the trail's KmsKeyId. Note the "
        "key costs money monthly (see docs/cost-guardrails.md)."
    )

    def detect(self, ctx: ScanContext) -> Iterator[Finding]:
        try:
            trails = inv.trails(ctx)
        except ClientError as exc:
            yield self.errored("trails", exc, region=GLOBAL_REGION)
            return
        for trail in trails:
            common = {
                "region": trail.get("HomeRegion", GLOBAL_REGION),
                "arn": trail["TrailARN"],
                "name": trail["Name"],
            }
            if trail.get("KmsKeyId"):
                yield self.passed(trail["TrailARN"], "Encrypted with a KMS key", **common)
            else:
                yield self.failed(
                    trail["TrailARN"],
                    "Not encrypted with a KMS CMK (S3 default SSE-S3 only)",
                    **common,
                )
