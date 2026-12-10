from __future__ import annotations

from collections.abc import Iterator

from botocore.exceptions import ClientError

from cloudlab.core.check import Check
from cloudlab.core.context import ScanContext
from cloudlab.core.models import Finding, Severity


class EbsDefaultEncryption(Check):
    id = "ebs_default_encryption"
    title = "EBS encryption by default must be enabled in every region"
    service = "ec2"
    resource_type = "AWS::::Account"
    severity = Severity.MEDIUM
    cis = ("2.2.1",)
    references = ("AWS FSBP EC2.7",)
    rationale = (
        "It is a per-region account setting that is OFF in new accounts. With it on, every "
        "new volume and snapshot copy is encrypted no matter who creates it or which tool "
        "they use - a guardrail instead of a per-resource promise."
    )
    recommendation = "Enable EBS encryption by default in every region you use (EC2 console > Settings)."

    def detect(self, ctx: ScanContext) -> Iterator[Finding]:
        account = ctx.account_id
        for region in ctx.regions:
            common = {"region": region, "name": f"ebs-default-encryption/{region}"}
            try:
                enabled = ctx.client("ec2", region).get_ebs_encryption_by_default()["EbsEncryptionByDefault"]
            except ClientError as exc:
                yield self.errored(account, exc, **common)
                continue
            if enabled:
                yield self.passed(account, "Enabled", **common)
            else:
                yield self.failed(account, f"EBS encryption by default is off in {region}", **common)
