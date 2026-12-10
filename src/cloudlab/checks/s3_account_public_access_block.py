from __future__ import annotations

from collections.abc import Iterator

from botocore.exceptions import ClientError

from cloudlab.core import inventory as inv
from cloudlab.core.check import Check
from cloudlab.core.context import ScanContext
from cloudlab.core.models import GLOBAL_REGION, Finding, Severity


class S3AccountPublicAccessBlock(Check):
    id = "s3_account_public_access_block"
    title = "Account-level S3 Block Public Access must be on"
    service = "s3"
    resource_type = "AWS::::Account"
    severity = Severity.HIGH
    cis = ("2.1.4",)
    references = ("AWS FSBP S3.1",)
    rationale = (
        "The account-level setting protects every bucket, including ones created later by "
        "people who forget to configure them. Without it, each bucket's safety depends on "
        "its own settings."
    )
    recommendation = (
        "Enable all four account-level Block Public Access flags (S3 console > Block Public "
        "Access settings for this account). Use access points or CloudFront for the rare "
        "content that must be public."
    )

    def detect(self, ctx: ScanContext) -> Iterator[Finding]:
        account = ctx.account_id
        common = {"region": GLOBAL_REGION, "arn": f"arn:{ctx.partition}:s3::{account}:account"}
        try:
            settings = inv.account_public_access_block(ctx)
        except ClientError as exc:
            yield self.errored(account, exc, **common)
            return
        off = [flag for flag, on in settings.items() if not on]
        if off:
            yield self.failed(account, f"Account-level flags off: {', '.join(off)}", flags_off=off, **common)
        else:
            yield self.passed(account, "All four account-level flags are on", **common)
