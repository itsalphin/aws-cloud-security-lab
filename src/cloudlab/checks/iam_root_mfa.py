from __future__ import annotations

from collections.abc import Iterator

from botocore.exceptions import ClientError

from cloudlab.core import inventory as inv
from cloudlab.core.check import Check
from cloudlab.core.context import ScanContext
from cloudlab.core.models import GLOBAL_REGION, Finding, Severity


class IamRootMfa(Check):
    id = "iam_root_mfa"
    title = "The root user must have MFA enabled"
    service = "iam"
    resource_type = "AWS::IAM::User"
    severity = Severity.CRITICAL
    cis = ("1.5",)
    references = ("AWS FSBP IAM.9",)
    rationale = (
        "Root can do anything, including closing the account and changing billing; it cannot "
        "be restricted by IAM policies. A root password without MFA is a single point of total failure."
    )
    recommendation = "Register a passkey/security key (or authenticator app) for the root user."

    def detect(self, ctx: ScanContext) -> Iterator[Finding]:
        account = ctx.account_id
        common = {
            "region": GLOBAL_REGION,
            "arn": f"arn:{ctx.partition}:iam::{account}:root",
            "name": "root",
        }
        try:
            summary = inv.iam(ctx).get_account_summary()["SummaryMap"]
        except ClientError as exc:
            yield self.errored("root", exc, **common)
            return
        if summary.get("AccountMFAEnabled") == 1:
            yield self.passed("root", "Root MFA is enabled", **common)
        else:
            yield self.failed("root", "Root user has no MFA", **common)
