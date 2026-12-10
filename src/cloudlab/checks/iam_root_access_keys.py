from __future__ import annotations

from collections.abc import Iterator

from botocore.exceptions import ClientError

from cloudlab.core import inventory as inv
from cloudlab.core.check import Check
from cloudlab.core.context import ScanContext
from cloudlab.core.models import GLOBAL_REGION, Finding, Severity


class IamRootAccessKeys(Check):
    id = "iam_root_access_keys"
    title = "The root user must not have access keys"
    service = "iam"
    resource_type = "AWS::IAM::User"
    severity = Severity.CRITICAL
    cis = ("1.4",)
    references = ("AWS FSBP IAM.4",)
    rationale = (
        "Root access keys are long-lived, unrestrictable credentials for the whole account. "
        "If they leak (a commit, a CI log), the attacker owns everything and MFA does not help."
    )
    recommendation = "Delete root access keys; do daily work with an MFA-protected IAM identity."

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
        if summary.get("AccountAccessKeysPresent", 0) == 0:
            yield self.passed("root", "Root has no access keys", **common)
        else:
            yield self.failed("root", "Root user has access keys", **common)
