from __future__ import annotations

from collections.abc import Iterator

from botocore.exceptions import ClientError

from cloudlab.core import inventory as inv
from cloudlab.core.check import Check
from cloudlab.core.context import ScanContext
from cloudlab.core.models import GLOBAL_REGION, Finding, Severity


class IamPasswordPolicy(Check):
    id = "iam_password_policy"
    title = "IAM password policy must require 14+ characters and prevent reuse"
    service = "iam"
    resource_type = "AWS::::Account"
    severity = Severity.MEDIUM
    cis = ("1.8", "1.9")
    references = ("AWS FSBP IAM.7", "AWS FSBP IAM.15", "AWS FSBP IAM.16")
    rationale = (
        "Without an account password policy, IAM accepts short passwords and lets users "
        "cycle back to old (possibly breached) ones. New accounts have no policy at all."
    )
    recommendation = (
        "Set an account password policy with MinimumPasswordLength >= 14 and "
        "PasswordReusePrevention = 24. Better still, avoid IAM user passwords entirely."
    )

    def detect(self, ctx: ScanContext) -> Iterator[Finding]:
        account = ctx.account_id
        common = {
            "region": GLOBAL_REGION,
            "arn": f"arn:{ctx.partition}:iam::{account}:root",
            "name": "password-policy",
        }
        try:
            policy = inv.iam(ctx).get_account_password_policy()["PasswordPolicy"]
        except ClientError as exc:
            if inv.error_code(exc) == "NoSuchEntity":
                yield self.failed(
                    account,
                    "No account password policy (AWS default: 8 characters, reuse allowed)",
                    **common,
                )
            else:
                yield self.errored(account, exc, **common)
            return
        problems = []
        length = int(policy.get("MinimumPasswordLength", 0))
        reuse = int(policy.get("PasswordReusePrevention", 0))
        if length < ctx.config.min_password_length:
            problems.append(f"minimum length {length} < {ctx.config.min_password_length} (CIS 1.8)")
        if reuse < ctx.config.password_reuse_prevention:
            problems.append(f"reuse prevention {reuse} < {ctx.config.password_reuse_prevention} (CIS 1.9)")
        if problems:
            yield self.failed(account, "; ".join(problems), **common)
        else:
            yield self.passed(account, f"Length {length}, reuse prevention {reuse}", **common)
