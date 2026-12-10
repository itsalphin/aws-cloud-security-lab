from __future__ import annotations

from collections.abc import Iterator

from botocore.exceptions import ClientError

from cloudlab.core import inventory as inv
from cloudlab.core.check import Check
from cloudlab.core.context import ScanContext
from cloudlab.core.models import GLOBAL_REGION, Finding, Severity


class IamConsoleUserMfa(Check):
    id = "iam_console_user_mfa"
    title = "MFA must be enabled for every IAM user with a console password"
    service = "iam"
    resource_type = "AWS::IAM::User"
    severity = Severity.HIGH
    cis = ("1.10",)
    references = ("AWS FSBP IAM.5",)
    rationale = (
        "A console password alone falls to phishing, reuse from other breaches and "
        "credential stuffing. MFA turns a stolen password into a failed login."
    )
    recommendation = (
        "Register an MFA device (passkey/security key preferred) for the user, and attach a "
        "policy that denies everything except MFA self-management until MFA is present."
    )

    def detect(self, ctx: ScanContext) -> Iterator[Finding]:
        try:
            users = inv.users(ctx)
        except ClientError as exc:
            yield self.errored("users", exc, region=GLOBAL_REGION)
            return
        for user in users:
            name = user["UserName"]
            common = {"region": GLOBAL_REGION, "arn": user["Arn"], "name": name}
            try:
                if inv.login_profile(ctx, name) is None:
                    continue  # no console password: CIS 1.10 does not apply
                devices = inv.mfa_devices(ctx, name)
            except ClientError as exc:
                yield self.errored(name, exc, **common)
                continue
            if devices:
                yield self.passed(name, f"{len(devices)} MFA device(s)", **common)
            else:
                yield self.failed(name, "Console password without MFA", **common)
