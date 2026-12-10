from __future__ import annotations

from collections.abc import Iterator

from botocore.exceptions import ClientError

from cloudlab.core import inventory as inv
from cloudlab.core.check import Check
from cloudlab.core.context import ScanContext
from cloudlab.core.models import GLOBAL_REGION, Finding, Severity


class IamUserDirectPolicies(Check):
    id = "iam_user_direct_policies"
    title = "IAM users should receive permissions only through groups"
    service = "iam"
    resource_type = "AWS::IAM::User"
    severity = Severity.LOW
    cis = ("1.15",)
    references = ("AWS FSBP IAM.2",)
    rationale = (
        "Permissions attached straight to users drift: they are granted for one task, never "
        "removed, and invisible when you review group membership. Group-based access keeps "
        "who-can-do-what reviewable."
    )
    recommendation = (
        "Move each user's directly attached and inline policies to a group that matches the "
        "job function, add the user to it, and detach the user-level policies."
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
                attached = [p["PolicyName"] for p in inv.attached_policies(ctx, "user", name)]
                inline = [p for p, _ in inv.inline_policies(ctx, "user", name)]
            except ClientError as exc:
                yield self.errored(name, exc, **common)
                continue
            if attached or inline:
                yield self.failed(
                    name,
                    f"Direct policies: attached={attached or '-'}, inline={inline or '-'}",
                    attached=attached,
                    inline=inline,
                    **common,
                )
            else:
                yield self.passed(name, "No policies attached directly to the user", **common)
