from __future__ import annotations

from collections.abc import Iterator

from botocore.exceptions import ClientError

from cloudlab import iam_policy
from cloudlab.core import inventory as inv
from cloudlab.core.check import Check
from cloudlab.core.context import ScanContext
from cloudlab.core.models import GLOBAL_REGION, Finding, Severity
from cloudlab.fixes import FixResult
from cloudlab.fixes import iam as iam_fixes

_TYPES = {"user": "AWS::IAM::User", "group": "AWS::IAM::Group", "role": "AWS::IAM::Role"}


class IamInlineAdminPolicy(Check):
    id = "iam_inline_admin_policy"
    title = "Inline IAM policies must not grant full administrative privileges"
    service = "iam"
    resource_type = "AWS::IAM::User"
    severity = Severity.HIGH
    cis = ("1.16",)
    references = ("Prowler iam_inline_policy_no_administrative_privileges",)
    rationale = (
        "Inline policies are embedded in a single user, group or role, so they do not show up "
        "in the managed-policy list that most reviews start from. An inline *:* grant is a "
        "hidden administrator - a favourite persistence trick after a compromise."
    )
    recommendation = (
        "Delete the inline policy and grant least-privilege access through a reviewed managed "
        "policy attached to a group or role."
    )
    auto_remediation = True

    def detect(self, ctx: ScanContext) -> Iterator[Finding]:
        try:
            principals = (
                [("user", u["UserName"], u["Arn"]) for u in inv.users(ctx)]
                + [
                    ("group", g["GroupName"], g["Arn"])
                    for g in ctx.paginate(inv.iam(ctx), "list_groups", "Groups")
                ]
                + [
                    ("role", r["RoleName"], r["Arn"])
                    for r in inv.roles(ctx)
                    if not inv.is_service_linked_role(r)
                ]
            )
        except ClientError as exc:
            yield self.errored("principals", exc, region=GLOBAL_REGION)
            return
        for kind, name, arn in principals:
            common = {
                "region": GLOBAL_REGION,
                "arn": arn,
                "name": name,
                "resource_type": _TYPES[kind],
            }
            try:
                inline = inv.inline_policies(ctx, kind, name)
            except ClientError as exc:
                yield self.errored(name, exc, **common)
                continue
            admin = [policy for policy, doc in inline if iam_policy.is_full_admin(doc)]
            if admin:
                yield self.failed(
                    name,
                    f"Inline policy {', '.join(admin)} grants *:*",
                    inline_policies=admin,
                    **common,
                )
            elif inline:
                yield self.passed(name, f"{len(inline)} inline polic(ies), none full-admin", **common)

    def remediate(self, ctx: ScanContext, finding: Finding, *, dry_run: bool = True) -> FixResult:
        if finding.resource_type != "AWS::IAM::User":
            return super().remediate(ctx, finding, dry_run=dry_run)
        return iam_fixes.delete_admin_inline_user_policies(inv.iam(ctx), finding.resource_id, dry_run=dry_run)
