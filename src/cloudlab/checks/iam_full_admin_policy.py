from __future__ import annotations

from collections.abc import Iterator

from botocore.exceptions import ClientError

from cloudlab import iam_policy
from cloudlab.core import inventory as inv
from cloudlab.core.check import Check
from cloudlab.core.context import ScanContext
from cloudlab.core.models import GLOBAL_REGION, Finding, Severity


class IamFullAdminPolicy(Check):
    id = "iam_full_admin_policy"
    title = 'Attached IAM policies must not allow full "*:*" administrative privileges'
    service = "iam"
    resource_type = "AWS::IAM::ManagedPolicy"
    severity = Severity.HIGH
    cis = ("1.16",)
    references = ("AWS FSBP IAM.1",)
    rationale = (
        'A policy with Action "*" on Resource "*" turns every principal it is attached to into '
        "a full administrator: one leaked credential or compromised workload is a full "
        "account takeover. CIS 1.16 counts both customer-managed and AWS-managed policies."
    )
    recommendation = (
        "Replace the policy with least-privilege permissions for the tasks actually performed "
        "(IAM Access Analyzer can generate one from CloudTrail activity). Keep true admin "
        "access to a small, MFA-protected group."
    )

    def detect(self, ctx: ScanContext) -> Iterator[Finding]:
        client = inv.iam(ctx)
        try:
            policies = ctx.paginate(client, "list_policies", "Policies", Scope="All", OnlyAttached=True)
        except ClientError as exc:
            yield self.errored("policies", exc, region=GLOBAL_REGION)
            return
        for policy in policies:
            arn, name = policy["Arn"], policy["PolicyName"]
            common = {"region": GLOBAL_REGION, "arn": arn, "name": name}
            try:
                if not iam_policy.is_full_admin(inv.managed_policy_document(ctx, arn)):
                    yield self.passed(arn, "No *:* statement", **common)
                    continue
                attached = client.list_entities_for_policy(PolicyArn=arn)
            except ClientError as exc:
                yield self.errored(arn, exc, **common)
                continue
            entities = (
                [f"user:{u['UserName']}" for u in attached.get("PolicyUsers", [])]
                + [f"group:{g['GroupName']}" for g in attached.get("PolicyGroups", [])]
                + [f"role:{r['RoleName']}" for r in attached.get("PolicyRoles", [])]
            )
            owner = "AWS-managed" if ":iam::aws:policy/" in arn else "customer-managed"
            yield self.failed(
                arn,
                f"{owner} policy grants *:* and is attached to {', '.join(entities) or 'nothing'}",
                attached_to=entities,
                managed_by=owner,
                **common,
            )
