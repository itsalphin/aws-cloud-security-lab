from __future__ import annotations

from collections.abc import Iterator

from botocore.exceptions import ClientError

from cloudlab import iam_policy
from cloudlab.core import inventory as inv
from cloudlab.core.check import Check
from cloudlab.core.context import ScanContext
from cloudlab.core.models import GLOBAL_REGION, Finding, Severity


class IamRoleTrustWildcard(Check):
    id = "iam_role_trust_wildcard"
    title = "Role trust policies must not let any AWS principal assume the role"
    service = "iam"
    resource_type = "AWS::IAM::Role"
    severity = Severity.CRITICAL
    references = ("IAM Access Analyzer external-access finding",)
    rationale = (
        'A trust policy with Principal {"AWS": "*"} and no restricting condition lets any '
        "identity in any AWS account assume the role - attackers only need to guess the "
        "role ARN, and role names are often predictable."
    )
    recommendation = (
        "Name the exact principals (account roots or role ARNs) that may assume the role. "
        "For third parties, also require sts:ExternalId; for your org, use aws:PrincipalOrgID."
    )

    def detect(self, ctx: ScanContext) -> Iterator[Finding]:
        try:
            roles = [r for r in inv.roles(ctx) if not inv.is_service_linked_role(r)]
        except ClientError as exc:
            yield self.errored("roles", exc, region=GLOBAL_REGION)
            return
        for role in roles:
            name = role["RoleName"]
            common = {"region": GLOBAL_REGION, "arn": role["Arn"], "name": name}
            try:
                trust = inv.role_trust_policy(ctx, role)
            except ClientError as exc:
                yield self.errored(name, exc, **common)
                continue
            public = iam_policy.public_trust_statements(trust)
            if public:
                labels = [iam_policy.statement_label(s, i) for i, s in enumerate(public)]
                yield self.failed(name, "Any AWS principal can assume this role", statements=labels, **common)
            else:
                yield self.passed(name, "Trust policy names specific principals", **common)
