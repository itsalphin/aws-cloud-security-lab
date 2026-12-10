from __future__ import annotations

from collections.abc import Iterator

from botocore.exceptions import ClientError

from cloudlab import iam_policy
from cloudlab.core import inventory as inv
from cloudlab.core.check import Check
from cloudlab.core.context import ScanContext
from cloudlab.core.models import GLOBAL_REGION, Finding, Severity

LAMBDA_SERVICE = "lambda.amazonaws.com"
INVOKE_VECTORS = (
    "lambda:InvokeFunction",
    "lambda:CreateEventSourceMapping",
    "lambda:AddPermission",
    "lambda:CreateFunctionUrlConfig",
)


class IamPrivescPassroleLambda(Check):
    id = "iam_privesc_passrole_lambda"
    title = "Principals must not be able to escalate via iam:PassRole + lambda:CreateFunction"
    service = "iam"
    resource_type = "AWS::IAM::User"
    severity = Severity.HIGH
    references = (
        "Rhino Security Labs AWS privilege escalation methods #15/#16",
        "MITRE ATT&CK T1098",
    )
    rationale = (
        "A principal that can create a Lambda function and pass it a more privileged role "
        "can write code that runs as that role - e.g. attaching AdministratorAccess to "
        "itself. CIS has no control for privilege-escalation paths; this check flags a "
        "principal only when a concrete target exists: an admin role that trusts "
        "lambda.amazonaws.com and that the principal's PassRole permission covers."
    )
    recommendation = (
        "Scope iam:PassRole to the specific, low-privilege execution roles the developer "
        "needs, add Condition iam:PassedToService = lambda.amazonaws.com, and never let "
        "admin-capable roles trust lambda.amazonaws.com."
    )

    def explain(self, finding: Finding) -> str:
        text = super().explain(finding)
        if finding.details.get("passable_privileged_roles"):
            role = finding.details["passable_privileged_roles"][0]
            text += (
                "\n\nAttack path: lambda:CreateFunction --role "
                f"{role} -> code calls iam:AttachUserPolicy(AdministratorAccess) -> "
                + " / ".join(finding.details.get("invoke_vectors") or ["needs a trigger"])
            )
        text += "\nLimitations: permission boundaries, SCPs and most Condition keys are not modelled."
        return text

    def detect(self, ctx: ScanContext) -> Iterator[Finding]:
        try:
            roles = [r for r in inv.roles(ctx) if not inv.is_service_linked_role(r)]
            users = inv.users(ctx)
            targets = [
                r
                for r in roles
                if iam_policy.trusts_service(inv.role_trust_policy(ctx, r), LAMBDA_SERVICE)
                and inv.is_principal_admin(ctx, "role", r["RoleName"])
            ]
        except ClientError as exc:
            yield self.errored("iam", exc, region=GLOBAL_REGION)
            return
        principals = [("user", u["UserName"], u["Arn"]) for u in users] + [
            ("role", r["RoleName"], r["Arn"]) for r in roles
        ]
        for kind, name, arn in principals:
            common = {
                "region": GLOBAL_REGION,
                "arn": arn,
                "name": name,
                "resource_type": "AWS::IAM::User" if kind == "user" else "AWS::IAM::Role",
            }
            try:
                docs = [doc for _, doc in inv.effective_documents(ctx, kind, name)]
            except ClientError as exc:
                yield self.errored(name, exc, **common)
                continue
            if any(iam_policy.is_full_admin(d) for d in docs):
                yield self.passed(
                    name,
                    "Already an administrator (covered by admin checks)",
                    already_admin=True,
                    **common,
                )
                continue
            if not iam_policy.allows_action_somewhere(docs, "lambda:CreateFunction"):
                yield self.passed(name, "Cannot create Lambda functions", **common)
                continue
            passable = [
                t["RoleName"]
                for t in targets
                if iam_policy.can_pass_role_to_service(docs, t["Arn"], LAMBDA_SERVICE)
            ]
            if not passable:
                yield self.passed(name, "Can create functions but cannot pass a privileged role", **common)
                continue
            vectors = [a for a in INVOKE_VECTORS if iam_policy.allows_action_somewhere(docs, a)]
            how = f" and run it via {', '.join(vectors)}" if vectors else " (no invoke permission found)"
            yield self.failed(
                name,
                f"Can create a Lambda function with admin role {passable[0]}{how}",
                passable_privileged_roles=passable,
                invoke_vectors=vectors,
                **common,
            )
