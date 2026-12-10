from __future__ import annotations

from collections.abc import Iterator

from botocore.exceptions import ClientError

from cloudlab.core import inventory as inv
from cloudlab.core.check import Check
from cloudlab.core.context import ScanContext
from cloudlab.core.models import Finding, Severity


class LambdaAdminRole(Check):
    id = "lambda_admin_role"
    title = "Lambda functions must not run with an administrator role"
    service = "lambda"
    resource_type = "AWS::Lambda::Function"
    severity = Severity.HIGH
    references = ("Prowler iam_role_administratoraccess_policy",)
    rationale = (
        "Any code-execution bug in the function (a vulnerable dependency, injection in an "
        "event field) runs with full account admin. The role's credentials are also readable "
        "from the function's environment by anything that can run code in it."
    )
    recommendation = (
        "Give each function its own role with only the actions and resources it uses "
        "(start from AWSLambdaBasicExecutionRole for logs)."
    )

    def detect(self, ctx: ScanContext) -> Iterator[Finding]:
        for region in ctx.regions:
            try:
                functions = inv.functions(ctx, region)
            except ClientError as exc:
                yield self.errored(f"functions/{region}", exc, region=region)
                continue
            for fn in functions:
                name = fn["FunctionName"]
                role_arn = str(fn.get("Role", ""))
                role_name = role_arn.rsplit("/", 1)[-1]
                common = {"region": region, "arn": fn.get("FunctionArn"), "name": name}
                try:
                    admin = inv.is_principal_admin(ctx, "role", role_name)
                except ClientError as exc:
                    yield self.errored(name, exc, **common)
                    continue
                if admin:
                    yield self.failed(name, f"Execution role {role_name} grants *:*", role=role_arn, **common)
                else:
                    yield self.passed(
                        name, f"Execution role {role_name} is not admin", role=role_arn, **common
                    )
