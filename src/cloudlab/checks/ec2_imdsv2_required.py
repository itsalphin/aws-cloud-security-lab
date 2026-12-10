from __future__ import annotations

from collections.abc import Iterator

from botocore.exceptions import ClientError

from cloudlab.core import inventory as inv
from cloudlab.core.check import Check
from cloudlab.core.context import ScanContext
from cloudlab.core.models import Finding, Severity
from cloudlab.fixes import FixResult
from cloudlab.fixes import ec2 as ec2_fixes


class Ec2Imdsv2Required(Check):
    id = "ec2_imdsv2_required"
    title = "EC2 instances must require IMDSv2"
    service = "ec2"
    resource_type = "AWS::EC2::Instance"
    severity = Severity.HIGH
    cis = ("5.6",)
    references = ("AWS FSBP EC2.8",)
    rationale = (
        "IMDSv1 answers any plain GET to 169.254.169.254, so a single SSRF bug in an app on "
        "the instance hands an attacker the instance role's temporary credentials (the "
        "Capital One 2019 pattern). IMDSv2 requires a PUT-issued session token that SSRF "
        "usually cannot obtain."
    )
    recommendation = (
        "Set HttpTokens=required on every instance (and the account-level IMDS default), "
        "after confirming the instance's SDKs/agents support IMDSv2."
    )
    auto_remediation = True

    def detect(self, ctx: ScanContext) -> Iterator[Finding]:
        for region in ctx.regions:
            try:
                instances = inv.instances(ctx, region)
            except ClientError as exc:
                yield self.errored(f"instances/{region}", exc, region=region)
                continue
            for inst in instances:
                iid = inst["InstanceId"]
                common = {
                    "region": region,
                    "arn": ctx.arn("ec2", f"instance/{iid}", region),
                    "name": inv.name_tag(inst.get("Tags")),
                }
                opts = inst.get("MetadataOptions") or {}
                tokens = opts.get("HttpTokens", "optional")
                if opts.get("HttpEndpoint") == "disabled":
                    yield self.passed(iid, "Instance metadata service disabled", **common)
                elif tokens == "required":
                    yield self.passed(iid, "IMDSv2 required", **common)
                else:
                    yield self.failed(
                        iid,
                        f"IMDSv1 allowed (HttpTokens={tokens})",
                        state=inst.get("State", {}).get("Name"),
                        **common,
                    )

    def remediate(self, ctx: ScanContext, finding: Finding, *, dry_run: bool = True) -> FixResult:
        ec2 = ctx.client("ec2", finding.region)
        return ec2_fixes.require_imdsv2(ec2, finding.resource_id, dry_run=dry_run)
