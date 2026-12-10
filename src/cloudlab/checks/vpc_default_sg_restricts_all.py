from __future__ import annotations

from collections.abc import Iterator

from botocore.exceptions import ClientError

from cloudlab.core import inventory as inv
from cloudlab.core.check import Check
from cloudlab.core.context import ScanContext
from cloudlab.core.models import Finding, Severity


class VpcDefaultSgRestrictsAll(Check):
    id = "vpc_default_sg_restricts_all"
    title = "Every VPC's default security group must restrict all traffic"
    service = "vpc"
    resource_type = "AWS::EC2::SecurityGroup"
    severity = Severity.MEDIUM
    cis = ("5.4",)
    references = ("AWS FSBP EC2.2",)
    rationale = (
        "Resources launched without an explicit security group land in the default group, "
        "which by default lets members talk to each other on every port and reach anywhere "
        "outbound - an easy lateral-movement path that nobody chose deliberately."
    )
    recommendation = (
        "Remove all inbound and outbound rules from each default security group and attach "
        "purpose-built groups instead (Terraform: aws_default_security_group with no rules)."
    )

    def detect(self, ctx: ScanContext) -> Iterator[Finding]:
        for region in ctx.regions:
            try:
                groups = inv.security_groups(ctx, region)
            except ClientError as exc:
                yield self.errored(f"security-groups/{region}", exc, region=region)
                continue
            labels = {v["VpcId"]: _vpc_label(v) for v in inv.vpcs(ctx, region)}
            for sg in groups:
                if sg.get("GroupName") != "default":
                    continue
                gid = sg["GroupId"]
                common = {
                    "region": region,
                    "arn": ctx.arn("ec2", f"security-group/{gid}", region),
                    # "default (cloudlab-vpc)" reads better than a bare VPC id in reports
                    "name": f"default ({labels.get(sg.get('VpcId'), sg.get('VpcId'))})",
                }
                inbound = len(sg.get("IpPermissions", []))
                outbound = len(sg.get("IpPermissionsEgress", []))
                if inbound or outbound:
                    yield self.failed(
                        gid,
                        f"Default SG has {inbound} inbound and {outbound} outbound rule(s)",
                        vpc_id=sg.get("VpcId"),
                        **common,
                    )
                else:
                    yield self.passed(gid, "Default SG has no rules", vpc_id=sg.get("VpcId"), **common)


def _vpc_label(vpc: dict) -> str:
    return inv.name_tag(vpc.get("Tags")) or ("default-vpc" if vpc.get("IsDefault") else vpc["VpcId"])
