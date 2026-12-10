from __future__ import annotations

from collections.abc import Iterator

from botocore.exceptions import ClientError

from cloudlab.core import inventory as inv
from cloudlab.core.check import Check
from cloudlab.core.context import ScanContext
from cloudlab.core.models import Finding, Severity


class VpcFlowLogsEnabled(Check):
    id = "vpc_flow_logs_enabled"
    title = "VPC flow logging must be enabled in every VPC"
    service = "vpc"
    resource_type = "AWS::EC2::VPC"
    severity = Severity.MEDIUM
    cis = ("3.7",)
    references = ("AWS FSBP EC2.6",)
    rationale = (
        "Flow logs are the network evidence for an investigation: which IPs talked to an "
        "instance, data volumes leaving the VPC, scanning and C2 beacons. Without them, "
        "network-level questions after an incident have no answer."
    )
    recommendation = (
        "Create a flow log for each VPC (at least REJECT traffic, ideally ALL) delivered to "
        "CloudWatch Logs or S3, with a retention period."
    )

    def detect(self, ctx: ScanContext) -> Iterator[Finding]:
        for region in ctx.regions:
            try:
                vpc_list = inv.vpcs(ctx, region)
                logs = inv.flow_logs(ctx, region)
            except ClientError as exc:
                yield self.errored(f"vpcs/{region}", exc, region=region)
                continue
            for vpc in vpc_list:
                vpc_id = vpc["VpcId"]
                common = {
                    "region": region,
                    "arn": ctx.arn("ec2", f"vpc/{vpc_id}", region),
                    "name": inv.name_tag(vpc.get("Tags")) or ("default" if vpc.get("IsDefault") else None),
                }
                active = [
                    fl
                    for fl in logs
                    if fl.get("ResourceId") == vpc_id and fl.get("FlowLogStatus", "ACTIVE") == "ACTIVE"
                ]
                if active:
                    yield self.passed(vpc_id, f"{len(active)} active flow log(s)", **common)
                else:
                    yield self.failed(
                        vpc_id,
                        "No active flow log",
                        is_default=bool(vpc.get("IsDefault")),
                        **common,
                    )
