from __future__ import annotations

from collections import Counter
from collections.abc import Iterator

from botocore.exceptions import ClientError

from cloudlab.core import inventory as inv
from cloudlab.core.check import Check
from cloudlab.core.context import ScanContext
from cloudlab.core.models import Finding, Severity


class VpcDefaultInUse(Check):
    id = "vpc_default_in_use"
    title = "Workloads should not run in the default VPC"
    service = "vpc"
    resource_type = "AWS::EC2::VPC"
    severity = Severity.LOW
    references = ("AWS Well-Architected SEC05 (network protection)",)
    rationale = (
        "Every default VPC subnet auto-assigns public IPv4 addresses and routes to an "
        "internet gateway, so anything launched there is internet-facing by default. It was "
        "designed for getting started, not for workloads with a deliberate network design."
    )
    recommendation = (
        "Move workloads to a purpose-built VPC with private subnets, then delete the default "
        "VPC (or leave it empty) in every region."
    )

    def detect(self, ctx: ScanContext) -> Iterator[Finding]:
        for region in ctx.regions:
            try:
                defaults = [v for v in inv.vpcs(ctx, region) if v.get("IsDefault")]
                for vpc in defaults:
                    vpc_id = vpc["VpcId"]
                    common = {
                        "region": region,
                        "arn": ctx.arn("ec2", f"vpc/{vpc_id}", region),
                        "name": inv.name_tag(vpc.get("Tags")) or "default",
                    }
                    enis = inv.network_interfaces_in_vpc(ctx, region, vpc_id)
                    if enis:
                        kinds = Counter(str(e.get("InterfaceType", "interface")) for e in enis)
                        yield self.failed(
                            vpc_id,
                            f"Default VPC has {len(enis)} network interface(s): {dict(kinds)}",
                            network_interfaces=[e["NetworkInterfaceId"] for e in enis][:25],
                            **common,
                        )
                    else:
                        yield self.passed(vpc_id, "Default VPC exists but is unused", **common)
            except ClientError as exc:
                yield self.errored(f"vpcs/{region}", exc, region=region)
