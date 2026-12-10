from __future__ import annotations

from collections.abc import Iterator

from botocore.exceptions import ClientError

from cloudlab.core import inventory as inv
from cloudlab.core.check import Check
from cloudlab.core.context import ScanContext
from cloudlab.core.models import Finding, Severity
from cloudlab.fixes import FixResult
from cloudlab.fixes import ec2 as ec2_fixes


class Ec2SgAdminPortsOpen(Check):
    id = "ec2_sg_admin_ports_open"
    title = "Security groups must not allow 0.0.0.0/0 or ::/0 to SSH (22) or RDP (3389)"
    service = "ec2"
    resource_type = "AWS::EC2::SecurityGroup"
    severity = Severity.HIGH
    cis = ("5.2", "5.3")
    references = ("AWS FSBP EC2.53", "AWS FSBP EC2.54")
    rationale = (
        "Internet-wide scanners find open SSH/RDP within minutes and start credential "
        "stuffing and exploiting unpatched services. Remote administration should never "
        "be reachable from the whole internet."
    )
    recommendation = (
        "Revoke the 0.0.0.0/0 and ::/0 rules. Use AWS Systems Manager Session Manager (no "
        "inbound ports at all) or restrict the source to a known admin CIDR or VPN."
    )
    auto_remediation = True

    def detect(self, ctx: ScanContext) -> Iterator[Finding]:
        ports = ctx.config.admin_ports
        for region in ctx.regions:
            try:
                groups = inv.security_groups(ctx, region)
            except ClientError as exc:
                yield self.errored(f"security-groups/{region}", exc, region=region)
                continue
            for sg in groups:
                gid = sg["GroupId"]
                common = {
                    "region": region,
                    "arn": ctx.arn("ec2", f"security-group/{gid}", region),
                    "name": sg.get("GroupName"),
                }
                hits = inv.world_open_ingress(sg, ports)
                if hits:
                    exposed = sorted({p for h in hits for p in h["ports"]})
                    cidrs = sorted({h["cidr"] for h in hits})
                    yield self.failed(
                        gid,
                        f"Port(s) {exposed} open to {', '.join(cidrs)}",
                        open_rules=hits,
                        vpc_id=sg.get("VpcId"),
                        **common,
                    )
                else:
                    yield self.passed(gid, "No admin ports open to the internet", **common)

    def remediate(self, ctx: ScanContext, finding: Finding, *, dry_run: bool = True) -> FixResult:
        ec2 = ctx.client("ec2", finding.region)
        return ec2_fixes.revoke_world_ingress(ec2, finding.resource_id, dry_run=dry_run)
