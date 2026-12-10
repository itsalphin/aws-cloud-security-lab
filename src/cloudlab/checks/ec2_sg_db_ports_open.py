from __future__ import annotations

from collections.abc import Iterator

from botocore.exceptions import ClientError

from cloudlab.core import inventory as inv
from cloudlab.core.check import Check
from cloudlab.core.context import ScanContext
from cloudlab.core.models import Finding, Severity
from cloudlab.fixes import FixResult
from cloudlab.fixes import ec2 as ec2_fixes


class Ec2SgDbPortsOpen(Check):
    id = "ec2_sg_db_ports_open"
    title = "Security groups must not expose database ports to the internet"
    service = "ec2"
    resource_type = "AWS::EC2::SecurityGroup"
    severity = Severity.HIGH
    references = ("AWS FSBP EC2.19", "not in CIS 5.2 (which covers admin ports only)")
    rationale = (
        "Databases (MySQL 3306, PostgreSQL 5432, MSSQL 1433, Redis 6379, MongoDB 27017, ...) "
        "exposed to the internet are brute-forced and mass-exploited; many ransomware "
        "campaigns simply scan for open database ports."
    )
    recommendation = (
        "Remove the 0.0.0.0/0 / ::/0 rules. Allow the database port only from the "
        "application tier's security group, and keep databases in private subnets."
    )
    auto_remediation = True

    def detect(self, ctx: ScanContext) -> Iterator[Finding]:
        ports = ctx.config.database_ports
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
                    yield self.failed(
                        gid,
                        f"Database port(s) {exposed} open to the internet",
                        open_rules=hits,
                        vpc_id=sg.get("VpcId"),
                        **common,
                    )
                else:
                    yield self.passed(gid, "No database ports open to the internet", **common)

    def remediate(self, ctx: ScanContext, finding: Finding, *, dry_run: bool = True) -> FixResult:
        ec2 = ctx.client("ec2", finding.region)
        return ec2_fixes.revoke_world_ingress(ec2, finding.resource_id, dry_run=dry_run)
