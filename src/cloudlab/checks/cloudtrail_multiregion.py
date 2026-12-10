from __future__ import annotations

from collections.abc import Iterator

from botocore.exceptions import ClientError

from cloudlab.core import inventory as inv
from cloudlab.core.check import Check
from cloudlab.core.context import ScanContext
from cloudlab.core.models import GLOBAL_REGION, Finding, Severity


class CloudtrailMultiregion(Check):
    id = "cloudtrail_multiregion"
    title = "A multi-region CloudTrail trail must log all management events"
    service = "cloudtrail"
    resource_type = "AWS::::Account"
    severity = Severity.HIGH
    cis = ("3.1",)
    references = ("AWS FSBP CloudTrail.1",)
    rationale = (
        "CloudTrail is the account's audit log and the event source for auto-remediation. "
        "Attackers deliberately use regions nobody watches; only a multi-region trail that "
        "is logging read and write management events sees them."
    )
    recommendation = (
        "Create one multi-region trail with IsLogging=true and management events "
        "ReadWriteType=All, delivered to a locked-down S3 bucket."
    )

    def detect(self, ctx: ScanContext) -> Iterator[Finding]:
        account = ctx.account_id
        common = {"region": GLOBAL_REGION, "name": "cloudtrail"}
        try:
            states = []
            for trail in inv.trails(ctx):
                states.append(
                    {
                        "trail": trail["Name"],
                        "multi_region": bool(trail.get("IsMultiRegionTrail")),
                        "logging": bool(inv.trail_status(ctx, trail).get("IsLogging")),
                        "all_management_events": inv.trail_logs_management_events(ctx, trail),
                    }
                )
        except ClientError as exc:
            yield self.errored(account, exc, **common)
            return
        good = [s for s in states if s["multi_region"] and s["logging"] and s["all_management_events"]]
        if good:
            yield self.passed(
                account, f"Trail {good[0]['trail']} covers all regions", trails=states, **common
            )
        else:
            yield self.failed(
                account,
                f"No compliant multi-region trail ({len(states)} trail(s) found)",
                trails=states,
                **common,
            )
