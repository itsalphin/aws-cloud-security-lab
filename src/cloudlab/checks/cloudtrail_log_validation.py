from __future__ import annotations

from collections.abc import Iterator

from botocore.exceptions import ClientError

from cloudlab.core import inventory as inv
from cloudlab.core.check import Check
from cloudlab.core.context import ScanContext
from cloudlab.core.models import GLOBAL_REGION, Finding, Severity
from cloudlab.fixes import FixResult
from cloudlab.fixes import cloudtrail as ct_fixes


class CloudtrailLogValidation(Check):
    id = "cloudtrail_log_validation"
    title = "CloudTrail log file validation must be enabled"
    service = "cloudtrail"
    resource_type = "AWS::CloudTrail::Trail"
    severity = Severity.MEDIUM
    cis = ("3.2",)
    references = ("AWS FSBP CloudTrail.4",)
    rationale = (
        "Validation writes signed SHA-256 digest files, so you can prove after an incident "
        "that log files were not modified or deleted. An attacker with S3 access can "
        "otherwise quietly edit the evidence."
    )
    recommendation = "Enable log file validation on the trail (EnableLogFileValidation=true)."
    auto_remediation = True

    def detect(self, ctx: ScanContext) -> Iterator[Finding]:
        try:
            trails = inv.trails(ctx)
        except ClientError as exc:
            yield self.errored("trails", exc, region=GLOBAL_REGION)
            return
        for trail in trails:
            common = {
                "region": trail.get("HomeRegion", GLOBAL_REGION),
                "arn": trail["TrailARN"],
                "name": trail["Name"],
            }
            if trail.get("LogFileValidationEnabled"):
                yield self.passed(trail["TrailARN"], "Log file validation enabled", **common)
            else:
                yield self.failed(trail["TrailARN"], "Log file validation disabled", **common)

    def remediate(self, ctx: ScanContext, finding: Finding, *, dry_run: bool = True) -> FixResult:
        client = ctx.client("cloudtrail", finding.region)
        return ct_fixes.enable_log_file_validation(client, finding.resource_id, dry_run=dry_run)
