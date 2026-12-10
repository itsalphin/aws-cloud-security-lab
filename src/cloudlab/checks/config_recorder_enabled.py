from __future__ import annotations

from collections.abc import Iterator

from botocore.exceptions import ClientError

from cloudlab.core.check import Check
from cloudlab.core.context import ScanContext
from cloudlab.core.models import Finding, Severity


class ConfigRecorderEnabled(Check):
    id = "config_recorder_enabled"
    title = "AWS Config must record all resource types in every region"
    service = "config"
    resource_type = "AWS::::Account"
    severity = Severity.MEDIUM
    cis = ("3.3",)
    references = ("AWS FSBP Config.1",)
    rationale = (
        "AWS Config keeps a configuration history ('what did this security group look like "
        "last Tuesday?') that CloudTrail alone cannot easily answer."
    )
    recommendation = (
        "Enable a configuration recorder for all supported resource types. In this lab it is "
        "deliberately off: the recorder is billed per configuration item and is a known "
        "cost trap - an accepted risk documented in ground-truth.yaml."
    )

    def detect(self, ctx: ScanContext) -> Iterator[Finding]:
        account = ctx.account_id
        for region in ctx.regions:
            common = {"region": region, "name": f"config-recorder/{region}"}
            client = ctx.client("config", region)
            try:
                recorders = client.describe_configuration_recorders().get("ConfigurationRecorders", [])
                statuses = {
                    s["name"]: s
                    for s in client.describe_configuration_recorder_status().get(
                        "ConfigurationRecordersStatus", []
                    )
                }
            except ClientError as exc:
                yield self.errored(account, exc, **common)
                continue
            good = [
                r["name"]
                for r in recorders
                if statuses.get(r["name"], {}).get("recording")
                and (r.get("recordingGroup") or {}).get("allSupported", False)
            ]
            if good:
                yield self.passed(account, f"Recorder {good[0]} records all resources", **common)
            else:
                yield self.failed(account, f"No recorder recording all resources in {region}", **common)
