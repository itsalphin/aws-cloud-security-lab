from __future__ import annotations

from collections.abc import Iterator

from botocore.exceptions import ClientError

from cloudlab.core import inventory as inv
from cloudlab.core.check import Check
from cloudlab.core.context import ScanContext
from cloudlab.core.models import Finding, Severity


class EbsVolumeEncrypted(Check):
    id = "ebs_volume_encrypted"
    title = "EBS volumes must be encrypted"
    service = "ec2"
    resource_type = "AWS::EC2::Volume"
    severity = Severity.MEDIUM
    cis = ("2.2.1",)
    references = ("AWS FSBP EC2.3", "Prowler maps CIS 2.2.1 to this volume-level test")
    rationale = (
        "Unencrypted volumes produce unencrypted snapshots, which can be shared publicly or "
        "copied to another account in one API call. Encryption ties access to a KMS key "
        "policy, adding a second control an attacker must defeat."
    )
    recommendation = (
        "Volumes cannot be encrypted in place: snapshot, copy the snapshot with encryption, "
        "create a new volume, swap it in. Then enable EBS encryption by default."
    )

    def detect(self, ctx: ScanContext) -> Iterator[Finding]:
        for region in ctx.regions:
            try:
                volumes = inv.volumes(ctx, region)
            except ClientError as exc:
                yield self.errored(f"volumes/{region}", exc, region=region)
                continue
            for vol in volumes:
                vid = vol["VolumeId"]
                common = {
                    "region": region,
                    "arn": ctx.arn("ec2", f"volume/{vid}", region),
                    "name": inv.name_tag(vol.get("Tags")),
                }
                attached = [a.get("InstanceId") for a in vol.get("Attachments", [])]
                if vol.get("Encrypted"):
                    yield self.passed(vid, "Encrypted", **common)
                else:
                    yield self.failed(
                        vid,
                        f"Unencrypted {vol.get('Size')} GiB volume, attached to {attached or 'nothing'}",
                        attached_to=attached,
                        **common,
                    )
