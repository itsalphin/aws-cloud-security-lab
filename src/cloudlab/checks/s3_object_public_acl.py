from __future__ import annotations

from collections.abc import Iterator

from botocore.exceptions import ClientError

from cloudlab.core import inventory as inv
from cloudlab.core.check import Check
from cloudlab.core.context import ScanContext
from cloudlab.core.models import Finding, Severity
from cloudlab.fixes import FixResult
from cloudlab.fixes import s3 as s3_fixes


class S3ObjectPublicAcl(Check):
    id = "s3_object_public_acl"
    title = "S3 bucket and object ACLs must not grant public access"
    service = "s3"
    resource_type = "AWS::S3::Bucket"
    severity = Severity.CRITICAL
    references = ("AWS FSBP S3.12", "AWS FSBP S3.2")
    rationale = (
        "An ACL grant to AllUsers or AuthenticatedUsers makes a bucket or a single object "
        "readable by anyone - it bypasses a carefully written bucket policy, and it is easy "
        "to miss because it lives on the object, not the bucket."
    )
    recommendation = (
        "Set Object Ownership to BucketOwnerEnforced (disables ACLs entirely), or at minimum "
        "turn on IgnorePublicAcls. Control access with bucket policies instead."
    )
    auto_remediation = True

    def detect(self, ctx: ScanContext) -> Iterator[Finding]:
        limit = ctx.config.max_objects_per_bucket
        for bucket in inv.buckets(ctx):
            name, region = bucket["Name"], bucket["Region"]
            common = {"region": region, "arn": inv.bucket_arn(ctx, name), "name": name}
            try:
                # Cheap short-circuits first: if ACLs cannot take effect, don't list objects.
                if inv.bucket_object_ownership(ctx, name, region) == "BucketOwnerEnforced":
                    yield self.passed(name, "ACLs disabled (BucketOwnerEnforced)", **common)
                    continue
                if inv.effective_public_access_block(ctx, name, region)["IgnorePublicAcls"]:
                    yield self.passed(name, "Public ACLs are ignored (IgnorePublicAcls)", **common)
                    continue
                s3 = ctx.client("s3", region)
                bucket_grants = inv.public_grants(s3.get_bucket_acl(Bucket=name).get("Grants", []))
                public_objects: list[str] = []
                scanned, truncated = 0, False
                for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
                    for obj in page.get("Contents", []):
                        if scanned >= limit:
                            truncated = True
                            break
                        scanned += 1
                        grants = s3.get_object_acl(Bucket=name, Key=obj["Key"]).get("Grants", [])
                        if inv.public_grants(grants):
                            public_objects.append(obj["Key"])
                    if truncated:
                        break
            except ClientError as exc:
                yield self.errored(name, exc, **common)
                continue
            details = {
                "public_bucket_grants": bucket_grants,
                "public_objects": public_objects[:25],
                "public_object_count": len(public_objects),
                "objects_scanned": scanned,
                "truncated": truncated,
            }
            if bucket_grants or public_objects:
                what = []
                if bucket_grants:
                    what.append(f"bucket ACL grants {', '.join(bucket_grants)}")
                if public_objects:
                    what.append(f"{len(public_objects)} public object(s) e.g. {public_objects[0]}")
                yield self.failed(name, "; ".join(what), **details, **common)
            else:
                note = f" (first {limit} objects only)" if truncated else ""
                yield self.passed(
                    name, f"No public ACL grants in {scanned} object(s){note}", **details, **common
                )

    def remediate(self, ctx: ScanContext, finding: Finding, *, dry_run: bool = True) -> FixResult:
        s3 = ctx.client("s3", finding.region)
        return s3_fixes.disable_acls(s3, finding.resource_id, dry_run=dry_run)
