from __future__ import annotations

from collections.abc import Iterator

from botocore.exceptions import ClientError

from cloudlab import iam_policy
from cloudlab.core import inventory as inv
from cloudlab.core.check import Check
from cloudlab.core.context import ScanContext
from cloudlab.core.models import Finding, Severity
from cloudlab.fixes import FixResult
from cloudlab.fixes import s3 as s3_fixes


class S3BucketPolicyPublic(Check):
    id = "s3_bucket_policy_public"
    title = "S3 bucket policy must not grant access to everyone"
    service = "s3"
    resource_type = "AWS::S3::Bucket"
    severity = Severity.CRITICAL
    references = ("AWS FSBP S3.2", "AWS FSBP S3.3", "related: CIS 2.1.4")
    rationale = (
        'A statement with Principal "*" and no restricting condition lets anyone on the '
        "internet call the granted S3 actions without credentials. Public read is the "
        "classic data leak; public write lets attackers plant malware or run up costs."
    )
    recommendation = (
        'Remove statements that grant Principal "*" (or pin them with aws:SourceVpce / '
        "aws:PrincipalOrgID conditions) and turn on Block Public Access so the next policy "
        "mistake cannot make the bucket public again."
    )
    auto_remediation = True

    def detect(self, ctx: ScanContext) -> Iterator[Finding]:
        for bucket in inv.buckets(ctx):
            name, region = bucket["Name"], bucket["Region"]
            common = {"region": region, "arn": inv.bucket_arn(ctx, name), "name": name}
            try:
                policy = inv.bucket_policy(ctx, name, region)
                if policy is None:
                    yield self.passed(name, "No bucket policy", **common)
                    continue
                public = iam_policy.public_statements(policy)
                aws_verdict = inv.bucket_policy_is_public_per_aws(ctx, name, region)
                is_public = aws_verdict if aws_verdict is not None else bool(public)
                evaluated_by = "GetBucketPolicyStatus" if aws_verdict is not None else "local evaluator"
                labels = [
                    iam_policy.statement_label(s, i)
                    for i, s in enumerate(iam_policy.statements(policy))
                    if s in public
                ]
                if not is_public:
                    yield self.passed(
                        name, "Bucket policy is not public", evaluated_by=evaluated_by, **common
                    )
                elif inv.effective_public_access_block(ctx, name, region)["RestrictPublicBuckets"]:
                    yield self.passed(
                        name,
                        "Policy is public but RestrictPublicBuckets neutralises it (latent risk)",
                        evaluated_by=evaluated_by,
                        latent_public_statements=labels,
                        **common,
                    )
                else:
                    yield self.failed(
                        name,
                        f"Bucket policy grants public access via {', '.join(labels) or 'a statement'}",
                        evaluated_by=evaluated_by,
                        public_statements=labels,
                        **common,
                    )
            except ClientError as exc:
                yield self.errored(name, exc, **common)

    def remediate(self, ctx: ScanContext, finding: Finding, *, dry_run: bool = True) -> FixResult:
        s3 = ctx.client("s3", finding.region)
        return s3_fixes.remove_public_policy_statements(s3, finding.resource_id, dry_run=dry_run)
