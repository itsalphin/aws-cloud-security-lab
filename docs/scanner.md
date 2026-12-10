# The scanner

`cloudlab-scan` reads an AWS account through a read-only role, runs every check, and writes
terminal, JSON, SARIF and HTML reports with a posture score. Then it grades itself against
the answer key.

```bash
.venv/bin/cloudlab-scan --help
```

| Command | What it does |
|---|---|
| `scan` | run checks (`--check` to pick, `--region` repeatable, `--fail-on high` for CI-style exit codes) |
| `list-checks` | the table below (`--format markdown/json/table`) |
| `explain <check>` | why the check matters and how to fix it; with `--scan`, for each finding |
| `score` | detection rate and false positives against `ground-truth.yaml` |
| `compare-prowler` | the same ground truth, scored for Prowler's OCSF output |
| `remediate` | fix FAIL findings from a scan: dry run unless `--apply --expect-account <id>` |

## A check

One file per check in `src/cloudlab/checks/`; the module name is the check id, and the
registry finds it on its own (`cloudlab.core.check.load_checks`). A real one, trimmed:

```python
class CloudtrailLogValidation(Check):
    id = "cloudtrail_log_validation"
    title = "CloudTrail log file validation must be enabled"
    service = "cloudtrail"
    resource_type = "AWS::CloudTrail::Trail"
    severity = Severity.MEDIUM
    cis = ("3.2",)
    rationale = "Validation writes signed digest files, so you can prove logs were not edited."
    recommendation = "Enable log file validation on the trail."
    auto_remediation = True

    def detect(self, ctx):
        try:
            trails = inv.trails(ctx)
        except ClientError as exc:
            yield self.errored("trails", exc, region=GLOBAL_REGION)
            return
        for trail in trails:
            if trail.get("LogFileValidationEnabled"):
                yield self.passed(trail["TrailARN"], "Log file validation enabled", ...)
            else:
                yield self.failed(trail["TrailARN"], "Log file validation disabled", ...)

    def remediate(self, ctx, finding, *, dry_run=True):
        return ct_fixes.enable_log_file_validation(ctx.client("cloudtrail", finding.region),
                                                   finding.resource_id, dry_run=dry_run)
```

- `detect()` yields one finding per resource: `PASS`, `FAIL` or `ERROR`. A check with no resources to look at yields nothing and counts as not applicable.
- `explain()` comes from the base class and uses `rationale`, `recommendation` and the finding.
- `remediate()` is optional and calls an idempotent function in `src/cloudlab/fixes/`, the same code the Lambda uses.
- Reads go through `cloudlab.core.inventory`, which caches describe/list calls for the run.

To add a check, start from [templates/new-check.md](templates/new-check.md).

## Checks

Generated from the code with `cloudlab-scan list-checks --format markdown`; a test fails if
this table and the code disagree. "custom" means no CIS AWS Foundations v3.0.0 control
covers it.

<!-- checks:begin -->
| Check | Severity | CIS AWS Foundations Benchmark v3.0.0 | Auto-fix | Title |
|---|---|---|---|---|
| `ebs_snapshot_public` | critical | custom | yes | EBS snapshots must not be public |
| `iam_role_trust_wildcard` | critical | custom | - | Role trust policies must not let any AWS principal assume the role |
| `iam_root_access_keys` | critical | 1.4 | - | The root user must not have access keys |
| `iam_root_mfa` | critical | 1.5 | - | The root user must have MFA enabled |
| `s3_bucket_policy_public` | critical | custom | yes | S3 bucket policy must not grant access to everyone |
| `s3_object_public_acl` | critical | custom | yes | S3 bucket and object ACLs must not grant public access |
| `cloudtrail_multiregion` | high | 3.1 | - | A multi-region CloudTrail trail must log all management events |
| `ec2_imdsv2_required` | high | 5.6 | yes | EC2 instances must require IMDSv2 |
| `ec2_sg_admin_ports_open` | high | 5.2, 5.3 | yes | Security groups must not allow 0.0.0.0/0 or ::/0 to SSH (22) or RDP (3389) |
| `ec2_sg_db_ports_open` | high | custom | yes | Security groups must not expose database ports to the internet |
| `iam_console_user_mfa` | high | 1.10 | - | MFA must be enabled for every IAM user with a console password |
| `iam_full_admin_policy` | high | 1.16 | - | Attached IAM policies must not allow full "*:*" administrative privileges |
| `iam_inline_admin_policy` | high | 1.16 | yes | Inline IAM policies must not grant full administrative privileges |
| `iam_privesc_passrole_lambda` | high | custom | - | Principals must not be able to escalate via iam:PassRole + lambda:CreateFunction |
| `lambda_admin_role` | high | custom | - | Lambda functions must not run with an administrator role |
| `lambda_env_secrets` | high | custom | - | Lambda environment variables must not contain plaintext secrets |
| `s3_account_public_access_block` | high | 2.1.4 | - | Account-level S3 Block Public Access must be on |
| `s3_bucket_public_access_block` | high | 2.1.4 | yes | S3 Block Public Access must be fully on for every bucket |
| `cloudtrail_kms_encryption` | medium | 3.5 | - | CloudTrail logs must be encrypted with a KMS customer managed key |
| `cloudtrail_log_validation` | medium | 3.2 | yes | CloudTrail log file validation must be enabled |
| `config_recorder_enabled` | medium | 3.3 | - | AWS Config must record all resource types in every region |
| `ebs_default_encryption` | medium | 2.2.1 | - | EBS encryption by default must be enabled in every region |
| `ebs_volume_encrypted` | medium | 2.2.1 | - | EBS volumes must be encrypted |
| `iam_password_policy` | medium | 1.8, 1.9 | - | IAM password policy must require 14+ characters and prevent reuse |
| `iam_unused_credentials` | medium | 1.11, 1.12 | - | Unused IAM credentials must be removed or disabled |
| `s3_bucket_access_logging` | medium | custom | - | S3 buckets should have server access logging enabled |
| `s3_bucket_tls_only` | medium | 2.1.1 | - | S3 bucket policy must deny requests that do not use TLS |
| `vpc_default_sg_restricts_all` | medium | 5.4 | - | Every VPC's default security group must restrict all traffic |
| `vpc_flow_logs_enabled` | medium | 3.7 | - | VPC flow logging must be enabled in every VPC |
| `cloudtrail_bucket_access_logging` | low | 3.4 | - | The CloudTrail S3 bucket must have server access logging enabled |
| `iam_user_direct_policies` | low | 1.15 | - | IAM users should receive permissions only through groups |
| `s3_bucket_versioning` | low | custom | yes | S3 buckets should have versioning enabled |
| `vpc_default_in_use` | low | custom | - | Workloads should not run in the default VPC |
<!-- checks:end -->

## Outputs

| Format | File | For |
|---|---|---|
| terminal | (stdout) | you, during a session |
| JSON | `reports/scan.json` (`cloudlab.scan/v1`) | `score`, `compare-prowler`, `remediate`, `collect_results.py` |
| SARIF 2.1.0 | `reports/scan.sarif` | GitHub code scanning and other SARIF tools |
| HTML | `reports/scan.html` | a self-contained report to read or share (all values escaped) |

## Posture score

```
score = 100 × Σ weight(passing checks) / Σ weight(passing + failing checks)
weights: critical 10, high 5, medium 3, low 1
```

A check is failing if any resource fails it. Checks that errored or had nothing to
evaluate are left out of the score and reported next to it, so a permission problem can
neither raise nor lower the score silently. The idea follows Security Hub's control-based
security score, with severity weights added so one critical failure outweighs several low
ones.

## Grading against the answer key

`ground-truth.yaml` lists every issue the lab is expected to have:

| Category | Meaning |
|---|---|
| `planted` | put there on purpose; the detection rate that matters |
| `incidental` | real side effects of how the lab is built (e.g. no access logging on lab buckets) |
| `accepted-risk` | left open on purpose for cost reasons (no Config recorder, no KMS on the trail) |

plus **negative controls**: resources built secure on purpose, with the checks they must
pass. Each issue names its resource (globs and `{account_id}` allowed) and the check ids
that count as detecting it.

Definitions used by `cloudlab-scan score`:

- **Detection rate** = issues with at least one matching `FAIL` / issues in scope. Reported for planted issues and for all labelled issues.
- **Not evaluated**: an expected check `ERROR`ed, so the issue is neither detected nor "clean".
- **False positive** = a `FAIL` on a negative control for a check it must pass, or an unlabelled `FAIL` a person triaged as false positive in `benchmarks/triage.yaml`.
- **Unlabelled** = a `FAIL` that matches no issue and no negative control. The report is marked not final until every unlabelled finding is triaged.
- **Precision** = true-positive findings / (true positives + false positives).
- **Skipped** (existing-account mode only) = issues the stack did not plant; left out of every number, and listed.

## Prowler benchmark

`make prowler` runs Prowler 5.54.0 with the same read-only role, right after our scan, and
`compare-prowler` scores its OCSF output against the same answer key using
`benchmarks/prowler-mapping.yaml`, written before the run, which says which Prowler checks
mean the same as each issue. Rules are in [benchmarks/README.md](../benchmarks/README.md).
Prowler findings that the answer key does not list, on resources with "cloudlab" in Prowler's
name or ARN, are reported as "Prowler-only candidates": possible gaps in our checks. Lab
resources Prowler names only by ID are not in the list.

## Tests

Checks have moto tests in `tests/checks/` for vulnerable and safe resources; the handling
of errors (a check that raises or hits AccessDenied becomes `ERROR`, never `PASS`) is tested
once for all checks in `tests/test_registry_and_scanner.py`. `tests/test_lab_e2e.py` rebuilds the whole vulnerable stack in moto, runs
all checks and scores them against the real `ground-truth.yaml`: a rehearsal of the AWS run,
not a substitute for it.
