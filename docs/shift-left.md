# Shift-left: checking Terraform before it is deployed

Two GitHub Actions workflows run on every push and pull request; `make iac-check` runs the
same checks locally.

| Workflow | Job | Pass condition |
|---|---|---|
| `ci.yml` | `python` | ruff lint and format, pytest with coverage on moto. No AWS credentials exist in CI (dummy values and `AWS_EC2_METADATA_DISABLED`), so nothing can reach a real account |
| `iac-security.yml` | `terraform` | `terraform fmt -check`, `init -backend=false` + `validate` for all four stacks |
| | `tflint` | tflint 0.66.0 with the AWS ruleset 0.50.0 (`.tflint.hcl`): zero issues. SARIF uploaded to the Security tab |
| | `checkov` | **hardened stacks** (`bootstrap`, `remediation`, `secure`, `modules`): zero failures, SARIF to the Security tab. **Vulnerable stack**: must have failures (the job fails if it has none), results kept as an artifact, IaC coverage table in the job summary. Every suppression must have a reason |

The workflow also runs weekly, so new Checkov rules show up without a code change. Tool
versions are pinned (Terraform 1.17.3, tflint 0.66.0, Checkov 3.4.14) and every action is
pinned to a commit SHA; Dependabot proposes updates for actions, pip and Terraform
providers.

## A bug the gate itself had

While verifying the setup on 2026-12-10, the hardened-stack step was invoked as one Checkov
run with four `-d` flags (bootstrap, remediation, secure, modules). It printed four green
summaries, but every one had a resource count of 5, which is the bootstrap stack alone,
with cumulative pass counts (30, 60, 90, 120). Three stacks were never checked while the
gate looked green. Running each directory separately confirmed it (bootstrap 5 resources,
remediation 10, secure 37). I did not dig into whether this is a Checkov 3.4.14 bug or an
interaction with these flags; the fix does not depend on it:

- the gate is now one run over `terraform/` with `--skip-path terraform/vulnerable`: 52 resources, 228 passed, 0 failed, 15 skipped (exactly the 15 documented suppressions);
- `tests/test_ci_config.py` fails if any Checkov command in the Makefile or the workflow gets more than one `-d`, or if a new Terraform stack appears without anyone deciding whether the gate should cover it.

Lesson: check what a security gate actually scanned (resource counts), not just that it is green.

## Why the vulnerable stack is not sent to the Security tab

It is supposed to fail: 96 Checkov failures on purpose. In the Security tab they would bury
any real alert from the hardened stacks. The workflow instead asserts that it fails (a
green run would mean scanning broke), keeps the JSON as an artifact, and summarises which
planted issues were caught.

SARIF upload runs only when the repository is public: code scanning is free for public
repositories and needs a paid GitHub licence on private ones.

## What IaC scanning catches, measured

`scripts/iac_coverage.py` joins Checkov's JSON with the `iac` field of each ground-truth
issue (the Terraform resource that plants it and the Checkov rules that describe it). An
issue counts as caught only if one of those rules fails on that resource.

**Measured 2026-12-10, Checkov 3.4.14, `terraform/vulnerable`** (62 resources; 138 checks
passed, 96 failed):

- **16 of the 23 planted issues that exist in Terraform were caught** (16 of 25 overall; GT-11, the public snapshot share, and GT-13, the console password, are planted by script after deploy, so no IaC scanner can see them).
- Not caught, and why:

| Issue | Why Checkov does not flag it |
|---|---|
| GT-01 account-level S3 Block Public Access off | no rule failed on `aws_s3_account_public_access_block` |
| GT-06 object public through its ACL | no rule failed on `aws_s3_object` with `acl = "public-read"` |
| GT-08 MySQL 3306 open to the world | no rule failed on the 3306 ingress rule (the world-open rules that caught GT-07 are for specific ports such as 22 and 3389) |
| GT-18 PassRole + CreateFunction escalation | CKV_AWS_286 fires when `iam:PassRole` is allowed on `"*"`. Ours is scoped to `role/cloudlab-*`, which still includes an admin role: whether a scoped PassRole is dangerous depends on which roles exist, which a per-resource rule cannot know |
| GT-19 Lambda runs with an admin role | CKV_AWS_274 fires on the literal ARN `arn:aws:iam::aws:policy/AdministratorAccess`. Ours is built from `data.aws_partition`, which Checkov cannot resolve before plan, so the rule passes |
| GT-20 secret-looking value in a Lambda environment | CKV_AWS_45 looks for secret-shaped values; `planted-dummy-value-not-real` is not one |
| GT-21 public bucket accepts plain HTTP | no rule failed on the missing `aws:SecureTransport` deny |

The GT-18 and GT-19 explanations were confirmed with a scratch Terraform file run through
Checkov 3.4.14 with only those two rules: the literal-ARN attachment and the `"*"` PassRole
policy failed, the partition-built ARN and the scoped PassRole passed. The other rows only
record that no rule failed on that resource.

Reproduce with:

```bash
make iac-coverage
```

The point is not that Checkov is weak; it is that IaC scanning and runtime scanning see
different things. Checkov saw 16 issues before anything existed; the runtime scanner is
what catches the rest (and anything changed by hand after deploy).

## Suppressions

Rule: a suppression is an inline `#checkov:skip=<ID>:<reason>` on the resource, with a
reason of at least 20 characters, and **never** in `terraform/vulnerable` (the vulnerable
stack must show its problems). `scripts/list_suppressions.py --check` enforces both in CI;
`make suppressions` prints the live list.

As of 2026-12-10 there are 15, all in the hardened stacks:

| Stack | Check | Reason |
|---|---|---|
| remediation | CKV_AWS_158 | Audit records contain resource names, not secrets. A customer managed KMS key costs $1/month; CloudWatch Logs encrypts at rest by default |
| remediation | CKV_AWS_117 | No VPC. The function only calls AWS APIs; inside a VPC it would need a NAT gateway or interface endpoints, both billable |
| remediation | CKV_AWS_173 | The environment holds no secrets (mode, tag names, a topic ARN). Encrypting it with a customer managed key costs $1/month |
| remediation | CKV_AWS_272 | Code signing needs AWS Signer profiles. The package is built by Terraform from this repository and its SHA-256 is pinned in state |
| remediation | CKV_AWS_115 | AWS documents reduced concurrency quotas for new accounts and requires 100 executions to stay unreserved, so a reservation can be rejected outright. The event pattern bounds the fan-out |
| remediation | CKV_AWS_50 | X-Ray is not needed: every invocation writes a JSON audit record with timings |
| secure | CKV_AWS_126 | Detailed monitoring is billed per metric; basic monitoring is enough for a stopped lab instance |
| secure | CKV_AWS_109, CKV_AWS_111, CKV_AWS_356 | KMS key policy: `Resource "*"` means "this key"; these rules misread it |
| secure | CKV_AWS_252 | Per-file SNS notifications for CloudTrail add noise without detection value here |
| secure | CKV_AWS_18 | The access-log destination bucket cannot usefully log to itself |
| secure | CKV_AWS_145 | S3 server access logging only delivers to SSE-S3 buckets (AWS limitation) |
| secure | CKV_AWS_144 (×2) | Cross-region replication doubles cost and needs a second region |

## tflint

`.tflint.hcl` enables the Terraform plugin's recommended preset plus documented variables,
naming conventions and comment syntax, and the AWS ruleset (invalid instance types, AMI
and IAM policy mistakes and similar). It currently reports zero issues across all stacks.
