# cloudlab: break it, catch it, fix it automatically

A personal AWS security lab in four parts:

1. **Break it.** Terraform (plus a short script for two of them) builds a deliberately misconfigured AWS environment with **25 planted issues**, each one labelled in an answer key ([`ground-truth.yaml`](ground-truth.yaml)).
2. **Catch it.** A Python scanner (33 checks, one per file, mapped to CIS AWS Foundations v3.0.0 where a control exists) scans the account through a read-only role and scores itself against the answer key: detection rate, false positives, posture score. Prowler runs on the same account as a benchmark.
3. **Fix it automatically.** CloudTrail → EventBridge → Lambda reverts risky changes (public bucket policy, Block Public Access removed, SSH/RDP/DB open to the world, new access key, admin policy on a user, and IMDSv1 re-enabled once you write exercise #2), only on resources tagged `lab=true`, with dry-run mode, expiring exceptions, an audit log and email alerts.
4. **Stop it before deploy.** GitHub Actions runs `terraform fmt/validate`, tflint and Checkov. The hardened stacks must have zero findings; the vulnerable stack must fail, and the workflow reports which planted issues static analysis catches.

> **Status, 2026-12-10: first real AWS session done** (deploy, scan, attack, harden, tear down, on the Free plan). The scanner detected **24 of 25** planted issues with **0 false positives**; Prowler 5.54.0 (default checks, us-east-1 only) detected 20 of 25 on the same account. The remediator made **58 fixes**, with a median of **4.5 s** from the API call to the fix. Hardening raised the posture score from 16.3 to 46.3 out of 100. Out-of-pocket cost: ₹0. The live run also found a bug the test suite had missed (fixed), and showed that the attack script's anonymous client could still read a file for about 3 minutes after the fix. Every number, and what went wrong: [`docs/results.md`](docs/results.md). Static analysis: Checkov 3.4.14 flags **16 of the 23** planted issues that exist in Terraform (the other 2 of the 25 are planted by script after deploy). A second session the same evening triggered the one untested route (`PutUserPolicy`, reverted in 2.9–5.6 s), traced the 3-minute S3 window to the reader's open connection, added a confused-deputy condition to the remediator's role, and re-ran Prowler with the three settings behind its misses: [`docs/results.md`](docs/results.md) §8.

## How it fits together

```mermaid
flowchart LR
  subgraph laptop[Your laptop]
    TF[Terraform]
    SCAN[cloudlab-scan]
    PROW[Prowler 5.54.0]
  end
  subgraph acct[Lab AWS account - us-east-1]
    VULN[vulnerable stack<br/>25 planted issues]
    SR[role cloudlab-scanner<br/>SecurityAudit, read-only]
    RR[role cloudlab-remediation<br/>writes only to lab resources]
    CT[CloudTrail trail] --> EB[EventBridge rule<br/>8 risky API calls]
    EB --> L[Lambda cloudlab-remediator<br/>dry-run or enforce]
    L -- "fix (lab=true only)" --> VULN
    L --> LOGS[CloudWatch Logs<br/>audit records]
    L --> SNS[SNS email]
  end
  subgraph gh[GitHub Actions]
    CI[ruff + pytest on moto<br/>no credentials]
    IAC[fmt, validate, tflint, Checkov<br/>SARIF to Security tab]
  end
  TF --> VULN
  SCAN -- assume --> SR
  PROW -- assume --> SR
  SCAN -- "make harden" --> RR
```

More diagrams (remediation sequence, IAM trust) are in [`docs/architecture.md`](docs/architecture.md).

## Quick start

**Without AWS** (works now, costs nothing):

```bash
make setup
```

```bash
make test
```

```bash
make iac-check
```

`make setup` needs Python 3.12+. Terraform, tflint and Checkov setup is in [`docs/setup/tools.md`](docs/setup/tools.md).

**With AWS** (one session = about an hour): set up the account first ([`docs/setup/account-setup.md`](docs/setup/account-setup.md)), then follow [`docs/runbook.md`](docs/runbook.md). In short:

| Step | Command | What happens |
|---|---|---|
| once | `make bootstrap` | $1 budget alert, read-only scanner role, lab-scoped remediation role |
| deploy | `make up` | vulnerable stack + 2 scripted plants + remediator in dry-run (prints what it creates and costs first) |
| catch | `make scan score prowler` | scan, score against ground truth, benchmark against Prowler |
| fix | `make enforce attack ttr` | turn on auto-remediation, make 6 risky changes, measure time-to-remediate |
| harden | `make harden` | fix the remaining findings with the remediation role, rescan |
| record | `make results` | write the measured numbers into `docs/results.md` |
| **end** | **`make down`** | destroy, restore account guardrails, list anything billable that is left |

Every AWS-changing target prints what it creates and what it can cost, and Terraform shows its plan and waits for `yes`.

## Ground rules this repo keeps

- A standalone account on the AWS Free plan, no Organizations or Control Tower (either one moves the account to the Paid plan). Root has MFA and no access keys; daily work is an IAM admin user with MFA.
- No NAT gateways, Elastic IPs, Config recorder, public IPv4 addresses or anything bigger than a micro instance. Instances are stopped right after creation and have no public IP, in a subnet with no internet gateway, so nothing behind the world-open security groups can be reached from the internet.
- Planted data is dummy text. The "secret" in the Lambda environment is the string `planted-dummy-value-not-real`. The console user's password is random and thrown away. No access key is ever created for a lab user except the one the attack simulation creates and deletes in the same run.
- The remediator acts only on resources tagged `lab=true` (checked in code; IAM also limits its writes, by that tag for EC2 and IAM and by the `cloudlab-` name prefix for S3 buckets) and never on the account-wide settings.
- `terraform.tfvars` and state stay out of git (`.gitignore`, pre-commit hook).
- `make down` at the end of every session. [`docs/teardown-checklist.md`](docs/teardown-checklist.md) is the manual double-check.
- Numbers in the docs come from real runs, with the date and method. Anything not yet measured says so.

## Repository map

| Path | What |
|---|---|
| [`terraform/bootstrap`](terraform/bootstrap) | Budget alert, scanner role, remediation role. Created once, kept between sessions |
| [`terraform/vulnerable`](terraform/vulnerable) | The misconfigured environment. Expected to fail Checkov |
| [`terraform/remediation`](terraform/remediation) | EventBridge rule, Lambda, SNS topic, log group |
| [`terraform/secure`](terraform/secure) | Hardened twin of the vulnerable stack. Zero Checkov failures; a static-analysis target, not part of the normal flow |
| [`ground-truth.yaml`](ground-truth.yaml) | The answer key: 25 planted issues, incidental and accepted-risk issues, negative controls |
| [`src/cloudlab/checks`](src/cloudlab/checks) | One file per check: id, CIS mapping, severity, `detect()`, `explain()`, `remediate()` |
| [`src/cloudlab/remediator`](src/cloudlab/remediator) | The Lambda: routing, scope and exception policy, audit records, alerts |
| [`src/cloudlab/fixes`](src/cloudlab/fixes) | Idempotent fixes shared by `cloudlab-scan remediate` and the Lambda |
| [`scripts`](scripts) | Planting, attack simulation, TTR measurement, teardown check, IaC coverage, results collector |
| [`benchmarks`](benchmarks) | Prowler mapping, Prowler's check list, triage of non-lab findings |
| [`tests`](tests) | Unit and integration tests on moto, including an end-to-end rehearsal of the whole lab |
| [`docs`](docs) | Setup, runbook, design decisions, results, exercises, interview prep, write-ups |

## Docs

- Setup: [account](docs/setup/account-setup.md) · [tools](docs/setup/tools.md) · [cost guardrails](docs/cost-guardrails.md)
- Running it: [runbook](docs/runbook.md) · [teardown checklist](docs/teardown-checklist.md)
- How it works: [architecture](docs/architecture.md) · [design decisions](docs/design-decisions.md) · [scanner](docs/scanner.md) · [remediation](docs/remediation.md) · [shift-left CI](docs/shift-left.md)
- Results: [results](docs/results.md)
- Learning: [4-week plan](docs/plan.md) · [exercises](docs/exercises.md) · [interview prep](docs/interview/questions.md) · [templates for new checks](docs/templates/new-check.md)
- Write-ups (drafts; numbers from the 2026-12-10 session): [blog post](docs/deliverables/blog-post.md) · [video script](docs/deliverables/video-script.md) · [resume bullets](docs/deliverables/resume-bullets.md) · [LinkedIn post](docs/deliverables/linkedin-post.md)

## Two pieces are yours to write

The snapshot check's `detect()` and the IMDSv2 fix are left as exercises with tests waiting for them ([`docs/exercises.md`](docs/exercises.md)). Until you write them, the scanner reports GT-11 as "not evaluated" and the remediator logs `not-implemented` for IMDS changes, and the results say so.
