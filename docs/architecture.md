# Architecture

Four Terraform stacks, one Python package, a handful of scripts. Everything runs in one
standalone AWS account in `us-east-1` (IAM events reach EventBridge only in us-east-1).

## Stacks and lifetimes

```mermaid
flowchart TB
  subgraph keep[Kept between sessions]
    B[terraform/bootstrap<br/>budget alert<br/>role cloudlab-scanner<br/>role cloudlab-remediation]
  end
  subgraph session[Created and destroyed every session]
    V[terraform/vulnerable<br/>25 planted issues, tag lab=true]
    P[scripts/plant.py<br/>public snapshot, console password]
    R[terraform/remediation<br/>EventBridge rule, Lambda, SNS, log group]
  end
  subgraph never[Never applied in the normal flow]
    S[terraform/secure<br/>hardened twin, Checkov target]
  end
  B --> V --> P --> R
```

| Stack | Default tags | Why it is separate |
|---|---|---|
| bootstrap | `project=cloudlab`, `stack=bootstrap` | Free, and you want the budget alert and roles to outlive any one session |
| vulnerable | `lab=true`, `project=cloudlab`, `stack=vulnerable` | The only stack tagged `lab=true`, so the only one the remediator may touch |
| remediation | `project=cloudlab`, `stack=remediation` | Deployed after the plants exist, so planting does not trigger it; destroyed first |
| secure | `project=cloudlab`, `stack=secure` | Shows what "fixed" looks like in code; applying it would create a $1/month KMS key |

Every stack has `allowed_account_ids = [var.expected_account_id]` in its provider block, so
a stale profile pointing at another account makes Terraform stop before it plans anything.

## What the vulnerable stack builds

| Area | Resources (names) | Planted issues |
|---|---|---|
| Account | S3 account Block Public Access off, weak password policy, EBS default encryption off | GT-01, GT-02, GT-03 |
| S3 | `cloudlab-public-<acct>`, `cloudlab-acl-<acct>`, `cloudlab-cloudtrail-<acct>`, `cloudlab-demo-<acct>` | GT-04, 05, 06, 21, 24, 25 |
| Network | `cloudlab-vpc` (no internet gateway), `cloudlab-open-admin` (22/3389 from anywhere), `cloudlab-open-db` (3306 from anywhere), `cloudlab-private-app`, `cloudlab-demo-sg` | GT-07, 08, 12 |
| Compute | `cloudlab-legacy-app` (IMDSv1, unencrypted root), `cloudlab-demo-instance`, both t4g.micro and stopped; a 1 GiB volume and its snapshot | GT-09, 10, 11 |
| IAM | users `cloudlab-console-user`, `cloudlab-ci-deployer`, `cloudlab-legacy-admin`, `cloudlab-full-admin`, `cloudlab-ops-user`, `cloudlab-demo-user`; role `cloudlab-partner-access` (trusts any AWS principal, but its only policy denies everything) | GT-13 to 18 |
| Lambda | `cloudlab-legacy-fn` with an administrator role and a dummy "password" in its environment | GT-19, 20 |
| Logging | `cloudlab-trail`: single-region, no log file validation, no KMS | GT-22, 23 |

The `cloudlab-demo-*` resources start secure (they are negative controls) and are what
`make attack` breaks on purpose. With `existing_account_mode = true` the account-wide
settings and the two plants that need them (GT-04, GT-06) are left out.

## Scanning

```mermaid
flowchart LR
  A[cloudlab-scan scan] -->|assume role, MFA| R[cloudlab-scanner<br/>AWS managed SecurityAudit]
  R --> API[Describe/Get/List APIs]
  A --> C[33 checks<br/>one file each]
  C --> F[Findings: PASS, FAIL, ERROR]
  F --> O[terminal, JSON, SARIF, HTML<br/>posture score]
  O --> S[cloudlab-scan score<br/>vs ground-truth.yaml]
  O --> PW[cloudlab-scan compare-prowler<br/>vs Prowler OCSF output]
```

The scanner only reads. It runs through `cloudlab-scanner`, whose sole policy is
`SecurityAudit`, so a bug in a check cannot change the account. `ERROR` is a separate
status: a permission problem is reported, never counted as a pass. Details: [scanner.md](scanner.md).

## Auto-remediation

```mermaid
sequenceDiagram
  autonumber
  participant You as make attack
  participant API as AWS API (S3/EC2/IAM)
  participant CT as CloudTrail
  participant EB as EventBridge
  participant L as Lambda cloudlab-remediator
  participant Out as CloudWatch Logs + SNS
  You->>API: e.g. PutBucketPolicy with Principal "*"
  API-->>CT: management event (eventTime)
  CT-->>EB: "AWS API Call via CloudTrail"
  EB->>L: async invoke (retries up to 1 h)
  L->>L: route: which fix, which resource?
  L->>API: read tags: lab=true? live exception?
  L->>API: fix (skipped in dry-run; no-op if already safe)
  L->>Out: audit record (eventTime, received_at, finished_at)
  L->>Out: email for remediated, would-remediate, failed, not-implemented, scope-unverified
```

Scope is enforced twice: the Lambda's IAM policy only allows writes to `cloudlab-*`
buckets and to EC2/IAM resources tagged `lab=true` (`aws:ResourceTag` conditions), and
the code reads the tag again before acting. If the tags cannot be read, it does not act.
Details: [remediation.md](remediation.md).

## IAM

```mermaid
flowchart LR
  ROOT[root user<br/>MFA, no access keys, locked away]
  ADM[IAM user for daily work<br/>MFA, in an Admins group]
  ADM -->|sts:AssumeRole<br/>MFA required by default| SCN[cloudlab-scanner<br/>SecurityAudit]
  ADM -->|sts:AssumeRole<br/>MFA required by default| REM[cloudlab-remediation<br/>lab-scoped fixes]
  LAMBDA[lambda.amazonaws.com] -->|trust| LR[cloudlab-remediator<br/>lab-scoped fixes, logs, SNS publish]
```

`cloudlab-remediation` (for `make harden`) and the Lambda's role share one policy
document, from `terraform/modules/remediation-policy`; the human role also gets the
fixes that only the scanner flow uses (snapshot sharing, bucket versioning, object
ownership and ACLs, CloudTrail log file validation).

## Shift-left

```mermaid
flowchart LR
  PR[push / pull request] --> CI[ci.yml<br/>ruff, pytest on moto]
  PR --> IAC[iac-security.yml]
  IAC --> FMT[terraform fmt + validate<br/>all stacks]
  IAC --> TFL[tflint + AWS ruleset]
  IAC --> CK1[Checkov: hardened stacks<br/>must be zero] --> SARIF[SARIF to Security tab<br/>public repos]
  IAC --> CK2[Checkov: vulnerable stack<br/>must fail] --> COV[which planted issues<br/>IaC scanning catches]
```

Details: [shift-left.md](shift-left.md).
