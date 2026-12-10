# Design decisions

Each one in two or three lines: what, and why.

## Account and cost

1. **A standalone account on the Free plan, no Organizations or Control Tower.** Joining Organizations or creating a Control Tower landing zone moves an account to the Paid plan for good. A lab that plants public buckets also belongs nowhere near real workloads.
2. **Budget alert at $1 that ignores credits** (`include_credit = false`). On the Free plan credits hide spending; the alert should fire on what the lab actually uses, because credits run out.
3. **No NAT gateway, Elastic IP, public IPv4, Config recorder or non-micro instance.** These are the usual surprise charges. Public IPv4 alone is $0.005/hour whether or not it is used.
4. **Stopped t4g.micro instances in a subnet with no internet gateway.** The scanner only needs the instances to exist. Stopped, unreachable instances satisfy "open security groups attach only to instances with nothing listening" and cost only their EBS storage.
5. **Existing-account mode** (`existing_account_mode = true`). In an account that holds anything else, switching off account-wide S3 Block Public Access could expose other buckets, so the stack leaves account settings alone and the scorer drops the issues it did not plant.

## The lab

6. **Separate stacks with separate lifetimes** (bootstrap / vulnerable / remediation / secure). The budget and roles survive between sessions; everything billable is destroyed every session; the hardened twin exists for static analysis and is never applied by default.
7. **Only the vulnerable stack carries `lab=true`.** The tag is the remediator's scope. If bootstrap or remediation resources carried it, the Lambda could "fix" its own infrastructure.
8. **Plant with Terraform where possible, with a script where not.** A public snapshot share and a console password are post-deploy actions; `scripts/plant.py` does them and undoes them, and the password is random and discarded so no secret ever exists.
9. **Expiring exception tags on every planted resource.** Without them the remediator would undo the plants and Terraform would put them back on the next apply. `make up` sets the expiry three days ahead, so a forgotten lab does not stay vulnerable forever.
10. **Restore account guardrails after destroy.** Destroying the stack deletes the account-level settings instead of restoring safe ones (no BPA configuration, no password policy, EBS default encryption off). `make down` then turns on account BPA, a strict password policy and EBS default encryption, so every session ends with those protections on.

## Measuring

11. **Ground truth as an answer key, with categories.** `planted` (what the lab is for), `incidental` (real side effects, e.g. no access logging), `accepted-risk` (e.g. no Config recorder, by cost choice). Without the key, "found 40 issues" says nothing about missed ones.
12. **Negative controls and triage.** Resources built secure on purpose measure false positives. Any FAIL that matches nothing must be triaged by a person, and the score marks itself "not final" until that is done.
13. **`ERROR` is a status, never a pass.** If a check cannot read something, the finding says so and the affected issue is "not evaluated". A permission problem must not raise the posture score.
14. **Posture score weighted by severity, errors excluded.** Modelled on Security Hub's control-based score, but one critical failure outweighs several low ones. Errored and not-applicable checks are reported next to the score instead of inside it.
15. **Prowler benchmark with a mapping written before the run.** Same account, same role, back-to-back runs, a pinned version (5.54.0), and a mapping file that says which Prowler check means the same thing. Checks that catch only a precondition are shown as `related`, not counted.
16. **Time-to-remediate from CloudTrail's own clock.** TTR = Lambda finished minus the event's `eventTime`; delivery delay = Lambda received minus `eventTime`; the attack script records client-side "observed" time too. Three clocks keep each other honest.

## Scanner

17. **One check per file, discovered by a registry.** A check is an id, a CIS mapping, a severity, `detect()`, `explain()` and an optional `remediate()`. New checks need no wiring, and the CIS table in the docs is generated from the code.
18. **Read-only role for scanning, separate role for fixing.** `SecurityAudit` cannot change anything, so scanning is safe to run any time. Fixes need `make harden`, a dry run first, an explicit `yes`, and `--expect-account`.
19. **SARIF and HTML next to JSON.** SARIF is what GitHub code scanning and most security tools read; HTML is what a person reads; JSON is what the scorer and results collector read.

## Remediation

20. **EventBridge matches on event source and CloudTrail event name only; Python decides the rest.** The event name is not always the API name ([results](results.md) §7). "Is this rule world-open?" or "is this policy admin?" are hard to express and test in event patterns. In Python they are unit-tested against real-shaped CloudTrail events.
21. **Two scope gates.** IAM allows writes only to `cloudlab-*` buckets and to EC2/IAM resources with `aws:ResourceTag/lab=true`; the code reads the tag again. If the tags cannot be read, it does not act: touching something outside the lab is worse than a missed fix.
22. **Exceptions fail closed.** An exception needs an expiry and a reason, and may last at most 30 days. An expired, malformed or too-long exception is ignored, the resource is fixed, and the email says why.
23. **Dry-run first.** The Lambda deploys in dry-run and logs `would-remediate`. `make enforce` is a deliberate, separate step.
24. **Idempotent fixes and loop protection.** Every fix reads current state first and returns `no-op` if it is already safe. Events caused by the remediator's own role are skipped, so a fix never triggers another fix.
25. **Fail loudly, but only for real failures.** Out-of-scope, exception, AccessDenied and "not implemented" become audit records and emails. Only a bug or broken configuration raises, so Lambda retries and the dead-letter topic catch it.
26. **Dead-letter to the existing SNS topic, not a new SQS queue.** One fewer resource to encrypt, secure and tear down, and a failed event arrives as an email you will actually see.
27. **No X-Ray, VPC, customer managed KMS key, reserved concurrency or code signing on the Lambda.** Each costs money (VPC needs NAT or endpoints; a CMK is $1/month), extra setup (Signer profile) or can be rejected on a new account (concurrency quotas). Each skip is an inline, reasoned Checkov suppression.

## Shift-left and testing

28. **Hardened stacks must be clean; the vulnerable stack must fail.** CI asserts both. A green run on the vulnerable stack would mean the scanner broke, not that the code got safer.
29. **Only the hardened SARIF goes to the Security tab.** Ninety-plus intentional alerts from the vulnerable stack would bury real ones; that report is kept as an artifact instead. Upload runs on public repos only, because code scanning on private repos needs a paid GitHub licence.
30. **Every suppression is inline, with a reason, and audited.** `scripts/list_suppressions.py --check` fails CI if a reason is shorter than 20 characters or if anything in the vulnerable stack is suppressed.
31. **Measure what IaC scanning catches.** `scripts/iac_coverage.py` joins Checkov's output with the `iac` field of each ground-truth issue. It shows which planted issues Checkov missed although they are in the Terraform: a database port open to the world, an object made public by its ACL, a secret-looking Lambda environment variable, a PassRole privilege-escalation path. The runtime scanner caught them.
32. **moto for every test, so CI never needs credentials.** The end-to-end test rebuilds the whole lab in moto and runs every check against the answer key. It is a rehearsal, labelled as one, and never quoted as an AWS result.
33. **Pinned versions.** Terraform 1.17.3, tflint 0.66.0, Checkov 3.4.14, Prowler 5.54.0, GitHub Actions pinned to commit SHAs, with Dependabot to move them on purpose rather than by accident.
