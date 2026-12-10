# Results

Every number here comes from a real run and says when and how it was measured. Anything
not measured says so. The marked tables are written by `make results`
(`scripts/collect_results.py`) from the files in `reports/`; do not type numbers into them
by hand. Write the context around them yourself.

## Status

| Part | State |
|---|---|
| Shift-left: what Checkov catches before deploy | **measured** 2026-12-10 (local, static analysis) |
| Detection and false positives on AWS | **measured** 2026-12-10 (AWS, first session) |
| Prowler comparison | **measured** 2026-12-10 (AWS, first session) |
| Posture score before and after hardening | **measured** 2026-12-10 (AWS, first session) |
| Time to remediate | **measured** 2026-12-10 (AWS, first session; 58 fixes) |
| Cost | credits read before and after the session; the session's usage had not shown up in them yet (§6) |

## Run details

Fill in for the run the tables below come from.

| | |
|---|---|
| Date (UTC) | 2026-12-10, deployed 17:30, torn down by 18:42 (first real session) |
| Account | Path A (dedicated account, Free plan, no AWS Organizations) |
| Region | us-east-1 |
| Commit | `bc023b6` for the scans, Prowler and the first attack run (17:40). The S3 event-name fix and the attack script's new S3 check (both §7) are in the commit that adds these results. All three attack re-runs (17:59, 18:09, 18:19–18:36) used the fix; only the last used the new S3 check |
| Tools | cloudlab 0.1.0, Prowler 5.54.0 (Docker image), Checkov 3.4.14, Terraform 1.17.3, AWS provider 6.75.0, AWS CLI 2.43.6 |
| Exercises done | #1 snapshot detection: no · #2 IMDSv2 fix: no |

## 1. Detection against the answer key (AWS)

<!-- results:detection -->
| Metric | Value |
|---|---|
| Detection rate, planted issues | 24/25 (96.0%) |
| Detection rate, all labelled issues | 32/33 (97.0%) |
| False positives on negative controls | 0 |
| False positives from triage | 0 |
| Precision (TP / (TP + FP) findings) | 1.0 |
| Unlabelled findings left untriaged | 0 |

Missed planted issues: GT-11 (EBS snapshot shared publicly (createVolumePermission = all))
<!-- /results:detection -->

## 2. cloudlab vs Prowler 5.54.0 (AWS, same account, same role, back to back)

<!-- results:prowler -->
| Planted issues | cloudlab | Prowler 5.54.0 |
|---|---|---|
| Detected | 24/25 (96.0%) | 20/25 (80.0%) |

Both: 19. Only cloudlab: GT-06, GT-08, GT-17, GT-19, GT-22. Only Prowler: GT-11. No equivalent Prowler check: GT-17. Prowler FAILs outside ground truth on resources with "cloudlab" in their name or ARN: 63.
<!-- /results:prowler -->

Prowler ran with its default checks and configuration, limited to us-east-1
(`scripts/run_prowler.sh` passes `--region`), through the same read-only scanner role, right
after cloudlab's scan (17:34–17:40 UTC). All issues, planted and not: cloudlab 32/33,
Prowler 28/33. Three of Prowler's five misses depend on those settings. Why it missed each
one, and the one negative control it flagged (NEG-06), is in §7. The 63 FAILs above are only
on resources Prowler names with "cloudlab"; at least 19 more are on lab resources it names
only by ID (§7).

## 3. Posture score before and after `make harden` (AWS)

<!-- results:posture -->
| | Posture score | Passing checks | Failing checks | Errored | Failed findings (crit/high/med/low) |
|---|---|---|---|---|---|
| Before (planted) | 16.3/100 | 4 | 28 | 1 | 3/14/16/6 |
| After (make harden) | 46.3/100 | 12 | 20 | 1 | 1/9/15/3 |

Scan time (UTC): 2026-12-10T17:33:53.569289+00:00
<!-- /results:posture -->

The "after" scan ran at 18:38 UTC. `make harden` applied 10 fixes with the lab-scoped
remediation role: public S3 access, versioning, object ownership, world-open security group
rules, an inline admin policy, and CloudTrail log validation. It skipped one, IMDSv1 on
`cloudlab-legacy-app`, because that fix is exercise #2. The 20 checks still failing are ones
`make harden` does not fix:

- 5 account-wide settings. `make down` restores three of them at teardown.
- 6 IAM design issues: admin policies, the PassRole escalation, the wildcard trust, the admin Lambda role, a console user without MFA, and policies attached directly to users.
- 8 logging, encryption and network checks: access logs, KMS, flow logs, unencrypted volumes, TLS-only bucket policies, the default security group, and secrets in Lambda environment variables.
- The IMDSv2 check (exercise #2).

## 4. Time to remediate (AWS, `scripts/simulate_attacks.py` + `scripts/measure_ttr.py`)

TTR = Lambda finished − CloudTrail `eventTime` (one-second resolution). Observed = what the
attack script saw from outside.

<!-- results:ttr -->
| Scenario | n | TTR median s (eventTime -> fixed) | min-max | Observed median s (client) | Exposed median s (anonymous read allowed) |
|---|---|---|---|---|---|
| s3-public | 13 | 8.6 | 5.7-11.8 | 192.6 (n=5) | 192.6 (n=5) |
| sg-world | 11 | 4.3 | 2.6-5.9 | 4.6 (n=6) | - |
| iam-key | 11 | 2.8 | 2.3-3.5 | 2.9 (n=6) | - |
| iam-admin | 11 | 2.7 | 1.9-3.8 | 2.9 (n=6) | - |
| imds | 0 | not measured / not remediated (not-implemented, skipped) | | | |
<!-- /results:ttr -->

**Runs in the table.** The client-side columns come from two runs:

- The first `make attack`, at 17:40 UTC, before the S3 event-name fix. In it, s3-public and imds were not reverted.
- The final batch, at 18:19–18:36 UTC: `scripts/simulate_attacks.py` with four `--scenario`s and `--repeat 5`.

I made the table with `scripts/measure_ttr.py --attacks` and those two files. `make ttr` alone
reads every attack file, so it would also count the two runs in between (17:59 and 18:09 UTC).
Their s3-public numbers came from a check I later replaced (§7).

The TTR column uses every fix in the remediator's audit log for the session, including those
two runs and the by-hand test at 18:13 UTC. For imds, the remediator logged `not-implemented`
(exercise #2). The other imds record is the attack script's cleanup, which makes the instance
stricter, so the remediator skipped it.

**All fixes.** The remediator made 58 fixes in the session, all in enforce mode. Median TTR was
4.5 s (1.9–12.8 s). Most of that is delivery: CloudTrail and EventBridge got the event to the
Lambda after a median 3.7 s (`delivery_seconds`, Lambda start − `eventTime`). The s3-public row
counts only the bucket-policy fix. The Block Public Access fix took a median 8.2 s
(5.6–12.8 s, n=12), from the same audit log.

**s3-public: Observed and Exposed measure S3, not the remediator.** In all 5 final runs, the
policy statement was gone and Block Public Access was back on 8.6–12.4 s after the change. But
the attack script's anonymous client was still allowed to read the dummy file (HEAD requests)
until 189.1–193.5 s. Details in §7.

## 5. Shift-left: planted issues Checkov catches before deploy

Checkov 3.4.14 on `terraform/vulnerable` (measured 2026-12-10), joined with the `iac` field of `ground-truth.yaml`
by `scripts/iac_coverage.py`. Why each miss happens: [shift-left.md](shift-left.md).

<!-- results:iac -->
Checkov caught 16 of 23 planted issues that exist in Terraform (16/25 of all planted). Not caught: GT-01, GT-06, GT-21, GT-08, GT-18, GT-19, GT-20.
<!-- /results:iac -->

## 6. Cost

Target: ₹0 out of pocket. For each session, record the Free plan's remaining credits before
and after (`aws freetier get-account-plan-state`, or the Free plan credits page), then check
Billing → Bills the next day:

| Session (date) | Credits before | Credits after | Charged to card | Notes |
|---|---|---|---|---|
| 2026-12-10, 17:30–18:42 UTC | $120.00 (before deploying) | $140.00 (18:42 UTC, after teardown) | $0: the Free plan takes usage from credits | Credits went up, not down. The Free plan adds $20 for each starter activity you complete, and "Create a web app using AWS Lambda" showed as completed after the session. One of the session's two Lambda functions (the remediator or `cloudlab-legacy-fn`) most likely completed it. The session's own usage was not in the figure yet, because billing data can take up to a day. Billing → Bills not checked yet. |

Teardown check at 18:41 UTC (`scripts/teardown_check.py`): nothing billable in us-east-1.
The only lab resources left are the bootstrap stack's two roles and its `cloudlab-monthly`
budget, which are meant to stay (the check does not look at budgets). Both stacks had 0
resources left in state, and the account guardrails were restored.

## 7. What failed, was skipped, or surprised me

Write it down plainly; it belongs in the results as much as the numbers do.

**The remediator never saw Block Public Access changes (bug, fixed in this session).** In
the first `make attack` (17:40 UTC), the s3-public scenario was not reverted within 300 s.
The remediator removed the public bucket-policy statement 10 s after the call, but Block
Public Access stayed off. The EventBridge rule and the router listened for
`DeletePublicAccessBlock` and `PutPublicAccessBlock`, which are the S3 API operation names.
CloudTrail records the bucket-level calls as `DeleteBucketPublicAccessBlock` and
`PutBucketPublicAccessBlock`, and the account-level setting as `PutAccountPublicAccessBlock`.
CloudTrail's event history for the day had 0 events under the two old names.

All 274 tests that passed at commit `bc023b6` (unit and moto) passed with the wrong names. I
had written the sample events by hand, with the same names as the rule. The real
`TestEventPattern` check (`scripts/test_event_patterns.py`) could not have caught it either:
it only checks the rule against those same samples. I had not run it before the session.

Fixed at 17:58 UTC:

- the rule and the router;
- the event names in the two Block Public Access sample events, now the names from real records;
- a new account-level sample that must not match;
- a test that every event name in the rule has a route.

The real `TestEventPattern` check then passed 14/14 against AWS. This session added 4 tests.
Every s3-public run after the fix was reverted (§4).

**On S3, "fixed" is not "private everywhere".** My attack script first judged the bucket safe
from `GetBucketPolicyStatus` and the Block Public Access settings. After the event-name fix, it
reported each s3-public run reverted only 78–81 s after the change (6 runs). Yet the
remediator's audit log had both halves fixed within 13 s. To find out why, I made the change
once more by hand (18:13 UTC) and watched it three ways:

- An unsigned `curl` GET, a new process each time, read the dummy file 2 s after the change. It was denied from 9.5 s.
- The client that made the change kept getting `IsPublic: true` from `GetBucketPolicyStatus` until 124 s.
- A second client never saw the bucket as public at all.

So I replaced `GetBucketPolicyStatus` with a read of the policy document, kept the Block
Public Access read, and added an unsigned request for the object. In the final 5 runs, the
policy and Block Public Access were safe 8.6–12.4 s after the change. But the script's
unsigned boto3 client was still allowed to read the file until 189.1–193.5 s. That client is
created once per run. It sends one HEAD request per check, and each check makes three
requests and then waits 1 s, so roughly every 2 s.

The by-hand `curl` test differs from it in several ways:

- a new process for every request, not one client;
- GET, not HEAD;
- the regional endpoint, not `s3.amazonaws.com`;
- a different run.

I did not find out which of these matters. Either way, the remediator's TTR (8.6 s median for
the policy fix) understates how long the data can stay readable. For this lab, assume
minutes, not seconds.

**Prowler missed five planted issues, and three of the misses depend on how I ran it.** I
checked each one against Prowler 5.54.0's source code and its raw output:

- GT-08 (MySQL open to the world): `cloudlab-open-db` is not attached to any network interface, and Prowler's port checks skip unattached security groups unless you pass `--scan-unused-services`. I did not re-run Prowler with that flag.
- GT-19 (Lambda running with an admin role): `iam_role_administratoraccess_policy` skips service roles (`not role.is_service_role`), and `cloudlab-lambda-admin` is a Lambda service role.
- GT-22 (single-region trail): `cloudtrail_multi_region_enabled` passes a region when any trail logs there. I scanned only us-east-1, where the single-region trail logs: "Trail cloudlab-trail is not multiregion and it is logging", PASS.
- GT-06 (object made public through its ACL): Prowler's object-ACL check, `s3_bucket_object_public`, is off by default (`s3_bucket_object_public_enabled: False` in its `config.yaml`). I ran Prowler with the default configuration, so that check reported nothing. My Prowler mapping had wrongly said there is no such check; it is fixed. Prowler called the ACL bucket "not public" (`s3_bucket_public_access`) and flagged that it allows ACLs (`s3_bucket_acl_prohibited`).
- GT-17 (role trusts any AWS principal): none of Prowler's IAM checks covers a trust policy with `Principal: {"AWS": "*"}`. Its 10 checks on `cloudlab-partner-access` all passed.

GT-06, GT-08 and GT-22 depend on Prowler's settings. I did not re-run it with the object-ACL
check on, with `--scan-unused-services`, or on all regions.

Prowler found one planted issue that cloudlab did not: GT-11, the public snapshot (exercise #1
below). It also reported 63 FAILs, from 32 checks, that match no answer-key issue, on
resources with "cloudlab" in their Prowler name or ARN. That marker is how the comparison
recognises lab resources. But Prowler names some lab resources only by ID: the instances,
volumes, snapshot, security groups, VPC and subnets. At least 19 more FAILs, from 13 more
checks, are on those, and the comparison does not count them. I did not sort those 19. By my
reading of the 63:

- 49 are hardening beyond the lab's scope: customer-managed KMS keys, replication, object lock, MFA delete, hardware MFA, Lambda inside a VPC, log retention.
- 13 are other angles on planted issues, mostly on the two admin policies (for example, full access to KMS and CloudTrail).
- 1 is a false positive on a negative control. `iam_policy_allows_privilege_escalation` flagged `cloudlab-ops` (NEG-06), listing `iam:PassRole` with `lambda:CreateFunction`. That policy's PassRole only applies when `iam:PassedToService` is `ec2.amazonaws.com`, so it cannot hand a role to Lambda. cloudlab passes NEG-06, as it should.

Some of those findings are about my own remediation stack: the `cloudlab-remediator` role's
trust policy has no confused-deputy condition (high), its environment variables are not
encrypted with a customer-managed KMS key, and its log group has no KMS key or data-protection
policy. I did not fix these in this session.

**The two exercises are not written yet, by design.** GT-11 is "not evaluated" because
`ebs_snapshot_public.detect()` is exercise #1, so detection is 24/25 rather than 25/25. The
IMDS attack scenario was not reverted because the IMDSv2 fix is exercise #2: the remediator
received the event and logged it, but has no fix to apply. GT-11 is in §1. The one IMDS run
(17:45 UTC, in the first `make attack`) is in §4.

**Three unlabelled findings, all real, none from the lab:** the default VPC has no flow logs;
the default VPC's default security group allows traffic from itself; and `lab-admin` has
`IAMUserChangePassword` attached directly, because the IAM console attaches it when you tick
"require password reset". Their triage rules are in `benchmarks/triage.yaml`.

**Setup.** The MFA-protected roles accepted an `aws login` session only once `lab-admin` had
its own MFA device and the console sign-in used it. My first version of the setup guide got
this wrong. boto3 needs its `[crt]` extra (`boto3[crt]`) to use `aws login` sessions. Both are fixed in
[the setup guide](setup/account-setup.md).

**Not checked.** The alert email subscription was still "pending confirmation", so no alert
emails were delivered during the session.

---

## Local verification (not AWS)

Measured on the development machine on 2026-12-10, with no AWS credentials:

| Check | Result |
|---|---|
| `make test` (pytest + moto) | 278 passed, 4 xfailed (the four exercise tests, by design); 90% combined line and branch coverage (`pytest --cov=cloudlab --cov-branch`) |
| `make lint` (ruff) | clean |
| `terraform fmt` / `validate` | clean; all four stacks valid (Terraform 1.17.3) |
| tflint 0.66.0 + AWS ruleset 0.50.0 | 0 issues |
| Checkov 3.4.14, hardened stacks | 52 resources: 228 passed, 0 failed, 15 skipped (the 15 documented suppressions) |
| Checkov 3.4.14, `terraform/vulnerable` | 62 resources: 138 passed, 96 failed (expected) |

## Rehearsal in moto (a simulation, NOT an AWS result)

`tests/test_lab_e2e.py` rebuilds the vulnerable stack and the scripted plants in
[moto](https://github.com/getmoto/moto), runs every check and scores the findings against
the real `ground-truth.yaml`. Run on 2026-12-10:

| Metric | Value in moto |
|---|---|
| Planted issues detected | 24 of 25; GT-11 "not evaluated" because exercise #1 is not written yet |
| All labelled issues detected | 32 of 33 |
| False positives | 1: NEG-03 (root user MFA), because moto's simulated root user has no MFA |
| Untriaged unlabelled findings | 0 |
| Posture score | 9.5 / 100 (3 passing checks, 29 failing, 1 errored) |

This shows that the pipeline (deploy shape → checks → scoring) works end to end. It says
nothing about how real AWS APIs behave, so **do not quote these as results**; the AWS run
above is what counts.
