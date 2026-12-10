# Results

Every number here comes from a real run and says when and how it was measured. Anything
not measured says so. The marked tables are written by `make results`
(`scripts/collect_results.py`) from the files in `reports/`; do not type numbers into them
by hand. Write the context around them yourself.

## Status

| Part | State |
|---|---|
| Shift-left: what Checkov catches before deploy | **measured** 2026-12-10 (local, static analysis) |
| Detection and false positives on AWS | not measured yet: needs an AWS session |
| Prowler comparison | not measured yet |
| Posture score before and after hardening | not measured yet |
| Time to remediate | not measured yet |
| Cost | not measured yet |

## Run details

Fill in for the run the tables below come from.

| | |
|---|---|
| Date (UTC) | |
| Account | Path A (dedicated, Free plan) / Path B (existing account, `existing_account_mode = true`) |
| Region | us-east-1 |
| Commit | |
| Tools | cloudlab 0.1.0, Prowler 5.54.0, Checkov 3.4.14, Terraform 1.17.3 |
| Exercises done | #1 snapshot detection: no · #2 IMDSv2 fix: no |

## 1. Detection against the answer key (AWS)

<!-- results:detection -->
_Not measured yet._
<!-- /results:detection -->

## 2. cloudlab vs Prowler 5.54.0 (AWS, same account, same role, back to back)

<!-- results:prowler -->
_Not measured yet._
<!-- /results:prowler -->

## 3. Posture score before and after `make harden` (AWS)

<!-- results:posture -->
_Not measured yet._
<!-- /results:posture -->

## 4. Time to remediate (AWS, `make attack` + `make ttr`)

TTR = Lambda finished − CloudTrail `eventTime` (one-second resolution). Observed = what the
attack script saw from outside.

<!-- results:ttr -->
_Not measured yet._
<!-- /results:ttr -->

## 5. Shift-left: planted issues Checkov catches before deploy

Checkov 3.4.14 on `terraform/vulnerable` (measured 2026-12-10), joined with the `iac` field of `ground-truth.yaml`
by `scripts/iac_coverage.py`. Why each miss happens: [shift-left.md](shift-left.md).

<!-- results:iac -->
Checkov caught 16 of 23 planted issues that exist in Terraform (16/25 of all planted). Not caught: GT-01, GT-06, GT-21, GT-08, GT-18, GT-19, GT-20.
<!-- /results:iac -->

## 6. Cost

Target: ₹0 out of pocket. From Billing → Bills and the Free plan credits page, per session:

| Session (date) | Credits before | Credits after | Charged to card | Notes |
|---|---|---|---|---|
| | | | | |

## 7. What failed, was skipped, or surprised me

Write it down plainly; it belongs in the results as much as the numbers do.

---

## Local verification (not AWS)

Measured on the development machine on 2026-12-10, with no AWS credentials:

| Check | Result |
|---|---|
| `make test` (pytest + moto) | 274 passed, 4 xfailed (the four exercise tests, by design); 90% line and branch coverage |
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
