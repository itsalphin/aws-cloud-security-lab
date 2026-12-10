# Runbook: one lab session

About an hour end to end. Every step that changes AWS prints what it creates and what it can
cost, then Terraform shows its plan and waits for `yes`. If anything looks different from
what is described here, stop and read the plan before typing `yes`.

Prerequisites: [account setup](setup/account-setup.md) done once (including `make bootstrap`),
[tools](setup/tools.md) installed, `make test` green.

## 0. Start

```bash
aws login --profile cloudlab-admin
```

(or however you chose to get admin credentials), then a read-only look at the account:

```bash
make status
```

```bash
make check-teardown
```

The second should report nothing billable left from last time. If `reports/` still holds
last session's files, move them to `reports-archive/<date>/` (git-ignored) so this
session's before/after numbers do not mix with old ones.

## 1. Deploy and plant

```bash
make up
```

Three things happen, each asking for `yes`:

1. `terraform/vulnerable` is applied. Planted resources get `cloudlab:exception-until` = three days from now, so the remediator leaves them alone.
2. `scripts/plant.py plant` makes the snapshot public (GT-11) and gives `cloudlab-console-user` a random, discarded console password (GT-13).
3. `terraform/remediation` is applied in **dry-run** mode.

Then **confirm the SNS subscription email**. The topic is recreated every session, so this is needed each time.

## 2. Catch: scan, score, benchmark

```bash
make scan
```

Writes `reports/scan.{json,sarif,html}` and prints the findings and the posture score. The
first scan is also saved as `reports/scan-before.json`, but only if that file does not exist
yet, so start each session with an empty `reports/` (step 0).

```bash
make score
```

Writes `reports/score.{md,json}`: detection rate on planted issues and on all labelled
issues, false positives on negative controls, precision. If it reports **unlabeled FAIL
findings**, decide for each one whether it is a real issue or a false positive and add a
rule to `benchmarks/triage.yaml` (with a reason), then run `make score` again. The numbers
are not final until the unlabeled count is 0.

```bash
make prowler
```

Runs Prowler 5.54.0 with the same read-only role (Docker or local install) and writes
`reports/prowler-compare.{md,json}`. Read the "Prowler-only candidates" (Prowler FAILs on lab resources that match no
answer-key issue). Each is a gap in our scanner (worth a new check), hardening beyond the
lab's scope, another angle on a planted issue, or a Prowler false positive; results §7 has
the 2026-12-10 split. The comparison spots lab resources by "cloudlab" in Prowler's name or
ARN, so FAILs on resources Prowler names only by ID (instances, volumes, security groups)
are not in the list.

`make prowler` keeps Prowler's defaults and scans us-east-1 only. Three of its misses on
2026-12-10 came from those defaults (results §7). To change one setting, run the script
directly: `ALL_REGIONS=1`, `SCAN_UNUSED=1` (`--scan-unused-services`) or `OBJECT_ACL=1` (the
object-ACL check on), for example
`PROFILE=cloudlab-scanner ALL_REGIONS=1 SCAN_UNUSED=1 OBJECT_ACL=1 scripts/run_prowler.sh`, then
compare its OCSF file with `cloudlab-scan compare-prowler` as the Makefile does.

## 3. Fix automatically: remediation

Optional first look at dry-run: run `make attack` now. Each change stays in place until
the script cleans it up, and the Lambda's log shows `would-remediate`. That is dry-run
working.

```bash
make enforce
```

```bash
make attack
```

`scripts/simulate_attacks.py` makes six risky changes on the `cloudlab-demo-*` resources
(which carry no exception), waits for each to be reverted (up to 300 s each), and always
puts things back afterwards:

| Scenario | Change it makes | Expected result |
|---|---|---|
| `s3-public` | deletes the demo bucket's Block Public Access, adds a `Principal: "*"` statement | BPA back on, statement removed. In an existing account with account-level BPA on, the policy is refused (`prevented`) |
| `sg-world` | opens 22/tcp to 0.0.0.0/0 on `cloudlab-demo-sg` | rule revoked |
| `iam-key` | creates an access key for `cloudlab-demo-user` (secret discarded) | key deactivated; the script deletes it |
| `iam-admin` | attaches `AdministratorAccess` to `cloudlab-demo-user` | policy detached |
| `iam-inline` | gives `cloudlab-demo-user` an inline policy that allows everything (`PutUserPolicy`) | inline policy deleted |
| `imds` | sets the demo instance to IMDSv1-optional | `not-implemented` until you write exercise #2, then reverted |

Results go to `reports/attacks-<time>.jsonl`. The script exits non-zero if any cleanup
failed: then fix that by hand before anything else.

```bash
make ttr
```

Reads the Lambda's audit records from CloudWatch Logs and writes `reports/ttr.{md,json}`:
for each scenario, time from CloudTrail `eventTime` to fix (TTR), time for the event to
arrive (delivery), and what the attack script observed. Run `make attack` a few times first
(`--repeat 3`) if you want more than one sample per scenario:

```bash
.venv/bin/python scripts/simulate_attacks.py --profile cloudlab-admin --expect-account <account-id> --repeat 3
```

## 4. Harden and rescan

```bash
make harden
```

Shows a dry run of every auto-fixable finding (through the `cloudlab-remediation` role,
`lab=true` resources only), asks before applying, then rescans into
`reports/scan-after.*`. `--ignore-exceptions` is set here on purpose: exception tags stop
the *automatic* remediator from fighting Terraform; a person running `harden` has decided
to fix the planted issues. Findings without an automatic fix (account-wide settings, IAM
design, logging, encryption and network checks) stay open and are listed in the after-scan,
and so does IMDSv1 until you write exercise #2; that is expected.

Do not `terraform apply` the vulnerable stack after this unless you want the plants back.

## 5. Record

```bash
make results
```

Copies the numbers from `reports/` into the marked tables in `docs/results.md`. Then fill
in the parts a script cannot: the date, anything that failed or was skipped, and cost from
the Billing console. Keep the `reports/` files you quoted (they are git-ignored); a zip of
them per session is enough.

## 6. End: always

```bash
make down
```

Undoes the plants, destroys `remediation` then `vulnerable`, restores account guardrails
(dedicated account only) and runs the teardown check, which exits non-zero if anything
billable is left. Then go through [the teardown checklist](teardown-checklist.md).

`bootstrap` stays: the budget alert and the two roles cost nothing and you need them next
time.

## When something goes wrong

| Symptom | Likely cause | What to do |
|---|---|---|
| `Error: AWS account ID not allowed` | profile points at another account | check `aws sts get-caller-identity --profile cloudlab-admin`; fix `expected_account_id` |
| `AccessDenied` assuming `cloudlab-scanner` | MFA context missing | [account-setup.md](setup/account-setup.md), step 5 |
| Scan shows `ERROR` findings | the scanner role cannot read something | the finding's message has the API error; the score marks affected issues "not evaluated", not "missed" |
| `make attack` says `not-reverted` | remediator in dry-run, not deployed, the event is still on its way, or the rule does not list the event name CloudTrail actually records | `make enforce`; check the Lambda's log group `/aws/lambda/cloudlab-remediator`. If no record for the call shows up there, look up the call in CloudTrail → Event history and compare its event name with `terraform/remediation/event-pattern.json` (that is how the S3 Block Public Access bug was found, see [results](results.md) §7) |
| s3-public reverts, but the anonymous read stays allowed for minutes | S3 kept allowing anonymous reads on a connection opened before the fix until that connection's 100th request, while new connections were refused within seconds. The attack script's anonymous client reuses one connection and polls about every 2 s, so it stays allowed for about 190 s. Why S3 does this is not known | expected; `exposed_seconds` in the attack record measures it, see [results](results.md) §8.3 |
| Remediator log says `skipped: out of scope` | resource not tagged `lab=true` | expected for anything outside the lab |
| Remediator log says `scope-unverified` | Lambda could not read tags | check the Lambda role; it fails safe and does nothing |
| `terraform destroy` fails on a bucket | objects were added outside Terraform | buckets have `force_destroy = true`; re-run; if it persists, empty it in the console |
| Teardown check lists a `cloudlab*` leftover | something created outside Terraform (e.g. by a script that was interrupted) | delete it by hand, then re-run `make check-teardown` |
