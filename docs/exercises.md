# Exercises: the two pieces you write yourself

Everything else in the repo works without these; these two are left open on purpose,
with tests already waiting. Writing them is what lets you say "I wrote a detection and a
remediation" in an interview and mean it.

Until they are done:

- the scanner reports `ebs_snapshot_public` as `ERROR` ("could not evaluate"), so GT-11 shows as **not evaluated** in `make score`, never as a pass;
- the remediator logs `not-implemented` (and emails you) when the IMDS scenario runs, and `make harden` cannot fix GT-09.

See where you stand:

```bash
.venv/bin/pytest -m exercise -rxX
```

`XFAIL` = still yours to write. When your code works, the tests turn into `XPASS(strict)`,
which **fails** the run on purpose: that is your signal to delete the two `@pytest.mark.xfail`
lines above those tests.

Ground rules: use the boto3 documentation and the docstrings in the code; do not copy a
finished solution. Run `make test` and `make lint` before you call it done.

---

## Exercise #1: a detection, `ebs_snapshot_public.detect()`

**File:** `src/cloudlab/checks/ebs_snapshot_public.py`
**Tests:** `tests/checks/test_compute_checks.py::test_exercise_public_snapshot_fails` and `::test_exercise_private_snapshot_passes`
**Ground truth:** GT-11 (planted by `scripts/plant.py`)

**Why it matters.** An EBS snapshot is a full copy of a disk. Sharing it with the group
`all` means any AWS account in the world can create a volume from it and read everything
that was on the disk: config files, keys, database files.

**What to build.** For every snapshot the account owns, in every scanned region, decide
whether it is public and yield one finding per snapshot.

**Hints, in order (stop reading when you no longer need them):**

1. Look at how a finished check in the same folder is put together, e.g. `ec2_imdsv2_required.py`: the loop over `ctx.regions`, the `try/except ClientError` that yields `self.errored(...)`, and the keyword arguments passed to `self.passed` / `self.failed`.
2. `cloudlab.core.inventory` already has a function that lists the snapshots you own in a region. Use it; it caches.
3. Whether a snapshot is public is not in the snapshot description. It is an *attribute* of the snapshot, and the EC2 API has a call to describe one attribute of a snapshot. The attribute you want is about who may create volumes from it.
4. Print the response of that call once (in a test, with moto) to see its shape before you write the condition.
5. The ARN of a snapshot has no account ID in it. The docstring has the format.
6. One snapshot failing to describe should not hide the others: think about where the `try` goes.

**Done when:** both exercise tests pass, you removed their `xfail` markers, `make test` is
green (the end-to-end test then expects GT-11 to be detected, not "not evaluated"), and in
your next AWS session `make score` lists GT-11 as detected.

**Stretch:** EBS also has an account-level, per-region "Block public access for snapshots"
setting (off by default when this was written). Write a second check,
`ebs_snapshot_block_public_access`, that fails when it is off. Use
`docs/templates/new-check.md`, and add it to `ground-truth.yaml` as an `incidental` issue
so it is scored.

---

## Exercise #2: a remediation, `require_imdsv2()`

**File:** `src/cloudlab/fixes/ec2.py`
**Tests:** `tests/test_fixes.py::test_require_imdsv2_fixes_and_is_idempotent` and `::test_require_imdsv2_dry_run_changes_nothing`
**Used by:** the Lambda (route `ec2-imdsv1`, triggered by `ModifyInstanceMetadataOptions`) and `cloudlab-scan remediate` for `ec2_imdsv2_required` (GT-09)

**Why it matters.** With IMDSv1, anything that can make the instance send an HTTP GET
(a server-side request forgery bug in a web app, for example) can read the instance role's
temporary credentials from `169.254.169.254`. IMDSv2 requires a session token obtained with
a PUT first, which simple SSRF cannot do.

**What to build.** A function that makes an instance require IMDSv2, the way every other
fix in `src/cloudlab/fixes/` works:

- **idempotent:** if the instance already requires tokens (or has the metadata endpoint switched off), change nothing and say so (`changed=False`);
- **dry-run aware:** with `dry_run=True`, report what you would change but do not call the modifying API;
- returns a `FixResult` (look at the other fixes in the same file for the fields).

**Hints:**

1. The docstring lists the four steps. Start by reading the current metadata options; the instance description has them.
2. Read `revoke_world_ingress` in the same file for the shape of a dry-run-aware, idempotent fix.
3. The modifying API also takes the endpoint setting; think about what happens if you send only the token setting on an instance where the endpoint was disabled.
4. The remediation IAM policy already allows the call you need on instances tagged `lab=true`; you do not need to change Terraform.

**Done when:** both tests pass and you removed their `xfail` markers; `make test` is green;
then in AWS:

1. `make enforce` again: Terraform sees the source changed and rebuilds the Lambda package.
2. `make attack`: the `imds` scenario now reports `reverted` instead of `not-implemented`.
3. `make harden` fixes GT-09, and the after-scan shows it passing.

**Stretch:** add a new route so the Lambda also reverts public *snapshot* sharing: the
event is `ModifySnapshotAttribute`, and the fix already exists in `src/cloudlab/fixes/ec2.py`.
You will need to touch `terraform/remediation/event-pattern.json`, `routes.py`, the
`FIXES` table in `handler.py`, the Lambda's IAM policy (module
`terraform/modules/remediation-policy`), a fixture in `tests/fixtures/events/`, its line in
`pattern-cases.json`, and tests. That is a realistic feature-sized change.
