# Auto-remediation

CloudTrail records an API call → EventBridge matches it → the Lambda `cloudlab-remediator`
decides whether and how to undo it → it writes an audit record and, when useful, sends an
email. Code: `src/cloudlab/remediator/` (routing, policy, audit, alerts) and
`src/cloudlab/fixes/` (the fixes, shared with `cloudlab-scan remediate`). Infrastructure:
`terraform/remediation/`.

## What it reacts to

The EventBridge rule (`terraform/remediation/event-pattern.json`) matches only on service
and API name, for successful calls (`errorCode` absent). Everything finer is decided in
Python, where it is unit-tested:

| API call | Acts when | Fix | Route name |
|---|---|---|---|
| `s3:PutBucketPolicy` | always (for a bucket) | remove only the statements that make the policy public; delete the policy if nothing is left | `s3-public-policy` |
| `s3:DeletePublicAccessBlock`, `s3:PutPublicAccessBlock` | bucket-level only (account-level is out of scope) | turn all four bucket BPA settings on | `s3-public-access-block` |
| `ec2:AuthorizeSecurityGroupIngress` | the new rule includes `0.0.0.0/0` or `::/0` | revoke world-open rules, except ports in `allowed_public_ports` (80, 443) | `ec2-world-ingress` |
| `iam:CreateAccessKey` | for a user | deactivate that key (not delete: the user can still see it) | `iam-new-access-key` |
| `iam:AttachUserPolicy` | the attached policy grants full admin | detach that policy | `iam-admin-attach` |
| `iam:PutUserPolicy` | the inline policy grants full admin | delete that inline policy | `iam-admin-inline` |
| `ec2:ModifyInstanceMetadataOptions` | the request does not require IMDSv2 | require IMDSv2 (**exercise #2**, `not-implemented` until written) | `ec2-imdsv1` |

"Grants full admin" is decided by `cloudlab.iam_policy`, which understands wildcards,
`NotAction`, URL-encoded documents and Deny statements.

## Safety rules

1. **Scope, twice.** IAM lets the Lambda write only to `cloudlab-*` buckets and to EC2 and IAM resources with `aws:ResourceTag/lab=true`. The code reads the resource's tags again and acts only if `lab=true` is there. If the tags cannot be read, the outcome is `scope-unverified` and nothing changes.
2. **Exceptions expire.** A resource tagged `cloudlab:exception-until` (a date, or an ISO timestamp with a timezone) and a non-empty `cloudlab:exception-reason` is left alone until then. An exception that is expired, malformed, missing its reason or longer than `max_exception_days` (30) is ignored: the resource is fixed and the email says why.
3. **Dry-run by default.** `mode = "dry-run"` (the default) logs `would-remediate` and changes nothing. `make enforce` switches to `enforce`.
4. **No loops.** Events caused by the remediator's own role are skipped, and every fix reads the current state first and returns `no-op` if it is already safe.
5. **Failed calls are ignored.** The pattern requires `errorCode` to be absent, and the code checks again.
6. **Account-wide settings are never touched.** `PutPublicAccessBlock` without a bucket name is the account-level setting: out of scope.

To pause remediation on a resource for a few days, tag it:

```bash
aws s3api put-bucket-tagging --bucket cloudlab-demo-<account-id> --profile cloudlab-admin --tagging 'TagSet=[{Key=lab,Value=true},{Key=cloudlab:exception-until,Value=2026-12-20},{Key=cloudlab:exception-reason,Value=testing a public website}]'
```

(`put-bucket-tagging` replaces all tags, so `lab=true` must be in the list.)

## Outcomes

Every event produces one audit record per action, including skips, so "why did it not fix
X?" can be answered from the log alone.

| Outcome | Meaning | Email |
|---|---|---|
| `remediated` | fixed (enforce mode) | yes |
| `would-remediate` | would have fixed (dry-run mode) | yes |
| `no-op` | already safe, nothing to do | no |
| `skipped` | out of scope, live exception, not world-open, failed call, own event... (reason says which) | no |
| `scope-unverified` | could not read tags, so did not act | yes |
| `not-implemented` | the fix raised `NotImplementedError` (the IMDS exercise) | yes |
| `failed` | the fix raised an error | yes |

An ignored (invalid) exception also triggers an email. If sending the email fails, an
`alert-failed` record is written and the fix still stands.

## Audit record

One JSON line per decision in CloudWatch Logs (`/aws/lambda/cloudlab-remediator`), with
`record_type = "cloudlab.remediation/v1"`:

```json
{
  "record_type": "cloudlab.remediation/v1",
  "outcome": "remediated",
  "reason": "in scope (lab=true), no exception",
  "mode": "enforce",
  "route": "s3-public-policy",
  "resource_id": "cloudlab-demo-123456789012",
  "region": "us-east-1",
  "event": {"id": "...", "name": "PutBucketPolicy", "source": "s3.amazonaws.com",
            "time": "...", "actor": "arn:aws:iam::123456789012:user/...", "actor_type": "IAMUser"},
  "fix": {"changed": true, "action": "s3:PutBucketPolicy", "resource": "cloudlab-demo-123456789012",
          "detail": "...", "dry_run": false, "extra": {}},
  "exception_until": null,
  "invalid_exception": null,
  "received_at": "...",
  "finished_at": "...",
  "lambda_request_id": "...",
  "delivery_seconds": 0.0,
  "ttr_seconds": 0.0
}
```

(The shape is real; the values here are placeholders, not measurements.)

## Time to remediate

- **TTR** = `finished_at` − CloudTrail `eventTime`: from the moment the risky call happened to the moment the fix call returned.
- **Delivery** = `received_at` − `eventTime`: how long CloudTrail and EventBridge took to hand the event to the Lambda. Usually most of the TTR.
- **Observed** = what `scripts/simulate_attacks.py` saw from the outside: from its own call to the moment the resource read back as safe.

`eventTime` has one-second resolution, so short TTRs carry up to a second of rounding.
`make ttr` reports n, median, min and max per scenario; nothing is reported for scenarios
with no `remediated` records.

## Configuration

| Terraform variable | Default | Effect |
|---|---|---|
| `mode` | `dry-run` | `enforce` to make changes |
| `alert_email` | (none) | subscribe an email to the SNS topic; confirm the email AWS sends |
| `allowed_public_ports` | `[80, 443]` | world-open rules on these ports are left alone |
| `max_exception_days` | `30` | longest exception honoured |

If the handler itself raises (a bug or a broken configuration; expected problems never
raise), Lambda retries the asynchronous invocation and then sends the event to the same SNS
topic, its dead-letter target. Separately, EventBridge keeps retrying for up to an hour if it
cannot invoke the function at all.

## Testing it

- `tests/test_remediator.py`: routing, policy, exceptions, outcomes and alerts with moto, driven by CloudTrail-shaped events in `tests/fixtures/events/`. These fixtures were written by hand from the documented CloudTrail record format, not captured from a live account; replace or extend them with real ones after your first session (CloudTrail → Event history → the event → copy the JSON into the `detail` of a fixture).
- `tests/fixtures/events/pattern-cases.json` says which fixtures the EventBridge pattern must match. The unit tests check that with moto's matcher; `scripts/test_event_patterns.py --profile cloudlab-admin` asks the real EventBridge `TestEventPattern` API (read-only).
- `tests/test_lambda_package.py` builds the same zip Terraform builds and imports the handler from it in an isolated interpreter, so a missing module fails in CI rather than in AWS.

## Known limits

- Only the API calls above. Not covered, among others: `PutBucketAcl` / `PutObjectAcl` (public ACLs), `ModifySnapshotAttribute` (public snapshots), `CreateLoginProfile`, `UpdateAssumeRolePolicy`, security group changes through `ModifySecurityGroupRules`.
- us-east-1 only (IAM events reach EventBridge only there; the lab is single-region).
- Detection depends on CloudTrail → EventBridge delivery. `make ttr` measures it rather than assuming it.
- The remediator reverts the change; it does not stop the actor. Deactivating a key does not revoke sessions already obtained with it.
