# Interview prep: 5 questions per phase

Answer out loud, in your own words, in about a minute each. The answers below are what a
strong answer covers, not a script. Where a number belongs, use the one in
[results.md](../results.md); if it is not measured yet, say so.

---

## Phase 1: Break it (the lab, the account, Terraform)

**1. Why a separate AWS account, and why not AWS Organizations?**
Blast radius and cost. A lab that turns off S3 Block Public Access and plants admin
policies must not share an account with anything real. Organizations would be the normal
answer for multi-account setups, but on the Free plan joining Organizations moves the
account to the Paid plan permanently, so the lab is a standalone account with a $1 budget
alert. For people who must use an existing account there is an existing-account mode that
never touches account-wide settings.

**2. You deployed deliberately vulnerable resources. How did you make sure nobody could actually exploit them, and that they did not cost money?**
The instances are stopped right after creation, have no public IP and sit in a subnet with
no internet gateway, so the world-open security groups protect nothing reachable. All data
is dummy text; the "secret" is literally `planted-dummy-value-not-real`; the console
password is random and discarded; no long-lived access key exists for any lab user. Cost:
no NAT, no Elastic IPs, no public IPv4, no Config recorder, micro instances only, a budget
alert, a teardown script that fails if anything billable is left, and `make down` after
every session.

**3. What is your ground truth, and why did you build one?**
An answer key, `ground-truth.yaml`: every issue the lab should have (25 planted, plus
incidental and accepted-risk ones), with the resource and the checks that count as
detecting it, plus negative controls built secure on purpose. Without it a scanner can only
say "I found 40 things"; with it I can say what it missed and what it got wrong. It also let
me score Prowler and Checkov on exactly the same terms.

**4. Walk me through one planted issue end to end.**
GT-18: `cloudlab-ci-deployer` may create Lambda functions and pass any `cloudlab-*` role to
them. One of those roles has AdministratorAccess, so the user can create a function with
that role and run code as admin: privilege escalation without ever holding an admin policy.
The scanner's `iam_privesc_passrole_lambda` check evaluates each principal's policies
for that combination. Checkov missed it because the PassRole resource is scoped
to `role/cloudlab-*` rather than `"*"`; whether a scoped PassRole is dangerous depends on
which roles exist. The fix is to scope PassRole to the exact role ARNs a pipeline needs,
with an `iam:PassedToService` condition.

**5. How did you handle Terraform state and secrets?**
State is local and git-ignored, as are `terraform.tfvars`; a pre-commit hook refuses state,
plans, real tfvars, private keys and access key IDs. The lab is designed so the state holds
nothing secret: no access keys, no passwords (the console password is set by a script and
thrown away). Every provider block has `allowed_account_ids`, so a wrong profile cannot
apply to another account. For a team, I would move state to an encrypted, versioned S3
backend with locking.

---

## Phase 2: Catch it (the scanner)

**1. How is your scanner built, and how do you add a check?**
One Python file per check under `src/cloudlab/checks/`, discovered automatically. A check
declares an id, title, severity, CIS control and resource type, and implements `detect()`,
which yields PASS, FAIL or ERROR per resource; `explain()` comes from the base class; an
optional `remediate()` calls an idempotent fix shared with the Lambda. Reads go through a
cached inventory layer. Outputs are terminal, JSON, SARIF and HTML with a severity-weighted
posture score.

**2. How did you measure false positives?**
Two ways. Negative controls: resources deliberately built secure, each listing the checks
it must pass; any FAIL there is a false positive. And triage: any FAIL that matches neither
the answer key nor a negative control is "unlabelled", and the report marks itself not
final until a person classifies it with a reason in `benchmarks/triage.yaml`. Precision is
true positives over true plus false positives. [Fill from results.md: precision and the
false positives you found.]

**3. What happens when the scanner gets AccessDenied?**
The finding is ERROR, never PASS, and the posture score excludes errored checks and lists
them separately, so a permission problem cannot make the account look safer. In the score
report an issue whose checks errored is "not evaluated", not "clean". The unfinished
exercise check exercises this path for real: until it is written, GT-11 shows as not
evaluated.

**4. How do you decide that a policy is "full admin"?**
"Full admin" follows CIS 1.16: an Allow statement with Action `"*"` (or `"*:*"`) on Resource
`"*"`, after normalising the document (IAM returns it URL-encoded; values may be a string or a
list). The harder question, "does this principal's policy allow action X?", which the
privilege-escalation check asks, goes through a small evaluator that matches action
wildcards case-insensitively, understands `NotAction`, and lets an explicit Deny win. Both are
unit-tested on those edge cases. Limits: an Allow with `NotAction` on a short list is nearly
admin but does not meet the CIS definition, and nothing here models SCPs, permission
boundaries or session policies.

**5. How did you compare against Prowler fairly?**
Same account, same region, same read-only role, run back to back, with a pinned version
(5.54.0). Before running, I wrote a mapping from each answer-key issue to the Prowler checks
that test the same thing, validated against Prowler's own list of 687 AWS check IDs. Checks
that only catch a precondition are shown as "related" and not counted. Prowler findings on
lab resources outside the answer key are listed as candidates, which is how you find gaps in
your own scanner. [Fill: our detection vs Prowler's, from results.md.]

---

## Phase 3: Fix it automatically (the remediator)

**1. Walk me through the auto-remediation flow, and why not AWS Config rules?**
An API call is recorded by CloudTrail, EventBridge matches it by service and API name, and
invokes the Lambda asynchronously. The Lambda routes the event to a fix, checks scope and
exceptions by reading the resource's tags, applies an idempotent fix (or logs what it would
do in dry-run), writes an audit record and emails on anything noteworthy. Config rules with
SSM remediation are the managed alternative, but the Config recorder is billed per
configuration item and was ruled out for cost; EventBridge's delivery of management events
is free.

**2. How do you stop it from breaking things outside the lab, or fighting itself?**
Scope is enforced twice: the Lambda's IAM policy only allows writes to `cloudlab-*` buckets
and to EC2/IAM resources tagged `lab=true`, and the code reads the tag again; if it cannot
read the tags it does nothing ("scope-unverified"). Events caused by its own role are
skipped, and every fix reads current state first and is a no-op if already safe, so there
are no loops. Account-wide settings are out of scope entirely.

**3. How do exceptions work?**
A resource can carry `cloudlab:exception-until` and `cloudlab:exception-reason`. A valid,
unexpired exception of at most 30 days pauses remediation. An expired, malformed,
reasonless or too-long exception is ignored, the resource is fixed and the email says why:
exceptions fail closed. The planted resources use short exceptions so the remediator and
Terraform do not fight. A human running `cloudlab-scan remediate --ignore-exceptions` can
override them, but never the scope check.

**4. How did you measure time to remediate, and what dominates it?**
Each audit record carries CloudTrail's `eventTime`, when the Lambda received the event, and
when the fix finished. TTR is finished minus `eventTime`; delivery is received minus
`eventTime`; and the attack script independently records how long until the resource read
back as safe. [Fill: median TTR per scenario, and how much of it was delivery, from
results.md.] `eventTime` has one-second resolution, so small numbers carry up to a second
of rounding.

**5. How would an attacker get around it?**
Use an API it does not watch (`PutBucketAcl`, `ModifySnapshotAttribute`,
`UpdateAssumeRolePolicy`); act within the delivery window, for example download the data
before the policy is reverted; keep using credentials already obtained (deactivating a key
does not revoke sessions made with it); or work in another region. It is a detective
control with fast correction, not a preventive one. Preventive layers would be account-level
Block Public Access, SCPs in an organization, and permission boundaries.

---

## Phase 4: Shift left (CI)

**1. What does Checkov catch, and what does it miss?**
Measured on this lab with Checkov 3.4.14: 16 of the 23 planted issues that exist in
Terraform. It missed account-level Block Public Access, a public object ACL, MySQL open to
the world, a secret-looking Lambda variable, a missing TLS-only bucket policy, and two IAM
issues for instructive reasons: the AdministratorAccess ARN was built from
`data.aws_partition`, which a static scanner cannot resolve, and the PassRole escalation was
scoped to `role/cloudlab-*` instead of `"*"`. I confirmed both reasons with a scratch test.
Conclusion: shift-left catches a lot early, but you still need runtime scanning.

**2. How do you handle suppressions?**
Only inline `#checkov:skip=ID:reason` on the resource, with a real reason, never in the
vulnerable stack. A script audits them in CI (reason length, location) and prints the full
list, so every accepted risk is visible in one place. The current 15 are mostly cost
trade-offs (customer managed KMS keys, VPC for the Lambda, cross-region replication) and
known Checkov misreads of KMS key policies.

**3. Why do you keep the vulnerable stack out of the Security tab?**
96 intentional alerts would bury real ones from the hardened stacks. CI instead asserts
that the vulnerable stack fails, because a pass would mean the scanner broke, keeps its
results as an artifact and summarises IaC coverage against the answer key. The hardened
stacks must have zero findings and their SARIF goes to the Security tab.

**4. Your CI never touches AWS. How do you test cloud code without credentials? And if you needed AWS in CI?**
moto mocks the AWS APIs, so every check, fix and the Lambda handler are tested against
realistic responses, including an end-to-end rehearsal that rebuilds the whole lab and
scores it against the answer key. The Lambda package is built and imported in an isolated
interpreter to catch packaging mistakes. If CI needed real AWS, I would use GitHub's OIDC
federation to assume a narrowly scoped role, with no stored keys.

**5. How do you keep the toolchain itself trustworthy?**
Pinned versions for Terraform, tflint, Checkov and Prowler; GitHub Actions pinned to commit
SHAs, not tags; Dependabot to update them deliberately; workflow permissions set to
read-only by default, with `security-events: write` only where SARIF is uploaded;
`persist-credentials: false` on checkout; binaries downloaded by hand checked against the
publisher's checksums; and pre-commit hooks for secrets and state. And test the gate
itself: my Checkov step once reported green while scanning only one of four stacks
(several `-d` flags in one run), which I caught by comparing resource counts. A test now
guards the invocation.
