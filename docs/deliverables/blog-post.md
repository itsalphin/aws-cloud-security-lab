# Break it, catch it, fix it automatically: my AWS security lab

> **Draft.** Every number comes from [docs/results.md](../results.md), from the first AWS
> session (2026-12-10). If you re-run the lab, update them from the new results; never
> replace one with a guess. Rewrite it in your own voice before publishing.

Most cloud security tutorials stop at "here is a misconfiguration, here is the fix". I wanted
to see the whole loop: build something broken on purpose, measure how well I can find what
is broken, fix it automatically when it breaks again, and stop it from being broken in code
before it is ever deployed. This is what I built, what the numbers were, and what surprised
me.

## Break it: 25 planted problems and an answer key

I created a fresh AWS account on the Free plan, locked the root user away with MFA, and used
Terraform, plus a small script for two of them, to build a small environment with 25
deliberate misconfigurations: a bucket policy
that lets anyone read every object, an object made public through its ACL, SSH, RDP and
MySQL open to the internet, an instance that still allows IMDSv1, a publicly shared EBS
snapshot, a role that trusts any AWS account, an IAM user who can escalate to admin through
`iam:PassRole` and Lambda, a Lambda function running as administrator with a password-like
value in its environment, a single-region CloudTrail trail without log validation, and more.

The important part was not the resources but the answer key. `ground-truth.yaml` lists every
issue, the resource it lives on and the checks that should detect it, plus "negative
controls": resources built secure on purpose, which must not be flagged. Without an answer
key, a scanner that reports 40 findings tells you nothing about the ones it missed.

Safety mattered more than realism: the instances are stopped and have no public IP in a
subnet with no internet gateway, all data is dummy text, the console password is random and
thrown away, and everything except the bootstrap (two IAM roles and a budget alert) is
destroyed at the end of each session.

## Catch it: a scanner that grades itself

The scanner is Python and boto3: 33 checks, one file each, mapped to the CIS AWS
Foundations Benchmark v3.0.0 where a control exists. It runs through a role with only the
AWS managed `SecurityAudit` policy, so it cannot change anything, and writes terminal, JSON,
SARIF and HTML reports with a severity-weighted posture score.

One rule I am glad I set early: if a check cannot read something, the result is `ERROR`,
never `PASS`, and the issue counts as "not evaluated". A permission problem should never
make an account look safer.

Results on the real account (2026-12-10, first session):

- Detection: 24 of 25 planted issues (96%), and 32 of 33 labelled issues overall. The miss is the public snapshot. Its check is an exercise I left for myself and have not written yet, so it counts as "not evaluated", not as passed.
- False positives: 0 across the 11 negative controls, so precision was 1.0. Three findings were not in the answer key at all, and all three were real: the default VPC had no flow logs, its default security group allowed traffic from itself, and the IAM console had attached a policy directly to my admin user when I ticked "require password reset".
- Prowler 5.54.0, same account, same role, run right after with default checks, on us-east-1 only: 20 of 25. It found the public snapshot, which my scanner skipped. It missed five that mine found, and I traced each miss to Prowler's source:
  - It skips security groups that are not attached to anything, unless you pass `--scan-unused-services`.
  - Its admin-role check skips service roles, such as a Lambda's role.
  - It passes a region if any trail logs there, single-region or not, and I scanned only us-east-1.
  - Its check for objects made public through their ACL is off by default.
  - It has no check for a role that trusts any AWS principal.

  Three of those five misses depend on how I ran Prowler, not on what it can do. Re-running it with those three settings found all three. Prowler also flagged one of my negative controls as a privilege escalation. That policy's `iam:PassRole` only works for EC2, so it cannot hand a role to Lambda.

## Fix it automatically: CloudTrail → EventBridge → Lambda

For the changes that are most dangerous when they happen by accident, I wrote a remediator.
CloudTrail records the API call, EventBridge matches it, and a Lambda function decides
whether to undo it: remove the public statement from a bucket policy, turn Block Public
Access back on, revoke a world-open security group rule, deactivate a new access key, or
remove an admin policy from a user. One more fix, requiring IMDSv2 again, is an exercise I
left for myself and have not written yet, so that change is logged as `not-implemented`.

Most of the work was in making it safe to leave running:

- It only touches resources tagged `lab=true`, checked in code. The IAM policy limits it too: by tag for EC2 and IAM, and by the `cloudlab-` name prefix for S3 buckets. If it cannot read the tags, it does nothing.
- Exceptions are tags with an expiry date and a reason, at most 30 days. An invalid exception is ignored and reported, so exceptions fail closed.
- It starts in dry-run, ignores its own changes (no loops), and every fix is idempotent.
- Every decision, including "I did nothing, and here is why", is a JSON audit record.

I measured time to remediate from CloudTrail's own `eventTime` to the moment the fix
finished, over 58 fixes of simulated changes: median 4.5 seconds (1.9 to 12.8). Most of that
is delivery: the event reached the Lambda after a median 3.7 seconds. My own code is the
small part.

The first live run also found a bug that 274 passing tests had not. My EventBridge rule
listened for `DeletePublicAccessBlock`, the S3 API operation's name. CloudTrail records that
call as `DeleteBucketPublicAccessBlock`, so the rule never matched, and Block Public Access
stayed off. My sample events used the same wrong name, so the tests agreed with the code
instead of with AWS. Now the sample events use the names from real CloudTrail records, and a
test checks that every event name in the rule has a route.

And "fixed" turned out not to mean "private". The remediator removed the public statement and
turned Block Public Access back on about 9 seconds after the change. But in the five final runs,
my test script's anonymous client was still allowed to read the dummy file for about three
minutes. In one separate test by hand, a fresh request was refused at 9.5 seconds. A second
session found the difference by changing one thing at a time, with seven readers running at
once: it is the connection. A reader whose connection was open before the fix kept reading
until that connection's 100th request, while new connections were refused within seconds. Why
S3 behaves like that, I still don't know. So time to remediate tells you how fast the fix lands, not how
long the data stays exposed.

## Stop it before deploy: Checkov in CI

The last piece runs Checkov and tflint in GitHub Actions. The hardened version of the
Terraform must have zero findings; the vulnerable version must fail, because a green run
there would mean the scanner broke. Every suppression is inline, with a reason, and audited.

Then I asked a question I had not seen answered: how many of my planted issues does static
analysis catch before anything exists? Checkov 3.4.14 caught **16 of the 23** that exist in
Terraform. Two of the misses taught me the most:

- The Lambda's AdministratorAccess attachment was not flagged because I built the ARN from `data.aws_partition`. With a literal ARN the same rule fires. Checkov reads the HCL here, so it only sees what is written down; the Terraform plan already shows the resolved ARN.
- The PassRole escalation was not flagged because PassRole was scoped to `role/cloudlab-*` instead of `"*"`. Scoped looks safe, but one of those roles is an administrator. Whether it is dangerous depends on what exists, which only a runtime check can know.

## What I would tell someone starting

1. Build the answer key first. It turns "I found stuff" into numbers you can defend.
2. Make failure visible: `ERROR` is not `PASS`, dry-run before enforce, audit every skip.
3. Shift-left and runtime scanning are not competitors. Checkov caught 16 planted issues before anything existed; my runtime scanner caught those too, plus 8 that Checkov missed. Catching them before deploy is what shift-left adds.
4. Tear down every session, and check that nothing billable is left. My first full session cost nothing out of pocket: the account is on the AWS Free plan, which does not charge the card. The session's usage had not shown up in the credits yet when I checked.
5. Test against the real thing. My unit tests passed against sample events I had written myself, with the same wrong name as the code. Only a live run caught it.

The code, the answer key and the results are on GitHub:
https://github.com/itsalphin/aws-cloud-security-lab
