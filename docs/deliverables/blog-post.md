# Break it, catch it, fix it automatically: my AWS security lab

> **Draft.** Every `⟨…⟩` is a number to copy from [docs/results.md](../results.md) after
> your AWS runs. Do not publish with any `⟨…⟩` left, and do not replace one with a guess.
> If something did not work, say that instead; it makes a better post anyway.
> Rewrite it in your own voice before publishing.

Most cloud security tutorials stop at "here is a misconfiguration, here is the fix". I wanted
to see the whole loop: build something broken on purpose, measure how well I can find what
is broken, fix it automatically when it breaks again, and stop it from being broken in code
before it is ever deployed. This is what I built, what the numbers were, and what surprised
me.

## Break it: 25 planted problems and an answer key

I created a fresh AWS account on the Free plan, locked the root user away with MFA, and used
Terraform to build a small environment with 25 deliberate misconfigurations: a bucket policy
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
thrown away, and everything is destroyed at the end of each session.

## Catch it: a scanner that grades itself

The scanner is Python and boto3: 33 checks, one file each, mapped to the CIS AWS
Foundations Benchmark v3.0.0 where a control exists. It runs through a role with only the
AWS managed `SecurityAudit` policy, so it cannot change anything, and writes terminal, JSON,
SARIF and HTML reports with a severity-weighted posture score.

One rule I am glad I set early: if a check cannot read something, the result is `ERROR`,
never `PASS`, and the issue counts as "not evaluated". A permission problem should never
make an account look safer.

Results on the real account (⟨date⟩):

- Detection: ⟨x⟩ of 25 planted issues (⟨rate⟩), ⟨y⟩ of ⟨total⟩ labelled issues overall.
- False positives: ⟨n⟩ (⟨what they were⟩). Precision ⟨p⟩.
- Prowler 5.54.0, same account, same role, run right after: ⟨x⟩ of 25. ⟨What Prowler found that I did not, and what I found that Prowler did not.⟩

## Fix it automatically: CloudTrail → EventBridge → Lambda

For the changes that are most dangerous when they happen by accident, I wrote a remediator.
CloudTrail records the API call, EventBridge matches it, and a Lambda function decides
whether to undo it: remove the public statement from a bucket policy, turn Block Public
Access back on, revoke a world-open security group rule, deactivate a new access key, detach
an admin policy from a user, require IMDSv2 again.

Most of the work was in making it safe to leave running:

- It only touches resources tagged `lab=true`, enforced in the IAM policy *and* checked again in code. If it cannot read the tags, it does nothing.
- Exceptions are tags with an expiry date and a reason, at most 30 days. An invalid exception is ignored and reported, so exceptions fail closed.
- It starts in dry-run, ignores its own changes (no loops), and every fix is idempotent.
- Every decision, including "I did nothing, and here is why", is a JSON audit record.

I measured time to remediate from CloudTrail's own `eventTime` to the moment the fix
finished, over ⟨n⟩ simulated changes: median ⟨t⟩ seconds, of which ⟨d⟩ seconds was the event
reaching the Lambda. ⟨One sentence on what that means.⟩

## Stop it before deploy: Checkov in CI

The last piece runs Checkov and tflint in GitHub Actions. The hardened version of the
Terraform must have zero findings; the vulnerable version must fail, because a green run
there would mean the scanner broke. Every suppression is inline, with a reason, and audited.

Then I asked a question I had not seen answered: how many of my planted issues does static
analysis catch before anything exists? Checkov 3.4.14 caught **16 of the 23** that exist in
Terraform. Two of the misses taught me the most:

- The Lambda's AdministratorAccess attachment was not flagged because I built the ARN from `data.aws_partition`. With a literal ARN the same rule fires. Static analysis can only see what is written down.
- The PassRole escalation was not flagged because PassRole was scoped to `role/cloudlab-*` instead of `"*"`. Scoped looks safe, but one of those roles is an administrator. Whether it is dangerous depends on what exists, which only a runtime check can know.

## What I would tell someone starting

1. Build the answer key first. It turns "I found stuff" into numbers you can defend.
2. Make failure visible: `ERROR` is not `PASS`, dry-run before enforce, audit every skip.
3. Shift-left and runtime scanning are not competitors. Each caught things the other could not.
4. Tear down every session. ⟨What the lab actually cost.⟩

The code, the answer key and the results are on GitHub: ⟨link⟩.
