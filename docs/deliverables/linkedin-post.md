# LinkedIn post

> **Draft.** Every number comes from [docs/results.md](../results.md) (first AWS session,
> 2026-12-10). Rewrite it in your own voice, and attach the 2-minute video or the
> architecture diagram.

I broke an AWS account on purpose. 🔓

The idea: build something insecure with Terraform, then see how well I can catch it, fix it
automatically, and stop it before deploy. With numbers, not vibes.

🧨 Break it: 25 deliberate misconfigurations (public buckets, SSH open to the internet, an
IAM privilege-escalation path, an admin Lambda…) and an answer key listing every one.

🔍 Catch it: a Python scanner with 33 checks (one left as an exercise; 22 mapped to CIS controls), run through a read-only role. It
found 24 of 25 with 0 false positives. Prowler, on the same account (default checks, one region): 20 of
25, plus one false alarm on a control I had built secure on purpose.

🛠️ Fix it automatically: CloudTrail → EventBridge → Lambda. Make a bucket public and the
public statement is gone about 9 seconds later. Across 58 fixes, the median was 4.5 seconds.
It only touches lab-tagged resources, supports expiring exceptions, and logs every decision.

🐛 The live run humbled me twice. My rule listened for an S3 event name that CloudTrail never
records for that call, and 274 passing tests had not noticed. And after the fix, S3 still let my
test's anonymous client read the file for about 3 minutes. "Fixed" and
"private" are different measurements.

🚦 Stop it early: Checkov in CI caught 16 of the 23 issues that exist in Terraform. My
favourite miss: an admin-role attachment slipped through because the ARN was built from a
data source, which Checkov cannot resolve before plan.

Biggest lesson: shift-left and runtime scanning are not rivals. Checkov caught 16 before
anything was deployed; my runtime scanner caught those too, plus 8 that Checkov missed.

Out of pocket: ₹0 (AWS Free plan, which does not charge the card). Code, answer key and results:
github.com/itsalphin/aws-cloud-security-lab

#AWS #CloudSecurity #Terraform #DevSecOps #Python
