# Resume bullets

> **Draft.** Every number comes from [docs/results.md](../results.md): the first AWS
> session (2026-12-10), measured before exercises #1 and #2 were written. Everything else is
> a fact about the code. Rewrite in your own words before you use it.

**AWS Cloud Security Lab** · Terraform, Python (boto3), AWS Lambda, EventBridge, GitHub Actions · github.com/itsalphin/aws-cloud-security-lab

- Built a deliberately misconfigured AWS environment with Terraform and a short planting script (25 planted security issues, with an answer key), and a Python/boto3 scanner (33 checks, one left as an exercise; 22 mapped to CIS AWS Foundations v3.0.0; read-only `SecurityAudit` role; JSON/SARIF/HTML reports). On AWS it detected 24/25 planted issues with 0 false positives across 11 negative controls, versus 20/25 for Prowler 5.54.0 (default checks, us-east-1 only) on the same account.
- Automated remediation of 6 kinds of risky change (public S3 bucket policies, Block Public Access removed, internet-open SSH/RDP/database ports, new access keys, admin managed or inline policies on users) with CloudTrail, EventBridge and Lambda. Scoped in IAM (by tag, and by bucket name for S3) and by tag in code, with dry-run, expiring exceptions and audit logs. Median time to remediate 4.5 s over 58 live fixes of simulated changes, across 5 of the 6 kinds (the inline-policy route is tested only locally). The first live test exposed an EventBridge event-name bug that 274 passing tests had missed, and I fixed it.
- Added Checkov, tflint and SARIF reporting to GitHub Actions (hardened stacks at zero findings, every suppression documented); measured that Checkov catches 16 of the 23 planted issues defined in Terraform, and documented each miss; 270+ automated unit and moto tests, so CI needs no cloud credentials.

## Rules for using these

- Every number must be in `docs/results.md` with its date. Be ready to explain how it was measured (the interview prep has the answers).
- "Detected" means a FAIL on the right resource from the right check, as scored by `make score`, with zero untriaged findings.
- The one planted issue the scanner missed (GT-11, the public snapshot) is exercise #1, and the seventh fix (IMDSv2) is exercise #2. After you write them, re-run a session and update "24/25", "6 kinds" and "58 fixes" from the new results.
- Be ready for the follow-up on the 4.5 s: the remediator removes a public bucket statement in about 9 s, but S3 still let the attack script's anonymous client read the file for about 3 minutes. A second session traced that to the connection: a reader whose connection was open before the fix kept reading until that connection's 100th request, while new connections were refused within seconds. Why S3 does this is not known (results §8.3).
- If you change the lab (more checks, more issues), update the numbers here from a new run.
