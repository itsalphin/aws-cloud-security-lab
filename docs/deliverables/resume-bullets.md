# Resume bullets

> **Draft.** Fill every `⟨…⟩` from [docs/results.md](../results.md). If a number is not
> measured yet, drop that clause rather than estimate it. Everything not in `⟨…⟩` is a fact
> about the code or was measured locally on 2026-12-10.

**AWS Cloud Security Lab** · Terraform, Python (boto3), AWS Lambda, EventBridge, GitHub Actions · ⟨GitHub link⟩

- Built a deliberately misconfigured AWS environment in Terraform with 25 labelled security issues and an answer key, and a Python/boto3 scanner (33 checks, 22 mapped to CIS AWS Foundations v3.0.0; read-only `SecurityAudit` role, JSON/SARIF/HTML reports) that detected ⟨x⟩/25 planted issues with ⟨n⟩ false positives, versus ⟨y⟩/25 for Prowler on the same account.
- Automated remediation of 7 kinds of risky change (public S3 policies, internet-open SSH/RDP/database ports, new access keys, admin policies on users, IMDSv1) with CloudTrail, EventBridge and Lambda, scoped by tag in IAM and in code, with dry-run, expiring exceptions and audit logs; median time to remediate ⟨t⟩ s over ⟨n⟩ simulated incidents.
- Added Checkov, tflint and SARIF reporting to GitHub Actions (hardened stacks at zero findings, every suppression documented); measured that static analysis catches 16 of 23 Terraform-expressible planted issues and documented why the rest need runtime detection; 270+ automated tests on moto, so CI needs no cloud credentials.

## Rules for using these

- Every number must be in `docs/results.md` with its date. Be ready to explain how it was measured (the interview prep has the answers).
- "Detected" means a FAIL on the right resource from the right check, as scored by `make score`, with zero untriaged findings.
- If you change the lab (more checks, more issues), update the numbers here from a new run.
