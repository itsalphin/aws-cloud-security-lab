# Teardown checklist

Run at the end of **every** session. `make down` does steps 1 to 4; the rest is a manual
double-check, because a script can only find what it knows to look for.

## Automated (`make down`)

- [ ] 1. Scripted plants undone: snapshot private again, console user's password removed (`scripts/plant.py cleanup`).
- [ ] 2. `terraform/remediation` destroyed (Lambda, EventBridge rule, SNS topic, log group).
- [ ] 3. `terraform/vulnerable` destroyed. Terraform printed `Destroy complete!` with no errors.
- [ ] 4. Account guardrails restored (dedicated account only): account S3 Block Public Access on, strict password policy, EBS encryption by default on. Then `make check-teardown` exited 0.

If any step failed, fix it and re-run `make down`; it is safe to run twice.

## Manual, in the console (us-east-1 unless noted)

- [ ] **EC2 → Instances:** none from the lab (filter by tag `project=cloudlab`). Check "Terminated" ones have disappeared or are terminating.
- [ ] **EC2 → Volumes:** none `available` (unattached) and none from the lab.
- [ ] **EC2 → Snapshots** (owned by me): none from the lab.
- [ ] **EC2 → Elastic IPs:** none. **VPC → NAT gateways:** none. **VPC → Endpoints:** no interface endpoints.
- [ ] **VPC → Your VPCs:** only the default VPC.
- [ ] **S3:** no `cloudlab-*` buckets.
- [ ] **CloudTrail → Trails:** no `cloudlab-trail`.
- [ ] **Lambda:** no `cloudlab-*` functions. **CloudWatch → Log groups:** no `/aws/lambda/cloudlab-*`.
- [ ] **EventBridge → Rules:** no `cloudlab-risky-changes`. **SNS → Topics:** no `cloudlab-remediation-alerts`.
- [ ] **IAM → Users / Roles / Policies:** only your admin user, the two bootstrap roles `cloudlab-scanner` and `cloudlab-remediation`, and AWS service-linked roles. No `cloudlab-*` users.
- [ ] **IAM → your admin user → Security credentials:** no access keys you did not mean to keep.
- [ ] **KMS → Customer managed keys:** none enabled (unless you applied `terraform/secure`, in which case schedule its key for deletion).
- [ ] **Config:** no recorder recording.
- [ ] **Billing → Bills** and the **Free plan credits** page: nothing unexpected today. Note the credit balance in [results.md](results.md) if you track cost.

## Every few sessions

- [ ] Run the teardown check in every region: `.venv/bin/python scripts/teardown_check.py --profile cloudlab-admin --all-regions`.
- [ ] Root user: still MFA, still no access keys (IAM → Dashboard → Security recommendations).
- [ ] `git status`: no `terraform.tfvars`, `*.tfstate` or `reports/` files staged.

## Completely finishing the lab

1. `make down`
2. Destroy the bootstrap stack (budget and roles). This needs your `yes` like every other destroy:

   ```bash
   AWS_PROFILE=cloudlab-admin .tools/bin/terraform -chdir=terraform/bootstrap destroy
   ```

   Use plain `terraform` if you installed it on your `PATH` rather than in `.tools/bin`.

3. Delete your admin user's access key if you made one.
4. Close the account if you no longer need it (Account → Close account, as root). On the Free plan the account closes by itself when the plan ends unless you upgrade.
