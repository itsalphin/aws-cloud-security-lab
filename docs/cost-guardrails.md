# Cost guardrails

Target: **₹0 out of pocket.** On the Free plan nothing is charged while the plan lasts;
usage that is not "always free" is drawn from your credits. The aim is to use as little of
those credits as possible and to leave nothing running between sessions.

Actual spend is recorded in [results.md](results.md) from the Billing console. It has not
been measured yet.

## What a session creates, and what it can cost

| Resource | How many | Cost notes |
|---|---|---|
| EC2 `t4g.micro` instances | 2, stopped right after creation | A few minutes of instance time while they boot and stop. Nothing while stopped |
| EBS gp3 volumes | 2 root volumes (size set by the Amazon Linux 2023 minimal AMI; the plan shows it) + one 1 GiB volume | The main cost of a session. gp3 is $0.08 per GB-month in us-east-1 per the [EBS pricing page](https://aws.amazon.com/ebs/pricing/) (not re-checked on 2026-12-10), about 0.27 US cents per GiB per day; 17 GiB would be about 4.5 cents a day |
| EBS snapshot | 1, of the empty 1 GiB volume | Snapshots are billed on stored data; an empty volume stores next to nothing |
| S3 buckets | 4, a few small text objects; CloudTrail log objects | Negligible storage and requests, drawn from credits |
| CloudTrail trail | 1 (the account's first) | First copy of management events is free |
| EventBridge rule | 1 | Management events and same-account delivery are free |
| Lambda | 2 functions | Always free tier: 1M requests and 400,000 GB-seconds a month |
| SNS topic + email | 1 | Always free tier: 1,000 email deliveries a month |
| CloudWatch log groups | 2 | Always free tier: 5 GB ingestion a month |
| IAM users, roles, policies | ~20 | IAM has no charge |
| AWS Budget | 1 (bootstrap, kept) | Budget notifications are free |

What the lab deliberately does **not** create: NAT gateways, Elastic IPs, public IPv4
addresses ($0.005 per hour each, used or idle), the AWS Config recorder, customer managed
KMS keys ($1 a month each), interface VPC endpoints, load balancers, anything larger than
a micro instance, GuardDuty or Security Hub (Paid plan only), and Cost Explorer API calls
($0.01 each; Prowler does not make them).

`terraform/secure` is never applied in the normal flow. If you apply it, it creates a
customer managed KMS key ($1 a month, prorated by the hour; a key scheduled for deletion is
not charged) and VPC Flow Logs to S3, whose cost on the Free plan was not verified.

## Guardrails in the repo

- **$1 budget** (`make bootstrap`): email at 50% and 100% of actual spend and at 100% of forecast. Credits are excluded, so the alert reflects real usage.
- **Account pinning:** every stack has `allowed_account_ids`; scripts take `--expect-account`.
- **Cost banner:** every AWS-creating `make` target prints what it creates and what it can cost before Terraform shows its plan.
- **`make down`** destroys both session stacks, undoes the scripted plants, restores account guardrails (dedicated account only) and runs the teardown check.
- **`make check-teardown`** (`scripts/teardown_check.py`) lists anything billable left in us-east-1: instances, volumes, your snapshots, Elastic IPs, NAT gateways, non-gateway VPC endpoints, load balancers, enabled customer managed KMS keys, a recording Config recorder, and every `cloudlab*` leftover. It exits 1 if anything billable is found. Add `--all-regions` once in a while.
- **Instance size** is restricted to `t4g.micro` or `t3.micro` by a variable validation.

## Facts used, with sources (checked 2026-12-10)

| Fact | Source |
|---|---|
| Free plan: $100 credits at sign-up, up to $100 more from activities ($20 each) | [Free plan activities](https://docs.aws.amazon.com/awsaccountbilling/latest/aboutv2/free-tier-plans-activities.html) |
| Plan ends at 6 months or when credits run out; account closes unless upgraded within 90 days | [Free plans](https://docs.aws.amazon.com/awsaccountbilling/latest/aboutv2/free-tier-plans.html), [Free Tier terms](https://aws.amazon.com/free/terms/) |
| Joining Organizations or setting up Control Tower upgrades the account to the Paid plan | [Free plans](https://docs.aws.amazon.com/awsaccountbilling/latest/aboutv2/free-tier-plans.html), [Free Tier FAQs](https://aws.amazon.com/free/free-tier-faqs/) |
| Always free on both plans: Lambda, SNS email, CloudWatch, KMS requests, first CloudTrail trail, EventBridge, Budgets | [aws.amazon.com/free](https://aws.amazon.com/free/) offer cards |
| EC2, EBS (incl. snapshots), S3, VPC, Config are paid from credits on the Free plan | same |
| GuardDuty, Security Hub, Inspector, Macie, Detective: Paid plan only | same |
| Public IPv4 address: $0.005 per hour, in use or idle | [VPC pricing](https://aws.amazon.com/vpc/pricing/) |
| EventBridge: AWS management events and same-account delivery are free; a CloudTrail trail is required | [EventBridge pricing](https://aws.amazon.com/eventbridge/pricing/), [CloudTrail events in EventBridge](https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-service-event-cloudtrail.html) |
| IAM events reach EventBridge only in us-east-1 | [EventBridge troubleshooting](https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-troubleshooting.html) |
| KMS: $1 per key-month, prorated hourly; keys pending deletion are not charged; 7 to 30 day waiting period | [KMS pricing](https://aws.amazon.com/kms/pricing/), [Deleting keys](https://docs.aws.amazon.com/kms/latest/developerguide/deleting-keys.html) |
| Budgets: monitoring and notifications are free | [Budgets pricing](https://aws.amazon.com/aws-cost-management/aws-budgets/pricing/) |
| CloudTrail: first copy of management events free; additional copies $2.00 per 100,000 events | [CloudTrail pricing](https://aws.amazon.com/cloudtrail/pricing/) |
| Free-plan-eligible EC2 types include t3.micro and t4g.micro | [EC2 free tier usage](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ec2-free-tier-usage.html) |

## Not verified (treat as unknown)

- Whether usage inside the always-free limits also consumes credits. AWS's cards imply it does not ("use your credits to evaluate beyond these monthly limits") but do not say so outright.
- The cost of VPC Flow Logs on the Free plan (not on any offer card).
- One AWS FAQ answer says credits expire after 6 months; the terms and another FAQ answer say 12 months.
- Whether account-level S3 Block Public Access is on by default for new accounts. Check yours with `aws s3control get-public-access-block --account-id <id> --profile cloudlab-admin`.
- The exact Lambda concurrency quota of a new account (AWS only says it is reduced). `aws lambda get-account-settings --profile cloudlab-admin` shows yours.

## If a budget email arrives

1. Run `make check-teardown` (and `--all-regions` via `.venv/bin/python scripts/teardown_check.py --profile cloudlab-admin --all-regions`).
2. Open Billing → Bills, and the Free plan credits page, to see which service is charging.
3. Destroy whatever is left (`make down`), then work through [the teardown checklist](teardown-checklist.md).
