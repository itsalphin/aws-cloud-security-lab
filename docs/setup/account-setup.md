# Account setup

Two paths:

- **Path A (recommended): a new standalone account on the AWS Free plan, used only for this lab.** Clean numbers, and nothing else in the account can be exposed by a planted issue.
- **Path B: an account you already use.** Possible, with `existing_account_mode = true` and a full teardown after every session. Read the whole section first.

Facts about the Free plan below were checked on AWS's own pages on 2026-12-10; links are in [cost-guardrails.md](../cost-guardrails.md). Plans change, so re-check them when you sign up.

---

## Path A: a new account

### 1. Sign up on the Free plan

- Use an email address that is not already the root email of another AWS account.
- Choose the **Free plan**. At the time of writing: $100 in credits at sign-up, up to $100 more for "Explore AWS" activities ($20 each; creating a cost budget is one of them), and the plan ends after 6 months or when the credits run out, whichever comes first. The account then closes unless you upgrade to the Paid plan within 90 days.
- AWS documents a newer sign-up flow in which some services are unsupported and the Region cannot be chosen ([supported services for accounts created with the new sign-up](https://docs.aws.amazon.com/accounts/latest/reference/supported-services-sign-up-new.html)). This lab needs `us-east-1`; once your CLI works (step 5), check it with `aws ec2 describe-availability-zones --region us-east-1 --profile cloudlab-admin`.

### 2. Stay standalone

Do **not** join AWS Organizations and do **not** set up Control Tower. Either one moves the account to the Paid plan permanently, and the remaining credits stop growing.

### 3. Lock the root user away

Signed in as root, open **Security credentials**:

- Assign an MFA device (a passkey or security key, or an authenticator app).
- Under **Access keys**, confirm there are none. Never create one for root.
- Under **Account** settings, activate **IAM user and role access to Billing information**, so your admin user can see bills and credits without root.

Store the root password and MFA recovery details in a password manager, and stay signed in for step 4. After that you need root only for account and billing tasks that require it.

### 4. Create your daily admin user

Still as root (the last thing you do as root):

1. IAM → **User groups** → create `Admins` with the AWS managed policy `AdministratorAccess`.
2. IAM → **Users** → create `lab-admin` with console access and a strong password, and add it to `Admins`.
   Do not start the name with `cloudlab`: the teardown check reports every `cloudlab*` IAM name as a lab leftover.
3. Sign out, sign in as `lab-admin` with the account's IAM sign-in URL, and assign an MFA device to `lab-admin` (IAM → **Users** → `lab-admin` → **Security credentials** → **Assign MFA device**). Do not skip this one; step 5 checks it.

From now on you work as `lab-admin`, never as root.

### 5. CLI credentials for `lab-admin` (profile `cloudlab-admin`)

The Makefile uses three profiles: `cloudlab-admin` (you), and the two roles that `make bootstrap` creates, `cloudlab-scanner` and `cloudlab-remediation`, which your admin profile assumes.

**Option 1: `aws login`, no access key.** Needs AWS CLI 2.32.0 or later. It turns your console sign-in (with MFA) into short-lived CLI credentials that refresh every 15 minutes for up to 12 hours. `AdministratorAccess` already includes the two `signin:` permissions it needs.

```bash
aws --version
```

```bash
aws login --profile cloudlab-admin
```

```bash
aws sts get-caller-identity --profile cloudlab-admin
```

(`aws login help` shows the options for your CLI version.)

What was tested on a real account on 2026-12-10 (AWS CLI 2.43.6), and what was not:

- **Terraform and boto3 read an `aws login` profile directly.** Terraform 1.17.3 with AWS provider 6.75.0 needs nothing extra. boto3 needs the `botocore[crt]` extra or it stops with `MissingDependencyException`; this project depends on `boto3[crt]`, so `make setup` installs it (a `.venv` made before that change needs `.venv/bin/pip install -e '.[dev]'` once). If some other tool fails with a credentials error (Prowler installed with pip instead of the Docker image, for example), add a bridge profile that asks the CLI for the credentials, and use `source_profile = cloudlab-admin-bridge` in the two role profiles (step 8):

  ```ini
  [profile cloudlab-admin-bridge]
  credential_process = aws configure export-credentials --profile cloudlab-admin --format process
  region = us-east-1
  ```

- **They count as MFA for the lab roles when your sign-in used MFA.** With `require_mfa = true` (the default), both roles accepted an `aws login` session signed in with a passkey, and refused one signed in with only a password. Before `aws login`, sign out of any AWS console session that started before you added your MFA device, so the new sign-in is made with MFA (the test did this; whether `aws login` would reuse the older session was not tested). If a role refuses you (`AccessDenied`):
  1. Wait half a minute and retry. An IAM change takes a few seconds to apply, and right after `make bootstrap` that alone can refuse you.
  2. Ask IAM why. The error message ends with an authorization ID; `aws iam-toolbox get-request-authorization-details --authorization-id <id> --profile cloudlab-admin` (in AWS CLI 2.43.6) shows the request context, and `"aws:MultiFactorAuthPresent": "false"` means the session carried no MFA.
  3. If it is `false`, check that `lab-admin` has an MFA device (the check at the end of this step), sign out of the console, and run `aws login` again. If you cannot sign in with MFA, use option 2, or set `require_mfa = false` in `terraform/bootstrap/terraform.tfvars` and re-apply (weaker: anyone holding your admin credentials can assume the roles without a second factor).

  After you change a role's trust policy, test it with a fresh session. The CLI keeps role credentials for up to an hour in `~/.aws/cli/cache`, so `--profile cloudlab-scanner` can keep succeeding on credentials issued before the change:

  ```bash
  aws sts assume-role --profile cloudlab-admin --role-arn arn:aws:iam::<account-id>:role/cloudlab-scanner --role-session-name check --query AssumedRoleUser.Arn
  ```

**Option 2: an access key for `lab-admin`, MFA when assuming roles.** IAM → `lab-admin` → **Security credentials** → **Create access key** (use case: CLI), then:

```bash
aws configure --profile cloudlab-admin
```

Add your MFA device to both role profiles in step 8 so each role assumption asks for a code:

```ini
mfa_serial = arn:aws:iam::<account-id>:mfa/<device-name>
```

The trade-off: Terraform itself runs on the access key without MFA. Keep the key only in `~/.aws/credentials`, deactivate it in weeks you are not working on the lab, and delete it when you finish.

Whichever option you chose, check that the MFA device from step 4 is there. This must print `1`:

```bash
aws iam list-mfa-devices --user-name lab-admin --profile cloudlab-admin --query 'length(MFADevices)'
```

### 6. Fill in the variables

```bash
aws sts get-caller-identity --profile cloudlab-admin --query Account --output text
```

Copy each example file and put that account ID (and your email) in:

```bash
cp terraform/bootstrap/terraform.tfvars.example terraform/bootstrap/terraform.tfvars
```

```bash
cp terraform/vulnerable/terraform.tfvars.example terraform/vulnerable/terraform.tfvars
```

```bash
cp terraform/remediation/terraform.tfvars.example terraform/remediation/terraform.tfvars
```

`terraform.tfvars` files are git-ignored and blocked by the pre-commit hook. Every stack refuses to run against any account other than `expected_account_id`.

### 7. Bootstrap (once)

```bash
make bootstrap
```

Creates: the AWS Budget `cloudlab-monthly` ($1, email at 50% and 100% of actual and 100% of forecast, credits not counted), role `cloudlab-scanner` (AWS managed `SecurityAudit`) and role `cloudlab-remediation` (writes only to lab resources). Cost: none; Budgets and IAM have no charge for this.

### 8. Role profiles

```bash
.tools/bin/terraform -chdir=terraform/bootstrap output -raw aws_config_snippet
```

(Plain `terraform` if you installed it on your `PATH` rather than in `.tools/bin`.) Append the output to `~/.aws/config` (add `mfa_serial` lines if you chose option 2), then check both roles:

```bash
aws sts get-caller-identity --profile cloudlab-scanner
```

```bash
aws sts get-caller-identity --profile cloudlab-remediation
```

Each should print an `assumed-role/cloudlab-...` ARN. You are ready for [the runbook](../runbook.md).

---

## Path B: an account you already use

The brief this lab was built from allows it with two conditions: a $1 budget alert, and a full teardown after every session. On top of those:

1. **Set `existing_account_mode = true`** in `terraform/vulnerable/terraform.tfvars`. The stack then does not touch account-wide settings (S3 Block Public Access, the password policy, EBS default encryption) and does not plant the public bucket policy (GT-04) or the public object ACL (GT-06), which both need account-level Block Public Access off. Scoring leaves those five issues (GT-01 to GT-04, GT-06) out and says so in the report; the Makefile adds `--existing-account` for you, and `make down` will not "restore" settings it never changed.
2. **Check that nothing is already tagged `lab=true`.** That tag is the remediator's scope. This must print nothing before `make up`:

   ```bash
   aws resourcegroupstaggingapi get-resources --tag-filters Key=lab,Values=true --region us-east-1 --profile cloudlab-admin --query 'ResourceTagMappingList[].ResourceARN'
   ```

3. **Check that nothing is named `cloudlab*`.** Bucket permissions and the teardown check rely on that prefix.
4. **Same identity rules:** root with MFA and no access keys, daily work as an IAM admin user with MFA (steps 3 to 5 above).
5. If the account belongs to an AWS Organization, service control policies may block parts of the lab, and the Free plan facts above do not apply to it.
6. Your real resources will show up in the scan. Their findings are real but not part of the lab: `make score` lists them as unlabeled until you triage them in `benchmarks/triage.yaml`, and the numbers are not final before that. This is the main reason Path A gives cleaner results.

Then follow steps 5 to 8 of Path A, and run `make down` plus [the teardown checklist](../teardown-checklist.md) at the end of every session.
