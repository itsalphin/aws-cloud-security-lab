# Account-wide settings. Skipped entirely when existing_account_mode = true, so an account
# that also holds non-lab resources never loses its account-wide protections.
# Terraform deletes these on destroy and `make down` puts the saved values back.

# PLANTED GT-01: account-level S3 Block Public Access off (CIS 2.1.4).
resource "aws_s3_account_public_access_block" "planted" {
  count = var.existing_account_mode ? 0 : 1

  block_public_acls       = false
  ignore_public_acls      = false
  block_public_policy     = false
  restrict_public_buckets = false
}

# PLANTED GT-02: weak password policy (CIS 1.8 length, 1.9 reuse).
resource "aws_iam_account_password_policy" "weak" {
  count = var.existing_account_mode ? 0 : 1

  minimum_password_length        = 8
  require_lowercase_characters   = false
  require_uppercase_characters   = false
  require_numbers                = false
  require_symbols                = false
  allow_users_to_change_password = true
}

# PLANTED GT-03: EBS encryption by default off (CIS 2.2.1). This is also the AWS default.
resource "aws_ebs_encryption_by_default" "off" {
  count = var.existing_account_mode ? 0 : 1

  enabled = false
}
