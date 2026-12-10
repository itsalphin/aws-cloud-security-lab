data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}

locals {
  account_id = data.aws_caller_identity.current.account_id
  partition  = data.aws_partition.current.partition
}

# ------------------------------------------------------------------- budget
# Budgets are free. Credits are excluded so the alert shows what the lab would cost
# without them - on the Free plan that is how fast you are using your credits.
resource "aws_budgets_budget" "lab" {
  name         = "cloudlab-monthly"
  budget_type  = "COST"
  limit_amount = var.budget_limit_usd
  limit_unit   = "USD"
  time_unit    = "MONTHLY"

  cost_types {
    include_credit = false
    include_refund = false
  }

  notification {
    comparison_operator        = "GREATER_THAN"
    notification_type          = "ACTUAL"
    threshold                  = 50
    threshold_type             = "PERCENTAGE"
    subscriber_email_addresses = [var.budget_email]
  }

  notification {
    comparison_operator        = "GREATER_THAN"
    notification_type          = "ACTUAL"
    threshold                  = 100
    threshold_type             = "PERCENTAGE"
    subscriber_email_addresses = [var.budget_email]
  }

  notification {
    comparison_operator        = "GREATER_THAN"
    notification_type          = "FORECASTED"
    threshold                  = 100
    threshold_type             = "PERCENTAGE"
    subscriber_email_addresses = [var.budget_email]
  }
}

# -------------------------------------------------------------------- roles
# Both roles can only be assumed by identities in this account (your admin user),
# with MFA. The scanner reads; the remediation role writes to lab resources only.
data "aws_iam_policy_document" "assume_from_account" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]
    principals {
      type        = "AWS"
      identifiers = ["arn:${local.partition}:iam::${local.account_id}:root"]
    }
    dynamic "condition" {
      for_each = var.require_mfa ? [1] : []
      content {
        test     = "Bool"
        variable = "aws:MultiFactorAuthPresent"
        values   = ["true"]
      }
    }
  }
}

resource "aws_iam_role" "scanner" {
  name                 = "cloudlab-scanner"
  description          = "Read-only scanning (SecurityAudit)"
  assume_role_policy   = data.aws_iam_policy_document.assume_from_account.json
  max_session_duration = 3600
}

resource "aws_iam_role_policy_attachment" "scanner" {
  role       = aws_iam_role.scanner.name
  policy_arn = "arn:${local.partition}:iam::aws:policy/SecurityAudit"
}

module "fix_permissions" {
  source             = "../modules/remediation-policy"
  account_id         = local.account_id
  partition          = local.partition
  region             = var.region
  include_scan_fixes = true
}

resource "aws_iam_role" "remediation" {
  name                 = "cloudlab-remediation"
  description          = "Applies fixes from a scan (cloudlab-scan remediate --apply) to lab=true resources"
  assume_role_policy   = data.aws_iam_policy_document.assume_from_account.json
  max_session_duration = 3600
}

resource "aws_iam_role_policy" "remediation" {
  name   = "fix-lab-resources"
  role   = aws_iam_role.remediation.id
  policy = module.fix_permissions.json
}
