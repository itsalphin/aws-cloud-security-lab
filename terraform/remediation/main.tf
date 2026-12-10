data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}

locals {
  account_id    = data.aws_caller_identity.current.account_id
  partition     = data.aws_partition.current.partition
  function_name = "cloudlab-remediator"
  # Built from strings, not from the function resource: the role must exist first.
  function_arn = "arn:${local.partition}:lambda:${var.region}:${local.account_id}:function:${local.function_name}"
  src_root     = "${path.module}/../../src"

  # The Lambda ships only the modules it imports (enforced by tests/test_lambda_package.py).
  package_files = setunion(
    ["cloudlab/__init__.py", "cloudlab/iam_policy.py"],
    fileset(local.src_root, "cloudlab/fixes/*.py"),
    fileset(local.src_root, "cloudlab/remediator/*.py"),
  )
}

# ------------------------------------------------------------------ package
data "archive_file" "remediator" {
  type        = "zip"
  output_path = "${path.module}/.build/remediator.zip"

  dynamic "source" {
    for_each = local.package_files
    content {
      filename = source.value
      content  = file("${local.src_root}/${source.value}")
    }
  }
}

# ------------------------------------------------------------------- alerts
resource "aws_sns_topic" "alerts" {
  name              = "cloudlab-remediation-alerts"
  kms_master_key_id = "alias/aws/sns" # AWS managed key: encrypted at rest, no key fee
}

resource "aws_sns_topic_subscription" "email" {
  count     = var.alert_email == "" ? 0 : 1
  topic_arn = aws_sns_topic.alerts.arn
  protocol  = "email"
  endpoint  = var.alert_email
}

# ---------------------------------------------------------------------- IAM
module "fix_permissions" {
  source             = "../modules/remediation-policy"
  account_id         = local.account_id
  partition          = local.partition
  region             = var.region
  include_scan_fixes = false
}

data "aws_iam_policy_document" "assume_lambda" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }

    # Confused-deputy guard: Lambda may assume this role only for this account's
    # cloudlab-remediator function. Lambda's guide ("Working with AWS managed policies in
    # the execution role") says a role trust policy can use these two keys but gives no
    # Lambda example; results §8.4 records the live test. Only invocation was tested: not
    # the dead-letter delivery below (the handler never raised), and not a function in a
    # VPC or with on-failure destinations, which this one does not use.
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }
    condition {
      test     = "ArnLike"
      variable = "aws:SourceArn"
      values   = [local.function_arn, "${local.function_arn}:*"]
    }
  }
}

resource "aws_iam_role" "remediator" {
  name               = local.function_name
  description        = "Event-driven remediation of lab=true resources"
  assume_role_policy = data.aws_iam_policy_document.assume_lambda.json
}

resource "aws_iam_role_policy" "fixes" {
  name   = "fix-lab-resources"
  role   = aws_iam_role.remediator.id
  policy = module.fix_permissions.json
}

data "aws_iam_policy_document" "runtime" {
  statement {
    sid       = "WriteOwnLogs"
    effect    = "Allow"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.remediator.arn}:*"]
  }

  statement {
    sid       = "PublishAlerts"
    effect    = "Allow"
    actions   = ["sns:Publish"]
    resources = [aws_sns_topic.alerts.arn]
  }
}

resource "aws_iam_role_policy" "runtime" {
  name   = "logs-and-alerts"
  role   = aws_iam_role.remediator.id
  policy = data.aws_iam_policy_document.runtime.json
}

# ------------------------------------------------------------------- Lambda
resource "aws_cloudwatch_log_group" "remediator" {
  #checkov:skip=CKV_AWS_158:Audit records contain resource names, not secrets. A customer managed KMS key costs $1/month; CloudWatch Logs encrypts at rest by default.
  name              = "/aws/lambda/${local.function_name}"
  retention_in_days = 365 # the log group is destroyed with the stack each session anyway
}

resource "aws_lambda_function" "remediator" {
  #checkov:skip=CKV_AWS_117:No VPC. The function only calls AWS APIs; inside a VPC it would need a NAT gateway or interface endpoints, both billable.
  #checkov:skip=CKV_AWS_173:The environment holds no secrets (mode, tag names, a topic ARN). Encrypting it with a customer managed key costs $1/month.
  #checkov:skip=CKV_AWS_272:Code signing needs AWS Signer profiles. The package is built by Terraform from this repository and its SHA-256 is pinned in state.
  #checkov:skip=CKV_AWS_115:AWS documents reduced concurrency quotas for new accounts and requires 100 executions to stay unreserved, so a reservation can be rejected outright. The event pattern bounds the fan-out.
  #checkov:skip=CKV_AWS_50:X-Ray is not needed: every invocation writes a JSON audit record with timings. Avoids a service whose Free-plan cost is unverified.
  function_name    = local.function_name
  description      = "Reverts risky changes to lab=true resources (mode: ${var.mode})"
  role             = aws_iam_role.remediator.arn
  runtime          = "python3.13"
  architectures    = ["arm64"]
  handler          = "cloudlab.remediator.handler.lambda_handler"
  filename         = data.archive_file.remediator.output_path
  source_code_hash = data.archive_file.remediator.output_base64sha256
  memory_size      = 256
  timeout          = 60

  environment {
    variables = {
      CLOUDLAB_MODE                 = var.mode
      CLOUDLAB_REQUIRED_TAG         = "lab=true"
      CLOUDLAB_MAX_EXCEPTION_DAYS   = tostring(var.max_exception_days)
      CLOUDLAB_ALLOWED_PUBLIC_PORTS = join(",", [for p in var.allowed_public_ports : tostring(p)])
      CLOUDLAB_ALERT_TOPIC_ARN      = aws_sns_topic.alerts.arn
      CLOUDLAB_SELF_ROLE_NAME       = aws_iam_role.remediator.name
    }
  }

  # Events that still fail after Lambda's two async retries are published to the
  # alert topic instead of being dropped.
  dead_letter_config {
    target_arn = aws_sns_topic.alerts.arn
  }

  depends_on = [aws_cloudwatch_log_group.remediator, aws_iam_role_policy.runtime]
}

# -------------------------------------------------------------- EventBridge
resource "aws_cloudwatch_event_rule" "risky_changes" {
  name          = "cloudlab-risky-changes"
  description   = "CloudTrail API calls that can make lab resources public or privileged"
  event_pattern = file("${path.module}/event-pattern.json")
}

resource "aws_cloudwatch_event_target" "remediator" {
  rule = aws_cloudwatch_event_rule.risky_changes.name
  arn  = aws_lambda_function.remediator.arn

  retry_policy {
    maximum_event_age_in_seconds = 3600
    maximum_retry_attempts       = 10
  }
}

resource "aws_lambda_permission" "eventbridge" {
  statement_id   = "AllowCloudlabRule"
  action         = "lambda:InvokeFunction"
  function_name  = aws_lambda_function.remediator.function_name
  principal      = "events.amazonaws.com"
  source_arn     = aws_cloudwatch_event_rule.risky_changes.arn
  source_account = local.account_id
}
