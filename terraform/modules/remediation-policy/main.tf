# Least-privilege permissions for the shared fixes in src/cloudlab/fixes.
#
# Two gates protect everything that is not part of the lab:
#   1. here, in IAM: writes are limited to cloudlab-* names and, where the service
#      supports it, to resources tagged lab=true;
#   2. in code: the remediator re-reads the tags and refuses anything not tagged.
# Either gate alone stops an out-of-scope change.

terraform {
  required_version = ">= 1.9"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }
}

variable "account_id" {
  description = "Account the policy applies to."
  type        = string
}

variable "partition" {
  description = "AWS partition, normally \"aws\"."
  type        = string
  default     = "aws"
}

variable "region" {
  description = "Region of the lab's EC2 resources."
  type        = string
}

variable "name_prefix" {
  description = "Only S3 buckets and trails whose names start with this can be changed."
  type        = string
  default     = "cloudlab-"
}

variable "required_tag" {
  description = "Tag that marks lab resources. EC2 and IAM writes require it in IAM conditions."
  type        = object({ key = string, value = string })
  default     = { key = "lab", value = "true" }
}

variable "include_scan_fixes" {
  description = <<-EOT
    false: only what the event-driven Lambda needs (S3 policy/BPA, SG ingress, IMDS,
    IAM keys and admin policies). true: also the extra fixes the CLI can apply from a
    scan (versioning, ACLs, public snapshots, CloudTrail log validation).
  EOT
  type        = bool
  default     = false
}

locals {
  p    = var.partition
  acct = var.account_id

  buckets = "arn:${local.p}:s3:::${var.name_prefix}*"
  users   = "arn:${local.p}:iam::${local.acct}:user/*"

  # These EC2 describe calls do not support resource-level permissions.
  describe_actions = concat(
    ["ec2:DescribeTags", "ec2:DescribeSecurityGroups", "ec2:DescribeInstances"],
    var.include_scan_fixes ? ["ec2:DescribeSnapshotAttribute"] : [],
  )
}

data "aws_iam_policy_document" "this" {
  statement {
    sid       = "DescribeEc2State"
    effect    = "Allow"
    actions   = local.describe_actions
    resources = ["*"]
  }

  statement {
    sid    = "ReadLabBuckets"
    effect = "Allow"
    actions = concat(
      ["s3:GetBucketTagging", "s3:GetBucketPolicy", "s3:GetBucketPublicAccessBlock"],
      var.include_scan_fixes ? ["s3:GetBucketVersioning", "s3:GetBucketOwnershipControls"] : [],
    )
    resources = [local.buckets]
  }

  statement {
    sid    = "FixLabBuckets"
    effect = "Allow"
    actions = concat(
      ["s3:PutBucketPolicy", "s3:DeleteBucketPolicy", "s3:PutBucketPublicAccessBlock"],
      var.include_scan_fixes ? ["s3:PutBucketVersioning", "s3:PutBucketOwnershipControls", "s3:PutBucketAcl"] : [],
    )
    resources = [local.buckets]
  }

  statement {
    sid     = "FixTaggedEc2"
    effect  = "Allow"
    actions = ["ec2:RevokeSecurityGroupIngress", "ec2:ModifyInstanceMetadataOptions"]
    resources = [
      "arn:${local.p}:ec2:${var.region}:${local.acct}:security-group/*",
      "arn:${local.p}:ec2:${var.region}:${local.acct}:instance/*",
    ]
    condition {
      test     = "StringEquals"
      variable = "aws:ResourceTag/${var.required_tag.key}"
      values   = [var.required_tag.value]
    }
  }

  statement {
    sid    = "ReadLabUsers"
    effect = "Allow"
    actions = [
      "iam:ListUserTags",
      "iam:ListAccessKeys",
      "iam:ListAttachedUserPolicies",
      "iam:ListUserPolicies",
      "iam:GetUserPolicy",
    ]
    resources = [local.users]
  }

  statement {
    sid     = "ReadPolicyDocuments"
    effect  = "Allow"
    actions = ["iam:GetPolicy", "iam:GetPolicyVersion"]
    resources = [
      "arn:${local.p}:iam::aws:policy/*",
      "arn:${local.p}:iam::${local.acct}:policy/*",
    ]
  }

  statement {
    sid       = "FixTaggedUsers"
    effect    = "Allow"
    actions   = ["iam:UpdateAccessKey", "iam:DetachUserPolicy", "iam:DeleteUserPolicy"]
    resources = [local.users]
    condition {
      test     = "StringEquals"
      variable = "aws:ResourceTag/${var.required_tag.key}"
      values   = [var.required_tag.value]
    }
  }

  dynamic "statement" {
    for_each = var.include_scan_fixes ? [1] : []
    content {
      sid       = "FixTaggedSnapshots"
      effect    = "Allow"
      actions   = ["ec2:ModifySnapshotAttribute"]
      resources = ["arn:${local.p}:ec2:${var.region}::snapshot/*"]
      condition {
        test     = "StringEquals"
        variable = "aws:ResourceTag/${var.required_tag.key}"
        values   = [var.required_tag.value]
      }
    }
  }

  dynamic "statement" {
    for_each = var.include_scan_fixes ? [1] : []
    content {
      sid       = "FixLabTrails"
      effect    = "Allow"
      actions   = ["cloudtrail:GetTrail", "cloudtrail:ListTags", "cloudtrail:UpdateTrail"]
      resources = ["arn:${local.p}:cloudtrail:${var.region}:${local.acct}:trail/${var.name_prefix}*"]
    }
  }
}

output "json" {
  description = "IAM policy document (JSON) for the remediation role."
  value       = data.aws_iam_policy_document.this.json
}
