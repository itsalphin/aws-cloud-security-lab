terraform {
  required_version = ">= 1.9"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
    archive = {
      source  = "hashicorp/archive"
      version = "~> 2.7"
    }
  }
}

provider "aws" {
  region              = var.region
  allowed_account_ids = [var.expected_account_id]

  # Deliberately NOT lab=true: the remediator only acts on lab=true resources, and
  # its own resources are guardrails, not targets.
  default_tags {
    tags = {
      project = "cloudlab"
      stack   = "remediation"
    }
  }
}
