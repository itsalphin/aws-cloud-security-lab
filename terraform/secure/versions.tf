# The hardened twin of ../vulnerable: the same kinds of resources, configured the way
# the scanner and Checkov expect. CI requires zero Checkov failures here; every
# suppression carries its reason inline (scripts/list_suppressions.py prints them).
#
# This stack is a static-analysis target. You do not need to apply it. If you do, it
# creates a customer managed KMS key ($1/month, prorated) and CloudWatch log ingestion.

terraform {
  required_version = ">= 1.9"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }
}

provider "aws" {
  region              = var.region
  allowed_account_ids = [var.expected_account_id]

  default_tags {
    tags = {
      project = "cloudlab"
      stack   = "secure"
    }
  }
}
