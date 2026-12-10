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
  region = var.region
  # Refuse to run against any other account: this stack is deliberately insecure.
  allowed_account_ids = [var.expected_account_id]

  default_tags {
    tags = {
      lab     = "true"
      project = "cloudlab"
      stack   = "vulnerable"
    }
  }
}
