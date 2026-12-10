variable "expected_account_id" {
  description = "The lab account ID. Terraform refuses to apply anywhere else."
  type        = string

  validation {
    condition     = can(regex("^[0-9]{12}$", var.expected_account_id))
    error_message = "expected_account_id must be a 12-digit AWS account ID."
  }
}

variable "region" {
  description = "Lab region. IAM API events reach EventBridge only in us-east-1, so the lab lives there."
  type        = string
  default     = "us-east-1"

  validation {
    condition     = var.region == "us-east-1"
    error_message = "The lab must run in us-east-1 (IAM events are only delivered to EventBridge there)."
  }
}

variable "availability_zone" {
  description = "Zone for the subnet, instances and volume."
  type        = string
  default     = "us-east-1a"

  validation {
    condition     = startswith(var.availability_zone, "us-east-1")
    error_message = "availability_zone must be in us-east-1."
  }
}

variable "instance_type" {
  description = "Micro instance type for the (stopped) lab instances."
  type        = string
  default     = "t4g.micro"

  validation {
    condition     = contains(["t4g.micro", "t3.micro"], var.instance_type)
    error_message = "Only micro instances are allowed in this lab."
  }
}

variable "exception_until" {
  description = <<-EOT
    Date (YYYY-MM-DD) until which planted resources carry a remediation exception tag,
    so the auto-remediator leaves them alone while you scan. Empty = no exception tags
    (use this to let `cloudlab-scan remediate` fix everything). Max 30 days ahead.
  EOT
  type        = string
  default     = ""

  validation {
    condition     = var.exception_until == "" || can(regex("^[0-9]{4}-[0-9]{2}-[0-9]{2}$", var.exception_until))
    error_message = "exception_until must be empty or a date like 2026-12-12."
  }
}

variable "existing_account_mode" {
  description = <<-EOT
    true = the account also holds things that are not part of the lab. Then the stack
    does NOT touch account-wide settings (S3 Block Public Access, password policy, EBS
    default encryption) and does not plant the public bucket policy or public object ACL
    (both need account-level Block Public Access off). Issues marked
    dedicated_account_only in ground-truth.yaml are then left out of scoring
    (`cloudlab-scan score --existing-account`; the Makefile adds it for you).
  EOT
  type        = bool
  default     = false
}
