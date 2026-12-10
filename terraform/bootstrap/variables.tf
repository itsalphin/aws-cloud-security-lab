variable "expected_account_id" {
  description = "The lab account ID. Terraform refuses to apply anywhere else."
  type        = string

  validation {
    condition     = can(regex("^[0-9]{12}$", var.expected_account_id))
    error_message = "expected_account_id must be a 12-digit AWS account ID."
  }
}

variable "region" {
  description = "Home region of the lab."
  type        = string
  default     = "us-east-1"
}

variable "budget_email" {
  description = "Where budget alerts go."
  type        = string

  validation {
    condition     = can(regex("^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$", var.budget_email))
    error_message = "budget_email must be an email address."
  }
}

variable "budget_limit_usd" {
  description = "Monthly budget in USD. Alerts at 50% and 100% actual, 100% forecast."
  type        = string
  default     = "1"
}

variable "require_mfa" {
  description = <<-EOT
    Require MFA in the session that assumes the scanner/remediation roles. Leave true.
    Set false only if your CLI sign-in method cannot carry MFA context (see
    docs/setup/account-setup.md).
  EOT
  type        = bool
  default     = true
}
