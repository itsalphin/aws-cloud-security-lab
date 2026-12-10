variable "expected_account_id" {
  description = "The lab account ID. Terraform refuses to apply anywhere else."
  type        = string

  validation {
    condition     = can(regex("^[0-9]{12}$", var.expected_account_id))
    error_message = "expected_account_id must be a 12-digit AWS account ID."
  }
}

variable "region" {
  description = "Must be us-east-1: IAM API events are only delivered to EventBridge there."
  type        = string
  default     = "us-east-1"

  validation {
    condition     = var.region == "us-east-1"
    error_message = "The remediation stack must run in us-east-1."
  }
}

variable "mode" {
  description = "dry-run: decide, log and alert, change nothing. enforce: apply fixes."
  type        = string
  default     = "dry-run"

  validation {
    condition     = contains(["dry-run", "enforce"], var.mode)
    error_message = "mode must be \"dry-run\" or \"enforce\"."
  }
}

variable "alert_email" {
  description = "Email for remediation alerts. Empty = no subscription (alerts still go to the topic)."
  type        = string
  default     = ""
}

variable "allowed_public_ports" {
  description = "Ports that may stay open to 0.0.0.0/0 (e.g. a public web server)."
  type        = list(number)
  default     = [80, 443]
}

variable "max_exception_days" {
  description = "Longest exception window the remediator honours; longer ones are ignored."
  type        = number
  default     = 30

  validation {
    condition     = var.max_exception_days >= 0 && var.max_exception_days <= 365
    error_message = "max_exception_days must be between 0 and 365."
  }
}
