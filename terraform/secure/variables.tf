variable "expected_account_id" {
  description = "The lab account ID. Terraform refuses to apply anywhere else."
  type        = string

  validation {
    condition     = can(regex("^[0-9]{12}$", var.expected_account_id))
    error_message = "expected_account_id must be a 12-digit AWS account ID."
  }
}

variable "region" {
  description = "Region for the stack."
  type        = string
  default     = "us-east-1"
}

variable "availability_zone" {
  description = "Zone for the subnet and instance."
  type        = string
  default     = "us-east-1a"
}

variable "instance_type" {
  description = "Micro instance type."
  type        = string
  default     = "t4g.micro"
}
