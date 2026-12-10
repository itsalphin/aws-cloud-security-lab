data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}

locals {
  account_id = data.aws_caller_identity.current.account_id
  partition  = data.aws_partition.current.partition
  az         = var.availability_zone
  arch       = startswith(var.instance_type, "t4g") ? "arm64" : "x86_64"

  # Every planted resource gets these, so the auto-remediator skips it until the
  # date passes (see src/cloudlab/remediator/policy.py). Demo targets do not.
  planted_tags = var.exception_until == "" ? {} : {
    "cloudlab:exception-until"  = var.exception_until
    "cloudlab:exception-reason" = "planted for scanner ground truth"
  }

  dummy_text = "cloudlab dummy data. Nothing here is real or sensitive.\n"
}
