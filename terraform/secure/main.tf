data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}

locals {
  account_id = data.aws_caller_identity.current.account_id
  partition  = data.aws_partition.current.partition
  trail_name = "cloudlab-secure-trail"
  trail_arn  = "arn:${local.partition}:cloudtrail:${var.region}:${local.account_id}:trail/${local.trail_name}"
  logs_name  = "cloudlab-secure-logs-${local.account_id}"
  data_name  = "cloudlab-secure-data-${local.account_id}"
}
