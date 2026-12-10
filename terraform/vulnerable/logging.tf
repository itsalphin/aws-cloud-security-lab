locals {
  trail_name = "cloudlab-trail"
  trail_arn  = "arn:${local.partition}:cloudtrail:${var.region}:${local.account_id}:trail/${local.trail_name}"
}

# The account's one free trail. EventBridge needs it to receive API-call events, so
# the remediation stack depends on this stack.
#   PLANTED GT-22: single-region (CIS 3.1)
#   PLANTED GT-23: no log file validation (CIS 3.2)
#   ACCEPTED-RISK GT-30: no KMS key (CIS 3.5) - a customer managed key costs $1/month
resource "aws_cloudtrail" "lab" {
  name                          = local.trail_name
  s3_bucket_name                = aws_s3_bucket.trail.id
  is_multi_region_trail         = false
  include_global_service_events = true
  enable_log_file_validation    = false
  enable_logging                = true
  tags                          = local.planted_tags

  depends_on = [aws_s3_bucket_policy.trail]
}
