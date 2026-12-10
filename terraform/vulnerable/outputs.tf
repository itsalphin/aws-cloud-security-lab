# Read by scripts/*.py via `terraform -chdir=terraform/vulnerable output -json`.

output "account_id" {
  value = local.account_id
}

output "region" {
  value = var.region
}

output "exception_until" {
  description = "Remediation exception date on planted resources (empty = none)."
  value       = var.exception_until
}

output "buckets" {
  value = {
    public = aws_s3_bucket.public.id
    acl    = aws_s3_bucket.acl.id
    trail  = aws_s3_bucket.trail.id
    demo   = aws_s3_bucket.demo.id
  }
}

output "demo" {
  description = "Targets for scripts/simulate_attacks.py. They start compliant."
  value = {
    bucket            = aws_s3_bucket.demo.id
    security_group_id = aws_security_group.demo.id
    instance_id       = aws_instance.demo.id
    iam_user          = aws_iam_user.demo.name
  }
}

output "planted" {
  description = "Resources that scripts/plant.py changes after apply."
  value = {
    public_snapshot_id = aws_ebs_snapshot.public.id
    console_user       = aws_iam_user.console_nomfa.name
  }
}

output "trail_name" {
  value = aws_cloudtrail.lab.name
}
