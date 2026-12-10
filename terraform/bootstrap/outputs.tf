output "scanner_role_arn" {
  value = aws_iam_role.scanner.arn
}

output "remediation_role_arn" {
  value = aws_iam_role.remediation.arn
}

output "aws_config_snippet" {
  description = "Append to ~/.aws/config (source_profile = the profile you sign in with)."
  value       = <<-EOT
    [profile cloudlab-scanner]
    role_arn       = ${aws_iam_role.scanner.arn}
    source_profile = cloudlab-admin
    region         = ${var.region}

    [profile cloudlab-remediation]
    role_arn       = ${aws_iam_role.remediation.arn}
    source_profile = cloudlab-admin
    region         = ${var.region}
  EOT
}
