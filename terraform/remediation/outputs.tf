output "function_name" {
  value = aws_lambda_function.remediator.function_name
}

output "log_group_name" {
  description = "Audit records (one JSON line per decision) are written here."
  value       = aws_cloudwatch_log_group.remediator.name
}

output "alerts_topic_arn" {
  value = aws_sns_topic.alerts.arn
}

output "mode" {
  value = var.mode
}

output "rule_name" {
  value = aws_cloudwatch_event_rule.risky_changes.name
}
