output "dashboard_name" {
  description = "Name of the CloudWatch overview dashboard"
  value       = aws_cloudwatch_dashboard.main.dashboard_name
}

output "dlq_alarm_arn" {
  description = "ARN of the SQS DLQ CloudWatch alarm"
  value       = aws_cloudwatch_metric_alarm.dlq_non_empty.arn
}
