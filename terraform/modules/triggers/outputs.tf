output "schedule_arn" {
  description = "ARN of the EventBridge daily scan schedule"
  value       = aws_scheduler_schedule.daily_scan.arn
}

output "realtime_rule_arn" {
  description = "ARN of the EventBridge real-time SecOps rule"
  value       = aws_cloudwatch_event_rule.realtime_secops.arn
}

output "cloudtrail_arn" {
  description = "ARN of the provisioned CloudTrail trail (if created)"
  value       = var.create_cloudtrail ? aws_cloudtrail.management[0].arn : ""
}
