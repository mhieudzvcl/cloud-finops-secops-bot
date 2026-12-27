output "findings_table_name" {
  value = module.storage.findings_table_name
}

output "reports_bucket_name" {
  value = module.storage.reports_bucket_name
}

output "events_queue_arn" {
  value = module.messaging.events_queue_arn
}

output "events_dlq_arn" {
  value = module.messaging.events_dlq_arn
}

output "sns_topic_arn" {
  value = module.messaging.sns_topic_arn
}

output "daily_scanner_function_name" {
  value = module.lambda.daily_scanner_function_name
}

output "realtime_guard_function_name" {
  value = module.lambda.realtime_guard_function_name
}

output "remediator_function_name" {
  value = module.lambda.remediator_function_name
}

output "dashboard_name" {
  value = module.observability.dashboard_name
}
