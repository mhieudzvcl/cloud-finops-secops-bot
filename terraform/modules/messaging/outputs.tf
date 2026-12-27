output "events_queue_id" {
  description = "URL of the primary SQS events queue"
  value       = aws_sqs_queue.events_queue.id
}

output "events_queue_arn" {
  description = "ARN of the primary SQS events queue"
  value       = aws_sqs_queue.events_queue.arn
}

output "events_queue_name" {
  description = "Name of the primary SQS events queue"
  value       = aws_sqs_queue.events_queue.name
}

output "events_dlq_arn" {
  description = "ARN of the SQS Dead-Letter Queue"
  value       = aws_sqs_queue.events_dlq.arn
}

output "events_dlq_name" {
  description = "Name of the SQS Dead-Letter Queue"
  value       = aws_sqs_queue.events_dlq.name
}

output "sns_topic_arn" {
  description = "ARN of the SNS alerts topic"
  value       = aws_sns_topic.alerts.arn
}
