variable "project_name" {
  description = "Project prefix for resource naming"
  type        = string
  default     = "cloudshield"
}

variable "env" {
  description = "Deployment environment (dev or prod)"
  type        = string
}

variable "daily_scanner_function_name" {
  description = "Daily scanner Lambda function name"
  type        = string
}

variable "realtime_guard_function_name" {
  description = "Real-time guard Lambda function name"
  type        = string
}

variable "remediator_function_name" {
  description = "Scoped remediator Lambda function name"
  type        = string
}

variable "events_dlq_name" {
  description = "Name of the SQS Dead-Letter Queue"
  type        = string
}

variable "sns_topic_arn" {
  description = "SNS topic ARN for CloudWatch alarm notifications"
  type        = string
}

variable "tags" {
  description = "Common resource tags"
  type        = map(string)
  default     = {}
}
