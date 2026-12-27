variable "project_name" {
  description = "Project prefix for resource naming"
  type        = string
  default     = "cloudshield"
}

variable "env" {
  description = "Deployment environment (dev or prod)"
  type        = string
}

variable "create_cloudtrail" {
  description = "Whether to provision a free-tier CloudTrail management trail"
  type        = bool
  default     = true
}

variable "schedule_expression" {
  description = "EventBridge Scheduler cron expression (default: 08:00 GMT+7 = 01:00 UTC)"
  type        = string
  default     = "cron(0 1 * * ? *)"
}

variable "schedule_timezone" {
  description = "IANA timezone for EventBridge Scheduler"
  type        = string
  default     = "UTC"
}

variable "daily_scanner_function_arn" {
  description = "ARN of the daily scanner Lambda function"
  type        = string
}

variable "events_queue_id" {
  description = "URL of the SQS events queue"
  type        = string
}

variable "events_queue_arn" {
  description = "ARN of the SQS events queue"
  type        = string
}

variable "tags" {
  description = "Common resource tags"
  type        = map(string)
  default     = {}
}
