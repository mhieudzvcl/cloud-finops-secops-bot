variable "project_name" {
  description = "Project prefix for resource naming"
  type        = string
  default     = "cloudshield"
}

variable "aws_region" {
  description = "Primary AWS region for deployment"
  type        = string
  default     = "ap-southeast-1"
}

variable "target_regions" {
  description = "AWS regions scanned by CloudShield"
  type        = list(string)
  default     = ["ap-southeast-1"]
}

variable "dry_run" {
  description = "Global DRY_RUN safety toggle (false enables active allowlisted remediation in prod)"
  type        = bool
  default     = false
}

variable "create_cloudtrail" {
  description = "Provision a free-tier CloudTrail management trail"
  type        = bool
  default     = true
}

variable "schedule_expression" {
  description = "EventBridge Scheduler cron expression (08:00 GMT+7 = 01:00 UTC)"
  type        = string
  default     = "cron(0 1 * * ? *)"
}

variable "lambda_zip_path" {
  description = "Path to pre-built Lambda zip package"
  type        = string
  default     = ""
}

variable "alert_email" {
  description = "Optional email subscription for SNS alarms and alerts"
  type        = string
  default     = ""
}
