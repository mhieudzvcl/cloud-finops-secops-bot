variable "project_name" {
  description = "Project prefix for resource naming"
  type        = string
  default     = "cloudshield"
}

variable "env" {
  description = "Deployment environment (dev or prod)"
  type        = string
}

variable "source_root_dir" {
  description = "Repository root directory used for fallback zip archiving"
  type        = string
}

variable "lambda_zip_path" {
  description = "Optional path to pre-built Lambda zip package with pip dependencies"
  type        = string
  default     = ""
}

variable "target_regions" {
  description = "AWS regions scanned by CloudShield"
  type        = list(string)
  default     = ["ap-southeast-1"]
}

variable "dry_run" {
  description = "Global DRY_RUN safety toggle"
  type        = bool
  default     = true
}

variable "remediation_allowlist" {
  description = "Rule IDs eligible for auto-remediation"
  type        = list(string)
  default     = ["FIN-001", "FIN-002", "FIN-005", "SEC-001", "SEC-002", "SEC-003"]
}

variable "findings_table_name" {
  description = "DynamoDB findings table name"
  type        = string
}

variable "findings_table_arn" {
  description = "DynamoDB findings table ARN"
  type        = string
}

variable "reports_bucket_name" {
  description = "S3 reports bucket name"
  type        = string
}

variable "reports_bucket_arn" {
  description = "S3 reports bucket ARN"
  type        = string
}

variable "events_queue_arn" {
  description = "SQS real-time events queue ARN"
  type        = string
}

variable "sns_topic_arn" {
  description = "SNS alerts topic ARN"
  type        = string
}

variable "ebs_unattached_days" {
  description = "Age threshold in days for FIN-001 unattached EBS volumes"
  type        = number
  default     = 7
}

variable "max_snapshot_age_days" {
  description = "Age threshold in days for FIN-003 old EBS snapshots"
  type        = number
  default     = 90
}

variable "stopped_ec2_days" {
  description = "Age threshold in days for FIN-004 stopped EC2 instances"
  type        = number
  default     = 30
}

variable "default_log_retention_days" {
  description = "Retention policy applied by FIN-005 to non-prod log groups"
  type        = number
  default     = 30
}

variable "iam_key_max_age_days" {
  description = "Age threshold in days for SEC-004 active IAM access keys"
  type        = number
  default     = 90
}

variable "audit_ttl_days" {
  description = "DynamoDB TTL in days for audit records"
  type        = number
  default     = 90
}

variable "lambda_log_retention_days" {
  description = "CloudWatch log retention for Lambda functions"
  type        = number
  default     = 14
}

variable "reserved_concurrency" {
  description = "Reserved concurrent executions per Lambda function"
  type        = number
  default     = 5
}

variable "log_level" {
  description = "Powertools structured log level"
  type        = string
  default     = "INFO"
}

variable "tags" {
  description = "Common resource tags"
  type        = map(string)
  default     = {}
}
