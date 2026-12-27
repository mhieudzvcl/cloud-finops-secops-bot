variable "project_name" {
  description = "Project prefix for resource naming"
  type        = string
  default     = "cloudshield"
}

variable "env" {
  description = "Deployment environment (dev or prod)"
  type        = string
}

variable "enable_pitr" {
  description = "Enable DynamoDB Point-in-Time Recovery"
  type        = bool
  default     = true
}

variable "report_retention_days" {
  description = "Number of days to retain daily JSON/CSV reports in S3"
  type        = number
  default     = 90
}

variable "tags" {
  description = "Common resource tags"
  type        = map(string)
  default     = {}
}
