variable "project_name" {
  description = "Project prefix for resource naming"
  type        = string
  default     = "cloudshield"
}

variable "env" {
  description = "Deployment environment (dev or prod)"
  type        = string
}

variable "visibility_timeout_seconds" {
  description = "SQS visibility timeout (should be >= 6x Lambda timeout)"
  type        = number
  default     = 180
}

variable "max_receive_count" {
  description = "Retries before moving a message to the Dead-Letter Queue"
  type        = number
  default     = 3
}

variable "alert_email" {
  description = "Optional email address to subscribe to the SNS alerts topic"
  type        = string
  default     = ""
}

variable "tags" {
  description = "Common resource tags"
  type        = map(string)
  default     = {}
}
