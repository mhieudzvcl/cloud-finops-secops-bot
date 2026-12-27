variable "project_name" {
  description = "Project prefix for bootstrap resources"
  type        = string
  default     = "cloudshield"
}

variable "aws_region" {
  description = "Primary AWS region for remote state and OIDC"
  type        = string
  default     = "ap-southeast-1"
}

variable "github_repository" {
  description = "GitHub repository in owner/repo format authorized for OIDC"
  type        = string
  default     = "mhieudzvcl/cloud-finops-secops-bot"
}

variable "create_github_oidc_provider" {
  description = "Set to false if the GitHub OIDC provider already exists in this AWS account"
  type        = bool
  default     = true
}

variable "monthly_budget_limit_usd" {
  description = "Monthly AWS cost budget ceiling in USD (20% = $1 warning, 100% = $5 alert)"
  type        = number
  default     = 5
}

variable "budget_alert_email" {
  description = "Email address for AWS Budget alerts ($1 and $5 thresholds)"
  type        = string
  default     = ""
}
