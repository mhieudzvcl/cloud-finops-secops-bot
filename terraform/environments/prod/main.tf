terraform {
  required_version = ">= 1.9.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.70"
    }
    archive = {
      source  = "hashicorp/archive"
      version = "~> 2.6"
    }
  }

  # Uncomment and configure via -backend-config for remote state:
  # backend "s3" {
  #   key          = "cloudshield/prod/terraform.tfstate"
  #   region       = "ap-southeast-1"
  #   encrypt      = true
  #   use_lockfile = true
  # }
}

provider "aws" {
  region = var.aws_region

  default_tags {
    tags = {
      Project     = "cloudshield-finops"
      Environment = "prod"
      ManagedBy   = "terraform"
    }
  }
}

locals {
  env = "prod"
  common_tags = {
    Project     = var.project_name
    Environment = local.env
    ManagedBy   = "terraform"
  }
}

module "storage" {
  source = "../../modules/storage"

  project_name          = var.project_name
  env                   = local.env
  enable_pitr           = true
  report_retention_days = 90
  tags                  = local.common_tags
}

module "messaging" {
  source = "../../modules/messaging"

  project_name = var.project_name
  env          = local.env
  alert_email  = var.alert_email
  tags         = local.common_tags
}

module "lambda" {
  source = "../../modules/lambda"

  project_name         = var.project_name
  env                  = local.env
  source_root_dir      = "${path.module}/../../.."
  lambda_zip_path      = var.lambda_zip_path
  target_regions       = var.target_regions
  dry_run              = var.dry_run
  findings_table_name  = module.storage.findings_table_name
  findings_table_arn   = module.storage.findings_table_arn
  reports_bucket_name  = module.storage.reports_bucket_name
  reports_bucket_arn   = module.storage.reports_bucket_arn
  events_queue_arn     = module.messaging.events_queue_arn
  sns_topic_arn        = module.messaging.sns_topic_arn
  reserved_concurrency = 10
  tags                 = local.common_tags
}

module "triggers" {
  source = "../../modules/triggers"

  project_name               = var.project_name
  env                        = local.env
  create_cloudtrail          = var.create_cloudtrail
  schedule_expression        = var.schedule_expression
  daily_scanner_function_arn = module.lambda.daily_scanner_function_arn
  events_queue_id            = module.messaging.events_queue_id
  events_queue_arn           = module.messaging.events_queue_arn
  tags                       = local.common_tags
}

module "observability" {
  source = "../../modules/observability"

  project_name                 = var.project_name
  env                          = local.env
  daily_scanner_function_name  = module.lambda.daily_scanner_function_name
  realtime_guard_function_name = module.lambda.realtime_guard_function_name
  remediator_function_name     = module.lambda.remediator_function_name
  events_dlq_name              = module.messaging.events_dlq_name
  sns_topic_arn                = module.messaging.sns_topic_arn
  tags                         = local.common_tags
}
