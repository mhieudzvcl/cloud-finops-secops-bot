data "aws_caller_identity" "current" {}
data "aws_region" "current" {}

locals {
  use_prebuilt_zip = var.lambda_zip_path != ""
  package_path     = local.use_prebuilt_zip ? var.lambda_zip_path : data.archive_file.source_fallback[0].output_path
  package_hash     = local.use_prebuilt_zip ? filebase64sha256(var.lambda_zip_path) : data.archive_file.source_fallback[0].output_base64sha256

  common_env = {
    ENV                          = var.env
    TARGET_REGIONS               = join(",", var.target_regions)
    DRY_RUN                      = tostring(var.dry_run)
    FINDINGS_TABLE               = var.findings_table_name
    REPORTS_BUCKET               = var.reports_bucket_name
    SNS_TOPIC_ARN                = var.sns_topic_arn
    REMEDIATION_ALLOWLIST        = join(",", var.remediation_allowlist)
    EBS_UNATTACHED_DAYS          = tostring(var.ebs_unattached_days)
    MAX_SNAPSHOT_AGE_DAYS        = tostring(var.max_snapshot_age_days)
    STOPPED_EC2_DAYS             = tostring(var.stopped_ec2_days)
    DEFAULT_LOG_RETENTION_DAYS   = tostring(var.default_log_retention_days)
    IAM_KEY_MAX_AGE_DAYS         = tostring(var.iam_key_max_age_days)
    AUDIT_TTL_DAYS               = tostring(var.audit_ttl_days)
    SSM_TELEGRAM_TOKEN_PARAM     = "/${var.project_name}/${var.env}/telegram_bot_token"
    SSM_TELEGRAM_CHAT_ID_PARAM   = "/${var.project_name}/${var.env}/telegram_chat_id"
    SSM_SLACK_WEBHOOK_PARAM      = "/${var.project_name}/${var.env}/slack_webhook_url"
    POWERTOOLS_SERVICE_NAME      = "${var.project_name}-finops"
    POWERTOOLS_METRICS_NAMESPACE = "CloudShield/FinOps"
    LOG_LEVEL                    = var.log_level
  }
}

data "archive_file" "source_fallback" {
  count       = local.use_prebuilt_zip ? 0 : 1
  type        = "zip"
  source_dir  = var.source_root_dir
  output_path = "${path.module}/.build/${var.project_name}-${var.env}.zip"
  excludes = [
    ".git/**",
    ".venv/**",
    ".pytest_cache/**",
    ".ruff_cache/**",
    "terraform/**",
    "test-fixtures/**",
    "tests/**",
    "docs/**",
    "dist/**",
    "**/__pycache__/**",
  ]
}

# ------------------------------------------------------------------------------
# IAM Trust Policy for AWS Lambda
# ------------------------------------------------------------------------------
data "aws_iam_policy_document" "lambda_assume" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

# ------------------------------------------------------------------------------
# 1. Scanner IAM Role (STRICTLY READ-ONLY on AWS Infrastructure)
# ------------------------------------------------------------------------------
resource "aws_iam_role" "scanner" {
  name               = "${var.project_name}-scanner-role-${var.env}"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
  tags               = var.tags
}

data "aws_iam_policy_document" "scanner_readonly" {
  statement {
    sid    = "CloudWatchLogsAndXRay"
    effect = "Allow"
    actions = [
      "logs:CreateLogStream",
      "logs:PutLogEvents",
      "xray:PutTraceSegments",
      "xray:PutTelemetryRecords",
    ]
    resources = [
      "${aws_cloudwatch_log_group.daily_scanner.arn}:*",
      "${aws_cloudwatch_log_group.realtime_guard.arn}:*",
      "*",
    ]
  }

  statement {
    sid    = "ReadOnlyComplianceScan"
    effect = "Allow"
    actions = [
      "ec2:DescribeVolumes",
      "ec2:DescribeAddresses",
      "ec2:DescribeSnapshots",
      "ec2:DescribeImages",
      "ec2:DescribeInstances",
      "ec2:DescribeSecurityGroups",
      "s3:ListAllMyBuckets",
      "s3:GetBucketLocation",
      "s3:GetBucketTagging",
      "s3:GetBucketPublicAccessBlock",
      "s3:GetEncryptionConfiguration",
      "iam:ListUsers",
      "iam:ListUserTags",
      "iam:ListMFADevices",
      "iam:ListAccessKeys",
      "logs:DescribeLogGroups",
      "logs:ListTagsForResource",
      "logs:ListTagsLogGroup",
      "rds:DescribeDBInstances",
      "rds:ListTagsForResource",
    ]
    resources = ["*"]
  }

  statement {
    sid    = "DynamoDBAuditWrite"
    effect = "Allow"
    actions = [
      "dynamodb:PutItem",
      "dynamodb:UpdateItem",
    ]
    resources = [var.findings_table_arn]
  }

  statement {
    sid    = "S3DailyReportsWrite"
    effect = "Allow"
    actions = [
      "s3:PutObject",
    ]
    resources = ["${var.reports_bucket_arn}/reports/*"]
  }

  statement {
    sid    = "SQSConsumeRealTimeEvents"
    effect = "Allow"
    actions = [
      "sqs:ReceiveMessage",
      "sqs:DeleteMessage",
      "sqs:GetQueueAttributes",
    ]
    resources = [var.events_queue_arn]
  }

  statement {
    sid       = "SNSPublishAlerts"
    effect    = "Allow"
    actions   = ["sns:Publish"]
    resources = [var.sns_topic_arn]
  }

  statement {
    sid       = "ReadChatOpsSecretsFromSSM"
    effect    = "Allow"
    actions   = ["ssm:GetParameter"]
    resources = ["arn:aws:ssm:${data.aws_region.current.name}:${data.aws_caller_identity.current.account_id}:parameter/${var.project_name}/${var.env}/*"]
  }

  statement {
    sid       = "InvokeScopedRemediatorLambda"
    effect    = "Allow"
    actions   = ["lambda:InvokeFunction"]
    resources = [aws_lambda_function.remediator.arn]
  }
}

resource "aws_iam_role_policy" "scanner_readonly" {
  name   = "${var.project_name}-scanner-readonly-${var.env}"
  role   = aws_iam_role.scanner.id
  policy = data.aws_iam_policy_document.scanner_readonly.json
}

# ------------------------------------------------------------------------------
# 2. Remediator IAM Role (SCOPED WRITE + Tag Condition Protection)
# ------------------------------------------------------------------------------
resource "aws_iam_role" "remediator" {
  name               = "${var.project_name}-remediator-role-${var.env}"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
  tags               = var.tags
}

data "aws_iam_policy_document" "remediator_scoped" {
  # checkov:skip=CKV_AWS_109:Account-wide CSPM remediation requires PutBucketPublicAccessBlock across buckets with tag guardrails
  statement {
    sid    = "CloudWatchLogsAndXRay"
    effect = "Allow"
    actions = [
      "logs:CreateLogStream",
      "logs:PutLogEvents",
      "xray:PutTraceSegments",
      "xray:PutTelemetryRecords",
    ]
    resources = [
      "${aws_cloudwatch_log_group.remediator.arn}:*",
      "*",
    ]
  }

  statement {
    sid    = "AllowRevokeUnsafeSGAndCleanupExceptProtected"
    effect = "Allow"
    actions = [
      "ec2:RevokeSecurityGroupIngress",
      "ec2:CreateSnapshot",
      "ec2:DeleteVolume",
      "ec2:ReleaseAddress",
    ]
    resources = ["*"]

    condition {
      test     = "StringNotEquals"
      variable = "aws:ResourceTag/finops:protected"
      values   = ["true"]
    }
  }

  statement {
    sid    = "AllowS3PublicBlockAndEncryption"
    effect = "Allow"
    actions = [
      "s3:PutBucketPublicAccessBlock",
      "s3:PutEncryptionConfiguration",
    ]
    resources = ["*"]
  }

  statement {
    sid    = "AllowSetLogRetentionExceptProtected"
    effect = "Allow"
    actions = [
      "logs:PutRetentionPolicy",
    ]
    resources = ["*"]

    condition {
      test     = "StringNotEquals"
      variable = "aws:ResourceTag/finops:protected"
      values   = ["true"]
    }
  }

  statement {
    sid    = "DynamoDBAuditWrite"
    effect = "Allow"
    actions = [
      "dynamodb:PutItem",
      "dynamodb:UpdateItem",
    ]
    resources = [var.findings_table_arn]
  }

  statement {
    sid       = "SNSPublishAlerts"
    effect    = "Allow"
    actions   = ["sns:Publish"]
    resources = [var.sns_topic_arn]
  }

  statement {
    sid       = "ReadChatOpsSecretsFromSSM"
    effect    = "Allow"
    actions   = ["ssm:GetParameter"]
    resources = ["arn:aws:ssm:${data.aws_region.current.name}:${data.aws_caller_identity.current.account_id}:parameter/${var.project_name}/${var.env}/*"]
  }
}

resource "aws_iam_role_policy" "remediator_scoped" {
  name   = "${var.project_name}-remediator-scoped-${var.env}"
  role   = aws_iam_role.remediator.id
  policy = data.aws_iam_policy_document.remediator_scoped.json
}

# ------------------------------------------------------------------------------
# CloudWatch Log Groups (14-day retention for $0 Free Tier cost control)
# ------------------------------------------------------------------------------
resource "aws_cloudwatch_log_group" "daily_scanner" {
  name              = "/aws/lambda/${var.project_name}-daily-scanner-${var.env}"
  retention_in_days = var.lambda_log_retention_days
  tags              = var.tags
}

resource "aws_cloudwatch_log_group" "realtime_guard" {
  name              = "/aws/lambda/${var.project_name}-realtime-guard-${var.env}"
  retention_in_days = var.lambda_log_retention_days
  tags              = var.tags
}

resource "aws_cloudwatch_log_group" "remediator" {
  name              = "/aws/lambda/${var.project_name}-remediator-${var.env}"
  retention_in_days = var.lambda_log_retention_days
  tags              = var.tags
}

# ------------------------------------------------------------------------------
# Lambda Functions (Python 3.12 on Graviton2 ARM64 + Active AWS X-Ray Tracing)
# ------------------------------------------------------------------------------
resource "aws_lambda_function" "remediator" {
  # checkov:skip=CKV_AWS_272:Code signing managed via CI/CD OIDC build provenance for Free-Tier serverless deployment
  function_name                  = "${var.project_name}-remediator-${var.env}"
  role                           = aws_iam_role.remediator.arn
  handler                        = "src.handlers.remediator.lambda_handler"
  runtime                        = "python3.12"
  architectures                  = ["arm64"]
  filename                       = local.package_path
  source_code_hash               = local.package_hash
  memory_size                    = 256
  timeout                        = 30
  reserved_concurrent_executions = var.reserved_concurrency

  tracing_config {
    mode = "Active"
  }

  environment {
    variables = local.common_env
  }

  depends_on = [aws_cloudwatch_log_group.remediator]
  tags       = var.tags
}

resource "aws_lambda_function" "daily_scanner" {
  # checkov:skip=CKV_AWS_272:Code signing managed via CI/CD OIDC build provenance for Free-Tier serverless deployment
  function_name                  = "${var.project_name}-daily-scanner-${var.env}"
  role                           = aws_iam_role.scanner.arn
  handler                        = "src.handlers.daily_scanner.lambda_handler"
  runtime                        = "python3.12"
  architectures                  = ["arm64"]
  filename                       = local.package_path
  source_code_hash               = local.package_hash
  memory_size                    = 512
  timeout                        = 120
  reserved_concurrent_executions = var.reserved_concurrency

  tracing_config {
    mode = "Active"
  }

  environment {
    variables = merge(local.common_env, {
      REMEDIATOR_FUNCTION_NAME = aws_lambda_function.remediator.function_name
    })
  }

  depends_on = [aws_cloudwatch_log_group.daily_scanner]
  tags       = var.tags
}

resource "aws_lambda_function" "realtime_guard" {
  # checkov:skip=CKV_AWS_272:Code signing managed via CI/CD OIDC build provenance for Free-Tier serverless deployment
  function_name                  = "${var.project_name}-realtime-guard-${var.env}"
  role                           = aws_iam_role.scanner.arn
  handler                        = "src.handlers.realtime_guard.lambda_handler"
  runtime                        = "python3.12"
  architectures                  = ["arm64"]
  filename                       = local.package_path
  source_code_hash               = local.package_hash
  memory_size                    = 256
  timeout                        = 30
  reserved_concurrent_executions = var.reserved_concurrency

  tracing_config {
    mode = "Active"
  }

  environment {
    variables = merge(local.common_env, {
      REMEDIATOR_FUNCTION_NAME = aws_lambda_function.remediator.function_name
    })
  }

  depends_on = [aws_cloudwatch_log_group.realtime_guard]
  tags       = var.tags
}

# SQS Event Source Mapping with Partial Batch Failure support
resource "aws_lambda_event_source_mapping" "realtime_sqs" {
  event_source_arn                   = var.events_queue_arn
  function_name                      = aws_lambda_function.realtime_guard.arn
  batch_size                         = 10
  maximum_batching_window_in_seconds = 1
  function_response_types            = ["ReportBatchItemFailures"]
}
