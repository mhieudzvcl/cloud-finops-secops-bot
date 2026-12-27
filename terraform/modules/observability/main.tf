data "aws_region" "current" {}

locals {
  lambda_functions = {
    daily_scanner  = var.daily_scanner_function_name
    realtime_guard = var.realtime_guard_function_name
    remediator     = var.remediator_function_name
  }
}

# CloudWatch Dashboard: FinOps Savings, SecOps Findings, Lambda P95 & SQS DLQ
resource "aws_cloudwatch_dashboard" "main" {
  dashboard_name = "${var.project_name}-overview-${var.env}"

  dashboard_body = jsonencode({
    widgets = [
      {
        type   = "metric"
        x      = 0
        y      = 0
        width  = 12
        height = 6
        properties = {
          title  = "CloudShield Findings & Remediations"
          region = data.aws_region.current.name
          stat   = "Sum"
          period = 3600
          metrics = [
            ["CloudShield/FinOps", "FindingsDetected", "service", "${var.project_name}-finops"],
            [".", "RemediationsSucceeded", ".", "."],
            [".", "RemediationsFailed", ".", "."],
          ]
        }
      },
      {
        type   = "metric"
        x      = 12
        y      = 0
        width  = 12
        height = 6
        properties = {
          title  = "Estimated Monthly Savings Identified (USD)"
          region = data.aws_region.current.name
          stat   = "Maximum"
          period = 86400
          metrics = [
            ["CloudShield/FinOps", "EstimatedMonthlySavingsUSD", "service", "${var.project_name}-finops"],
          ]
        }
      },
      {
        type   = "metric"
        x      = 0
        y      = 6
        width  = 12
        height = 6
        properties = {
          title  = "Lambda Invocations & Errors"
          region = data.aws_region.current.name
          stat   = "Sum"
          period = 300
          metrics = [
            ["AWS/Lambda", "Invocations", "FunctionName", var.daily_scanner_function_name],
            [".", "Errors", ".", var.daily_scanner_function_name],
            [".", "Invocations", ".", var.realtime_guard_function_name],
            [".", "Errors", ".", var.realtime_guard_function_name],
            [".", "Invocations", ".", var.remediator_function_name],
            [".", "Errors", ".", var.remediator_function_name],
          ]
        }
      },
      {
        type   = "metric"
        x      = 12
        y      = 6
        width  = 12
        height = 6
        properties = {
          title  = "Lambda Duration P95 (ms) & SQS DLQ Depth"
          region = data.aws_region.current.name
          period = 300
          metrics = [
            ["AWS/Lambda", "Duration", "FunctionName", var.daily_scanner_function_name, { stat = "p95" }],
            [".", "Duration", ".", var.realtime_guard_function_name, { stat = "p95" }],
            [".", "Duration", ".", var.remediator_function_name, { stat = "p95" }],
            ["AWS/SQS", "ApproximateNumberOfMessagesVisible", "QueueName", var.events_dlq_name, { stat = "Maximum" }],
          ]
        }
      },
    ]
  })
}

# Alarm: Any message landing in SQS Dead-Letter Queue
resource "aws_cloudwatch_metric_alarm" "dlq_non_empty" {
  alarm_name          = "${var.project_name}-dlq-messages-${var.env}"
  alarm_description   = "Triggers when failed CloudTrail security events land in the SQS DLQ"
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 1
  metric_name         = "ApproximateNumberOfMessagesVisible"
  namespace           = "AWS/SQS"
  period              = 60
  statistic           = "Maximum"
  threshold           = 0
  treat_missing_data  = "notBreaching"

  dimensions = {
    QueueName = var.events_dlq_name
  }

  alarm_actions = [var.sns_topic_arn]
  ok_actions    = [var.sns_topic_arn]
  tags          = var.tags
}

# Alarms: Lambda Errors > 0 across all 3 CloudShield functions
resource "aws_cloudwatch_metric_alarm" "lambda_errors" {
  for_each = local.lambda_functions

  alarm_name          = "${var.project_name}-${each.key}-errors-${var.env}"
  alarm_description   = "Triggers when Lambda ${each.value} reports execution errors"
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 1
  metric_name         = "Errors"
  namespace           = "AWS/Lambda"
  period              = 300
  statistic           = "Sum"
  threshold           = 0
  treat_missing_data  = "notBreaching"

  dimensions = {
    FunctionName = each.value
  }

  alarm_actions = [var.sns_topic_arn]
  ok_actions    = [var.sns_topic_arn]
  tags          = var.tags
}
