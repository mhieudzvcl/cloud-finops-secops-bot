# Dead-Letter Queue for failed CloudTrail security events
resource "aws_sqs_queue" "events_dlq" {
  name                      = "${var.project_name}-events-dlq-${var.env}"
  message_retention_seconds = 1209600 # 14 days
  sqs_managed_sse_enabled   = true

  tags = merge(var.tags, {
    Name = "${var.project_name}-events-dlq-${var.env}"
  })
}

# Primary SQS buffer between EventBridge CloudTrail rules and Realtime Guard Lambda
resource "aws_sqs_queue" "events_queue" {
  name                       = "${var.project_name}-events-${var.env}"
  visibility_timeout_seconds = var.visibility_timeout_seconds
  message_retention_seconds  = 345600 # 4 days
  receive_wait_time_seconds  = 10
  sqs_managed_sse_enabled    = true

  redrive_policy = jsonencode({
    deadLetterTargetArn = aws_sqs_queue.events_dlq.arn
    maxReceiveCount     = var.max_receive_count
  })

  tags = merge(var.tags, {
    Name = "${var.project_name}-events-${var.env}"
  })
}

resource "aws_sqs_queue_redrive_allow_policy" "events_dlq" {
  queue_url = aws_sqs_queue.events_dlq.id

  redrive_allow_policy = jsonencode({
    redrivePermission = "byQueue"
    sourceQueueArns   = [aws_sqs_queue.events_queue.arn]
  })
}

# SNS Topic for ChatOps alerts and CloudWatch operational alarms
resource "aws_sns_topic" "alerts" {
  name              = "${var.project_name}-alerts-${var.env}"
  kms_master_key_id = "alias/aws/sns"

  tags = merge(var.tags, {
    Name = "${var.project_name}-alerts-${var.env}"
  })
}

resource "aws_sns_topic_subscription" "email" {
  count     = var.alert_email != "" ? 1 : 0
  topic_arn = aws_sns_topic.alerts.arn
  protocol  = "email"
  endpoint  = var.alert_email
}
