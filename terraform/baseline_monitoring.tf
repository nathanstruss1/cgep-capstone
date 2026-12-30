######################################################################
# GAP-06, GAP-08, CC7.2 — logs, failure capture and alarms.
######################################################################

resource "aws_cloudwatch_log_group" "lambda" {
  name              = "/aws/lambda/${local.name_prefix}-handler-${local.suffix}"
  retention_in_days = var.log_retention_days
  kms_key_id        = aws_kms_key.audit.arn
}

resource "aws_cloudwatch_log_group" "api" {
  name              = "/acme-health/api-access/${local.suffix}"
  retention_in_days = var.log_retention_days
  kms_key_id        = aws_kms_key.audit.arn
}

# A failed asynchronous event carries the full payload, so the queue holds
# PHI and uses the data key.
resource "aws_sqs_queue" "intake_dlq" {
  name                      = "${local.name_prefix}-dlq-${local.suffix}"
  kms_master_key_id         = aws_kms_key.data.arn
  message_retention_seconds = 1209600
}

resource "aws_sns_topic" "alerts" {
  name              = "${local.name_prefix}-alerts-${local.suffix}"
  kms_master_key_id = aws_kms_key.audit.arn
}

resource "aws_sns_topic_subscription" "email" {
  count     = var.alert_email == "" ? 0 : 1
  topic_arn = aws_sns_topic.alerts.arn
  protocol  = "email"
  endpoint  = var.alert_email
}

locals {
  # Workload health. Any breach means intake is failing or being flooded.
  service_alarms = {
    lambda-errors = {
      namespace  = "AWS/Lambda"
      metric     = "Errors"
      threshold  = 1
      dimensions = { FunctionName = aws_lambda_function.intake.function_name }
    }
    lambda-throttles = {
      namespace  = "AWS/Lambda"
      metric     = "Throttles"
      threshold  = 1
      dimensions = { FunctionName = aws_lambda_function.intake.function_name }
    }
    api-4xx = {
      namespace  = "AWS/ApiGateway"
      metric     = "4xx"
      threshold  = 50
      dimensions = { ApiId = aws_apigatewayv2_api.intake.id }
    }
    api-5xx = {
      namespace  = "AWS/ApiGateway"
      metric     = "5xx"
      threshold  = 1
      dimensions = { ApiId = aws_apigatewayv2_api.intake.id }
    }
  }

  # Security events searched for in the CloudTrail log group.
  trail_alarms = {
    root-usage        = "{ $.userIdentity.type = \"Root\" && $.userIdentity.invokedBy NOT EXISTS && $.eventType != \"AwsServiceEvent\" }"
    trail-tampering   = "{ ($.eventSource = \"cloudtrail.amazonaws.com\") && (($.eventName = \"StopLogging\") || ($.eventName = \"DeleteTrail\") || ($.eventName = \"UpdateTrail\") || ($.eventName = \"PutEventSelectors\")) }"
    kms-key-disabling = "{ ($.eventSource = \"kms.amazonaws.com\") && (($.eventName = \"DisableKey\") || ($.eventName = \"ScheduleKeyDeletion\")) }"
    vault-tampering   = "{ ($.eventSource = \"s3.amazonaws.com\") && (($.eventName = \"PutBucketObjectLockConfiguration\") || ($.eventName = \"DeleteBucketPolicy\") || ($.eventName = \"PutBucketPolicy\")) }"
  }
}

resource "aws_cloudwatch_metric_alarm" "service" {
  for_each = local.service_alarms

  alarm_name          = "${local.name_prefix}-${each.key}-${local.suffix}"
  alarm_description   = "CC7.2: ${each.key} on the patient intake API"
  namespace           = each.value.namespace
  metric_name         = each.value.metric
  dimensions          = each.value.dimensions
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = each.value.threshold
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.alerts.arn]
}

resource "aws_cloudwatch_metric_alarm" "dlq" {
  alarm_name          = "${local.name_prefix}-dlq-depth-${local.suffix}"
  alarm_description   = "CC7.2: a submission event failed and is waiting in the dead-letter queue"
  namespace           = "AWS/SQS"
  metric_name         = "ApproximateNumberOfMessagesVisible"
  dimensions          = { QueueName = aws_sqs_queue.intake_dlq.name }
  statistic           = "Maximum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.alerts.arn]
}

resource "aws_cloudwatch_log_metric_filter" "trail" {
  for_each = local.trail_alarms

  name           = "${local.name_prefix}-${each.key}-${local.suffix}"
  log_group_name = aws_cloudwatch_log_group.trail.name
  pattern        = each.value

  metric_transformation {
    name      = each.key
    namespace = "AcmeHealth/Security/${local.suffix}"
    value     = "1"
  }
}

resource "aws_cloudwatch_metric_alarm" "trail" {
  for_each = local.trail_alarms

  alarm_name          = "${local.name_prefix}-${each.key}-${local.suffix}"
  alarm_description   = "CC7.2: ${each.key} seen in CloudTrail"
  namespace           = "AcmeHealth/Security/${local.suffix}"
  metric_name         = each.key
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.alerts.arn]

  depends_on = [aws_cloudwatch_log_metric_filter.trail]
}
