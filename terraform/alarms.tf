######################################################################
# Threshold alarms on the PHI path
#
# The EventBridge rules in monitoring.tf catch configuration changes.
# These alarms catch operational signals that something is wrong with
# the workload itself. Noise reduction is built in: each alarm notifies
# only on a state change (OK -> ALARM and back), missing data counts as
# healthy, and the API alarms need 2 of 3 bad five-minute periods before
# they fire, so one burst does not page anyone.
######################################################################

locals {
  alarm_topic = [aws_sns_topic.security_alerts.arn]

  # name => settings. Thresholds are deliberate starting points for a
  # low-volume intake API; tune them from real traffic.
  alarms = {
    dlq-has-failed-intakes = {
      description         = "A PHI intake failed and is waiting in the dead-letter queue (HIPAA 164.308(a)(7))"
      namespace           = "AWS/SQS"
      metric_name         = "ApproximateNumberOfMessagesVisible"
      dimensions          = { QueueName = aws_sqs_queue.lambda_dlq.name }
      statistic           = "Maximum"
      threshold           = 0
      comparison_operator = "GreaterThanThreshold"
      evaluation_periods  = 1
      datapoints_to_alarm = 1
    }
    intake-lambda-errors = {
      description         = "Intake Lambda errors reached 5 or more in five minutes (HIPAA 164.308(a)(1)(ii)(D))"
      namespace           = "AWS/Lambda"
      metric_name         = "Errors"
      dimensions          = { FunctionName = aws_lambda_function.intake.function_name }
      statistic           = "Sum"
      threshold           = 5
      comparison_operator = "GreaterThanOrEqualToThreshold"
      evaluation_periods  = 1
      datapoints_to_alarm = 1
    }
    api-4xx-spike = {
      description         = "Sustained 4xx responses (failed SigV4 auth or malformed requests), possible probing of the PHI API (HIPAA 164.308(a)(1)(ii)(D), 164.312(a)(1))"
      namespace           = "AWS/ApiGateway"
      metric_name         = "4xx"
      dimensions          = { ApiId = aws_apigatewayv2_api.intake.id, Stage = aws_apigatewayv2_stage.default.name }
      statistic           = "Sum"
      threshold           = 20
      comparison_operator = "GreaterThanOrEqualToThreshold"
      evaluation_periods  = 3
      datapoints_to_alarm = 2
    }
    api-5xx-errors = {
      description         = "Sustained 5xx responses from the PHI intake API (HIPAA 164.308(a)(7))"
      namespace           = "AWS/ApiGateway"
      metric_name         = "5xx"
      dimensions          = { ApiId = aws_apigatewayv2_api.intake.id, Stage = aws_apigatewayv2_stage.default.name }
      statistic           = "Sum"
      threshold           = 5
      comparison_operator = "GreaterThanOrEqualToThreshold"
      evaluation_periods  = 3
      datapoints_to_alarm = 2
    }
  }
}

resource "aws_cloudwatch_metric_alarm" "workload" {
  for_each = local.alarms

  alarm_name          = "acme-health-${each.key}"
  alarm_description   = each.value.description
  namespace           = each.value.namespace
  metric_name         = each.value.metric_name
  dimensions          = each.value.dimensions
  statistic           = each.value.statistic
  period              = 300
  threshold           = each.value.threshold
  comparison_operator = each.value.comparison_operator
  evaluation_periods  = each.value.evaluation_periods
  datapoints_to_alarm = each.value.datapoints_to_alarm
  treat_missing_data  = "notBreaching"
  actions_enabled     = true
  alarm_actions       = local.alarm_topic
  ok_actions          = local.alarm_topic

  tags = {
    Framework = "HIPAA"
  }
}
