locals {
  # Cross-region inference profile (what the Lambda calls) and the model it routes to.
  model_id            = "us.amazon.nova-micro-v1:0"
  foundation_model_id = trimprefix(local.model_id, "us.")
}

# ---------- Alerts ----------
# The email subscription is intentionally NOT managed here: it would put a personal
# address in the repo, and SNS email subscriptions need a human to confirm them anyway.
resource "aws_sns_topic" "alerts" {
  #checkov:skip=CKV_AWS_26:The AWS-managed aws/sns key blocks CloudWatch alarm delivery (key policy can't be edited); a CMK costs $1/mo. Messages contain no secrets and are transient.
  name = "threat-alerts"
}

# ---------- IAM role the Lambda runs as ----------
resource "aws_iam_role" "responder" {
  name               = "threat-responder-role"
  assume_role_policy = file("${path.module}/../infra/lambda-trust.json")
  # Hard ceiling (created in terraform/bootstrap). The CI pipeline may only edit this
  # role while the boundary is attached, so it can never grant the Lambda more than this.
  permissions_boundary = "arn:aws:iam::${local.account_id}:policy/threat-detection-boundary"
}

resource "aws_iam_role_policy_attachment" "responder_logs" {
  role       = aws_iam_role.responder.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

# Least privilege: every action moves the account toward a SAFER state.
data "aws_iam_policy_document" "responder" {
  statement {
    sid       = "PublishAlerts"
    actions   = ["sns:Publish"]
    resources = [aws_sns_topic.alerts.arn]
  }
  statement {
    sid       = "CloseOpenPorts"
    actions   = ["ec2:RevokeSecurityGroupIngress"]
    resources = ["arn:aws:ec2:${local.region}:${local.account_id}:security-group/*"]
  }
  statement {
    sid       = "RelockPublicBuckets"
    actions   = ["s3:PutBucketPublicAccessBlock"]
    resources = ["arn:aws:s3:::*"]
  }
  statement {
    sid       = "RestartCloudTrail"
    actions   = ["cloudtrail:StartLogging"]
    resources = ["arn:aws:cloudtrail:${local.region}:${local.account_id}:trail/*"]
  }
  # Scoped to ONE model (was "*"): the inference profile in this region, plus the
  # foundation model in whichever US region the profile routes the request to.
  statement {
    sid     = "AiIncidentSummaries"
    actions = ["bedrock:InvokeModel"]
    resources = [
      "arn:aws:bedrock:${local.region}:${local.account_id}:inference-profile/${local.model_id}",
      "arn:aws:bedrock:*::foundation-model/${local.foundation_model_id}",
    ]
  }
  statement {
    sid       = "SendFailedEventsToDlq"
    actions   = ["sqs:SendMessage"]
    resources = [aws_sqs_queue.responder_dlq.arn]
  }
}

resource "aws_iam_role_policy" "responder" {
  name   = "threat-responder-permissions"
  role   = aws_iam_role.responder.id
  policy = data.aws_iam_policy_document.responder.json
}

# ---------- Logs ----------
resource "aws_cloudwatch_log_group" "responder" {
  #checkov:skip=CKV_AWS_338:90-day retention is a deliberate lab cost choice; production would follow its compliance requirement (e.g. 365 days for PCI).
  #checkov:skip=CKV_AWS_158:Encrypted at rest by default with an AWS-managed key; a CMK ($1/mo) is deferred.
  name              = "/aws/lambda/threat-responder"
  retention_in_days = 90
}

# ---------- Failed-event safety net ----------
# EventBridge invokes the Lambda asynchronously. If it still fails after Lambda's retries,
# the event would be silently dropped - a missed attack. The DLQ keeps it, and the alarm
# tells a human.
resource "aws_sqs_queue" "responder_dlq" {
  name                      = "threat-responder-dlq"
  message_retention_seconds = 1209600 # 14 days to investigate
  sqs_managed_sse_enabled   = true
}

resource "aws_cloudwatch_metric_alarm" "responder_dlq" {
  alarm_name          = "threat-responder-failed-events"
  alarm_description   = "A detection event failed processing after retries - a threat may have gone unhandled. Inspect the threat-responder-dlq queue."
  namespace           = "AWS/SQS"
  metric_name         = "ApproximateNumberOfMessagesVisible"
  dimensions          = { QueueName = aws_sqs_queue.responder_dlq.name }
  statistic           = "Maximum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 0
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.alerts.arn]
}

# ---------- Lambda ----------
# Package ONLY the runtime code: lambda_function.py + responder/*.py (no tests, venv, or docs).
data "archive_file" "responder" {
  type        = "zip"
  output_path = "${path.module}/build/threat-responder.zip"

  source {
    content  = file("${path.module}/../lambda_function.py")
    filename = "lambda_function.py"
  }

  dynamic "source" {
    for_each = fileset("${path.module}/../responder", "*.py")
    content {
      content  = file("${path.module}/../responder/${source.value}")
      filename = "responder/${source.value}"
    }
  }
}

resource "aws_lambda_function" "responder" {
  #checkov:skip=CKV_AWS_117:Calls only public AWS APIs; a VPC would need a NAT gateway (~$32/mo) and adds no protection here.
  #checkov:skip=CKV_AWS_115:A concurrency cap would let an attacker flood events to exhaust it and suppress real detections; EventBridge retries for 24h.
  #checkov:skip=CKV_AWS_173:Environment variables hold no secrets (topic ARN, model ID, a flag); encrypted at rest with the AWS-managed key.
  #checkov:skip=CKV_AWS_50:X-Ray tracing is not needed at this scale; CloudWatch logs cover debugging.
  #checkov:skip=CKV_AWS_272:Deferred - code is deployed only through the CI pipeline; AWS Signer is a later hardening step.
  function_name    = "threat-responder"
  role             = aws_iam_role.responder.arn
  runtime          = "python3.13"
  handler          = "lambda_function.lambda_handler"
  memory_size      = 256
  timeout          = 60
  filename         = data.archive_file.responder.output_path
  source_code_hash = data.archive_file.responder.output_base64sha256

  environment {
    variables = {
      TOPIC_ARN = aws_sns_topic.alerts.arn
      USE_AI    = "true"
      MODEL_ID  = local.model_id
    }
  }

  dead_letter_config {
    target_arn = aws_sqs_queue.responder_dlq.arn
  }

  # The role must be allowed to write to the DLQ BEFORE the Lambda is pointed at it.
  depends_on = [aws_cloudwatch_log_group.responder, aws_iam_role_policy.responder]
}

resource "aws_lambda_permission" "eventbridge" {
  for_each = local.detections

  statement_id  = "eventbridge-${each.key}"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.responder.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.detect[each.key].arn
}
