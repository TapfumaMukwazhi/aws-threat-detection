# ---------- Alerts ----------
# The email subscription is intentionally NOT managed here: it would put a personal
# address in the repo, and SNS email subscriptions need a human to confirm them anyway.
resource "aws_sns_topic" "alerts" {
  name = "threat-alerts"
}

# ---------- IAM role the Lambda runs as ----------
resource "aws_iam_role" "responder" {
  name               = "threat-responder-role"
  assume_role_policy = file("${path.module}/../infra/lambda-trust.json")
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
  statement {
    sid       = "AiIncidentSummaries"
    actions   = ["bedrock:InvokeModel"]
    resources = ["*"]
  }
}

resource "aws_iam_role_policy" "responder" {
  name   = "threat-responder-permissions"
  role   = aws_iam_role.responder.id
  policy = data.aws_iam_policy_document.responder.json
}

# ---------- Logs ----------
# Imported as-is (no retention = logs kept forever). Setting 90 days is the one intentional fix.
resource "aws_cloudwatch_log_group" "responder" {
  name              = "/aws/lambda/threat-responder"
  retention_in_days = 90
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
      MODEL_ID  = "us.amazon.nova-micro-v1:0"
    }
  }

  depends_on = [aws_cloudwatch_log_group.responder]
}

resource "aws_lambda_permission" "eventbridge" {
  for_each = local.detections

  statement_id  = "eventbridge-${each.key}"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.responder.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.detect[each.key].arn
}
