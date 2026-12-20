# ---------- Detection rules (us-east-2) ----------
# Event patterns are read from infra/*.json, the same files the tests and docs use.
resource "aws_cloudwatch_event_rule" "detect" {
  for_each = local.detections

  name          = "detect-${each.key}"
  event_pattern = file("${path.module}/../infra/${each.value}")
}

resource "aws_cloudwatch_event_target" "detect" {
  for_each = local.detections

  rule      = aws_cloudwatch_event_rule.detect[each.key].name
  target_id = "1"
  arn       = aws_lambda_function.responder.arn
}

# ---------- Cross-region forwarding of root sign-ins (us-east-1 -> us-east-2) ----------
resource "aws_iam_role" "forwarder" {
  name                 = "eventbridge-forwarder-role"
  assume_role_policy   = file("${path.module}/../infra/eventbridge-trust.json")
  permissions_boundary = "arn:aws:iam::${local.account_id}:policy/threat-detection-boundary"
}

data "aws_iam_policy_document" "forwarder" {
  statement {
    actions   = ["events:PutEvents"]
    resources = ["arn:aws:events:${local.region}:${local.account_id}:event-bus/default"]
  }
}

resource "aws_iam_role_policy" "forwarder" {
  name   = "forward-to-us-east-2"
  role   = aws_iam_role.forwarder.id
  policy = data.aws_iam_policy_document.forwarder.json
}

resource "aws_cloudwatch_event_rule" "forward_root_login" {
  provider = aws.use1

  name          = "forward-root-login"
  event_pattern = file("${path.module}/../infra/rule-root-login.json")
}

resource "aws_cloudwatch_event_target" "forward_root_login" {
  provider = aws.use1

  rule      = aws_cloudwatch_event_rule.forward_root_login.name
  target_id = "1"
  arn       = "arn:aws:events:${local.region}:${local.account_id}:event-bus/default"
  role_arn  = aws_iam_role.forwarder.arn
}
