# One-time adoption of resources originally created with the AWS CLI.
# Terraform imports them into state instead of creating duplicates: zero downtime.
# Safe to delete this file after a successful apply.

import {
  to = aws_sns_topic.alerts
  id = "arn:aws:sns:${local.region}:${local.account_id}:threat-alerts"
}

import {
  to = aws_iam_role.responder
  id = "threat-responder-role"
}

import {
  to = aws_iam_role_policy.responder
  id = "threat-responder-role:threat-responder-permissions"
}

import {
  to = aws_iam_role_policy_attachment.responder_logs
  id = "threat-responder-role/arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

import {
  to = aws_cloudwatch_log_group.responder
  id = "/aws/lambda/threat-responder"
}

import {
  to = aws_lambda_function.responder
  id = "threat-responder"
}

import {
  for_each = local.detections
  to       = aws_lambda_permission.eventbridge[each.key]
  id       = "threat-responder/eventbridge-${each.key}"
}

import {
  for_each = local.detections
  to       = aws_cloudwatch_event_rule.detect[each.key]
  id       = "detect-${each.key}"
}

import {
  for_each = local.detections
  to       = aws_cloudwatch_event_target.detect[each.key]
  id       = "detect-${each.key}/1"
}

import {
  to = aws_iam_role.forwarder
  id = "eventbridge-forwarder-role"
}

import {
  to = aws_iam_role_policy.forwarder
  id = "eventbridge-forwarder-role:forward-to-us-east-2"
}

import {
  to = aws_cloudwatch_event_rule.forward_root_login
  id = "forward-root-login"
}

import {
  to = aws_cloudwatch_event_target.forward_root_login
  id = "forward-root-login/1"
}

import {
  to = aws_s3_bucket.trail_logs
  id = "cloudtrail-logs-${local.account_id}"
}

import {
  to = aws_s3_bucket_public_access_block.trail_logs
  id = "cloudtrail-logs-${local.account_id}"
}

import {
  to = aws_s3_bucket_server_side_encryption_configuration.trail_logs
  id = "cloudtrail-logs-${local.account_id}"
}

import {
  to = aws_s3_bucket_ownership_controls.trail_logs
  id = "cloudtrail-logs-${local.account_id}"
}

import {
  to = aws_s3_bucket_lifecycle_configuration.trail_logs
  id = "cloudtrail-logs-${local.account_id}"
}

import {
  to = aws_s3_bucket_policy.trail_logs
  id = "cloudtrail-logs-${local.account_id}"
}

import {
  to = aws_cloudtrail.security
  id = local.trail_arn # this provider version requires the ARN, not the name
}
