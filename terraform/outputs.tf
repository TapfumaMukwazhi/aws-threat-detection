output "responder_function" {
  value = aws_lambda_function.responder.function_name
}

output "detection_rules" {
  value = [for r in aws_cloudwatch_event_rule.detect : r.name]
}

output "trail" {
  value = aws_cloudtrail.security.name
}
