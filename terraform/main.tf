data "aws_caller_identity" "current" {}
data "aws_region" "current" {}

locals {
  account_id = data.aws_caller_identity.current.account_id
  region     = data.aws_region.current.region

  # One entry per detection. The key builds every name:
  #   rule "detect-<key>", Lambda permission "eventbridge-<key>", pattern file infra/<file>.
  detections = {
    "sg-ingress"        = "rule-sg-ingress.json"
    "s3-public"         = "rule-s3-public.json"
    "cloudtrail-tamper" = "rule-cloudtrail-tamper.json"
    "root-login"        = "rule-root-login.json"
  }

  trail_name = "security-trail"
  # Built as a string (not aws_cloudtrail.security.arn) to avoid a dependency cycle:
  # the bucket policy must exist BEFORE the trail can be created.
  trail_arn = "arn:aws:cloudtrail:${local.region}:${local.account_id}:trail/${local.trail_name}"
}
