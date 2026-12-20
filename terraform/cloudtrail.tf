# ---------- Log bucket ----------
resource "aws_s3_bucket" "trail_logs" {
  #checkov:skip=CKV_AWS_145:SSE-S3 encrypts at rest; a KMS CMK for CloudTrail is deferred (cost + key-policy complexity), noted in README.
  #checkov:skip=CKV_AWS_144:Single-region lab; cross-region replication doubles storage cost.
  #checkov:skip=CKV2_AWS_62:No consumer for object-level events; detection runs on EventBridge API events instead.
  #checkov:skip=CKV_AWS_18:Access logging needs another bucket (itself flagged); bucket config changes are already recorded by CloudTrail.
  bucket = "cloudtrail-logs-${local.account_id}"

  lifecycle {
    prevent_destroy = true # audit logs must never be deleted by a Terraform run
  }
}

resource "aws_s3_bucket_public_access_block" "trail_logs" {
  bucket                  = aws_s3_bucket.trail_logs.id
  block_public_acls       = true
  block_public_policy     = false
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "trail_logs" {
  bucket = aws_s3_bucket.trail_logs.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
    bucket_key_enabled = false
  }
}

resource "aws_s3_bucket_ownership_controls" "trail_logs" {
  bucket = aws_s3_bucket.trail_logs.id
  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

# Versioning: an overwritten or deleted log file can be recovered (log file validation
# DETECTS tampering; versioning lets you RECOVER from it).
resource "aws_s3_bucket_versioning" "trail_logs" {
  bucket = aws_s3_bucket.trail_logs.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "trail_logs" {
  bucket     = aws_s3_bucket.trail_logs.id
  depends_on = [aws_s3_bucket_versioning.trail_logs]

  rule {
    id     = "expire-90-days"
    status = "Enabled"
    filter {}
    expiration {
      days = 90
    }
    noncurrent_version_expiration {
      noncurrent_days = 90
    }
    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }
  }
}

# Only CloudTrail, and only THIS trail (aws:SourceArn), may write here: confused-deputy protection.
data "aws_iam_policy_document" "trail_logs" {
  statement {
    sid       = "CloudTrailAclCheck"
    actions   = ["s3:GetBucketAcl"]
    resources = [aws_s3_bucket.trail_logs.arn]
    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceArn"
      values   = [local.trail_arn]
    }
  }

  statement {
    sid       = "CloudTrailWrite"
    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.trail_logs.arn}/AWSLogs/${local.account_id}/*"]
    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceArn"
      values   = [local.trail_arn]
    }
    condition {
      test     = "StringEquals"
      variable = "s3:x-amz-acl"
      values   = ["bucket-owner-full-control"]
    }
  }
}

resource "aws_s3_bucket_policy" "trail_logs" {
  bucket = aws_s3_bucket.trail_logs.id
  policy = data.aws_iam_policy_document.trail_logs.json
}

# ---------- The trail ----------
resource "aws_cloudtrail" "security" {
  #checkov:skip=CKV_AWS_35:SSE-S3 encrypts logs at rest; a KMS CMK is deferred (cost + key-policy complexity), noted in README.
  #checkov:skip=CKV_AWS_252:CloudTrail SNS only announces log-file delivery; real-time detection runs through EventBridge.
  #checkov:skip=CKV2_AWS_10:CloudWatch Logs integration exists for metric-filter alarms; EventBridge rules provide real-time detection instead.
  name                          = local.trail_name
  s3_bucket_name                = aws_s3_bucket.trail_logs.id
  is_multi_region_trail         = true
  include_global_service_events = true
  enable_log_file_validation    = false

  event_selector {
    read_write_type           = "All"
    include_management_events = true
  }

  depends_on = [aws_s3_bucket_policy.trail_logs]
}
