# =============================================================================
# Keyless CI/CD: GitHub Actions -> AWS via OIDC.
#
# These roles live in the BOOTSTRAP stack, which only a human applies locally.
# If they lived in the main stack, the pipeline could edit its own permissions.
# =============================================================================

locals {
  account_id = data.aws_caller_identity.current.account_id
  region     = "us-east-2"
  # GitHub's OIDC `sub` claim pins IMMUTABLE IDs (owner@id/repo@id), not just names.
  # If this repo were deleted and someone re-created the same name (repojacking),
  # their tokens would carry a different repo ID and be rejected.
  # Found via CloudTrail: the AssumeRoleWithWebIdentity principalId showed the real claim.
  github_sub_prefix = "repo:TapfumaMukwazhi@188412402/aws-threat-detection@1503543818"

  # The only IAM roles the pipeline may manage, and the ceiling they must always keep.
  managed_roles = [
    "arn:aws:iam::${local.account_id}:role/threat-responder-role",
    "arn:aws:iam::${local.account_id}:role/eventbridge-forwarder-role",
  ]
  boundary_arn = "arn:aws:iam::${local.account_id}:policy/threat-detection-boundary"

  trail_bucket_arn = "arn:aws:s3:::cloudtrail-logs-${local.account_id}"
  model_id         = "us.amazon.nova-micro-v1:0"
}

# ---------- Identity provider: lets AWS verify tokens issued by GitHub ----------
resource "aws_iam_openid_connect_provider" "github" {
  url            = "https://token.actions.githubusercontent.com"
  client_id_list = ["sts.amazonaws.com"]
}

# ---------- Permissions boundary: the MOST the project's roles can ever do ----------
# Even if the pipeline is compromised and writes an admin policy onto the Lambda's role,
# the effective permissions are the INTERSECTION of that policy and this boundary.
data "aws_iam_policy_document" "boundary" {
  statement {
    sid       = "LambdaLogs"
    actions   = ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["arn:aws:logs:${local.region}:${local.account_id}:log-group:/aws/lambda/threat-responder*"]
  }
  statement {
    sid       = "PublishAlerts"
    actions   = ["sns:Publish"]
    resources = ["arn:aws:sns:${local.region}:${local.account_id}:threat-alerts"]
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
    sid     = "AiIncidentSummaries"
    actions = ["bedrock:InvokeModel"]
    resources = [
      "arn:aws:bedrock:${local.region}:${local.account_id}:inference-profile/${local.model_id}",
      "arn:aws:bedrock:*::foundation-model/${trimprefix(local.model_id, "us.")}",
    ]
  }
  statement {
    sid       = "SendFailedEventsToDlq"
    actions   = ["sqs:SendMessage"]
    resources = ["arn:aws:sqs:${local.region}:${local.account_id}:threat-responder-dlq"]
  }
  statement {
    sid       = "ForwardRootSignIns"
    actions   = ["events:PutEvents"]
    resources = ["arn:aws:events:${local.region}:${local.account_id}:event-bus/default"]
  }
}

resource "aws_iam_policy" "boundary" {
  name        = "threat-detection-boundary"
  description = "Permissions boundary: maximum permissions for roles managed by the CI pipeline"
  policy      = data.aws_iam_policy_document.boundary.json
}

# ---------- Guardrails shared by BOTH CI roles ----------
data "aws_iam_policy_document" "ci_guardrails" {
  # Audit logs are evidence: CI can't read them, delete them, or shorten their retention.
  statement {
    sid       = "DenyAuditLogAccess"
    effect    = "Deny"
    actions   = ["s3:GetObject", "s3:DeleteObject", "s3:DeleteObjectVersion"]
    resources = ["${local.trail_bucket_arn}/*"]
  }
  statement {
    sid    = "DenyAuditLogDestruction"
    effect = "Deny"
    actions = [
      "s3:DeleteBucket",
      "s3:DeleteBucketPolicy",
      "s3:PutLifecycleConfiguration", # log retention changes are human-only
    ]
    resources = [local.trail_bucket_arn]
  }
  # A compromised pipeline must not be able to blind the account.
  statement {
    sid       = "DenyLogTampering"
    effect    = "Deny"
    actions   = ["cloudtrail:StopLogging", "cloudtrail:DeleteTrail"]
    resources = ["*"]
  }
  # No self-escalation: CI can't touch its own roles, the boundary, or the identity provider.
  statement {
    sid     = "DenySelfEscalation"
    effect  = "Deny"
    actions = ["iam:*"]
    resources = [
      "arn:aws:iam::${local.account_id}:role/gha-terraform-*",
      local.boundary_arn,
      aws_iam_openid_connect_provider.github.arn,
    ]
  }
  statement {
    sid       = "DenyBoundaryRemoval"
    effect    = "Deny"
    actions   = ["iam:DeleteRolePermissionsBoundary"]
    resources = ["*"]
  }
  statement {
    sid       = "DenyStateBucketDeletion"
    effect    = "Deny"
    actions   = ["s3:DeleteBucket"]
    resources = [aws_s3_bucket.state.arn]
  }
}

# =============================================================================
# PLAN role: pull requests. Read-only. Runs `terraform plan -lock=false`, so it
# never even writes a lock file.
# =============================================================================
data "aws_iam_policy_document" "plan_trust" {
  statement {
    actions = ["sts:AssumeRoleWithWebIdentity"]
    principals {
      type        = "Federated"
      identifiers = [aws_iam_openid_connect_provider.github.arn]
    }
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:aud"
      values   = ["sts.amazonaws.com"]
    }
    # ONLY pull-request runs in THIS repository. No wildcards.
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:sub"
      values   = ["${local.github_sub_prefix}:pull_request"]
    }
  }
}

resource "aws_iam_role" "plan" {
  name                 = "gha-terraform-plan"
  description          = "GitHub Actions: terraform plan on pull requests (read-only)"
  assume_role_policy   = data.aws_iam_policy_document.plan_trust.json
  max_session_duration = 3600
}

resource "aws_iam_role_policy_attachment" "plan_readonly" {
  role       = aws_iam_role.plan.name
  policy_arn = "arn:aws:iam::aws:policy/ReadOnlyAccess"
}

resource "aws_iam_role_policy" "plan_guardrails" {
  name   = "ci-guardrails"
  role   = aws_iam_role.plan.id
  policy = data.aws_iam_policy_document.ci_guardrails.json
}

# =============================================================================
# APPLY role: only the `production` GitHub Environment (main branch + manual
# approval). Writes are scoped to this project's named resources.
# =============================================================================
data "aws_iam_policy_document" "apply_trust" {
  statement {
    actions = ["sts:AssumeRoleWithWebIdentity"]
    principals {
      type        = "Federated"
      identifiers = [aws_iam_openid_connect_provider.github.arn]
    }
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:aud"
      values   = ["sts.amazonaws.com"]
    }
    # The environment is protected in GitHub: main branch only + required reviewer.
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:sub"
      values   = ["${local.github_sub_prefix}:environment:production"]
    }
  }
}

resource "aws_iam_role" "apply" {
  name                 = "gha-terraform-apply"
  description          = "GitHub Actions: terraform apply from the protected production environment"
  assume_role_policy   = data.aws_iam_policy_document.apply_trust.json
  max_session_duration = 3600
}

# Reads (Describe/Get/List) so Terraform can refresh state without AccessDenied whack-a-mole.
resource "aws_iam_role_policy_attachment" "apply_readonly" {
  role       = aws_iam_role.apply.name
  policy_arn = "arn:aws:iam::aws:policy/ReadOnlyAccess"
}

resource "aws_iam_role_policy" "apply_guardrails" {
  name   = "ci-guardrails"
  role   = aws_iam_role.apply.id
  policy = data.aws_iam_policy_document.ci_guardrails.json
}

data "aws_iam_policy_document" "apply_scoped" {
  # IAM changes to the project's two roles are allowed ONLY while the role keeps the boundary.
  statement {
    sid = "ManageProjectRolesWithinBoundary"
    actions = [
      "iam:CreateRole",
      "iam:PutRolePolicy",
      "iam:DeleteRolePolicy",
      "iam:AttachRolePolicy",
      "iam:DetachRolePolicy",
      "iam:PutRolePermissionsBoundary",
    ]
    resources = local.managed_roles
    condition {
      test     = "StringEquals"
      variable = "iam:PermissionsBoundary"
      values   = [local.boundary_arn]
    }
  }
  statement {
    sid = "ManageProjectRolesMetadata"
    actions = [
      "iam:GetRole",
      "iam:GetRolePolicy",
      "iam:ListRolePolicies",
      "iam:ListAttachedRolePolicies",
      "iam:ListInstanceProfilesForRole",
      "iam:UpdateRole",
      "iam:UpdateAssumeRolePolicy",
      "iam:TagRole",
      "iam:UntagRole",
      "iam:DeleteRole",
    ]
    resources = local.managed_roles
  }
  statement {
    sid       = "PassResponderRoleToLambdaOnly"
    actions   = ["iam:PassRole"]
    resources = [local.managed_roles[0]]
    condition {
      test     = "StringEquals"
      variable = "iam:PassedToService"
      values   = ["lambda.amazonaws.com"]
    }
  }
  statement {
    sid       = "PassForwarderRoleToEventBridgeOnly"
    actions   = ["iam:PassRole"]
    resources = [local.managed_roles[1]]
    condition {
      test     = "StringEquals"
      variable = "iam:PassedToService"
      values   = ["events.amazonaws.com"]
    }
  }
  statement {
    sid     = "ResponderFunction"
    actions = ["lambda:*"]
    resources = [
      "arn:aws:lambda:${local.region}:${local.account_id}:function:threat-responder",
      "arn:aws:lambda:${local.region}:${local.account_id}:function:threat-responder:*",
    ]
  }
  statement {
    sid       = "AlertTopic"
    actions   = ["sns:*"]
    resources = ["arn:aws:sns:${local.region}:${local.account_id}:threat-alerts"]
  }
  statement {
    sid       = "DeadLetterQueue"
    actions   = ["sqs:*"]
    resources = ["arn:aws:sqs:${local.region}:${local.account_id}:threat-responder-dlq"]
  }
  statement {
    sid     = "ResponderLogGroup"
    actions = ["logs:*"]
    resources = [
      "arn:aws:logs:${local.region}:${local.account_id}:log-group:/aws/lambda/threat-responder",
      "arn:aws:logs:${local.region}:${local.account_id}:log-group:/aws/lambda/threat-responder:*",
    ]
  }
  statement {
    sid       = "DlqAlarm"
    actions   = ["cloudwatch:PutMetricAlarm", "cloudwatch:DeleteAlarms", "cloudwatch:TagResource", "cloudwatch:UntagResource"]
    resources = ["arn:aws:cloudwatch:${local.region}:${local.account_id}:alarm:threat-responder-failed-events"]
  }
  statement {
    sid     = "DetectionRules"
    actions = ["events:*"]
    resources = [
      "arn:aws:events:${local.region}:${local.account_id}:rule/detect-*",
      "arn:aws:events:us-east-1:${local.account_id}:rule/forward-root-login",
    ]
  }
  # StopLogging / DeleteTrail are explicitly DENIED by the guardrails policy.
  statement {
    sid       = "SecurityTrail"
    actions   = ["cloudtrail:*"]
    resources = ["arn:aws:cloudtrail:${local.region}:${local.account_id}:trail/security-trail"]
  }
  statement {
    sid = "TrailBucketConfig"
    actions = [
      "s3:PutBucketPolicy",
      "s3:PutBucketTagging",
      "s3:PutEncryptionConfiguration",
      "s3:PutBucketPublicAccessBlock",
      "s3:PutBucketOwnershipControls",
      "s3:PutBucketVersioning",
    ]
    resources = [local.trail_bucket_arn]
  }
  statement {
    sid       = "StateReadWrite"
    actions   = ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"]
    resources = ["${aws_s3_bucket.state.arn}/threat-detection/*"]
  }
  statement {
    sid       = "StateList"
    actions   = ["s3:ListBucket"]
    resources = [aws_s3_bucket.state.arn]
  }
}

resource "aws_iam_role_policy" "apply_scoped" {
  name   = "terraform-apply-scoped"
  role   = aws_iam_role.apply.id
  policy = data.aws_iam_policy_document.apply_scoped.json
}

output "plan_role_arn" {
  value = aws_iam_role.plan.arn
}

output "apply_role_arn" {
  value = aws_iam_role.apply.arn
}
