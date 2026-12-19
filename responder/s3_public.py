"""Detect and fix S3 buckets being opened to the public."""
import os

SAFE_CONFIG = {
    "BlockPublicAcls": True,
    "IgnorePublicAcls": True,
    "BlockPublicPolicy": True,
    "RestrictPublicBuckets": True,
}


def _is_true(value):
    """CloudTrail may record settings as booleans or as strings."""
    return value is True or str(value).lower() == "true"


def _allowed_public_buckets():
    """Buckets that are SUPPOSED to be public (e.g. a website), from an env var."""
    raw = os.environ.get("ALLOWED_PUBLIC_BUCKETS", "")
    return {b.strip() for b in raw.split(",") if b.strip()}


def _policy_is_public(policy):
    statements = policy.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]
    for stmt in statements:
        principal = stmt.get("Principal")
        everyone = principal == "*" or (isinstance(principal, dict) and principal.get("AWS") in ("*", ["*"]))
        if stmt.get("Effect") == "Allow" and everyone and not stmt.get("Condition"):
            return True
    return False


def find_public_bucket_change(detail):
    """Return (bucket, reason) if this event weakens a bucket's public protection, else (bucket, None)."""
    event_name = detail.get("eventName")
    params = detail.get("requestParameters") or {}
    bucket = params.get("bucketName", "unknown")

    if bucket in _allowed_public_buckets():
        return bucket, None

    if event_name == "DeleteBucketPublicAccessBlock":
        return bucket, "Block Public Access was REMOVED from the bucket"

    if event_name == "PutBucketPublicAccessBlock":
        config = params.get("PublicAccessBlockConfiguration") or {}
        disabled = [k for k in SAFE_CONFIG if k in config and not _is_true(config[k])]
        if disabled:
            return bucket, f"Block Public Access settings turned OFF: {', '.join(disabled)}"

    if event_name == "PutBucketPolicy":
        policy = params.get("bucketPolicy") or {}
        if isinstance(policy, dict) and _policy_is_public(policy):
            return bucket, 'Bucket policy grants access to everyone (Principal "*")'

    return bucket, None


def relock_bucket(s3, bucket):
    """Turn all four Block Public Access settings back on (non-destructive: deletes nothing)."""
    try:
        s3.put_public_access_block(Bucket=bucket, PublicAccessBlockConfiguration=SAFE_CONFIG)
        return f"REMEDIATED: re-enabled all Block Public Access settings on {bucket}"
    except Exception as error:
        return f"REMEDIATION FAILED on {bucket}: {error}"


def _trusted_accounts():
    """Outside accounts that are ALLOWED to access our buckets (e.g. a partner), from an env var."""
    raw = os.environ.get("TRUSTED_ACCOUNTS", "")
    return {a.strip() for a in raw.split(",") if a.strip()}


def _account_of(principal):
    """'arn:aws:iam::123456789012:root' or '123456789012' -> '123456789012' (else None)."""
    principal = str(principal)
    if principal.isdigit() and len(principal) == 12:
        return principal
    parts = principal.split(":")
    if len(parts) >= 5 and parts[0] == "arn" and parts[4].isdigit():
        return parts[4]
    return None


def find_external_account_grants(detail):
    """Return outside AWS account IDs that a new bucket policy grants access to."""
    if detail.get("eventName") != "PutBucketPolicy":
        return []
    own_account = detail.get("recipientAccountId") or (detail.get("userIdentity") or {}).get("accountId")
    policy = (detail.get("requestParameters") or {}).get("bucketPolicy") or {}
    if not isinstance(policy, dict):
        return []
    statements = policy.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]

    external = set()
    for stmt in statements:
        if stmt.get("Effect") != "Allow":
            continue
        principal = stmt.get("Principal")
        if not isinstance(principal, dict):
            continue  # "*" is handled by the public-policy check
        aws_principals = principal.get("AWS", [])
        if not isinstance(aws_principals, list):
            aws_principals = [aws_principals]
        for p in aws_principals:
            account = _account_of(p)
            if account and account != own_account and account not in _trusted_accounts():
                external.add(account)
    return sorted(external)
