"""MITRE ATT&CK mapping, decided by CODE (deterministic), never by the AI."""

TECHNIQUES = {
    "firewall": "T1562.007 - Defense Evasion: Impair Defenses (Disable or Modify Cloud Firewall)",
    "public_bucket": "T1530 - Collection: Data from Cloud Storage (bucket exposed to the internet)",
    "cross_account": "T1537 - Exfiltration: Transfer Data to Cloud Account",
    "cloud_logs": "T1562.008 - Defense Evasion: Impair Defenses (Disable or Modify Cloud Logs)",
    "root_login": "T1078.004 - Valid Accounts: Cloud Accounts (root account used)",
}

S3_EVENTS = {"DeleteBucketPublicAccessBlock", "PutBucketPublicAccessBlock", "PutBucketPolicy"}
TRAIL_EVENTS = {"StopLogging", "DeleteTrail", "UpdateTrail"}


def mitre_for(event_name, alerts):
    """Pick the technique from what the detection engine actually found."""
    if event_name == "AuthorizeSecurityGroupIngress":
        return TECHNIQUES["firewall"]
    if event_name in S3_EVENTS:
        if any("OUTSIDE AWS account" in a for a in alerts):
            return TECHNIQUES["cross_account"]
        return TECHNIQUES["public_bucket"]
    if event_name in TRAIL_EVENTS:
        return TECHNIQUES["cloud_logs"]
    if event_name == "ConsoleLogin":
        return TECHNIQUES["root_login"]
    return "Unmapped"
