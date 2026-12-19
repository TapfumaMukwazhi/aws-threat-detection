"""Responder Lambda: triggered by EventBridge when a risky API call happens."""
import os

import boto3

from responder.detections import find_open_admin_ports
from responder.remediation import close_open_admin_ports
from responder.s3_public import find_external_account_grants, find_public_bucket_change, relock_bucket
from responder.cloudtrail_tamper import TAMPER_EVENTS, find_cloudtrail_tampering, restart_logging
from responder.root_login import find_root_login
from responder.incident_report import make_subject, summarize_incident
from responder.mitre import mitre_for

AUTO_REMEDIATE = os.environ.get("AUTO_REMEDIATE", "true").lower() == "true"
USE_AI = os.environ.get("USE_AI", "false").lower() == "true"
S3_EVENTS = {"DeleteBucketPublicAccessBlock", "PutBucketPublicAccessBlock", "PutBucketPolicy"}


def describe_actor(detail):
    identity = detail.get("userIdentity", {})
    return identity.get("arn") or identity.get("type", "unknown")


def handle_sg_ingress(detail, clients):
    group_id = (detail.get("requestParameters") or {}).get("groupId", "unknown")
    findings = find_open_admin_ports(detail)
    alerts = [
        f"[HIGH] {f['service']} (port {f['port']}) opened to {', '.join(f['cidrs'])} "
        f"on security group {group_id}"
        for f in findings
    ]
    actions = []
    if findings:
        if AUTO_REMEDIATE:
            actions = close_open_admin_ports(clients["ec2"], group_id, findings)
        else:
            actions = ["Auto-remediation is OFF (alert only)."]
    return alerts, actions


def handle_s3_public(detail, clients):
    bucket, reason = find_public_bucket_change(detail)
    if not reason:
        external = find_external_account_grants(detail)
        if external:
            # Block Public Access does NOT stop grants to specific outside accounts, and deleting
            # the policy could break legitimate sharing - so this one escalates to a human.
            return (
                [f"[HIGH] S3 bucket {bucket} policy grants access to OUTSIDE AWS account(s): {', '.join(external)} "
                 "(possible data-exfiltration backdoor)"],
                ["MANUAL ACTION REQUIRED: verify this account is a trusted partner. If not, remove the "
                 "statement from the bucket policy and investigate who added it."],
            )
        return [], []
    alerts = [f"[HIGH] S3 bucket {bucket} exposed: {reason}"]
    if AUTO_REMEDIATE:
        actions = [relock_bucket(clients["s3"], bucket)]
    else:
        actions = ["Auto-remediation is OFF (alert only)."]
    return alerts, actions


def handle_cloudtrail_tamper(detail, clients):
    result = find_cloudtrail_tampering(detail)
    if not result:
        return [], []
    trail, severity, reason, can_restart = result
    alerts = [f"[{severity}] {reason} (trail: {trail})"]
    if can_restart and AUTO_REMEDIATE:
        actions = [restart_logging(clients["cloudtrail"], trail)]
    elif can_restart:
        actions = ["Auto-remediation is OFF (alert only)."]
    else:
        actions = ["MANUAL ACTION REQUIRED: this change cannot be safely auto-reversed. Investigate immediately."]
    return alerts, actions


def handle_console_login(detail, clients):
    result = find_root_login(detail)
    if not result:
        return [], []
    severity, reason = result
    alerts = [f"[{severity}] {reason}"]
    actions = ["ALERT ONLY: a sign-in cannot be undone. If this wasn't you, change the root password, "
               "check MFA devices, and review CloudTrail for what happened next."]
    return alerts, actions


def lambda_handler(event, context, clients=None):
    detail = event.get("detail", {})
    event_name = detail.get("eventName")
    print(f"Received {event_name} from {describe_actor(detail)}")
    clients = clients or {
        "ec2": boto3.client("ec2"),
        "s3": boto3.client("s3"),
        "cloudtrail": boto3.client("cloudtrail"),
    }

    alerts, actions = [], []
    if event_name == "AuthorizeSecurityGroupIngress":
        alerts, actions = handle_sg_ingress(detail, clients)
    elif event_name in S3_EVENTS:
        alerts, actions = handle_s3_public(detail, clients)
    elif event_name in TAMPER_EVENTS:
        alerts, actions = handle_cloudtrail_tamper(detail, clients)
    elif event_name == "ConsoleLogin":
        alerts, actions = handle_console_login(detail, clients)

    if not alerts:
        print("No threat detected.")
        return {"alerts": [], "actions": []}

    mitre = mitre_for(event_name, alerts)
    message = "\n".join([
        "THREAT DETECTED",
        *alerts,
        f"MITRE ATT&CK: {mitre}",
        "",
        "RESPONSE",
        *actions,
        "",
        f"Who:    {describe_actor(detail)}",
        f"From:   {detail.get('sourceIPAddress', 'unknown')}",
        f"When:   {detail.get('eventTime', 'unknown')}",
        f"Region: {detail.get('awsRegion', 'unknown')}",
        f"Event:  {event_name}",
    ])
    if USE_AI:
        bedrock = clients.get("bedrock") or boto3.client("bedrock-runtime")
        summary = summarize_incident(bedrock, alerts, actions, detail, mitre)
        message += "\n\nAI INCIDENT SUMMARY (review before acting):\n" + summary

    print(message)

    topic_arn = os.environ.get("TOPIC_ARN")
    if topic_arn:
        remediated = any(a.startswith("REMEDIATED") for a in actions)
        prefix = "THREAT CONTAINED" if remediated else "THREAT"
        boto3.client("sns").publish(
            TopicArn=topic_arn,
            Subject=make_subject(prefix, alerts[0]),
            Message=message,
        )
    return {"alerts": alerts, "actions": actions}
