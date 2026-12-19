"""Responder Lambda: triggered by EventBridge when a risky API call happens."""
import os

import boto3

from responder.detections import find_open_admin_ports


def describe_actor(detail):
    identity = detail.get("userIdentity", {})
    return identity.get("arn") or identity.get("type", "unknown")


def lambda_handler(event, context):
    detail = event.get("detail", {})
    event_name = detail.get("eventName")
    print(f"Received {event_name} from {describe_actor(detail)}")

    alerts = []
    if event_name == "AuthorizeSecurityGroupIngress":
        group_id = (detail.get("requestParameters") or {}).get("groupId", "unknown")
        for f in find_open_admin_ports(detail):
            alerts.append(
                f"[HIGH] {f['service']} (port {f['port']}) opened to {', '.join(f['cidrs'])} "
                f"on security group {group_id}"
            )

    if not alerts:
        print("No threat detected.")
        return {"alerts": []}

    message = "\n".join([
        "THREAT DETECTED",
        *alerts,
        "",
        f"Who:   {describe_actor(detail)}",
        f"From:  {detail.get('sourceIPAddress', 'unknown')}",
        f"When:  {detail.get('eventTime', 'unknown')}",
        f"Region: {detail.get('awsRegion', 'unknown')}",
        f"Event: {event_name}",
    ])
    print(message)

    topic_arn = os.environ.get("TOPIC_ARN")
    if topic_arn:
        boto3.client("sns").publish(
            TopicArn=topic_arn,
            Subject=f"THREAT: {alerts[0][:80]}",
            Message=message,
        )
    return {"alerts": alerts}
