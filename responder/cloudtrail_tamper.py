"""Detect attackers blinding the 'security camera' (CloudTrail) and turn it back on."""

TAMPER_EVENTS = {"StopLogging", "DeleteTrail", "UpdateTrail"}


def _is_false(value):
    return value is False or str(value).lower() == "false"


def find_cloudtrail_tampering(detail):
    """Return (trail_name, severity, reason, can_restart) or None if the change is harmless."""
    event_name = detail.get("eventName")
    params = detail.get("requestParameters") or {}
    trail = params.get("name", "unknown")

    if event_name == "StopLogging":
        return trail, "CRITICAL", "CloudTrail logging was STOPPED (attackers do this to hide their activity)", True

    if event_name == "DeleteTrail":
        return trail, "CRITICAL", "CloudTrail trail was DELETED - activity is no longer being recorded", False

    if event_name == "UpdateTrail":
        weakened = []
        if "isMultiRegionTrail" in params and _is_false(params["isMultiRegionTrail"]):
            weakened.append("multi-region logging turned OFF (other regions now unwatched)")
        if "enableLogFileValidation" in params and _is_false(params["enableLogFileValidation"]):
            weakened.append("log file validation turned OFF (log tampering can go undetected)")
        if weakened:
            return trail, "HIGH", "CloudTrail weakened: " + "; ".join(weakened), False

    return None


def restart_logging(cloudtrail, trail):
    try:
        cloudtrail.start_logging(Name=trail)
        return f"REMEDIATED: restarted logging on trail {trail}"
    except Exception as error:
        return f"REMEDIATION FAILED on trail {trail}: {error}"
