"""Detect sign-ins to the root account - it should almost never be used."""


def find_root_login(detail):
    """Return (severity, reason) for a root console sign-in, or None."""
    if detail.get("eventName") != "ConsoleLogin":
        return None
    if (detail.get("userIdentity") or {}).get("type") != "Root":
        return None

    outcome = (detail.get("responseElements") or {}).get("ConsoleLogin", "unknown")
    mfa_used = (detail.get("additionalEventData") or {}).get("MFAUsed", "unknown")

    if outcome == "Failure":
        return "HIGH", "FAILED sign-in attempt on the ROOT account (possible password guessing)"
    if mfa_used != "Yes":
        return "CRITICAL", f"ROOT account signed in WITHOUT MFA (MFAUsed: {mfa_used})"
    return "HIGH", "ROOT account signed in (with MFA) - root should almost never be used"
