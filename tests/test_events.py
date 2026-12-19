"""Regression tests: every saved event must produce exactly the expected verdict.

Run:  python3 -m pytest -q
No AWS account or credentials needed - AWS clients are replaced with fakes.
"""
import json
import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
os.environ.pop("TOPIC_ARN", None)   # never publish to SNS from tests
os.environ["USE_AI"] = "false"      # never call Bedrock from tests

from lambda_function import lambda_handler  # noqa: E402

EVENTS = ROOT / "tests" / "events"


class FakeClient:
    """Records every AWS call instead of making it."""
    def __init__(self):
        self.calls = []

    def __getattr__(self, name):
        def record(**kwargs):
            self.calls.append((name, kwargs))
        return record


# event file -> (expected severity or None for "no alert", expected response prefix)
EXPECTED = {
    # Security groups
    "sg_open_ssh":                  ("HIGH", "REMEDIATED"),
    "sg_open_all_traffic":          ("HIGH", "REMEDIATED"),
    "sg_open_ssh_legacy_format":    ("HIGH", "REMEDIATED"),   # bypass found by Stratus Red Team
    "sg_safe_https":                (None, None),
    "sg_terraform_https":           (None, None),
    # S3
    "s3_delete_bpa":                ("HIGH", "REMEDIATED"),
    "s3_bpa_disabled":              ("HIGH", "REMEDIATED"),
    "s3_public_policy":             ("HIGH", "REMEDIATED"),
    "s3_backdoor_external_account": ("HIGH", "MANUAL"),       # gap found by Stratus Red Team
    "s3_bpa_relocked":              (None, None),             # our own fix must not loop
    "s3_cloudtrail_service_policy": (None, None),
    "s3_same_account_policy":       (None, None),
    # CloudTrail
    "ct_stop_logging":              ("CRITICAL", "REMEDIATED"),
    "ct_delete_trail":              ("CRITICAL", "MANUAL"),
    "ct_update_weakened":           ("HIGH", "MANUAL"),
    "ct_update_harmless":           (None, None),
    # Console sign-in
    "root_login_no_mfa":            ("CRITICAL", "ALERT ONLY"),
    "root_signin_full_event":       ("CRITICAL", "ALERT ONLY"),
    "root_login_mfa":               ("HIGH", "ALERT ONLY"),
    "root_login_failed":            ("HIGH", "ALERT ONLY"),
    "iam_user_login":               (None, None),
}


def run(name):
    clients = {"ec2": FakeClient(), "s3": FakeClient(), "cloudtrail": FakeClient()}
    with open(EVENTS / f"{name}.json") as fh:
        result = lambda_handler(json.load(fh), None, clients=clients)
    return result, clients


def test_every_event_file_has_an_expectation():
    files = {p.stem for p in EVENTS.glob("*.json")}
    assert files == set(EXPECTED), f"untested: {files - set(EXPECTED)}, missing: {set(EXPECTED) - files}"


@pytest.mark.parametrize("name", sorted(EXPECTED))
def test_verdict(name):
    severity, response = EXPECTED[name]
    result, clients = run(name)
    if severity is None:
        assert result["alerts"] == [], f"false positive: {result['alerts']}"
        assert all(not c.calls for c in clients.values()), "benign event must not trigger remediation"
    else:
        assert result["alerts"], "threat was missed"
        assert result["alerts"][0].startswith(f"[{severity}]")
        assert result["actions"][0].startswith(response)


@pytest.mark.parametrize("name", [n for n, (_, r) in EXPECTED.items() if r and r != "REMEDIATED"])
def test_manual_and_alert_only_never_touch_aws(name):
    """Escalate-to-human cases must not change anything automatically."""
    _, clients = run(name)
    assert all(not c.calls for c in clients.values())
