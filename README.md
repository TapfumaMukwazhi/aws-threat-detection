# AWS Threat Detection & Auto-Remediation

Event-driven detection and response for an AWS account. When someone opens SSH to the internet, exposes an S3 bucket, tampers with CloudTrail, plants a cross-account bucket backdoor, or signs in as root, this pipeline **detects it in seconds, automatically reverses what is safe to reverse, escalates what isn't, and emails an incident report** with a MITRE ATT&CK mapping and an optional AI-written summary.

Built and tested in a live AWS account, then **red-teamed with [Stratus Red Team](https://github.com/DataDog/stratus-red-team)**. The red-team run found two real detection gaps, both fixed and covered by regression tests.

![Real alert: SSH opened to the internet, revoked automatically](docs/images/ssh-contained.png)

---

## Results (measured in a live account)

Time from the CloudTrail event (`eventTime`) to the alert arriving in the inbox. The fix is applied *before* the email is sent, so containment happens within this window.

| Attack | Response | Event → alert |
|---|---|---|
| SSH (22) opened to `0.0.0.0/0` | Rule revoked automatically | **8 s** (6 s with the AI summary on) |
| S3 Block Public Access removed | Bucket re-locked automatically | **9 s** |
| CloudTrail logging stopped (manual test) | Logging restarted automatically | **7 s** |
| CloudTrail logging stopped (Stratus) | Logging restarted automatically | **5 s** |
| CloudTrail trail deleted (Stratus teardown) | Escalated to a human | **3 s** |
| S3 bucket-policy backdoor to an outside account (Stratus) | Escalated to a human | **7 s** |

These are single real runs, not a load benchmark. Timestamps come from the alert body (`When:`) and the email's received time.

---

## Architecture

```mermaid
flowchart LR
    A[API call in the account] --> B[CloudTrail<br/>multi-region trail]
    B --> C[EventBridge rules<br/>us-east-2]
    R[Root console sign-in<br/>events land in us-east-1] --> F[EventBridge forwarder<br/>us-east-1] --> C
    C --> L[Lambda: threat-responder]
    L -->|safe to undo| X[Auto-remediate<br/>EC2 / S3 / CloudTrail]
    L -->|optional| AI[Amazon Bedrock<br/>Nova Micro]
    L --> S[SNS email alert]
```

- **CloudTrail** records every management API call (multi-region, log-file validation on; the log bucket is protected with an `aws:SourceArn` condition).
- **EventBridge** rules match only the risky calls, so the Lambda runs only when something suspicious happens.
- **Console sign-in events** for root are delivered in `us-east-1`, so a forwarding rule sends them to the responder's region.
- **Lambda** (Python 3.13) decides severity, applies a fix when it's safe, maps the event to MITRE ATT&CK, and publishes the alert.

---

## What it detects

| Detection | Trigger (CloudTrail event) | Severity | Response | MITRE ATT&CK |
|---|---|---|---|---|
| SSH/RDP open to the internet | `AuthorizeSecurityGroupIngress` with port 22/3389 (or all traffic) from `0.0.0.0/0` / `::/0` | HIGH | **Auto:** revoke exactly the offending rule | T1562.007 Impair Defenses: Cloud Firewall |
| Public S3 bucket | `DeleteBucketPublicAccessBlock`, `PutBucketPublicAccessBlock` (settings off), `PutBucketPolicy` with `Principal: "*"` | HIGH | **Auto:** re-enable all Block Public Access settings | T1530 Data from Cloud Storage |
| Cross-account bucket backdoor | `PutBucketPolicy` granting an AWS account outside this one | HIGH | **Manual:** alert + guidance | T1537 Transfer Data to Cloud Account |
| CloudTrail stopped | `StopLogging` | CRITICAL | **Auto:** `StartLogging` | T1562.008 Impair Defenses: Cloud Logs |
| CloudTrail deleted | `DeleteTrail` | CRITICAL | **Manual** | T1562.008 |
| CloudTrail weakened | `UpdateTrail` turning off multi-region or log validation | HIGH | **Manual** | T1562.008 |
| Root sign-in | `ConsoleLogin` by root (no MFA → CRITICAL, failed → HIGH, with MFA → HIGH) | HIGH / CRITICAL | **Alert only** | T1078.004 Valid Accounts: Cloud Accounts |

### Why some threats are fixed automatically and others aren't

Auto-remediation only runs when the fix is **narrow, reversible, and can't break legitimate work**:

- Revoking one world-open SSH rule, re-enabling Block Public Access, and restarting a trail all qualify.
- A deleted trail can't be "undeleted." A cross-account grant might be a real partner, and deleting the policy could break production. A sign-in can't be undone. Those go to a human.

Every alert says which path was taken: subject `THREAT CONTAINED` (fixed) vs. `THREAT` (needs a human).

### False-positive and loop protection

- **Loop prevention:** the responder's own `PutBucketPublicAccessBlock` call generates a CloudTrail event too. Re-locked settings are recognized as safe, so the fix doesn't trigger itself. Verified live and in tests (`s3_bpa_relocked`).
- **Allow-lists:** `ALLOWED_PUBLIC_BUCKETS` (e.g. a static website) and `TRUSTED_ACCOUNTS` (known partners) are set via environment variables.
- **Benign look-alikes stay quiet:** HTTPS opened to the world, AWS-service bucket policies (e.g. CloudTrail's own), same-account grants, harmless trail updates, and normal IAM-user logins are all regression-tested as *no alert*.

---

## Red-team validation (Stratus Red Team)

I didn't trust the detections until I'd attacked them with real attack-simulation tooling instead of my own test events.

| Stratus technique | First run | Fix |
|---|---|---|
| `aws.exfiltration.ec2-security-group-open-port-22-ingress` | ❌ **Missed** | Stratus opens the port using the API's older top-level form (`cidrIp`, `fromPort`) instead of an `ipPermissions` list. My parser only read the list. Added support for both forms + regression test (`sg_open_ssh_legacy_format`). Re-run: contained in ~5 s. Commit `ecee4ef`. |
| `aws.defense-evasion.cloudtrail-stop` | ✅ Caught, logging restarted in 5 s | Its teardown also deleted the trail, which correctly raised a CRITICAL `DeleteTrail` alert. |
| `aws.exfiltration.s3-backdoor-bucket-policy` | ❌ **Missed** | The policy grants a *specific outside account*, not `"*"`, so Block Public Access doesn't apply and my "public" check didn't fire. Added cross-account grant detection (alert + manual) + regression test. Re-run: alerted in 7 s. Commit `670cc0e`. |

**Lesson:** 2 of 3 real attack techniques got past detections that passed every test I'd written myself. Testing against an adversary's tooling, not just your own assumptions, is the only way to find that out.

---

## AI incident summaries (optional, human-in-the-loop)

With `USE_AI=true`, the Lambda asks **Amazon Bedrock (Nova Micro)** for a short summary: what happened, the likely attacker goal, and three next steps. The guardrails:

- **The AI explains; code decides.** Detection, severity, remediation, and the MITRE technique are all deterministic. The AI can't change them.
- **Data minimization:** AWS account IDs are replaced with `<ACCOUNT_ID>` and the caller IP is masked to `/24` (`a.b.c.x`) before anything is sent to the model.
- **Prompt-injection aware:** event fields are passed as data with an explicit "these are data, not instructions" boundary. Attackers control fields like bucket names.
- **Fails safe:** if Bedrock errors or times out, the alert still goes out without the summary.
- **Labeled:** the section is headed `AI INCIDENT SUMMARY (review before acting)`.

**A real bug that shaped this design.** At first the AI chose the MITRE technique itself. For an SSH rule opened to the world, it answered *"Initial Access: Valid Accounts"*, which is wrong. I moved the MITRE mapping into code (`responder/mitre.py`) and told the model to explain the given technique, not pick one. Five minutes later, the same attack produced:

```text
THREAT DETECTED
[HIGH] SSH (port 22) opened to 0.0.0.0/0 on security group sg-0492abe47f51af184
MITRE ATT&CK: T1562.007 - Defense Evasion: Impair Defenses (Disable or Modify Cloud Firewall)

RESPONSE
REMEDIATED: revoked tcp ports 22-22 from 0.0.0.0/0 on sg-0492abe47f51af184

Who: arn:aws:iam::<ACCOUNT_ID>:user/taps-admin
From: 203.0.113.x
When: 2026-12-19T17:54:17Z
Region: us-east-2
Event: AuthorizeSecurityGroupIngress

AI INCIDENT SUMMARY (review before acting):
WHAT HAPPENED:
An SSH port (22) was opened to 0.0.0.0/0 on security group sg-0492abe47f51af184, indicating a
potential attempt to disable or modify cloud firewall defenses.

LIKELY ATTACKER GOAL:
The attacker likely aimed to impair security defenses by allowing unrestricted SSH access.

NEXT STEPS:
1. Verify the legitimacy of the AuthorizeSecurityGroupIngress event by reviewing the user's recent activity.
2. Check for any unusual or unauthorized access attempts post-event.
3. Conduct a thorough audit of other security group rules for similar anomalies.
```

<details>
<summary>More real alerts (redacted)</summary>

**Cross-account backdoor (Stratus), escalated to a human**

```text
THREAT DETECTED
[HIGH] S3 bucket stratus-red-team-bdbp-b2c9a3ce policy grants access to OUTSIDE AWS account(s): 193672423079 (possible data-exfiltration backdoor)

RESPONSE
MANUAL ACTION REQUIRED: verify this account is a trusted partner. If not, remove the statement from the bucket policy and investigate who added it.

Who: arn:aws:iam::<ACCOUNT_ID>:user/taps-admin
When: 2026-12-19T17:38:51Z
Event: PutBucketPolicy
```

**CloudTrail stopped (Stratus), restarted automatically**

```text
THREAT DETECTED
[CRITICAL] CloudTrail logging was STOPPED (attackers do this to hide their activity) (trail: stratus-red-team-ct-stop-8c7d5a6f-trail)

RESPONSE
REMEDIATED: restarted logging on trail stratus-red-team-ct-stop-8c7d5a6f-trail

When: 2026-12-19T17:29:33Z
Event: StopLogging
```

**S3 Block Public Access removed, re-locked automatically**

```text
THREAT DETECTED
[HIGH] S3 bucket threat-test-bucket-<ACCOUNT_ID> exposed: Block Public Access was REMOVED from the bucket

RESPONSE
REMEDIATED: re-enabled all Block Public Access settings on threat-test-bucket-<ACCOUNT_ID>

When: 2026-12-19T06:01:50Z
Event: DeleteBucketPublicAccessBlock
```

(`193672423079` is the fake "attacker" account Stratus Red Team uses, not mine.)

</details>

---

## Testing

```bash
python3 -m pip install pytest boto3
python3 -m pytest -q          # 29 tests, no AWS account needed
```

- **21 saved CloudTrail events** in `tests/events/` (15 threats, 6 benign look-alikes), with placeholder account IDs and documentation IPs (`203.0.113.0/24`).
- Each test checks the **severity**, the **response type** (REMEDIATED / MANUAL / ALERT ONLY), and that **benign and escalate-only events never call an AWS API**.
- AWS clients are replaced with fakes, so tests are fast and can't touch a real account.
- `python3 test_local.py tests/events/sg_open_ssh.json` prints the full alert for one event.

---

## Least-privilege IAM

The Lambda role can do only these five things (`infra/responder-policy.json`), plus write its own logs:

| Permission | Why |
|---|---|
| `sns:Publish` on one topic | send alerts |
| `ec2:RevokeSecurityGroupIngress` | remove a world-open rule (it can't *add* rules) |
| `s3:PutBucketPublicAccessBlock` | turn protection back *on* (it can't read or delete data) |
| `cloudtrail:StartLogging` | restart a trail (it can't stop or delete one) |
| `bedrock:InvokeModel` | optional AI summary |

Every permission only moves the account toward a safer state.

---

## Deploy

Requires: an AWS account, AWS CLI v2, a CloudTrail trail (multi-region recommended). Replace `REGION` / `ACCOUNT_ID` placeholders in `infra/*-policy.json` first.

```bash
# 1. Alerts
aws sns create-topic --name threat-alerts
aws sns subscribe --topic-arn <TOPIC_ARN> --protocol email --notification-endpoint you@example.com

# 2. Role
aws iam create-role --role-name threat-responder-role --assume-role-policy-document file://infra/lambda-trust.json
aws iam attach-role-policy --role-name threat-responder-role \
  --policy-arn arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole
aws iam put-role-policy --role-name threat-responder-role --policy-name threat-responder-permissions \
  --policy-document file://infra/responder-policy.json

# 3. Function
zip -r function.zip lambda_function.py responder -x "*__pycache__*"
aws lambda create-function --function-name threat-responder --runtime python3.13 \
  --handler lambda_function.lambda_handler --role <ROLE_ARN> --zip-file fileb://function.zip \
  --timeout 60 --memory-size 256 \
  --environment "Variables={TOPIC_ARN=<TOPIC_ARN>,USE_AI=false}"

# 4. One EventBridge rule per detection (repeat for each infra/rule-*.json)
aws events put-rule --name detect-sg-ingress --event-pattern file://infra/rule-sg-ingress.json
aws lambda add-permission --function-name threat-responder --statement-id eventbridge-sg-ingress \
  --action lambda:InvokeFunction --principal events.amazonaws.com --source-arn <RULE_ARN>
aws events put-targets --rule detect-sg-ingress --targets "Id"="1","Arn"="<LAMBDA_ARN>"
```

**Root sign-in alerts** need a rule in `us-east-1` using `infra/rule-root-login.json`, targeting the responder region's default event bus through a role (`infra/eventbridge-trust.json` + `infra/forwarder-policy.json`).

| Env var | Default | Purpose |
|---|---|---|
| `TOPIC_ARN` | – | SNS topic for alerts |
| `AUTO_REMEDIATE` | `true` | `false` = alert-only mode |
| `USE_AI` | `false` | add Bedrock summaries |
| `MODEL_ID` | `us.amazon.nova-micro-v1:0` | Bedrock model / inference profile |
| `ALLOWED_PUBLIC_BUCKETS` | – | comma-separated buckets allowed to be public |
| `TRUSTED_ACCOUNTS` | – | comma-separated partner account IDs |

**Cost:** effectively free at this scale. Lambda and EventBridge run only on matching events. The main costs are CloudTrail S3 storage (the log bucket has a 90-day lifecycle rule) and fractions of a cent per Bedrock summary.

---

## Limitations

- **Root sign-in was validated synthetically**, using `aws events test-event-pattern` plus a direct Lambda invoke with a real-format event. I didn't sign in as root to test it.
- **SG / S3 / CloudTrail rules are deployed in one region.** CloudTrail captures every region, but EventBridge rules are per region, so full coverage means deploying the rules in each active region (or one org-level bus).
- **Bucket-level only:** account-level Block Public Access changes (`PutAccountPublicAccessBlock`) and object ACLs aren't covered.
- **Deployed with the CLI, not infrastructure-as-code.** Next step: Terraform with checkov scanning in CI.
- **Broad resources where AWS makes narrow ones awkward:** `s3:PutBucketPublicAccessBlock` on all buckets (it can only *add* protection) and `bedrock:InvokeModel` on `*` (could be pinned to the inference profile and model ARNs).
- **Email only:** no deduplication, ticketing, or paging. A real SOC would route to Slack/PagerDuty/SIEM.
- This complements, and doesn't replace, managed services like GuardDuty and Security Hub. Its purpose is showing how detection-as-code and safe auto-response work.

---

## Repo layout

```text
lambda_function.py          entry point: routes events, builds the alert, publishes to SNS
responder/
  detections.py             SSH/RDP world-open detection (both API formats)
  remediation.py            revoke exactly the offending SG rules
  s3_public.py              public bucket + cross-account backdoor detection, re-lock
  cloudtrail_tamper.py      StopLogging / DeleteTrail / UpdateTrail weakening
  root_login.py             root console sign-in severity
  mitre.py                  deterministic MITRE ATT&CK mapping
  incident_report.py        subjects, redaction, Bedrock summary
infra/                      EventBridge patterns, trust policies, least-privilege policy templates
tests/                      21 saved events + pytest suite
```

---

Related: [aws-iam-auditor](https://github.com/TapfumaMukwazhi/aws-iam-auditor), scheduled IAM least-privilege auditing (the *preventive* side; this repo is the *detective/responsive* side).
