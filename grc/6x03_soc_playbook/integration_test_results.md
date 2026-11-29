# Integration Test Results

Run 2026-11-29 (UTC) in `integration_run/`, a copy of the project with fresh `cases.db`, audit log and queue. The project database is untouched. Expected outcomes: `materials/integration/expected_outcomes.csv`. Evidence: `integration_evidence/`.

## Fix made during this run

`playbook_credential_exposure.py` printed no playbook verdict, so `ESCALATE` / `MANUAL_REVIEW` never appeared in its output. Task 4 requires the Task 3 format, which includes a `Verdict:` line. Added to `run()`:

```python
f"Verdict    : {'ESCALATE' if status == 'escalated' else 'MANUAL_REVIEW'}",
```

Severity, status and queue results were already correct before the fix. Tests 4 and 5 failed only on the verdict label before the fix; both pass now.

## Test 1: ALT-20260428-001, known malicious sender

Command: `python3 playbook_phishing_triage.py alerts/ALT-20260428-001.json` (exit 0)

```
[2026-11-29T14:36:14Z] PHISHING TRIAGE PLAYBOOK
Alert      : ALT-20260428-001
Rule       : phishing_email_suspicious_sender
IOCs       : 4 extracted, 2 enriched, 2 dedup skipped
  198.51.100.42          ipv4    BLOCK       score=95  (c2, cobalt_strike, beacon)
  meddefense-secure.net  domain  BLOCK       score=97  (typosquat, phishing, credential_harvest, impersonation)
  meddefense-secure.net  [dedup, skipped]
  198.51.100.42          [dedup, skipped]
Verdict    : ESCALATE
Case       : CASE-20261129-001  Severity: Critical  Status: escalated
Action     : case escalated; on-call notification not sent (no notifier configured)
```

Case (`get`): CASE-20261129-001, Critical, escalated. Note: "Playbook verdict: ESCALATE. Triggering IOCs: 198.51.100.42 (BLOCK/95), meddefense-secure.net (BLOCK/97)".

Expected ESCALATE / Critical / escalated. Actual ESCALATE / Critical / escalated. **PASS**

## Test 2: ALT-20260428-002, unknown external sender

Command: `python3 playbook_phishing_triage.py alerts/ALT-20260428-002.json` (exit 0)

```
[2026-11-29T14:36:14Z] PHISHING TRIAGE PLAYBOOK
Alert      : ALT-20260428-002
Rule       : phishing_email_suspicious_sender
IOCs       : 3 extracted, 2 enriched, 1 dedup skipped
  203.0.113.5            ipv4    INVESTIGATE score=30  (no feed match)
  external-health-news.com domain  INVESTIGATE score=30  (no feed match)
  external-health-news.com [dedup, skipped]
Verdict    : REVIEW
Case       : CASE-20261129-002  Severity: High  Status: open
Action     : case queued for manual review
```

Case (`get`): CASE-20261129-002, High, open. No notes (notes are written only for ESCALATE).

Expected REVIEW / High / open. Actual REVIEW / High / open. **PASS**

## Test 3: ALT-20260428-003, internal sender, private IP

Command: `python3 playbook_phishing_triage.py alerts/ALT-20260428-003.json` (exit 0)

```
[2026-11-29T14:36:14Z] PHISHING TRIAGE PLAYBOOK
Alert      : ALT-20260428-003
Rule       : phishing_email_suspicious_sender
IOCs       : 2 extracted, 2 enriched, 0 dedup skipped
  10.0.1.25              ipv4    ALLOW       score=0   (Private address range; internal network traffic)
  meddefense.internal    domain  ALLOW       score=0   (allowlisted)
Verdict    : CLOSE
Case       : CASE-20261129-003  Severity: Low  Status: closed
Action     : case closed automatically
```

Case (`get`): CASE-20261129-003, Low, closed, resolution `no_indicators_of_compromise`.

Expected CLOSE / Low / closed. Actual CLOSE / Low / closed. **PASS**

## Test 4: ALT-20260428-007, LSASS dump, known C2 IP, Domain Admin

Command: `python3 playbook_credential_exposure.py alerts/ALT-20260428-007.json` (exit 0)

```
[2026-11-29T14:36:14Z] CREDENTIAL EXPOSURE PLAYBOOK
Alert      : ALT-20260428-007
Host       : WST-WS-031
User       : svc_helpdesk  Privilege: Domain Admin
Source IP  : 198.51.100.42  Verdict: BLOCK  Score: 95
MITRE      : T1003.001 OS Credential Dumping: LSASS Memory
Verdict    : ESCALATE
Case       : CASE-20261129-004  Severity: Critical  Status: escalated
Action     : Host written to isolation_queue.json for analyst authorization
```

Case (`get`): CASE-20261129-004, Critical, escalated. Isolation queue: one entry for WST-WS-031, status `pending_authorization`.

Expected ESCALATE / Critical / escalated / queued. Actual (after fix) ESCALATE / Critical / escalated / queued. **PASS** (before fix: FAIL on the missing verdict line only)

## Test 5: ALT-20260428-009, pass-the-hash, internal IP, standard user

Command: `python3 playbook_credential_exposure.py alerts/ALT-20260428-009.json` (exit 0)

```
[2026-11-29T14:36:15Z] CREDENTIAL EXPOSURE PLAYBOOK
Alert      : ALT-20260428-009
Host       : WST-WS-041
User       : k.nguyen  Privilege: non-privileged
Source IP  : 192.168.10.55  Verdict: ALLOW  Score: 0
MITRE      : T1550.002 Use Alternate Authentication Material: Pass the Hash
Verdict    : MANUAL_REVIEW
Case       : CASE-20261129-005  Severity: Medium  Status: open
Action     : no isolation queued; case open
```

Case (`get`): CASE-20261129-005, Medium, open. No queue entry.

Expected MANUAL_REVIEW / Medium / open / not queued. Actual (after fix) MANUAL_REVIEW / Medium / open / not queued. **PASS** (before fix: FAIL on the missing verdict line only)

## Case listing

Command: `python3 case_manager.py list`

```
+-------------------+------------------+----------+-----------------------------------------------------------------------------------------+-----------+
| Case ID           | Alert ID         | Severity | Title                                                                                   | Status    |
+-------------------+------------------+----------+-----------------------------------------------------------------------------------------+-----------+
| CASE-20261129-001 | ALT-20260428-001 | Critical | Phishing: Urgent: Patient billing system maintenance required                           | escalated |
| CASE-20261129-002 | ALT-20260428-002 | High     | Phishing: Healthcare IT newsletter April 2026                                           | open      |
| CASE-20261129-004 | ALT-20260428-007 | Critical | Credential exposure: OS Credential Dumping: LSASS Memory on WST-WS-031                  | escalated |
| CASE-20261129-005 | ALT-20260428-009 | Medium   | Credential exposure: Use Alternate Authentication Material: Pass the Hash on WST-WS-041 | open      |
+-------------------+------------------+----------+-----------------------------------------------------------------------------------------+-----------+
4 cases (filter: open + investigating + escalated)
```

CASE-20261129-003 (closed) is excluded from the default listing, as intended.

## Isolation queue

Command: `cat isolation_queue.json`

```json
[
  {
    "queued_at": "2026-11-29T14:36:14Z",
    "host": "WST-WS-031",
    "alert_id": "ALT-20260428-007",
    "case_id": "CASE-20261129-004",
    "reason": "OS Credential Dumping: LSASS Memory from known C2 IP 198.51.100.42 by Domain Admin svc_helpdesk",
    "action_required": "Analyst must authorize isolation via EDR console before execution",
    "status": "pending_authorization"
  }
]
```

## Known deviations (none change a verdict, severity, status or queue result)

- **Sample IOC counts:** `sample_stdout_outputs.md` shows `3 extracted, 2 enriched, 1 dedup skipped` for ALT-001. The fixture produces `4 / 2 / 2`, because both of its URLs repeat extracted hosts.
- **Audit IOC count:** the audit line for ALT-001 reads `IOCs:2` (unique enriched IOCs). The reference line shows `IOCs:3`, and its `ALLOW:1` does not match this fixture.
- **Notification:** the sample says "SOC notification queued". Nothing here queues one, so the output says "not sent (no notifier configured)".
- **Credential sample:** `sample_stdout_outputs.md` omits `Verdict:`. The spec requires it, so it is included.

