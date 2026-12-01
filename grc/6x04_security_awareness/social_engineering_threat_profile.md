# Social Engineering Threat Profile

**Prepared by:** 6x04 Security Awareness Program
**Date:** 2026-12-01
**Approval required:** CISO, before any template is built
**Distribution:** Security Team, CISO, HR 

**Evidence:** Module 4 phishing-kit and header analysis; campaign MD-PHISH-Q1-2026 (41 delivered, 23 clicked, 6 reported); Module 5 incident summary; post-incident click review (2026-04-12); healthcare social engineering patterns 1–6; lure benchmarks; clinical schedule and annual calendar constraints.

Incident figures are the only observed MedDefense data. Click and report ranges are planning benchmarks, not guaranteed outcomes.

## 1. Target Analysis

Ranked by delivered lures in MD-PHISH-Q1-2026.

| Rank | Population | Delivered | Click rate |
|---|---|---|---|
| A | Clinical staff and nursing supervisors (SEG-A, SEG-B) | 20 of 41 | 67% floor, 60% supervisors |
| B | Finance, procurement, executives and assistants (SEG-E, SEG-F) | 9 | 40% finance, 50% executives |
| C | Administrative and billing staff (SEG-C) | 8 | 63% |

**A. Clinical staff.** Highest targeting and most clicks. Staff said, "If Epic access is blocked, I cannot do my job." Most clicks came within 20 minutes of delivery.
- *Access objective:* Epic credential capture for ePHI access, then movement into clinical segments.
- *Timing:* Shift start and handoff. The first clinical wave was delivered at 06:58 and clicked at 07:07. Attacks landed before the safer simulation windows, so simulations understate real exposure.

**B. Finance and executives.** Fewer clicks but the highest impact per action. Finance opened more messages than it clicked and was more likely to reply or act offline. Staff said, "If a director asks for something, you don't want to slow them down."
- *Access objective:* Payment redirection or vendor banking change; access to documents in ERP, the banking portal or the board portal.
- *Timing:* Before payment runs. Finance samples arrived late Friday morning.

**C. Administrative and billing.** Responded to compliance and MFA language and to deadlines. Less moved by patient-care urgency.
- *Access objective:* Second-factor enrollment and portal credentials (billing portal, email, HRIS, VPN). The VPN objective is inferred, not confirmed by a sample.
- *Timing:* Business hours. The billing wave was delivered at 09:44 and reported at 10:02, after two coworkers had clicked.

## 2. Attack Vector Inventory

| Vector | Example lure (Module 4 sample) | Attacker objective | Targeted asset |
|---|---|---|---|
| 1. EHR account impersonation (email) | "Complete Epic verification"; "Review secure message" (MSG-001, MSG-004, both clicked) | Epic credential capture | Epic EHR, ePHI repositories |
| 2. Vendor support impersonation (email) | "Join vendor support queue," sent as a patch-coordination message (MSG-005, reported late) | Remote-support session or credential capture | IT ticketing, IAM, remote-support tooling |
| 3. MFA and compliance enrollment (email) | "Open compliance task," sent as IT Compliance (MSG-002, reported) | Second-factor or session capture | Billing portal, email, VPN |
| 4. Executive authority and BEC (email) | "Approve document request," sent as CFO Office (MSG-003, opened only); replies routed to an unrelated mailbox | Fraudulent payment or document theft | ERP, banking portal, board portal |

Sender domains from the samples are deliberately omitted; the kit analysis forbids reproducing real phishing domains in training.

## 3. Lure Effectiveness

Ranked by planning click-rate range. Reporting is shown separately because it drives detection.

| Rank | Lure | Mechanism | Why it works here | Click rate | Report rate |
|---|---|---|---|---|---|
| 1 | EHR account suspension or verification | Authority + urgency | Blocked Epic access stops patient care | 40–62% | 8–18% |
| 2 | Secure patient message | Familiarity + urgency | Staff routinely receive patient-context alerts | 34–50% | 10–22% |
| 3 | MFA or compliance enrollment | Familiarity + authority | Staff expect IT compliance tasks | 25–42% | 15–30% |
| 4 | HR benefits deadline | Scarcity + urgency | Personal financial consequence; HR approval required | 22–38% | 18–35% |
| 5 | Vendor emergency support | Authority + urgency | Vendors are a normal part of operations | 18–35% | 20–40% |
| Ref. | Executive or BEC request | Authority + social proof | Few clicks, highest impact | 8–22% | 25–45% |

**MedDefense observed (MD-PHISH-Q1-2026):** overall click rate 56%, report rate 15%, mean time to report 74 minutes.

## 4. Disruption Opportunities

| Vector | Disruption point | Employee should notice | Action | Why it is hard |
|---|---|---|---|---|
| 1. EHR | Link presented | An access-verification request that was not expected | Do not click; open Epic from the known bookmark, or report via the Outlook report button or ext. 4-SECURITY | Epic lockout is a real risk at shift start |
| 2. Vendor | Support-queue or patch request | Unsolicited vendor request with no matching change ticket | Verify through the approved vendor contact list; report to IT helpdesk | Vendor patches and change windows are real |
| 3. MFA | Enrollment page or credential prompt | Enrollment request outside the portal bookmark path | Use the portal bookmark; ask IT through the known help channel | MFA enrollment is a genuine, expected task |
| 4. BEC | Reply, or payment or document approval | Reply-to address differs from the sender; request outside normal process | Verify verbally on a known number; never resolve by replying | Staff are reluctant to challenge executives |

**Cross-cutting:** Reporting after a click still has value. The incident gap from first click to SOC correlation was 4 hours 33 minutes. Staff told coworkers verbally but did not use the report button, and feared blame.

## 5. Simulation Design Requirements

1. **Name MedDefense systems and teach the report path.** Templates name Epic, Outlook, the billing portal or ERP. Each template has exactly one reportable signal and shows the report path. Links go only to approved training infrastructure.

2. **Clinical waves: use the constraint windows, and respect the seasonal hold.** Send only at 07:15–08:30 or 19:15–20:30, per the clinical schedule constraints. Today (2026-12-01) is in the November–January flu-season hold, so no new clinical waves until February 2027 unless the constraint owner grants an exception.

3. **Every wave includes one authority-plus-workflow-consequence template.** For clinical staff, an Epic access hold before the next shift. For billing, an MFA enrollment with a remote-access consequence. No threats to employment, pay or discipline.

4. **Executive templates use internal roles approved in writing.** Use a CFO office or executive assistant persona only after the executive office approves it. Finance sends Tuesday–Thursday 10:00–14:00, outside month-end close. Success is reply-channel verification, not only not clicking. BEC variants start only after clinical and billing staff finish microtraining on simpler lures.

5. **Ramp and measure.** Wave 1 uses lures 1 and 3. Wave 2 adds lures 2 and 5. BEC follows in a later wave. Allow at least 21 days between simulations per population. Clickers get microtraining immediately. Track click rate, report rate and mean time to report separately, against the 90-day targets of 35%, 35% and 25 minutes. Managers receive aggregate data only.
