# Post-Click Intervention: MedDefense Phishing Simulations

**Owner:** IT Security Awareness Lead
**Applies to:** LPV-01 to LPV-04 (one per template in phishing_templates.md)
**Status:** Draft. Requires CISO and HR Director approval (simulation_ethics_guidelines.md).

**Rules for every landing page**
- First sentence: "This was a simulation."
- No blame. Do not use "You failed," "You were fooled," "This was obvious," or "You should have known" (microtraining reference).
- Name the exact template cues. Show no click counts or others' results.
- Ask for no credentials, MFA codes or bank details.
- Finish in five minutes or less. End with the report reminder.

## 1. Landing Pages

Each page has the same sections: notice, why it was convincing, what to notice, what an attacker gains, what to do now, reporting.

**LPV-01 (T-EPIC-01, Epic verification)**
- *Notice:* "This was a simulation. Your Epic account is not affected. No password was requested or stored."
- *Why convincing:* It named Epic and patient records, and set a 48-hour deadline.
- *What to notice:* An external-looking sender; a verification you did not start; a "complete verification" link.
- *Attacker gain:* Epic login, then patient records and clinical documentation.
- *Do now:* Open Epic from your known bookmark, or ask ext. 4-SECURITY before any login.

**LPV-02 (T-MFA-02, MFA enrollment)**
- *Notice:* "This was a simulation. Your MFA status was not changed."
- *Why convincing:* It looked like a routine IT compliance task with a deadline.
- *What to notice:* The enrollment link was in the email, not your saved billing-portal bookmark. The message pushed for speed.
- *Attacker gain:* A second factor or session on the billing portal, email or VPN.
- *Do now:* Enroll only through your saved bookmark or through IT Service Desk.

**LPV-03 (T-HR-03, benefits deadline)**
- *Notice:* "This was a simulation. Your benefit elections were not changed."
- *Why convincing:* Open enrollment is a process everyone knows, and the deadline made it feel personal.
- *What to notice:* The benefits link was in an email. Elections are made in the HR portal, opened from the intranet.
- *Attacker gain:* Payroll and personal data.
- *Do now:* Open the HR portal from the intranet home page. Confirm deadlines with HR Benefits.

**LPV-04 (T-BEC-04, executive request)**
- *Notice:* "This was a simulation. No payment was requested and no document left MedDefense."
- *Why convincing:* It came from an executive office, named a deadline and said others had agreed.
- *What to notice:* The reply-to address differed from the sender. It asked for secrecy and no reply.
- *Attacker gain:* Payment approval or a confidential document.
- *Do now:* Verify any payment or document request on a known number. Do not approve by replying.

**All pages end with:** "Reporting after a click still helps the security team. You are not in trouble; this is a training moment." Report with the Outlook report button, or call ext. 4-SECURITY for urgent concerns.

## 2. Microtraining (5 minutes)

Each module has four parts. Time: about one minute per part, plus one review question.

| Module | (a) What you saw | (b) Attacker gain | (c) Next time, three steps |
|---|---|---|---|
| LPV-01 Epic | External-looking sender; unrequested verification; 48-hour access threat | Epic login and patient records | 1. If you did not expect a verification, do not click. 2. Open Epic from your known bookmark. 3. Ask ext. 4-SECURITY before any login |
| LPV-02 MFA | Deadline; enrollment link in email; access-loss wording | Second factor or session on billing portal, email or VPN | 1. Open the portal from your saved bookmark. 2. Check MFA requests with IT Service Desk on a known number. 3. Never enter codes from an email link |
| LPV-03 Benefits | Deadline in email; "confirm your elections" link; money pressure | Payroll and personal data | 1. Use the intranet HR portal. 2. Confirm deadlines with HR Benefits. 3. Never enter personal or bank details from an email link |
| LPV-04 Executive | Reply-to differs from sender; secrecy; payment outside normal process | Payment approval or confidential document | 1. Verify payments and documents on a known number. 2. Never approve through a reply. 3. Escalate secrecy requests to your manager or the SOC |

**(d) How to report (30 seconds), all modules:** Select the report option on the Outlook message toolbar. For urgent concerns, call ext. 4-SECURITY. For non-urgent concerns, email security@meddefense.org.

## 3. Repeat-Click Escalation

"Targeted wave" means a wave that included the employee. "Consecutive" means two targeted waves in a row. Rules follow hr_privacy_rules.md and campaign plan Section 5.

| Stage | Trigger | Notified | Employee is told | Response |
|---|---|---|---|---|
| 0. Single click | One click | Program manager (record only) | The module and report reminder | Microtraining within 72 hours |
| 1. Repeat click | Clicks in two consecutive targeted waves | Program manager flags to HR Director | "You clicked on two simulations in a row. This happens to many people. HR may contact you about a short coaching session." | HR decides on coaching within five business days (proposed; HR Director to confirm) |
| 2. Coaching | HR confirms, and microtraining is incomplete at 72 hours | HR Director | Coaching is support, not discipline | Coaching session and repeat microtraining |
| 3. Manager disclosure | All four HR conditions met: two consecutive clicks; microtraining incomplete; HR confirms; coaching purpose | Manager gets only what HR specifies, for coaching | Employee is told before the manager | Manager supports coaching time. Not a performance review |
| Security | A campaign plan Section 5 Level 2 or 3 trigger | SOC, IAM, HR, CISO per that section | Only what HR approves | Security process, not training |

**Rules at every stage**
- Managers see aggregate team data only. Individual results never reach them through reports or dashboards.
- Simulation results never affect performance reviews, promotion, compensation or discipline.
- Employees who are distressed are referred to the HR contact. No one is named publicly.
- **Proposed, HR Director to confirm:** the employee is told before the manager is informed.
- **To confirm:** the materials name no employee support service. Confirm one before wave 1.

## 4. Positive Reinforcement (Correct Report)

**Trigger:** The employee reports a simulated message with the Outlook report button. The response must appear within 60 seconds.
**Delivery channel:** [CONFIRM: how the platform returns this response, from the IT Security Awareness Lead]

> **Thank you for reporting this message.**
> You reported a simulated [TEMPLATE_NAME] message and noticed [SPECIFIC_CUE]. That check protects patient records and payments.
> **What happens next:** [CONFIRM: SOC result and timeline, from the SOC Manager]. No action is needed from you.

**Design rules:** automated, specific to the cue the employee acted on, short, with no points or rewards (none are in the sources), no reference to past clicks, and private to the employee.


