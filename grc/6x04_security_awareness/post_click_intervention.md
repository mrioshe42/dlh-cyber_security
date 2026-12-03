# Post-Click Intervention: MedDefense Phishing Simulations

**Owner:** IT Security Awareness Lead
**Applies to:** LPV-01 to LPV-04 (one per template in phishing_templates.md)
**Status:** Draft. Requires CISO and HR Director approval (simulation_ethics_guidelines.md) before wave 1.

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

## 2. Microtraining

Each module has four parts. Time: about one minute per part, plus one review question.

| Module | (a) What you saw | (b) Attacker gain | (c) Next time, three steps |
|---|---|---|---|
| LPV-01 Epic | External-looking sender; unrequested verification; 48-hour access threat | Epic login and patient records | 1. If you did not expect a verification, do not click. 2. Open Epic from your known bookmark. 3. Ask ext. 4-SECURITY before any login |
| LPV-02 MFA | Deadline; enrollment link in email; access-loss wording | Second factor or session on billing portal, email or VPN | 1. Open the portal from your saved bookmark. 2. Check MFA requests with IT Service Desk on a known number. 3. Never enter codes from an email link |
| LPV-03 Benefits | Deadline in email; "confirm your elections" link; money pressure | Payroll and personal data | 1. Use the intranet HR portal. 2. Confirm deadlines with HR Benefits. 3. Never enter personal or bank details from an email link |
| LPV-04 Executive | Reply-to differs from sender; secrecy; payment outside normal process | Payment approval or confidential document | 1. Verify payments and documents on a known number. 2. Never approve through a reply. 3. Escalate secrecy requests to your manager or the SOC |

**(d) How to report (30 seconds), all modules:** Select the report option on the Outlook message toolbar. For urgent concerns, call ext. 4-SECURITY. For non-urgent concerns, email security@meddefense.org.

## 3. Repeat-Click Escalation

**Status:** Proposed operating procedure. The HR Director must approve it before wave 1. The timings are proposed defaults.

**Definitions**
- *Targeted wave:* a wave that included the employee.
- *Repeat click:* a click in two consecutive targeted waves. The platform flags it when the second wave's seven-day measurement closes.

| Stage | Trigger | Steps (owner, deadline) | Employee is told | Manager is told |
|---|---|---|---|---|
| 0. Single click | One click | Platform assigns the Stage 0 module. Program Manager records the event | The landing page and module only | No |
| 1. Repeat click | Repeat click flagged | (1) Program Manager forwards the case to the HR Director by case ID within 1 business day. (2) HR Director decides within 5 business days: coaching offer, or no action. (3) If coaching, HR sends the employee message within 2 business days of the decision | HR sends: "Your results from two simulation waves in a row suggest short coaching on these checks could help. Simulations are part of training. Your results are not part of your performance review. HR would like to offer you coaching support." | No |
| 2. Coaching check | 10 business days after the employee message | HR checks whether the Stage 0 module is complete. If it is complete, HR closes the case and no one else is told. If it is not complete, HR confirms the four conditions below and tells the employee first | "Because the module is not complete, HR will tell your manager that you need coaching time. Your results will not be shared." | Only if all four conditions are met: (1) repeat click; (2) module not complete; (3) HR confirms; (4) purpose is coaching. The message says only: "HR has asked that [employee] be given time for coaching support. Details are held by HR." |
| 3. Security | A campaign plan Section 5 Level 2 or 3 trigger | SOC Manager notifies HR the same business day. HR decides what the employee and manager are told | Only what HR approves | Only what HR approves |

**Rules at every stage**
- HR records each case: flag date, decision, messages sent, and who received them.
- Managers never see individual click or report data. The Stage 2 message contains no results.
- Simulation results never affect performance reviews, promotion, compensation or discipline.
- An employee who is distressed is referred to the HR contact. No one is named publicly.
- **Open item:** the materials name no employee support service. Name one before wave 1 and add it to the Stage 1 message.

## 4. Positive Reinforcement

**Within 60 seconds of the report (automated):** The platform must return this message on the report action.

> **Thank you. Your report was received.**
> You reported a simulated [TEMPLATE_NAME] message. You noticed [SPECIFIC_CUE]. That is the check that protects patient records and payments.
> You will get the security team's result within one business day.

**Within one business day (SOC Manager, proposed):** A short email with the result. It says the message was a simulation, names the cue that mattered, and thanks the employee again.

**Why this encourages reporting**
- The cue is named, so the employee learns which check worked.
- The result closes the loop. The post-incident review found no consistent expectation for what happens after a report.
- It is fast and private. It never mentions past clicks, so it cannot be read as blame.
- It uses no points or rewards, because the sources do not support them.

**Open items:** the platform must support a 60-second return on the report action (IT Security Awareness Lead to confirm). The SOC Manager must approve the one-day result email's wording.
