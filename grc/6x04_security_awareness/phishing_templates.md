# Phishing Email Templates

**Inventory:** T-EPIC-01 (Baseline), T-MFA-02 (Baseline), T-HR-03 (Intermediate), T-BEC-04 (Advanced)
**Approval:** Pending CISO and HR Director sign-off (phishing_campaign_plan.md, Section 6.4). Not deployable until approved.

**Placeholders**
- `[SIMULATION_LINK]`: the only link in any template. Points to the training landing page for that template.
- `[SIM_SENDER_ADDRESS]`: an approved training sender on a domain visibly different from MedDefense's. Never a real third-party domain.
- `[SIM_REPLY_TO]`: T-BEC-04 only. A training mailbox that differs from the sender.
- Items marked **[CONFIRM: ...]** must be supplied and approved by the named owner before send. Do not invent them.


## T-EPIC-01: Epic EHR Account Verification (Baseline)

**Segment:** SEG-B (general clinical staff) | **Mechanism:** Authority + urgency
**Expected click rate:** 40–62% | **Expected report rate:** 8–18% (lure_effectiveness_benchmarks.md, lure 1)
**Deployment:** Tue–Thu, 07:15–08:30 or 19:15–20:30. Not during ICU/OR critical windows, medication-pass peak or active code. Clinical Operations confirms before send. Landing page LPV-01.

**From:** Epic Account Services <[SIM_SENDER_ADDRESS]>
**To:** [FIRST_NAME] [LAST_NAME] <[RECIPIENT_EMAIL]>
**Subject:** Action required: Epic account verification, access suspends in 48 hours

Dear [FIRST_NAME],

A failed identity verification was recorded on your Epic EHR account at [EVENT_TIME] on [EVENT_DATE].

[CONFIRM: suspension rule wording, approved by IT Security] While suspended, you will not be able to open patient records or document in Epic.

To complete verification before [DEADLINE_DATE] 23:59:

[SIMULATION_LINK]

If you did not expect this request, do not use the link. Report it with the Outlook report button, or call ext. 4-SECURITY.

Epic Account Management | MedDefense Information Security | security@meddefense.org

**Safety note:** No credential fields. The link opens the training landing page only.

**Attacker notes (defensive):** Real campaigns use a vendor-like sender domain, often newly registered. Module 4 showed a message can pass technical checks and still come from a domain that is not the real partner. Real actors make the consequence concrete (patient record access) and use process labels like "complete verification" rather than "reset password."

## T-MFA-02: MFA Enrollment Before Compliance Deadline (Baseline)

**Segment:** SEG-C (administrative and billing) | **Mechanism:** Familiarity + authority
**Expected click rate:** 25–42% | **Expected report rate:** 15–30% (lure 3)
**Deployment:** Tue–Thu, 09:00–11:00. Not during payroll close. Landing page LPV-02.
**Date gate:** Do not send until IT confirms the enrollment deadline. The 6x02 audit shows MFA gaps but no dated rollout in the materials. **[CONFIRM: MFA deadline and enforcement date, from IT]**

**From:** MedDefense IT Compliance <[SIM_SENDER_ADDRESS]>
**To:** [FIRST_NAME] [LAST_NAME] <[RECIPIENT_EMAIL]>
**Subject:** Required: MFA enrollment before [MFA_DEADLINE]

Hello [FIRST_NAME],

As part of MedDefense's multi-factor authentication requirement, your account [USER_ACCOUNT] must have MFA enrolled before [MFA_DEADLINE].

[CONFIRM: access consequence after the deadline, from IT]

Complete your enrollment here:

[SIMULATION_LINK]

You can also use your saved bookmark for the billing portal. Questions: IT Service Desk or security@meddefense.org.

If you did not expect this request, report it with the Outlook report button, or call ext. 4-SECURITY.

**Safety note:** No credential or MFA code fields. The landing page explains the known-portal path.

**Attacker notes (defensive):** Real actors use a compliance task because staff expect one, and add a deadline to stop it being postponed. Module 4's billing sample was reported only after two coworkers had clicked. Training must teach that an enrollment request by email is checked through the saved portal bookmark, not through the message.


## T-HR-03: HR Open Enrollment Benefits Deadline (Intermediate)

**Segment:** SEG-C and SEG-E (administrative and finance) | **Mechanism:** Urgency + scarcity
**Expected click rate:** 22–38% | **Expected report rate:** 18–35% (lure 4)
**Deployment:** Tue–Thu; SEG-C 09:00–11:00, SEG-E 10:00–14:00. Not during payroll or month-end close. **HR Director approval required before send.** Landing page LPV-03.
**Plan note:** phishing_campaign_plan.md schedules lure 4 for SEG-C only. Update the plan before SEG-E receives it.

**From:** MedDefense Benefits Administration <[SIM_SENDER_ADDRESS]>
**To:** [FIRST_NAME] [LAST_NAME] <[RECIPIENT_EMAIL]>
**Subject:** Open enrollment closes [DEADLINE_DATE]: confirm your benefit elections

Dear [FIRST_NAME],

Open enrollment for plan year [PLAN_YEAR] closes on [DEADLINE_DATE] at [DEADLINE_TIME].

[CONFIRM: financial consequence wording, approved by the HR Director]

Confirm your elections through the HR portal:

[SIMULATION_LINK]

You can also open the HR portal from the MedDefense intranet home page. Questions: security@meddefense.org.

If you did not expect this request, report it with the Outlook report button, or call ext. 4-SECURITY.

**Safety note:** No payroll termination, disciplinary or employment-threat wording (prohibited themes). Financial consequence wording needs HR approval.

**Attacker notes (defensive):** Benefits lures work because the process is familiar and the money feels personal. Real actors copy a benefits sender and align the deadline with the real window. Training must teach that benefits changes go through the intranet HR path, never an email link.

## T-BEC-04: Executive Document and Payment Request (Advanced)

**Segment:** SEG-F (executives and assistants) and SEG-E (finance and procurement) | **Mechanism:** Authority + social proof
**Expected click rate:** 8–22% | **Expected report rate:** 25–45% (executive/BEC benchmark)
**Deployment:** SEG-E Tue–Thu 10:00–14:00, outside month-end close and audit submission. SEG-F coordinated in writing with the executive office, not on board days. **Release only after the BEC gate in phishing_campaign_plan.md Section 3.** Landing page LPV-04.
**Approval:** Named executive only with the executive office's written approval. Otherwise use the role title.

**From:** [CFO_ROLE_TITLE] Office <[SIM_SENDER_ADDRESS]>
**Reply-To:** [SIM_REPLY_TO]
**To:** [FIRST_NAME] [LAST_NAME] <[RECIPIENT_EMAIL]>
**Subject:** Urgent: review before [REVIEW_DEADLINE], needs your sign-off today

[FIRST_NAME],

I need your review of the attached [DOCUMENT_TYPE] before [REVIEW_DEADLINE].

[CONFIRM: payment approval request wording; amounts and vendors as placeholders only]

I have already discussed this with [ROLE_PLACEHOLDER], so please keep it moving. Open the document here:

[SIMULATION_LINK]

Please do not reply to this message. Keep this within our team for now.

[CFO_ROLE_TITLE]

**Safety note:** No real payment, bank or invoice details. The reply-to address differs from the sender on purpose, so the reply-channel check can be taught.

**Attacker notes (defensive):** This is the highest-impact pattern and the hardest to detect technically. Module 4 found replies routed to an unrelated mailbox, and finance staff were more likely to reply or act offline than to click. Real actors add secrecy, a claim that others have agreed, and a time limit. The control is independent verification through a known number, not a reply in the same thread.

## Safety Boundaries

- No real patient names or conditions. No credential, MFA code or bank data.
- No real third-party domains. Sender addresses use approved training domains only.
- Links are only `[SIMULATION_LINK]`.
- Attacker notes describe what to teach, not how to build a campaign.

