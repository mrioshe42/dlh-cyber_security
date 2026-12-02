# Phishing Simulation Campaign Plan: MedDefense Health Systems

**Owner:** IT Security Awareness Lead
**Design brief:** social_engineering_threat_profile.md
**Status:** Draft. Do not launch until the approvals in Section 6 are signed.

## 1. Campaign Overview

**Scope:** 1,610 employees across six segments (estimates from `iam_context/employee_segments.csv`). The department breakdown (`campaign_design/workforce_population_breakdown.csv`) totals 1,311. Reconcile the 299-person gap with HRIS before wave 1.

**Platform:** [to confirm]. No platform is named in the materials. It must record per-recipient delivery, click, report and training-completion times, and route links only to approved training infrastructure.

**Objectives (18-month targets from lure_effectiveness_benchmarks.md):**

| Metric | Baseline | 90-day | 18-month |
|---|---|---|---|
| Click rate | 56% | 35% | 12% |
| Report rate | 15% | 35% | 65% |
| Mean time to report | 74 min | 25 min | 10 min |
| Repeat clicker rate | Unknown | Baseline set; under 12% | 4% |

**Governance**

| Decision | Owner | Approver |
|---|---|---|
| Templates | IT Security Awareness Lead | CISO and HR Director |
| Clinical timing | Clinical Operations Representative | CISO (exceptions only) |
| BEC and payment scenarios | Finance Representative | CISO and HR Director |
| Metrics and wave reports | IT Security Awareness Lead | CISO (quarterly), HR Director |
| Repeat-clicker cases | Program manager | HR Director |
| Security investigations | SOC Manager | CISO, with Legal and HR for insider-threat content |

## 2. Employee Segmentation

Six segments from the 6x02 IAM audit (`iam_context/role_inventory.csv`). Risk vectors come from the threat profile.

| Segment | Role category | Est. pop. | Primary risk vectors | Template rationale | Exclusions |
|---|---|---|---|---|---|
| SEG-A | Clinical leadership (charge nurses, nursing supervisors) | 115 | EHR impersonation, vendor escalation, secure message | Epic and secure-message lures; vendor lure for escalation | Active patient safety event; accreditation rounding days; unit staffing shortage |
| SEG-B | General clinical staff | 860 | Epic account, secure message | Largest population; lure 1 is baseline, lure 2 intermediate | ICU/OR critical coverage; ED trauma surge; medication-pass peak; active code; ED limited to approved sample |
| SEG-C | Administrative and billing (incl. remote admin, HR coordinators) | 420 | MFA enrollment, benefits, payment or document requests | Billing clicked on compliance and portal wording; benefits lure needs HR approval | Payroll close; first week of employment; leave; HR-approved support plan |
| SEG-D | IT and security (helpdesk, sysadmins, SOC, endpoint) | 105 | Vendor support, privileged approval requests, service account hygiene | Matches 6x02 findings: admin actions approved by email, retained privileges | Active incident responders during a live incident; SOC staff on active cases |
| SEG-E | Finance and procurement | 75 | BEC, vendor banking changes, sensitive documents | Baseline first; BEC only after baseline exposure | Month-end close; audit submission day |
| SEG-F | Executives and assistants | 35 | Spear phishing, BEC, confidential documents | Internal roles approved in writing by the executive office | Board meeting days; coordinate with executive office calendar |

SEG-A's vishing and phone-verification content is out of scope for this phishing plan. It needs its own approval (CISO, HR, and Legal if recorded).

## 3. Wave Schedule

**Day 1 is Tuesday 2027-02-02**, the first Tuesday after the November–January clinical hold. If sign-off is later, shift all dates by the same offset. Day 90 is Sunday 2027-05-02.

**Delivery rules**
- Clinical: 07:15–08:30 or 19:15–20:30, Tuesday–Thursday.
- Billing and admin: Tuesday–Thursday 09:00–11:00.
- Finance: Tuesday–Thursday 10:00–14:00, outside month-end close.
- Executives: per the executive office calendar, not on board days.
- Cool-down: at least 21 days between waves for the same segment.
- The Clinical Operations Representative confirms no staffing shortage or surge before each clinical wave.

**Difficulty tiers**
- **Baseline:** lure 1 (EHR verification), lure 3 (MFA or compliance enrollment).
- **Intermediate:** lure 2 (secure patient message), lure 4 (HR benefits, HR-approved), lure 5 (vendor emergency support), and variants of lures 1 and 3 with subtler cues.
- **Advanced:** BEC and executive document or payment requests, vendor banking changes, privileged approval requests. Starts only after microtraining on earlier patterns.

Difficulty rises through subtler cues, not spelling errors.

| Wave | Date | Segment | Template (tier) | Delivery window |
|---|---|---|---|---|
| 1 | Tue 2027-02-09 | SEG-A | Lure 1 (baseline) | Clinical |
| 1 | Tue 2027-02-09 | SEG-B | Lure 1 (baseline) | Clinical |
| 1 | Wed 2027-02-10 | SEG-C | Lure 3 (baseline) | Billing |
| 1 | Wed 2027-02-10 | SEG-E | Lure 3 (baseline) | Finance |
| 2 | Tue 2027-03-09 | SEG-A | Lure 5 (intermediate) | Clinical |
| 2 | Tue 2027-03-09 | SEG-B | Lure 2 (intermediate) | Clinical |
| 2 | Tue 2027-03-09 | SEG-D | Lure 5 (intermediate) | Business hours |
| 2 | Wed 2027-03-10 | SEG-C | Lure 4 (intermediate, HR-approved) | Billing |
| 3 | Tue 2027-03-23 | SEG-E | BEC payment request (advanced) | Finance |
| 3 | Wed 2027-03-24 | SEG-F | Executive document request (advanced) | Executive office |
| 3 | Tue 2027-03-30 | SEG-D | Privileged approval by email (advanced) | Business hours |
| 4 | Tue 2027-04-20 | SEG-A | Lure 2 (intermediate) | Clinical |
| 4 | Tue 2027-04-20 | SEG-B | Lure 1 variant, subtler cues (intermediate) | Clinical |
| 4 | Tue 2027-04-20 | SEG-C | Lure 3 variant, remote-access consequence (intermediate) | Billing |
| 4 | Tue 2027-04-20 | SEG-D | Lure 5 variant (intermediate) | Business hours |
| 4 | Tue 2027-04-20 | SEG-E | Vendor banking-change request (advanced) | Finance |

Every segment's consecutive waves are at least 21 days apart (the shortest gap is 21 days, SEG-D waves 2 and 3).

**Open items before wave 1**
- Joint Commission accreditation dates are not in the materials. Move any wave that falls in an accreditation window.
- Written confirmation of the executive calendar for SEG-F (wave 3).
- HR approval of lure 4 before wave 2.

## 4. Metrics Framework

**Shared definitions:** *Delivered* = unique recipients who received the simulated message after exclusions. Measurement closes seven days after each wave.

| Metric | Formula | Interval | 90-day target | 18-month target | Deteriorating result means |
|---|---|---|---|---|---|
| Click rate | Unique clickers ÷ delivered | Per wave | 35% | 12% | Cues are not teaching recognition, or the tier is too hard. Check cues before changing targeting |
| Clinical click rate | Click rate, SEG-A and SEG-B combined | Per wave | 40% (metrics_baseline.csv) | Not set in source | Staff clicking under shift pressure. Check timing windows and surge conditions |
| Report rate | Unique reporters (Outlook report button, or IT logging via ext. 4-SECURITY) ÷ delivered | Per wave | 35% | 65% | Reports are not reaching the SOC. Check the report path and whether staff know it |
| Mean time to report | Mean of (report time − delivery time), reporters within seven days | Per wave | 25 min | 10 min | Slow reporting. Shorten the path, reinforce reporting right after a click |
| Repeat clicker rate | Employees who clicked in two consecutive targeted waves ÷ employees delivered in both | Quarterly | Baseline set; under 12% | 4% | Microtraining is not changing behavior. Triggers Level 1 review |
| Post-simulation training completion | Clickers who finish microtraining within 72 hours ÷ clickers | Per wave | 95% | 95% | Microtraining is not reaching staff. Check access and manager availability |
| False-positive report rate | User reports the SOC classifies as legitimate email ÷ all user reports in the month | Monthly | Baseline tracked | Manageable; not zero | Staff over-reporting, or SOC triage is overloaded. Coach on cues |
| Finance BEC verification rate | Finance and executive recipients who verified via a known channel ÷ BEC recipients | Per wave | Baseline set | Not set in source (metrics_baseline.csv shows 80% at 12 months) | Verification is not happening on payment or document requests. Review steps with Finance |

**Reporting:** Wave reports to the Awareness Lead within five business days of each close. Quarterly reports to CISO and HR Director. Board sees aggregate metrics only.

## 5. Escalation Criteria

A simulation result is a training event unless one of these conditions is met. A simulation result alone never triggers an insider-threat investigation.

| Level | Trigger | Action | Informed |
|---|---|---|---|
| 0. Training | Single click, or no report, in one wave | Microtraining; reinforce the report path | Program manager |
| 1. HR coaching | Same employee clicks in two consecutive targeted waves | Program manager flags to HR; HR decides on coaching | Program manager, HR Director |
| 2. Security hygiene | (a) SEG-D employee fails a privileged-approval variant in two consecutive waves; (b) SEG-E or SEG-F employee fails a BEC variant in two consecutive waves; (c) employee who fails a simulation has an open 6x02 IAM finding (unowned service account, retained privileges after role change, unexpired contractor access) | SOC and IAM review the account and privileges; HR involved if an individual is named | SOC Manager, HR Director, CISO |
| 3. Potential insider threat or live incident | Non-simulation evidence: credentials entered into a real phishing message; dormant account activation; unusual access times; role-inconsistent data movement (insider-threat pattern 6) | Credential exposure playbook; insider-threat review with Legal and HR | SOC Manager, CISO, Legal Counsel, HR Director |

**Rules at every level**
- Individual results go to department managers only under the four conditions in Section 6.2.
- Simulation results never enter performance reviews, promotion, compensation or discipline.
- A repeated simulation failure is not evidence of intent.

## 6. Exclusion and Ethics Policy

### 6.1 Exclusions

Exclude an employee from a wave if: on leave; in the first week of employment; involved in an active patient safety event; assigned to incident response; on an HR-approved support plan; or targeted in the previous 21 days.

Exclude a unit or department from a wave if: it is in an ICU or OR critical coverage window, ED trauma surge, medication-pass peak or active code; it has a staffing shortage; the Clinical Operations Representative has not confirmed timing; it is in declared downtime or active incident response; Finance is in month-end close or audit submission; executives are on a board day; accreditation rounding is under way; or Laboratory STAT backlog or radiology emergency imaging surge applies.

No clinical waves in November–January. Reinforcement and microtraining may continue.

### 6.2 Disclosure

| Data | Who sees it |
|---|---|
| Individual click event | Program manager (training assignment) |
| Individual report event | Program manager and SOC metrics (positive reinforcement) |
| Repeat-clicker status | Program manager and HR Director |
| Department trend | Department manager (aggregate only) |
| Executive summary | CISO and board (aggregate only) |

**Manager disclosure requires all four conditions** (hr_privacy_rules.md): (1) clicks in two consecutive waves; (2) microtraining not completed; (3) HR confirms the escalation trigger; (4) purpose is coaching, not discipline.

**Retention:** 18 months, then aggregated or deleted unless an HR-reviewed coaching process needs the data.

### 6.3 Post-simulation support

- Landing pages say this was a simulation, avoid blame, name the exact cues, explain what a real attacker could gain, give three next-time actions, show how to report, and finish in five minutes or less.
- Distress: point to an HR contact for concern escalation and a manager-neutral support path. No employee is named publicly.
- **To confirm:** the materials name no employee assistance program or counseling service. Confirm the resource before wave 1.

### 6.4 Sign-off before any template is deployed

| Artifact | Approval |
|---|---|
| Threat profile | CISO |
| Phishing templates | CISO and HR |
| Vishing scripts | CISO, HR, and Legal if recorded |
| Benefits lure (lure 4) | HR Director |
| Clinical timing | Clinical Operations Representative |
| BEC and payment scenarios | Finance Representative, plus CISO and HR |
| Campaign launch | CISO, after HR review |

No template launches without sign-off. Prohibited themes in simulation_ethics_guidelines.md apply to every template.

## Source Notes

- Clinical windows: the brief's 07:00–08:30 and 19:00–20:30 conflict with the clinical constraints file (07:15–08:30, 19:15–20:30). This plan uses the constraints file.
- 18-month targets come from lure_effectiveness_benchmarks.md. The metrics baseline file has 12- and 36-month targets instead.
- Completion target: the benchmarks file says 95% within 72 hours; the metrics baseline file says 90% at 90 days. This plan uses 95%.
- Segment total (1,610) and department breakdown (1,311) do not reconcile.
