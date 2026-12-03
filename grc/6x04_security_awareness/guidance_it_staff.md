# Security Quick Reference: IT Staff

[MEDDEFENSE BRANDING PLACEHOLDER] | Version 1.0 | 2026-12-04

**Your biggest threats**
- **Dormant privileged accounts coming back to life.** Service and legacy admin accounts with broad rights that nobody uses (IAM-001, IAM-004). *Sign:* a dormant account logs on, or a service account logs on interactively, outside its documented purpose.
- **Vendor and helpdesk requests for broad admin rights.** Requests for elevated access that exceed the approved scope, often with urgency and no change reference (IAM-002, IAM-006). *Sign:* a privilege request with no ticket or owner.
- **Access that survives a role change or offboarding.** Transferred users keep IT rights, and disabled accounts stay in privileged groups (IAM-003, IAM-005, IAM-007). *Sign:* a user in privileged groups whose role or status no longer matches.

**What to do right now**
- Review every service account with no owner, no ticket or no recent expected activity. Report each one to its owner (IAM-001, IAM-004, IAM-006).
- Run privileged actions only from managed admin workstations in tracked sessions, with a change or ticket reference.
- After any transfer or disablement, remove privileged group membership, not only sign-in rights (IAM-005, IAM-007).

**When something looks wrong**
Call ext. 4-SECURITY and open a SOC case for any privileged activity you cannot tie to an approved ticket.

**What not to do**
- Do not run admin actions from personal email, personal devices or untracked sessions.
- Do not let a service account log on interactively.
- Do not approve admin access by email alone. Confirm through a second, known channel.

**Footer:** Security team: ext. 4-SECURITY (urgent) | security@meddefense.org (non-urgent) | Report phishing: Outlook report button on the message toolbar.
