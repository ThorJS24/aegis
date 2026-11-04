"""Policy templates. `{org}` is replaced with the organisation name. Short on purpose: policies people read get followed.
Each links to the controls it evidences and the law or standard behind it. Have management and counsel review before approving."""

POLICIES = [
    {"key": "infosec", "title": "Information Security Policy", "controls": ["GOV-01", "GOV-05"], "basis": "ISO/IEC 27001 cl. 5.2; IT (SPDI) Rules 2011 r.8",
     "body": """# Information Security Policy

**{org}** protects the confidentiality, integrity and availability of the information it holds about students, customers, staff and the organisation itself.

## What we commit to
- Management owns security. A named security lead and a privacy contact are published to all staff.
- Risks are assessed at least every six months and tracked in the risk register until treated or formally accepted.
- Everyone completes security and privacy awareness training when they join and every year after.
- Access is given by role and removed on the day someone leaves.
- Incidents are reported immediately and handled under the Incident Response Policy.

## Who this applies to
All employees, students, contractors and vendors who use our systems or data.

## Review
This policy is reviewed every year, and after any significant incident."""},
    {"key": "acceptable-use", "title": "Acceptable Use Policy", "controls": ["GOV-04", "ACC-03"], "basis": "ISO/IEC 27001 A.5.10",
     "body": """# Acceptable Use Policy

Use of {org}'s systems is for work and study. Personal use is allowed only if it does not put the organisation at risk.

## Always
- Use a strong, unique password and keep it private. Use the password manager provided.
- Lock your screen when you step away.
- Report suspicious e-mails and lost devices to the security lead straight away.

## Never
- Share your account, or use someone else's.
- Install unapproved software or connect unapproved devices to the network.
- Send personal data, card numbers or passwords by e-mail or chat.
- Try to bypass security controls or access data you do not need.

Breaking this policy may lead to disciplinary action and, where the law is broken, to a police complaint."""},
    {"key": "access", "title": "Access Control Policy", "controls": ["ACC-01", "ACC-02", "ACC-04", "ACC-05"], "basis": "ISO/IEC 27001 A.5.15-A.5.18, A.8.2, A.8.5",
     "body": """# Access Control Policy

Access follows **least privilege**: people get only what their role needs.

## Rules
- Every account belongs to one person. Shared accounts are not allowed except where documented and logged.
- Multi-factor authentication is required for administrators, remote access and cloud consoles.
- Access requests are approved by the system owner and recorded.
- Access is reviewed every quarter. Unused and orphan accounts are removed.
- On joining, moving or leaving, access is granted, changed or removed within one working day (leavers: same day).
- Administrator rights are separate from daily accounts and every privileged session is logged.

Failed sign-ins lock the account for a short period. Passwords are at least 10 characters."""},
    {"key": "incident", "title": "Incident Response Policy", "controls": ["DET-04", "DET-06", "PRV-06"], "basis": "CERT-In Directions 28 Apr 2022; DPDP Act 2023 s.8(6) and Rules 2025 r.7",
     "body": """# Incident Response Policy

A security incident is any event that harms or could harm the confidentiality, integrity or availability of {org}'s information or systems.

## Roles
The **incident owner** leads the response. The **security analyst** investigates. The **privacy officer** handles personal data and notifications.

## Deadlines we meet
- **CERT-In:** report reportable incidents within **6 hours** of noticing them.
- **Data Protection Board and affected people:** inform without delay after a personal data breach, with a detailed report within **72 hours**.
- **Payment gateway / acquirer:** immediately, if card data may be involved.

## Steps
Detect and analyse, contain, report, eradicate, recover, then hold a lessons-learned review within 7 days. Preserve evidence before changing anything and keep logs for at least 180 days.

The playbooks in the Procedures section are the working detail for each step."""},
    {"key": "privacy", "title": "Data Protection and Privacy Policy", "controls": ["PRV-01", "PRV-02", "PRV-03", "PRV-04", "PRV-08"], "basis": "DPDP Act 2023 s.5, 6, 8, 11-13",
     "body": """# Data Protection and Privacy Policy

{org} processes personal data lawfully, fairly and only for stated purposes.

## Principles
- **Notice and consent:** we tell people what we collect and why, and ask for consent where the law requires it. Consent can be withdrawn as easily as it was given.
- **Minimisation:** we collect only what we need and keep it only as long as we need it. Data is securely deleted at the end of its retention period.
- **Security:** personal data is protected by access control, encryption and monitoring.
- **Children:** for anyone under 18 we obtain verifiable parental consent and do not track or target them.
- **Rights:** people can ask to access, correct or erase their data and to complain. Requests are answered within the period set by law, and our target is 30 days.
- **Breaches:** handled under the Incident Response Policy.

The privacy contact is published on our website and monitored daily."""},
    {"key": "backup", "title": "Backup and Recovery Policy", "controls": ["CLD-04"], "basis": "ISO/IEC 27001 A.8.13",
     "body": """# Backup and Recovery Policy

We can restore our important systems after data loss, ransomware or an outage.

- Critical data is backed up daily. At least one copy is offline or immutable so ransomware cannot encrypt it.
- Backups are encrypted and stored away from the systems they protect.
- A restore is tested every quarter and the time it took is recorded.
- The recovery time target for critical services is stated by the system owner and reviewed yearly.
- After any recovery, systems are checked for integrity before they reconnect to the network."""},
    {"key": "vendor", "title": "Vendor and Cloud Security Policy", "controls": ["CLD-01", "CLD-05"], "basis": "DPDP Act 2023 s.8(1)-(2); ISO/IEC 27001 A.5.19-A.5.23",
     "body": """# Vendor and Cloud Security Policy

{org} stays responsible for data it gives to vendors and cloud providers.

## Before we sign
Ask for security certifications (ISO/IEC 27001, SOC 2), where data is stored, and how incidents are reported. Record the vendor in the vendor register with its criticality.

## The contract must include
Security obligations, the right to audit, a list of sub-processors, **breach notification within 24 hours**, data return or deletion at exit, and compliance with Indian data protection law.

## While we use them
Apply least-privilege access and MFA, enable logging, and review the vendor at least every year (every six months for critical vendors)."""},
    {"key": "iot", "title": "IoT and Connected Device Policy", "controls": ["IOT-01", "IOT-02", "IOT-03", "IOT-05"], "basis": "ISO/IEC 27001 A.8.9, A.8.22",
     "body": """# IoT and Connected Device Policy

Cameras, sensors, door controllers and other connected devices are registered, isolated and kept up to date.

- Every device is in the inventory with an owner, location and support end date.
- Default passwords are changed before a device is connected. Each device has its own credentials.
- IoT devices sit on a **separate network** and may reach only the destinations they need.
- Firmware updates are applied within 30 days and must be signed by the manufacturer.
- Devices that collect personal data (video, location, access logs) follow the Data Protection and Privacy Policy.
- Retired devices are wiped and their credentials revoked before disposal."""},
]
