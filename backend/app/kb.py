"""Knowledge base: domains, risks, controls, laws and procedures.

Structure follows the faculty brief (cloud, IoT, network, intrusion detection, e-mail, e-commerce,
legal compliance, privacy) and the framework chapters of Godbole, *Information Systems Security* (2nd ed.).
Legal items are educational summaries: verify against the official text before relying on them.
"""

LEVELS = ["Not in place", "Ad hoc", "Defined", "Managed", "Optimised"]
MATURITY = ["Performed informally", "Planned & tracked", "Well defined", "Quantitatively controlled", "Continuously improving"]

DOMAINS = {
    "governance": {"name": "Governance & Risk", "chapter": "Ch. 22-25 Frameworks, ISO 27001, Metrics"},
    "access": {"name": "Identity & Access", "chapter": "Ch. 11 Biometrics, Ch. 21 OS Security"},
    "network": {"name": "Network Security", "chapter": "Ch. 12 Network Security"},
    "intrusion": {"name": "Detection & Response", "chapter": "Ch. 15 Intrusion Detection"},
    "cloud": {"name": "Cloud Security", "chapter": "Ch. 7 Security in Cloud Computing"},
    "iot": {"name": "IoT Security", "chapter": "Ch. 10 IoT & Smart Cities"},
    "email": {"name": "E-mail & Messaging", "chapter": "Ch. 18 Security of E-mail Systems"},
    "ecommerce": {"name": "E-Commerce & Payments", "chapter": "Ch. 19 Security of E-Commerce"},
    "privacy": {"name": "Privacy & Data Protection", "chapter": "Ch. 27, 28, 33 Privacy"},
    "physical": {"name": "Physical & People", "chapter": "Ch. 35-36 Physical Security, Ch. 30 Staffing"},
}

TAGS = {
    "cloud": "Uses cloud / SaaS services",
    "iot": "Operates IoT / connected devices",
    "email": "Relies on e-mail",
    "ecommerce": "Sells or takes fees online",
    "payments": "Handles card / UPI payments",
    "personal_data": "Stores personal data",
    "children_data": "Processes children's data (under 18)",
    "health_data": "Processes health records",
    "remote_access": "Staff / customers access remotely",
    "third_party": "Uses third-party processors / vendors",
    "web_app": "Runs public web applications",
    "byod": "Bring-your-own-device / campus Wi-Fi",
}

PROFILES = {
    "college": {"label": "College / University", "size": "medium",
                "tags": ["cloud", "iot", "email", "ecommerce", "payments", "personal_data", "children_data",
                         "remote_access", "third_party", "web_app", "byod"],
                "blurb": "Smart-campus IoT, LMS/ERP in the cloud, student data, online fee payments."},
    "retailer": {"label": "Online Retailer", "size": "small",
                 "tags": ["cloud", "iot", "email", "ecommerce", "payments", "personal_data", "third_party", "web_app"],
                 "blurb": "Web shop, payment gateway, POS terminals and warehouse sensors."},
    "clinic": {"label": "Healthcare Provider", "size": "small",
               "tags": ["cloud", "iot", "email", "personal_data", "health_data", "remote_access", "third_party", "web_app"],
               "blurb": "Patient records, connected medical devices, tele-consultation."},
}


def _c(id, domain, title, question, ctype, effort, weight, iso, guide):
    return dict(id=id, domain=domain, title=title, question=question, type=ctype, effort=effort,
                weight=weight, iso=iso, guide=guide)


CONTROLS = [
    _c("GOV-01", "governance", "Information security policy", "Is a security policy approved by management and reviewed yearly?", "organisational", 1, 2, "A.5.1", "Publish a short policy set (acceptable use, access, data classification) owned by senior management."),
    _c("GOV-02", "governance", "Asset inventory & classification", "Is there an inventory of systems, cloud services and IoT devices with data classification?", "organisational", 3, 3, "A.5.9, A.5.12", "Start with a spreadsheet: owner, location, data class, criticality. Automate discovery later."),
    _c("GOV-03", "governance", "Risk assessment process", "Are risks formally assessed, scored and tracked to treatment?", "organisational", 2, 2, "6.1.2", "Maintain a risk register reviewed quarterly (this tool)."),
    _c("GOV-04", "governance", "Security awareness training", "Do all staff and students receive security and privacy awareness training?", "organisational", 2, 3, "A.6.3", "Onboarding module plus quarterly phishing drills."),
    _c("GOV-05", "governance", "Defined security roles", "Are a security lead, DPO / privacy contact and incident owner named?", "organisational", 1, 2, "A.5.2", "Name owners and deputies; publish contacts."),
    _c("GOV-06", "governance", "Audit & security metrics", "Are internal audits run and metrics reported to management?", "organisational", 3, 2, "9.2, 9.3", "Track maturity, open risks, MTTD/MTTR; review twice a year."),

    _c("ACC-01", "access", "Multi-factor authentication", "Is MFA enforced for admins, remote access and cloud consoles?", "technical", 2, 3, "A.8.5", "Enforce TOTP or FIDO2 keys for all privileged and remote logins."),
    _c("ACC-02", "access", "Least privilege & access review", "Is access role-based with periodic recertification?", "technical", 3, 3, "A.5.15, A.5.18", "Define roles, review quarterly, remove unused accounts."),
    _c("ACC-03", "access", "Password policy & lockout", "Are strong passwords, breach checks and account lockout enforced?", "technical", 1, 2, "A.5.17", "Length over complexity, lockout after repeated failures, password manager."),
    _c("ACC-04", "access", "Joiner-mover-leaver process", "Is access granted and removed through a documented JML process?", "organisational", 2, 2, "A.5.16", "Tie accounts to HR / admissions records; disable on exit the same day."),
    _c("ACC-05", "access", "Privileged access management", "Are admin sessions separated, approved and logged?", "technical", 4, 2, "A.8.2", "Use separate admin accounts and just-in-time elevation."),
    _c("ACC-06", "access", "Endpoint hardening & patching", "Are OS images hardened and patched within defined time-frames?", "technical", 3, 3, "A.8.8, A.8.9", "CIS baselines, automatic updates, critical patches within 14 days."),

    _c("NET-01", "network", "Segmentation & DMZ", "Is the network segmented (users, servers, guest, IoT) with a DMZ for public services?", "technical", 4, 3, "A.8.22", "Create VLANs and zone firewalls; place public services in a DMZ."),
    _c("NET-02", "network", "Firewall policy review", "Is firewall policy default-deny and reviewed regularly?", "technical", 2, 3, "A.8.20, A.8.21", "Quarterly rule review; remove 'any-any' rules."),
    _c("NET-03", "network", "Secure remote access", "Is remote access via VPN / zero-trust with MFA (no exposed RDP/SSH)?", "technical", 3, 3, "A.8.20", "Close inbound admin ports; publish services through a gateway."),
    _c("NET-04", "network", "Wi-Fi security", "Is Wi-Fi WPA3 / 802.1X with isolated guest networks?", "technical", 2, 2, "A.8.20", "Enterprise Wi-Fi for staff, captive-portal guest network isolated."),
    _c("NET-05", "network", "DDoS & WAF protection", "Are rate limiting, a WAF or DDoS protection in front of public services?", "technical", 3, 2, "A.8.20", "CDN/WAF with rate limits and bot rules."),

    _c("DET-01", "intrusion", "Central logging & time sync", "Are logs centralised, time-synchronised (NTP) and kept for 180 days?", "technical", 3, 3, "A.8.15, A.8.17", "Forward logs to a SIEM, sync clocks to NIC/NPL NTP, retain 180 days in India."),
    _c("DET-02", "intrusion", "IDS / IPS monitoring", "Is network and host intrusion detection deployed and tuned?", "technical", 4, 2, "A.8.16", "Deploy Suricata/Snort at the perimeter and on key segments."),
    _c("DET-03", "intrusion", "SIEM alert triage", "Are alerts correlated and triaged with defined response times?", "technical", 4, 3, "A.8.16", "Define severity SLAs and an on-call rota (this tool's SIEM)."),
    _c("DET-04", "intrusion", "Incident response plan", "Is there a documented incident response plan, tested at least yearly?", "organisational", 2, 3, "A.5.24-A.5.26", "Use the generated playbooks; run a tabletop exercise."),
    _c("DET-05", "intrusion", "Vulnerability & penetration testing", "Are vulnerabilities scanned monthly and penetration tests run yearly?", "technical", 3, 2, "A.8.8", "Authenticated scans, track against NVD, retest after fixes."),
    _c("DET-06", "intrusion", "CERT-In reporting procedure", "Is there a named contact and a tested procedure to report incidents to CERT-In within 6 hours?", "organisational", 1, 3, "A.5.5, A.5.24", "Register a point of contact; keep the report form pre-filled."),

    _c("CLD-01", "cloud", "Provider due diligence", "Are cloud providers assessed (certifications, data residency, shared responsibility)?", "organisational", 2, 2, "A.5.23", "Record who secures what; prefer providers with ISO 27001 / SOC 2."),
    _c("CLD-02", "cloud", "Encryption at rest & in transit", "Is data encrypted at rest and in transit with managed keys?", "technical", 3, 3, "A.8.24", "AES-256 at rest, TLS 1.2+ in transit, keys in a KMS."),
    _c("CLD-03", "cloud", "Cloud IAM & configuration scanning", "Are cloud permissions least-privilege and configurations scanned (no public storage)?", "technical", 3, 3, "A.8.9", "Enable a CSPM tool; block public buckets by policy."),
    _c("CLD-04", "cloud", "Tested backups", "Are backups encrypted, immutable/offline and restore-tested?", "technical", 2, 3, "A.8.13", "3-2-1 rule; test a restore every quarter."),
    _c("CLD-05", "cloud", "Vendor security clauses", "Do vendor contracts include security, audit and breach-notification clauses?", "organisational", 2, 2, "A.5.20", "Standard security addendum and data-processing agreement."),

    _c("IOT-01", "iot", "Device inventory & unique credentials", "Are all IoT devices inventoried with unique non-default credentials?", "technical", 2, 3, "A.5.9, A.8.5", "Change defaults on enrolment; store secrets in a vault."),
    _c("IOT-02", "iot", "Signed firmware updates", "Are devices updated with signed firmware on a defined schedule?", "technical", 4, 2, "A.8.8", "Enable verified OTA; reject unsigned images."),
    _c("IOT-03", "iot", "IoT network isolation", "Are IoT devices on isolated VLANs with restricted outbound access?", "technical", 2, 3, "A.8.22", "Dedicated VLAN, allow-list outbound destinations."),
    _c("IOT-04", "iot", "Authenticated telemetry", "Is device telemetry authenticated and integrity-protected (TLS / HMAC, replay protection)?", "technical", 3, 3, "A.8.24", "Sign every message with timestamp + nonce (this tool's ingest API)."),
    _c("IOT-05", "iot", "Device lifecycle management", "Is there a process for patching, retiring and wiping devices?", "organisational", 3, 2, "A.7.14", "Track end-of-support dates; wipe before disposal."),

    _c("EML-01", "email", "SPF, DKIM & DMARC", "Are SPF, DKIM and DMARC (enforce) configured for all mail domains?", "technical", 2, 3, "A.5.14", "Publish records; move DMARC from none to quarantine to reject."),
    _c("EML-02", "email", "Mail gateway filtering", "Is inbound mail filtered for phishing, malware and malicious links?", "technical", 2, 3, "A.8.7", "Gateway with attachment sandboxing and URL rewriting."),
    _c("EML-03", "email", "Phishing reporting & drills", "Can users report phishing in one click, with regular drills?", "organisational", 2, 2, "A.6.3", "Report button, monthly simulations, no-blame culture."),
    _c("EML-04", "email", "Sensitive-data e-mail controls", "Are DLP, TLS and retention rules applied to e-mail with sensitive data?", "technical", 3, 2, "A.5.14", "DLP rules for ID / card / health data; enforce TLS."),

    _c("ECO-01", "ecommerce", "Card data minimisation (PCI)", "Do you use a hosted payment page / tokenisation and never store PAN or CVV?", "technical", 3, 3, "A.8.24", "Redirect to the gateway; store only token + last 4."),
    _c("ECO-02", "ecommerce", "TLS & session security", "Is TLS 1.2+ with HSTS and secure cookies enforced on all sites?", "technical", 1, 2, "A.8.24", "HSTS, Secure + HttpOnly + SameSite cookies."),
    _c("ECO-03", "ecommerce", "Secure development & WAF", "Are OWASP Top-10 defences tested and a WAF in place?", "technical", 3, 3, "A.8.25-A.8.29", "Parameterised queries, output encoding, CSP; test before release."),
    _c("ECO-04", "ecommerce", "Fraud monitoring", "Are velocity / anomaly fraud rules and 3-D Secure / OTP in place?", "technical", 3, 2, "A.8.16", "Limit card attempts, alert on card testing."),
    _c("ECO-05", "ecommerce", "Order integrity & non-repudiation", "Are orders and receipts integrity-protected and auditable?", "technical", 2, 1, "A.8.15", "Digitally sign receipts; keep tamper-evident logs."),

    _c("PRV-01", "privacy", "Data inventory & flow map", "Do you know what personal data you hold, where it flows and why?", "organisational", 3, 3, "A.5.34", "Record of processing: data, purpose, system, processor, retention."),
    _c("PRV-02", "privacy", "Notice & consent management", "Is clear notice given and valid, withdrawable consent recorded?", "organisational", 2, 3, "A.5.34", "Itemised notice, consent log, easy withdrawal."),
    _c("PRV-03", "privacy", "Data principal rights workflow", "Can people access, correct and erase their data within defined SLAs?", "organisational", 3, 2, "A.5.34", "Request intake, identity check, 30-day SLA."),
    _c("PRV-04", "privacy", "Retention & secure deletion", "Is there a retention schedule with secure deletion?", "technical", 3, 2, "A.8.10", "Per-data retention timers and certified wiping."),
    _c("PRV-05", "privacy", "Children's data safeguards", "Is verifiable parental consent obtained and tracking of children avoided?", "organisational", 3, 3, "A.5.34", "Guardian verification flow; disable tracking for minors."),
    _c("PRV-06", "privacy", "Breach notification procedure", "Is there a procedure to notify the Board and affected people of a data breach?", "organisational", 2, 3, "A.5.24", "Templates and an approval chain (generated in Procedures)."),
    _c("PRV-07", "privacy", "Privacy by design & masking", "Are DPIAs, minimisation and masking applied to new systems?", "technical", 3, 2, "A.8.11", "Mask data in non-production; collect only what is needed."),
    _c("PRV-08", "privacy", "Grievance officer & contact", "Is a grievance / privacy contact published and monitored?", "organisational", 1, 2, "A.5.34", "Publish an email and response SLA."),
    _c("PHY-01", "physical", "Physical access control", "Are server rooms, network cabinets and wiring closets locked, with access logged and reviewed?", "technical", 2, 2, "A.7.1, A.7.2", "Badge or key log, visitor register, CCTV on entrances, and a short list of who may enter."),
    _c("PHY-02", "physical", "Equipment and environmental protection", "Are critical systems protected against power loss, fire, flooding and theft (UPS, fire suppression, CCTV)?", "technical", 3, 2, "A.7.5, A.7.8, A.7.11", "UPS and generator for core systems, fire detection, raised or protected equipment, tested yearly."),
    _c("PHY-03", "physical", "Secure disposal and lost devices", "Are devices wiped before disposal and can lost or stolen devices be locked or wiped remotely?", "technical", 2, 2, "A.7.10, A.7.14", "Full-disk encryption, mobile device management with remote wipe, certified wiping before disposal."),
    _c("HR-01", "physical", "Screening and terms of employment", "Are staff screened and bound by confidentiality and security terms in their contracts?", "organisational", 1, 2, "A.6.1, A.6.2, A.6.6", "Background checks proportionate to the role, confidentiality clauses, and security duties in the contract."),
    _c("HR-02", "physical", "Remote working and event reporting", "Are remote-working rules in place and can staff report security events easily?", "organisational", 2, 2, "A.6.7, A.6.8", "Short remote-working rules (VPN, screen lock, public Wi-Fi) and one-click reporting channel."),
]


def _r(id, domain, title, desc, when, L, I, controls, laws=(), attack=""):
    return dict(id=id, domain=domain, title=title, desc=desc, when=list(when), L=L, I=I,
                controls=list(controls), laws=list(laws), attack=attack)


RISKS = [
    _r("RSK-CLD-01", "cloud", "Misconfigured cloud storage exposes data", "Public buckets or open shares leak personal and business records.", ["cloud"], 4, 5, ["CLD-03", "CLD-02", "GOV-02"], ["DPDP-S8-5", "DPDP-S8-6"], "T1530 Data from Cloud Storage"),
    _r("RSK-CLD-02", "cloud", "Cloud admin account takeover", "A stolen admin credential gives an attacker full control of cloud resources.", ["cloud"], 3, 5, ["ACC-01", "ACC-05", "CLD-03"], ["DPDP-S8-5"], "T1078 Valid Accounts"),
    _r("RSK-CLD-03", "cloud", "Provider outage / data-residency breach", "Downtime or data stored outside permitted regions halts services or breaches obligations.", ["cloud"], 3, 4, ["CLD-01", "CLD-04", "CLD-05"], ["CERTIN-LOGS"]),
    _r("RSK-CLD-04", "cloud", "Ransomware encrypts data and backups", "Malware encrypts production data; weak backups force a ransom decision.", [], 3, 5, ["CLD-04", "DET-04", "ACC-06"], ["CERTIN-6H"], "T1486 Data Encrypted for Impact"),
    _r("RSK-CLD-05", "cloud", "Shadow IT / unmanaged SaaS", "Staff adopt unapproved services that hold organisational data.", ["cloud"], 4, 3, ["GOV-02", "CLD-05"], []),

    _r("RSK-IOT-01", "iot", "Default or weak device credentials", "Devices with factory passwords are enrolled in botnets or accessed directly.", ["iot"], 4, 4, ["IOT-01", "IOT-03"], [], "T1078 Valid Accounts"),
    _r("RSK-IOT-02", "iot", "Unpatched firmware exploited", "Known firmware flaws let attackers run code on devices.", ["iot"], 4, 4, ["IOT-02", "IOT-05"], [], "T1190 Exploit Public-Facing Application"),
    _r("RSK-IOT-03", "iot", "Spoofed or rogue device injects false data", "An attacker impersonates a sensor or adds an unregistered device.", ["iot"], 3, 4, ["IOT-04", "IOT-01", "DET-03"], [], "T1200 Hardware Additions"),
    _r("RSK-IOT-04", "iot", "Cameras and sensors expose personal data", "Video, location and access logs collected by devices leak or are over-collected.", ["iot"], 3, 4, ["IOT-03", "PRV-07", "PRV-01"], ["DPDP-S8-5", "DPDP-S5-6"]),
    _r("RSK-IOT-05", "iot", "IoT device used as a pivot into the network", "A compromised device becomes a foothold to reach servers.", ["iot"], 3, 5, ["IOT-03", "NET-01"], [], "T1021 Remote Services"),

    _r("RSK-NET-01", "network", "Flat network enables lateral movement", "One compromised host can reach every system.", [], 4, 4, ["NET-01", "NET-02"], [], "T1021 Remote Services"),
    _r("RSK-NET-02", "network", "Misconfigured firewall / exposed services", "Open management ports or any-any rules expose internal services.", [], 4, 4, ["NET-02", "DET-05"], [], "T1046 Network Service Discovery"),
    _r("RSK-NET-03", "network", "DDoS takes public services offline", "Traffic floods exhaust web, API or payment endpoints.", ["web_app", "ecommerce"], 3, 4, ["NET-05", "DET-02"], ["CERTIN-6H"], "T1498 Network Denial of Service"),
    _r("RSK-NET-04", "network", "Rogue Wi-Fi and man-in-the-middle", "Weak or spoofed wireless networks allow credential interception.", ["byod", "remote_access"], 3, 3, ["NET-04", "NET-03"], [], "T1557 Adversary-in-the-Middle"),
    _r("RSK-NET-05", "network", "Insecure remote access", "Exposed RDP/SSH or VPN without MFA is brute-forced.", ["remote_access"], 4, 5, ["NET-03", "ACC-01"], [], "T1110 Brute Force"),

    _r("RSK-DET-01", "intrusion", "Intrusion goes undetected", "Without logging and monitoring, attackers dwell for weeks.", [], 4, 5, ["DET-01", "DET-02", "DET-03"], ["CERTIN-LOGS"], "T1078 Valid Accounts"),
    _r("RSK-DET-02", "intrusion", "Slow response / missed 6-hour CERT-In deadline", "No rehearsed process means late reporting and penalties.", [], 3, 4, ["DET-04", "DET-06"], ["CERTIN-6H"]),
    _r("RSK-DET-03", "intrusion", "Insider misuse of privileged access", "Staff with broad rights copy or alter data.", [], 3, 4, ["ACC-05", "ACC-02", "DET-01"], ["ITA-S43"], "T1078 Valid Accounts"),
    _r("RSK-DET-04", "intrusion", "Known vulnerabilities left unpatched", "Public CVEs are exploited before patches are applied.", [], 5, 4, ["DET-05", "ACC-06"], [], "T1190 Exploit Public-Facing Application"),

    _r("RSK-EML-01", "email", "Phishing leads to credential theft", "Staff or students enter credentials on a look-alike site.", ["email"], 5, 4, ["EML-01", "EML-02", "EML-03", "ACC-01", "GOV-04"], ["ITA-S66"], "T1566 Phishing"),
    _r("RSK-EML-02", "email", "Spoofed sender / business e-mail compromise", "Without DMARC, attackers impersonate management to redirect payments.", ["email"], 3, 4, ["EML-01", "EML-02"], ["ITA-S66"], "T1566 Phishing"),
    _r("RSK-EML-03", "email", "Malware via attachments", "Macro or script attachments install malware.", ["email"], 4, 4, ["EML-02", "ACC-06"], [], "T1566 Phishing"),
    _r("RSK-EML-04", "email", "Sensitive data sent to the wrong recipient", "Personal data is mis-sent or forwarded externally.", ["email", "personal_data"], 4, 3, ["EML-04", "GOV-04"], ["DPDP-S8-5"]),

    _r("RSK-ECO-01", "ecommerce", "Card data theft or storage of PAN", "Skimming scripts or stored card numbers expose payment data.", ["payments"], 3, 5, ["ECO-01", "ECO-03"], ["PCI-DSS", "RBI-TOKEN"]),
    _r("RSK-ECO-02", "ecommerce", "Web application attacks (SQLi, XSS)", "Injection or broken access control exposes customer data.", ["web_app"], 4, 5, ["ECO-03", "NET-05"], ["PCI-DSS", "DPDP-S8-5"], "T1190 Exploit Public-Facing Application"),
    _r("RSK-ECO-03", "ecommerce", "Payment fraud and card testing", "Bots test stolen cards or take over accounts.", ["ecommerce", "payments"], 4, 4, ["ECO-04", "ACC-03"], ["PCI-DSS"], "T1657 Financial Theft"),
    _r("RSK-ECO-04", "ecommerce", "Order tampering and repudiation", "Orders or receipts are altered or disputed without evidence.", ["ecommerce"], 2, 3, ["ECO-05"], ["ECOM-RULES"]),
    _r("RSK-ECO-05", "ecommerce", "Weak transport security and session hijack", "Missing TLS/HSTS or insecure cookies allow interception.", ["web_app"], 3, 4, ["ECO-02"], ["PCI-DSS"], "T1557 Adversary-in-the-Middle"),

    _r("RSK-PRV-01", "privacy", "Breach without timely notification", "A personal data breach is not reported to the Board and individuals.", ["personal_data"], 3, 5, ["PRV-06", "DET-06", "PRV-01"], ["DPDP-S8-6", "DPDP-R7"]),
    _r("RSK-PRV-02", "privacy", "Processing without valid notice or consent", "Data is collected without clear purpose or consent.", ["personal_data"], 4, 4, ["PRV-02"], ["DPDP-S5-6"]),
    _r("RSK-PRV-03", "privacy", "Children's data without parental consent", "Minors' data is processed or tracked unlawfully.", ["children_data"], 4, 5, ["PRV-05"], ["DPDP-S9"]),
    _r("RSK-PRV-04", "privacy", "Data retained longer than needed", "No erasure after purpose is served.", ["personal_data"], 4, 3, ["PRV-04", "PRV-03"], ["DPDP-S8-7"]),
    _r("RSK-PRV-05", "privacy", "Health records exposed", "Sensitive health data leaks through weak access control.", ["health_data"], 3, 5, ["CLD-02", "ACC-02", "PRV-07"], ["ABDM-HDM", "DPDP-S8-5", "HIPAA-REF"]),
    _r("RSK-PRV-06", "privacy", "Data principal rights not honoured", "Access, correction or erasure requests go unanswered.", ["personal_data"], 3, 3, ["PRV-03", "PRV-08"], ["DPDP-S11-13"]),
    _r("RSK-PRV-07", "privacy", "Third-party processor mishandles data", "A vendor leaks or misuses data entrusted to it.", ["third_party"], 3, 4, ["CLD-05", "PRV-01"], ["DPDP-S8-5", "SPDI-R8"]),

    _r("RSK-GOV-01", "governance", "No ownership or policy: ad hoc security", "Security depends on individuals, with no accountable owner.", [], 4, 3, ["GOV-01", "GOV-05", "GOV-03"], ["SPDI-R8"]),
    _r("RSK-GOV-02", "governance", "Untrained staff cause incidents", "Human error is the leading root cause of breaches.", [], 5, 3, ["GOV-04"], []),
    _r("RSK-GOV-03", "governance", "Poor asset visibility", "Unknown systems and data cannot be protected.", [], 4, 3, ["GOV-02"], []),
    _r("RSK-PHY-01", "physical", "Unauthorised physical access to server or network rooms", "Someone with physical access can plug in, copy or tamper with equipment, bypassing network controls.", [], 3, 4, ["PHY-01", "DET-01"], ["ITA-S43"]),
    _r("RSK-PHY-02", "physical", "Theft or loss of devices holding data", "Laptops, phones and drives are lost or stolen with unencrypted personal data.", [], 4, 3, ["PHY-03", "CLD-02", "ACC-06"], ["DPDP-S8-5"]),
    _r("RSK-PHY-03", "physical", "Fire, flood or power failure damages systems", "A site event destroys or interrupts critical equipment and local backups.", [], 2, 5, ["PHY-02", "CLD-04"], []),
    _r("RSK-GOV-04", "governance", "Insider risk from weak screening and leaving process", "Staff or contractors are not vetted or their access is not removed when they leave.", [], 3, 4, ["HR-01", "ACC-04", "HR-02"], ["ITA-S43"]),
]


def _legal_content() -> dict:
    import json
    from pathlib import Path

    return json.loads((Path(__file__).parent / "legal_data.json").read_text(encoding="utf-8"))


LEGAL_META = {k: v for k, v in _legal_content().items() if k not in ("laws", "exposure", "faq", "clocks")}
LEGAL_CLOCKS = _legal_content()["clocks"]  # the deadlines the app counts down, with their legal basis and when each came into force
LAWS = _legal_content()["laws"]  # maintained in legal_data.json with version, review date and changelog


def _p(id, title, purpose, trigger, steps, controls=(), laws=()):
    return dict(id=id, title=title, purpose=purpose, trigger=trigger, steps=[dict(phase=a, step=b, owner=c, sla=d) for a, b, c, d in steps],
                controls=list(controls), laws=list(laws))


PROCEDURES = [
    _p("PRO-IR", "Incident Response", "Contain and recover from security incidents with evidence preserved.", "Critical SIEM alert or any suspected compromise.", [
        ("Detect & Analyse", "Confirm the alert, scope affected systems and accounts, classify severity", "Security analyst", "30 min"),
        ("Detect & Analyse", "Preserve evidence: snapshot logs, export the signed audit trail", "Security analyst", "1 h"),
        ("Contain", "Isolate affected hosts / revoke sessions and credentials", "Incident owner", "1 h"),
        ("Contain", "Block malicious IPs / domains at the firewall and mail gateway", "Network admin", "1 h"),
        ("Report", "Decide whether CERT-In reporting applies and file within 6 hours", "Incident owner", "6 h"),
        ("Eradicate", "Remove malware, close the entry point, patch the vulnerability", "System admin", "24 h"),
        ("Recover", "Restore from clean backups, monitor closely for re-infection", "System admin", "48 h"),
        ("Learn", "Hold a lessons-learned review and update controls and the risk register", "Security lead", "7 d"),
    ], ["DET-04", "DET-03"], ["CERTIN-6H"]),
    _p("PRO-BREACH", "Personal Data Breach Notification", "Meet DPDP breach intimation duties and keep affected people informed.", "Confirmed or suspected personal data breach.", [
        ("Assess", "Determine what personal data, how many people and what harm is likely", "Privacy officer", "4 h"),
        ("Notify", "Intimate the Data Protection Board without delay", "Privacy officer", "ASAP"),
        ("Notify", "Inform each affected person: what happened, risks, what they can do, contact", "Privacy officer", "ASAP"),
        ("Report", "Submit the detailed report to the Board (cause, mitigation, findings)", "Privacy officer", "72 h"),
        ("Close", "Record the breach, remediation and evidence in the breach register", "Privacy officer", "7 d"),
    ], ["PRV-06"], ["DPDP-S8-6", "DPDP-R7"]),
    _p("PRO-ACCESS", "Access Review & Joiner-Mover-Leaver", "Keep access aligned with job roles.", "Quarterly, and on every joiner / mover / leaver event.", [
        ("Joiner", "Create accounts from the HR / admissions record with role-based access", "IT admin", "1 d"),
        ("Mover", "Remove old-role access before granting new access", "Line manager", "2 d"),
        ("Leaver", "Disable all accounts and recover devices on the last day", "IT admin", "Same day"),
        ("Review", "Owners recertify access lists; remove unused and orphan accounts", "System owners", "Quarterly"),
    ], ["ACC-02", "ACC-04"], ["ITA-S43"]),
    _p("PRO-VENDOR", "Cloud & Vendor Risk Management", "Assess and monitor third parties that touch data.", "Before onboarding and yearly.", [
        ("Assess", "Collect certifications (ISO 27001, SOC 2) and data-residency details", "Procurement", "2 w"),
        ("Contract", "Include security, audit, sub-processor and breach-notification clauses", "Legal", "2 w"),
        ("Configure", "Apply least-privilege roles, MFA and encryption on the service", "System admin", "1 w"),
        ("Monitor", "Review access logs and scan configuration for drift", "Security analyst", "Monthly"),
        ("Exit", "Retrieve and delete data, revoke access at contract end", "System owner", "30 d"),
    ], ["CLD-01", "CLD-03", "CLD-05"], ["DPDP-S8-5", "SPDI-R8"]),
    _p("PRO-IOT", "IoT Device Lifecycle", "Manage devices securely from purchase to disposal.", "New device, firmware release, or end of life.", [
        ("Onboard", "Register the device, issue a unique secret, place it on the IoT VLAN", "IT admin", "1 d"),
        ("Operate", "Verify signed telemetry; alert on unknown or silent devices", "Security analyst", "Continuous"),
        ("Patch", "Apply signed firmware updates on schedule", "IT admin", "30 d"),
        ("Respond", "Quarantine a device showing spoofing or integrity failures", "Security analyst", "1 h"),
        ("Retire", "Revoke credentials and wipe data before disposal", "IT admin", "On retirement"),
    ], ["IOT-01", "IOT-04", "IOT-05"], []),
    _p("PRO-PHISH", "Phishing Report & Response", "Contain credential theft quickly.", "User reports or the SIEM detects a phishing click chain.", [
        ("Report", "User reports the message with one click", "Any user", "Immediate"),
        ("Analyse", "Check headers (SPF/DKIM/DMARC) and links; search for other recipients", "Security analyst", "30 min"),
        ("Contain", "Remove the mail from all inboxes; block sender and URL", "Mail admin", "1 h"),
        ("Contain", "Reset credentials and revoke sessions of anyone who clicked", "IT admin", "1 h"),
        ("Learn", "Share an awareness note; tune filters", "Security lead", "3 d"),
    ], ["EML-01", "EML-03"], ["ITA-S66"]),
    _p("PRO-DR", "Backup & Disaster Recovery", "Restore services after outage or ransomware.", "Data loss, ransomware or provider outage.", [
        ("Prepare", "Take encrypted backups and keep one offline / immutable copy", "System admin", "Daily"),
        ("Test", "Run a restore test and record the recovery time", "System admin", "Quarterly"),
        ("Respond", "Declare disaster, activate the recovery team and communications", "Incident owner", "1 h"),
        ("Recover", "Restore in priority order; validate integrity before reconnecting", "System admin", "RTO"),
    ], ["CLD-04"], ["CERTIN-6H"]),
    _p("PRO-DSR", "Data Principal Requests", "Handle access, correction and erasure requests.", "A person submits a request.", [
        ("Intake", "Log the request and verify the requester's identity", "Privacy officer", "2 d"),
        ("Fulfil", "Locate the data across systems (data inventory) and act", "System owners", "20 d"),
        ("Respond", "Reply with the outcome and the grievance route", "Privacy officer", "30 d"),
    ], ["PRV-03", "PRV-08"], ["DPDP-S11-13"]),
]

CONTROL_INDEX = {c["id"]: c for c in CONTROLS}
RISK_INDEX = {r["id"]: r for r in RISKS}
LAW_INDEX = {x["id"]: x for x in LAWS}
PROC_INDEX = {p["id"]: p for p in PROCEDURES}
