"""Checklist content: cloud configuration (syllabus ch.7), e-commerce/PCI DSS v4.0, and an internal ISMS audit (ISO 27001 clauses 4-10).
Paraphrased and indicative. They support a self-assessment; they are not a certification or a QSA report."""

STATUSES = ("yes", "partial", "no", "na")

CHECKLISTS = {
    "cloud": {
        "title": "Cloud configuration review",
        "sub": "Shared-responsibility checks for IaaS/SaaS (syllabus chapter 7). You secure what you configure.",
        "items": [
            ("iam-mfa", "MFA on every human account, hardware keys for administrators", "Stolen passwords are the most common cloud entry point.", "ACC-01"),
            ("iam-root", "Root or owner account unused, with MFA and no access keys", "Break-glass only; alert on any use.", "ACC-01"),
            ("iam-least", "Roles follow least privilege; no wildcard (*) permissions", "Review unused permissions quarterly.", "ACC-02"),
            ("iam-keys", "Long-lived access keys are rotated or replaced by short-lived roles", "Keys in code repositories are scraped within minutes.", "ACC-02"),
            ("st-public", "No storage bucket or blob container is publicly readable unless intended", "Block public access at account level.", "CLD-03"),
            ("st-enc", "Data encrypted at rest with managed or customer keys", "Customer-managed keys give you revocation.", "CLD-02"),
            ("net-sg", "No security group allows 0.0.0.0/0 on SSH, RDP or database ports", "Use a bastion or VPN.", "NET-01"),
            ("net-tls", "TLS 1.2+ enforced on all public endpoints", "Disable legacy protocols.", "ECO-02"),
            ("log-on", "Audit logging (control plane and data access) is on and sent to a separate account", "Attackers delete local logs first.", "DET-01"),
            ("log-alert", "Alerts exist for root use, policy changes and public-access changes", "Feed them into the SIEM.", "DET-03"),
            ("bk-offsite", "Backups are immutable or offline and restore-tested", "Ransomware targets online backups.", "CLD-04"),
            ("cfg-scan", "Configuration drift is scanned (CIS benchmark or cloud security posture tool)", "Automate; manual reviews miss changes.", "DET-05"),
            ("data-loc", "Personal data location and cross-border transfer are documented", "DPDP s.16 allows restriction by notification.", "PRV-01"),
            ("vendor-sec", "Provider certifications and the shared-responsibility matrix are on file", "Request ISO 27001, SOC 2 reports.", "CLD-01"),
        ],
    },
    "pci": {
        "title": "E-commerce and card payments (PCI DSS v4.0)",
        "sub": "High-level self-check across the twelve requirements. Using a hosted payment page keeps card data off your systems and shrinks scope.",
        "items": [
            ("r1", "Req 1: Network security controls separate the card environment from everything else", "Segmentation reduces audit scope.", "NET-01"),
            ("r2", "Req 2: Vendor default passwords and settings are removed", "Applies to payment terminals, routers, databases.", "NET-02"),
            ("r3", "Req 3: Stored card data is minimised, and PAN is unreadable (never store CVV)", "Tokenise through the gateway.", "CLD-02"),
            ("r4", "Req 4: Card data is encrypted in transit over open networks", "TLS 1.2+ only.", "ECO-02"),
            ("r5", "Req 5: Anti-malware runs on systems in scope, with phishing protection", "Includes email controls.", "ACC-06"),
            ("r6", "Req 6: Secure development and a patch process; web app protected (WAF or code review)", "Fix critical patches within a month.", "DET-05"),
            ("r6e", "Req 6.4.3: Every script on payment pages is inventoried and authorised", "Defends against skimming (Magecart).", "ECO-03"),
            ("r7", "Req 7: Access to card data is need-to-know", "Role-based, documented.", "ACC-02"),
            ("r8", "Req 8: Unique IDs and MFA for all access into the card environment", "No shared accounts.", "ACC-01"),
            ("r9", "Req 9: Physical access to systems and media is restricted and logged", "Includes POS devices.", "PHY-01"),
            ("r10", "Req 10: Access to systems and card data is logged and reviewed daily", "Time-synchronised logs.", "DET-01"),
            ("r11", "Req 11: Quarterly vulnerability scans and annual penetration tests", "Includes change detection on payment pages.", "DET-05"),
            ("r12", "Req 12: An information security policy and incident plan cover payments", "Annual risk assessment and staff training.", "GOV-01"),
        ],
    },
    "audit": {
        "title": "Internal ISMS audit (ISO 27001 clauses 4 to 10)",
        "sub": "Evidence-based checks an internal auditor walks through before a certification audit.",
        "items": [
            ("c4-1", "4: Context, interested parties and ISMS scope are documented", "", "GOV-01"),
            ("c5-1", "5: Top management has approved the security policy and assigned roles", "", "GOV-01"),
            ("c6-1", "6.1: A risk assessment method exists, and results are recorded", "Your risk register is the evidence.", "GOV-03"),
            ("c6-2", "6.1.3: A Statement of Applicability justifies each control included or excluded", "", "GOV-03"),
            ("c6-3", "6.2: Security objectives are measurable and tracked", "Use the Metrics tab.", "GOV-03"),
            ("c7-1", "7.2/7.3: Staff competence and awareness are recorded", "Use the awareness log.", "GOV-04"),
            ("c7-2", "7.5: Documented information is version-controlled and approved", "Policy library history.", "GOV-01"),
            ("c8-1", "8.1: The risk treatment plan is being executed", "Remediation board and treatment decisions.", "GOV-03"),
            ("c9-1", "9.1: Monitoring, measurement and analysis are performed", "SIEM and metrics.", "DET-01"),
            ("c9-2", "9.2: An internal audit programme runs at planned intervals", "", "GOV-03"),
            ("c9-3", "9.3: Management reviews the ISMS and records decisions", "Executive summary page.", "GOV-01"),
            ("c10-1", "10.2: Nonconformities lead to corrective action with root cause", "Incident post-incident reviews.", "DET-04"),
        ],
    },
}

BCP_TEMPLATE_NOTE = "RTO: how long the system may be down. RPO: how much data (in hours) you can afford to lose. Both drive backup frequency and the recovery strategy."
STRATEGIES = ["Restore from backup", "Warm standby", "Hot standby / multi-zone", "Manual workaround", "Vendor-managed recovery"]
