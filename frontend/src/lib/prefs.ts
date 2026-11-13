import { useCallback, useState } from "react";

/** Display preferences, remembered in this browser only and applied as attributes on <html> so plain CSS can react to them. */
export interface Prefs { contrast: "normal" | "high"; text: "normal" | "large" | "larger"; motion: "normal" | "reduce" }
const DEFAULT: Prefs = { contrast: "normal", text: "normal", motion: "normal" };
const KEY = "aegis-prefs";

const read = (): Prefs => { try { return { ...DEFAULT, ...JSON.parse(localStorage.getItem(KEY) ?? "{}") }; } catch { return DEFAULT; } };
export function applyPrefs(p: Prefs = read()) {
  const h = document.documentElement;
  h.dataset.contrast = p.contrast; h.dataset.text = p.text; h.dataset.motion = p.motion;
}
export function usePrefs() {
  const [prefs, setPrefs] = useState<Prefs>(read);
  const set = useCallback((patch: Partial<Prefs>) => {
    setPrefs((cur) => {
      const next = { ...cur, ...patch };
      try { localStorage.setItem(KEY, JSON.stringify(next)); } catch { /* storage unavailable: the choice lasts for this visit */ }
      applyPrefs(next);
      return next;
    });
  }, []);
  return [prefs, set] as const;
}

/** Keyboard shortcuts: press g, then a letter, to jump. Kept in one table so the cheat sheet cannot drift from the behaviour. */
export const GO: Record<string, [string, string]> = {
  o: ["/", "Overview"], b: ["/inbox", "Inbox"], f: ["/framework/risks", "Framework"], r: ["/registers", "Registers"], t: ["/framework/tasks", "Remediation board"],
  s: ["/siem", "SIEM"], i: ["/incidents", "Incidents"], n: ["/network", "Network map"], v: ["/vulns", "Vulnerabilities"], p: ["/privacy", "Privacy"],
  l: ["/legal", "Legal advisor"], a: ["/assets", "Assets and sources"], d: ["/detections", "Detection rules"], u: ["/audit", "Audit and forensics"], x: ["/settings", "Settings"],
  e: ["/people", "People"], c: ["/crypto", "Cryptography lab"],
};

export const GLOSSARY: [string, string][] = [
  ["ATT&CK", "MITRE's catalogue of how attackers behave, grouped into tactics (goals) and techniques (methods). Aegis tags alerts with them."],
  ["Annex A", "The list of 93 security controls in ISO/IEC 27001:2022 that you choose from and record in the Statement of Applicability."],
  ["CERT-In", "India's Computer Emergency Response Team. Its 2022 Directions require reportable incidents to be notified within 6 hours."],
  ["CIS Controls", "A prioritised list of 18 security safeguards from the Center for Internet Security."],
  ["Compensating control", "A different safeguard that reduces the same risk when the usual one cannot be applied yet."],
  ["CSF", "NIST Cybersecurity Framework 2.0: six functions (Govern, Identify, Protect, Detect, Respond, Recover) split into 22 categories."],
  ["CVE / CVSS", "A CVE is a public ID for a software flaw. CVSS scores its severity from 0 to 10."],
  ["Data fiduciary", "Under the DPDP Act, whoever decides why and how personal data is processed. Your organisation, usually."],
  ["Data principal", "Under the DPDP Act, the person the personal data is about."],
  ["DMARC / SPF / DKIM", "Three DNS-based checks that let receiving mail servers tell real mail from your domain from forged mail."],
  ["DPDP Act", "India's Digital Personal Data Protection Act, 2023, with its 2025 Rules."],
  ["DSR", "Data subject (principal) request: a person asking to see, correct or erase their data."],
  ["FAIR", "A way of expressing cyber risk in money: how often, how likely to succeed, and how much it costs."],
  ["IDS", "Intrusion detection system: software that watches traffic or logs for attacks."],
  ["Incident", "A security event serious enough to need a response, with deadlines that may be set by law."],
  ["Least privilege", "Giving each person or system only the access they need, and no more."],
  ["MFA", "Multi-factor authentication: proving who you are with more than a password, such as an authenticator code or a passkey."],
  ["OIDC / SSO", "OpenID Connect lets people sign in with an identity provider you already trust (single sign-on)."],
  ["Passkey", "A phishing-resistant sign-in credential stored on your device and unlocked with a fingerprint, face or PIN."],
  ["PERT", "A weighted average of a low, likely and high estimate: (low + 4 x likely + high) / 6."],
  ["PII", "Personally identifiable information: data that can identify a person."],
  ["Residual risk", "The risk that remains after your controls are taken into account."],
  ["RoPA", "Record of processing activities: what personal data you hold, why, where, and for how long."],
  ["RPO / RTO", "Recovery point objective: how much data you can afford to lose. Recovery time objective: how long you can be down."],
  ["SIEM", "Security information and event management: collecting logs, spotting attacks, and managing the response."],
  ["SoA", "Statement of Applicability: your decision, with reasons, on each ISO 27001 Annex A control."],
  ["STRIDE", "A checklist of threat types: Spoofing, Tampering, Repudiation, Information disclosure, Denial of service, Elevation of privilege."],
  ["TOTP", "Time-based one-time password: the six-digit code from an authenticator app."],
  ["WebAuthn", "The web standard behind passkeys."],
  ["AES-GCM", "A way of encrypting that also detects tampering: one wrong bit anywhere and decryption refuses. The default choice in the Cryptography lab."],
  ["Argon2id", "A way of turning a password into an encryption key that is deliberately slow and memory-hungry, so guessing passwords at scale is expensive."],
  ["Certificate authority (CA)", "The party everyone agrees to trust to vouch for keys. Aegis runs a small one: it signs certificates, and anything it signed can be checked against its root certificate."],
  ["CRL", "Certificate revocation list: a signed list of certificates that were cancelled before they expired, so a stolen key can be refused."],
  ["Digital signature", "Proof that data was approved by the holder of a private key and has not changed since. Anyone with the matching certificate can check it."],
  ["HMAC", "A hash that also needs a secret key, so only someone who has the key can produce or check it."],
  ["Hybrid encryption", "Encrypting the data with a fresh random key, then locking that key for the recipient with their certificate. Fast for large data, and only the recipient can open it."],
  ["Kerberoasting", "An attack on Active Directory: a user asks for many service tickets, then cracks the service accounts' passwords offline. Detected here by many weak-encryption ticket requests."],
  ["MFA fatigue", "Flooding someone with approval requests until they tap Approve to make it stop. Number matching and pausing after refusals defend against it."],
  ["Number matching", "Phone approval where the sign-in screen shows a number and the approving device must pick it from three, so approving by reflex does not work."],
  ["OT and PLC", "Operational technology: equipment that runs physical processes (boilers, pumps, lifts). A PLC is the small computer that controls them, often with protocols that have no passwords."],
  ["Phishing-resistant", "A sign-in method a fake website cannot collect, because it is bound to the real site. Passkeys are; a six-digit code is not."],
  ["PKI", "Public-key infrastructure: the certificates, the authority that issues them, and the rules for checking and cancelling them."],
  ["Trusted device", "A browser you chose to remember, which may skip the second step for a few days, but only while the sign-in still looks normal."],
  ["X.509", "The standard format of a certificate: who it is for, who issued it, how long it is valid, what it may be used for, and the issuer's signature."],
  ["Command and control", "How malware talks to the person running it: a steady, regular call to an outside address. Detected here as beaconing."],
  ["Lateral movement", "An attacker or worm moving from the first machine it got into to others on the network. Segmentation limits how far it can go."],
  ["Segmentation", "Splitting a network into zones with a firewall between them, so that something that gets into one zone cannot freely reach the rest."],
  ["Three lines of defence", "First line: the units that run the systems and own the controls. Second line: security, data protection and risk, who set the rules and watch. Third line: internal audit, which checks independently and reports to the governing body."],
  ["Wiper", "Malware that destroys data and cannot give it back, even if a ransom is paid. NotPetya looked like ransomware but was a wiper."],
  ["Certificate transparency", "Public logs of every certificate issued by the major authorities. Because a certificate names its hosts, the logs list an organisation's subdomains, which is how attackers (and the attack-surface scan) find them."],
  ["Subdomain takeover", "A DNS record that still points at a service the organisation stopped using. Whoever registers that service name can serve their own content under the organisation's address."],
  ["Attack surface", "Everything about an organisation that someone outside can find and reach: names, addresses, sites, and what they run."],
];

export const TOUR: { title: string; text: string; to: string }[] = [
  { title: "Start with the Overview", text: "Your security posture, the risks that matter most, and a short list of what to do next. The \"Getting started\" card ticks itself off as you add real information.", to: "/" },
  { title: "Rate your controls", text: "Framework, Controls and assessment: say how well each safeguard is really in place. Claims of \"managed\" need evidence, and every answer updates risks, legal status and the roadmap.", to: "/framework/controls" },
  { title: "Record what you hold", text: "Add your assets, vendors, the personal data you process, and the consents you rely on. Registers keeps a tamper-evident history of every change.", to: "/registers" },
  { title: "Watch and respond", text: "The SIEM shows alerts as they happen. Incidents start the CERT-In and DPDP clocks automatically, and playbooks can take the first steps for you.", to: "/siem" },
  { title: "Report it", text: "The Executive summary prints as a one-page report, can be e-mailed on a schedule, and the Statement of Applicability exports for an ISO 27001 audit.", to: "/framework/summary" },
];
