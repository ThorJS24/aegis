# Aegis: Security & Privacy Command Center

CIA-3 mini project (IT845E02 System Security). One product that does what the brief asks:
**identify risks -> recommend technical + organisational controls -> address legal requirements -> establish procedures**,
and then proves it live with a SIEM that watches the organisation.

## Architecture

```
React 19 + TS + Vite + Tailwind v4 (SPA)  --HTTPS/cookie+CSRF-->  FastAPI (Python)
   Overview . Risks . Controls . Compliance            |-- Shield (ASGI): rate limit, IDS, IP block, headers/CSP
   Roadmap . Procedures . SIEM . Incidents             |-- Auth: bcrypt+pepper, TOTP MFA, sessions, RBAC, lockout
   Sources/IoT . Audit . Reports . Settings            |-- Framework engine: risk, maturity, compliance, roadmap
                                                        |-- SIEM: sim sources, rules, correlation, ML anomaly, incidents
                                                        |-- Audit: hash-chained, Ed25519-signed export; PDF report
                                                        `-- SQLite (WAL)  (AES-GCM sealed secrets)
```

## Stack (and why)
| Layer | Choice | Reason |
|---|---|---|
| UI | React 19, TypeScript, Vite, Tailwind CSS v4 | current line (CSS-first config, Vite plugin) |
| UI libs | Recharts, motion, lucide-react, qrcode.react, React Router, TanStack Query | charts, motion, icons, MFA QR, routing, cache |
| API | FastAPI + Pydantic v2 | typed, fast, SSE for live feed |
| ML | scikit-learn IsolationForest | unsupervised anomaly detection, no dataset download |
| Crypto | bcrypt, AES-256-GCM, Ed25519, HMAC-SHA256, TOTP | book ch. 14 techniques |
| Store | SQLite | zero-setup, one-command demo |
| Report | ReportLab | signed PDF |

## How it maps to the faculty brief
| Book ch. | Brief task | Feature |
|---|---|---|
| 7 Cloud | assess cloud risks, recommend controls | cloud risks + controls, misconfig/exfil scenarios |
| 10 IoT | identify IoT risks, secure device mgmt | device registry, HMAC telemetry, rogue-device detection |
| 12 Network | map network, major requirements | segmentation/firewall/remote-access controls, requirement checks |
| 15 IDS | recommend detection + monitoring | the SIEM: rules, correlation, ML, ATT&CK mapping |
| 18 Email / 19 E-commerce | electronic comms + e-commerce security | phishing chain, SPF/DKIM/DMARC, PCI, fraud rules |
| 26-28, 33 Legal/Privacy | legal compliance, privacy best practice | law engine (DPDP, IT Act, CERT-In, PCI), privacy controls |
| 22-25 Frameworks/Metrics | maturity + metrics | SSE-CMM-style 1-5 maturity, domain scores, roadmap |

## Signature ideas
1. Questionnaire -> risk register -> legal status -> roadmap, all recalculated live.
2. SIEM alerts feed back into the risk register (observed attacks raise live risk).
3. Critical alerts open an incident with real **CERT-In 6 h** and **DPDP 72 h** countdowns and a playbook checklist.
4. Attack simulator (8 scenarios) for the demo.
5. The app is itself secure and logs into its own SIEM.

## Milestones
1. Backend core (db, crypto, audit, auth, shield) 2. Knowledge base + engines 3. SIEM 4. API + tests
5. Frontend 6. Build, run, verify 7. README + demo script.

> Legal content is educational, not legal advice. Items flagged "verify" must be checked against the official text.

## Later additions
- **Identity:** e-mail codes, number-matched phone approval, trusted devices, risk scoring, a per-role sign-in policy, recovery approved by a second administrator, and an assurance table of who is protected how.
- **Cryptography lab:** an internal CA, certificates, signatures, choice of ciphers and key derivation, and a live terminal that replays each step.
- **Simulation:** any node on the map can be attacked; twelve more kinds of infrastructure, an OT zone and five more detections.
- **Account management:** profile, photo, availability, a people directory, sessions, a data download and account closure.
- **E-mail:** one flat, accessible layout for every message, with a preview gallery.
- **Malware library and campaigns:** eleven families that can be started on chosen nodes, with a preview of how far they spread on the map and where a firewall stops them.
- **Organisation structure:** templates per kind of organisation, units and reporting lines, system ownership, and the security-role roster with its gaps.
- **Attack surface:** passive subdomain discovery from certificate logs and DNS for any domain, and full scans of verified domains: sites, certificates, headers and exposed paths.
- **How the internet works:** fourteen protocol lessons in three groups. Core: ARP, ICMP, TCP. Application: DNS, HTTP. Security: TLS/SSL, HTTPS, DNS over HTTPS, DNSSEC, WPA3, RADIUS (802.1X), SSH, WireGuard, IPsec. Each plays on an isometric stage (devices drawn from one projection, a camera that frames whoever is talking, packets with a comet trail and floor shadow) or as a sequence ladder, fills a packet list, and opens into a layered inspector with every field explained and the raw bytes lit up. Headers, lengths and checksums are built from the RFC layouts in the browser, not captured; keys, signatures and ciphertext are placeholder bytes.
- **Isometric devices:** 24 device kinds drawn as isometric line art (`IsoDevice`). Used where the picture is large enough to read: the protocol stage, the attack lessons in the walkthrough, the device lab header and the organisation page device card. Small badges and the network map keep the flat icons.
- **Stage details, chosen by the viewer:** a Details menu switches six overlays on the protocol stage on or off, remembered between visits: the packet card, device states (SYN-SENT, port blocked, tunnel up), tables on devices (ARP cache, NAT table, DNS cache, key stores, counters), TTL at each router (read from the packet's own header), link labels with transport and ports, and a key-progress meter (no keys, keys agreed, encrypted). Per-packet state lives in lib/protocoldetails.ts.
- **Attack simulator, made visible:** six attacks (password guessing, port scan, SQL injection, SYN flood, card testing, public bucket) also play as real packets in an Attacks group on the protocol page, each with a Run in the simulator button. The walkthrough attack lessons get the same Details menu (logs and evidence taken from each step's own terminal, log and Aegis rule; protocol and port on each link; the ATT&CK technique), placed so they never cover a device or a label. The simulator panel shows scenario cards with isometric pictures of the target, and after Run, the attack playing beside the alerts the engine really raises. The network map can switch between flat and isometric devices.
- **Phone sign-in and capture export:** phone-number codes as a sign-in method (demo inbox, Telegram bot, CallMeBot WhatsApp, Twilio trial, generic HTTP provider) following the e-mail code protections, and a Download .pcap button on every protocol lesson that exports its real bytes for Wireshark.
