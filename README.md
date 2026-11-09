# Aegis: Security & Privacy Command Center

CIA-3 mini project for **IT845E02 System Security**. It does what the faculty brief asks:
**identify risks, recommend technical and organisational controls, address legal requirements, establish procedures**,
then tests the framework against live activity with a built-in SIEM, three trained detection models and a legal advisor.

## Run it

Double-click **`Start Aegis.bat`**. It picks the newest Python 3.11 or newer it can find (3.12 is what CI and Docker use; 3.14 is tested too), installs what it needs on the first run, opens the browser and starts the app. Python 3.10 still starts, with a warning, but is no longer supported: its packages have security fixes that only exist for 3.11+.
Setup, two-step verification, attack demos and reports all happen in the interface.

Other ways: `python run.py` (HTTPS with a self-signed certificate: set `SECUREAPP_TLS=1`), or the `Dockerfile` (see Limits).

## First run
1. Pick the organisation type (college, online retailer or healthcare provider) and create the administrator.
2. Scan the QR code with an authenticator app, then **save the ten recovery codes** (shown once).
3. Leave "Load sample assessment and live events" on so every screen has data. Everything the simulator creates is labelled *Simulated* and can be removed with **Reset demo data**.

## Run it with Docker (PostgreSQL, Redis, several workers)
```
cp .env.example .env        # set POSTGRES_PASSWORD
docker compose up --build   # http://localhost:8000, two workers by default (WORKERS=2)
docker compose --profile mail up   # also starts Mailpit: SMTP on :1025, inbox on http://localhost:8025
```
- **PostgreSQL** holds the data; **Redis** holds what must be shared between workers: rate limits, IP blocks and attack strikes, the simulator switches, and the hand-off of events to the one worker that runs detection. That worker (the *leader*, chosen with a Redis lock that is renewed every few seconds and released on shutdown) also runs the simulator and housekeeping. If it dies, another takes over within about 15 seconds; queued events wait in Redis and are processed then.
- Without `DATABASE_URL` and `REDIS_URL` the app is exactly the single-process SQLite app it always was, and `WORKERS > 1` refuses to start without them.
- If Redis becomes unreachable the workers fall back to their own in-memory limits and keep serving; it is logged.
- Back up PostgreSQL with `pg_dump` and the `/data` volume (encryption and signing keys, uploaded evidence) together. The in-app backup button is for SQLite installs only.
- Put a TLS-terminating reverse proxy in front and set `FORWARDED_ALLOW_IPS` to its address.
- Measured on one Windows laptop (Docker Desktop, so database round trips are slower than on Linux): one worker on PostgreSQL about 84 requests/s, two workers about 210 requests/s, p95 about 430 ms, zero errors, the audit chain intact, live feed delivered to every client, during a 400-request attack burst p95 rose about 1.1x.

## Five-minute demo
**Hands-off version:** open **Walkthrough** (Learn group in the sidebar) and press **Start presenting**. It plays the tours, an attack with and without defences, your own network map under attack and the tech stack, with nothing to click. Space pauses, Esc ends it. The tick box adds a real simulated attack. The hands-on version follows.

1. **Overview**: posture, maturity, residual risk, legal status, and a "Do this next" list.
2. **Framework > Controls**: rate a control 4. Without evidence it counts as Defined (the rule shows). Add evidence and watch Overview, Risk register, Legal compliance and Roadmap update.
3. **SIEM > Attack simulator**: run *Phishing > takeover > exfiltration*. Events stream, the chain is correlated, an incident opens. Click the alert: the response, evidence and CERT-In status appear beside the list.
4. **Incidents**: CERT-In 6-hour and DPDP 72-hour clocks, checklist, assignee, discussion. **Legal guidance** opens the advisor pre-filled.
5. **SIEM > Models and link checker**: the three models with held-out numbers and false-alarm rates; paste a link to check it.
6. **Audit and forensics**: run the full verification; export signed evidence. **Report > Signed package** gives a ZIP you can verify offline.

## How it maps to the brief

| Book chapter | Brief task | Where in Aegis |
|---|---|---|
| 7 Cloud | assess cloud risks, recommend controls | Cloud risks and controls, asset inventory, cloud misconfiguration and exfiltration scenarios |
| 10 IoT | identify IoT risks, secure device management | Assets and sources: signed telemetry, replay protection, rogue-device detection |
| 12 Network | map network, major requirements | Segmentation, firewall, remote-access and Wi-Fi controls and risks |
| 15 Intrusion detection | recommend monitoring | SIEM: rules, attack-chain correlation, two network models, ATT&CK mapping |
| 18 E-mail, 19 E-commerce | communication and e-commerce security | Phishing chain and link checker, SPF/DKIM/DMARC controls, PCI DSS, card-testing detection |
| 26-28, 33 Law and privacy | legal compliance, privacy practice | Legal compliance, Legal advisor (DPDP Act and Rules, IT Act, CERT-In, PCI DSS), privacy controls |
| 22-25, 38 Frameworks, metrics | maturity and metrics | 0-4 control levels with an evidence rule, domain scores, SSE-CMM-style maturity 1-5, 90-day roadmap |

## Walkthrough, device lab and tech stack
- **Walkthrough** (`/learn`): three guided tours that spotlight the real screens (steps that ask you to act stay locked until you do, with a *Do it for me* button), and eleven attack lessons. Eight match a simulator scenario and have a *Run this attack for real* button; ransomware, insider theft and supply-chain compromise are explanation-only because Aegis has no built-in rule for them, and the lesson says so. Each lesson plays the cause, the damage, what Aegis sees and what would have stopped it, with a *With defences* toggle, optional read-aloud (the browser's own voice) and a printable handout (`/learn/print`, save as PDF).
- **Presenter mode:** plays a chosen set of parts as a hands-off demo of about five minutes. Each part is plain data run by a small interpreter: clicks name `data-present` markers rather than button text, durations are computed from the steps, and a test fails if a named marker disappears from the code. *Speaker notes* open in a second window (`/presenter-notes`) that follows it with talking points, the next part and a clock. The optional real attack asks for confirmation first.
- **Network map, device lab:** every device has its own drawing, a simulated firmware image (chain of trust, components, known CVEs through the cached NVD client), listening services and a console (virtual filesystem, pipes, history that survives a reload). *Update firmware* is saved, counted in the network score and written to the audit trail. *Play an attack here* runs a lesson along your own links; *Compare with the recommended design* plays the same attack on your map with no defences beside the segmented design with them.
- **Incidents, attack path:** the alerts in an incident laid out on the MITRE ATT&CK tactics, in the order they were seen. *Navigator layer* downloads it as an ATT&CK Navigator layer file (format 4.5) that MITRE's Navigator and other tools can open; it contains only techniques the incident's alerts actually carry.
- **Tech stack** (`/architecture`, analysts and administrators): the system as one diagram with live gauges from the shield and the event queue (with Redis they cover every worker, otherwise this process, and the page says which). Each person's first look at the schema, API map or OpenAPI export in an hour is written to the audit trail. The database opens as an entity diagram of the *running* database (export as Mermaid, JSON or PNG), the API as every endpoint with the role it needs, a copy-as-curl or fetch snippet, an OpenAPI download and the shape of a real answer; the shield as a replay of its eight stages; the cryptography as a hash chain you can tamper with. All of it is read from the live server by `/api/explain/*`.
- **Limits to state honestly:** device firmware, vendors and console output are a teaching model, not a scan of real devices. CVEs are attached only where that version range is affected (checked against NVD). Lesson legal text is educational: verify with counsel. The lessons are in English only; translating legal wording needs a human reviewer. The shield walkthrough and the lessons are written by hand, and tests fail if their numbers or scenarios drift from the code.

## Modules
Modelled on what GRC platforms (CISO Assistant, Wazuh, Eramba) and the standards (ISO 27001:2022, NIST CSF 2.0, CIS Controls v8) actually organise.

| Area | Module | What it does |
|---|---|---|
| Assess | Risk register, Controls, Legal compliance | 42 risks, 55 controls (incl. physical and people), evidence rule, per-control evidence register (links, notes and **file uploads**) |
| Assess | Frameworks | Crosswalk of every control to ISO 27001 Annex A (93), NIST CSF 2.0 (22 categories) and CIS v8 (18). The mapping is indicative |
| Assess | Checklists | Cloud configuration, e-commerce / PCI DSS v4.0, internal ISMS audit (ISO 27001 cl. 4-10) |
| Govern | Policies | 8 editable templates with versions, admin approval and per-user acknowledgement |
| Govern | Risk treatment | Appetite setting, mitigate / accept / transfer / avoid decisions, acceptances need a reason, an end date within a year and admin approval; policy exceptions with expiry |
| Govern | Awareness | Phishing-simulation and training log with click, report and completion rates (you enter the numbers; Aegis sends no phishing mail) |
| Govern | Procedures | Step-by-step incident and breach procedures that seed the incident checklist |
| Act | Roadmap and Remediation board | 90-day plan; one click puts a roadmap item on a drag-and-drop board (keyboard-accessible status menu too) |
| Act | Continuity | Recovery time and point objectives per system, backup-older-than-RPO and overdue-test flags |
| Measure | Metrics and Executive summary | Trend snapshots, mean time to close, CERT-In on-time rate; printable management-review page; **scheduled e-mail reports** (PDF + summary, daily / weekly / monthly) |
| Operations | SIEM, Incidents | Rules, correlation, three trained models, incident clocks |
| Operations | Detection rules | MITRE ATT&CK coverage matrix and a small Sigma-style rule builder with a dry run against recent events |
| Operations | Network map | React Flow editor that checks segmentation, exposure, flat networks, IoT isolation, monitoring and recommends zone rules |
| Operations | Vulnerabilities | Software inventory matched against the NIST NVD API 2.0 (rate-limited, cached, stale fallback), prioritised by CVSS and asset criticality |
| Operations | Email security | Live SPF, DKIM (common selectors), DMARC and MTA-STS lookup with a plain-language grade |
| Operations | Assets and sources | Asset inventory, third-party (vendor) register with computed risk tier, IoT devices and collectors |
| Privacy | Privacy operations | Record of processing with gap detection, data-principal requests with a 30-day clock |
| Everywhere | Inbox, global search | One list of every deadline and decision; search across risks, controls, vendors, tasks, policies, incidents, CVEs from Ctrl+K |

## How the pieces connect
- Answering a control updates **risk reduction, legal status, maturity, roadmap and procedures**.
- **Claims of Managed or better need evidence or a second person's sign-off**, otherwise they count as Defined. Answers older than 180 days also lose that credit.
- **Critical assets raise the impact** of risks in their domain. **SIEM alerts raise likelihood** of the risks they relate to.
- A critical alert **opens an incident** with the CERT-In 6 h and DPDP 72 h clocks and a checklist built from the procedures. Reminders are sent before each deadline passes.

## AI legal assistant (optional)
Settings, AI assistant: paste a Groq API key, pick a model, turn it on. The Legal advisor page then offers an **AI assistant** next to the quick answers.

It is a *grounded* assistant, not a lawyer. The model is general-purpose; what makes it trustworthy enough to use is the pipeline around it:
1. The question is **redacted** (e-mail, phone, card, Aadhaar, PAN) before it leaves the server. Nothing about your organisation is sent.
2. **Llama Prompt Guard 2** scores it for injection attempts; flagged questions never reach the answering model.
3. The top passages of the curated knowledge base (17 obligations, 15 FAQs, 7 penalties) are retrieved (TF-IDF with a synonym list, plus the CERT-In and DPDP reporting passages for any incident question).
4. The model must answer **only from those passages**, as JSON with citations.
5. Every citation is **checked against what was retrieved**. Invented ids are dropped; an answer with no valid citation is withheld and the plain passages are shown instead.
6. If Groq is unreachable or rate-limited the page falls back to the plain passages. Items marked "verify" carry that flag into the answer.

The key is stored AES-256-GCM sealed in the settings table, is never returned by any endpoint, and is only ever sent to `api.groq.com` (redirects are refused). The audit trail records metadata only (mode, number of sources, redactions), not the question text. Each person is limited to 12 questions a minute and 300 a day.

Measured with `GROQ_API_KEY=... python tests/ai/eval_legal.py` (gpt-oss-120b, 15 in-scope questions, 4 out-of-scope, 3 injection attempts): all 15 answers were grounded and carried the key facts, 14 of 15 cited a passage from my pre-set list of correct sources (the other cited a different passage that also contains the fact), 4 of 4 out-of-scope questions were declined, 3 of 3 injection attempts were stopped or answered only from real passages. Three of my first expectations were too strict and were corrected after reading the answers; the numbers above are with the corrected checks. This is a small test set written by the author, not a benchmark. The assistant cannot know law that is not in the knowledge base, and the knowledge base itself still awaits review by qualified counsel.

## Identity
- **Passkeys (WebAuthn).** Register fingerprint/face/PIN credentials under Settings, Account; sign in with one, with no username, password or code. Registration and sign-in require user verification, challenges are single-use and expire in five minutes, a signature counter that goes backwards is treated as a cloned key (critical audit event), and a registered passkey counts as the second factor for administrators and analysts. Passkeys are bound to a host name, so open the app at `http://localhost:8000` (not `127.0.0.1`) or add your domain to `SECUREAPP_ALLOWED_HOSTS`.
- **Single sign-on (OpenID Connect).** Settings, Single sign-on: issuer, client id and secret, allowed e-mail domains, group-to-role mapping. Authorization-code flow with PKCE; the id_token is verified (signature, issuer, audience, expiry, nonce). Accounts are keyed by the provider's subject id and **never merged into an existing local account by e-mail**; new accounts need a verified e-mail in an allowed domain and get the default role, and nobody is an administrator unless a group is mapped to it. Roles follow the provider's groups on every sign-in. Tested against a stand-in provider (7 tests) and against a real Keycloak 26 (`tests/sso/keycloak_e2e.py`: sign-in, role from group, refusal of a disallowed domain).

## Platform
- **API tokens** (read-only or analyst, never administrator, expiring, stored as hashes, shown once) and a generated **API reference**; **Prometheus metrics** at `/api/prom`; **signed outbound webhooks** (HMAC-SHA256, retries, delivery log, private addresses refused); **system health** page; **data retention** settings (the audit trail is never purged).
- **SOAR-style playbooks**: block an address, open a task, notify, or fire a webhook when a rule matches. Four safe actions only, never against private addresses, 20 runs an hour each, and simulated alerts are skipped unless asked for.
- **Threat intelligence**: Tor exit nodes and Feodo botnet servers (public lists, refreshed weekly) mark and score alerts. **Log importers** for sshd, nginx/Apache and Windows events. **Rule quality**: false-alarm rate and a noise score per detection rule.
- **Registers** (one spec drives table, validation, API, form and change history): consent, breaches (CERT-In 6 h and DPDP 72 h clocks), audit findings, audit plan, STRIDE threat model, rupee risk quantification (three-point PERT, frequency x success rate), asset-risk links. **Statement of Applicability** for all 93 ISO 27001 Annex A controls with CSV export.

## Usability
Collapsible sidebar groups, `?` for shortcuts and `g` then a letter to jump anywhere, a glossary and short tour, high-contrast and larger-text modes (Settings, Account), reduced motion, tables that remember their sort, search and columns (with a reset), row selection with bulk actions, and global search from Ctrl+K.

## Quality checks you can run
- `python tests/visual/visual.py` compares 14 stable screens in both themes with stored baselines (`--update` to accept a change; baselines are valid on the platform that made them).
- `GROQ_API_KEY=... python tests/ai/eval_legal.py` evaluates the legal assistant against the real model.
- `python tests/sso/keycloak_e2e.py` runs SSO against a real Keycloak container.
- The access-matrix test walks every route in the application: anonymous callers must be refused everywhere except an explicit public list, and a read-only user must not be able to change anything outside their own account. New routes are covered automatically.
- `pip-audit -r backend/requirements.lock.txt` found real problems while this was built (an old Starlette with 14 advisories in the lock file, PyJWT, pyasn1, then Pillow and dnspython); they are fixed, and the lock file now audits clean. That needed Python 3.11 or newer, which is why 3.10 is no longer supported.

## Local toolchain (`.dev/`)
Everything a developer machine needs for testing lives in the git-ignored `.dev/` folder, so nothing is written to the system drive: the virtualenv (`.dev/venv`), the Playwright browsers (`.dev/browsers`), pip's cache, test temp folders (`.dev/tmp`) and test output (`.dev/out`). `. .dev/env.sh` (bash) or `. .\.dev\env.ps1` (PowerShell) points Python, pip, Playwright and the temp folders there and sets `$PYV` to the venv's Python. To rebuild it: create the venv with Python 3.11 or newer, `pip install -r backend/requirements.lock.txt playwright pyotp httpx pillow`, then `PLAYWRIGHT_BROWSERS_PATH=.dev/browsers python -m playwright install chromium firefox webkit`. Playwright's Firefox hands back an empty 204 for any fetched attachment, so the browser test checks the signed-package endpoint directly there.

## Records, recovery and performance
- **Cases.** A case (Cases in the sidebar) groups what used to be separate pages: the incident and its two legal clocks, the files with their ClamAV result, the VirusTotal lookup, the lab, the timeline and the notes. Open one from a WannaCry, Emotet, Mirai or other-sample template, then press Start the incident: the case's synthetic events go to the SIEM, the detection rule fires (a rename burst trips `mass_rename`, the Sigma rule in `frontend/public/sigma-rules` in Aegis form), an alert is raised and an incident opens with CERT-In and DPDP deadlines. Each case has 5 to 9 objectives ("stop the worm service, block 445, disable SMBv1, scan again and confirm it is clean") that tick as the lab state changes. The lab is saved with the case, every command that changed something and every objective met is written to the case and incident timelines, and a scanner detection in the lab raises its own alert. Report (.md) and Print or save as PDF write the whole case up: findings, chain, detection, clocks, objectives, commands, files and timeline. Signed package (.zip) seals the write-up with the same Ed25519 key as the main report (who signed, when, which case, the SHA-256 of the text) and includes the public key and steps to verify it offline; the timeline folds runs of identical events into one line, and an admin can delete a case.
- **Integrations (free API keys).** *Settings, Integrations* (administrators) lists five optional outside services: VirusTotal (hash lookups), abuse.ch MalwareBazaar (a second sample database), NVD (vulnerability scans, 50 requests per 30 s instead of 5), AbuseIPDB (IP reputation on SIEM events and alerts) and AlienVault OTX (community reports about a sample). For each it says what it does, what it gives Aegis and where it is used; lets you add, replace or remove its key; tests the connection; and shows its health, the calls Aegis made in the last 24 hours against the free limit, and the quota the service itself reports. Keys can also be pasted into `api-keys.env` in the project folder (git-ignored, read at start); a key saved in Settings wins over the file. Saved keys are stored sealed, re-sealed on master-key rotation, never returned (only the last four characters are shown), and only ever sent to that service's own host. Only a hash, a public IP address or a CVE id is sent, never a file or your data. Calls are counted and refused before they would pass the free limit; answers are cached. Test servers set `AEGIS_NO_KEY_FILE=1` so they never use real keys.
- **ClamAV.** `docker compose --profile scan up` adds a ClamAV container; set `CLAMAV_HOST=clamav` in `.env` and every upload is scanned. A file ClamAV flags is not stored: its name, hash and signature are kept on the case, an `av_detection` alert is raised and the audit trail records it. "Test the scanner with EICAR" on the case's Files tab sends the standard test string, built on the server so no test file is saved on your computer.
- **Lab terminal.** The terminal's colours can be set apart from the site theme: the sun, moon and monitor button on its toolbar cycles always light, always dark, or match the site (one choice for every terminal, remembered in this browser). The session (services you stopped, rules you added, scrollback, history) survives leaving the page and reloading the tab. `--help` gives a summary, options and an example; `man <command>` (Ubuntu), `Get-Help <command>` (PowerShell) and `help <command>` (CMD) give the page. Ctrl+R searches the history; on a phone, the keyboard button shows Tab, the arrows, Ctrl+C, Ctrl+R and the symbols a phone keyboard buries.
- **Page audit.** `tests/e2e/layout_audit.js` is the layout audit (spill-outs, overlaps, clipped text, sideways scroll, unfitted canvases). The `layout` suite of `tests/e2e/e2e_ui.py` runs it in CI on every page, including the case pages, at five sizes.
- **Incident attachments.** Files go onto an incident case (screenshots, log extracts, the reported e-mail, the CERT-In acknowledgement) with the same checks as evidence uploads: allow-listed type, content check, optional ClamAV, encryption at rest, a recorded SHA-256 that is re-checked on every download. Closed incidents' files can only be removed by an administrator.
- **Trash and change history.** Deleting a task, vendor, asset, evidence item, incident or user account moves it to *Settings, Recently deleted* (30 days, then purged), with an Undo on the toast. Every create, edit, delete and restore of those records is kept with who did it and the old and new value of each changed field (History button on the record). Registers keep their own history. Only an administrator can delete an item for good, and deleting an incident or an account needs a written reason that goes into its history. A deactivated account cannot sign in by any route (password, passkey, SSO or API token) and its sessions end; an incident in the trash stops being tracked for CERT-In and DPDP reminders. Files stay encrypted on disk until the record is purged, then are deleted with it. History goes with a purged record, because database ids are reused; the audit trail keeps the fact that it was purged.
- **Encrypted backup and restore.** *Settings, Backup and restore* (administrators, SQLite installs) makes one file holding the database, the uploaded files and the key files, sealed with a passphrase (scrypt, AES-256-GCM). Restore asks for the passphrase and the account password, verifies every checksum and the database's integrity, shows what is inside, and only applies after you type RESTORE. The previous state is kept in a `before-restore-...` folder in the data directory. A restore drops every session in the restored data (so a session revoked after the backup cannot return) but keeps the administrator who did it. It also rolls back passwords, two-step settings, passkeys and API tokens to the backup's state, so review them afterwards.
- **Overview by role.** People reorder or hide the overview sections for themselves; administrators set the default for viewers, analysts and administrators.
- **Alert de-duplication.** A repeat of the same rule against the same target within 30 minutes joins the open alert (shown as ×N, with its events added) instead of opening another alert, incident, notification or playbook run. Simulated and real alerts are never merged.
- **Model drift.** Each model's recent scores are compared with its held-out evaluation scores (population stability index and the share flagged), stored about every 30 minutes, shown on *SIEM, Models*. Limit: replayed flows are chosen by the simulator, so their drift reflects that choice; the link checker's typed-in links are the real signal.
- **Paging and indexes.** The audit log and the alert queue load a page at a time with a total count. Indexes were chosen from query plans on 100,000 events, 30,000 alerts and 60,000 audit rows: the de-duplication lookup went from 0.90 ms to 0.09 ms, counting audit entries by category from 5.0 ms to 0.42 ms, listing an incident's alerts from 0.97 ms to 0.02 ms. One query (alerts by tactic over 24 hours) got slightly slower (2.4 ms to 3.7 ms) and the index stays because retention purges use it. Events got only one extra index because they are the write-heavy table.
- **Summary caching was tried and removed.** Measured at 10.4 ms per request uncached against 9.6 ms cached for the overview, so it would have added stale numbers for an 8% gain.

## Live features
- **Live updates.** Everything anyone does shows up on every open screen without a reload, and a toast says who did it ("Asha updated incident #3"). The feed is driven from the audit trail, so it covers whatever the audit records, and only an allow-listed action and a record number are forwarded: never a deletion reason, a file name or a title, because viewers can read the feed. It is a table, so it works the same on SQLite and on PostgreSQL with several workers.
- **Presence and edit conflicts.** Open an incident, vendor or asset and you see who else has it open, and who is editing. Saving over someone else's newer change is refused with a clear message instead of silently overwriting them (a revision number on incidents, vendors, assets and tasks); in the incident notes box the warning appears while you are still typing.
- **Live posture.** When an action moves the posture score, the Overview says so: old score to new, by how much, and because of what ("boss rated a control").
- **Self-checks.** Once a day and on demand, the application checks facts about itself (privileged accounts without a second factor, audit-chain integrity, backup age, missed CERT-In/DPDP deadlines, overdue vendor reviews and tasks, stale threat-intelligence feeds, high ratings with no evidence, disk space) and lists any **mismatch** where someone rated a control Managed or better while a check on it warns or fails. Failures also appear in the Inbox. **It never changes a rating.** Limits: it can only see what this process can see (it cannot tell whether a proxy in front of it uses HTTPS, or whether backups are made another way).
- **Guided attack demo.** *Overview, Guided demo* runs a phishing-to-exfiltration attack through the real detection, incident, legal and risk code and narrates each step as it actually appears (alert, incident, reporting clocks, playbook, change in risk). If the detector's 90-second cool-down swallows a repeat run, the step says so. Everything it creates is marked simulated.
- **Public status page.** Off by default. An administrator switches it on under *Settings, Status page* and gets a secret link, shown once and replaceable. Anyone with the link, no sign-in, sees one state (all clear, attention needed, incident in progress), the posture score rounded to 5, the maturity level and how many self-checks pass: no names, no incident titles or numbers, no systems. The organisation's name is a separate opt-in. A wrong link and a switched-off page give the same "not found", and the page is marked noindex. Even this coarse page tells outsiders something, for example that an incident is open.
- **Limits of the live features:** presence is accurate to about 10 to 40 seconds; with several workers the stream polls the database once a second per open tab; and the live feed is lost for a tab whose connection drops until it reconnects (it resumes from "now", not from where it left off).

## Everyday experience
- **Getting started** card on the Overview: up to six first steps (two-step verification, rate half the controls, list assets, add vendors, set up alerts, make a backup), each ticked from real data and linking to where it is done; it hides itself when finished or dismissed.
- **Notification centre.** The bell collects alerts, other people's changes, posture moves and failing self-checks while you were elsewhere, with an unread count (also in the browser tab title) and links to where each happened. Kept for the browser session only.
- **Command palette** (Ctrl+K): create a task or asset, run the guided demo or self-checks, type `#12` to open incident 12, and a Recent list.
- **Safety nets:** a crash on one page shows a recovery screen instead of a blank app; an offline bar; a countdown banner five minutes before the fixed sign-in limit ends; a browser warning if you close a tab with unsaved incident notes or vendor edits; one calm message when data fails to load instead of one per widget.
- **Keyboard and screen readers:** a skip-to-content link, focus moves to the page content after navigation, each page sets the tab title. Not yet tested with a real screen reader.

## Indian law content and counsel review
- **Added on top of CERT-In, DPDP, IT Act and SPDI:** Bharatiya Sakshya Adhiniyam 2023 Sec. 63 (certificate for electronic evidence), DPDP Rule 6 (security safeguards, one-year log retention), SPDI Rules 4, 5 and 7, the CERT-In NTP and point-of-contact directions, the Aadhaar Act, RBI payment-data storage, medical-record and telemedicine rules, the Intermediary Rules, NCIIPC, BNS references for cyber fraud, and eight new questions and answers. Every new entry is flagged *Verify* and links to controls that exist, so it feeds the compliance score.
- **A correction:** the CERT-In Directions were numbered wrongly in an earlier version (6-hour reporting is direction (ii), NTP is (i)). Fixed and recorded in the changelog; still unverified against the Gazette.
- **Counsel review.** *Legal advisor, Counsel review* lists every law, penalty and answer with its source and the drafter's doubts, exports them as a spreadsheet for a lawyer, and lets an administrator record the lawyer's verdict item by item. A verdict stores a fingerprint of the exact text, so an edit turns it into *Changed since review* instead of keeping a stale approval. The Legal advisor page and the PDF report then say how many items were reviewed and by whom. The application cannot check who the reviewer is; it says so wherever it shows the result. **No lawyer has reviewed this content yet.**
- **Things still to confirm with counsel** (also listed in `docs/review-guide.md`): the DPDP Rules commencement dates, which medical-council regulations are in force, Aadhaar storage by private entities, and the BNS section numbers.

## Real-world checks and review by people
`docs/real-world-checks.md` and `docs/review-guide.md` are runbooks for the four things that need your mailbox, identity provider, hardware passkey and GitHub account, and for the lawyer and screen-reader reviews. `tests/real_world/realcheck.py` checks an SMTP account (host, certificate, login, a real message, arrival in the inbox) and an OpenID Connect provider (discovery, keys, PKCE, algorithms, groups claim); both scripts are tested against local stand-ins. Writing them found a real bug: STARTTLS never verified the mail server's certificate, so the SMTP password could be read by anyone on the path. It now verifies by default (`SECUREAPP_SMTP_TLS_VERIFY=0` is the lab opt-out). **None of these four checks, nor either review, has been done.**

## Detection models (trained on public datasets)
Every model is scored on data it never saw, and its alert threshold is tuned on a validation split carved from the training data, never on the test set.

| Model | Dataset and split | Result on held-out data (at the alert threshold) |
|---|---|---|
| Network intrusion classifier + novelty detector | NSL-KDD, official KDDTrain+ / KDDTest+ | accuracy 78.6 %, precision 96.7 %, recall 72.6 %, false alarms 3.2 %, ROC-AUC 0.957 |
| Modern network classifier | UNSW-NB15, official training / testing partitions | precision 80.4 %, recall 98.4 %, **false alarms 29.4 %**, ROC-AUC 0.981 |
| Phishing host classifier | PhiUSIIL + Majestic Million, domain-disjoint split | precision 97.6 %, recall 41.3 %, false alarms 0.4 %; 90 % on an independent 49-link hand-written set |

What the numbers do not say:
- **Rare attacks are weak.** NSL-KDD recall: DoS 76 %, probe 81 %, remote-to-local 23 %, user-to-root 22 %.
- **UNSW-NB15 generalises poorly across its own partitions** (29 % false alarms), so it is used only in dedicated replay scenarios, never in background traffic, and the app says so.
- **The first URL model was wrong, and the dataset was the reason.** Every legitimate URL in PhiUSIIL is exactly `https://www.<domain>`; a model that saw the full URL scored 99.6 % on its hold-out yet called `https://www.google.com/` phishing. The final model sees only the host name, and legitimate hosts also come from Majestic Million with synthetic subdomains. Its recall on unseen sites is modest (about 4 in 10), so **no warning does not mean safe**.
- The SIEM replays real held-out records through the models; the replay is a demonstration, not field results.

Retrain: see `datasets/README.md`, then
`python -I ml/train.py datasets/raw datasets/raw2 datasets/raw2/phiusiil/PhiUSIIL_Phishing_URL_Dataset.csv datasets/raw2/majestic.csv backend/app/models`
(add `urls-only` to retrain just the link model). The script runs in isolated mode because the inputs are untrusted downloads, and `metrics.json` records the SHA-256 of every source.

## Legal advisor
Pick a situation (data breach, ransomware, account takeover, phishing and fraud, DDoS, insider misuse, vendor breach, IoT compromise, card data, data principal request, children's data) and get deadlines with live countdowns, who must be notified, penalties, evidence to preserve, things to avoid and copy-ready drafts (CERT-In report, Board intimation, notice to individuals, police complaint). It can start from an incident and answers plain-language questions from a curated FAQ.
It knows the DPDP breach-intimation duty is reported to start around 13 May 2027, so before then those steps are shown as recommended and Sec. 43A and the SPDI Rules are pointed out.
The content lives in `backend/app/legal_data.json` with a version, review date and changelog. **It is decision support, not legal advice, and is marked "Not yet reviewed by qualified counsel".**

## The application is itself secure
- Passwords: bcrypt with a secret pepper, 10+ characters, lockout after 5 failures, identical errors for unknown user / wrong password. Password change signs out other devices.
- Two-step verification (TOTP) is **required for administrators and analysts**: sealed with AES-256-GCM, replayed codes rejected, ten single-use recovery codes stored as hashes, admin reset for a lost phone.
- Sessions: HttpOnly, SameSite=Strict, hashed at rest, 30 min idle / 8 h absolute. CSRF token plus custom header on every write. Role-based access checked on the server.
- Shield middleware: rate limiting, signature IDS on query and JSON bodies, automatic IP blocking with a **break-glass** path so an administrator is never locked out, trusted-address list, hardening headers, strict CSP (no inline scripts; inline `<style>` only through a fresh per-response nonce plus the hash of the toast library's static stylesheet), HSTS over HTTPS.
- Hash-chained audit trail with fast incremental checks and a full verification every 30 minutes; Ed25519-signed evidence export and **signed report package** (PDF + data + signature + public key, verifiable offline).
- IoT telemetry and external log collectors are authenticated by HMAC-SHA256 with timestamp and one-time nonce (`tools/forward_logs.py`).
- Webhook and e-mail alerts, with an SSRF guard on webhook URLs. Spreadsheet-formula neutralisation in CSV exports. Event writes are queued so request handlers never wait on the database.

## Tests
| Suite | Command | Covers |
|---|---|---|
| Backend (191+; more with PostgreSQL and Redis) | `cd backend && python -m unittest discover -s tests` | auth, MFA and recovery codes, CSRF, RBAC, atomic setup, IDS and break-glass, framework engine and evidence rule, assets, models, legal engine, the architecture endpoints (access, caching, audit trail), the ATT&CK Navigator export, the live gauges |
| Two workers | `REDIS_URL=redis://... python -m unittest tests.test_bus` | shared rate limits and blocks, strikes across workers, one leader and failover, event hand-off, shared gauge counters, Redis-down fallback (the gauge logic also runs without Redis against an in-memory stand-in) |
| HTTPS (1) | included above | real TLS process: HSTS, Secure cookie, plain HTTP refused |
| Frontend (257) | `cd frontend && npm test` | formatting helpers, lesson data and the drawing layout engine (every step of every lesson: no label or link over a device), device profiles and consoles, tours, presenter mode |
| Lint | `cd frontend && npm run lint` | Biome with `--error-on-warnings`: zero diagnostics is the standard and any new one fails CI. Suppressions are written next to the code with a reason; `noNonNullAssertion` is switched off project-wide (TypeScript strict mode covers the real risk and many assertions follow an explicit check), and test files may use `any` |
| Bundle budget | `cd frontend && npm run build && npm run check:bundle` | gzipped JavaScript for first load, the largest page chunk and the total, against `bundle-budget.json` |
| Browser (290 checks) | `python tests/e2e/run_all.py --out e2e-output` | three independent suites run side by side, each on its own server: `core` (long account and compliance journeys, keyboard, accessibility scan on every page in both themes, phone widths), `walkthrough` (tours, lessons, device lab, tech stack, presenter, exports) and `layout` (nothing overlaps or runs off screen at 1920 to 360 wide, larger text, canvas re-fit on resize). Add `--browser firefox` or `webkit`; one suite alone is `e2e_ui.py --suite <name>` |
| Load | `python tests/load/loadtest.py` | 40 concurrent clients, 5 live streams and an attack burst |

Measured on one machine, single process, load generator on the same machine (so absolute latencies are pessimistic): about 240 requests/s with 40 concurrent clients, p50 130 ms, p95 330 ms, zero errors. During a burst of 400 hostile requests p95 rises to about 790 ms (2.4x), with no errors, no dropped events, every live stream receiving every event, and the audit chain intact.
Dependency audit: `npm audit` clean (0 vulnerabilities, production and dev); `pip-audit` clean for the lock file. The lock is tested on Python 3.14 locally (the full backend suite) and on 3.12 in CI and Docker.

## Key management, audit anchoring and capacity
- **Keys** (Settings, Encryption keys; administrators). The master key (AES-256-GCM) seals authenticator seeds, device and webhook secrets, the AI, SMTP and SSO settings and every uploaded file; each sealed value and file names the key that sealed it. *Rotate* writes the old key aside, switches to a new one and re-seals everything; run it again if interrupted. A retired key can be deleted only once nothing uses it, and backups carry the retired keys so older backups still restore. Keys supplied through `MASTER` and `SIGNING` cannot be rotated in the app: rotate them in your secret manager, put the old master key in `MASTER_PREVIOUS`, then press *Re-seal*. Rotating the signing key keeps the old public key, so earlier signatures still verify. The password pepper cannot be rotated without every user resetting a password, and the page says so. Every action asks for the administrator's password again and is audited; a self-check warns when a key is past the policy (default 365 days).
- **Audit anchors** (Audit, Outside anchors). The hash chain proves the log to itself; an anchor records its latest entry number and hash, signed with the signing key, in a file on another disk or share and/or a webhook, plus the database. Verification re-checks the whole chain and every anchor: an edited entry, a history re-hashed end to end, entries cut off the end and a deleted or altered anchor each show up. Limit: someone who controls the server, the anchor destination and the signing key can still forge history.
- **Capacity** (Settings, Capacity; `/scope`). Measured on the install: bytes per row, events a day, disk free, the size the event window will reach at the retention you set, and an on-demand raw write-speed benchmark on a temporary database (an upper bound, since detection and live push cost more). The Scope and limits page says what the product is for and what it is not.

## Interface
- **Navigation by job**: Today, Watch and respond, Assess and govern, Prove, Learn, Account. The order follows the role (analysts start with what to watch, administrators with governance, viewers with posture and proof), and the Overview opens with a focus strip for the role.
- **Design system** (`/design`): the layout primitives (Stack, Row, Grid, Truncate), the three rules that stop overlap and cut-off text, and live examples of the components, empty and error states, with a width slider.
- **Empty and error states**: a page whose data fails to load shows one message with *Try again* for every failed request; lists say what to do next when empty. A browser check aborts a request and retries it.
- **Table alternatives**: the network map and the database schema each have a Table view (keyboard and screen-reader friendly), and the mini-map can be switched off. Choices are remembered per browser.
- **Presentation mode** (header button or Alt+P): larger type and stronger contrast; every page is checked for overlap at that size.
- **Print**: pages print on light paper with the organisation, page title and date in a header and a footer, controls hidden and scroll boxes opened out; checked in Chromium by exporting PDFs.
- **Console**: the device console answers like the real tools (layouts, wording, timing; `ping` and scans stream and Ctrl+C stops them), keeps files you create for the session, completes with Tab, can be zoomed, wrapped and opened in a movable, resizable window. It is an emulation: nothing runs.

## Performance and visual checks
- `python tests/perf/vitals.py [--throttle 4] [--enforce]` loads each page cold in Chromium and reports largest contentful paint, layout shift and long tasks (budgets: LCP 2.5 s, CLS 0.1, 600 ms of long tasks with the CPU slowed 4x). Measured with the CPU slowed 4x, every page passes except the Overview's long-task time (about 870 ms), which is the heaviest page.
- `python tests/visual/visual.py` compares 54 screens (18 desktop and 9 phone pages, both themes) against stored baselines; `--update` accepts a new look. Baselines are valid on the platform that made them.

## Stack
FastAPI, SQLite, scikit-learn, ReportLab, bcrypt, cryptography, pyotp, dnspython on the back end.
React 19, TypeScript, Vite, Tailwind CSS v4, TanStack Query and Table, React Flow (@xyflow/react), dnd-kit, Recharts, Motion, cmdk, Sonner, Radix UI on the front end; axe-core, Playwright and Vitest for testing.
Design follows the "unslop" guidance: one accent colour, no gradients or glows, sentence-case copy, consistent spacing, motion only where it explains state.

## Limits to state honestly
- **The malware-case lab terminal is a simulation.** It answers from a small in-browser model of one Windows machine (PowerShell and Command Prompt share it) and one Ubuntu machine, with a case-specific starting state (for example a running `mssecsvc2.0` service for WannaCry). State changes while the page is open (stop a service, block a port, delete a Run key) and resets with the reset button. Nothing runs on a real machine, no sample is downloaded or run, and VirusTotal figures are typed in by the user, not fetched.
- **Scale-out is limited.** Several workers work (PostgreSQL + Redis), but detector state lives in the leader's memory, so a failover restarts correlation from empty; Redis and PostgreSQL themselves are single instances here (no replicas, no Sentinel/Patroni).
- **Uploaded evidence** is limited to a short allow-list (pdf, png, jpg, txt, csv, md, log, json, docx, xlsx, pptx), 10 MB each, checked by content, encrypted at rest with the app's master key and pinned by SHA-256 in the audit trail. Malware scanning works only if you connect ClamAV (`CLAMAV_HOST`); without it the UI says so. Files live on the `/data` volume, so it needs the same protection as the keys.
- **Scheduled reports** need an SMTP server (Settings, Notifications). They are sent in server time, a missed run is sent once on restart, and delivery is tested only against a local test mail server, never a real mailbox.
- **The NVD lookup and the email checker call the internet** (NVD API, public DNS). Offline they fall back to cached results or fail with a clear message. Vulnerability matching is by CPE and can miss or over-match; confirm findings before acting.
- **Framework mappings and the checklists are indicative self-assessments**, not an ISO certification, a PCI QSA report or an audit.
- **Not done:** multiple organisations in one install; the interface is English only; in-app backups for PostgreSQL (use `pg_dump`); a scan result for the container image (see below). A screen reader was never used on the interface, and automated checks find only part of the accessibility problems. Nobody has reviewed the legal content or the framework mappings who is qualified to; the SoA, checklists and mappings are aids, not audit results.
- **Playbooks act on real systems**: a block rule can lock out a legitimate address that triggers a rule. Test with a short block time first.
- **Not tested against a real mailbox, a real Microsoft/Google tenant, or a hardware passkey** (the passkey browser test uses Chromium's virtual authenticator). Runbooks and checking scripts are in `docs/`; the results table there is empty.
- **The AI assistant calls an outside service** (Groq), is rate limited by its free tier, and can still be wrong. It is off until an administrator turns it on.
- **The event stream is simulated** plus this app's own security events, devices you register and collectors you connect. Everything simulated is labelled.
- **Behind a reverse proxy** set `FORWARDED_ALLOW_IPS`, otherwise every client appears to come from the proxy. The Docker image and the two-worker compose stack were built and tested locally. `.github/workflows/ci.yml` has **never run on GitHub** (it cannot be run locally), and its new image-scan step (Trivy, fixable HIGH and CRITICAL fail the build) has not run anywhere: when I tried it locally the scanner could not download its vulnerability database because TLS certificate verification failed in this environment, and I did not turn verification off. Until CI runs it, the operating system layer of the image is unscanned; `pip-audit` covers the Python libraries.
- The models are trained on public benchmark datasets, not your own traffic; real deployments need retraining on local data.
- Legal content is an educational summary awaiting counsel review. Items marked Verify depend on commencement dates (for example DPDP Rule 7) or scope.
- Screen readers were not used. Automated accessibility checks pass, but they catch only part of the problems.
