import type { Line, Tone } from "./devices";

export type NodeState = "ok" | "warn" | "crit" | "blocked" | "seen";
export interface LNode { id: string; kind: string; label: string; x: number; y: number }
export interface Flow { from: string; to: string; tone: "normal" | "attack" | "blocked" | "alert"; label?: string }
export interface Phase {
  title: string; text: string; flows: Flow[]; states?: Record<string, NodeState>;
  attacker?: Line[]; victim?: Line[]; aegis?: { rule: string; sev: "low" | "medium" | "high" | "critical"; text: string };
}
export interface Lesson {
  id: string; scenario: string; title: string; tagline: string; mitre: string;
  cause: { headline: string; points: string[] };
  nodes: LNode[]; phases: Phase[];
  defended: { headline: string; phases: Phase[] };
  controls: { kind: "prevent" | "detect" | "respond"; text: string }[];
  legal?: string; look: { label: string; to: string }[];
}

const l = (t: string, tone?: Tone): Line => ({ t, tone });
const atk = { id: "atk", kind: "internet", label: "Attacker", x: 60, y: 150 };
const aegis = (x = 300, y = 262): LNode => ({ id: "aegis", kind: "ids", label: "Aegis SIEM", x, y });

export const LESSONS: Lesson[] = [
  {
    id: "brute-force", scenario: "brute_force", title: "Password guessing", tagline: "A login page, a list of common passwords and no limit on tries.", mitre: "T1110 Credential Access",
    cause: { headline: "The sign-in page lets anyone try forever, and one password is all it takes.", points: [
      "People pick short, common or reused passwords; leaked lists make the first million guesses nearly free.",
      "Nothing counts failures, so a bot can try thousands of passwords a minute.",
      "A password alone is the only barrier. No second factor means a correct guess is a full break-in.",
    ] },
    nodes: [atk, { id: "fw", kind: "firewall", label: "Firewall", x: 190, y: 150 }, { id: "web", kind: "web", label: "Sign-in page", x: 340, y: 150 }, { id: "db", kind: "database", label: "Student records", x: 500, y: 150 }, aegis(340, 262)],
    phases: [
      { title: "Find the door", text: "The attacker looks for a sign-in page on the public website. HTTPS 443 is open on purpose, so the firewall lets the request through.", flows: [{ from: "atk", to: "fw", tone: "normal" }, { from: "fw", to: "web", tone: "normal" }], attacker: [l("$ curl -I https://portal.college.edu/login"), l("HTTP/2 200  (login form found)", "ok")], victim: [l("GET /login 200 198.51.100.77", "dim")] },
      { title: "Try thousands of passwords", text: "A script feeds a list of common passwords to the admin account. Each failure is logged, but nothing slows the attacker down.", flows: [{ from: "atk", to: "fw", tone: "attack", label: "11 tries / 3 s" }, { from: "fw", to: "web", tone: "attack" }], states: { web: "warn" }, attacker: [l("$ hydra -l admin -P common.txt https-post-form"), l("[ATTEMPT] admin / 123456", "dim"), l("[ATTEMPT] admin / password", "dim"), l("[ATTEMPT] admin / admin@123", "dim")], victim: [l("auth.fail admin from 198.51.100.77  (1)", "warn"), l("auth.fail admin from 198.51.100.77  (2)", "warn"), l("auth.fail admin from 198.51.100.77  (11)", "warn")] },
      { title: "Aegis sees the pattern", text: "Eleven failures from one address in seconds is not a person who forgot a password. The brute-force rule fires and the event is mapped to MITRE T1110.", flows: [{ from: "web", to: "aegis", tone: "alert" }], states: { web: "warn", aegis: "seen" }, aegis: { rule: "Brute-force login attempts", sev: "medium", text: "11 failed logins for admin from one IP inside 3 seconds." } },
      { title: "A guess lands", text: "On the next try the password is right. The login succeeds from a new country on a device never seen before, which is the second clue.", flows: [{ from: "atk", to: "web", tone: "attack" }], states: { web: "crit", aegis: "seen" }, attacker: [l("[443][http-post-form] login: admin   password: admin@123", "crit")], victim: [l("auth.success admin from 198.51.100.77  country=RO new_device=true", "crit")], aegis: { rule: "Account compromised after brute force", sev: "high", text: "A success right after many failures. This rule opens an incident and starts the CERT-In clock." } },
      { title: "The data is reachable", text: "With an administrator session the attacker reads the student database. Personal data left the building, which makes this a reportable breach.", flows: [{ from: "web", to: "db", tone: "attack" }], states: { web: "crit", db: "crit", aegis: "seen" }, attacker: [l("$ GET /api/students?limit=all  200  18,402 rows", "crit")] },
    ],
    defended: { headline: "Three small controls stop it at three different points.", phases: [
      { title: "Find the door", text: "Same start: the login page is public. The difference is what happens next.", flows: [{ from: "atk", to: "fw", tone: "normal" }, { from: "fw", to: "web", tone: "normal" }] },
      { title: "The guessing slows to a stop", text: "The shield limits attempts per address, and the account locks after five failures. The attacker is now guessing against a wall.", flows: [{ from: "atk", to: "fw", tone: "blocked", label: "429 Too many" }], states: { fw: "ok", web: "ok" }, victim: [l("auth.fail admin (5)  account locked 15 min", "ok"), l("shield: rate limit exceeded, 198.51.100.77", "ok")] },
      { title: "The address is blocked", text: "The brute-force alert triggers a playbook that blocks the address for an hour. Later requests never reach the application.", flows: [{ from: "web", to: "aegis", tone: "alert" }, { from: "atk", to: "fw", tone: "blocked", label: "IP blocked" }], states: { aegis: "seen" }, aegis: { rule: "Brute-force login attempts", sev: "medium", text: "Playbook 'Block hostile IP' ran automatically." } },
      { title: "Even a right password is not enough", text: "Suppose the password was guessed anyway. Sign-in now asks for a one-time code or passkey the attacker does not have.", flows: [{ from: "atk", to: "web", tone: "blocked", label: "MFA required" }], states: { web: "ok" }, victim: [l("auth.mfa_required admin  code not supplied", "ok")] },
    ] },
    controls: [{ kind: "prevent", text: "Multi-factor authentication or passkeys on every account, mandatory for administrators." }, { kind: "prevent", text: "Account lockout and per-address rate limits on sign-in." }, { kind: "prevent", text: "Passwords stored as salted, peppered bcrypt hashes; breached-password check at set time." }, { kind: "detect", text: "Brute-force and compromised-account rules correlating failures with a later success." }, { kind: "respond", text: "Automatic address block and a forced password reset for the account." }],
    legal: "If personal data was read, CERT-In must be told within 6 hours, and the Data Protection Board must be informed, with a detailed report within 72 hours.", look: [{ label: "Detection rules", to: "/detections" }, { label: "Settings, Account", to: "/settings" }],
  },

  {
    id: "phishing", scenario: "phishing_chain", title: "Phishing to data theft", tagline: "One convincing email, one click, and a stranger is signed in as a staff member.", mitre: "T1566 to T1530",
    cause: { headline: "People are the easiest door, and the email system will deliver forged mail unless told not to.", points: [
      "The sender domain differs by one character (co11ege, not college) and nothing checks it.",
      "SPF, DKIM and DMARC are not enforced, so the mail gateway cannot tell forged from real.",
      "A stolen password works from anywhere because there is no second factor.",
      "Nothing watches for a huge download by someone who has never done one.",
    ] },
    nodes: [atk, { id: "mail", kind: "mail", label: "Mail gateway", x: 210, y: 56 }, { id: "pc", kind: "endpoint", label: "Staff PC", x: 210, y: 244 }, { id: "saas", kind: "cloud", label: "Cloud storage", x: 420, y: 150 }, aegis(540, 244)],
    phases: [
      { title: "A look-alike email arrives", text: "The message claims to be IT support and comes from co11ege-support.com. SPF fails, but the gateway only marks it, it does not reject it.", flows: [{ from: "atk", to: "mail", tone: "attack" }, { from: "mail", to: "pc", tone: "attack" }], states: { mail: "warn" }, victim: [l("mail.inbound from co11ege-support.com  SPF=fail lookalike=true", "warn")] },
      { title: "The click", text: "The member of staff clicks the link and lands on a fake sign-in page. The URL model scores it as phishing, but the browser already loaded it.", flows: [{ from: "pc", to: "atk", tone: "attack", label: "password typed" }], states: { pc: "warn", mail: "warn" }, victim: [l("mail.click a.kumar -> https://co11ege-support.com/verify  phish_score=0.97", "crit")] },
      { title: "Signed in as a.kumar", text: "The attacker uses the stolen password from another country, on a new device. Without a second factor the login just works.", flows: [{ from: "atk", to: "saas", tone: "attack" }], states: { pc: "warn", saas: "warn" }, victim: [l("auth.success a.kumar country=NG new_device=true", "crit")], aegis: { rule: "Phishing click followed by anomalous login", sev: "high", text: "A flagged click, then a login from a new country within minutes." } },
      { title: "1.8 GB leaves", text: "The attacker downloads student-records.zip. No single event is dramatic; the story only shows when they are joined together.", flows: [{ from: "saas", to: "atk", tone: "attack", label: "1,840 MB" }], states: { saas: "crit", pc: "warn" }, victim: [l("cloud.download a.kumar student-records.zip 1840 MB", "crit")] },
      { title: "Aegis joins the dots", text: "Spoofed mail, click, strange login and bulk download become one chain. A critical incident opens with the CERT-In and DPDP clocks already running.", flows: [{ from: "saas", to: "aegis", tone: "alert" }, { from: "pc", to: "aegis", tone: "alert" }], states: { saas: "crit", aegis: "seen" }, aegis: { rule: "Phishing > login > bulk download", sev: "critical", text: "Incident opened. CERT-In 6 h and DPDP 72 h countdowns started." } },
    ],
    defended: { headline: "Every link in the chain has a control that breaks it.", phases: [
      { title: "The mail is rejected", text: "DMARC is set to reject. The forged domain fails SPF and DKIM alignment, so the gateway refuses the message and the staff member never sees it.", flows: [{ from: "atk", to: "mail", tone: "blocked", label: "DMARC reject" }], states: { mail: "ok" }, victim: [l("550 5.7.1 rejected: DMARC policy (co11ege-support.com)", "ok")] },
      { title: "A click that goes nowhere", text: "If a message does slip through, the link checker flags the look-alike domain and the web filter blocks the page.", flows: [{ from: "pc", to: "atk", tone: "blocked", label: "URL blocked" }], states: { pc: "ok" }, victim: [l("urlcheck phish_score=0.97  action=block", "ok")] },
      { title: "A stolen password is useless", text: "The attacker has the password but not the passkey. The sign-in is refused and the failed attempt is itself an alert.", flows: [{ from: "atk", to: "saas", tone: "blocked", label: "passkey required" }], states: { saas: "ok" }, aegis: { rule: "Impossible travel login", sev: "medium", text: "A sign-in attempt from a country the user was not in an hour ago." } },
    ] },
    controls: [{ kind: "prevent", text: "SPF, DKIM and DMARC at p=reject, and a gateway that honours them." }, { kind: "prevent", text: "Passkeys or one-time codes so a stolen password alone fails." }, { kind: "prevent", text: "Awareness training with real phishing practice, and an easy 'report phish' button." }, { kind: "detect", text: "Correlation across mail, sign-in and cloud logs, not each in isolation." }, { kind: "respond", text: "Revoke sessions, reset the password and notify within the legal clocks." }],
    legal: "Personal data in the download makes this notifiable: CERT-In within 6 hours, and the Data Protection Board informed, with a detailed report within 72 hours.", look: [{ label: "E-mail security", to: "/email" }, { label: "Incidents", to: "/incidents" }, { label: "Legal advisor", to: "/legal" }],
  },

  {
    id: "web-injection", scenario: "web_attack", title: "SQL injection", tagline: "A search box that trusts what it is given, and a database that answers anything.", mitre: "T1190 Initial Access",
    cause: { headline: "The application glues user text into a database query, so the text becomes part of the command.", points: [
      "Queries are built by string concatenation instead of parameters.",
      "The web application connects as a database owner with rights to every table.",
      "No web application firewall or input checks sit in front of the page.",
    ] },
    nodes: [atk, { id: "waf", kind: "firewall", label: "Firewall", x: 190, y: 150 }, { id: "web", kind: "web", label: "Public website", x: 340, y: 150 }, { id: "db", kind: "database", label: "Student database", x: 500, y: 150 }, aegis(340, 262)],
    phases: [
      { title: "Probe with a quote mark", text: "The attacker types a single apostrophe into the search box. If the page errors, the input is going straight into SQL.", flows: [{ from: "atk", to: "waf", tone: "attack" }, { from: "waf", to: "web", tone: "attack" }], states: { web: "warn" }, attacker: [l("GET /search?q=' "), l("500: You have an error in your SQL syntax near '''", "crit")], victim: [l("web.request /search?q=%27  500", "warn")] },
      { title: "Rewrite the query", text: "Now the attacker adds a UNION that asks the database for something else entirely: the users table.", flows: [{ from: "web", to: "db", tone: "attack", label: "UNION SELECT" }], states: { web: "warn", db: "warn" }, attacker: [l("GET /search?q=' UNION SELECT username,pw_hash FROM users--")], victim: [l("web.request  pattern=sqli  UNION SELECT", "crit")] },
      { title: "A wave of attempts", text: "Tools like sqlmap send hundreds of variants. Aegis counts the matching requests from one source and raises the web-attack rule.", flows: [{ from: "web", to: "aegis", tone: "alert" }], states: { web: "warn", db: "warn", aegis: "seen" }, aegis: { rule: "Web application attack pattern", sev: "high", text: "23 injection-pattern requests from one IP within a minute. MITRE T1190." } },
      { title: "The table comes back", text: "One variant works. The page prints usernames and password hashes, and the same trick walks through every other table.", flows: [{ from: "db", to: "atk", tone: "attack", label: "users dump" }], states: { web: "crit", db: "crit", aegis: "seen" }, attacker: [l("admin | $2b$12$Qx0…", "crit"), l("a.kumar | $2b$12$7Lm…", "crit")] },
    ],
    defended: { headline: "Fix the cause in code, and add two layers around it.", phases: [
      { title: "Parameterised queries", text: "The query is a fixed template and the search text is passed separately as data. An apostrophe is just an apostrophe, so there is nothing to inject into.", flows: [{ from: "atk", to: "web", tone: "normal" }, { from: "web", to: "db", tone: "normal", label: "prepared stmt" }], states: { web: "ok", db: "ok" }, attacker: [l("GET /search?q=' UNION SELECT…"), l("200: 0 results for “' UNION SELECT…”", "ok")] },
      { title: "The firewall drops known patterns", text: "A web application firewall recognises the injection signature and refuses the request before the application sees it.", flows: [{ from: "atk", to: "waf", tone: "blocked", label: "WAF block" }], states: { waf: "ok" }, aegis: { rule: "Web application attack pattern", sev: "medium", text: "Blocked and logged, so the attempt is visible without having succeeded." } },
      { title: "Least privilege limits the damage", text: "Even if something got through, the application's database user can only read the tables it needs, not the users table.", flows: [{ from: "web", to: "db", tone: "blocked", label: "permission denied" }], states: { db: "ok" } },
    ] },
    controls: [{ kind: "prevent", text: "Parameterised queries or an ORM everywhere; never concatenate user input into SQL." }, { kind: "prevent", text: "A database account per application with only the privileges it needs." }, { kind: "prevent", text: "Web application firewall and input validation as a second layer." }, { kind: "detect", text: "Alert on injection signatures and on database errors that leak to users." }, { kind: "respond", text: "Rotate every credential in the exposed tables and notify affected people." }],
    legal: "A leak of personal data is a reportable breach under CERT-In directions and the DPDP Act.", look: [{ label: "SIEM", to: "/siem" }, { label: "Vulnerabilities", to: "/vulns" }],
  },

  {
    id: "ddos", scenario: "ddos", title: "Denial-of-service flood", tagline: "Thousands of machines ask for the same page until nobody else can.", mitre: "T1498 Impact",
    cause: { headline: "A server can answer only so many requests, and anyone can send more than that.", points: [
      "Cheap rented botnets can send millions of requests a second.",
      "The site is served from one place with no caching or scrubbing in front.",
      "Nothing sheds load, so legitimate students are queued behind the flood.",
    ] },
    nodes: [{ id: "atk", kind: "internet", label: "Botnet", x: 60, y: 150 }, { id: "fw", kind: "firewall", label: "Firewall", x: 200, y: 150 }, { id: "web", kind: "web", label: "Exam portal", x: 360, y: 150 }, { id: "stu", kind: "endpoint", label: "Students", x: 510, y: 70 }, aegis(360, 262)],
    phases: [
      { title: "A normal exam morning", text: "A few hundred students use the portal. Response times are well under half a second.", flows: [{ from: "stu", to: "web", tone: "normal" }], victim: [l("web.request rate=42/s p95=180ms", "ok")] },
      { title: "The flood begins", text: "A botnet of about 4,000 machines starts requesting the same heavy page. Traffic climbs a hundred times in seconds.", flows: [{ from: "atk", to: "fw", tone: "attack", label: "9,000 req/s" }, { from: "fw", to: "web", tone: "attack" }], states: { web: "warn" }, attacker: [l("botnet: 4,012 nodes -> GET /results?year=2026", "dim")], victim: [l("web.request rate=9100/s p95=2.4s", "warn")] },
      { title: "The portal falls over", text: "Workers are all busy, the queue fills and real students get timeouts. This is the harm: availability, the A in CIA.", flows: [{ from: "atk", to: "web", tone: "attack" }, { from: "stu", to: "web", tone: "blocked", label: "timeout" }], states: { web: "crit" }, victim: [l("web.request p95=30s  errors=71%", "crit")] },
      { title: "Aegis raises the alarm", text: "The flood rule and the NSL-KDD model both flag the traffic shape. An incident opens, and DDoS is on the CERT-In reportable list.", flows: [{ from: "web", to: "aegis", tone: "alert" }], states: { web: "crit", aegis: "seen" }, aegis: { rule: "Distributed flood against web tier", sev: "high", text: "Request rate 200x baseline from 4,000 sources. MITRE T1498." } },
    ],
    defended: { headline: "Absorb it far away, and keep the people you want.", phases: [
      { title: "Scrub upstream", text: "A traffic-scrubbing or CDN layer sits in front. It absorbs the flood and passes on only requests that look like browsers.", flows: [{ from: "atk", to: "fw", tone: "blocked", label: "dropped upstream" }], states: { fw: "ok" } },
      { title: "Shed load, keep service", text: "Per-address rate limits and cached results mean the heavy page is computed once, not 9,000 times a second. Students keep working.", flows: [{ from: "stu", to: "web", tone: "normal" }, { from: "atk", to: "web", tone: "blocked", label: "429" }], states: { web: "ok" }, victim: [l("web.request p95=210ms  shed=94%", "ok")] },
      { title: "Block the worst sources", text: "The alert triggers a playbook that blocks the noisiest addresses. The incident is recorded with timestamps for the report.", flows: [{ from: "web", to: "aegis", tone: "alert" }], states: { aegis: "seen" }, aegis: { rule: "Distributed flood against web tier", sev: "medium", text: "Handled automatically. No downtime recorded." } },
    ] },
    controls: [{ kind: "prevent", text: "CDN or scrubbing service, and caching for heavy read pages." }, { kind: "prevent", text: "Rate limits per address and per account, with graceful 429 responses." }, { kind: "detect", text: "Baselines for request rate and error rate with alerts on a sharp rise." }, { kind: "respond", text: "A written DoS runbook, including the upstream provider's emergency contact." }],
    legal: "DoS and DDoS attacks are on the CERT-In list of reportable incidents.", look: [{ label: "SIEM", to: "/siem" }, { label: "Procedures", to: "/framework/procedures" }],
  },

  {
    id: "port-scan", scenario: "port_scan", title: "Port scan and exposure", tagline: "Before breaking in, an attacker knocks on every door to see which are unlocked.", mitre: "T1046 Discovery",
    cause: { headline: "Services that should be private answer the internet, and no one notices the knocking.", points: [
      "Remote desktop, database and admin ports were opened 'temporarily' and never closed.",
      "There is no default-deny firewall, so anything not explicitly blocked is allowed.",
      "No sensor looks at the edge, so a scan leaves no trace anyone reads.",
    ] },
    nodes: [atk, { id: "fw", kind: "firewall", label: "Edge firewall", x: 200, y: 150 }, { id: "web", kind: "web", label: "Public website", x: 370, y: 70 }, { id: "pc", kind: "endpoint", label: "Admin PC", x: 370, y: 230 }, { id: "db", kind: "database", label: "Database", x: 520, y: 150 }, aegis(200, 262)],
    phases: [
      { title: "Knock on every door", text: "The attacker sends a connection request to each of the first thousand ports on the public address and notes which ones answer.", flows: [{ from: "atk", to: "fw", tone: "attack", label: "1-1000" }], states: { fw: "warn" }, attacker: [l("$ nmap -sS -p 1-1000 203.0.113.10"), l("Starting scan…", "dim")], victim: [l("net.conn 1000 ports in 4 s from 198.51.100.77", "warn")] },
      { title: "Found the open ones", text: "443 is expected. 3389, remote desktop, also answers, and so does 3306, the database. Those two should never be reachable from outside.", flows: [{ from: "fw", to: "web", tone: "normal" }, { from: "fw", to: "pc", tone: "attack", label: "3389" }, { from: "fw", to: "db", tone: "attack", label: "3306" }], states: { pc: "crit", db: "crit" }, attacker: [l("443/tcp  open  https"), l("3389/tcp open  ms-wbt-server", "crit"), l("3306/tcp open  mysql", "crit")] },
      { title: "Aegis notices", text: "Hitting that many ports in seconds is a scan, not a visitor. The rule and the probe model both fire.", flows: [{ from: "fw", to: "aegis", tone: "alert" }], states: { pc: "crit", db: "crit", aegis: "seen" }, aegis: { rule: "Port scan / service discovery", sev: "medium", text: "1,000 ports probed from one IP in 4 seconds. MITRE T1046." } },
      { title: "The next step is predictable", text: "Now the attacker tries default or stolen passwords on remote desktop. Exposure turned a harmless scan into an open door.", flows: [{ from: "atk", to: "pc", tone: "attack", label: "RDP login" }], states: { pc: "crit", db: "crit", aegis: "seen" }, victim: [l("auth.fail rdp administrator ×40", "crit")] },
    ],
    defended: { headline: "Close what should be closed, and see the rest.", phases: [
      { title: "Default deny", text: "The firewall allows only 443 to the website. Every other port is silently dropped, so the scan finds almost nothing.", flows: [{ from: "atk", to: "fw", tone: "blocked", label: "filtered" }, { from: "fw", to: "web", tone: "normal" }], states: { fw: "ok", pc: "ok", db: "ok" }, attacker: [l("443/tcp  open  https"), l("999 ports filtered", "ok")] },
      { title: "Admin reach is a VPN", text: "Remote desktop is reachable only through a VPN with a second factor, from inside the management zone.", flows: [{ from: "pc", to: "db", tone: "normal", label: "via VPN only" }], states: { pc: "ok", db: "ok" } },
      { title: "The scan still gets logged", text: "An IDS sensor watches the edge. The scan is caught and recorded even though it learned nothing useful.", flows: [{ from: "fw", to: "aegis", tone: "alert" }], states: { aegis: "seen" }, aegis: { rule: "Port scan / service discovery", sev: "low", text: "Logged for trend analysis. No exposed service found." } },
    ] },
    controls: [{ kind: "prevent", text: "Default-deny firewall policy; open only what the business needs, per zone." }, { kind: "prevent", text: "Remote administration only over a VPN with MFA, never a public port." }, { kind: "detect", text: "An IDS at the network edge and a rule for many-port probes." }, { kind: "detect", text: "Regular external scans of your own addresses, so you find it before they do." }],
    look: [{ label: "Network map", to: "/network" }, { label: "Detection rules", to: "/detections" }],
  },

  {
    id: "rogue-iot", scenario: "iot_spoof", title: "Rogue and spoofed IoT device", tagline: "A sensor claims to be a trusted camera. Without proof, the system believes it.", mitre: "T1200 Initial Access",
    cause: { headline: "Devices are trusted by name, not by proof, so anyone can impersonate one.", points: [
      "Cheap devices ship with a shared default password or no authentication at all.",
      "Readings are not signed, so a forged or replayed message looks identical to a real one.",
      "Firmware is never verified, so a modified device keeps working as if nothing happened.",
    ] },
    nodes: [{ id: "cam", kind: "iot", label: "Real camera", x: 70, y: 70 }, { id: "rogue", kind: "iot", label: "Rogue device", x: 70, y: 230 }, { id: "ap", kind: "wifi", label: "Wi-Fi AP", x: 220, y: 150 }, { id: "hub", kind: "server", label: "Collector", x: 390, y: 150 }, aegis(520, 150)],
    phases: [
      { title: "Normal telemetry", text: "The real camera reports its status to the collector every few seconds. The collector trusts anything that arrives with the camera's name.", flows: [{ from: "cam", to: "ap", tone: "normal" }, { from: "ap", to: "hub", tone: "normal" }], victim: [l("iot cam-07 temp=41 motion=0", "ok")] },
      { title: "Someone plugs in a copy", text: "An attacker connects a small board that announces itself as cam-07. The name is all the collector checks.", flows: [{ from: "rogue", to: "ap", tone: "attack" }, { from: "ap", to: "hub", tone: "attack" }], states: { rogue: "crit", hub: "warn" }, attacker: [l("$ send --id cam-07 --temp 18 --motion 0")], victim: [l("iot cam-07 temp=18 (accepted)", "crit")] },
      { title: "False data is believed", text: "The collector now holds two sources for one camera. Spoofed 'all quiet' readings hide a real event, or trigger a false alarm.", flows: [{ from: "rogue", to: "hub", tone: "attack" }], states: { rogue: "crit", hub: "crit" }, victim: [l("iot cam-07 motion=0 while door sensor=open", "crit")] },
    ],
    defended: { headline: "Aegis does it differently: every reading must prove who sent it.", phases: [
      { title: "Every device has its own key", text: "Each device is registered with a secret that is sealed with AES-GCM on the server. Every message is signed with HMAC-SHA256 using it.", flows: [{ from: "cam", to: "ap", tone: "normal", label: "signed" }, { from: "ap", to: "hub", tone: "normal" }], states: { hub: "ok" }, victim: [l("iot cam-07 sig=ok nonce=9f2c… accepted", "ok")] },
      { title: "A forged reading fails", text: "The rogue device does not know the secret, so its signature is wrong. The message is dropped and the attempt is an event.", flows: [{ from: "rogue", to: "ap", tone: "attack" }, { from: "ap", to: "hub", tone: "blocked", label: "bad signature" }], states: { rogue: "crit", hub: "ok", aegis: "seen" }, victim: [l("iot cam-07 sig=BAD rejected", "crit")], aegis: { rule: "Rogue / spoofed IoT device", sev: "high", text: "A message claiming cam-07 failed signature verification." } },
      { title: "A replayed reading fails too", text: "Recording a real signed message and sending it later does not work: each message carries a one-time number that the server remembers.", flows: [{ from: "rogue", to: "hub", tone: "blocked", label: "nonce reused" }], states: { rogue: "crit", hub: "ok", aegis: "seen" }, victim: [l("iot cam-07 nonce=9f2c… already seen, replay rejected", "warn")] },
    ] },
    controls: [{ kind: "prevent", text: "A unique credential per device, never a shared default; sign every message." }, { kind: "prevent", text: "Replay protection with nonces and a short time window." }, { kind: "prevent", text: "Signed firmware, verified at boot, with a way to update it." }, { kind: "prevent", text: "Put IoT on its own VLAN with no route to servers." }, { kind: "detect", text: "Alert when a device appears that is not in the registry, or fails verification." }],
    look: [{ label: "Assets and sources", to: "/assets" }, { label: "Network map", to: "/network" }],
  },

  {
    id: "cloud-bucket", scenario: "cloud_misconfig", title: "Public cloud storage", tagline: "A file share set to 'anyone with the link', found by a scanner within hours.", mitre: "T1530 Collection",
    cause: { headline: "One setting, made in a hurry, exposed data to the whole internet.", points: [
      "A bucket was made public to share a file quickly, and never made private again.",
      "Nobody checks cloud settings automatically, so drift goes unnoticed.",
      "Permissions are broad because narrowing them takes time.",
    ] },
    nodes: [{ id: "eng", kind: "endpoint", label: "Engineer", x: 70, y: 70 }, { id: "bucket", kind: "cloud", label: "Storage bucket", x: 300, y: 150 }, atk, aegis(300, 262)].map((n) => (n.id === "atk" ? { ...n, x: 70, y: 230 } : n)),
    phases: [
      { title: "A quick share", text: "To send a large file to a partner, an engineer sets the bucket's access to 'public-read'. It takes ten seconds.", flows: [{ from: "eng", to: "bucket", tone: "normal", label: "set public-read" }], states: { bucket: "warn" }, victim: [l("cloud.acl bucket=student-records  access=public-read  by=eng-04", "warn")] },
      { title: "Scanners find it", text: "Internet-wide scanners constantly list buckets by guessing names. This one is found within hours and its file list is read.", flows: [{ from: "atk", to: "bucket", tone: "attack", label: "list objects" }], states: { bucket: "crit" }, attacker: [l("$ bucket-scan --wordlist college"), l("FOUND student-records  (public, 18,402 objects)", "crit")] },
      { title: "Aegis checks the setting", text: "The cloud audit rule compares the bucket against policy and finds a public-read grant on a bucket labelled as personal data.", flows: [{ from: "bucket", to: "aegis", tone: "alert" }], states: { bucket: "crit", aegis: "seen" }, aegis: { rule: "Cloud storage made public", sev: "high", text: "student-records is readable by anyone. Data class: personal. MITRE T1530." } },
      { title: "Everything is downloadable", text: "No password was ever needed. The files go out and the first anyone knows is a message from a stranger.", flows: [{ from: "bucket", to: "atk", tone: "attack", label: "18,402 files" }], states: { bucket: "crit", aegis: "seen" }, attacker: [l("downloaded 18,402 objects, 1.8 GB", "crit")] },
    ],
    defended: { headline: "Make the safe setting the only setting.", phases: [
      { title: "Public access is blocked at the account", text: "An organisation-wide block means no bucket can be made public, whatever one engineer clicks.", flows: [{ from: "eng", to: "bucket", tone: "blocked", label: "denied by policy" }], states: { bucket: "ok" }, victim: [l("cloud.acl denied: account policy blocks public access", "ok")] },
      { title: "Share with a time-limited link", text: "The partner gets a pre-signed link that works for 24 hours and for that one file, so nothing stays open.", flows: [{ from: "eng", to: "bucket", tone: "normal", label: "pre-signed link" }], states: { bucket: "ok" } },
      { title: "Drift is caught anyway", text: "A scheduled configuration check compares every bucket to policy. If anything changes it alerts within minutes, not months.", flows: [{ from: "bucket", to: "aegis", tone: "alert" }], states: { aegis: "seen" }, aegis: { rule: "Cloud storage made public", sev: "low", text: "Configuration check passed for 14 of 14 buckets." } },
    ] },
    controls: [{ kind: "prevent", text: "Block public access at the account or organisation level." }, { kind: "prevent", text: "Least-privilege roles; short-lived credentials instead of long-lived keys." }, { kind: "prevent", text: "Encrypt at rest with keys you control." }, { kind: "detect", text: "Continuous configuration checks and alerts on any access-control change." }, { kind: "respond", text: "If exposed: close it, check access logs, and treat as a breach if personal data was read." }],
    legal: "Exposure of personal data, even without proof of download, should be assessed for CERT-In and DPDP notification. Treat this as guidance to verify with counsel, not legal advice.", look: [{ label: "Assets and sources", to: "/assets" }, { label: "Framework, controls", to: "/framework/controls" }],
  },

  {
    id: "card-testing", scenario: "card_testing", title: "Card testing at checkout", tagline: "A bot tries thousands of stolen card numbers on tiny purchases to see which still work.", mitre: "T1657 Impact",
    cause: { headline: "The checkout lets anyone try card after card with no friction and no memory.", points: [
      "No limit on payment attempts per visitor, address or session.",
      "No challenge such as 3-D Secure or CAPTCHA before the card is charged.",
      "The shop's own gateway takes the loss: fees, chargebacks and a bad reputation with the card networks.",
    ] },
    nodes: [{ id: "atk", kind: "internet", label: "Bot", x: 60, y: 150 }, { id: "web", kind: "web", label: "Checkout", x: 210, y: 150 }, { id: "pay", kind: "payment", label: "Payment gateway", x: 370, y: 150 }, { id: "bank", kind: "cloud", label: "Card network", x: 520, y: 150 }, aegis(290, 262)],
    phases: [
      { title: "Tiny purchases, many cards", text: "The bot buys a ₹1 item, again and again, each time with a different stolen card number.", flows: [{ from: "atk", to: "web", tone: "attack", label: "40 / min" }, { from: "web", to: "pay", tone: "attack" }], states: { web: "warn" }, attacker: [l("POST /pay card=4111…1111 amount=1.00"), l("POST /pay card=5500…5559 amount=1.00")] },
      { title: "Most are declined, some work", text: "The bank answers each time. The few approvals tell the thief which cards are live and worth selling or using.", flows: [{ from: "pay", to: "bank", tone: "attack" }, { from: "bank", to: "pay", tone: "normal", label: "2 approved" }], states: { web: "warn", pay: "crit" }, victim: [l("pay.decline ×38  pay.approve ×2  same IP, 40 different cards", "crit")] },
      { title: "Aegis spots the shape", text: "Dozens of different cards from one address, almost all declined, tiny amounts: that is the card-testing signature.", flows: [{ from: "pay", to: "aegis", tone: "alert" }], states: { pay: "crit", aegis: "seen" }, aegis: { rule: "Card-testing burst", sev: "high", text: "38 declines across 40 distinct cards in one minute from one IP." } },
      { title: "The merchant pays", text: "Each attempt costs a fee, the approved cards turn into chargebacks, and the card scheme can fine the shop or cut it off.", flows: [{ from: "bank", to: "web", tone: "attack", label: "chargebacks" }], states: { web: "crit", pay: "crit", aegis: "seen" } },
    ],
    defended: { headline: "Add friction for bots, not for customers.", phases: [
      { title: "Velocity limits", text: "More than three failed payments from one session or address in a minute pauses payments for it. Real customers rarely hit this.", flows: [{ from: "atk", to: "web", tone: "blocked", label: "limit reached" }], states: { web: "ok" } },
      { title: "A challenge for risky payments", text: "Odd patterns trigger 3-D Secure or a CAPTCHA. A bot cannot answer the bank's one-time code.", flows: [{ from: "web", to: "pay", tone: "blocked", label: "3-D Secure" }], states: { pay: "ok" } },
      { title: "Detect and block", text: "The rule fires and a playbook blocks the address while the gateway keeps serving everyone else.", flows: [{ from: "pay", to: "aegis", tone: "alert" }], states: { aegis: "seen" }, aegis: { rule: "Card-testing burst", sev: "medium", text: "Address blocked automatically after the third decline burst." } },
    ] },
    controls: [{ kind: "prevent", text: "Per-session and per-address velocity limits on payment attempts." }, { kind: "prevent", text: "3-D Secure or equivalent strong customer authentication; CAPTCHA on risk." }, { kind: "prevent", text: "Tokenise cards so the shop never stores or logs numbers (PCI DSS)." }, { kind: "detect", text: "Fraud rules on decline ratio, distinct cards per address and amount patterns." }],
    legal: "PCI DSS applies to anyone who accepts cards. Card data in logs or on servers widens the audit scope.", look: [{ label: "SIEM", to: "/siem" }, { label: "Compliance", to: "/framework/compliance" }],
  },
  {
    id: "ransomware", scenario: "", title: "Ransomware", tagline: "One opened attachment, a flat network, and backups the attacker can reach.", mitre: "T1486 Impact",
    cause: { headline: "It spreads because everything can talk to everything, and it hurts because the backups are in reach.", points: [
      "A staff member can open an attachment that runs code, and mail filtering lets it through.",
      "User PCs can reach file servers directly, so one infected PC is a path to all the shared files.",
      "Backups are online and writable with the same credentials, so the attacker deletes them first.",
    ] },
    nodes: [atk, { id: "mail", kind: "mail", label: "Mail gateway", x: 200, y: 56 }, { id: "pc", kind: "endpoint", label: "Staff PC", x: 200, y: 244 }, { id: "srv", kind: "server", label: "File server", x: 380, y: 150 }, { id: "bak", kind: "cloud", label: "Backups", x: 540, y: 150 }, aegis(380, 262)],
    phases: [
      { title: "An invoice that is not one", text: "A zip arrives pretending to be an invoice. It holds a document with a macro. The gateway scans for known viruses, not for this.", flows: [{ from: "atk", to: "mail", tone: "attack" }, { from: "mail", to: "pc", tone: "attack" }], states: { pc: "warn", mail: "warn" }, victim: [l("mail.inbound invoice-0931.zip (macro document)", "warn")] },
      { title: "It looks around and spreads", text: "The macro starts a program that finds shared folders on the file server and copies itself over the file-sharing protocol, SMB.", flows: [{ from: "pc", to: "srv", tone: "attack", label: "SMB 445" }], states: { pc: "crit", srv: "warn" }, victim: [l("net.conn pc-14 -> files-01 :445  (first time ever)", "warn")] },
      { title: "Files are locked", text: "Thousands of files a second are read, encrypted and renamed. A note appears in every folder demanding payment.", flows: [{ from: "pc", to: "srv", tone: "attack" }], states: { pc: "crit", srv: "crit" }, victim: [l("files-01 file.write 4,200/s  *.docx -> *.docx.locked", "crit"), l("README_RESTORE.txt created in 311 folders", "crit")], aegis: { rule: "Custom rule you would add: mass file changes", sev: "high", text: "Aegis has no built-in ransomware rule. A custom rule on the file server's change rate, fed by the agent, would fire here." } },
      { title: "The backups go next", text: "With the server's credentials the attacker reaches the backup store and deletes the copies, so recovery is no longer possible without paying.", flows: [{ from: "srv", to: "bak", tone: "attack", label: "delete" }], states: { srv: "crit", bak: "crit" }, victim: [l("backup.delete 41 snapshots by svc-files", "crit")] },
      { title: "Now the clocks run", text: "An incident opens. CERT-In lists ransomware as reportable, and if data was copied out first (common) the personal-data duties apply too.", flows: [{ from: "srv", to: "aegis", tone: "alert" }], states: { srv: "crit", bak: "crit", aegis: "seen" } },
    ],
    defended: { headline: "Break the chain early, and make the backups impossible to delete.", phases: [
      { title: "Macros do not arrive", text: "The gateway strips macro-enabled attachments from unknown senders and opens the rest in a sandbox. The invoice never reaches the PC.", flows: [{ from: "atk", to: "mail", tone: "blocked", label: "attachment removed" }], states: { mail: "ok" } },
      { title: "Segments stop the spread", text: "User PCs sit in their own zone. Only the ports a person needs reach the file server, so SMB from a PC is refused and logged.", flows: [{ from: "pc", to: "srv", tone: "blocked", label: "zone firewall" }], states: { pc: "warn", srv: "ok" } },
      { title: "Backups that cannot be deleted", text: "Copies are immutable for 30 days and one copy is offline. Even with full control of the server the attacker cannot remove them, and a restore test proves they work.", flows: [{ from: "srv", to: "bak", tone: "blocked", label: "delete denied" }], states: { bak: "blocked" } },
    ] },
    controls: [{ kind: "prevent", text: "Strip macros from unknown senders; keep software and the SMB service patched." }, { kind: "prevent", text: "Separate zones so a user PC cannot reach file servers freely." }, { kind: "prevent", text: "Immutable and offline backups (3-2-1), with a restore tested on a schedule." }, { kind: "prevent", text: "Least privilege: service accounts that can write files cannot also delete backups." }, { kind: "detect", text: "Alert on file-change rate and on a PC suddenly talking SMB to servers." }, { kind: "respond", text: "Isolate the host first, decide on payment with counsel and leadership, and start the notification clocks." }],
    legal: "Ransomware is on the CERT-In list of reportable incidents (6 hours). If data was copied out before encryption, treat it as a personal-data breach as well.", look: [{ label: "Continuity", to: "/framework/continuity" }, { label: "Network map", to: "/network" }, { label: "Incidents", to: "/incidents" }],
  },

  {
    id: "insider", scenario: "", title: "Insider data theft", tagline: "Someone who is allowed in, taking more than they need, in their last week.", mitre: "T1567 Exfiltration",
    cause: { headline: "Access was granted once and never narrowed, and nobody watches how it is used.", points: [
      "Staff can read whole databases when they need a handful of records.",
      "Bulk reads and after-hours access are not noticed, because the account is legitimate.",
      "Leaving staff keep access until the last day, and nothing blocks uploads to personal storage.",
    ] },
    nodes: [{ id: "emp", kind: "endpoint", label: "Employee PC", x: 90, y: 150 }, { id: "db", kind: "database", label: "Student records", x: 280, y: 70 }, { id: "store", kind: "cloud", label: "Company storage", x: 280, y: 230 }, { id: "own", kind: "internet", label: "Personal drive", x: 500, y: 150 }, aegis(500, 262)],
    phases: [
      { title: "Normal access", text: "A registrar clerk looks up a few student records a day. This is the baseline everyone, including the system, treats as normal.", flows: [{ from: "emp", to: "db", tone: "normal" }], victim: [l("db.read a.menon 14 records", "ok")] },
      { title: "Two weeks before leaving", text: "The same account starts running exports at 11 pm: every student, every column. Nothing blocks it, because the clerk is allowed to read this data.", flows: [{ from: "emp", to: "db", tone: "attack", label: "export all" }], states: { db: "warn" }, victim: [l("db.export a.menon 18,402 rows  23:12", "warn")] },
      { title: "A copy leaves the building", text: "The export is saved to company storage, downloaded, and uploaded to a personal drive.", flows: [{ from: "emp", to: "store", tone: "attack" }, { from: "emp", to: "own", tone: "attack", label: "2.1 GB" }], states: { db: "warn", store: "warn", emp: "crit" }, victim: [l("cloud.download a.menon student-export.zip 2100 MB", "crit")], aegis: { rule: "Unusually large cloud download", sev: "medium", text: "A download far above this account's normal. Aegis sees the download from company storage; it has no view of the personal drive upload." } },
      { title: "What it costs", text: "The data now sits outside any control. The organisation is still the one responsible for it, and a former employee may use or sell it.", flows: [{ from: "own", to: "aegis", tone: "alert" }], states: { emp: "crit", aegis: "seen" } },
    ],
    defended: { headline: "Give people the least they need, and notice when use changes.", phases: [
      { title: "Need-to-know access", text: "The clerk's role can look up a record, not export the table. The bulk export is refused and the refusal is logged.", flows: [{ from: "emp", to: "db", tone: "blocked", label: "export denied" }], states: { db: "blocked" } },
      { title: "Leaving a company means leaving", text: "On the resignation date a review trims access and flags the account for closer logging. Uploads to personal storage are blocked at the edge.", flows: [{ from: "emp", to: "own", tone: "blocked", label: "upload blocked" }], states: { emp: "ok" } },
      { title: "Unusual use is noticed", text: "A large download from a role that never does that raises an alert for a person to look at, before the last day.", flows: [{ from: "store", to: "aegis", tone: "alert" }], states: { aegis: "seen" }, aegis: { rule: "Unusually large cloud download", sev: "medium", text: "Triaged the same day. The account was restricted before leaving." } },
    ] },
    controls: [{ kind: "prevent", text: "Role-based, least-privilege access; no bulk export without a reason and approval." }, { kind: "prevent", text: "An exit checklist that trims access early and returns equipment." }, { kind: "prevent", text: "Block uploads to personal cloud storage and removable media where practical." }, { kind: "detect", text: "Alert on bulk reads, after-hours exports and large downloads against each role's normal." }, { kind: "respond", text: "Preserve evidence in the audit trail, involve HR and counsel, and assess breach duties." }],
    legal: "An employee misusing personal data is still a breach on the organisation's watch. Assess CERT-In and DPDP duties as for any other leak, and check what the employment contract allows.", look: [{ label: "Audit and forensics", to: "/audit" }, { label: "Privacy", to: "/privacy" }, { label: "Awareness", to: "/framework/awareness" }],
  },

  {
    id: "supply-chain", scenario: "", title: "Supply-chain compromise", tagline: "A trusted vendor's update carries the attacker in with it.", mitre: "T1195 Initial Access",
    cause: { headline: "You trust the vendor, the update channel trusts the vendor, and nothing checks what arrives.", points: [
      "Updates install automatically with high privileges, straight from the vendor.",
      "The server can talk to any address on the internet, so a backdoor can call home.",
      "Nobody tracks which software is installed, so nobody knows what to check when a vendor is breached.",
    ] },
    nodes: [atk, { id: "vend", kind: "cloud", label: "Software vendor", x: 200, y: 70 }, { id: "srv", kind: "server", label: "Our server", x: 380, y: 150 }, { id: "db", kind: "database", label: "Student database", x: 540, y: 150 }, aegis(380, 262)],
    phases: [
      { title: "The vendor is breached", text: "The attacker gets into the vendor's build system, not into this college at all.", flows: [{ from: "atk", to: "vend", tone: "attack" }], states: { vend: "crit" } },
      { title: "The update is poisoned", text: "The next release contains a hidden backdoor. It is signed with the vendor's real key, because the attacker is inside the build.", flows: [{ from: "vend", to: "srv", tone: "attack", label: "update 4.2.1" }], states: { vend: "crit", srv: "warn" }, victim: [l("updater: installed erp-agent 4.2.1 (signature valid)", "warn")] },
      { title: "It waits, then calls home", text: "Days later the backdoor connects out to the attacker, a quiet connection that looks like ordinary web traffic.", flows: [{ from: "srv", to: "atk", tone: "attack", label: "beacon" }], states: { srv: "crit" }, victim: [l("net.conn files-01 -> 203.0.113.9 :443  every 60 s", "crit")] },
      { title: "The database is reachable", text: "The backdoor runs with the application's rights, which include the student database.", flows: [{ from: "srv", to: "db", tone: "attack" }], states: { srv: "crit", db: "crit" } },
      { title: "Found out afterwards", text: "Once the compromise is public, the product and version appear against a new CVE. Until then, nothing in the logs looked wrong.", flows: [{ from: "srv", to: "aegis", tone: "alert" }], states: { srv: "crit", db: "crit", aegis: "seen" }, aegis: { rule: "Vulnerabilities register (not a live alert)", sev: "medium", text: "With the software listed on the Vulnerabilities page, the matching CVE appears against it and the roadmap ranks it by how critical the asset is." } },
    ],
    defended: { headline: "Assume a vendor can be breached, and limit what their code can do.", phases: [
      { title: "Stage the update", text: "Updates go to a test copy first and to production after a delay. Hashes are compared with what the vendor publishes out of band.", flows: [{ from: "vend", to: "srv", tone: "blocked", label: "held for review" }], states: { srv: "ok" } },
      { title: "Outbound allow-list", text: "The server may reach only a short list of addresses. The call home is refused and the refusal is an alert.", flows: [{ from: "srv", to: "atk", tone: "blocked", label: "egress denied" }], states: { srv: "warn", aegis: "seen" } },
      { title: "Least privilege and a software list", text: "The application account reads only the tables it needs. And because the product is on the software list, the team knows within hours which servers to check.", flows: [{ from: "srv", to: "db", tone: "blocked", label: "denied" }], states: { db: "blocked" } },
    ] },
    controls: [{ kind: "prevent", text: "Stage and verify updates; pin versions for critical systems." }, { kind: "prevent", text: "Default-deny outbound traffic from servers, allowing only what each needs." }, { kind: "prevent", text: "Vendor due diligence with a breach-notification clause in the contract." }, { kind: "prevent", text: "Keep a software inventory so you can answer 'do we run this?' in minutes." }, { kind: "detect", text: "Watch for new outbound destinations and regular beaconing from servers." }, { kind: "respond", text: "Isolate affected servers, rotate secrets they held, and ask the vendor for indicators." }],
    legal: "You remain responsible for data your vendors and their software touch. The vendors register records whether each one has a breach clause.", look: [{ label: "Vulnerabilities", to: "/vulns" }, { label: "Assets and vendors", to: "/assets" }],
  },
];
