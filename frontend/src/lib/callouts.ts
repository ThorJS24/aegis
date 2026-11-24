import type { Flow, Lesson, LNode, Phase } from "./lessons";
import type { Tone } from "./devices";
import { boxesOverlap, H, nodeBox, W, type Box, type Pt, type Route } from "./stagelayout";

/** What runs over each link in an attack lesson: the protocol and port, written once per lesson. A link not listed here simply gets no label. */
export const VIA: Record<string, Record<string, string>> = {
  "brute-force": { "atk>fw": "HTTPS 443", "fw>web": "HTTPS 443", "atk>web": "HTTPS 443", "web>db": "SQL 3306", "web>aegis": "syslog 514/UDP" },
  phishing: { "atk>mail": "SMTP 25", "mail>pc": "IMAP 993", "pc>atk": "HTTPS 443", "atk>saas": "HTTPS 443", "saas>atk": "HTTPS 443", "saas>aegis": "audit API", "pc>aegis": "EDR agent 443" },
  "web-injection": { "atk>waf": "HTTPS 443", "waf>web": "HTTP 8080", "web>db": "SQL 3306", "db>atk": "HTTPS 443", "atk>web": "HTTPS 443", "web>aegis": "syslog 514/UDP" },
  ddos: { "stu>web": "HTTPS 443", "atk>fw": "TCP SYN :443", "fw>web": "TCP 443", "atk>web": "TCP SYN :443", "web>aegis": "NetFlow 2055/UDP" },
  "port-scan": { "atk>fw": "TCP SYN, many ports", "fw>web": "TCP 443", "fw>pc": "TCP 3389", "fw>db": "TCP 3306", "fw>aegis": "syslog 514/UDP", "atk>pc": "RDP 3389", "pc>db": "SQL 3306" },
  "rogue-iot": { "cam>ap": "MQTT 8883", "ap>hub": "MQTT 8883", "rogue>ap": "MQTT 8883 (forged)", "rogue>hub": "MQTT 8883 (forged)" },
  "cloud-bucket": { "eng>bucket": "HTTPS 443 (PUT ACL)", "atk>bucket": "HTTPS 443 (GET)", "bucket>aegis": "audit log", "bucket>atk": "HTTPS 443 (data)" },
  "card-testing": { "atk>web": "HTTPS 443", "web>pay": "HTTPS 443 (API)", "pay>bank": "ISO 8583 over TLS", "bank>pay": "decline codes", "pay>aegis": "events API", "bank>web": "declines" },
  ransomware: { "atk>mail": "SMTP 25", "mail>pc": "IMAP 993", "pc>srv": "SMB 445", "srv>bak": "SMB 445", "srv>aegis": "syslog 514/UDP" },
  insider: { "emp>db": "SQL 3306", "emp>store": "HTTPS 443", "emp>own": "HTTPS 443", "own>aegis": "DLP alert", "store>aegis": "audit log" },
  "supply-chain": { "atk>vend": "build system", "vend>srv": "HTTPS 443 (update)", "srv>atk": "HTTPS 443 (C2)", "srv>db": "SQL 3306", "srv>aegis": "syslog 514/UDP" },
  "aiims-ransomware": { "atk>jump": "phishing, then RDP", "jump>app": "RDP 3389", "app>db1": "SQL 1433", "db1>db2": "SQL replication", "app>lis": "SMB 445", "db1>es": "HTTP 9200", "db1>aegis": "syslog 514/UDP", "db1>bak": "SMB 445", "app>aegis": "syslog 514/UDP" },
  "novabank-breach": { "atk>dsa": "HTTPS 443", "dsa>gw": "HTTPS 443 (API)", "gw>idp": "OIDC", "dsa>los": "SQL 1521", "los>aegis": "audit log", "cust>gw": "HTTPS 443", "dsa>aegis": "API logs" },
};

/** The packet-level version of an attack lesson, when there is one. */
export const PACKET_LESSON: Record<string, string> = { "brute-force": "atk-brute-force", "port-scan": "atk-port-scan", "web-injection": "atk-sqli", ddos: "atk-syn-flood", "card-testing": "atk-card-testing", "cloud-bucket": "atk-bucket" };

export interface AttackDetails { tables: boolean; links: boolean; technique: boolean }
export const ALL_ATTACK_DETAILS: AttackDetails = { tables: true, links: true, technique: true };

type RowTone = "ok" | "bad" | "warn" | undefined;
export interface Placed { kind: "table" | "pill" | "chip"; lead?: { x: number; y: number }; x: number; y: number; w: number; h: number; title?: string; rows?: { text: string; tone: RowTone }[]; text?: string; tone?: RowTone }

const CH = 5.7; // width of one character of the 9.5 px monospace used in the callouts
const clip = (s: string, n: number) => (s.length > n ? `${s.slice(0, n - 1)}…` : s);
const rowTone = (t?: Tone): RowTone => (t === "crit" ? "bad" : t === "warn" ? "warn" : t === "ok" ? "ok" : undefined);

/** What each device is showing at this step, taken straight from the lesson's own terminal and log lines and the Aegis rule: nothing here is invented. */
export function evidenceOf(phase: Phase, flows: Flow[]): { node: string; title: string; rows: { text: string; tone: RowTone }[] }[] {
  const out: { node: string; title: string; rows: { text: string; tone: RowTone }[] }[] = [];
  const attackFlow = [...flows].reverse().find((f) => f.tone === "attack") ?? flows.find((f) => f.tone === "blocked");
  const attacker = flows.find((f) => f.tone === "attack" || f.tone === "blocked")?.from;
  if (attacker && phase.attacker?.length) out.push({ node: attacker, title: "Attacker's terminal", rows: phase.attacker.slice(-3).map((l) => ({ text: clip(l.t.replace(/^\$ /, ""), 56), tone: rowTone(l.tone) })) });
  const victim = attackFlow?.to ?? Object.entries(phase.states ?? {}).find(([, s]) => s === "crit" || s === "warn")?.[0];
  if (victim && phase.victim?.length) out.push({ node: victim, title: "Log", rows: phase.victim.slice(-3).map((l) => ({ text: clip(l.t, 56), tone: rowTone(l.tone) })) });
  if (phase.aegis) {
    const sev = phase.aegis.sev, tone: RowTone = sev === "critical" || sev === "high" ? "bad" : sev === "medium" ? "warn" : undefined;
    const aegis = Object.entries(phase.states ?? {}).find(([, s]) => s === "seen")?.[0] ?? flows.find((f) => f.tone === "alert")?.to;
    if (aegis) out.push({ node: aegis, title: "Aegis rule fired", rows: [{ text: clip(phase.aegis.rule, 56), tone: undefined }, { text: `severity: ${sev}`, tone }, { text: clip(phase.aegis.text, 56), tone: undefined }] });
  }
  return out;
}

const grow = (b: Box, p: number): Box => ({ x: b.x - p, y: b.y - p, w: b.w + 2 * p, h: b.h + 2 * p });
const inside = (b: Box) => b.x >= 2 && b.y >= 2 && b.x + b.w <= W - 2 && b.y + b.h <= H - 2;
const hits = (p: Pt, b: Box) => p.x > b.x && p.x < b.x + b.w && p.y > b.y && p.y < b.y + b.h;

/**
 * Finds a spot for every extra on the lesson drawing: beside its device if there is room, otherwise somewhere clear, and never on top of a device, a
 * link label or another extra. Of the spots that are clear it takes the one that crosses the fewest links. An extra that has nowhere to go is left out.
 */
export function layoutExtras(args: { lesson: Lesson; phase: Phase; nodes: LNode[]; flows: Flow[]; routes: (Route | null)[]; labelBoxes: Box[]; details: AttackDetails }): Placed[] {
  const { lesson, phase, nodes, flows, routes, labelBoxes, details } = args;
  const nodeBoxes = nodes.map((n) => grow(nodeBox(n), 3));
  const taken: Box[] = [...nodeBoxes, ...labelBoxes.map((b) => grow(b, 2))];
  const samples = routes.flatMap((r) => (r ? Array.from({ length: 14 }, (_, i) => r.at(i / 13)) : []));
  const by = new Map(nodes.map((n) => [n.id, n]));
  const placed: Placed[] = [];
  const free = (c: Box) => inside(c) && !taken.some((t) => boxesOverlap(c, t));
  const crossings = (c: Box) => samples.filter((s) => hits(s, c)).length;
  const tryPlace = (cands: Box[], near?: Pt): Box | null => {
    const ok = cands.filter(free);
    if (ok.length) return ok.reduce((best, c) => (crossings(c) < crossings(best) ? c : best), ok[0]);
    if (!near) return null;
    // nothing beside the device: take the closest clear patch anywhere on the drawing (a leader line then joins it to the device)
    const w = cands[0].w, h = cands[0].h;
    let best: Box | null = null, bestScore = Infinity;
    for (let y = 4; y + h <= H - 4; y += 10) for (let x = 4; x + w <= W - 4; x += 10) {
      const c = { x, y, w, h };
      if (!free(c)) continue;
      const sc = Math.hypot(x + w / 2 - near.x, y + h / 2 - near.y) + 45 * crossings(c);
      if (sc < bestScore) { bestScore = sc; best = c; }
    }
    return best;
  };
  const around = (n: LNode, w: number, h: number): Box[] => {
    const b = nodeBox(n), g = 6;
    return [
      { x: b.x + b.w / 2 - w / 2, y: b.y + b.h + g, w, h }, { x: b.x + b.w / 2 - w / 2, y: b.y - h - g, w, h }, { x: b.x + b.w + g, y: b.y + b.h / 2 - h / 2, w, h }, { x: b.x - w - g, y: b.y + b.h / 2 - h / 2, w, h },
      { x: b.x, y: b.y + b.h + g, w, h }, { x: b.x + b.w - w, y: b.y + b.h + g, w, h }, { x: b.x, y: b.y - h - g, w, h }, { x: b.x + b.w - w, y: b.y - h - g, w, h },
    ];
  };
  if (details.technique) {
    const atk = flows.find((f) => f.tone === "attack")?.from ?? nodes.find((n) => n.kind === "internet")?.id, n = atk ? by.get(atk) : undefined;
    if (n) { const text = lesson.mitre.split(" · ")[0], w = 14 + text.length * CH, spot = tryPlace(around(n, w, 18)); if (spot) { taken.push(spot); placed.push({ kind: "chip", ...spot, text }); } }
  }
  if (details.tables) {
    for (const e of evidenceOf(phase, flows)) {
      const n = by.get(e.node);
      if (!n) continue;
      const w = Math.min(340, Math.max(110, 18 + Math.max(e.title.length, ...e.rows.map((r) => r.text.length)) * CH)), h = 19 + e.rows.length * 13 + 5, spot = tryPlace(around(n, w, h), { x: n.x, y: n.y });
      if (spot) { taken.push(spot); const far = Math.hypot(spot.x + spot.w / 2 - n.x, spot.y + spot.h / 2 - n.y) > 130; placed.push({ kind: "table", ...spot, title: e.title, rows: e.rows, lead: far ? { x: n.x, y: n.y } : undefined }); }
    }
  }
  if (details.links) {
    const via = VIA[lesson.id] ?? {};
    flows.forEach((f, i) => {
      const text = via[`${f.from}>${f.to}`], r = routes[i];
      if (!text || !r) return;
      const w = 14 + text.length * CH, h = 16;
      const cands = [0.5, 0.42, 0.58, 0.34, 0.66, 0.26, 0.74, 0.18, 0.82, 0.12, 0.88].map((t) => { const p = r.at(t); return { x: p.x - w / 2, y: p.y - h / 2, w, h }; });
      const spot = tryPlace(cands);
      if (spot) { taken.push(spot); placed.push({ kind: "pill", ...spot, text, tone: f.tone === "attack" ? "bad" : f.tone === "blocked" ? "ok" : undefined }); }
    });
  }
  return placed;
}
