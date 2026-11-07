/** A case write-up: findings, chain, detection, response, commands, files and timeline, from what the case page already holds. */
import { dateTime, utc } from "./format";
import type { Case } from "./malwareCase";
import { objectivesFor } from "./objectives";
import type { CaseWorkspace, HashLookup } from "./types";

export interface Section { h: string; p?: string[]; ul?: string[]; ol?: string[]; table?: { head: string[]; rows: string[][] }; code?: string[] }
export interface Report { title: string; sub: string; sections: Section[] }

const sev = (n: number) => (n >= 4 ? "critical" : n === 3 ? "high" : n === 2 ? "medium" : "low");
const clock = (label: string, due: number | null, done: number | null) => (!due ? `${label}: not applicable` : done ? `${label}: reported ${utc(done)} (due ${utc(due)})` : `${label}: due ${utc(due)}, not yet marked as reported`);

export function buildReport(ws: CaseWorkspace, c: Case, vt: HashLookup | null): Report {
  const inc = ws.incident;
  const objs = objectivesFor(ws.kind);
  const metIds = Object.keys(ws.objectives);
  const cmds = ws.timeline.filter((t) => t.kind === "command");
  const sections: Section[] = [];

  sections.push({ h: "Summary", ul: [
    `Case: ${ws.title} (${c.label}, ${c.kind.toLowerCase()})`,
    `Opened by ${ws.by || "unknown"} on ${utc(ws.created)}; status ${ws.status}`,
    inc ? `Incident #${inc.id}, ${sev(inc.severity)} severity, ${inc.status}; opened ${utc(inc.ts_open)}` : "No incident has been started for this case yet",
    `Objectives met: ${metIds.length} of ${objs.length}`,
    "Everything here was done on synthetic events and an emulated lab. No real malware was downloaded or run.",
  ] });

  const f: string[][] = c.facts.map((x) => [x.k, x.v, x.src]);
  sections.push({ h: "Findings", p: [c.blurb, c.sha256 ? `SHA-256 of the studied sample: ${c.sha256}` : "No sample hash is pinned for this case."], table: { head: ["Fact", "Value", "Source"], rows: f } });
  if (vt?.found) {
    sections.push({ h: "VirusTotal lookup", ul: [
      `${vt.detections} of ${vt.engines} engines flag the sample${vt.label ? `; threat label ${vt.label}` : ""}`,
      ...(vt.type ? [`File type: ${vt.type}`] : []), ...(vt.first_seen ? [`First submission: ${dateTime(vt.first_seen)}`] : []),
      `Looked up ${vt.fetched ? utc(vt.fetched) : "earlier"}${vt.cached ? " (from the server's cache)" : ""}`,
    ], table: vt.vendors?.length ? { head: ["Engine", "Name it gives"], rows: vt.vendors.map((v) => [v.engine, v.result]) } : undefined });
  }
  sections.push({ h: "MITRE ATT&CK", table: { head: ["Technique", "Name", "Why it applies"], rows: c.attack.map((a) => [a.id, a.name, a.why]) } });
  sections.push({ h: "How it gets in and spreads", ol: c.chain.map(([t, d]) => `${t}. ${d}`) });
  sections.push({ h: "What it does to an organisation", ul: c.effects.map(([t, d]) => `${t}. ${d}`) });

  if (inc) {
    sections.push({ h: "Detection in Aegis", p: ["The case's synthetic events were sent to the SIEM, where these alerts fired."],
      table: { head: ["Time", "Rule", "Severity", "Tactic", "Technique"], rows: inc.alerts.map((a) => [utc(a.ts), a.title, sev(a.severity), a.tactic, a.technique]) } });
    sections.push({ h: "Legal clocks", ul: [clock("CERT-In report (6 hours)", inc.certin_deadline, inc.certin_reported), clock("DPDP Board report (72 hours)", inc.dpdp_deadline, inc.dpdp_reported), `Personal data affected: ${inc.personal_data ? "yes" : "no"}`] });
  }

  sections.push({ h: "Response", table: { head: ["Phase", "Objective", "Result"], rows: objs.map((o) => [o.phase, o.label, ws.objectives[o.id] ? `done ${utc(ws.objectives[o.id].ts)}` : "not done"]) } });
  sections.push({ h: "Removal and recovery", ol: c.removal.map(([t, d]) => `${t}. ${d}`) });
  const machine = (sh?: string) => (sh === "ps" ? "PowerShell" : sh === "cmd" ? "CMD" : "Ubuntu");
  sections.push(cmds.length
    ? { h: "Commands run in the lab", table: { head: ["Time", "Machine", "By", "Command"], rows: cmds.map((x) => [utc(x.ts), machine(x.sh), x.by ?? "", x.text]) } }
    : { h: "Commands run in the lab", p: ["No command that changed the lab was run."] });

  const files = inc?.files ?? [];
  const fileRows = [
    ...files.map((x) => [x.name, x.scanned === "clean" ? "scanned clean" : "stored, not scanned", x.sha256, dateTime(x.added)]),
    ...ws.blocked.map((b) => [b.name, `blocked by ClamAV: ${b.signature}`, b.sha256, dateTime(b.ts)]),
  ];
  sections.push(fileRows.length ? { h: "Files and scanner results", table: { head: ["File", "Result", "SHA-256", "Added"], rows: fileRows } } : { h: "Files and scanner results", p: ["No files were attached."] });

  sections.push({ h: "Timeline", table: { head: ["Time", "What happened"], rows: ws.timeline.map((t) => [utc(t.ts), t.text]) } });
  if (ws.notes.trim()) sections.push({ h: "Analyst notes", p: [ws.notes.trim()] });
  return { title: `${ws.title}: case report`, sub: `Generated ${utc(Date.now() / 1000)} by Aegis`, sections };
}

const cell = (s: string) => s.replace(/\|/g, "\\|").replace(/\n/g, " ");
export function toMarkdown(r: Report): string {
  const out = [`# ${r.title}`, "", `_${r.sub}_`, ""];
  for (const s of r.sections) {
    out.push(`## ${s.h}`, "");
    if (s.p) out.push(...s.p.flatMap((x) => [x, ""]));
    if (s.ul) out.push(...s.ul.map((x) => `- ${x}`), "");
    if (s.ol) out.push(...s.ol.map((x, i) => `${i + 1}. ${x}`), "");
    if (s.table) out.push(`| ${s.table.head.join(" | ")} |`, `| ${s.table.head.map(() => "---").join(" | ")} |`, ...s.table.rows.map((row) => `| ${row.map(cell).join(" | ")} |`), "");
    if (s.code) out.push("```", ...s.code, "```", "");
  }
  return out.join("\n");
}
