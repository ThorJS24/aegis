import { ArrowRight, Download } from "lucide-react";
import type { Alert } from "../lib/types";
import { cx, Card, CardHeader } from "./ui";

/** MITRE ATT&CK enterprise tactics, in the order an intrusion usually moves through them. */
export const TACTICS = ["Reconnaissance", "Resource Development", "Initial Access", "Execution", "Persistence", "Privilege Escalation", "Defense Evasion", "Credential Access", "Discovery", "Lateral Movement", "Collection", "Command and Control", "Exfiltration", "Impact"];
const NEXT: Record<string, string> = {
  "Initial Access": "Expect the attacker to look for credentials or persistence next.", "Credential Access": "Stolen credentials usually lead to access to data, so check what the account touched.",
  Discovery: "Scanning is preparation: look for exposed services and recent sign-in attempts.", Collection: "Data has been gathered. Check for transfers out.", Exfiltration: "Data has left. The notification clocks are the priority.",
  Impact: "Service or data is being harmed. Containment first, then recovery.", Persistence: "The attacker may return. Check for new accounts, keys and scheduled jobs.", "Privilege Escalation": "Rights were raised. Review administrator changes.",
};

/** The incident as a path through the ATT&CK tactics, built from the tactic and technique on each alert. */
export function KillChain({ alerts, incidentId }: { alerts: Alert[]; incidentId: number }) {
  const hit = new Map<string, { first: number; techniques: Set<string>; titles: string[] }>();
  for (const a of [...alerts].sort((x, y) => x.ts - y.ts)) {
    if (!a.tactic) continue;
    const h = hit.get(a.tactic) ?? { first: a.ts, techniques: new Set<string>(), titles: [] };
    if (a.technique) h.techniques.add(a.technique);
    if (!h.titles.includes(a.title)) h.titles.push(a.title);
    hit.set(a.tactic, h);
  }
  if (hit.size === 0) return null;
  const path = [...hit.entries()].sort((a, b) => a[1].first - b[1].first);
  const order = new Map(path.map(([t], i) => [t, i + 1]));
  const furthest = TACTICS.filter((t) => hit.has(t)).pop()!;
  const known = new Set(TACTICS);
  const extra = path.map(([t]) => t).filter((t) => !known.has(t));
  const t0 = path[0][1].first;
  return (
    <Card>
      <CardHeader title="Attack path" sub="Where this incident sits in the MITRE ATT&CK chain, from the alerts it contains"
        action={<a href={`/api/incidents/${incidentId}/navigator`} download className="inline-flex items-center gap-1.5 h-8 px-3 rounded-lg border border-line text-xs font-medium hover:bg-surface2 whitespace-nowrap" title="A layer file for MITRE's ATT&CK Navigator (layer format 4.5)"><Download size={13} />Navigator layer</a>} />
      <div className="px-5 pb-5 space-y-4">
        <ol className="flex flex-wrap items-center gap-x-1.5 gap-y-2 text-sm" aria-label="Order the tactics were seen">
          {path.map(([t, h], i) => (
            <li key={t} className="flex items-center gap-1.5">
              <span className="inline-flex items-center gap-2 h-8 px-3 rounded-lg border border-crit/40 bg-crit/5 font-medium"><span className="size-5 rounded-full bg-crit text-white text-[11px] grid place-items-center num">{i + 1}</span>{t}<span className="text-xs text-muted num">{i === 0 ? "start" : `+${Math.max(1, Math.round((h.first - t0) / 60))} min`}</span></span>
              {i < path.length - 1 && <ArrowRight size={14} className="text-muted" aria-hidden />}
            </li>
          ))}
        </ol>
        <ol className="grid grid-cols-2 sm:grid-cols-4 xl:grid-cols-7 gap-2" aria-label="ATT&CK tactics">
          {[...TACTICS, ...extra].map((t) => {
            const h = hit.get(t);
            return (
              <li key={t} className={cx("rounded-lg border px-1.5 sm:px-2.5 py-2 min-h-16 text-[11px] sm:text-xs leading-tight [overflow-wrap:anywhere]", h ? "border-crit/50 bg-crit/5" : "border-line text-muted")}>
                <div className={cx("font-medium", h && "text-ink")}>{t}{h && <span className="ml-1 num text-crit">#{order.get(t)}</span>}</div>
                {h && <div className="mt-1.5 flex flex-wrap gap-1">{[...h.techniques].map((x) => <span key={x} className="font-mono text-[11px] px-1 rounded bg-surface border border-line">{x}</span>)}</div>}
              </li>
            );
          })}
        </ol>
        <p className="text-xs text-muted leading-relaxed"><span className="font-medium text-ink">Furthest stage: {furthest}. </span>{NEXT[furthest] ?? "Review what the attacker could reach from here."}</p>
      </div>
    </Card>
  );
}
