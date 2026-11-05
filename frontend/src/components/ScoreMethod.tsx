import type { NetworkState } from "../lib/types";
import { Method, Provenance } from "./Provenance";

/** The network score is a tally, and the screen should say so: what it started from, what each finding cost, and why a weak network reads "0". */
export function ScoreMethod({ a }: { a: NetworkState["analysis"] }) {
  const pen = a.penalty ?? { critical: 30, high: 15, medium: 7, low: 3 };
  const floored = a.unfloored !== undefined && a.unfloored < 0;
  return (
    <section className="px-1 space-y-2" aria-label="How the network score is worked out">
      <div className="flex flex-wrap items-center gap-2"><Provenance kind="computed" /><Provenance kind="teaching" /></div>
      <Method>
        <p>{a.method ?? "Start at 100 and subtract points for each finding."}</p>
        <table className="w-full"><tbody className="divide-y divide-line">
          {(["critical", "high", "medium", "low"] as const).map((s) => (
            <tr key={s}><td className="py-1 capitalize">{s}</td><td className="py-1 num text-right">{a.counts[s]} found</td><td className="py-1 num text-right">−{pen[s]} each</td><td className="py-1 num text-right">−{a.counts[s] * pen[s]}</td></tr>
          ))}
        </tbody></table>
        <p className="num">100 {a.unfloored !== undefined ? `${a.unfloored - 100 >= 0 ? "+" : "−"} ${Math.abs(a.unfloored - 100)} = ${a.unfloored}` : ""}{floored ? `, shown as ${a.score} because the score does not go below 0.` : "."}</p>
        <p>Each finding in the list shows the points it costs. The score is a simple tally to show direction, not a measured probability of being breached.</p>
      </Method>
    </section>
  );
}
