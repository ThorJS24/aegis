import { Check } from "lucide-react";
import { useSession } from "../lib/labStore";
import { objectivesFor } from "../lib/objectives";
import { Bar, Card, CardHeader, cx } from "./ui";

/** The case's objectives. Each tick follows the lab: do the thing and it appears, undo it and it goes. */
export function Objectives({ caseId, sessionKey }: { caseId: string; sessionKey?: string }) {
  const sess = useSession(sessionKey ?? `ref:${caseId}`, caseId);
  const list = objectivesFor(caseId);
  const done = list.filter((o) => o.done(sess.world)).length;
  return (
    <Card>
      <CardHeader title="Objectives" sub="Ticks follow the lab. Order is yours; the hint says how." action={<span className="text-sm num" aria-live="polite">{done} of {list.length} done</span>} />
      <div className="px-5 pb-2"><Bar value={(100 * done) / list.length} /></div>
      <ul className="px-5 pb-5 pt-2 grid md:grid-cols-2 gap-x-6 gap-y-2">
        {list.map((o) => {
          const ok = o.done(sess.world);
          return (
            <li key={o.id} className="flex gap-2.5 text-sm min-w-0">
              <span className={cx("size-5 rounded-md border grid place-items-center shrink-0 mt-px", ok ? "bg-brand border-brand text-[var(--on-brand)]" : "border-line")} aria-hidden>{ok && <Check size={13} strokeWidth={3} />}</span>
              <span className="min-w-0"><span className={cx("block", ok && "text-muted line-through")}>{o.label}<span className="sr-only">{ok ? " (done)" : " (not done)"}</span></span><span className="block text-xs text-muted">{o.phase}. {o.hint}</span></span>
            </li>
          );
        })}
      </ul>
    </Card>
  );
}
