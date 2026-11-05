// biome-ignore-all lint/suspicious/noArrayIndexKey: these lists are built in place and never reordered or filtered while shown, and their items have no identity of their own, so the position is the key
import { AlertOctagon, CheckCircle2 } from "lucide-react";
import { Link } from "react-router";
import { Badge, Card, Empty, PageHeader, Skeleton } from "../components/ui";
import { useInbox } from "../lib/queries";

const LEVEL = { crit: "Overdue or urgent", high: "Soon", med: "Upcoming", low: "For information" } as const;
const KIND: Record<string, string> = { incident: "Incident", task: "Task", vendor: "Vendor", privacy: "Privacy", exception: "Exception", risk: "Risk", policy: "Policy", continuity: "Continuity" };
const when = (t: number | null) => {
  if (!t) return "";
  const d = Math.round((t * 1000 - Date.now()) / 3600_000);
  if (d < 0) return `${Math.abs(d) < 48 ? `${Math.abs(d)} h` : `${Math.round(Math.abs(d) / 24)} days`} overdue`;
  return d < 48 ? `in ${d} h` : `in ${Math.round(d / 24)} days`;
};

/** Everything that needs a person's attention, gathered from every module. Nothing is stored here; it is computed fresh. */
export default function Inbox() {
  const { data, isLoading } = useInbox();
  return (
    <div className="space-y-6">
      <PageHeader title="Inbox" sub="Deadlines and decisions across the whole app: breach clocks, overdue tasks, vendor reviews, data principal requests, expiring exceptions and risk acceptances, policy reviews and untested recovery plans." />
      {isLoading || !data ? <Skeleton className="h-64" /> : data.items.length === 0 ? (
        <Card><Empty icon={<CheckCircle2 size={20} />} title="Nothing needs attention" hint="No deadlines are close and nothing is overdue." /></Card>
      ) : (
        (["crit", "high", "med", "low"] as const).filter((l) => data.counts[l] > 0).map((l) => (
          <section key={l} aria-label={LEVEL[l]}>
            <h2 className="text-sm font-semibold mb-2 flex items-center gap-2">{l === "crit" && <AlertOctagon size={15} className="text-crit" />}{LEVEL[l]} <span className="text-muted font-normal num">{data.counts[l]}</span></h2>
            <Card>
              <ul className="divide-y divide-line">
                {data.items.filter((i) => i.level === l).map((i, n) => (
                  <li key={`${i.kind}-${n}`}>
                    <Link to={i.link} className="flex flex-wrap items-center gap-x-4 gap-y-1 px-5 py-3.5 hover:bg-surface2 transition-colors">
                      <Badge tone={l === "crit" ? "crit" : l === "high" ? "high" : l === "med" ? "med" : "neutral"}>{KIND[i.kind] ?? i.kind}</Badge>
                      <span className="flex-1 min-w-52 text-sm font-medium">{i.title}</span>
                      <span className="text-xs text-muted">{i.detail}</span>
                      {i.due && <span className="text-xs num text-muted w-28 text-right">{when(i.due)}</span>}
                    </Link>
                  </li>
                ))}
              </ul>
            </Card>
          </section>
        ))
      )}
    </div>
  );
}
