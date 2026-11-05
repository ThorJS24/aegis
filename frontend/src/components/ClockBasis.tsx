import { useQuery } from "@tanstack/react-query";
import { Scale } from "lucide-react";
import { Link } from "react-router";
import { get } from "../lib/api";
import { Badge, Card, CardHeader, Skeleton } from "./ui";

export interface ClockRule {
  id: string; title: string; hours: number; law: string; in_force_from: string; starts_when: string; applies_to: string; related: string;
  publisher: string; last_checked: string; checked_against: string; date_note: string; status: "in_force" | "not_yet"; days_until: number;
}
export interface ClockRules { clocks: ClockRule[]; reviewed_by: string; version: string; last_reviewed: string }
export const useClockRules = () => useQuery({ queryKey: ["clock-rules"], queryFn: () => get<ClockRules>("/api/legal/clocks"), staleTime: 300_000 });

const day = (iso: string) => new Date(`${iso}T00:00:00Z`).toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric", timeZone: "UTC" });

/** Is this clock a legal deadline today, or only a drill for one that has not come into force yet? */
export const StatusBadge = ({ rule }: { rule: ClockRule }) => rule.status === "in_force"
  ? <Badge tone="low">In force since {day(rule.in_force_from)}</Badge>
  : <Badge tone="med">Not yet in force: from about {day(rule.in_force_from)}</Badge>;

/** The basis of one countdown: which law, when it came into force, what starts the clock, and how sure we are. Shown under the clock itself. */
export function ClockBasis({ rule, reviewedBy }: { rule?: ClockRule; reviewedBy?: string }) {
  if (!rule) return null;
  return (
    <div className="mt-3 pt-3 border-t border-line/70 text-xs space-y-2">
      <div className="flex flex-wrap items-center gap-1.5"><StatusBadge rule={rule} />{reviewedBy && <Badge>{reviewedBy}</Badge>}</div>
      {rule.status === "not_yet" && <p className="leading-relaxed text-muted"><span className="font-medium text-ink">A readiness drill, not a legal deadline yet.</span> {rule.days_until} days to go. Practise it now so the process works when it applies.</p>}
      <details className="group">
        <summary className="cursor-pointer text-brand hover:underline list-none">Where does this deadline come from?</summary>
        <dl className="mt-2 space-y-1.5 text-muted leading-relaxed">
          <div><dt className="font-medium text-ink inline">Law: </dt><dd className="inline">{rule.law}</dd></div>
          <div><dt className="font-medium text-ink inline">The clock starts: </dt><dd className="inline">{rule.starts_when}</dd></div>
          <div><dt className="font-medium text-ink inline">Applies to: </dt><dd className="inline">{rule.applies_to}</dd></div>
          <div><dt className="font-medium text-ink inline">Dates: </dt><dd className="inline">{rule.date_note}</dd></div>
          <div><dt className="font-medium text-ink inline">Checked: </dt><dd className="inline">{day(rule.last_checked)}, against {rule.checked_against}</dd></div>
          <div><dt className="font-medium text-ink inline">Official source: </dt><dd className="inline">{rule.publisher}. Read the text itself before relying on this summary.</dd></div>
        </dl>
      </details>
    </div>
  );
}

/** The table on the Legal page: every deadline the app counts, side by side, with its status and review. */
export function ClockRulesCard() {
  const { data } = useClockRules();
  if (!data) return <Skeleton className="h-[270px]" />; // keeps the space, so the page below does not jump when this arrives
  return (
    <Card>
      <CardHeader title="Deadlines the app counts down" sub="Each one, the law behind it, whether it is in force today, and who has checked it"
        action={<Link to="/legal/review" className="inline-flex items-center gap-1.5 text-xs text-brand hover:underline"><Scale size={13} />{data.reviewed_by}</Link>} />
      <div className="px-5 pb-5 grid md:grid-cols-2 gap-4">
        {data.clocks.map((c) => (
          <section key={c.id} className="rounded-xl border border-line p-4" aria-label={c.title}>
            <div className="flex items-start justify-between gap-3"><h3 className="text-sm font-semibold">{c.title}</h3><span className="text-lg font-semibold num shrink-0">{c.hours} h</span></div>
            <p className="text-xs text-muted mt-1">{c.law}</p>
            <ClockBasis rule={c} />
            <p className="text-xs text-muted leading-relaxed mt-2">{c.related}</p>
          </section>
        ))}
      </div>
    </Card>
  );
}
