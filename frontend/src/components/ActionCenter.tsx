import { AlertTriangle, ArrowRight, CheckCircle2 } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router";
import type { InboxItem, Role } from "../lib/types";
import { Badge, Card, CardHeader, Empty, Segmented } from "./ui";

type RecommendedAction = { text: string; why: string; to: string };

const KIND: Record<string, string> = {
  incident: "Incident", task: "Task", vendor: "Vendor", privacy: "Privacy", exception: "Exception", risk: "Risk", policy: "Policy", continuity: "Continuity",
};

const tone = (level: InboxItem["level"]) => level === "crit" ? "crit" : level === "high" ? "high" : level === "med" ? "med" : "neutral";

const dueText = (due: number | null) => {
  if (!due) return null;
  const hours = Math.round((due * 1000 - Date.now()) / 3_600_000);
  if (hours < 0) return `${Math.abs(hours) < 48 ? `${Math.abs(hours)} h` : `${Math.round(Math.abs(hours) / 24)} days`} overdue`;
  if (hours === 0) return "due now";
  return hours < 48 ? `due in ${hours} h` : `due in ${Math.round(hours / 24)} days`;
};

/** A compact, read-only triage view: it combines computed recommendations with the existing inbox, without creating another source of work. */
const roleLabel: Record<Role, string> = { admin: "programme priorities", analyst: "analyst queue", viewer: "review priorities" };

export function ActionCenter({ recommended, inbox, role }: { recommended: RecommendedAction[]; inbox?: InboxItem[]; role: Role }) {
  const [view, setView] = useState<"all" | "urgent" | "recommended">("all");
  const urgent = (inbox ?? []).filter((item) => item.level === "crit" || item.level === "high").slice(0, 3);
  const suggested = recommended.filter((action) => !urgent.some((item) => item.link === action.to)).slice(0, Math.max(0, 5 - urgent.length));
  const total = urgent.length + suggested.length;
  const showUrgent = view !== "recommended";
  const showSuggested = view !== "urgent";
  const shown = (showUrgent ? urgent.length : 0) + (showSuggested ? suggested.length : 0);

  return (
    <Card>
      <CardHeader title="Action center" sub={total ? `Your ${roleLabel[role]}, decisions, and deadlines` : "No urgent decisions right now"} action={<Link to="/inbox" className="text-xs text-brand hover:underline">Open inbox</Link>} />
      {total === 0 ? <Empty icon={<CheckCircle2 size={20} />} title="Nothing needs attention" hint="Urgent deadlines and recommendations will appear here." /> : <>
        <div className="px-5 py-3 border-t border-line flex flex-wrap items-center gap-3">
          <Segmented wrap size="sm" value={view} onChange={setView} options={[{ value: "all", label: `All (${total})` }, { value: "urgent", label: `Urgent (${urgent.length})` }, { value: "recommended", label: `Recommended (${suggested.length})` }]} />
          <span className="text-xs text-muted">{shown} shown</span>
        </div>
        <ol className="border-t border-line divide-y divide-line">
          {showUrgent && urgent.map((item) => (
            <li key={`${item.kind}-${item.link}`}>
              <Link to={item.link} className="flex items-center gap-3 px-5 py-3 hover:bg-surface2 transition-colors">
                <AlertTriangle size={16} className={item.level === "crit" ? "text-crit shrink-0" : "text-high shrink-0"} aria-hidden="true" />
                <span className="min-w-0 flex-1"><span className="block text-sm font-medium">{item.title}</span><span className="block text-xs text-muted mt-0.5 truncate">{item.detail}</span></span>
                {dueText(item.due) && <span className="hidden sm:block text-xs text-muted num shrink-0">{dueText(item.due)}</span>}
                <Badge tone={tone(item.level)} className="hidden md:inline-flex shrink-0">{KIND[item.kind] ?? item.kind}</Badge>
                <ArrowRight size={15} className="text-muted shrink-0" aria-hidden="true" />
              </Link>
            </li>
          ))}
          {showSuggested && suggested.map((action, index) => (
            <li key={action.text}>
              <Link to={action.to} className="flex items-center gap-3 px-5 py-3 hover:bg-surface2 transition-colors">
                <span className="size-6 rounded-full bg-surface2 text-xs font-semibold grid place-items-center num shrink-0">{(showUrgent ? urgent.length : 0) + index + 1}</span>
                <span className="min-w-0 flex-1"><span className="block text-sm font-medium">{action.text}</span><span className="block text-xs text-muted mt-0.5">{action.why}</span></span>
                <ArrowRight size={15} className="text-muted shrink-0" aria-hidden="true" />
              </Link>
            </li>
          ))}
        </ol>
      </>}
    </Card>
  );
}
