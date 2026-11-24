import { ChevronDown, ExternalLink, Info } from "lucide-react";
import { useState } from "react";
import { Badge, Bar, Card, cx, PageHeader, Skeleton, type Tone } from "../components/ui";
import { useCompliance } from "../lib/queries";
import type { Law } from "../lib/types";

const TONE: Record<Law["status"], { tone: Tone; label: string; color: string }> = {
  met: { tone: "low", label: "Met", color: "var(--low)" },
  partial: { tone: "med", label: "Partially met", color: "var(--med)" },
  gap: { tone: "crit", label: "Gap", color: "var(--crit)" },
};

export default function Compliance() {
  const { data: laws, isLoading } = useCompliance();
  const [open, setOpen] = useState<string | null>(null);
  const [filter, setFilter] = useState<"all" | Law["status"]>("all");
  const counts = { met: 0, partial: 0, gap: 0 };
  laws?.forEach((l) => { counts[l.status]++; });
  const shown = (laws ?? []).filter((l) => filter === "all" || l.status === filter);

  return (
    <div className="space-y-6">
      <PageHeader title="Legal compliance" sub="Obligations that apply to your organisation. Status comes from the controls linked to each obligation, so improving a control updates the law it supports." />
      <div className="flex items-start gap-3 rounded-xl border border-line bg-surface2 px-4 py-3 text-sm text-muted">
        <Info size={16} className="mt-0.5 shrink-0" />
        <p>This is an educational summary, not legal advice. Items marked <span className="text-ink font-medium">Verify</span> depend on commencement dates or scope that should be confirmed against the official text.</p>
      </div>
      <div className="grid sm:grid-cols-3 gap-4">
        {(["met", "partial", "gap"] as const).map((s) => (
          <button type="button" key={s} onClick={() => setFilter(filter === s ? "all" : s)} aria-pressed={filter === s}
            className={cx("card p-5 text-left transition-colors", filter === s && "border-ink/40")}>
            <div className="text-xs text-muted">{TONE[s].label}</div>
            <div className="text-3xl font-semibold num mt-1" style={{ color: TONE[s].color }}>{counts[s]}</div>
          </button>
        ))}
      </div>
      <div className="space-y-3">
        {isLoading ? [0, 1, 2, 3].map((i) => <Skeleton key={i} className="h-28" />) : shown.map((l) => {
          const t = TONE[l.status], expanded = open === l.id;
          return (
            <Card key={l.id}>
              <button type="button" onClick={() => setOpen(expanded ? null : l.id)} className="w-full text-left p-5 flex items-start gap-4" aria-expanded={expanded}>
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-2"><h3 className="font-semibold">{l.law}</h3><span className="text-sm text-muted">{l.ref}</span>{l.verify && <Badge tone="med">Verify</Badge>}</div>
                  <p className="text-sm mt-1.5">{l.obligation}</p>
                  <div className="flex flex-wrap gap-2 mt-3">
                    {l.deadline && <Badge tone="brand">Deadline: {l.deadline}</Badge>}
                    {l.penalty && <Badge tone="high">Penalty {l.penalty}</Badge>}
                  </div>
                </div>
                <div className="w-40 shrink-0 hidden sm:block"><div className="flex justify-between text-xs mb-1.5"><span style={{ color: t.color }} className="font-medium">{t.label}</span><span className="text-muted num">{Math.round(l.coverage * 100)}%</span></div><Bar value={l.coverage * 100} color={t.color} height={5} /></div>
                <ChevronDown size={18} className={cx("text-muted transition-transform shrink-0 mt-1", expanded && "rotate-180")} />
              </button>
              {expanded && (
                <div className="expand-in px-5 pb-5 border-t border-line pt-4 space-y-4">
                  <div>
                    <h4 className="text-xs font-medium text-muted mb-2">Controls that satisfy this obligation</h4>
                    <ul className="grid sm:grid-cols-2 gap-x-6 gap-y-2">
                      {l.control_detail.map((c) => (
                        <li key={c.id} className="flex items-center justify-between text-sm gap-3"><span className="truncate">{c.title}</span>
                          <Badge tone={c.level == null || c.level <= 1 ? "crit" : c.level === 2 ? "med" : "low"}>{c.level == null ? "Not assessed" : `Level ${c.level}`}</Badge></li>
                      ))}
                    </ul>
                  </div>
                  {l.note && <p className="text-sm text-muted">{l.note}</p>}
                  <p className="text-xs text-muted inline-flex items-center gap-1.5"><ExternalLink size={12} />Official source: {l.source}</p>
                </div>
              )}
            </Card>
          );
        })}
      </div>
    </div>
  );
}
