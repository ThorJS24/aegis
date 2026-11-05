// biome-ignore-all lint/suspicious/noArrayIndexKey: these lists are built in place and never reordered or filtered while shown, and their items have no identity of their own, so the position is the key
import { Clock, Printer, User } from "lucide-react";
import { useState } from "react";
import { Badge, Button, Card, cx, PageHeader, Skeleton } from "../components/ui";
import { useProcedures } from "../lib/queries";

export default function Procedures() {
  const { data, isLoading } = useProcedures();
  const [sel, setSel] = useState("PRO-IR");
  const p = data?.find((x) => x.id === sel) ?? data?.[0];
  const phases = p ? [...new Set(p.steps.map((s) => s.phase))] : [];

  return (
    <div className="space-y-6">
      <PageHeader title="Procedures" sub="Step-by-step playbooks for protecting information, tied to the controls and laws they satisfy. The incident checklist in the SIEM is built from these."
        actions={<Button variant="outline" icon={<Printer size={14} />} onClick={() => window.print()}>Print</Button>} />
      <div className="grid lg:grid-cols-[300px_minmax(0,1fr)] gap-4 items-start">
        <div className="space-y-2 lg:sticky lg:top-24">
          {isLoading ? [0, 1, 2, 3].map((i) => <Skeleton key={i} className="h-16" />) : data?.map((x) => (
            <button type="button" key={x.id} onClick={() => setSel(x.id)} aria-pressed={p?.id === x.id}
              className={cx("w-full text-left p-4 rounded-xl border transition-colors", p?.id === x.id ? "border-brand bg-brand/5" : "border-line bg-surface hover:bg-surface2")}>
              <div className="text-sm font-semibold">{x.title}</div>
              <div className="text-xs text-muted mt-1">{x.steps.length} steps</div>
            </button>
          ))}
        </div>
        {p && (
          <Card className="p-6">
            <h2 className="text-xl font-semibold tracking-tight">{p.title}</h2>
            <p className="text-sm text-muted mt-1.5">{p.purpose}</p>
            <div className="mt-4 text-sm rounded-lg bg-surface2 border border-line px-4 py-3"><span className="font-medium">When to use: </span><span className="text-muted">{p.trigger}</span></div>
            <div className="mt-6 space-y-6">
              {phases.map((ph) => (
                <section key={ph}>
                  <h3 className="text-sm font-semibold mb-3">{ph}</h3>
                  <ol className="space-y-0 border-l border-line ml-2">
                    {p.steps.filter((s) => s.phase === ph).map((s, i) => (
                      <li key={i} className="relative pl-6 pb-4 last:pb-0">
                        <span className="absolute -left-[5px] top-1.5 size-2.5 rounded-full bg-brand" />
                        <div className="text-sm">{s.step}</div>
                        <div className="flex gap-4 text-xs text-muted mt-1"><span className="inline-flex items-center gap-1"><User size={12} />{s.owner}</span><span className="inline-flex items-center gap-1"><Clock size={12} />{s.sla}</span></div>
                      </li>
                    ))}
                  </ol>
                </section>
              ))}
            </div>
            <div className="grid sm:grid-cols-2 gap-6 mt-8 pt-6 border-t border-line">
              <div><h4 className="text-xs font-medium text-muted mb-2">Controls supported</h4><ul className="space-y-1.5">{p.control_detail.map((c) => <li key={c.id} className="flex justify-between gap-3 text-sm"><span>{c.title}</span><Badge tone={c.level == null || c.level <= 1 ? "crit" : c.level === 2 ? "med" : "low"}>{c.level == null ? "Not assessed" : `Level ${c.level}`}</Badge></li>)}</ul></div>
              <div><h4 className="text-xs font-medium text-muted mb-2">Legal basis</h4>{p.law_detail.length ? <ul className="space-y-1.5 text-sm">{p.law_detail.map((l) => <li key={l.id}>{l.law} <span className="text-muted">{l.ref}</span></li>)}</ul> : <p className="text-sm text-muted">Good practice; no specific statute.</p>}</div>
            </div>
          </Card>
        )}
      </div>
    </div>
  );
}
