import { useMutation, useQueryClient } from "@tanstack/react-query";
import { ListPlus } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router";
import { Badge, Button, Card, PageHeader, Skeleton, useToast } from "../components/ui";
import { post } from "../lib/api";
import type { Me } from "../lib/types";
import { useMeta, useRoadmap } from "../lib/queries";

const PHASES = [
  { key: "0-30 days", title: "First 30 days", hint: "Highest return for effort" },
  { key: "31-60 days", title: "Days 31 to 60", hint: "Build on the basics" },
  { key: "61-90 days", title: "Days 61 to 90", hint: "Longer projects" },
];

export default function Roadmap({ me }: { me: Me }) {
  const qc = useQueryClient();
  const toast = useToast();
  const board = useMutation({
    mutationFn: (id: string) => post(`/api/tasks/from-roadmap/${id}`),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ["tasks"] }); toast("Added to the remediation board", "ok"); },
    onError: (e) => toast((e as Error).message, "error"),
  });
  const { data, isLoading } = useRoadmap();
  const { data: meta } = useMeta();
  const quick = data?.filter((d) => d.quick_win).length ?? 0;
  const [open, setOpen] = useState<string | null>(null);

  return (
    <div className="space-y-6">
      <PageHeader title="90-day roadmap" sub={data ? `${data.length} controls are below the target level 3 (Managed). Ordered by risk reduced and obligations supported, divided by effort. ${quick} are quick wins.` : "Prioritised actions"}
        actions={<Link to="/controls" className="text-sm text-brand hover:underline">Update assessment</Link>} />
      <Card className="p-5 space-y-2">
        <h2 className="font-semibold text-sm">How the order is decided</h2>
        <p className="text-sm text-muted max-w-4xl">Each control gets a score: <b className="text-ink">(risk it removes + 2 for every legal duty it supports) x levels still to climb, divided by effort</b>. Risk removed is the inherent score of each linked risk, shared among the controls that treat it. High scores come first, so the plan starts with controls that protect the most, are required by law, and cost the least. The top 30% fall in the first 30 days, the next 35% in days 31 to 60 and the rest after. Press <b className="text-ink">Why this order</b> on a card to see its own working.</p>
      </Card>
      <div className="grid lg:grid-cols-3 gap-4 items-start">
        {PHASES.map((p) => {
          const items = (data ?? []).filter((d) => d.phase === p.key);
          return (
            <section key={p.key} className="space-y-3">
              <div className="flex items-baseline justify-between px-1"><div><h2 className="font-semibold">{p.title}</h2><p className="text-xs text-muted">{p.hint}</p></div><span className="text-sm text-muted num">{items.length}</span></div>
              {isLoading ? [0, 1, 2].map((i) => <Skeleton key={i} className="h-36" />) : items.length === 0 ? <Card className="p-6 text-sm text-muted text-center">Nothing in this phase.</Card> : items.map((r) => (
                <Card key={r.control_id} className="p-4">
                  <div className="flex items-start justify-between gap-3"><h3 className="text-sm font-semibold min-w-0 break-words">{r.title}</h3>{r.quick_win && <Badge tone="low">Quick win</Badge>}</div>
                  <div className="text-xs text-muted mt-1">{meta?.domains[r.domain]?.name} · {r.type}</div>
                  <p className="text-sm text-muted mt-2.5 leading-relaxed">{r.guide}</p>
                  <button type="button" onClick={() => setOpen(open === r.control_id ? null : r.control_id)} aria-expanded={open === r.control_id} className="text-xs text-brand hover:underline mt-2">#{r.rank} · Why this order</button>
                  {open === r.control_id && (
                    <div className="mt-2 rounded-lg bg-surface2 p-3 text-xs space-y-1.5">
                      <p>{r.why.sentence}</p>
                      <p className="num text-muted">Score: {r.why.formula}</p>
                    </div>
                  )}
                  <div className="flex items-center justify-between text-xs text-muted mt-3 pt-3 border-t border-line">
                    <span className="num">Level {r.current} → {r.target}</span><span className="num">{r.risks.length} risks · {r.laws.length} laws</span><span className="num">Effort {r.effort}/5</span>
                  </div>
                  {me.role !== "viewer" && <div className="mt-3"><Button size="sm" icon={<ListPlus size={13} />} onClick={() => board.mutate(r.control_id)} loading={board.isPending && board.variables === r.control_id}>Add to board</Button></div>}
                </Card>
              ))}
            </section>
          );
        })}
      </div>
    </div>
  );
}
