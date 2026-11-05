import { useMutation, useQueryClient } from "@tanstack/react-query";
import { ListPlus } from "lucide-react";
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

  return (
    <div className="space-y-6">
      <PageHeader title="90-day roadmap" sub={data ? `${data.length} controls are below the target level 3 (Managed). Ordered by risk reduced and obligations supported, divided by effort. ${quick} are quick wins.` : "Prioritised actions"}
        actions={<Link to="/controls" className="text-sm text-brand hover:underline">Update assessment</Link>} />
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
