import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { Link } from "react-router";
import { Bar, Card, CardHeader, PageHeader, Segmented, Skeleton, Tabs, useToast } from "../components/ui";
import { put } from "../lib/api";
import { useChecklists } from "../lib/queries";
import type { CheckItem, Checklists as CL, Me } from "../lib/types";

const OPTIONS = [{ value: "yes", label: "Yes" }, { value: "partial", label: "Partly" }, { value: "no", label: "No" }, { value: "na", label: "N/A" }] as const;

/** Three guided self-assessments: cloud configuration, e-commerce card payments, and an internal ISMS audit. */
export default function Checklists({ me }: { me: Me }) {
  const qc = useQueryClient();
  const toast = useToast();
  const { data, isLoading } = useChecklists();
  const [tab, setTab] = useState<keyof CL>("cloud");
  const set = useMutation({
    mutationFn: (a: { key: string; status: string; note?: string }) => put(`/api/checklists/${tab}/${a.key}`, { status: a.status, note: a.note ?? "" }),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ["checklists"] }); qc.invalidateQueries({ queryKey: ["summary"] }); },
    onError: (e) => toast((e as Error).message, "error"),
  });
  const canAct = me.role !== "viewer";
  if (isLoading || !data) return <Skeleton className="h-96" />;
  const cur = data[tab];

  return (
    <div className="space-y-6">
      <PageHeader title="Guided checklists" sub="Answer honestly: partial credit counts for half, and 'not applicable' items are left out of the score. These are self-assessments to guide work, not certifications." />
      <Tabs value={tab} onChange={setTab} tabs={(Object.keys(data) as (keyof CL)[]).map((k) => ({ id: k, label: k === "cloud" ? "Cloud" : k === "pci" ? "E-commerce and cards" : "Internal audit", count: data[k].items.length - data[k].answered }))} />
      <Card>
        <CardHeader title={cur.title} sub={cur.sub} action={<div className="text-right min-w-28"><div className="text-2xl font-semibold num">{cur.score === null ? "–" : `${cur.score}%`}</div><div className="text-xs text-muted num">{cur.answered} of {cur.items.length} answered</div></div>} />
        <div className="px-5 pb-4"><Bar value={cur.score ?? 0} /></div>
        <ul className="divide-y divide-line border-t border-line">
          {cur.items.map((i: CheckItem) => (
            <li key={i.key} className="px-5 py-4 flex flex-wrap items-start gap-4">
              <div className="flex-1 min-w-64">
                <div className="text-sm font-medium">{i.title}</div>
                {i.guide && <p className="text-xs text-muted mt-1">{i.guide}</p>}
                <Link to="/framework/controls" className="text-xs text-brand hover:underline mt-1 inline-block">{i.control} {i.control_title}</Link>
              </div>
              <Segmented size="sm" value={i.status} options={OPTIONS.map((o) => ({ ...o }))} onChange={(v) => canAct && set.mutate({ key: i.key, status: v, note: i.note })} />
            </li>
          ))}
        </ul>
      </Card>
      {!canAct && <p className="text-xs text-muted">Viewers can read these checklists but not change them.</p>}
    </div>
  );
}
