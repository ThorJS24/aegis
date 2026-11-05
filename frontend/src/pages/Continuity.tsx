import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Plus, Trash2 } from "lucide-react";
import { useState } from "react";
import { Badge, Button, Card, CardHeader, Empty, Info, Input, Label, Modal, PageHeader, Select, Skeleton, Stat, Textarea, useToast } from "../components/ui";
import { del, post, put } from "../lib/api";
import { useContinuity } from "../lib/queries";
import type { Bcp, Me } from "../lib/types";

const date = (t: number | null | undefined) => (t ? new Date(t * 1000).toISOString().slice(0, 10) : "");
const toTs = (s: string) => (s ? new Date(s).getTime() / 1000 : null);
type Form = Omit<Bcp, "id" | "test_overdue" | "backup_gap" | "backup_last" | "last_test"> & { id?: number; backup_last: string; last_test: string };
const empty: Form = { system: "", rto_h: 4, rpo_h: 24, strategy: "Restore from backup", backup_last: "", last_test: "", test_result: "untested", owner: "", note: "" };
const resultTone = { passed: "low", partial: "med", failed: "crit", untested: "neutral" } as const;

export default function Continuity({ me }: { me: Me }) {
  const qc = useQueryClient();
  const toast = useToast();
  const { data, isLoading } = useContinuity();
  const [f, setF] = useState<Form | null>(null);
  const canAct = me.role !== "viewer";
  const refresh = () => { for (const k of ["continuity", "inbox", "summary"]) qc.invalidateQueries({ queryKey: [k] }); };
  const err = (e: unknown) => toast((e as Error).message, "error");
  const save = useMutation({
    mutationFn: (x: Form) => { const body = { ...x, backup_last: toTs(x.backup_last), last_test: toTs(x.last_test) }; return x.id ? put(`/api/continuity/${x.id}`, body) : post("/api/continuity", body); },
    onSuccess: () => { refresh(); setF(null); toast("Saved", "ok"); }, onError: err,
  });
  const remove = useMutation({ mutationFn: (id: number) => del(`/api/continuity/${id}`), onSuccess: refresh, onError: err });
  const s = data?.summary;
  const hrs = (h: number) => (h < 1 ? `${Math.round(h * 60)} min` : h >= 48 ? `${Math.round(h / 24)} days` : `${h} h`);

  return (
    <div className="space-y-6">
      <PageHeader title="Business continuity and recovery" sub={data?.note ?? "Recovery targets for the systems you cannot do without."}
        actions={canAct && <Button variant="primary" icon={<Plus size={14} />} onClick={() => setF({ ...empty })}>Add system</Button>} />
      {s && (
        <Card className="p-5 grid grid-cols-2 sm:grid-cols-4 gap-6">
          <Stat label="Systems planned" value={s.total} />
          <Stat label="No recovery test in 12 months" value={s.untested} tone={s.untested ? "high" : "low"} />
          <Stat label="Backup older than RPO" value={s.backup_gaps} tone={s.backup_gaps ? "crit" : "low"} sub="you would lose more than planned" />
          <Stat label="Last test failed" value={s.failed} tone={s.failed ? "crit" : "low"} />
        </Card>
      )}
      <Card>
        <CardHeader title="Recovery plan by system" sub={<>Sorted by how quickly each must return <Info text="RTO is recovery time objective. RPO is recovery point objective." /></>} />
        {isLoading ? <div className="p-5 pt-0"><Skeleton className="h-32" /></div> : !data?.systems.length ? (
          <Empty title="No systems recorded" hint="Start with the student portal, payment gateway and the identity system. A plan nobody has tested is only a hope." />
        ) : (
          <div className="overflow-x-auto border-t border-line">
            <table className="w-full text-sm">
              <thead><tr className="text-xs text-muted text-left border-b border-line"><th className="font-medium px-5 py-3">System</th><th className="font-medium px-3 py-3">RTO</th><th className="font-medium px-3 py-3">RPO</th><th className="font-medium px-3 py-3">Strategy</th><th className="font-medium px-3 py-3">Last backup</th><th className="font-medium px-3 py-3">Last test</th><th className="px-5 py-3" /></tr></thead>
              <tbody className="divide-y divide-line">
                {data.systems.map((r) => (
                  <tr key={r.id}>
                    <td className="px-5 py-3"><div className="font-medium">{r.system}</div><div className="text-xs text-muted">{r.owner || "No owner"}</div></td>
                    <td className="px-3 py-3 num">{hrs(r.rto_h)}</td>
                    <td className="px-3 py-3 num">{hrs(r.rpo_h)}</td>
                    <td className="px-3 py-3 text-muted">{r.strategy || "–"}</td>
                    <td className="px-3 py-3 num">{date(r.backup_last) || "–"}{r.backup_gap && <Badge tone="crit" className="ml-2">Older than RPO</Badge>}</td>
                    <td className="px-3 py-3"><div className="flex items-center gap-2"><Badge tone={resultTone[r.test_result]} className="capitalize">{r.test_result}</Badge><span className="text-muted num text-xs">{date(r.last_test)}</span>{r.test_overdue && <Badge tone="high">Overdue</Badge>}</div></td>
                    <td className="px-5 py-3 text-right whitespace-nowrap">{canAct && <Button size="sm" variant="ghost" onClick={() => setF({ ...r, backup_last: date(r.backup_last), last_test: date(r.last_test) })}>Edit</Button>}
                      {me.role === "admin" && <button type="button" aria-label={`Remove ${r.system}`} onClick={() => confirm(`Remove ${r.system}?`) && remove.mutate(r.id)} className="size-8 inline-grid place-items-center rounded-lg text-muted hover:text-crit hover:bg-crit/10"><Trash2 size={15} /></button>}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
      <Modal open={!!f} onClose={() => setF(null)} title={f?.id ? "Edit recovery plan" : "Add a system"} width={600}>
        {f && (
          <form onSubmit={(e) => { e.preventDefault(); save.mutate(f); }} className="space-y-4">
            <div><Label htmlFor="cs">System</Label><Input id="cs" value={f.system} onChange={(e) => setF({ ...f, system: e.target.value })} maxLength={80} required autoFocus /></div>
            <div className="grid sm:grid-cols-2 gap-4">
              <div><Label htmlFor="cr" hint="hours it may be down">RTO</Label><Input id="cr" type="number" min={0.25} max={720} step={0.25} value={f.rto_h} onChange={(e) => setF({ ...f, rto_h: Number(e.target.value) })} required /></div>
              <div><Label htmlFor="cp" hint="hours of data you can lose">RPO</Label><Input id="cp" type="number" min={0} max={720} step={0.25} value={f.rpo_h} onChange={(e) => setF({ ...f, rpo_h: Number(e.target.value) })} required /></div>
              <div><Label htmlFor="cst">Strategy</Label><Select id="cst" value={f.strategy} onChange={(e) => setF({ ...f, strategy: e.target.value })}>{data?.strategies.map((x) => <option key={x}>{x}</option>)}</Select></div>
              <div><Label htmlFor="co">Owner</Label><Input id="co" value={f.owner} onChange={(e) => setF({ ...f, owner: e.target.value })} maxLength={40} /></div>
              <div><Label htmlFor="cb">Newest backup</Label><Input id="cb" type="date" value={f.backup_last} onChange={(e) => setF({ ...f, backup_last: e.target.value })} /></div>
              <div><Label htmlFor="ct">Last recovery test</Label><Input id="ct" type="date" value={f.last_test} onChange={(e) => setF({ ...f, last_test: e.target.value })} /></div>
              <div className="sm:col-span-2"><Label htmlFor="cres">Test result</Label><Select id="cres" value={f.test_result} onChange={(e) => setF({ ...f, test_result: e.target.value as Form["test_result"] })}>{["untested", "passed", "partial", "failed"].map((x) => <option key={x}>{x}</option>)}</Select></div>
            </div>
            <div><Label htmlFor="cn">Notes</Label><Textarea id="cn" value={f.note} onChange={(e) => setF({ ...f, note: e.target.value })} maxLength={400} /></div>
            <div className="flex justify-end gap-2"><Button type="button" variant="ghost" onClick={() => setF(null)}>Cancel</Button><Button type="submit" variant="primary" loading={save.isPending}>Save</Button></div>
          </form>
        )}
      </Modal>
    </div>
  );
}
