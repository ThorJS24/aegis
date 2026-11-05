import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Plus, Trash2 } from "lucide-react";
import { useState } from "react";
import { CartesianGrid, Legend, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { Badge, Button, Card, CardHeader, Empty, Input, Label, Modal, PageHeader, Segmented, Skeleton, Stat, Textarea, useToast } from "../components/ui";
import { del, post } from "../lib/api";
import { useAwareness } from "../lib/queries";
import type { Me } from "../lib/types";

const tip = { background: "var(--surface)", border: "1px solid var(--line)", borderRadius: 8, fontSize: 12 };
const tick = { fill: "var(--muted)", fontSize: 11 };
const today = () => new Date().toISOString().slice(0, 10);
const empty = { kind: "phish_sim" as "phish_sim" | "training", name: "", held: today(), audience: 100, clicked: 0, reported: 0, completed: 0, note: "" };
const pct = (v: number | null) => (v === null ? "–" : `${v}%`);

export default function Awareness({ me }: { me: Me }) {
  const qc = useQueryClient();
  const toast = useToast();
  const { data, isLoading } = useAwareness();
  const [f, setF] = useState<typeof empty | null>(null);
  const refresh = () => { qc.invalidateQueries({ queryKey: ["awareness"] }); };
  const err = (e: unknown) => toast((e as Error).message, "error");
  const add = useMutation({ mutationFn: (x: typeof empty) => post("/api/awareness", { ...x, held: new Date(x.held).getTime() / 1000 }), onSuccess: () => { refresh(); setF(null); toast("Campaign logged", "ok"); }, onError: err });
  const remove = useMutation({ mutationFn: (id: number) => del(`/api/awareness/${id}`), onSuccess: refresh, onError: err });
  const s = data?.summary;
  const num = (k: "audience" | "clicked" | "reported" | "completed") => (e: React.ChangeEvent<HTMLInputElement>) => setF((p) => (p ? { ...p, [k]: Math.max(0, Number(e.target.value)) } : p));

  return (
    <div className="space-y-6">
      <PageHeader title="Security awareness" sub="People are the largest attack surface. Log phishing simulations and training so you can show behaviour changing over time. Numbers are entered by you from your simulation or learning tool; this app does not send phishing mail."
        actions={me.role !== "viewer" && <Button variant="primary" icon={<Plus size={14} />} onClick={() => setF({ ...empty })}>Log campaign</Button>} />
      {s && (
        <Card className="p-5 grid grid-cols-2 sm:grid-cols-4 gap-6">
          <Stat label="Latest click rate" value={pct(s.latest_click_rate)} sub="lower is better" tone={s.latest_click_rate !== null && s.latest_click_rate > 20 ? "high" : undefined} />
          <Stat label="Latest report rate" value={pct(s.latest_report_rate)} sub="higher is better" />
          <Stat label="Training completion" value={pct(s.latest_completion)} sub="most recent course" />
          <Stat label="Campaigns logged" value={s.campaigns} />
        </Card>
      )}
      {data && data.trend.length > 1 && (
        <Card>
          <CardHeader title="Phishing simulation trend" sub="Clicks should fall and reports should rise" />
          <div className="h-60 px-3 pb-4">
            <ResponsiveContainer width="100%" height="100%">
              <LineChart data={data.trend} margin={{ top: 8, right: 16, left: 0, bottom: 0 }}>
                <CartesianGrid stroke="var(--line)" strokeDasharray="3 3" />
                <XAxis dataKey="date" tick={tick} stroke="var(--line)" /><YAxis unit="%" tick={tick} stroke="var(--line)" width={44} />
                <Tooltip contentStyle={tip} /><Legend wrapperStyle={{ fontSize: 12 }} />
                <Line name="Clicked" dataKey="click" stroke="var(--high)" strokeWidth={2} dot={{ r: 3 }} />
                <Line name="Reported" dataKey="report" stroke="var(--brand)" strokeWidth={2} dot={{ r: 3 }} />
              </LineChart>
            </ResponsiveContainer>
          </div>
        </Card>
      )}
      <Card>
        <CardHeader title="Campaigns" />
        {isLoading ? <div className="p-5 pt-0"><Skeleton className="h-28" /></div> : !data?.campaigns.length ? <Empty title="Nothing logged yet" hint="Run a simulation with your mail provider or a free tool, then record the results here." /> : (
          <ul className="divide-y divide-line border-t border-line">
            {data.campaigns.map((c) => (
              <li key={c.id} className="px-5 py-3.5 flex flex-wrap items-center gap-4">
                <div className="flex-1 min-w-56"><div className="font-medium">{c.name}</div><div className="text-xs text-muted num">{new Date(c.held * 1000).toISOString().slice(0, 10)} · {c.audience} people</div></div>
                <Badge tone={c.kind === "phish_sim" ? "accent" : "brand"}>{c.kind === "phish_sim" ? "Phishing simulation" : "Training"}</Badge>
                <div className="text-sm num text-muted min-w-52">{c.kind === "phish_sim" ? `${pct(c.click_rate)} clicked · ${pct(c.report_rate)} reported` : `${pct(c.completion_rate)} completed`}</div>
                {me.role === "admin" && <button type="button" aria-label={`Remove ${c.name}`} onClick={() => confirm("Remove this campaign?") && remove.mutate(c.id)} className="size-8 grid place-items-center rounded-lg text-muted hover:text-crit hover:bg-crit/10"><Trash2 size={15} /></button>}
              </li>
            ))}
          </ul>
        )}
      </Card>
      <Modal open={!!f} onClose={() => setF(null)} title="Log a campaign" width={520}>
        {f && (
          <form onSubmit={(e) => { e.preventDefault(); add.mutate(f); }} className="space-y-4">
            <Segmented value={f.kind} onChange={(v) => setF({ ...f, kind: v })} options={[{ value: "phish_sim", label: "Phishing simulation" }, { value: "training", label: "Training" }]} />
            <div className="grid sm:grid-cols-2 gap-4">
              <div className="sm:col-span-2"><Label htmlFor="an">Name</Label><Input id="an" value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} maxLength={100} required autoFocus /></div>
              <div><Label htmlFor="ah">Date</Label><Input id="ah" type="date" value={f.held} max={today()} onChange={(e) => setF({ ...f, held: e.target.value })} required /></div>
              <div><Label htmlFor="aa">People targeted</Label><Input id="aa" type="number" min={1} value={f.audience} onChange={num("audience")} required /></div>
              {f.kind === "phish_sim" ? <>
                <div><Label htmlFor="ac">Clicked the link</Label><Input id="ac" type="number" min={0} max={f.audience} value={f.clicked} onChange={num("clicked")} /></div>
                <div><Label htmlFor="ar">Reported it</Label><Input id="ar" type="number" min={0} max={f.audience} value={f.reported} onChange={num("reported")} /></div>
              </> : <div className="sm:col-span-2"><Label htmlFor="ad">Completed the course</Label><Input id="ad" type="number" min={0} max={f.audience} value={f.completed} onChange={num("completed")} /></div>}
            </div>
            <div><Label htmlFor="at">Notes</Label><Textarea id="at" value={f.note} onChange={(e) => setF({ ...f, note: e.target.value })} maxLength={300} /></div>
            <div className="flex justify-end gap-2"><Button type="button" variant="ghost" onClick={() => setF(null)}>Cancel</Button><Button type="submit" variant="primary" loading={add.isPending}>Save</Button></div>
          </form>
        )}
      </Modal>
    </div>
  );
}
