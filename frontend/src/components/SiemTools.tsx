import { ask } from "./AskConfirm";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Plus, Search, Trash2, Upload } from "lucide-react";
import { useState } from "react";
import { Badge, Bar, Button, Card, CardHeader, Empty, Input, Label, Modal, Select, Skeleton, Textarea, Toggle, useToast } from "./ui";
import { del, get, post, put } from "../lib/api";
import { ago } from "../lib/format";
import type { Me } from "../lib/types";

/* ------------------------------------------------------------------ rule quality */
interface Q { rules: { rule: string; title: string; total: number; false_positives: number; confirmed: number; open: number; simulated: number; fp_rate: number | null; noise: number; advice: string }[]; note: string }

export function RuleQuality() {
  const { data } = useQuery({ queryKey: ["rule-quality"], queryFn: () => get<Q>("/api/siem/rule-quality") });
  if (!data) return <Skeleton className="h-64" />;
  return (
    <Card>
      <CardHeader title="Rule quality, last 30 days" sub={data.note} />
      {data.rules.length === 0 ? <Empty title="No alerts yet" hint="Quality is measured from how analysts triage the alerts each rule raises." /> : (
        <div className="overflow-x-auto border-t border-line">
          <table className="w-full text-sm"><thead><tr className="text-xs text-muted text-left border-b border-line"><th className="font-medium px-5 py-3">Rule</th><th className="font-medium px-3 py-3">Alerts</th><th className="font-medium px-3 py-3">Confirmed</th><th className="font-medium px-3 py-3">False alarms</th><th className="font-medium px-3 py-3 min-w-36">Noise</th><th className="font-medium px-5 py-3">Advice</th></tr></thead>
            <tbody className="divide-y divide-line">
              {data.rules.map((r) => (
                <tr key={r.rule}>
                  <td className="px-5 py-3"><div className="font-medium">{r.title}</div><div className="text-xs text-muted num">{r.rule}{r.simulated ? ` · ${r.simulated} simulated` : ""}</div></td>
                  <td className="px-3 py-3 num">{r.total}</td><td className="px-3 py-3 num">{r.confirmed}</td>
                  <td className="px-3 py-3 num">{r.false_positives}{r.fp_rate !== null && <span className="text-muted"> ({r.fp_rate}%)</span>}</td>
                  <td className="px-3 py-3"><div className="flex items-center gap-2"><Bar value={r.noise} color={r.noise > 60 ? "var(--high)" : "var(--brand)"} className="flex-1" height={5} /><span className="num text-xs w-7 text-right">{r.noise}</span></div></td>
                  <td className="px-5 py-3 text-xs text-muted max-w-xs">{r.advice || "Looks healthy"}</td>
                </tr>
              ))}
            </tbody></table>
        </div>
      )}
    </Card>
  );
}

/* ------------------------------------------------------------------ threat intel */
export function ThreatIntel({ me }: { me: Me }) {
  const qc = useQueryClient();
  const toast = useToast();
  const { data } = useQuery({ queryKey: ["intel"], queryFn: () => get<{ feeds: { id: string; label: string; url: string; count: number }[]; updated: number | null }>("/api/intel") });
  const [ip, setIp] = useState("");
  const look = useMutation({ mutationFn: (v: string) => get<{ ip: string; match: { label: string } | null }>(`/api/intel/lookup?ip=${encodeURIComponent(v)}`), onError: (e) => toast((e as Error).message, "error") });
  const refresh = useMutation({ mutationFn: () => post<Record<string, number | string>>("/api/intel/refresh"), onSuccess: (r) => { qc.invalidateQueries({ queryKey: ["intel"] }); toast(Object.entries(r).map(([k, v]) => `${k}: ${v}`).join(" · "), "ok"); }, onError: (e) => toast((e as Error).message, "error") });
  return (
    <div className="grid lg:grid-cols-2 gap-4 items-start">
      <Card>
        <CardHeader title="Threat-intelligence feeds" sub="Public lists of Tor exit nodes and botnet servers. Alerts from a listed address are marked and scored higher. Refreshed weekly." action={me.role === "admin" && <Button size="sm" loading={refresh.isPending} onClick={() => refresh.mutate()}>Refresh now</Button>} />
        <ul className="divide-y divide-line border-t border-line">
          {data?.feeds.map((f) => <li key={f.id} className="px-5 py-3 flex items-center gap-3"><div className="flex-1"><div className="text-sm font-medium">{f.label}</div><div className="text-xs text-muted break-all">{f.url}</div></div><span className="num text-sm">{f.count.toLocaleString()}</span></li>)}
        </ul>
        <p className="px-5 py-3 text-xs text-muted border-t border-line">{data?.updated ? `Updated ${ago(data.updated)}.` : "Not downloaded yet."} The lists are third-party data; a match is a reason to look closer, not proof of an attack.</p>
      </Card>
      <Card className="p-5">
        <h3 className="font-semibold">Look up an address</h3>
        <form className="mt-3 flex gap-2" onSubmit={(e) => { e.preventDefault(); look.mutate(ip.trim()); }}>
          <Input value={ip} onChange={(e) => setIp(e.target.value)} placeholder="185.220.101.5" aria-label="IPv4 address" inputMode="decimal" />
          <Button type="submit" icon={<Search size={14} />} loading={look.isPending}>Check</Button>
        </form>
        {look.data && <p className="mt-3 text-sm" role="status">{look.data.match ? <><Badge tone="high">Listed</Badge> {look.data.ip} is a {look.data.match.label}.</> : <><Badge tone="low">Not listed</Badge> {look.data.ip} is not on any loaded list.</>}</p>}
      </Card>
    </div>
  );
}

/* ------------------------------------------------------------------ log import */
export function LogImport({ me }: { me: Me }) {
  const toast = useToast();
  const { data: formats } = useQuery({ queryKey: ["import-formats"], queryFn: () => get<Record<string, string>>("/api/siem/import/formats") });
  const [fmt, setFmt] = useState("ssh");
  const [text, setText] = useState("");
  const imp = useMutation({ mutationFn: () => post<{ imported: number; skipped: number; note: string }>("/api/siem/import", { format: fmt, text }), onError: (e) => toast((e as Error).message, "error"), onSuccess: () => toast("Imported", "ok") });
  const load = (f?: File) => { if (f) f.slice(0, 262144).text().then(setText); };
  return (
    <Card>
      <CardHeader title="Import logs" sub="Paste or upload a log excerpt (up to 256 KB, 5,000 lines). Lines are turned into events and run through the same detection rules as live traffic, so you can see what Aegis would have caught." />
      <div className="px-5 pb-5 space-y-4">
        <div className="grid sm:grid-cols-[16rem_1fr] gap-4 items-end">
          <div><Label htmlFor="lf">Format</Label><Select id="lf" value={fmt} onChange={(e) => setFmt(e.target.value)}>{Object.entries(formats ?? { ssh: "Linux auth log (sshd)" }).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</Select></div>
          <div><Label htmlFor="lu">or upload a file</Label><input id="lu" type="file" accept=".log,.txt,.json,.jsonl" className="text-xs" onChange={(e) => load(e.target.files?.[0])} /></div>
        </div>
        <Textarea value={text} onChange={(e) => setText(e.target.value)} rows={8} className="font-mono text-xs" placeholder="Paste log lines here" aria-label="Log text" maxLength={262144} />
        <div className="flex items-center gap-3"><Button variant="primary" icon={<Upload size={14} />} loading={imp.isPending} disabled={!text.trim() || me.role === "viewer"} onClick={() => imp.mutate()}>Import</Button>
          {imp.data && <span className="text-sm" role="status">{imp.data.imported} events imported, {imp.data.skipped} lines skipped.</span>}</div>
        {imp.data && <p className="text-xs text-muted">{imp.data.note}</p>}
      </div>
    </Card>
  );
}

/* ------------------------------------------------------------------ playbooks */
interface Pb { id: number; name: string; rule: string; min_severity: number; actions: { type: string; seconds?: number; title?: string; priority?: number }[]; enabled: number; include_simulated: number }
interface PbData { playbooks: Pb[]; rules: { id: string; title: string }[]; actions: string[]; runs: { id: number; name: string; ts: number; result: string }[] }
const ACTION_LABEL: Record<string, string> = { block_ip: "Block the source address", create_task: "Open a remediation task", notify: "Send a notification", webhook: "Send to webhooks" };
const blank = { name: "", rule: "*", min_severity: 3, include_simulated: false, enabled: true, block: true, seconds: 900, task: true, title: "Investigate {rule} from {entity}", notify: false, webhook: false };

export function Playbooks({ me }: { me: Me }) {
  const qc = useQueryClient();
  const toast = useToast();
  const { data } = useQuery({ queryKey: ["playbooks"], queryFn: () => get<PbData>("/api/playbooks") });
  const [f, setF] = useState<(typeof blank & { id?: number }) | null>(null);
  const refresh = () => qc.invalidateQueries({ queryKey: ["playbooks"] });
  const err = (e: unknown) => toast((e as Error).message, "error");
  const body = (x: typeof blank) => ({ name: x.name, rule: x.rule, min_severity: x.min_severity, include_simulated: x.include_simulated, enabled: x.enabled,
    actions: [...(x.block ? [{ type: "block_ip", seconds: x.seconds }] : []), ...(x.task ? [{ type: "create_task", title: x.title, priority: 2 }] : []), ...(x.notify ? [{ type: "notify" }] : []), ...(x.webhook ? [{ type: "webhook" }] : [])] });
  const save = useMutation({ mutationFn: (x: NonNullable<typeof f>) => (x.id ? put(`/api/playbooks/${x.id}`, body(x)) : post("/api/playbooks", body(x))), onSuccess: () => { refresh(); setF(null); toast("Playbook saved", "ok"); }, onError: err });
  const remove = useMutation({ mutationFn: (id: number) => del(`/api/playbooks/${id}`), onSuccess: refresh, onError: err });
  const edit = (p: Pb) => setF({ id: p.id, name: p.name, rule: p.rule, min_severity: p.min_severity, include_simulated: !!p.include_simulated, enabled: !!p.enabled,
    block: p.actions.some((a) => a.type === "block_ip"), seconds: p.actions.find((a) => a.type === "block_ip")?.seconds ?? 900, task: p.actions.some((a) => a.type === "create_task"),
    title: p.actions.find((a) => a.type === "create_task")?.title ?? blank.title, notify: p.actions.some((a) => a.type === "notify"), webhook: p.actions.some((a) => a.type === "webhook") });
  if (!data) return <Skeleton className="h-64" />;
  return (
    <div className="space-y-4">
      <Card>
        <CardHeader title="Playbooks" sub="Automatic first response when an alert matches. Limited to four safe actions, never against private addresses, and capped at 20 runs an hour each." action={me.role === "admin" && <Button variant="primary" size="sm" icon={<Plus size={14} />} onClick={() => setF({ ...blank })}>New playbook</Button>} />
        {data.playbooks.length === 0 ? <Empty title="No playbooks yet" hint="For example: when a port scan is detected, block the address for 15 minutes and open a task." /> : (
          <ul className="divide-y divide-line border-t border-line">
            {data.playbooks.map((p) => (
              <li key={p.id} className="px-5 py-3.5 flex flex-wrap items-center gap-3">
                <div className="flex-1 min-w-56"><div className="font-medium text-sm">{p.name}</div><div className="text-xs text-muted">When {p.rule === "*" ? "any rule" : data.rules.find((r) => r.id === p.rule)?.title ?? p.rule} fires at severity {p.min_severity}+ → {p.actions.map((a) => ACTION_LABEL[a.type]).join(", then ")}</div></div>
                {p.include_simulated ? <Badge tone="med">Includes simulated</Badge> : null}{!p.enabled && <Badge>Off</Badge>}
                {me.role === "admin" && <><Button size="sm" variant="ghost" onClick={() => edit(p)}>Edit</Button><button type="button" aria-label={`Delete ${p.name}`} onClick={async () => { if (await ask(`Delete ${p.name}?`, { action: "Delete" })) remove.mutate(p.id); }} className="size-8 grid place-items-center rounded-lg text-muted hover:text-crit hover:bg-crit/10"><Trash2 size={15} /></button></>}
              </li>
            ))}
          </ul>
        )}
      </Card>
      {data.runs.length > 0 && (
        <Card><CardHeader title="Recent runs" /><ul className="divide-y divide-line border-t border-line text-sm">{data.runs.map((r) => <li key={r.id} className="px-5 py-2.5 flex gap-3"><span className="text-xs text-muted w-24 shrink-0 num">{ago(r.ts)}</span><span className="font-medium w-40 shrink-0 truncate">{r.name}</span><span className="text-muted text-xs">{r.result}</span></li>)}</ul></Card>
      )}
      <Modal open={!!f} onClose={() => setF(null)} title={f?.id ? "Edit playbook" : "New playbook"} width={580}>
        {f && (
          <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); save.mutate(f); }}>
            <div><Label htmlFor="pn">Name</Label><Input id="pn" value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} maxLength={80} required autoFocus /></div>
            <div className="grid sm:grid-cols-2 gap-4">
              <div><Label htmlFor="pr">When this rule fires</Label><Select id="pr" value={f.rule} onChange={(e) => setF({ ...f, rule: e.target.value })}><option value="*">Any rule</option>{data.rules.map((r) => <option key={r.id} value={r.id}>{r.title}</option>)}</Select></div>
              <div><Label htmlFor="ps">At severity</Label><Select id="ps" value={f.min_severity} onChange={(e) => setF({ ...f, min_severity: Number(e.target.value) })}><option value={1}>Low or higher</option><option value={2}>Medium or higher</option><option value={3}>High or higher</option><option value={4}>Critical only</option></Select></div>
            </div>
            <fieldset className="space-y-3"><legend className="text-sm font-medium mb-1">Then</legend>
              <label className="flex items-center gap-3 text-sm"><Toggle checked={f.block} onChange={(v) => setF({ ...f, block: v })} label="Block the source address" />Block the source address for <Input type="number" min={60} max={86400} value={f.seconds} onChange={(e) => setF({ ...f, seconds: Number(e.target.value) })} className="w-24 h-8" aria-label="Seconds" /> seconds</label>
              <label className="flex items-center gap-3 text-sm"><Toggle checked={f.task} onChange={(v) => setF({ ...f, task: v })} label="Open a task" />Open a task</label>
              {f.task && <Input value={f.title} onChange={(e) => setF({ ...f, title: e.target.value })} aria-label="Task title" maxLength={140} placeholder="Use {rule} and {entity}" />}
              <label className="flex items-center gap-3 text-sm"><Toggle checked={f.notify} onChange={(v) => setF({ ...f, notify: v })} label="Notify" />Send the alert to the notification webhook / e-mail</label>
              <label className="flex items-center gap-3 text-sm"><Toggle checked={f.webhook} onChange={(v) => setF({ ...f, webhook: v })} label="Webhooks" />Send a signed event to subscribed webhooks</label>
            </fieldset>
            <label className="flex items-start gap-3 text-sm"><Toggle checked={f.include_simulated} onChange={(v) => setF({ ...f, include_simulated: v })} label="Run on simulated alerts" /><span>Also run on simulated demo alerts<span className="block text-xs text-muted">Off by default so the demo traffic never blocks anything or floods the task board.</span></span></label>
            <div className="flex justify-between"><label className="flex items-center gap-3 text-sm"><Toggle checked={f.enabled} onChange={(v) => setF({ ...f, enabled: v })} label="Enabled" />Enabled</label>
              <div className="flex gap-2"><Button type="button" variant="ghost" onClick={() => setF(null)}>Cancel</Button><Button type="submit" variant="primary" loading={save.isPending} disabled={!(f.block || f.task || f.notify || f.webhook)}>Save</Button></div></div>
          </form>
        )}
      </Modal>
    </div>
  );
}
