import { ask } from "./AskConfirm";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Mail, Plus, Send, Trash2 } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router";
import { Badge, Button, Card, CardHeader, Empty, Input, Label, Modal, Select, Skeleton, Toggle, useToast } from "./ui";
import { del, post, put } from "../lib/api";
import { useSchedules } from "../lib/queries";
import type { Schedule } from "../lib/types";

const DAYS = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"];
const blank = { name: "Weekly security report", cadence: "weekly" as Schedule["cadence"], weekday: 0, dom: 1, hour: 8, recipients: "", enabled: true };
type Form = typeof blank & { id?: number };
const when = (s: Schedule) => `${s.cadence === "daily" ? "Every day" : s.cadence === "weekly" ? `Every ${DAYS[s.weekday]}` : `Day ${s.dom} of each month`} at ${String(s.hour).padStart(2, "0")}:00`;

/** Admin-only: e-mail the PDF report and a short summary on a schedule. Uses the SMTP server from Settings. */
export function ScheduledReports() {
  const qc = useQueryClient();
  const toast = useToast();
  const { data, isLoading } = useSchedules(true);
  const [f, setF] = useState<Form | null>(null);
  const refresh = () => qc.invalidateQueries({ queryKey: ["schedules"] });
  const err = (e: unknown) => toast((e as Error).message, "error");
  const body = (x: Form) => ({ ...x, recipients: x.recipients.split(/[,;\s]+/).filter(Boolean) });
  const save = useMutation({ mutationFn: (x: Form) => (x.id ? put(`/api/report-schedules/${x.id}`, body(x)) : post("/api/report-schedules", body(x))), onSuccess: () => { refresh(); setF(null); toast("Schedule saved", "ok"); }, onError: err });
  const toggle = useMutation({ mutationFn: (s: Schedule) => put(`/api/report-schedules/${s.id}`, { ...s, enabled: !s.enabled }), onSuccess: refresh, onError: err });
  const remove = useMutation({ mutationFn: (id: number) => del(`/api/report-schedules/${id}`), onSuccess: refresh, onError: err });
  const send = useMutation({ mutationFn: (id: number) => post<{ ok: boolean; detail: string }>(`/api/report-schedules/${id}/send`), onSuccess: (r) => { refresh(); toast(r.ok ? `Report ${r.detail}` : r.detail, r.ok ? "ok" : "error"); }, onError: err });

  return (
    <Card className="no-print">
      <CardHeader title="Scheduled e-mail reports" sub={`The PDF report and a short summary, sent on a schedule. Times are server time${data?.timezone ? ` (${data.timezone})` : ""}.`}
        action={<Button variant="primary" size="sm" icon={<Plus size={14} />} onClick={() => setF({ ...blank })}>New schedule</Button>} />
      {data && !data.smtp_configured && <div className="mx-5 mb-3 rounded-xl border border-high/40 bg-high/5 px-4 py-3 text-sm">No mail server is set up yet, so nothing can be sent. Add one under <Link to="/settings" className="text-brand underline underline-offset-2">Settings, Notifications</Link>.</div>}
      {isLoading ? <div className="p-5 pt-0"><Skeleton className="h-20" /></div> : !data?.schedules.length ? (
        <Empty icon={<Mail size={20} />} title="No schedules yet" hint="Send the board or your auditor a fresh report every week or month without anyone remembering to." />
      ) : (
        <ul className="divide-y divide-line border-t border-line">
          {data.schedules.map((s) => (
            <li key={s.id} className="px-5 py-4 flex flex-wrap items-center gap-4">
              <Toggle checked={!!s.enabled} onChange={() => toggle.mutate(s)} label={`${s.name} enabled`} />
              <div className="flex-1 min-w-60">
                <div className="font-medium text-sm">{s.name}</div>
                <div className="text-xs text-muted">{when(s)} · to {s.recipients.join(", ")}</div>
                <div className="text-xs text-muted num mt-0.5">{s.enabled ? `Next ${new Date(s.next_run * 1000).toLocaleString()}` : "Paused"}{s.last_run ? ` · last ${new Date(s.last_run * 1000).toLocaleString()}` : ""}</div>
              </div>
              {s.last_status && <Badge tone={s.last_status === "sent" ? "low" : "crit"}>{s.last_status === "sent" ? "Last sent" : "Last failed"}</Badge>}
              <Button size="sm" icon={<Send size={13} />} loading={send.isPending && send.variables === s.id} onClick={() => send.mutate(s.id)}>Send now</Button>
              <Button size="sm" variant="ghost" onClick={() => setF({ ...s, recipients: s.recipients.join(", "), enabled: !!s.enabled })}>Edit</Button>
              <button type="button" aria-label={`Delete ${s.name}`} onClick={async () => { if (await ask(`Delete ${s.name}?`, { action: "Delete" })) remove.mutate(s.id); }} className="size-8 grid place-items-center rounded-lg text-muted hover:text-crit hover:bg-crit/10"><Trash2 size={15} /></button>
            </li>
          ))}
        </ul>
      )}
      {!!data?.log.length && (
        <details className="border-t border-line px-5 py-3 text-sm"><summary className="cursor-pointer text-muted">Delivery log ({data.log.length})</summary>
          <ul className="mt-2 space-y-1 text-xs">{data.log.map((l) => <li key={l.id} className="flex gap-3"><span className="num text-muted w-40 shrink-0">{new Date(l.ts * 1000).toLocaleString()}</span><Badge tone={l.status === "sent" ? "low" : "crit"}>{l.status}</Badge><span className="text-muted">{l.detail}</span></li>)}</ul>
        </details>
      )}
      <Modal open={!!f} onClose={() => setF(null)} title={f?.id ? "Edit schedule" : "New schedule"} width={540}>
        {f && (
          <form onSubmit={(e) => { e.preventDefault(); save.mutate(f); }} className="space-y-4">
            <div><Label htmlFor="sn">Name</Label><Input id="sn" value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} maxLength={80} required autoFocus /></div>
            <div className="grid grid-cols-3 gap-4">
              <div><Label htmlFor="sc">Repeats</Label><Select id="sc" value={f.cadence} onChange={(e) => setF({ ...f, cadence: e.target.value as Form["cadence"] })}><option value="daily">Daily</option><option value="weekly">Weekly</option><option value="monthly">Monthly</option></Select></div>
              {f.cadence === "weekly" && <div><Label htmlFor="sw">On</Label><Select id="sw" value={f.weekday} onChange={(e) => setF({ ...f, weekday: Number(e.target.value) })}>{DAYS.map((d, i) => <option key={d} value={i}>{d}</option>)}</Select></div>}
              {f.cadence === "monthly" && <div><Label htmlFor="sd" hint="1 to 28">Day</Label><Input id="sd" type="number" min={1} max={28} value={f.dom} onChange={(e) => setF({ ...f, dom: Number(e.target.value) })} /></div>}
              <div><Label htmlFor="sh">Hour (0 to 23)</Label><Input id="sh" type="number" min={0} max={23} value={f.hour} onChange={(e) => setF({ ...f, hour: Number(e.target.value) })} /></div>
            </div>
            <div><Label htmlFor="sr" hint="separate with commas, up to 10">Recipients</Label><Input id="sr" value={f.recipients} onChange={(e) => setF({ ...f, recipients: e.target.value })} placeholder="ciso@example.com, board@example.com" required /></div>
            <p className="text-xs text-muted">A run missed while the app was off is sent once when it starts again. Reports contain security findings, so use addresses you trust.</p>
            <div className="flex justify-end gap-2"><Button type="button" variant="ghost" onClick={() => setF(null)}>Cancel</Button><Button type="submit" variant="primary" loading={save.isPending}>Save schedule</Button></div>
          </form>
        )}
      </Modal>
    </Card>
  );
}
