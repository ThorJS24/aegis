import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Check, Plus } from "lucide-react";
import { useState } from "react";
import { Badge, bandTone, Button, Card, CardHeader, Empty, Info, Input, Label, Modal, PageHeader, Segmented, Select, Skeleton, Stat, Tabs, Textarea, useToast, GroupLabel } from "../components/ui";
import { del, post, put } from "../lib/api";
import { useExceptions, useTreatments } from "../lib/queries";
import type { Exc, Me, TreatRow } from "../lib/types";

const DAY = 86400;
const date = (t: number | null | undefined) => (t ? new Date(t * 1000).toISOString().slice(0, 10) : "");
const toTs = (s: string) => (s ? new Date(s).getTime() / 1000 : null);
const inDays = (n: number) => date(Date.now() / 1000 + n * DAY);
const DECISIONS = { mitigate: "Mitigate", accept: "Accept", transfer: "Transfer", avoid: "Avoid" } as const;

export default function Treatment({ me }: { me: Me }) {
  const [tab, setTab] = useState<"risks" | "exceptions">("risks");
  return (
    <div className="space-y-6">
      <PageHeader title="Risk treatment and exceptions" sub="Decide what to do about each risk that is above your appetite, and track the policy exceptions you have agreed to live with, each with an owner and an end date." />
      <Tabs value={tab} onChange={setTab} tabs={[{ id: "risks", label: "Risk treatment" }, { id: "exceptions", label: "Policy exceptions" }]} />
      {tab === "risks" ? <Risks me={me} /> : <Exceptions me={me} />}
    </div>
  );
}

function Risks({ me }: { me: Me }) {
  const qc = useQueryClient();
  const toast = useToast();
  const { data, isLoading } = useTreatments();
  const [edit, setEdit] = useState<{ row: TreatRow; decision: keyof typeof DECISIONS; owner: string; rationale: string; expires: string } | null>(null);
  const canAct = me.role !== "viewer";
  const refresh = () => { for (const k of ["treatments", "inbox", "summary"]) qc.invalidateQueries({ queryKey: [k] }); };
  const err = (e: unknown) => toast((e as Error).message, "error");
  const appetite = useMutation({ mutationFn: (level: string) => put("/api/treatments/appetite", { level }), onSuccess: () => { refresh(); toast("Risk appetite updated", "ok"); }, onError: err });
  const save = useMutation({
    mutationFn: (e: NonNullable<typeof edit>) => put<{ approved: boolean }>(`/api/treatments/${e.row.id}`, { decision: e.decision, owner: e.owner, rationale: e.rationale, expires: toTs(e.expires) }),
    onSuccess: (r) => { refresh(); setEdit(null); toast(r.approved ? "Decision recorded" : "Recorded. An administrator must approve the acceptance.", "ok"); }, onError: err,
  });
  const approve = useMutation({ mutationFn: (id: string) => post(`/api/treatments/${id}/approve`), onSuccess: () => { refresh(); toast("Acceptance approved", "ok"); }, onError: err });
  const clear = useMutation({ mutationFn: (id: string) => del(`/api/treatments/${id}`), onSuccess: refresh, onError: err });
  if (isLoading || !data) return <Skeleton className="h-72" />;
  const s = data.summary;
  const open = (row: TreatRow) => setEdit({ row, decision: row.treatment?.decision ?? "mitigate", owner: row.treatment?.owner ?? "", rationale: row.treatment?.rationale ?? "", expires: date(row.treatment?.expires) || inDays(90) });

  return (
    <div className="space-y-4">
      <Card className="p-5 grid sm:grid-cols-4 gap-6 items-start">
        <div>
          <div className="text-xs text-muted flex items-center gap-1 mb-2">Risk appetite<Info text="The highest risk level you are willing to carry without a recorded decision. Anything above it appears below as needing a decision." /></div>
          {me.role === "admin"
            ? <Segmented value={data.appetite} onChange={(v) => appetite.mutate(v)} options={[{ value: "low", label: "Low" }, { value: "medium", label: "Medium" }, { value: "high", label: "High" }]} />
            : <Badge tone="brand" className="capitalize">{data.appetite}</Badge>}
          {me.role !== "admin" && <div className="text-xs text-muted mt-2">Set by an administrator.</div>}
        </div>
        <Stat label="Need a decision" value={s.needs_decision} tone={s.needs_decision ? "high" : "low"} sub="above appetite, no active decision" />
        <Stat label="Accepted risks" value={s.accepted} sub={`${s.pending_approval} awaiting approval`} />
        <Stat label="Expired decisions" value={s.expired} tone={s.expired ? "med" : undefined} sub="review again" />
      </Card>
      <Card>
        <CardHeader title="Risks" sub="Sorted by those that need a decision first, then by live score." />
        <div className="overflow-x-auto border-t border-line">
          <table className="w-full text-sm">
            <thead><tr className="text-xs text-muted text-left border-b border-line"><th className="font-medium px-5 py-3">Risk</th><th className="font-medium px-3 py-3">Level</th><th className="font-medium px-3 py-3">Decision</th><th className="font-medium px-3 py-3">Owner</th><th className="font-medium px-3 py-3">Until</th><th className="px-5 py-3" /></tr></thead>
            <tbody className="divide-y divide-line">
              {data.risks.map((r) => {
                const t = r.treatment;
                return (
                  <tr key={r.id}>
                    <td className="px-5 py-3 min-w-64"><div className="font-medium">{r.title}</div><div className="text-xs text-muted num">{r.id}</div></td>
                    <td className="px-3 py-3"><Badge tone={bandTone(r.band)} className="capitalize">{r.band}</Badge></td>
                    <td className="px-3 py-3">
                      {t ? <div className="flex flex-wrap items-center gap-1.5"><Badge tone={t.decision === "accept" ? "med" : "brand"}>{DECISIONS[t.decision]}</Badge>{r.pending_approval && <Badge tone="high">Awaiting approval</Badge>}{r.expired && <Badge tone="crit">Expired</Badge>}</div>
                        : r.needs_decision ? <Badge tone="high">Needs a decision</Badge> : <span className="text-muted text-xs">Within appetite</span>}
                    </td>
                    <td className="px-3 py-3 text-muted">{t?.owner || "–"}</td>
                    <td className="px-3 py-3 text-muted num">{t?.expires ? date(t.expires) : "–"}</td>
                    <td className="px-5 py-3 text-right whitespace-nowrap">
                      {me.role === "admin" && r.pending_approval && <Button size="sm" variant="outline" icon={<Check size={13} />} onClick={() => approve.mutate(r.id)}>Approve</Button>}
                      {canAct && <Button size="sm" variant="ghost" onClick={() => open(r)}>{t ? "Edit" : "Decide"}</Button>}
                      {canAct && t && <Button size="sm" variant="ghost" onClick={() => clear.mutate(r.id)}>Clear</Button>}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </Card>
      <Modal open={!!edit} onClose={() => setEdit(null)} title={edit ? `Treat: ${edit.row.title}` : ""} width={560}>
        {edit && (
          <form onSubmit={(e) => { e.preventDefault(); save.mutate(edit); }} className="space-y-4">
            <div><GroupLabel>Decision</GroupLabel><Segmented value={edit.decision} onChange={(v) => setEdit({ ...edit, decision: v })} options={(Object.keys(DECISIONS) as (keyof typeof DECISIONS)[]).map((k) => ({ value: k, label: DECISIONS[k] }))} /></div>
            <p className="text-xs text-muted">{edit.decision === "mitigate" ? "Reduce it with controls. Add tasks on the remediation board." : edit.decision === "accept" ? "Live with it knowingly. Needs a reason, an end date of at most one year, and administrator approval." : edit.decision === "transfer" ? "Move the financial impact, for example cyber insurance or a contract with the vendor." : "Stop the activity that creates the risk."}</p>
            <div className="grid sm:grid-cols-2 gap-4">
              <div><Label htmlFor="to">Owner</Label><Input id="to" value={edit.owner} onChange={(e) => setEdit({ ...edit, owner: e.target.value })} maxLength={40} /></div>
              <div><Label htmlFor="te">Review by</Label><Input id="te" type="date" value={edit.expires} onChange={(e) => setEdit({ ...edit, expires: e.target.value })} min={inDays(1)} max={inDays(365)} /></div>
            </div>
            <div><Label htmlFor="tr">Reason</Label><Textarea id="tr" value={edit.rationale} onChange={(e) => setEdit({ ...edit, rationale: e.target.value })} maxLength={600} required={edit.decision === "accept"} /></div>
            <div className="flex justify-end gap-2"><Button type="button" variant="ghost" onClick={() => setEdit(null)}>Cancel</Button><Button type="submit" variant="primary" loading={save.isPending}>Save decision</Button></div>
          </form>
        )}
      </Modal>
    </div>
  );
}

const emptyExc = { title: "", policy: "", justification: "", compensating: "", owner: "", expires: inDays(90) };

function Exceptions({ me }: { me: Me }) {
  const qc = useQueryClient();
  const toast = useToast();
  const { data, isLoading } = useExceptions();
  const [form, setForm] = useState<typeof emptyExc | null>(null);
  const refresh = () => { for (const k of ["exceptions", "inbox"]) qc.invalidateQueries({ queryKey: [k] }); };
  const err = (e: unknown) => toast((e as Error).message, "error");
  const add = useMutation({ mutationFn: (f: typeof emptyExc) => post("/api/exceptions", { ...f, expires: toTs(f.expires) }), onSuccess: () => { refresh(); setForm(null); toast("Exception requested", "ok"); }, onError: err });
  const act = useMutation({ mutationFn: (a: { id: number; action: string }) => post(`/api/exceptions/${a.id}/${a.action}`), onSuccess: refresh, onError: err });
  const tone = (e: Exc) => (e.expired ? "crit" : e.status === "approved" ? "low" : e.status === "pending" ? "med" : "neutral");
  return (
    <Card>
      <CardHeader title="Policy exceptions" sub="A temporary, approved departure from a policy, with a compensating control. Every exception must end." action={me.role !== "viewer" && <Button variant="primary" size="sm" icon={<Plus size={14} />} onClick={() => setForm({ ...emptyExc })}>Request exception</Button>} />
      {isLoading ? <div className="p-5 pt-0"><Skeleton className="h-28" /></div> : !data?.length ? <Empty title="No exceptions yet" hint="When a system cannot meet a policy yet, such as a lab running an old OS, record it here instead of ignoring it." /> : (
        <ul className="divide-y divide-line border-t border-line">
          {data.map((e) => (
            <li key={e.id} className="px-5 py-4 flex flex-wrap items-start gap-4">
              <div className="flex-1 min-w-64">
                <div className="flex items-center gap-2"><span className="font-medium">{e.title}</span><Badge tone={tone(e)} className="capitalize">{e.expired ? "expired" : e.status}</Badge></div>
                <div className="text-xs text-muted mt-1">{e.policy && `${e.policy} · `}Owner {e.owner || "not set"} · ends {date(e.expires)}{e.approved_by && ` · by ${e.approved_by}`}</div>
                {e.justification && <p className="text-sm text-muted mt-2">{e.justification}</p>}
                {e.compensating && <p className="text-sm mt-1"><span className="text-muted">Compensating control: </span>{e.compensating}</p>}
              </div>
              {me.role === "admin" && (
                <div className="flex gap-1">
                  {e.status === "pending" && <><Button size="sm" onClick={() => act.mutate({ id: e.id, action: "approve" })}>Approve</Button><Button size="sm" variant="ghost" onClick={() => act.mutate({ id: e.id, action: "reject" })}>Reject</Button></>}
                  {(e.status === "approved" || e.expired) && <Button size="sm" variant="ghost" onClick={() => act.mutate({ id: e.id, action: "close" })}>Close</Button>}
                </div>
              )}
            </li>
          ))}
        </ul>
      )}
      <Modal open={!!form} onClose={() => setForm(null)} title="Request a policy exception" width={560}>
        {form && (
          <form onSubmit={(e) => { e.preventDefault(); add.mutate(form); }} className="space-y-4">
            <div><Label htmlFor="xt">What is excepted</Label><Input id="xt" value={form.title} onChange={(e) => setForm({ ...form, title: e.target.value })} maxLength={140} required autoFocus /></div>
            <div className="grid sm:grid-cols-3 gap-4">
              <div className="sm:col-span-2"><Label htmlFor="xp">Policy</Label><Select id="xp" value={form.policy} onChange={(e) => setForm({ ...form, policy: e.target.value })}><option value="">Not tied to a policy</option>{["Information security", "Acceptable use", "Access control", "Incident response", "Privacy", "Backup", "Vendor", "IoT"].map((p) => <option key={p}>{p}</option>)}</Select></div>
              <div><Label htmlFor="xe">Ends</Label><Input id="xe" type="date" value={form.expires} min={inDays(1)} max={inDays(365)} onChange={(e) => setForm({ ...form, expires: e.target.value })} required /></div>
            </div>
            <div><Label htmlFor="xj">Why it is needed</Label><Textarea id="xj" value={form.justification} onChange={(e) => setForm({ ...form, justification: e.target.value })} maxLength={600} /></div>
            <div><Label htmlFor="xc">Compensating control</Label><Input id="xc" value={form.compensating} onChange={(e) => setForm({ ...form, compensating: e.target.value })} placeholder="Isolated VLAN, no internet" maxLength={400} /></div>
            <div><Label htmlFor="xo">Owner</Label><Input id="xo" value={form.owner} onChange={(e) => setForm({ ...form, owner: e.target.value })} maxLength={40} /></div>
            <div className="flex justify-end gap-2"><Button type="button" variant="ghost" onClick={() => setForm(null)}>Cancel</Button><Button type="submit" variant="primary" loading={add.isPending}>Request</Button></div>
          </form>
        )}
      </Modal>
    </Card>
  );
}
