import { useMutation, useQueryClient } from "@tanstack/react-query";
import { type ColumnDef } from "@tanstack/react-table";
import { AlertTriangle, Plus, Trash2 } from "lucide-react";
import { useMemo, useState } from "react";
import { Link } from "react-router";
import { DataTable } from "../components/DataTable";
import { Badge, Button, Card, CardHeader, cx, Input, Label, Modal, PageHeader, Select, Skeleton, Tabs, Textarea, Toggle, useToast } from "../components/ui";
import { del, patch, post, put } from "../lib/api";
import { dateTime } from "../lib/format";
import { useDsr, usePrivacySummary, useRopa } from "../lib/queries";
import type { Dsr, Me, Ropa } from "../lib/types";

const BASIS: Record<string, string> = { consent: "Consent", legitimate_use: "Legitimate use", legal_obligation: "Legal obligation", employment: "Employment", medical_emergency: "Medical emergency" };
const KIND: Record<string, string> = { access: "Access to data", correction: "Correction", erasure: "Erasure", grievance: "Grievance", nomination: "Nomination" };
const empty: Omit<Ropa, "id" | "gaps"> = { name: "", purpose: "", categories: "", principals: "", basis: "consent", system: "", processors: "", retention: "", cross_border: false, children: false, owner: "" };

export default function Privacy({ me }: { me: Me }) {
  const [tab, setTab] = useState<"overview" | "ropa" | "requests">("overview");
  const { data: s } = usePrivacySummary();
  return (
    <div className="space-y-6">
      <PageHeader title="Privacy operations" sub="Know what personal data you process and why, and answer people's requests on time. Built around the rights and duties in the DPDP Act, 2023." />
      <Tabs value={tab} onChange={setTab} tabs={[{ id: "overview", label: "Overview" }, { id: "ropa", label: "Processing records", count: s?.ropa }, { id: "requests", label: "Data principal requests", count: s?.requests_open }]} />
      {tab === "overview" && <Overview />}
      {tab === "ropa" && <RopaTab me={me} />}
      {tab === "requests" && <RequestsTab me={me} />}
    </div>
  );
}

function Overview() {
  const { data: s } = usePrivacySummary();
  if (!s) return <Skeleton className="h-60" />;
  return (
    <div className="space-y-4">
      <div className="grid sm:grid-cols-2 xl:grid-cols-4 gap-4">
        {([["Processing activities recorded", s.ropa, s.ropa === 0 ? "text-med" : ""], ["Involving children's data", s.children, s.children ? "text-high" : ""], ["Cross-border transfers", s.cross_border, ""], ["Open requests", s.requests_open, s.requests_overdue ? "text-crit" : ""]] as const).map(([k, v, c]) => (
          <Card key={k} className="p-5"><div className="text-xs text-muted">{k}</div><div className={cx("text-3xl font-semibold num mt-1", c)}>{v}</div></Card>
        ))}
      </div>
      <div className="grid lg:grid-cols-2 gap-4">
        <Card className="p-6">
          <h3 className="font-semibold">Where you stand</h3>
          <ul className="mt-4 space-y-3 text-sm">
            <li className="flex gap-3"><span className={s.ropa ? "text-low" : "text-med"}>●</span><span>{s.ropa ? `${s.ropa} processing activities recorded.` : "No processing recorded yet."} A record of processing is the backbone of notice, consent, retention and breach response (control PRV-01). <Link to="/framework/controls" className="text-brand underline underline-offset-2">Rate it</Link></span></li>
            <li className="flex gap-3"><span className={s.requests_overdue ? "text-crit" : "text-low"}>●</span><span>{s.requests_overdue ? `${s.requests_overdue} request(s) are past the ${s.sla_days}-day target.` : `No overdue requests. Internal target: ${s.sla_days} days.`}</span></li>
            <li className="flex gap-3"><span className="text-muted">●</span><span>{s.mean_days_to_close === null ? "No closed requests yet." : `Average ${s.mean_days_to_close} days to close a request (${s.requests_closed} closed).`}</span></li>
          </ul>
        </Card>
        <Card className="p-6">
          <h3 className="font-semibold">Rights and duties at a glance</h3>
          <dl className="mt-4 space-y-3 text-sm">
            {[["Access (s.11)", "A person can ask for a summary of their data and who it was shared with."], ["Correction and erasure (s.12)", "Fix inaccurate data. Erase it when the purpose is served or consent is withdrawn."], ["Grievance (s.13)", "Respond before the person escalates to the Data Protection Board."], ["Children (s.9)", "Verifiable parental consent; no tracking or targeted advertising."], ["Breach (s.8(6), Rule 7)", "Tell the Board and affected people; see the Legal advisor."]].map(([a, b]) => (
              <div key={a}><dt className="font-medium">{a}</dt><dd className="text-muted">{b}</dd></div>
            ))}
          </dl>
          <p className="text-xs text-muted mt-4">The 30-day response target is an internal default. Confirm the period in the DPDP Rules. <Link to="/legal" className="text-brand underline underline-offset-2">Open the Legal advisor</Link></p>
        </Card>
      </div>
    </div>
  );
}

function RopaTab({ me }: { me: Me }) {
  const qc = useQueryClient();
  const toast = useToast();
  const { data, isLoading } = useRopa();
  const [edit, setEdit] = useState<(typeof empty & { id?: number }) | null>(null);
  const canAct = me.role !== "viewer";
  const refresh = () => { for (const k of ["ropa", "privacy-summary"]) qc.invalidateQueries({ queryKey: [k] }); };
  const save = useMutation({ mutationFn: (r: typeof empty & { id?: number }) => (r.id ? put(`/api/privacy/ropa/${r.id}`, r) : post("/api/privacy/ropa", r)), onSuccess: () => { refresh(); setEdit(null); toast("Saved", "ok"); }, onError: (e) => toast((e as Error).message, "error") });
  const remove = useMutation({ mutationFn: (id: number) => del(`/api/privacy/ropa/${id}`), onSuccess: refresh, onError: (e) => toast((e as Error).message, "error") });
  const cols = useMemo<ColumnDef<Ropa>[]>(() => [
    { accessorKey: "name", header: "Activity", cell: (c) => <div><div className="font-medium">{c.row.original.name}</div><div className="text-xs text-muted">{c.row.original.purpose}</div></div> },
    { accessorKey: "categories", header: "Data", cell: (c) => c.getValue() || <span className="text-muted">–</span> },
    { accessorKey: "basis", header: "Basis", cell: (c) => BASIS[c.getValue<string>()] },
    { accessorKey: "system", header: "System", cell: (c) => c.getValue() || "–" },
    { accessorKey: "retention", header: "Retention", cell: (c) => c.getValue() || <span className="text-med">Not set</span> },
    { id: "flags", header: "Flags", enableSorting: false, cell: (c) => <div className="flex flex-wrap gap-1">{c.row.original.children && <Badge tone="high">Children</Badge>}{c.row.original.cross_border && <Badge tone="med">Cross-border</Badge>}{c.row.original.gaps.length > 0 && <Badge tone="med"><AlertTriangle size={11} />{c.row.original.gaps.length} to check</Badge>}</div> },
  ], []);
  return (
    <Card>
      <CardHeader title="Record of processing activities" sub="One row per purpose: what data, whose, why, where, who else sees it, how long you keep it." action={canAct && <Button variant="primary" size="sm" icon={<Plus size={14} />} onClick={() => setEdit({ ...empty })}>Add activity</Button>} />
      <div className="border-t border-line">{isLoading ? <Skeleton className="h-40 m-5" /> : <DataTable columns={cols} data={data ?? []} onRowClick={(r) => setEdit({ ...r })} searchPlaceholder="Search processing records" exportName="record-of-processing" empty={{ title: "No processing records yet", hint: "Start with admissions, payroll, fee payments, CCTV and your LMS." }} />}</div>
      <Modal open={!!edit} onClose={() => setEdit(null)} title={edit?.id ? "Edit processing activity" : "Add processing activity"} width={640}>
        {edit && (
          <form onSubmit={(e) => { e.preventDefault(); save.mutate(edit); }} className="space-y-4">
            <div className="grid sm:grid-cols-2 gap-4">
              <div><Label htmlFor="rn">Activity</Label><Input id="rn" value={edit.name} onChange={(e) => setEdit({ ...edit, name: e.target.value })} placeholder="Admissions" maxLength={100} required autoFocus /></div>
              <div><Label htmlFor="rb">Lawful basis</Label><Select id="rb" value={edit.basis} onChange={(e) => setEdit({ ...edit, basis: e.target.value })}>{Object.entries(BASIS).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</Select></div>
            </div>
            <div><Label htmlFor="rp">Purpose</Label><Textarea id="rp" value={edit.purpose} onChange={(e) => setEdit({ ...edit, purpose: e.target.value })} className="min-h-16" maxLength={300} required /></div>
            <div className="grid sm:grid-cols-2 gap-4">
              <div><Label htmlFor="rc">Data collected</Label><Input id="rc" value={edit.categories} onChange={(e) => setEdit({ ...edit, categories: e.target.value })} placeholder="name, contact, marks, ID proof" maxLength={200} /></div>
              <div><Label htmlFor="rpr">Whose data</Label><Input id="rpr" value={edit.principals} onChange={(e) => setEdit({ ...edit, principals: e.target.value })} placeholder="applicants, parents" maxLength={120} /></div>
              <div><Label htmlFor="rs">System</Label><Input id="rs" value={edit.system} onChange={(e) => setEdit({ ...edit, system: e.target.value })} placeholder="Cloud ERP" maxLength={100} /></div>
              <div><Label htmlFor="rpc">Processors / vendors</Label><Input id="rpc" value={edit.processors} onChange={(e) => setEdit({ ...edit, processors: e.target.value })} maxLength={160} /></div>
              <div><Label htmlFor="rr">Retention</Label><Input id="rr" value={edit.retention} onChange={(e) => setEdit({ ...edit, retention: e.target.value })} placeholder="5 years after leaving" maxLength={100} /></div>
              <div><Label htmlFor="ro">Owner</Label><Input id="ro" value={edit.owner} onChange={(e) => setEdit({ ...edit, owner: e.target.value })} maxLength={60} /></div>
            </div>
            <div className="flex flex-wrap gap-8 text-sm"><label className="flex items-center gap-3"><Toggle checked={edit.children} onChange={(v) => setEdit({ ...edit, children: v })} label="Involves children" />Involves children (under 18)</label><label className="flex items-center gap-3"><Toggle checked={edit.cross_border} onChange={(v) => setEdit({ ...edit, cross_border: v })} label="Cross-border" />Sent outside India</label></div>
            {edit.id && (data?.find((r) => r.id === edit.id)?.gaps.length ?? 0) > 0 && <ul className="rounded-lg border border-med/40 bg-med/5 px-4 py-3 text-sm list-disc pl-8 space-y-1">{data!.find((r) => r.id === edit.id)!.gaps.map((g) => <li key={g}>{g}</li>)}</ul>}
            <div className="flex justify-between gap-2 pt-1">{edit.id && me.role === "admin" ? <Button type="button" variant="danger" icon={<Trash2 size={14} />} onClick={() => { if (confirm("Delete this record?")) { remove.mutate(edit.id!); setEdit(null); } }}>Delete</Button> : <span />}
              <div className="flex gap-2"><Button type="button" variant="ghost" onClick={() => setEdit(null)}>Cancel</Button>{canAct && <Button type="submit" variant="primary" loading={save.isPending}>Save</Button>}</div></div>
          </form>
        )}
      </Modal>
    </Card>
  );
}

function RequestsTab({ me }: { me: Me }) {
  const qc = useQueryClient();
  const toast = useToast();
  const { data, isLoading } = useDsr();
  const [open, setOpen] = useState(false);
  const [f, setF] = useState({ kind: "access", requester: "", note: "", received: "" });
  const canAct = me.role !== "viewer";
  const refresh = () => { for (const k of ["dsr", "privacy-summary"]) qc.invalidateQueries({ queryKey: [k] }); };
  const add = useMutation({ mutationFn: () => post("/api/privacy/dsr", { kind: f.kind, requester: f.requester, note: f.note, received: f.received ? new Date(f.received).getTime() / 1000 : null }), onSuccess: () => { refresh(); setOpen(false); setF({ kind: "access", requester: "", note: "", received: "" }); toast("Request logged. The clock has started.", "ok"); }, onError: (e) => toast((e as Error).message, "error") });
  const upd = useMutation({ mutationFn: ({ id, status }: { id: number; status: Dsr["status"] }) => patch(`/api/privacy/dsr/${id}`, { status }), onSuccess: refresh, onError: (e) => toast((e as Error).message, "error") });
  return (
    <Card>
      <CardHeader title="Requests from people" sub="Log each request the day it arrives. Use a reference or initials, not full personal details." action={canAct && <Button variant="primary" size="sm" icon={<Plus size={14} />} onClick={() => setOpen(true)}>Log request</Button>} />
      {isLoading ? <Skeleton className="h-32 m-5" /> : !data?.length ? <p className="px-5 pb-6 text-sm text-muted">No requests logged yet.</p> : (
        <ul className="border-t border-line divide-y divide-line">
          {data.map((r) => (
            <li key={r.id} className="px-5 py-4 flex flex-wrap items-center gap-x-6 gap-y-2">
              <div className="min-w-48 flex-1"><div className="flex items-center gap-2"><span className="text-sm font-medium">{KIND[r.kind]}</span><Badge className="font-mono">{r.requester}</Badge></div><div className="text-xs text-muted mt-1">Received {dateTime(r.received)}{r.note ? ` · ${r.note}` : ""}</div></div>
              <div className="w-40 text-sm">{r.open ? <span className={cx("num font-medium", r.overdue ? "text-crit" : (r.days_left ?? 99) < 7 ? "text-high" : "")}>{r.overdue ? `${Math.abs(r.days_left ?? 0)} days overdue` : `${r.days_left} days left`}</span> : <Badge tone={r.status === "fulfilled" ? "low" : "neutral"}>{r.status === "fulfilled" ? "Fulfilled" : "Rejected"}</Badge>}</div>
              <Select value={r.status} disabled={!canAct} onChange={(e) => upd.mutate({ id: r.id, status: e.target.value as Dsr["status"] })} className="h-8 w-36 text-xs" aria-label={`Status of request ${r.requester}`}><option value="open">Open</option><option value="verifying">Verifying identity</option><option value="fulfilled">Fulfilled</option><option value="rejected">Rejected</option></Select>
            </li>
          ))}
        </ul>
      )}
      <Modal open={open} onClose={() => setOpen(false)} title="Log a request">
        <form onSubmit={(e) => { e.preventDefault(); add.mutate(); }} className="space-y-4">
          <div className="grid grid-cols-2 gap-4"><div><Label htmlFor="dk">Type</Label><Select id="dk" value={f.kind} onChange={(e) => setF({ ...f, kind: e.target.value })}>{Object.entries(KIND).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</Select></div>
            <div><Label htmlFor="dr">Received</Label><Input id="dr" type="date" value={f.received} onChange={(e) => setF({ ...f, received: e.target.value })} /></div></div>
          <div><Label htmlFor="dq" hint="a reference, not a full name">Requester</Label><Input id="dq" value={f.requester} onChange={(e) => setF({ ...f, requester: e.target.value })} placeholder="REQ-2026-014" maxLength={80} required /></div>
          <div><Label htmlFor="dn">Note</Label><Input id="dn" value={f.note} onChange={(e) => setF({ ...f, note: e.target.value })} maxLength={400} /></div>
          <div className="flex justify-end gap-2"><Button type="button" variant="ghost" onClick={() => setOpen(false)}>Cancel</Button><Button type="submit" variant="primary" loading={add.isPending}>Log request</Button></div>
        </form>
      </Modal>
    </Card>
  );
}
