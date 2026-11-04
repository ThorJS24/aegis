import { useMutation, useQueryClient } from "@tanstack/react-query";
import { type ColumnDef } from "@tanstack/react-table";
import { History, Plus, Trash2 } from "lucide-react";
import { useMemo, useState } from "react";
import { DataTable } from "../components/DataTable";
import { PresenceBar } from "../components/Presence";
import { useUnsavedGuard } from "../components/Safety";
import { HistoryDrawer } from "../components/RecordHistory";
import { usePresence } from "../lib/live";
import { Badge, Button, Card, CardHeader, Input, Label, Modal, Select, Skeleton, Toggle, useToast } from "../components/ui";
import { del, post, put } from "../lib/api";
import { useVendors } from "../lib/queries";
import type { Me, Vendor } from "../lib/types";

type Form = Omit<Vendor, "id" | "overdue" | "score" | "tier" | "reasons"> & { id?: number };
const empty: Form = { name: "", service: "", data_shared: "", criticality: 3, personal_data: false, breach_clause: false, certs: "", last_review: null, next_review: null, owner: "", note: "" };
const toDate = (t: number | null) => (t ? new Date(t * 1000).toISOString().slice(0, 10) : "");
const fromDate = (s: string) => (s ? new Date(s).getTime() / 1000 : null);

/** Third-party risk register: who holds your data or runs your systems, and how much to worry about it. */
export default function Vendors({ me }: { me: Me }) {
  const qc = useQueryClient();
  const toast = useToast();
  const { data, isLoading } = useVendors();
  const [edit, setEdit] = useState<Form | null>(null);
  const canAct = me.role !== "viewer";
  const refresh = () => qc.invalidateQueries({ queryKey: ["vendors"] });
  const save = useMutation({ mutationFn: (v: Form) => (v.id ? put(`/api/vendors/${v.id}`, v) : post("/api/vendors", v)), onSuccess: () => { refresh(); setEdit(null); toast("Vendor saved", "ok"); }, onError: (e) => toast((e as Error).message, "error") });
  const [hist, setHist] = useState<{ id: number; name: string } | null>(null);
  const [orig, setOrig] = useState("");
  const others = usePresence(edit?.id ? `vendor:${edit.id}` : null, true);
  useUnsavedGuard(!!edit && JSON.stringify(edit) !== orig);
  const restore = useMutation({ mutationFn: (id: number) => post(`/api/trash/vendor/${id}/restore`), onSuccess: () => { refresh(); toast("Vendor restored", "ok"); }, onError: (e) => toast((e as Error).message, "error") });
  const remove = useMutation({
    mutationFn: (v: { id: number; name: string }) => del(`/api/vendors/${v.id}`),
    onSuccess: (_r, v) => { refresh(); toast(`${v.name} moved to the trash`, "ok", { label: "Undo", onClick: () => restore.mutate(v.id) }); },
    onError: (e) => toast((e as Error).message, "error"),
  });

  const cols = useMemo<ColumnDef<Vendor>[]>(() => [
    { accessorKey: "name", header: "Vendor", cell: (c) => <div><div className="font-medium">{c.row.original.name}</div><div className="text-xs text-muted">{c.row.original.service}</div></div> },
    { accessorKey: "tier", header: "Risk tier", sortingFn: (a, b) => a.original.score - b.original.score, cell: (c) => <Badge tone={c.getValue<string>() === "high" ? "crit" : c.getValue<string>() === "medium" ? "med" : "low"} className="capitalize">{c.getValue<string>()}</Badge> },
    { accessorKey: "criticality", header: "Criticality", cell: (c) => <span className="num">{c.getValue<number>()} / 5</span> },
    { id: "why", header: "Why", enableSorting: false, cell: (c) => <ul className="text-xs text-muted space-y-0.5">{c.row.original.reasons.map((r) => <li key={r}>{r}</li>)}{c.row.original.reasons.length === 0 && <li>No concerns recorded</li>}</ul> },
    { accessorKey: "certs", header: "Certifications", cell: (c) => c.getValue() || <span className="text-muted">None</span> },
    { accessorKey: "next_review", header: "Next review", cell: (c) => (c.getValue() ? <span className={c.row.original.overdue ? "text-crit num" : "text-muted num"}>{toDate(c.getValue<number>())}{c.row.original.overdue ? " (overdue)" : ""}</span> : <span className="text-muted">Not set</span>) },
    { accessorKey: "owner", header: "Owner", cell: (c) => c.getValue() || "–" },
  ], []);

  return (
    <Card>
      <CardHeader title="Third-party register" sub="Under the DPDP Act you stay responsible for data your vendors handle. Risk tier combines criticality, personal data, contract terms, certification and review dates."
        action={canAct && <Button variant="primary" size="sm" icon={<Plus size={14} />} onClick={() => { setOrig(JSON.stringify({ ...empty })); setEdit({ ...empty }); }}>Add vendor</Button>} />
      <div className="border-t border-line">{isLoading ? <Skeleton className="h-40 m-5" /> : <DataTable columns={cols} data={data ?? []} onRowClick={(v) => { setOrig(JSON.stringify({ ...v })); setEdit({ ...v }); }} searchPlaceholder="Search vendors" exportName="third-party-register" initialSort={[{ id: "tier", desc: true }]} empty={{ title: "No vendors recorded", hint: "List the cloud, SaaS, payment and IT service providers that touch your data or systems." }} />}</div>
      <Modal open={!!edit} onClose={() => setEdit(null)} title={edit?.id ? "Edit vendor" : "Add vendor"} width={620}>
        {edit && (
          <form onSubmit={(e) => { e.preventDefault(); save.mutate(edit); }} className="space-y-4">
            <PresenceBar others={others} />
            <div className="grid sm:grid-cols-2 gap-4">
              <div><Label htmlFor="vn">Vendor</Label><Input id="vn" value={edit.name} onChange={(e) => setEdit({ ...edit, name: e.target.value })} maxLength={80} required autoFocus /></div>
              <div><Label htmlFor="vs">Service</Label><Input id="vs" value={edit.service} onChange={(e) => setEdit({ ...edit, service: e.target.value })} placeholder="Cloud LMS hosting" maxLength={120} /></div>
              <div><Label htmlFor="vd">Data shared</Label><Input id="vd" value={edit.data_shared} onChange={(e) => setEdit({ ...edit, data_shared: e.target.value })} placeholder="Student records" maxLength={200} /></div>
              <div><Label htmlFor="vc">Criticality</Label><Select id="vc" value={edit.criticality} onChange={(e) => setEdit({ ...edit, criticality: Number(e.target.value) })}>{[1, 2, 3, 4, 5].map((n) => <option key={n} value={n}>{n}{n === 5 ? " (business-critical)" : n === 1 ? " (low)" : ""}</option>)}</Select></div>
              <div><Label htmlFor="vce">Certifications</Label><Input id="vce" value={edit.certs} onChange={(e) => setEdit({ ...edit, certs: e.target.value })} placeholder="ISO 27001, SOC 2" maxLength={120} /></div>
              <div><Label htmlFor="vo">Owner</Label><Input id="vo" value={edit.owner} onChange={(e) => setEdit({ ...edit, owner: e.target.value })} maxLength={60} /></div>
              <div><Label htmlFor="vl">Last review</Label><Input id="vl" type="date" value={toDate(edit.last_review)} onChange={(e) => setEdit({ ...edit, last_review: fromDate(e.target.value) })} /></div>
              <div><Label htmlFor="vnr">Next review</Label><Input id="vnr" type="date" value={toDate(edit.next_review)} onChange={(e) => setEdit({ ...edit, next_review: fromDate(e.target.value) })} /></div>
            </div>
            <div className="flex flex-wrap gap-8 text-sm"><label className="flex items-center gap-3"><Toggle checked={edit.personal_data} onChange={(v) => setEdit({ ...edit, personal_data: v })} label="Handles personal data" />Handles personal data</label><label className="flex items-center gap-3"><Toggle checked={edit.breach_clause} onChange={(v) => setEdit({ ...edit, breach_clause: v })} label="Contract has a breach-notification clause" />Contract has a breach-notification clause</label></div>
            <div className="flex justify-between gap-2 pt-1">{edit.id && me.role === "admin" ? <Button type="button" variant="danger" icon={<Trash2 size={14} />} onClick={() => { remove.mutate({ id: edit.id!, name: edit.name }); setEdit(null); }}>Remove</Button> : edit.id ? <Button type="button" variant="ghost" icon={<History size={14} />} onClick={() => setHist({ id: edit.id!, name: edit.name })}>History</Button> : <span />}
              <div className="flex gap-2"><Button type="button" variant="ghost" onClick={() => setEdit(null)}>Cancel</Button>{canAct && <Button type="submit" variant="primary" loading={save.isPending}>Save</Button>}</div></div>
          </form>
        )}
      </Modal>
      <HistoryDrawer kind="vendor" id={hist?.id ?? null} title={hist?.name ?? ""} onClose={() => setHist(null)} />
    </Card>
  );
}
