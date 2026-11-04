import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { type ColumnDef } from "@tanstack/react-table";
import { Download } from "lucide-react";
import { useMemo, useState } from "react";
import { DataTable } from "../components/DataTable";
import { Badge, Button, Card, Input, Label, Modal, PageHeader, Skeleton, Stat, Toggle, useToast, type Tone } from "../components/ui";
import { get, put } from "../lib/api";
import type { Me } from "../lib/types";

interface Row { ref: string; title: string; theme: string; theme_name: string; controls: { id: string; title: string; level: number | null }[]; state: string; applicable: boolean; justification: string; needs_justification: boolean }
interface Soa { rows: Row[]; summary: { total: number; applicable: number; implemented: number; excluded: number; needs_justification: number }; note: string }
const STATE: Record<string, [string, Tone]> = { implemented: ["Implemented", "low"], partial: ["Partly", "med"], not_in_place: ["Not in place", "crit"], not_assessed: ["Not assessed", "neutral"], no_control: ["No Aegis control", "neutral"] };

/** ISO/IEC 27001 Statement of Applicability, filled from the control assessment. Every one of the 93 Annex A controls needs a decision and a reason. */
export default function SoaPage({ me }: { me: Me }) {
  const qc = useQueryClient();
  const toast = useToast();
  const { data, isLoading } = useQuery({ queryKey: ["soa"], queryFn: () => get<Soa>("/api/soa") });
  const [edit, setEdit] = useState<Row | null>(null);
  const save = useMutation({ mutationFn: (r: Row) => put(`/api/soa/${r.ref}`, { applicable: r.applicable, justification: r.justification }), onSuccess: () => { qc.invalidateQueries({ queryKey: ["soa"] }); setEdit(null); toast("Saved", "ok"); }, onError: (e) => toast((e as Error).message, "error") });
  const cols = useMemo<ColumnDef<Row>[]>(() => [
    { accessorKey: "ref", header: "Control", cell: (c) => <span className="num font-medium">{c.getValue<string>()}</span> },
    { accessorKey: "title", header: "Title", cell: (c) => <div><div className="font-medium">{c.row.original.title}</div><div className="text-xs text-muted">{c.row.original.theme_name}</div></div> },
    { id: "applies", header: "Applies", accessorFn: (r) => (r.applicable ? "Yes" : "No"), cell: (c) => (c.getValue() === "Yes" ? "Yes" : <Badge tone="med">Excluded</Badge>) },
    { accessorKey: "state", header: "Implementation", cell: (c) => { const [l, t] = STATE[c.getValue<string>()] ?? [c.getValue<string>(), "neutral"]; return <Badge tone={t}>{l}</Badge>; } },
    { id: "ctrl", header: "Aegis controls", enableSorting: false, accessorFn: (r) => r.controls.map((x) => x.id).join(" "), cell: (c) => <span className="text-xs text-muted">{c.getValue<string>() || "–"}</span> },
    { id: "why", header: "Justification", accessorFn: (r) => r.justification, cell: (c) => (c.row.original.needs_justification ? <Badge tone="high">Needs a reason</Badge> : <span className="text-xs text-muted line-clamp-2">{c.getValue<string>() || "–"}</span>) },
  ], []);
  if (isLoading || !data) return <Skeleton className="h-96" />;
  const s = data.summary;
  return (
    <div className="space-y-5">
      <PageHeader title="Statement of applicability" sub={data.note} actions={<a href="/api/soa.csv"><Button icon={<Download size={14} />}>Download CSV</Button></a>} />
      <Card className="p-5 grid grid-cols-2 sm:grid-cols-4 gap-6">
        <Stat label="Annex A controls" value={s.total} /><Stat label="Applicable" value={s.applicable} /><Stat label="Implemented" value={s.implemented} tone="low" sub="effective level 3 or better" />
        <Stat label="Need a reason" value={s.needs_justification} tone={s.needs_justification ? "high" : "low"} sub="excluded, or no control mapped" />
      </Card>
      <Card><DataTable columns={cols} data={data.rows} pageSize={20} onRowClick={setEdit} searchPlaceholder="Search the 93 controls" exportName="statement-of-applicability" /></Card>
      <Modal open={!!edit} onClose={() => setEdit(null)} title={edit ? `${edit.ref} ${edit.title}` : ""} width={560}>
        {edit && (
          <form onSubmit={(e) => { e.preventDefault(); save.mutate(edit); }} className="space-y-4">
            <p className="text-sm text-muted">{edit.controls.length ? `Covered by ${edit.controls.map((c) => `${c.id} ${c.title}`).join("; ")}.` : "No control in Aegis maps to this item. Either add evidence of how you meet it elsewhere, or explain why it does not apply."}</p>
            <label className="flex items-center gap-3 text-sm"><Toggle checked={edit.applicable} onChange={(v) => setEdit({ ...edit, applicable: v })} label="This control applies" />This control applies to our organisation</label>
            <div><Label htmlFor="sj">{edit.applicable ? "How we meet it (or why it is not covered yet)" : "Why it is excluded"}{edit.applicable ? "" : " *"}</Label><Input id="sj" value={edit.justification} onChange={(e) => setEdit({ ...edit, justification: e.target.value })} maxLength={500} required={!edit.applicable} /></div>
            <div className="flex justify-end gap-2"><Button type="button" variant="ghost" onClick={() => setEdit(null)}>Cancel</Button>{me.role !== "viewer" && <Button type="submit" variant="primary" loading={save.isPending}>Save</Button>}</div>
          </form>
        )}
      </Modal>
    </div>
  );
}
