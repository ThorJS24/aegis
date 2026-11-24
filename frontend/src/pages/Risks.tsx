import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useMemo, useState } from "react";
import type { ColumnDef } from "@tanstack/react-table";
import { DataTable } from "../components/DataTable";
import { Heatmap } from "../components/Heatmap";
import { Badge, bandTone, Bar, Button, Card, CardHeader, cx, Drawer, Input, Label, PageHeader, Segmented, Select, Skeleton, Textarea, useToast, GroupLabel } from "../components/ui";
import { useUnsavedGuard } from "../components/Safety";
import { patch } from "../lib/api";
import { bandColor, cap } from "../lib/format";
import { useCompliance, useControls, useMeta, useRisks } from "../lib/queries";
import type { Band, Me, Risk } from "../lib/types";

export default function Risks({ me }: { me: Me }) {
  const { data: risks, isLoading } = useRisks();
  const { data: meta } = useMeta();
  const [domain, setDomain] = useState("all");
  const [band, setBand] = useState<"all" | Band>("all");
  const [cell, setCell] = useState<[number, number] | null>(null);
  const [open, setOpen] = useState<Risk | null>(null);

  const cols = useMemo<ColumnDef<Risk>[]>(() => [
    { accessorKey: "title", header: "Risk", cell: (c) => <div><div className="font-medium">{c.row.original.title}</div><div className="text-xs text-muted mt-0.5">{meta?.domains[c.row.original.domain]?.name} · {c.row.original.id}</div></div> },
    { accessorKey: "id", header: "ID" },
    { accessorKey: "inherent", header: "L × I", cell: (c) => <span className="num text-muted">{c.row.original.L} × {c.row.original.I} = {c.row.original.inherent}</span> },
    { accessorKey: "effectiveness", header: "Reduced by controls", cell: (c) => <div className="flex items-center gap-2 min-w-32"><Bar value={c.row.original.effectiveness * 100} color="var(--brand)" className="flex-1" height={5} /><span className="text-xs text-muted num w-9 text-right">{Math.round(c.row.original.effectiveness * 100)}%</span></div> },
    { accessorKey: "live", header: "Live rating", cell: (c) => <div className="flex items-center gap-2"><Badge tone={bandTone(c.row.original.band)} className="capitalize">{c.row.original.band}</Badge><span className="num text-xs text-muted">{c.row.original.live}</span>{c.row.original.observed > 0 && <Badge tone="high">{c.row.original.observed} alert{c.row.original.observed > 1 ? "s" : ""}</Badge>}</div> },
    { accessorKey: "status", header: "Status", cell: (c) => <span className="text-muted capitalize">{c.getValue<string>()}</span> },
    { accessorKey: "owner", header: "Owner", cell: (c) => c.getValue() || "–" },
  ], [meta]);

  const rows = useMemo(() => (risks ?? []).filter((r) =>
    (domain === "all" || r.domain === domain) && (band === "all" || r.band === band) &&
    (!cell || (r.L === cell[0] && r.I === cell[1]))
  ).sort((a, b) => b.live - a.live), [risks, domain, band, cell]);

  return (
    <div className="space-y-6">
      <PageHeader title="Risk register" sub="Risks that apply to your organisation, scored by likelihood and impact, then reduced by the controls you have in place. Live alerts raise likelihood." />
      <div className="grid lg:grid-cols-[340px_minmax(0,1fr)] gap-4 items-start">
        <Card className="lg:sticky lg:top-24">
          <CardHeader title="Heatmap" sub={cell ? `Likelihood ${cell[0]} × impact ${cell[1]}` : "Select a cell to filter"} action={cell && <button type="button" onClick={() => setCell(null)} className="text-xs text-brand hover:underline">Clear</button>} />
          <div className="px-5 pb-5">
            {risks ? <Heatmap cells={risks} selected={cell} onSelect={setCell} /> : <Skeleton className="h-64" />}
            <div className="flex flex-wrap gap-x-4 gap-y-1 mt-4 text-xs text-muted">
              {(["critical", "high", "medium", "low"] as const).map((b) => <span key={b} className="inline-flex items-center gap-1.5 capitalize"><span className="size-2 rounded-sm" style={{ background: bandColor[b] }} />{b}</span>)}
            </div>
          </div>
        </Card>
        <div className="space-y-3 min-w-0">
          <div className="flex flex-wrap items-center gap-3">
            <Select value={domain} onChange={(e) => setDomain(e.target.value)} className="w-auto" aria-label="Domain">
              <option value="all">All domains</option>
              {meta && Object.entries(meta.domains).map(([k, d]) => <option key={k} value={k}>{d.name}</option>)}
            </Select>
            <Segmented value={band} onChange={setBand} size="sm" options={[{ value: "all", label: "All" }, { value: "critical", label: "Critical" }, { value: "high", label: "High" }, { value: "medium", label: "Medium" }, { value: "low", label: "Low" }]} />
          </div>
          <Card className="overflow-hidden">
            {isLoading ? <div className="p-5 space-y-3">{[0, 1, 2, 3, 4].map((i) => <Skeleton key={i} className="h-12" />)}</div> : (
              <DataTable columns={cols} data={rows} onRowClick={setOpen} searchPlaceholder="Search risks" exportName="risk-register" initialSort={[{ id: "live", desc: true }]}
                initialHidden={{ id: false, inherent: false, owner: false }} empty={{ title: "No risks match these filters", hint: "Clear the heatmap selection or change a filter." }} />
            )}
          </Card>
        </div>
      </div>
      <RiskDrawer risk={open} onClose={() => setOpen(null)} canEdit={me.role !== "viewer"} />
    </div>
  );
}

function RiskDrawer({ risk, onClose, canEdit }: { risk: Risk | null; onClose: () => void; canEdit: boolean }) {
  const qc = useQueryClient();
  const toast = useToast();
  const { data: controls } = useControls();
  const { data: laws } = useCompliance();
  const [draft, setDraft] = useState<Partial<Risk> | null>(null);
  const [lastId, setLastId] = useState<string | null>(null);
  if (risk && risk.id !== lastId) { setLastId(risk.id); setDraft({ L: risk.L, I: risk.I, status: risk.status, owner: risk.owner, note: risk.note }); }

  const changed = !!risk && !!draft && (draft.L !== risk.L || draft.I !== risk.I || draft.status !== risk.status || draft.owner !== risk.owner || (draft.note ?? "") !== (risk.note ?? ""));
  useUnsavedGuard(changed);

  const save = useMutation({
    mutationFn: () => patch(`/api/risks/${risk!.id}`, { likelihood: draft!.L, impact: draft!.I, status: draft!.status, owner: draft!.owner, note: draft!.note }),
    onSuccess: () => { for (const k of ["risks", "overview", "roadmap"]) qc.invalidateQueries({ queryKey: [k] }); toast("Risk updated", "ok"); onClose(); },
    onError: (e) => toast((e as Error).message, "error"),
  });

  const ctl = (id: string) => controls?.find((c) => c.id === id);
  const levelTone = (l: number | null | undefined) => (l == null || l <= 1 ? "crit" : l === 2 ? "med" : "low") as "crit" | "med" | "low";

  return (
    <Drawer open={!!risk} onClose={onClose} title={risk?.title ?? ""} sub={risk ? `${risk.id} · ${risk.attack || "No ATT&CK technique"}` : ""} width={560}>
      {risk && draft && (
        <div className="space-y-6">
          <p className="text-sm text-muted leading-relaxed">{risk.desc}</p>
          <div className="grid grid-cols-3 gap-3">
            {[["Inherent", risk.inherent, risk.inherent_band], ["Residual", risk.residual, undefined], ["Live", risk.live, risk.band]].map(([k, v, b]) => (
              <div key={k as string} className="rounded-lg border border-line p-3"><div className="text-xs text-muted">{k as string}</div><div className="text-xl font-semibold num mt-0.5" style={{ color: b ? bandColor[b as Band] : undefined }}>{v as number}</div></div>
            ))}
          </div>
          <section>
            <h4 className="text-sm font-semibold mb-2">Controls that reduce this risk</h4>
            <ul className="space-y-2">
              {risk.controls.map((id) => { const c = ctl(id); return (
                <li key={id} className="flex items-center justify-between gap-3 text-sm"><span>{c?.title ?? id}<span className="text-muted"> · {id}</span></span><Badge tone={levelTone(c?.level)}>{c?.level == null ? "Not assessed" : `Level ${c.level}`}</Badge></li>
              ); })}
            </ul>
          </section>
          {risk.laws.length > 0 && (
            <section><h4 className="text-sm font-semibold mb-2">Legal obligations</h4>
              <ul className="space-y-1.5 text-sm">{risk.laws.map((id) => { const l = laws?.find((x) => x.id === id); return <li key={id} className="text-muted"><span className="text-ink">{l?.law ?? id}</span> {l?.ref}</li>; })}</ul></section>
          )}
          <section className="space-y-4">
            <h4 className="text-sm font-semibold">Treatment</h4>
            <div className="grid grid-cols-2 gap-4">
              <div><GroupLabel>Likelihood</GroupLabel><Segmented value={draft.L as number} onChange={(v) => setDraft({ ...draft, L: v })} options={[1, 2, 3, 4, 5].map((n) => ({ value: n, label: String(n) }))} /></div>
              <div><GroupLabel>Impact</GroupLabel><Segmented value={draft.I as number} onChange={(v) => setDraft({ ...draft, I: v })} options={[1, 2, 3, 4, 5].map((n) => ({ value: n, label: String(n) }))} /></div>
            </div>
            <div className="grid grid-cols-2 gap-4">
              <div><Label htmlFor="rk-status">Status</Label><Select id="rk-status" value={draft.status} onChange={(e) => setDraft({ ...draft, status: e.target.value })} disabled={!canEdit}>{["open", "mitigating", "accepted", "closed"].map((s) => <option key={s} value={s}>{cap(s)}</option>)}</Select></div>
              <div><Label htmlFor="rk-owner">Owner</Label><Input id="rk-owner" value={draft.owner ?? ""} onChange={(e) => setDraft({ ...draft, owner: e.target.value })} disabled={!canEdit} maxLength={60} /></div>
            </div>
            <div><Label htmlFor="rk-note">Note</Label><Textarea id="rk-note" value={draft.note ?? ""} onChange={(e) => setDraft({ ...draft, note: e.target.value })} disabled={!canEdit} maxLength={500} /></div>
            {canEdit ? <div className="flex justify-end gap-2"><Button variant="ghost" onClick={onClose}>Cancel</Button><Button variant="primary" loading={save.isPending} onClick={() => save.mutate()}>Save changes</Button></div>
              : <p className={cx("text-xs text-muted")}>You have read-only access.</p>}
          </section>
        </div>
      )}
    </Drawer>
  );
}
