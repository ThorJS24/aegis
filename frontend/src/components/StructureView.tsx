import { ask } from "./AskConfirm";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { CircleAlert, Network, Pencil, Plus, Trash2, UserCheck } from "lucide-react";
import { useMemo, useState, type ReactNode } from "react";
import { del, get, post, put } from "../lib/api";
import type { Me } from "../lib/types";
import { Badge, Button, Card, CardHeader, cx, Input, Label, Modal, Select, Textarea, useToast } from "./ui";
import { ConfirmField } from "./ConfirmField";

export interface Unit { id: number; name: string; kind: string; parent_id: number | null; line: string; line_label: string; description: string; headcount: number; head_id: number | null; head: string; systems: string[]; members: { id: number; name: string; title: string; responsibilities: string[] }[]; nodes: { id: string; label: string; kind: string }[] }
export interface Structure {
  kind: string; units: Unit[]; lines: Record<string, string>; nodes: { id: string; label: string; kind: string; unit_id: number | null }[]; people: { id: number; name: string; unit_id: number | null; manager_id: number | null }[];
  governance: { roles: { role: string; label: string; need: number; holders: { id: number; name: string; unit: string }[]; why: string }[]; gaps: { role: string; label: string; have: number; need: number; why: string; severity: string }[] };
}
export const useStructure = () => useQuery({ queryKey: ["structure"], queryFn: () => get<Structure>("/api/structure") });
const LINE_TONE: Record<string, string> = { governance: "var(--ink)", executive: "var(--muted)", first: "var(--accent)", second: "var(--brand)", third: "var(--low)", "": "var(--line)" };
const KIND_WORD: Record<string, string> = { college: "college or university", retailer: "retailer", clinic: "clinic or hospital" };

/** The organisation as it is put together: who answers to whom, which unit owns which system on the map, and who holds the security roles (and which are empty). */
export function StructureView({ me }: { me: Me }) {
  const qc = useQueryClient();
  const toast = useToast();
  const { data } = useStructure();
  const [sel, setSel] = useState<number | null>(null);
  const [form, setForm] = useState<null | { id?: number; name: string; kind: string; parent_id: number | null; line: string; description: string; headcount: number; head_user_id: number | null }>(null);
  const [resetting, setResetting] = useState(false);
  const [pw, setPw] = useState("");
  const admin = me.role === "admin";
  const refresh = () => { for (const k of ["structure", "people", "profile"]) qc.invalidateQueries({ queryKey: [k] }); };
  const fail = (e: unknown) => toast((e as Error).message, "error");
  const save = useMutation({ mutationFn: () => (form?.id ? put(`/api/structure/units/${form.id}`, form) : post("/api/structure/units", form)), onSuccess: () => { setForm(null); refresh(); toast("Saved.", "ok"); }, onError: fail });
  const remove = useMutation({ mutationFn: (id: number) => del(`/api/structure/units/${id}`), onSuccess: () => { setSel(null); refresh(); toast("Unit deleted. Its sub-units moved up one level.", "ok"); }, onError: fail });
  const reset = useMutation({ mutationFn: () => post("/api/structure/reset", { password: pw }), onSuccess: () => { setResetting(false); setPw(""); setSel(null); refresh(); toast("Structure reset to the template.", "ok"); }, onError: fail });
  const owner = useMutation({ mutationFn: (v: { node_id: string; unit_id: number | null }) => put("/api/structure/owners", v), onSuccess: refresh, onError: fail });
  const children = useMemo(() => { const m = new Map<number | null, Unit[]>(); for (const u of data?.units ?? []) m.set(u.parent_id, [...(m.get(u.parent_id) ?? []), u]); return m; }, [data]);
  if (!data) return null;
  const unit = data.units.find((u) => u.id === sel) ?? data.units.find((u) => u.parent_id === null);
  const total = data.units.reduce((n, u) => n + u.headcount, 0);
  const blank = (parent: number | null) => setForm({ name: "", kind: "Unit", parent_id: parent, line: "first", description: "", headcount: 0, head_user_id: null });

  const row = (u: Unit, depth: number): ReactNode => (
    <li key={u.id}>
      <button type="button" onClick={() => setSel(u.id)} aria-current={unit?.id === u.id} className={cx("w-full text-left flex items-center gap-2 py-1.5 pr-2 rounded-md text-sm transition-colors", unit?.id === u.id ? "bg-brand/10" : "hover:bg-surface2")} style={{ paddingLeft: 8 + depth * 18, borderLeft: `3px solid ${LINE_TONE[u.line]}` }}>
        <span className="min-w-0 flex-1"><span className="block truncate font-medium">{u.name}</span><span className="block text-[11px] text-muted truncate">{u.kind}{u.head ? ` · ${u.head}` : ""}</span></span>
        {u.headcount > 0 && <span className="text-[11px] text-muted num shrink-0">{u.headcount}</span>}
      </button>
      {(children.get(u.id) ?? []).length > 0 && <ul>{(children.get(u.id) ?? []).map((c) => row(c, depth + 1))}</ul>}
    </li>
  );

  return (
    <div className="space-y-6">
      <Card>
        <CardHeader title="Security roles" icon={<UserCheck size={16} />} sub="The roles a security programme needs somebody to hold, from what people say about themselves under Profile. A gap is a risk with a name: it says what goes wrong when nobody holds the role."
          action={<Badge tone={data.governance.gaps.length ? "high" : "low"} dot>{data.governance.gaps.length ? `${data.governance.gaps.length} to fill` : "All roles held"}</Badge>} />
        {data.governance.gaps.length > 0 && (
          <ul className="divide-y divide-line border-t border-line">{data.governance.gaps.map((g) => (
            <li key={`${g.role}-${g.label}`} className="px-5 py-3 flex items-start gap-3 text-sm"><CircleAlert size={15} className={cx("mt-0.5 shrink-0", g.severity === "high" ? "text-high" : "text-med")} />
              <div className="min-w-0"><div className="font-medium">{g.label}: {g.have} of {g.need}</div><div className="text-xs text-muted leading-relaxed">{g.why}</div></div></li>
          ))}</ul>
        )}
        <div className="overflow-x-auto border-t border-line"><table className="w-full text-sm"><thead><tr className="text-xs text-muted text-left"><th className="font-medium px-5 py-2.5">Role</th><th className="font-medium px-3 py-2.5">Held by</th></tr></thead>
          <tbody className="divide-y divide-line">{data.governance.roles.map((r) => (
            <tr key={r.role}><td className="px-5 py-2.5 whitespace-nowrap">{r.label}<span className="text-xs text-muted"> · at least {r.need}</span></td>
              <td className="px-3 py-2.5">{r.holders.length ? r.holders.map((h) => <span key={h.id} className="inline-block mr-3">{h.name}{h.unit ? <span className="text-xs text-muted"> ({h.unit})</span> : null}</span>) : <span className="text-xs text-muted">nobody yet</span>}</td></tr>
          ))}</tbody></table></div>
      </Card>

      <div className="grid lg:grid-cols-[minmax(0,22rem)_minmax(0,1fr)] gap-6 items-start">
        <Card>
          <CardHeader title="Structure" icon={<Network size={16} />} sub={`A typical ${KIND_WORD[data.kind] ?? "organisation"}: ${total.toLocaleString()} people across ${data.units.length} units. The coloured edge shows the security line.`}
            action={admin && <Button size="sm" variant="ghost" onClick={() => setResetting(true)}>Reset</Button>} />
          <ul className="px-3 pb-3" aria-label="Organisation chart">{(children.get(null) ?? []).map((u) => row(u, 0))}</ul>
          <div className="px-5 pb-4 flex flex-wrap gap-x-4 gap-y-1 text-[11px] text-muted">{Object.entries(data.lines).filter(([k]) => k).map(([k, v]) => <span key={k} className="inline-flex items-center gap-1.5"><span className="inline-block w-1 h-3 rounded-sm" style={{ background: LINE_TONE[k] }} />{v}</span>)}</div>
        </Card>

        {unit && (
          <Card>
            <CardHeader title={unit.name} sub={`${unit.kind} · ${unit.line_label}${unit.headcount ? ` · ${unit.headcount} people` : ""}`}
              action={admin && <div className="flex gap-1.5"><Button size="sm" icon={<Plus size={13} />} onClick={() => blank(unit.id)}>Sub-unit</Button>
                <Button size="sm" icon={<Pencil size={13} />} onClick={() => setForm({ id: unit.id, name: unit.name, kind: unit.kind, parent_id: unit.parent_id, line: unit.line, description: unit.description, headcount: unit.headcount, head_user_id: unit.head_id })}>Edit</Button>
                {unit.parent_id !== null && <Button size="sm" variant="danger" icon={<Trash2 size={13} />} onClick={async () => { if (await ask(`Delete ${unit.name}? Its sub-units move up one level.`, { action: "Delete" })) remove.mutate(unit.id); }}>Delete</Button>}</div>} />
            <div className="px-5 pb-5 space-y-5">
              <p className="text-sm leading-relaxed">{unit.description}</p>
              <dl className="grid sm:grid-cols-2 gap-4 text-sm">
                <div><dt className="text-xs text-muted">Head</dt><dd className="mt-0.5">{unit.head || <span className="text-muted">Nobody assigned</span>}</dd></div>
                <div><dt className="text-xs text-muted">Reports to</dt><dd className="mt-0.5">{data.units.find((u) => u.id === unit.parent_id)?.name ?? "The organisation's top"}</dd></div>
              </dl>
              <div><div className="text-xs font-medium text-muted mb-1.5">People in this unit ({unit.members.length})</div>
                {unit.members.length === 0 ? <p className="text-sm text-muted">Nobody has chosen this unit yet. People pick theirs under Profile, Work; administrators can place them.</p> : <ul className="divide-y divide-line rounded-lg border border-line">{unit.members.map((m) => <li key={m.id} className="px-3 py-2 text-sm flex items-center gap-2"><span className="font-medium">{m.name}</span><span className="text-xs text-muted">{m.title}</span></li>)}</ul>}</div>
              <div><div className="text-xs font-medium text-muted mb-1.5">Systems this unit owns on the network map ({unit.nodes.length})</div>
                {unit.nodes.length === 0 ? <p className="text-sm text-muted">None on the map.{unit.systems.length ? ` The template expects: ${unit.systems.join(", ")}.` : ""}</p> : <div className="flex flex-wrap gap-1.5">{unit.nodes.map((n) => <span key={n.id} className="px-2 h-6 inline-flex items-center rounded border border-line bg-surface2 text-xs">{n.label} <span className="text-muted ml-1.5 capitalize">{n.kind}</span></span>)}</div>}</div>
            </div>
          </Card>
        )}
      </div>

      <Card>
        <CardHeader title="Who owns each system" sub="When something on the network map is attacked or fails, this is who to call. Defaults come from what kind of system it is: the data owner for a database, the unit that runs a firewall. Change any of them."
          action={admin && <Button size="sm" onClick={() => post<{ assigned: number }>("/api/structure/owners/auto").then((r) => { refresh(); toast(`${r.assigned} system${r.assigned === 1 ? "" : "s"} given an owner.`, "ok"); }).catch(fail)}>Fill in missing owners</Button>} />
        <div className="overflow-x-auto"><table className="w-full text-sm"><thead><tr className="text-xs text-muted text-left border-b border-line"><th className="font-medium px-5 py-2.5">System</th><th className="font-medium px-3 py-2.5">Kind</th><th className="font-medium px-3 py-2.5">Owner</th><th className="font-medium px-5 py-2.5">Head of that unit</th></tr></thead>
          <tbody className="divide-y divide-line">{data.nodes.filter((n) => n.kind !== "internet").map((n) => {
            const u = data.units.find((x) => x.id === n.unit_id);
            return (
              <tr key={n.id}><td className="px-5 py-2 font-medium">{n.label}</td><td className="px-3 py-2 text-muted capitalize">{n.kind}</td>
                <td className="px-3 py-2"><Select aria-label={`Owner of ${n.label}`} value={n.unit_id ?? ""} disabled={me.role === "viewer"} onChange={(e) => owner.mutate({ node_id: n.id, unit_id: e.target.value ? Number(e.target.value) : null })} className="w-64 max-w-full"><option value="">Nobody</option>{data.units.map((x) => <option key={x.id} value={x.id}>{x.name}</option>)}</Select></td>
                <td className="px-5 py-2 text-muted">{u?.head || "no head assigned"}</td></tr>
            );
          })}</tbody></table></div>
      </Card>

      <Modal open={!!form} onClose={() => setForm(null)} title={form?.id ? "Edit unit" : "Add a unit"} width={520}>
        {form && (
          <div className="space-y-4">
            <div><Label htmlFor="un-n">Name</Label><Input id="un-n" value={form.name} maxLength={80} onChange={(e) => setForm({ ...form, name: e.target.value })} /></div>
            <div className="grid grid-cols-2 gap-3">
              <div><Label htmlFor="un-k">Kind</Label><Input id="un-k" value={form.kind} maxLength={30} onChange={(e) => setForm({ ...form, kind: e.target.value })} placeholder="Department" /></div>
              <div><Label htmlFor="un-l">Security line</Label><Select id="un-l" value={form.line} onChange={(e) => setForm({ ...form, line: e.target.value })}>{Object.entries(data.lines).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</Select></div>
              <div><Label htmlFor="un-p">Reports to</Label><Select id="un-p" value={form.parent_id ?? ""} onChange={(e) => setForm({ ...form, parent_id: e.target.value ? Number(e.target.value) : null })}><option value="">The top</option>{data.units.filter((u) => u.id !== form.id).map((u) => <option key={u.id} value={u.id}>{u.name}</option>)}</Select></div>
              <div><Label htmlFor="un-c">People</Label><Input id="un-c" type="number" min={0} value={form.headcount} onChange={(e) => setForm({ ...form, headcount: Math.max(0, Number(e.target.value) || 0) })} /></div>
              <div className="col-span-2"><Label htmlFor="un-h">Head of unit</Label><Select id="un-h" value={form.head_user_id ?? ""} onChange={(e) => setForm({ ...form, head_user_id: e.target.value ? Number(e.target.value) : null })}><option value="">Nobody</option>{data.people.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}</Select></div>
            </div>
            <div><Label htmlFor="un-d">What it does</Label><Textarea id="un-d" rows={3} value={form.description} maxLength={400} onChange={(e) => setForm({ ...form, description: e.target.value })} /></div>
            <div className="flex justify-end gap-2"><Button onClick={() => setForm(null)}>Cancel</Button><Button variant="primary" loading={save.isPending} disabled={form.name.trim().length < 2} onClick={() => save.mutate()}>Save</Button></div>
          </div>
        )}
      </Modal>
      <Modal open={resetting} onClose={() => { setResetting(false); setPw(""); }} title="Reset the structure?" width={440}>
        <div className="space-y-4">
          <p className="text-sm text-muted leading-relaxed">This replaces the structure with the template for a {KIND_WORD[data.kind] ?? "organisation"}. Everyone&apos;s unit and every system&apos;s owner is cleared first and then filled in by kind. Your password confirms it.</p>
          <ConfirmField id="rs-p" label="Your password" value={pw} onChange={(v) => setPw(v)} />
          <div className="flex justify-end gap-2"><Button onClick={() => { setResetting(false); setPw(""); }}>Cancel</Button><Button variant="danger" loading={reset.isPending} disabled={!pw} onClick={() => reset.mutate()}>Reset</Button></div>
        </div>
      </Modal>
    </div>
  );
}
