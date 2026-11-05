// biome-ignore-all lint/suspicious/noArrayIndexKey: these lists are built in place and never reordered or filtered while shown, and their items have no identity of their own, so the position is the key
// biome-ignore-all lint/suspicious/noExplicitAny: register records are described by a schema the server sends at run time, so their field values cannot be typed ahead of time
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { type ColumnDef } from "@tanstack/react-table";
import { BadgeCheck, CalendarCheck, ClipboardCheck, History, IndianRupee, Link2, Plus, ShieldX, Swords, Trash2, TriangleAlert } from "lucide-react";
import { useMemo, useState } from "react";
import { NavLink, useNavigate, useParams } from "react-router";
import { DataTable } from "../components/DataTable";
import { Badge, Button, Card, cx, Input, Label, Modal, PageHeader, Select, Skeleton, Textarea, Toggle, useToast } from "../components/ui";
import { del, get, post, put } from "../lib/api";
import { ago } from "../lib/format";
import type { Me } from "../lib/types";

interface Field { key: string; label: string; type: "text" | "long" | "int" | "real" | "bool" | "date" | "datetime" | "select" | "lookup"; options?: (string | [string, string])[]; lookup?: string; required?: boolean; default?: unknown; min?: number; max?: number; int?: boolean }
interface Spec { name: string; title: string; sub: string; icon: string; columns: string[]; fields: Field[] }
interface Entry extends Record<string, any> { id: number; calc: { state: "ok" | "gap"; flags?: string[]; [k: string]: any } }
type Lookups = Record<string, { value: string; label: string }[]>;
interface Catalogue { registers: (Spec & { count: number; gaps: number })[]; lookups: Lookups }
interface Detail extends Spec { rows: Entry[]; summary: Record<string, number>; lookups: Lookups }

const ICONS: Record<string, typeof BadgeCheck> = { BadgeCheck, ShieldX, ClipboardCheck, CalendarCheck, Swords, IndianRupee, Link2 };
const inr = (n: number) => `Rs ${Math.round(n).toLocaleString("en-IN")}`;
const pad = (n: number) => String(n).padStart(2, "0");
const toInput = (t: number | null | undefined, kind: "date" | "datetime") => {
  if (!t) return "";
  const d = new Date(t * 1000);
  const day = `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
  return kind === "date" ? day : `${day}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
};
const fromInput = (s: string) => (s ? new Date(s).getTime() / 1000 : null);
const fmtCell = (f: Field, v: any, look: Lookups) => {
  if (v === null || v === undefined || v === "") return <span className="text-muted">–</span>;
  if (f.type === "date") return <span className="num">{toInput(v, "date")}</span>;
  if (f.type === "datetime") return <span className="num">{toInput(v, "datetime").replace("T", " ")}</span>;
  if (f.type === "bool") return v ? "Yes" : "No";
  if (f.type === "lookup") return look[f.lookup!]?.find((o) => o.value === v)?.label.slice(0, 60) ?? v;
  if (f.key === "status" || f.key === "severity") return <Badge tone={["closed", "done", "mitigated", "granted"].includes(v) ? "low" : ["major", "withdrawn", "open"].includes(v) ? "med" : "neutral"} className="capitalize">{v}</Badge>;
  if (f.key === "frequency" || f.key === "vulnerability") return <span className="num">{v}{f.key === "vulnerability" ? "%" : ""}</span>;
  return <span className="line-clamp-2">{String(v)}</span>;
};

export default function Registers({ me }: { me: Me }) {
  const { name } = useParams();
  const nav = useNavigate();
  const { data: cat } = useQuery({ queryKey: ["registers"], queryFn: () => get<Catalogue>("/api/registers") });
  const current = name ?? cat?.registers[0]?.name;
  if (!cat) return <div className="space-y-4"><Skeleton className="h-10 w-72" /><Skeleton className="h-72" /></div>;
  if (!name && current) { setTimeout(() => nav(`/registers/${current}`, { replace: true }), 0); }
  return (
    <div className="space-y-5">
      <nav className="flex flex-wrap gap-1.5 no-print" aria-label="Registers">
        {cat.registers.map((r) => {
          const Icon = ICONS[r.icon] ?? BadgeCheck;
          return (
            <NavLink key={r.name} to={`/registers/${r.name}`} className={({ isActive }) => cx("h-8 px-3 rounded-full text-xs font-medium border inline-flex items-center gap-1.5 transition-colors", isActive ? "bg-brand/12 text-ink border-brand/40" : "text-muted border-line hover:text-ink hover:bg-surface2")}>
              <Icon size={13} />{r.title.replace(/ \(.*\)/, "")}<span className="num text-muted">{r.count}</span>{r.gaps > 0 && <span className="size-4 grid place-items-center rounded-full bg-high/20 text-high text-[10px] font-semibold" title={`${r.gaps} need attention`}>{r.gaps}</span>}
            </NavLink>
          );
        })}
      </nav>
      {current && <Register key={current} name={current} me={me} />}
    </div>
  );
}

function Register({ name, me }: { name: string; me: Me }) {
  const qc = useQueryClient();
  const toast = useToast();
  const { data, isLoading } = useQuery({ queryKey: ["register", name], queryFn: () => get<Detail>(`/api/registers/${name}`) });
  const [edit, setEdit] = useState<{ id?: number; v: Record<string, any> } | null>(null);
  const [hist, setHist] = useState<number | null>(null);
  const canAct = me.role !== "viewer";
  const refresh = () => { qc.invalidateQueries({ queryKey: ["register", name] }); qc.invalidateQueries({ queryKey: ["registers"] }); };
  const err = (e: unknown) => toast((e as Error).message, "error");
  const save = useMutation({ mutationFn: (x: NonNullable<typeof edit>) => (x.id ? put(`/api/registers/${name}/${x.id}`, x.v) : post(`/api/registers/${name}`, x.v)), onSuccess: () => { refresh(); setEdit(null); toast("Saved", "ok"); }, onError: err });
  const remove = useMutation({ mutationFn: (id: number) => del(`/api/registers/${name}/${id}`), onSuccess: () => { refresh(); setEdit(null); }, onError: err });

  const cols = useMemo<ColumnDef<Entry>[]>(() => {
    if (!data) return [];
    const base: ColumnDef<Entry>[] = data.columns.map((k) => {
      const f = data.fields.find((x) => x.key === k)!;
      return { accessorKey: k, header: f.label, cell: (c) => fmtCell(f, c.getValue(), data.lookups) };
    });
    base.push({ id: "issues", header: "Check", accessorFn: (r) => r.calc.state, cell: (c) => {
      const r = c.row.original;
      const extra = name === "fair" ? <span className="num">{inr(r.calc.annual_loss_expectancy)}/yr</span> : name === "threats" ? <Badge tone={r.calc.band === "critical" ? "crit" : r.calc.band === "high" ? "high" : r.calc.band === "medium" ? "med" : "low"} className="capitalize">{r.calc.band} {r.calc.score}</Badge> : null;
      return <div className="space-y-1">{extra}{r.calc.state === "gap" ? <div className="text-xs text-high inline-flex items-start gap-1"><TriangleAlert size={12} className="mt-0.5 shrink-0" /><span>{r.calc.flags?.[0] ?? (r.calc.overdue ? "Overdue" : "Needs attention")}</span></div> : !extra && <span className="text-xs text-muted">OK</span>}</div>;
    } });
    return base;
  }, [data, name]);

  if (isLoading || !data) return <Skeleton className="h-96" />;
  const blank = () => Object.fromEntries(data.fields.map((f) => [f.key, f.default ?? (f.type === "bool" ? false : f.type === "int" || f.type === "real" ? 0 : "")]));
  const open = (r?: Entry) => setEdit({ id: r?.id, v: r ? Object.fromEntries(data.fields.map((f) => [f.key, r[f.key]])) : blank() });

  return (
    <div className="space-y-4">
      <PageHeader title={data.title} sub={data.sub} actions={canAct && <Button variant="primary" icon={<Plus size={14} />} onClick={() => open()}>Add record</Button>} />
      {name === "fair" && (
        <Card className="p-5 flex flex-wrap gap-8"><div><div className="text-xs text-muted">Total expected loss per year</div><div className="text-3xl font-semibold num mt-1">{inr(data.summary.total_ale ?? 0)}</div></div>
          <p className="text-sm text-muted max-w-xl self-center">This is a model, not a forecast. Frequency, success rate and loss ranges are estimates; write down where each came from and revisit them after every incident.</p></Card>
      )}
      <Card>
        <DataTable columns={cols} data={data.rows} onRowClick={open} searchPlaceholder={`Search ${data.title.toLowerCase()}`} exportName={name} bulk={me.role === "admin" ? [{ label: "Delete selected", danger: true, run: (rs) => { if (confirm(`Delete ${rs.length} record(s)? Their history is kept.`)) Promise.all(rs.map((r) => del(`/api/registers/${name}/${r.id}`))).then(refresh).catch(err); } }] : undefined} empty={{ title: "No records yet", hint: "Add the first one with the button above." }} />
      </Card>
      <Modal open={!!edit} onClose={() => setEdit(null)} title={edit?.id ? `Edit ${data.title.toLowerCase()} record` : `Add to ${data.title.toLowerCase()}`} width={660}>
        {edit && (
          <form onSubmit={(e) => { e.preventDefault(); save.mutate({ ...edit, v: normalise(data.fields, edit.v) }); }} className="space-y-4">
            <div className="grid sm:grid-cols-2 gap-4">
              {data.fields.map((f) => {
                const v = edit.v[f.key];
                const set = (x: any) => setEdit({ ...edit, v: { ...edit.v, [f.key]: x } });
                const id = `rf-${f.key}`;
                const wide = f.type === "long" || f.key === "title" || f.key === "finding" || f.key === "scenario";
                return (
                  <div key={f.key} className={wide ? "sm:col-span-2" : ""}>
                    {f.type === "bool" ? (
                      <label className="flex items-center gap-3 text-sm pt-6"><Toggle checked={!!v} onChange={set} label={f.label} />{f.label}</label>
                    ) : (
                      <>
                        <Label htmlFor={id}>{f.label}{f.required ? " *" : ""}</Label>
                        {f.type === "long" ? <Textarea id={id} value={v ?? ""} onChange={(e) => set(e.target.value)} maxLength={f.max ?? 800} />
                          : f.type === "select" ? <Select id={id} value={String(v ?? "")} onChange={(e) => set(e.target.value)}>{f.options!.map((o) => (Array.isArray(o) ? <option key={o[0]} value={o[0]}>{o[1]}</option> : <option key={o}>{o}</option>))}</Select>
                          : f.type === "lookup" ? <Select id={id} value={v ?? ""} onChange={(e) => set(e.target.value)} required={f.required}><option value="">{f.required ? "Choose…" : "None"}</option>{data.lookups[f.lookup!]?.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}</Select>
                          : f.type === "date" || f.type === "datetime" ? <Input id={id} type={f.type === "date" ? "date" : "datetime-local"} value={typeof v === "string" ? v : toInput(v, f.type)} onChange={(e) => set(e.target.value)} required={f.required} />
                          : f.type === "int" || f.type === "real" ? <Input id={id} type="number" step={f.type === "int" ? 1 : "any"} min={f.min} max={f.max} value={v ?? 0} onChange={(e) => set(e.target.value)} required={f.required} />
                          : <Input id={id} value={v ?? ""} onChange={(e) => set(e.target.value)} maxLength={f.max ?? 200} required={f.required} />}
                      </>
                    )}
                  </div>
                );
              })}
            </div>
            <div className="flex flex-wrap justify-between gap-2 pt-1">
              <div className="flex gap-2">
                {edit.id && me.role === "admin" && <Button type="button" variant="danger" icon={<Trash2 size={14} />} onClick={() => confirm("Delete this record? Its history is kept.") && remove.mutate(edit.id!)}>Delete</Button>}
                {edit.id && <Button type="button" variant="ghost" icon={<History size={14} />} onClick={() => setHist(edit.id!)}>History</Button>}
              </div>
              <div className="flex gap-2"><Button type="button" variant="ghost" onClick={() => setEdit(null)}>Cancel</Button>{canAct && <Button type="submit" variant="primary" loading={save.isPending}>Save</Button>}</div>
            </div>
          </form>
        )}
      </Modal>
      <HistoryModal table={`reg_${name}`} id={hist} onClose={() => setHist(null)} />
    </div>
  );
}

/** Dates arrive from inputs as strings; the server wants epoch seconds. */
function normalise(fields: Field[], v: Record<string, any>) {
  const out: Record<string, any> = { ...v };
  for (const f of fields) if ((f.type === "date" || f.type === "datetime") && typeof out[f.key] === "string") out[f.key] = fromInput(out[f.key]);
  return out;
}

function HistoryModal({ table, id, onClose }: { table: string; id: number | null; onClose: () => void }) {
  const { data } = useQuery({ queryKey: ["history", table, id], queryFn: () => get<{ ts: number; actor: string; action: string; before: string; after: string }[]>(`/api/history?tbl=${table}&rid=${id}`), enabled: id !== null });
  return (
    <Modal open={id !== null} onClose={onClose} title="Change history" width={620}>
      {!data ? <Skeleton className="h-24" /> : data.length === 0 ? <p className="text-sm text-muted">No changes recorded.</p> : (
        <ul className="space-y-3 max-h-96 overflow-y-auto">
          {data.map((h, i) => (
            <li key={i} className="text-sm"><div className="flex gap-2 items-center"><Badge className="capitalize">{h.action}</Badge><span className="text-muted">{h.actor} · {ago(h.ts)}</span></div>
              {h.after && <pre className="mt-1.5 text-xs bg-surface2 border border-line rounded-lg p-2 whitespace-pre-wrap break-words font-mono">{Object.entries(JSON.parse(h.after)).map(([k, v]) => `${k}: ${v}`).join("\n")}</pre>}</li>
          ))}
        </ul>
      )}
    </Modal>
  );
}
