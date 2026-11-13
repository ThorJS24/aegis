import { useMutation, useQueryClient } from "@tanstack/react-query";
import { ArrowDown, ArrowUp, RotateCcw } from "lucide-react";
import { useEffect, useState } from "react";
import { del, put } from "../lib/api";
import { useDashboard } from "../lib/queries";
import type { DashboardLayout, DashboardResp, Me, Role, WidgetId } from "../lib/types";
import { Badge, Button, Card, CardHeader, Drawer, Segmented, Skeleton, Toggle, useToast } from "./ui";

const ROLES: Role[] = ["viewer", "analyst", "admin"];

/** Reorder and show/hide the overview sections. Used for a person's own layout and, by administrators, for each role's default. */
function Editor({ widgets, value, onChange }: { widgets: DashboardResp["widgets"]; value: DashboardLayout; onChange: (v: DashboardLayout) => void }) {
  const byId = Object.fromEntries(widgets.map((w) => [w.id, w])) as Record<WidgetId, DashboardResp["widgets"][number]>;
  const move = (i: number, d: -1 | 1) => { const o = [...value.order]; [o[i], o[i + d]] = [o[i + d], o[i]]; onChange({ ...value, order: o }); };
  const toggle = (id: WidgetId, show: boolean) => onChange({ ...value, hidden: show ? value.hidden.filter((h) => h !== id) : [...value.hidden, id] });
  return (
    <ol className="space-y-2" aria-label="Overview sections">
      {value.order.map((id, i) => {
        const w = byId[id], shown = !value.hidden.includes(id);
        return (
          <li key={id} className="flex items-center gap-3 rounded-xl border border-line p-3">
            <div className="flex flex-col">
              <button type="button" onClick={() => move(i, -1)} disabled={i === 0} aria-label={`Move ${w.title} up`} className="size-6 grid place-items-center rounded text-muted hover:text-ink disabled:opacity-30"><ArrowUp size={14} /></button>
              <button type="button" onClick={() => move(i, 1)} disabled={i === value.order.length - 1} aria-label={`Move ${w.title} down`} className="size-6 grid place-items-center rounded text-muted hover:text-ink disabled:opacity-30"><ArrowDown size={14} /></button>
            </div>
            <div className="min-w-0 flex-1"><div className={shown ? "text-sm font-medium" : "text-sm font-medium text-muted"}>{w.title}</div><div className="text-xs text-muted">{w.desc}</div></div>
            <Toggle checked={shown} onChange={(v) => toggle(id, v)} label={`Show ${w.title}`} />
          </li>
        );
      })}
    </ol>
  );
}

/** A drawer on the overview page for the signed-in person's own layout. */
export function CustomiseOverview({ open, onClose }: { open: boolean; onClose: () => void }) {
  const qc = useQueryClient();
  const toast = useToast();
  const { data } = useDashboard();
  const [draft, setDraft] = useState<DashboardLayout | null>(null);
  useEffect(() => { if (open && data) setDraft(data.layout); }, [open, data]);
  const done = (r: DashboardResp, msg: string) => { qc.setQueryData(["dashboard"], r); toast(msg, "ok"); onClose(); };
  const save = useMutation({ mutationFn: () => put<DashboardResp>("/api/dashboard", draft), onSuccess: (r) => done(r, "Overview saved"), onError: (e) => toast((e as Error).message, "error") });
  const reset = useMutation({ mutationFn: () => del<DashboardResp>("/api/dashboard"), onSuccess: (r) => done(r, "Back to the default layout"), onError: (e) => toast((e as Error).message, "error") });
  const from = data?.source === "you" ? "your own layout" : data?.source === "role" ? "the default your administrator set for your role" : "the standard layout for your role";
  return (
    <Drawer open={open} onClose={onClose} title="Customise overview" sub={`Showing ${from}.`} width={480}>
      {!draft || !data ? <Skeleton className="h-64" /> : (
        <div className="space-y-5">
          <Editor widgets={data.widgets} value={draft} onChange={setDraft} />
          <div className="flex justify-between gap-2 pt-1">
            <Button variant="ghost" icon={<RotateCcw size={14} />} loading={reset.isPending} onClick={() => reset.mutate()} disabled={data.source !== "you"}>Use the default</Button>
            <div className="flex gap-2"><Button variant="ghost" onClick={onClose}>Cancel</Button><Button variant="primary" loading={save.isPending} onClick={() => save.mutate()}>Save</Button></div>
          </div>
        </div>
      )}
    </Drawer>
  );
}

/** Administrators: the default overview for each role. People can still make their own. */
export function RoleDashboards({ me }: { me: Me }) {
  const qc = useQueryClient();
  const toast = useToast();
  const { data } = useDashboard();
  const [role, setRole] = useState<Role>("viewer");
  const [draft, setDraft] = useState<DashboardLayout | null>(null);
  useEffect(() => { if (data?.role_layouts) setDraft(data.role_layouts[role]); }, [data, role]);
  const done = (r: DashboardResp, msg: string) => { qc.setQueryData(["dashboard"], r); qc.invalidateQueries({ queryKey: ["dashboard"] }); toast(msg, "ok"); };
  const save = useMutation({ mutationFn: () => put<DashboardResp>(`/api/dashboard/role/${role}`, draft), onSuccess: (r) => done(r, `Default overview for ${role}s saved`), onError: (e) => toast((e as Error).message, "error") });
  const reset = useMutation({ mutationFn: () => del<DashboardResp>(`/api/dashboard/role/${role}`), onSuccess: (r) => done(r, "Back to the standard layout"), onError: (e) => toast((e as Error).message, "error") });
  if (me.role !== "admin") return null;
  return (
    <Card>
      <CardHeader title="Dashboard layout" sub="Choose what each role sees first on the Overview page. A person who customises their own page keeps their choice." />
      <div className="px-5 pb-5 space-y-4">
        <Segmented value={role} onChange={setRole} options={ROLES.map((r) => ({ value: r, label: r.charAt(0).toUpperCase() + r.slice(1) }))} />
        {!draft ? <Skeleton className="h-48" /> : <Editor widgets={data!.widgets} value={draft} onChange={setDraft} />}
        <div className="flex items-center justify-between gap-2">
          <Badge>{data?.role_layouts && JSON.stringify(data.role_layouts[role]) === JSON.stringify(draft) ? "Saved" : "Unsaved changes"}</Badge>
          <div className="flex gap-2"><Button variant="ghost" icon={<RotateCcw size={14} />} loading={reset.isPending} onClick={() => reset.mutate()}>Standard layout</Button><Button variant="primary" loading={save.isPending} onClick={() => save.mutate()}>Save for {role}s</Button></div>
        </div>
      </div>
    </Card>
  );
}
