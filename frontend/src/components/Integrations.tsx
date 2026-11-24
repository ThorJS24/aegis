import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { CheckCircle2, ChevronDown, ExternalLink, KeyRound, Plug, Trash2 } from "lucide-react";
import { useState } from "react";
import { del, get, post, put } from "../lib/api";
import { dateTime } from "../lib/format";
import type { Service } from "../lib/types";
import { Badge, Bar, Button, Card, cx, Input, Label, Modal, Skeleton, useToast } from "./ui";

const HEALTH: Record<Service["health"], { label: string; tone: "low" | "crit" | "neutral" | "med" }> = {
  working: { label: "Working", tone: "low" }, failing: { label: "Failing", tone: "crit" }, untested: { label: "Not tested yet", tone: "med" }, not_set: { label: "No key", tone: "neutral" },
};

const ago = (ts: number) => { const m = Math.max(0, Math.round((Date.now() / 1000 - ts) / 60)); return m < 1 ? "just now" : m < 60 ? `${m} min ago` : m < 2880 ? `${Math.round(m / 60)} h ago` : dateTime(ts); };

/** The one line you see while the service is folded: what is left of its allowance, or what is wrong. */
function glance(s: Service): string {
  if (!s.configured) return "Add a free key to turn it on";
  if (s.health === "failing") return s.last?.detail?.split(". ")[0] || "The last call failed";
  const u = s.usage;
  if (s.provider_quota) return `${s.provider_quota.left} of ${s.provider_quota.limit} left ${s.provider_quota.period}`;
  if (u.day_limit) return `${u.day_left} of ${u.day_limit} left today`;
  return u.day_used ? `${u.day_used} call${u.day_used === 1 ? "" : "s"} in 24 h` : "No calls yet";
}

function ServiceCard({ s, open, toggle }: { s: Service; open: boolean; toggle: () => void }) {
  const qc = useQueryClient();
  const toast = useToast();
  const [key, setKey] = useState("");
  const [gone, setGone] = useState(false);
  const apply = (d: { services: Service[] }) => qc.setQueryData(["integrations"], d);
  const err = (e: unknown) => toast((e as Error).message, "error");
  const save = useMutation({ mutationFn: () => put<{ services: Service[] }>(`/api/integrations/${s.id}`, { api_key: key.trim() }), onSuccess: (d) => { apply(d); setKey(""); toast(`${s.name} key saved. Press Test connection to check it.`, "ok"); }, onError: err });
  const remove = useMutation({ mutationFn: () => del<{ services: Service[] }>(`/api/integrations/${s.id}`), onSuccess: (d) => { apply(d); setGone(false); toast(`${s.name} key removed`, "ok"); }, onError: (e) => { setGone(false); err(e); } });
  const test = useMutation({
    mutationFn: () => post<{ ok: boolean; detail: string }>(`/api/integrations/${s.id}/test`),
    onSuccess: (r) => { qc.invalidateQueries({ queryKey: ["integrations"] }); toast(r.detail, r.ok ? "ok" : "error"); }, onError: (e) => { qc.invalidateQueries({ queryKey: ["integrations"] }); err(e); },
  });
  const h = HEALTH[s.health];
  const u = s.usage;
  const body = `svc-${s.id}`;
  return (
    <Card>
      <button type="button" onClick={toggle} aria-expanded={open} aria-controls={body} className="w-full flex items-center gap-3 px-5 py-4 text-left rounded-xl hover:bg-surface2/60 transition-colors">
        <Plug size={16} className="text-muted shrink-0" aria-hidden />
        <span className="min-w-0 flex-1">
          <span className="flex flex-wrap items-center gap-2"><span className="font-semibold">{s.name}</span><Badge tone={h.tone} dot>{h.label}</Badge></span>
          <span className="block text-sm text-muted truncate">{glance(s)}</span>
        </span>
        <ChevronDown size={18} className={cx("text-muted shrink-0 transition-transform", open && "rotate-180")} aria-hidden />
      </button>
      {open && (
        <div id={body} className="expand-in px-5 pb-5 pt-1 space-y-5 border-t border-line">
          <p className="text-sm pt-4">{s.summary}</p>
          <div className="grid md:grid-cols-3 gap-x-6 gap-y-4 text-sm">
            <div><div className="text-xs text-muted mb-1">What it gives Aegis</div><ul className="space-y-1 list-disc pl-4">{s.provides.map((p) => <li key={p}>{p}</li>)}</ul></div>
            <div><div className="text-xs text-muted mb-1">Where it is used</div><ul className="space-y-1 list-disc pl-4">{s.used_in.map((p) => <li key={p}>{p}</li>)}</ul></div>
            <div><div className="text-xs text-muted mb-1">Free limits</div><p>{s.limits}</p></div>
          </div>

          {s.configured && (
            <div className="rounded-xl border border-line p-4 space-y-3">
              <div className="grid sm:grid-cols-2 gap-x-6 gap-y-3 text-sm">
                <div>
                  <div className="text-xs text-muted">Calls Aegis made, last 24 hours</div>
                  <div className="font-mono text-lg font-semibold num">{u.day_used}{u.day_limit ? <span className="text-muted text-sm font-normal"> of {u.day_limit}</span> : null}</div>
                  {u.day_limit ? <><Bar value={(100 * u.day_used) / u.day_limit} className="mt-1" /><div className="text-xs text-muted mt-1 num">{u.day_left} left today</div></> : <div className="text-xs text-muted mt-1">This service publishes no daily cap.</div>}
                </div>
                <div>
                  <div className="text-xs text-muted">This minute</div>
                  <div className="font-mono text-lg font-semibold num">{u.minute_used}<span className="text-muted text-sm font-normal"> of {u.minute_limit}</span></div>
                  <div className="text-xs text-muted mt-1">Aegis stays under the service's limit and refuses a call before it would go over. Cached answers cost nothing.</div>
                </div>
              </div>
              {(s.provider_quota || s.facts.length > 0) && (
                <div className="text-sm space-y-1">
                  <div className="text-xs text-muted">What the service itself reported{s.reported_at ? ` (${ago(s.reported_at)})` : ""}</div>
                  {s.provider_quota && <div><span className="font-medium num">{s.provider_quota.left} of {s.provider_quota.limit}</span> left {s.provider_quota.period}</div>}
                  {s.facts.map((f) => <div key={f}>{f}</div>)}
                </div>
              )}
              <p className="text-sm text-muted" aria-live="polite">
                {s.last ? <>Last call: <span className={s.last.ok ? "text-low font-medium" : "text-crit font-medium"}>{s.last.ok ? "answered" : "failed"}</span>, {s.last.kind === "test" ? "a connection test" : "a lookup"} {ago(s.last.ts)}, {(s.last.ms / 1000).toFixed(1)} s. {s.last.detail}</> : "No call has been made with this key yet. Press Test connection."}
              </p>
            </div>
          )}

          <form className="grid sm:grid-cols-[1fr_auto] gap-3 items-end" onSubmit={(e) => { e.preventDefault(); if (key.trim()) save.mutate(); }}>
            <div>
              <Label htmlFor={`k-${s.id}`}>{s.configured ? `Replace the ${s.name} key` : `Add the ${s.name} key`}</Label>
              <Input id={`k-${s.id}`} type="password" autoComplete="off" spellCheck={false} value={key} onChange={(e) => setKey(e.target.value)} placeholder={s.key_hint ? `In use, ends ${s.key_hint}` : "Paste the key here"} />
            </div>
            <Button type="submit" variant="primary" icon={<KeyRound size={14} />} loading={save.isPending} disabled={!key.trim()}>{s.configured ? "Replace key" : "Save key"}</Button>
          </form>
          <div className="flex flex-wrap items-center gap-2">
            <Button icon={<CheckCircle2 size={14} />} loading={test.isPending} disabled={!s.configured} onClick={() => test.mutate()}>Test connection</Button>
            {s.source === "stored" && <Button variant="ghost" icon={<Trash2 size={14} />} onClick={() => setGone(true)}>Remove saved key</Button>}
            <a href={s.get_key_url} target="_blank" rel="noreferrer" className="ml-auto inline-flex items-center gap-1.5 text-sm text-brand hover:underline">{s.configured ? "Manage the key" : "Get a free key"} <ExternalLink size={13} aria-hidden /></a>
          </div>
          {s.source === "environment" && <p className="text-xs text-muted">This key comes from <code className="font-mono">{s.env}</code> in api-keys.env or the environment. To change it there, edit the file and restart Aegis, or save a key here, which takes priority.</p>}
          {s.also_in_environment && <p className="text-xs text-muted">A key is also set in api-keys.env. If you remove the saved one, that one is used.</p>}
        </div>
      )}
      <Modal open={gone} onClose={() => setGone(false)} title={`Remove the ${s.name} key?`}>
        <p className="text-sm text-muted leading-relaxed">The saved key is deleted. {s.also_in_environment ? "Aegis falls back to the one in api-keys.env." : `Aegis stops using ${s.name} until you add a key again.`} The removal is written to the audit trail.</p>
        <div className="flex justify-end gap-2 mt-4"><Button variant="ghost" onClick={() => setGone(false)}>Cancel</Button><Button variant="danger" loading={remove.isPending} onClick={() => remove.mutate()}>Remove key</Button></div>
      </Modal>
    </Card>
  );
}

/** Admin: the free outside services Aegis can use, each folded to one line (name, health, what is left of its allowance) and opened for the detail. */
export function Integrations() {
  const q = useQuery({ queryKey: ["integrations"], queryFn: () => get<{ services: Service[] }>("/api/integrations"), refetchInterval: 30_000 });
  const [open, setOpen] = useState<Set<string>>(new Set());
  if (!q.data) return <Skeleton className="h-96" />;
  const all = q.data.services;
  const set = all.filter((s) => s.configured).length;
  const flip = (id: string) => setOpen((o) => { const n = new Set(o); if (n.has(id)) n.delete(id); else n.add(id); return n; });
  const everyOpen = open.size === all.length;
  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <p className="text-sm text-muted max-w-3xl">Free outside services that make Aegis's answers better. Each key is optional. Keys saved here are stored sealed and are never shown again, only their last four characters. Only a hash, an IP address or a CVE id is ever sent out, never a file or your data. {set} of {all.length} have a key.</p>
        <Button size="sm" variant="ghost" onClick={() => setOpen(everyOpen ? new Set() : new Set(all.map((s) => s.id)))}>{everyOpen ? "Collapse all" : "Expand all"}</Button>
      </div>
      {all.map((s) => <ServiceCard key={s.id} s={s} open={open.has(s.id)} toggle={() => flip(s.id)} />)}
    </div>
  );
}
