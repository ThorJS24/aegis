import { ask } from "./AskConfirm";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Copy, KeyRound, Plus, Send, Trash2, Webhook } from "lucide-react";
import { useState } from "react";
import { Badge, Button, Card, CardHeader, Empty, Input, Label, Modal, Select, Skeleton, useToast } from "./ui";
import { del, get, post } from "../lib/api";
import { ago } from "../lib/format";
import type { Me } from "../lib/types";

interface Tok { id: number; name: string; prefix: string; role: string; expires: number; last_used: number | null; created: number; ip_allow?: string }
interface Ep { method: string; path: string; summary: string; tag: string; auth: string }
interface Hook { id: number; url: string; events: string[]; enabled: number; created: number; last: { ts: number; ok: number; detail: string } | null }
interface Hooks { hooks: Hook[]; events: string[]; log: { id: number; hook_id: number; ts: number; event: string; ok: number; detail: string }[]; verify: string }

/** Your own API tokens, and the API reference. Outbound webhooks are an integration, not a personal setting: see Settings, Integrations, Notifications. */
export function ApiAccess({ me }: { me: Me }) {
  return (
    <div className="space-y-4">
      <Tokens me={me} />
      <Reference />
    </div>
  );
}

function CopyBox({ text }: { text: string }) {
  const toast = useToast();
  return (
    <div className="flex items-center gap-2 rounded-lg border border-line bg-surface2 px-3 py-2">
      <code className="font-mono text-xs break-all flex-1">{text}</code>
      <button type="button" aria-label="Copy" className="size-7 grid place-items-center rounded text-muted hover:text-ink" onClick={() => { navigator.clipboard?.writeText(text); toast("Copied", "ok"); }}><Copy size={14} /></button>
    </div>
  );
}

function Tokens({ me }: { me: Me }) {
  const qc = useQueryClient();
  const toast = useToast();
  const { data } = useQuery({ queryKey: ["tokens"], queryFn: () => get<Tok[]>("/api/tokens") });
  const [open, setOpen] = useState(false);
  const [f, setF] = useState({ name: "", role: "viewer", days: 90, ip_allow: "" });
  const [made, setMade] = useState<string | null>(null);
  const err = (e: unknown) => toast((e as Error).message, "error");
  const create = useMutation({ mutationFn: () => post<{ token: string }>("/api/tokens", f), onSuccess: (r) => { setMade(r.token); setOpen(false); setF({ name: "", role: "viewer", days: 90, ip_allow: "" }); qc.invalidateQueries({ queryKey: ["tokens"] }); }, onError: err });
  const rotate = useMutation({ mutationFn: (id: number) => post<{ token: string }>(`/api/tokens/${id}/rotate`), onSuccess: (r) => { setMade(r.token); qc.invalidateQueries({ queryKey: ["tokens"] }); }, onError: err });
  const revoke = useMutation({ mutationFn: (id: number) => del(`/api/tokens/${id}`), onSuccess: () => qc.invalidateQueries({ queryKey: ["tokens"] }), onError: err });
  return (
    <Card>
      <CardHeader title="API tokens" sub="Let a script or another system read Aegis (or, with an analyst token, write to it). Tokens act as you, are capped below administrator, expire, and can be revoked at any time."
        action={<Button variant="primary" size="sm" icon={<Plus size={14} />} onClick={() => setOpen(true)}>New token</Button>} />
      {!data ? <div className="p-5 pt-0"><Skeleton className="h-16" /></div> : data.length === 0 ? <Empty icon={<KeyRound size={20} />} title="No tokens yet" hint="Create one for a dashboard or a nightly script. Use the Prometheus endpoint /api/prom with a viewer token to chart Aegis in Grafana." /> : (
        <ul className="divide-y divide-line border-t border-line">
          {data.map((t) => (
            <li key={t.id} className="px-5 py-3 flex flex-wrap items-center gap-3">
              <div className="flex-1 min-w-48"><div className="text-sm font-medium">{t.name}</div><div className="text-xs text-muted num">{t.prefix}… · {t.ip_allow ? `only from ${t.ip_allow} · ` : ""}expires {new Date(t.expires * 1000).toLocaleDateString()} · {t.last_used ? `used ${ago(t.last_used)}` : "never used"}</div></div>
              <Button size="sm" variant="ghost" loading={rotate.isPending && rotate.variables === t.id} onClick={async () => { if (await ask(`Make a new secret for ${t.name}? The old one stops working now, so update whatever uses it.`, { action: "Rotate" })) rotate.mutate(t.id); }}>Rotate</Button>
              <Badge tone={t.role === "analyst" ? "med" : "neutral"} className="capitalize">{t.role}{t.role === "analyst" ? " (can write)" : " (read-only)"}</Badge>
              <button type="button" aria-label={`Revoke ${t.name}`} onClick={async () => { if (await ask(`Revoke ${t.name}? Anything using it stops working.`, { action: "Revoke" })) revoke.mutate(t.id); }} className="size-8 grid place-items-center rounded-lg text-muted hover:text-crit hover:bg-crit/10"><Trash2 size={15} /></button>
            </li>
          ))}
        </ul>
      )}
      <Modal open={open} onClose={() => setOpen(false)} title="New API token" width={460}>
        <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); create.mutate(); }}>
          <div><Label htmlFor="tn">Name</Label><Input id="tn" value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} placeholder="Grafana scraper" maxLength={60} required autoFocus /></div>
          <div className="grid grid-cols-2 gap-4">
            <div><Label htmlFor="tr">Access</Label><Select id="tr" value={f.role} onChange={(e) => setF({ ...f, role: e.target.value })}><option value="viewer">Read-only</option>{me.role !== "viewer" && <option value="analyst">Can write (analyst)</option>}</Select></div>
            <div><Label htmlFor="td">Lasts (days)</Label><Input id="td" type="number" min={1} max={365} value={f.days} onChange={(e) => setF({ ...f, days: Number(e.target.value) })} /></div>
          </div>
          <div><Label htmlFor="ti" hint="optional, but safer">Only allow it from these addresses</Label><Input id="ti" value={f.ip_allow} onChange={(e) => setF({ ...f, ip_allow: e.target.value })} placeholder="203.0.113.7, 10.0.0.0/24" autoComplete="off" /><p className="text-xs text-muted mt-1">A key that only works from the machine that uses it is useless to anyone who steals it.</p></div>
          <div className="flex justify-end gap-2"><Button type="button" variant="ghost" onClick={() => setOpen(false)}>Cancel</Button><Button type="submit" variant="primary" loading={create.isPending}>Create</Button></div>
        </form>
      </Modal>
      <Modal open={!!made} onClose={() => setMade(null)} title="Copy your token now" width={560}>
        <div className="space-y-3"><p className="text-sm text-muted">This is the only time it is shown. Aegis keeps just a fingerprint of it.</p>{made && <CopyBox text={made} />}
          <p className="text-xs text-muted">Use it like this: <code className="font-mono">curl -H "Authorization: Bearer …" {window.location.origin}/api/overview</code></p>
          <div className="flex justify-end"><Button variant="primary" onClick={() => setMade(null)}>I have copied it</Button></div></div>
      </Modal>
    </Card>
  );
}

function Reference() {
  const { data } = useQuery({ queryKey: ["endpoints"], queryFn: () => get<{ endpoints: Ep[]; howto: string }>("/api/docs/endpoints") });
  const [q, setQ] = useState("");
  const list = (data?.endpoints ?? []).filter((e) => !q || `${e.method} ${e.path} ${e.tag}`.toLowerCase().includes(q.toLowerCase()));
  const tone = { GET: "low", POST: "brand", PUT: "med", PATCH: "med", DELETE: "crit" } as const;
  return (
    <Card>
      <CardHeader title="API reference" sub={data?.howto ?? "Loading"} action={<Input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Filter endpoints" aria-label="Filter endpoints" className="w-56 h-8" />} />
      <section className="max-h-96 overflow-y-auto border-t border-line" tabIndex={0} aria-label="API endpoints">
        <table className="w-full text-sm"><tbody className="divide-y divide-line">
          {list.slice(0, 300).map((e) => <tr key={e.method + e.path}><td className="pl-5 py-2 w-20"><Badge tone={tone[e.method as keyof typeof tone] ?? "neutral"}>{e.method}</Badge></td><td className="py-2 font-mono text-xs break-all">{e.path}</td><td className="py-2 text-xs text-muted hidden sm:table-cell">{e.tag}</td><td className="pr-5 py-2 text-xs text-muted text-right">{e.auth}</td></tr>)}
        </tbody></table>
        {data && list.length === 0 && <p className="p-5 text-sm text-muted">No endpoint matches.</p>}
      </section>
    </Card>
  );
}

/** Outbound, signed webhook subscriptions: an integration with another system, grouped with the rest of Settings, Integrations rather than with personal API tokens. */
export function Webhooks() {
  const qc = useQueryClient();
  const toast = useToast();
  const { data } = useQuery({ queryKey: ["webhooks"], queryFn: () => get<Hooks>("/api/webhooks") });
  const [open, setOpen] = useState(false);
  const [f, setF] = useState({ url: "", events: ["*"] as string[] });
  const [secret, setSecret] = useState<string | null>(null);
  const refresh = () => qc.invalidateQueries({ queryKey: ["webhooks"] });
  const err = (e: unknown) => toast((e as Error).message, "error");
  const add = useMutation({ mutationFn: () => post<{ secret: string }>("/api/webhooks", f), onSuccess: (r) => { setSecret(r.secret); setOpen(false); setF({ url: "", events: ["*"] }); refresh(); }, onError: err });
  const remove = useMutation({ mutationFn: (id: number) => del(`/api/webhooks/${id}`), onSuccess: refresh, onError: err });
  const test = useMutation({ mutationFn: (id: number) => post<{ ok: boolean; detail: string }>(`/api/webhooks/${id}/test`), onSuccess: (r) => { refresh(); toast(r.ok ? `Delivered: ${r.detail}` : r.detail, r.ok ? "ok" : "error"); }, onError: err });
  const toggleEvent = (e: string) => setF((p) => ({ ...p, events: e === "*" ? ["*"] : p.events.includes(e) ? p.events.filter((x) => x !== e) : [...p.events.filter((x) => x !== "*"), e] }));
  return (
    <Card>
      <CardHeader title="Outbound webhooks" sub="Push events to another system as they happen. Every delivery is signed so the receiver can prove it came from Aegis."
        action={<Button variant="primary" size="sm" icon={<Plus size={14} />} onClick={() => setOpen(true)}>Add webhook</Button>} />
      {!data ? <div className="p-5 pt-0"><Skeleton className="h-16" /></div> : data.hooks.length === 0 ? <Empty icon={<Webhook size={20} />} title="No webhooks yet" hint="Send new alerts to a ticketing system or chat channel, or tasks to your tracker." /> : (
        <ul className="divide-y divide-line border-t border-line">
          {data.hooks.map((h) => (
            <li key={h.id} className="px-5 py-3 flex flex-wrap items-center gap-3">
              <div className="flex-1 min-w-56"><div className="text-sm font-mono break-all">{h.url}</div><div className="text-xs text-muted">{h.events.join(", ")}{h.last ? ` · last ${h.last.ok ? "delivered" : "failed"} ${ago(h.last.ts)}` : " · no deliveries yet"}</div></div>
              {h.last && <Badge tone={h.last.ok ? "low" : "crit"}>{h.last.ok ? "OK" : "Failing"}</Badge>}
              <Button size="sm" icon={<Send size={13} />} loading={test.isPending && test.variables === h.id} onClick={() => test.mutate(h.id)}>Send test</Button>
              <button type="button" aria-label={`Delete webhook ${h.url}`} onClick={async () => { if (await ask("Delete this webhook?", { action: "Delete" })) remove.mutate(h.id); }} className="size-8 grid place-items-center rounded-lg text-muted hover:text-crit hover:bg-crit/10"><Trash2 size={15} /></button>
            </li>
          ))}
        </ul>
      )}
      {data && <p className="px-5 py-3 border-t border-line text-xs text-muted">{data.verify}</p>}
      <Modal open={open} onClose={() => setOpen(false)} title="Add a webhook" width={520}>
        <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); add.mutate(); }}>
          <div><Label htmlFor="wu" hint="https://…">Endpoint URL</Label><Input id="wu" value={f.url} onChange={(e) => setF({ ...f, url: e.target.value })} required type="url" autoFocus /></div>
          <fieldset><legend className="text-sm font-medium mb-2">Events</legend>
            <div className="flex flex-wrap gap-2">{["*", ...(data?.events.filter((e) => e !== "test") ?? [])].map((e) => <label key={e} className={`h-8 px-3 rounded-full border text-xs inline-flex items-center gap-2 cursor-pointer ${f.events.includes(e) ? "border-brand/50 bg-brand/10" : "border-line"}`}><input type="checkbox" className="sr-only" checked={f.events.includes(e)} onChange={() => toggleEvent(e)} />{e === "*" ? "Everything" : e}</label>)}</div></fieldset>
          <p className="text-xs text-muted">Private and internal addresses are refused so a webhook cannot be used to reach your internal network.</p>
          <div className="flex justify-end gap-2"><Button type="button" variant="ghost" onClick={() => setOpen(false)}>Cancel</Button><Button type="submit" variant="primary" loading={add.isPending}>Add</Button></div>
        </form>
      </Modal>
      <Modal open={!!secret} onClose={() => setSecret(null)} title="Signing secret" width={560}>
        <div className="space-y-3"><p className="text-sm text-muted">Use this to verify the <code className="font-mono">X-Aegis-Signature</code> header. It is shown only once.</p>{secret && <CopyBox text={secret} />}<div className="flex justify-end"><Button variant="primary" onClick={() => setSecret(null)}>Done</Button></div></div>
      </Modal>
    </Card>
  );
}
