import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ClipboardCheck, Copy, Download, KeyRound, Moon, Trash2, Upload } from "lucide-react";
import { useState } from "react";
import { del, get, post, put } from "../lib/api";
import { ago, cap, dateOnly } from "../lib/format";
import type { Me } from "../lib/types";
import { ask } from "./AskConfirm";
import { Badge, Button, Card, CardHeader, Empty, Input, Label, Modal, Select, Skeleton, useToast } from "./ui";

const ROLES = [["viewer", "Viewer"], ["analyst", "Analyst"], ["admin", "Administrator"]] as const;
const refreshPeople = (qc: ReturnType<typeof useQueryClient>) => { for (const k of ["users", "people", "dormant"]) qc.invalidateQueries({ queryKey: [k] }); };

function LinkBox({ link }: { link: string }) {
  const toast = useToast();
  const full = link.startsWith("http") ? link : `${window.location.origin}${link}`;
  return (
    <div className="flex items-center gap-2 rounded-lg border border-line bg-surface2 px-3 py-2">
      <code className="font-mono text-xs break-all flex-1">{full}</code>
      <button type="button" aria-label="Copy the link" className="size-8 grid place-items-center rounded text-muted hover:text-ink" onClick={() => { navigator.clipboard?.writeText(full); toast("Link copied", "ok"); }}><Copy size={14} /></button>
    </div>
  );
}

/** Create an account without inventing a password for the person: they get a one-time link and choose their own. */
export function InviteModal({ open, onClose }: { open: boolean; onClose: () => void }) {
  const qc = useQueryClient();
  const toast = useToast();
  const [f, setF] = useState({ username: "", email: "", role: "viewer", days: 7 });
  const [made, setMade] = useState<{ link: string; emailed: boolean; username: string } | null>(null);
  const go = useMutation({
    mutationFn: () => post<{ link: string; emailed: boolean; username: string }>("/api/users/invite", { ...f, base: window.location.origin }),
    onSuccess: (r) => { setMade(r); refreshPeople(qc); }, onError: (e) => toast((e as Error).message, "error"),
  });
  const close = () => { setMade(null); setF({ username: "", email: "", role: "viewer", days: 7 }); onClose(); };
  return (
    <Modal open={open} onClose={close} title={made ? "Invitation ready" : "Invite someone"} width={480}>
      {made ? (
        <div className="space-y-4">
          <p className="text-sm leading-relaxed">{made.emailed ? <>An e-mail with the link was sent to <span className="font-medium">{f.email}</span>.</> : <>No e-mail was sent{f.email ? " because no mail server is set up" : " because you gave no address"}. Give this link to <span className="font-medium">{made.username}</span> yourself.</>} It works once and ends in {f.days} days.</p>
          <LinkBox link={made.link} />
          <div className="flex justify-end"><Button variant="primary" onClick={close}>Done</Button></div>
        </div>
      ) : (
        <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); go.mutate(); }}>
          <p className="text-sm text-muted leading-relaxed">They choose their own password from a one-time link, so you never have to make one up or pass one on.</p>
          <div><Label htmlFor="iv-u">Username</Label><Input id="iv-u" value={f.username} onChange={(e) => setF({ ...f, username: e.target.value })} autoComplete="off" required autoFocus /></div>
          <div><Label htmlFor="iv-e" hint="optional, to send the link">E-mail</Label><Input id="iv-e" type="email" value={f.email} onChange={(e) => setF({ ...f, email: e.target.value })} autoComplete="off" /></div>
          <div className="grid grid-cols-2 gap-4">
            <div><Label htmlFor="iv-r">Role</Label><Select id="iv-r" value={f.role} onChange={(e) => setF({ ...f, role: e.target.value })}>{ROLES.map(([v, l]) => <option key={v} value={v}>{l}</option>)}</Select></div>
            <div><Label htmlFor="iv-d">Link lasts (days)</Label><Input id="iv-d" type="number" min={1} max={30} value={f.days} onChange={(e) => setF({ ...f, days: Math.max(1, Math.min(30, Number(e.target.value) || 7)) })} /></div>
          </div>
          <div className="flex justify-end gap-2"><Button type="button" variant="ghost" onClick={close}>Cancel</Button><Button type="submit" variant="primary" loading={go.isPending}>Create invitation</Button></div>
        </form>
      )}
    </Modal>
  );
}

interface ImportResult { username: string; ok: boolean; link: string; emailed: boolean; error: string }

/** Many accounts from a list pasted or loaded from a file: one line per person, "username, e-mail, role". */
export function ImportModal({ open, onClose }: { open: boolean; onClose: () => void }) {
  const qc = useQueryClient();
  const toast = useToast();
  const [text, setText] = useState("");
  const [out, setOut] = useState<ImportResult[] | null>(null);
  const rows = text.split(/\r?\n/).map((l) => l.trim()).filter((l) => l && !/^username\b/i.test(l)).map((l) => {
    const [username = "", email = "", role = ""] = l.split(/[,;\t]/).map((x) => x.trim());
    return { username, email, role: ["viewer", "analyst", "admin"].includes(role.toLowerCase()) ? role.toLowerCase() : "viewer" };
  });
  const go = useMutation({
    mutationFn: () => post<{ results: ImportResult[] }>("/api/users/import", { rows, base: window.location.origin }),
    onSuccess: (r) => { setOut(r.results); refreshPeople(qc); }, onError: (e) => toast((e as Error).message, "error"),
  });
  const close = () => { setText(""); setOut(null); onClose(); };
  const links = out?.filter((r) => r.ok && !r.emailed) ?? [];
  const save = () => {
    const body = ["username,link", ...links.map((r) => `${r.username},${r.link.startsWith("http") ? r.link : window.location.origin + r.link}`)].join("\n");
    const a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob([body], { type: "text/csv" }));
    a.download = "invitation-links.csv";
    a.click();
    URL.revokeObjectURL(a.href);
  };
  return (
    <Modal open={open} onClose={close} title="Add many people" width={560}>
      {out ? (
        <div className="space-y-4">
          <p className="text-sm">{out.filter((r) => r.ok).length} of {out.length} accounts were created.{links.length > 0 && " Those without an e-mail address (or with no mail server) need their link handed over."}</p>
          <ul className="max-h-64 overflow-y-auto divide-y divide-line rounded-lg border border-line text-sm">
            {out.map((r) => <li key={r.username + r.error} className="px-3 py-2 flex items-center gap-2"><span className="font-medium">{r.username}</span>{r.ok ? <Badge tone="low">{r.emailed ? "E-mailed" : "Link ready"}</Badge> : <span className="text-crit text-xs">{r.error}</span>}</li>)}
          </ul>
          <div className="flex justify-end gap-2">{links.length > 0 && <Button icon={<Download size={14} />} onClick={save}>Save the links (CSV)</Button>}<Button variant="primary" onClick={close}>Done</Button></div>
        </div>
      ) : (
        <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); go.mutate(); }}>
          <p className="text-sm text-muted leading-relaxed">One person per line: <span className="font-mono text-xs">username, e-mail, role</span>. E-mail and role are optional (the role is Viewer unless you write analyst or admin). Up to 200 lines. Each person gets their own one-time link.</p>
          <div><Label htmlFor="im-t">The list</Label><textarea id="im-t" value={text} onChange={(e) => setText(e.target.value)} rows={8} spellCheck={false} placeholder={"priya.nair, priya@example.edu, analyst\nrahul.k, rahul@example.edu"} className="w-full rounded-lg border border-line bg-surface p-3 font-mono text-xs" /></div>
          <div className="flex items-center justify-between gap-2">
            <label className="text-xs text-brand hover:underline cursor-pointer inline-flex items-center gap-1.5"><Upload size={13} />Load a .csv file<input type="file" accept=".csv,text/csv,text/plain" className="sr-only" onChange={async (e) => { const f = e.target.files?.[0]; if (f && f.size < 200_000) setText(await f.text()); e.target.value = ""; }} /></label>
            <span className="text-xs text-muted">{rows.length} {rows.length === 1 ? "person" : "people"}</span>
          </div>
          <div className="flex justify-end gap-2"><Button type="button" variant="ghost" onClick={close}>Cancel</Button><Button type="submit" variant="primary" loading={go.isPending} disabled={rows.length === 0 || rows.length > 200}>Create {rows.length || ""} accounts</Button></div>
        </form>
      )}
    </Modal>
  );
}

/** Accounts nobody has used in a long time are a way in that nobody is watching. */
function Dormant() {
  const qc = useQueryClient();
  const toast = useToast();
  const q = useQuery({ queryKey: ["dormant"], queryFn: () => get<{ days: number; auto_days: number; users: { id: number; username: string; role: string; last_sign_in: number | null; created: number }[] }>("/api/users/dormant") });
  const set = useMutation({ mutationFn: (days: number) => put("/api/users/dormant", { days }), onSuccess: () => { qc.invalidateQueries({ queryKey: ["dormant"] }); toast("Saved", "ok"); }, onError: (e) => toast((e as Error).message, "error") });
  const run = useMutation({
    mutationFn: () => post<{ switched_off: number }>(`/api/users/dormant/run?days=${q.data?.days ?? 90}`),
    onSuccess: (r) => { refreshPeople(qc); toast(`${r.switched_off} account${r.switched_off === 1 ? "" : "s"} switched off`, "ok"); }, onError: (e) => toast((e as Error).message, "error"),
  });
  const d = q.data;
  return (
    <Card>
      <CardHeader title="Unused accounts" icon={<Moon size={16} />} sub="An account nobody signs in to is a door nobody is watching. Switch them off automatically after a quiet period. The emergency account and the last administrator are never touched." />
      <div className="px-5 pb-5 space-y-4">
        <div className="flex flex-wrap items-end gap-3">
          <div><Label htmlFor="dm">Switch off after no sign-in for</Label>
            <Select id="dm" value={String(d?.auto_days ?? 0)} onChange={(e) => set.mutate(Number(e.target.value))} className="w-48" disabled={!d}><option value="0">Never (off)</option>{[30, 60, 90, 180, 365].map((n) => <option key={n} value={n}>{n} days</option>)}</Select></div>
          {d && d.users.length > 0 && <Button variant="danger" loading={run.isPending} onClick={async () => { if (await ask(`Switch off ${d.users.length} account${d.users.length === 1 ? "" : "s"} with no sign-in for ${d.days} days? Nothing is deleted and each can be switched back on.`, { action: "Switch off", danger: true })) run.mutate(); }}>Switch off {d.users.length} now</Button>}
        </div>
        {!d ? <Skeleton className="h-12" /> : d.users.length === 0 ? <p className="text-sm text-muted">Everyone has signed in within {d.days} days.</p> : (
          <ul className="divide-y divide-line rounded-lg border border-line text-sm">
            {d.users.map((u) => <li key={u.id} className="px-3 py-2 flex items-center gap-3"><span className="font-medium">{u.username}</span><Badge tone="neutral">{cap(u.role)}</Badge><span className="ml-auto text-xs text-muted">{u.last_sign_in ? `last in ${ago(u.last_sign_in)}` : `never signed in · made ${dateOnly(u.created)}`}</span></li>)}
          </ul>
        )}
        {d && <p className="text-xs text-muted">Showing accounts quiet for {d.days} days{d.auto_days ? " (your automatic setting)" : ""}.</p>}
      </div>
    </Card>
  );
}

interface Review { id: number; started: number; by: string; due: number; closed: number | null; total: number; decided: number; note: string }
interface Item { id: number; user_id: number; username: string; role: string; current_role: string | null; last_sign_in: number | null; decision: string; decided_at: number | null; note: string }

/** A periodic "does everyone still need this?" check: each person's access is kept, lowered or removed by someone other than themselves, and the result is kept as evidence. */
function Reviews() {
  const qc = useQueryClient();
  const toast = useToast();
  const list = useQuery({ queryKey: ["reviews"], queryFn: () => get<{ reviews: Review[]; now: number }>("/api/access-reviews") });
  const [open, setOpen] = useState<number | null>(null);
  const fail = (e: unknown) => toast((e as Error).message, "error");
  const start = useMutation({ mutationFn: () => post<{ id: number }>("/api/access-reviews", { days: 14 }), onSuccess: (r) => { qc.invalidateQueries({ queryKey: ["reviews"] }); setOpen(r.id); }, onError: fail });
  const reviews = list.data?.reviews ?? [];
  const current = reviews.find((r) => !r.closed);
  return (
    <Card>
      <CardHeader title="Access reviews" icon={<ClipboardCheck size={16} />} sub="Every few months, check that each person still needs the access they have. Auditors ask for this first."
        action={!current && <Button variant="primary" size="sm" loading={start.isPending} onClick={() => start.mutate()}>Start a review</Button>} />
      {!list.data ? <div className="p-5 pt-0"><Skeleton className="h-16" /></div> : reviews.length === 0 ? <Empty icon={<ClipboardCheck size={20} />} title="No review yet" hint="Starting one lists everyone with access. You decide for each person; you cannot decide for yourself." /> : (
        <ul className="divide-y divide-line border-t border-line">
          {reviews.map((r) => (
            <li key={r.id} className="px-5 py-3 flex flex-wrap items-center gap-3 text-sm">
              <div className="flex-1 min-w-48"><div className="font-medium">Review #{r.id}</div><div className="text-xs text-muted">Started {dateOnly(r.started)} · {r.closed ? `closed ${dateOnly(r.closed)}` : `due ${dateOnly(r.due)}${r.due < (list.data?.now ?? 0) ? " (overdue)" : ""}`}</div></div>
              <Badge tone={r.closed ? "neutral" : r.decided === r.total ? "low" : "med"}>{r.decided} of {r.total} decided</Badge>
              <Button size="sm" onClick={() => setOpen(r.id)}>{r.closed ? "View" : "Continue"}</Button>
            </li>
          ))}
        </ul>
      )}
      {open !== null && <ReviewDetail id={open} onClose={() => { setOpen(null); qc.invalidateQueries({ queryKey: ["reviews"] }); }} />}
    </Card>
  );
}

function ReviewDetail({ id, onClose }: { id: number; onClose: () => void }) {
  const qc = useQueryClient();
  const toast = useToast();
  const q = useQuery({ queryKey: ["review", id], queryFn: () => get<{ review: Review; items: Item[]; you: number }>(`/api/access-reviews/${id}`) });
  const fail = (e: unknown) => toast((e as Error).message, "error");
  const decide = useMutation({
    mutationFn: ({ item, decision }: { item: number; decision: string }) => post(`/api/access-reviews/${id}/items/${item}/decide`, { decision }),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ["review", id] }); refreshPeople(qc); }, onError: fail,
  });
  const close = useMutation({ mutationFn: () => post<{ not_reviewed: number }>(`/api/access-reviews/${id}/close`), onSuccess: (r) => { toast(r.not_reviewed ? `Closed with ${r.not_reviewed} not reviewed` : "Review closed", "ok"); onClose(); }, onError: fail });
  const r = q.data?.review;
  return (
    <Modal open onClose={onClose} title={`Access review #${id}`} width={720}>
      {!q.data || !r ? <Skeleton className="h-40" /> : (
        <div className="space-y-4">
          <ul className="max-h-[55vh] overflow-y-auto divide-y divide-line rounded-lg border border-line text-sm">
            {q.data.items.map((i) => (
              <li key={i.id} className="px-3 py-2.5 flex flex-wrap items-center gap-2">
                <div className="min-w-40 flex-1"><div className="font-medium">{i.username}{i.user_id === q.data.you && <span className="text-muted font-normal"> (you)</span>}</div><div className="text-xs text-muted">{cap(i.role)} · {i.last_sign_in ? `signed in ${ago(i.last_sign_in)}` : "never signed in"}</div></div>
                {i.decision ? <Badge tone={i.decision === "remove" ? "crit" : i.decision === "keep" ? "low" : "med"}>{i.decision === "keep" ? "Kept" : i.decision === "remove" ? "Switched off" : `Now ${i.decision}`}</Badge> : r.closed ? <Badge tone="neutral">Not reviewed</Badge> : i.user_id === q.data.you ? <span className="text-xs text-muted">Another administrator decides</span> : (
                  <div className="flex gap-1.5">
                    <Button size="sm" onClick={() => decide.mutate({ item: i.id, decision: "keep" })}>Keep</Button>
                    {i.role === "admin" && <Button size="sm" onClick={() => decide.mutate({ item: i.id, decision: "analyst" })}>Make analyst</Button>}
                    {i.role !== "viewer" && <Button size="sm" onClick={() => decide.mutate({ item: i.id, decision: "viewer" })}>Make viewer</Button>}
                    <Button size="sm" variant="danger" onClick={async () => { if (await ask(`Switch off ${i.username}? They cannot sign in until an administrator switches them back on.`, { action: "Switch off", danger: true })) decide.mutate({ item: i.id, decision: "remove" }); }}>Remove</Button>
                  </div>
                )}
              </li>
            ))}
          </ul>
          <div className="flex justify-between gap-2"><a href={`/api/access-reviews/${id}/export.csv`}><Button icon={<Download size={14} />}>Download as evidence (CSV)</Button></a>{!r.closed && <Button variant="primary" loading={close.isPending} onClick={() => close.mutate()}>Close the review</Button>}</div>
        </div>
      )}
    </Modal>
  );
}

interface AdminToken { id: number; name: string; prefix: string; role: string; expires: number; last_used: number | null; ip_allow: string; owner: string }

/** Every API key in the organisation in one place, so one belonging to someone who left, or one nobody uses, can be found and cut off. */
function AllTokens() {
  const qc = useQueryClient();
  const toast = useToast();
  const q = useQuery({ queryKey: ["admin-tokens"], queryFn: () => get<AdminToken[]>("/api/admin/tokens") });
  const rm = useMutation({ mutationFn: (id: number) => del(`/api/admin/tokens/${id}`), onSuccess: () => { qc.invalidateQueries({ queryKey: ["admin-tokens"] }); toast("Token revoked", "ok"); }, onError: (e) => toast((e as Error).message, "error") });
  return (
    <Card>
      <CardHeader title="All API tokens" icon={<KeyRound size={16} />} sub="Keys that scripts use to act as a person. Look for tokens never used, tokens with no address limit, and tokens owned by someone who has left." />
      {!q.data ? <div className="p-5 pt-0"><Skeleton className="h-16" /></div> : q.data.length === 0 ? <Empty icon={<KeyRound size={20} />} title="No tokens" hint="Nobody has created an API token." /> : (
        <ul className="divide-y divide-line border-t border-line">
          {q.data.map((t) => (
            <li key={t.id} className="px-5 py-3 flex flex-wrap items-center gap-3 text-sm">
              <div className="flex-1 min-w-48"><div className="font-medium">{t.name} <span className="text-muted font-normal">· {t.owner}</span></div>
                <div className="text-xs text-muted num">{t.prefix}… · {cap(t.role)} · ends {dateOnly(t.expires)} · {t.last_used ? `used ${ago(t.last_used)}` : "never used"} · {t.ip_allow ? `only from ${t.ip_allow}` : "any address"}</div></div>
              {!t.ip_allow && <Badge tone="med">No address limit</Badge>}
              <button type="button" aria-label={`Revoke ${t.name}`} onClick={async () => { if (await ask(`Revoke ${t.name} (${t.owner})? Anything using it stops working.`, { action: "Revoke", danger: true })) rm.mutate(t.id); }} className="size-8 grid place-items-center rounded-lg text-muted hover:text-crit hover:bg-crit/10"><Trash2 size={15} /></button>
            </li>
          ))}
        </ul>
      )}
    </Card>
  );
}

/** The governance tab: who still needs access, which accounts are idle, which keys exist. */
export function AccessGovernance({ me: _me }: { me: Me }) {
  return <div className="space-y-6"><Reviews /><Dormant /><AllTokens /></div>;
}
