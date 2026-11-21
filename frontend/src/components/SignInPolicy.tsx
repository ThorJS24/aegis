import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { SmsSettings } from "./SmsSettings";
import { Check, ShieldCheck, UserX, X } from "lucide-react";
import { useEffect, useState } from "react";
import { get, post, put } from "../lib/api";
import { ago } from "../lib/format";
import { Badge, Button, Card, CardHeader, cx, Empty, Input, Label, Modal, Select, SkeletonCard, Toggle, useToast } from "./ui";

interface Policy { min_strength: Record<string, string>; allowed: Record<string, boolean>; remember_days: number; risk_based: boolean; email_ttl_min: number }
interface PolicyResp { policy: Policy; methods: Record<string, { label: string; strength: number; note: string }>; strengths: string[]; smtp_ready: boolean }
interface Row { id: number; username: string; role: string; methods: string[]; usable: string[]; strength: string; required: string; meets: boolean; backup_codes: number; trusted_devices: number; email: string; email_verified: boolean; last_login: number | null; last_ip: string }
interface Recovery { id: number; user: string; requested: number; reason: string; ip: string; status: string; decided_by: string }
const STRENGTH_TEXT: Record<string, string> = { none: "No second step", weak: "Weak (e-mail code is enough)", strong: "Strong (authenticator, phone approval or passkey)", phishing_resistant: "Phishing-resistant (passkey only)" };
const tone = (s: string) => (s === "phishing-resistant" || s === "strong" ? "low" : s === "weak" ? "med" : "crit") as "low" | "med" | "crit";
const ROLES = ["admin", "analyst", "viewer"];

/** Administrators: how strong each role's sign-in must be, which methods are allowed, who falls short, and who is asking to be let back in. */
export function SignInPolicy() {
  const qc = useQueryClient();
  const toast = useToast();
  const { data } = useQuery({ queryKey: ["mfa-policy"], queryFn: () => get<PolicyResp>("/api/admin/mfa/policy") });
  const { data: who } = useQuery({ queryKey: ["mfa-users"], queryFn: () => get<{ users: Row[]; recovery: Recovery[] }>("/api/admin/mfa/users"), refetchInterval: 15_000 });
  const [draft, setDraft] = useState<Policy | null>(null);
  const [ask, setAsk] = useState<null | { kind: "save" } | { kind: "reset"; row: Row } | { kind: "approve"; rec: Recovery }>(null);
  const [pw, setPw] = useState("");
  const [issued, setIssued] = useState<{ code: string; emailed: boolean; to: string; user: string } | null>(null);
  useEffect(() => { if (data && !draft) setDraft(data.policy); }, [data, draft]);
  const done = () => { qc.invalidateQueries({ queryKey: ["mfa-policy"] }); qc.invalidateQueries({ queryKey: ["mfa-users"] }); setAsk(null); setPw(""); };
  const fail = (e: unknown) => toast((e as Error).message, "error");
  const save = useMutation({ mutationFn: () => put<{ policy: Policy; short: string[] }>("/api/admin/mfa/policy", { password: pw, ...draft }), onSuccess: (r) => { setDraft(r.policy); toast(r.short.length ? `Saved. ${r.short.join(", ")} must enrol a stronger method at next sign-in.` : "Policy saved.", "ok"); done(); }, onError: fail });
  const reset = useMutation({ mutationFn: (id: number) => post(`/api/admin/mfa/users/${id}/reset`, { password: pw }), onSuccess: () => { toast("Sign-in methods removed. They enrol again at next sign-in.", "ok"); done(); }, onError: fail });
  const approve = useMutation({ mutationFn: (id: number) => post<{ code: string; emailed: boolean; to: string }>(`/api/admin/mfa/recovery/${id}/approve`, { password: pw }), onSuccess: (r) => { const rec = ask?.kind === "approve" ? ask.rec.user : ""; setIssued({ ...r, user: rec }); done(); }, onError: fail });
  const deny = useMutation({ mutationFn: (id: number) => post(`/api/admin/mfa/recovery/${id}/deny`), onSuccess: done, onError: fail });

  if (!data || !draft) return <SkeletonCard rows={5} />;
  const dirty = JSON.stringify(draft) !== JSON.stringify(data.policy);
  const pending = (who?.recovery ?? []).filter((r) => r.status === "pending");
  const set = (p: Partial<Policy>) => setDraft({ ...draft, ...p });

  return (
    <div className="space-y-6">
      <Card>
        <CardHeader title="Sign-in policy" icon={<ShieldCheck size={16} />} sub="What each role must use to sign in, which methods people may choose from, and when to ask again. A change that would leave someone below the new level sends them to enrol at their next request."
          action={<Button variant="primary" size="sm" disabled={!dirty} onClick={() => setAsk({ kind: "save" })}>Save changes</Button>} />
        <div className="px-5 pb-5 grid lg:grid-cols-2 gap-8">
          <div className="space-y-4">
            <h3 className="text-sm font-semibold">Minimum strength by role</h3>
            {ROLES.map((r) => (
              <div key={r}><Label htmlFor={`ms-${r}`}><span className="capitalize">{r}</span></Label>
                <Select id={`ms-${r}`} value={draft.min_strength[r]} onChange={(e) => set({ min_strength: { ...draft.min_strength, [r]: e.target.value } })}>{data.strengths.map((s) => <option key={s} value={s}>{STRENGTH_TEXT[s]}</option>)}</Select></div>
            ))}
            <div className="grid grid-cols-2 gap-3 pt-1">
              <div><Label htmlFor="rd" hint="0 = always ask">Remember a device (days)</Label><Input id="rd" type="number" min={0} max={30} value={draft.remember_days} onChange={(e) => set({ remember_days: Math.max(0, Math.min(30, Number(e.target.value) || 0)) })} /></div>
              <div><Label htmlFor="et" hint="minutes">E-mail code lifetime</Label><Input id="et" type="number" min={3} max={30} value={draft.email_ttl_min} onChange={(e) => set({ email_ttl_min: Math.max(3, Math.min(30, Number(e.target.value) || 10)) })} /></div>
            </div>
          </div>
          <div className="space-y-4">
            <h3 className="text-sm font-semibold">Methods people may use</h3>
            <ul className="space-y-2.5">{Object.entries(data.methods).filter(([k]) => k in draft.allowed).map(([k, v]) => (
              <li key={k} className="flex items-start gap-3"><Toggle checked={draft.allowed[k]} onChange={(on) => set({ allowed: { ...draft.allowed, [k]: on } })} label={v.label} />
                <div className="min-w-0"><div className="text-sm font-medium flex items-center gap-2">{v.label}<Badge tone={v.strength >= 2 ? "low" : "med"}>{v.strength === 3 ? "phishing-resistant" : v.strength === 2 ? "strong" : "weak"}</Badge></div><p className="text-xs text-muted">{v.note}{k === "email" && !data.smtp_ready ? " No mail server is set up yet (Settings, Notifications)." : ""}</p></div></li>
            ))}</ul>
            <div className="flex items-start gap-3 pt-2 border-t border-line"><Toggle checked={draft.risk_based} onChange={(on) => set({ risk_based: on })} label="Risk-based checks" />
              <div><div className="text-sm font-medium">Risk-based checks</div><p className="text-xs text-muted">Score each sign-in for a new device, a new network, an odd hour, failed attempts and bad reputation. A remembered device never skips the second step on a risky sign-in, and someone with no second step enrolled is asked for an e-mail code when it looks hostile.</p></div></div>
          </div>
        </div>
      </Card>

      <Card>
        <CardHeader title="Who is protected how" sub="Every account, the methods it has, and whether it meets the policy. Reset removes every method, signs the person out everywhere, and makes them enrol again." />
        <div className="overflow-x-auto"><table className="w-full text-sm"><thead><tr className="text-xs text-muted text-left border-b border-line"><th className="font-medium px-5 py-2.5">User</th><th className="font-medium px-3 py-2.5">Methods</th><th className="font-medium px-3 py-2.5">Strength</th><th className="font-medium px-3 py-2.5">Meets policy</th><th className="font-medium px-3 py-2.5">Last sign-in</th><th className="px-5 py-2.5" /></tr></thead>
          <tbody className="divide-y divide-line">{(who?.users ?? []).map((u) => (
            <tr key={u.id}>
              <td className="px-5 py-3"><div className="font-medium">{u.username}</div><div className="text-xs text-muted capitalize">{u.role}{u.email ? ` · ${u.email}${u.email_verified ? "" : " (unconfirmed)"}` : ""}</div></td>
              <td className="px-3 py-3"><div className="flex flex-wrap gap-1">{u.methods.length ? u.methods.map((m) => <span key={m} className={cx("px-1.5 h-5 inline-grid place-items-center rounded border text-[11px]", u.usable.includes(m) ? "border-line bg-surface2" : "border-line text-muted line-through")} title={u.usable.includes(m) ? "" : "Turned off by the policy"}>{m}</span>) : <span className="text-muted text-xs">none</span>}{u.backup_codes > 0 && <span className="px-1.5 h-5 inline-grid place-items-center rounded border border-line text-[11px] text-muted">{u.backup_codes} backup codes</span>}</div></td>
              <td className="px-3 py-3"><Badge tone={tone(u.strength)} className="capitalize">{u.strength}</Badge></td>
              <td className="px-3 py-3">{u.meets ? <span className="inline-flex items-center gap-1 text-low text-xs"><Check size={13} />Yes</span> : <span className="inline-flex items-center gap-1 text-crit text-xs"><X size={13} />Needs {u.required}</span>}</td>
              <td className="px-3 py-3 text-xs text-muted">{u.last_login ? <>{ago(u.last_login)}<span className="block font-mono">{u.last_ip}</span></> : "never"}</td>
              <td className="px-5 py-3 text-right"><Button size="sm" variant="ghost" icon={<UserX size={13} />} onClick={() => setAsk({ kind: "reset", row: u })} disabled={u.methods.length === 0}>Reset</Button></td>
            </tr>
          ))}</tbody></table></div>
      </Card>

      <Card>
        <CardHeader title="Recovery requests" sub="Someone who cannot use any method asks here. A different administrator approves, which creates a one-time code valid for 24 hours. It is e-mailed to a confirmed address, or you hand it over yourself. Using it signs out the person's other devices." />
        {(who?.recovery.length ?? 0) === 0 ? <Empty title="No recovery requests" hint={pending.length ? "" : "People ask from the sign-in screen with “I cannot use any of these”."} /> : (
          <ul className="divide-y divide-line border-t border-line">{who?.recovery.map((r) => (
            <li key={r.id} className="px-5 py-3 flex items-center gap-3 text-sm flex-wrap">
              <div className="min-w-0 flex-1"><div className="font-medium">{r.user} <span className="text-xs text-muted font-normal">· {ago(r.requested)} · {r.ip}</span></div><div className="text-xs text-muted">{r.reason || "No reason given."}</div></div>
              <Badge tone={r.status === "pending" ? "high" : r.status === "approved" ? "med" : r.status === "used" ? "low" : "neutral"} className="capitalize">{r.status}</Badge>
              {r.status === "pending" && <div className="flex gap-2"><Button size="sm" variant="primary" onClick={() => setAsk({ kind: "approve", rec: r })}>Approve</Button><Button size="sm" onClick={() => deny.mutate(r.id)}>Decline</Button></div>}
            </li>
          ))}</ul>
        )}
      </Card>

      <SmsSettings />
      <Modal open={!!ask} onClose={() => { setAsk(null); setPw(""); }} title={ask?.kind === "save" ? "Save the sign-in policy" : ask?.kind === "reset" ? `Reset ${ask.row.username}` : ask?.kind === "approve" ? `Approve recovery for ${ask.rec.user}` : ""} width={440}>
        <div className="space-y-4">
          <p className="text-sm text-muted leading-relaxed">{ask?.kind === "save" ? "This changes how everyone signs in. Enter your password to confirm." : ask?.kind === "reset" ? "This removes every sign-in method for this person and signs them out everywhere. Enter your password to confirm." : "Check that the person asking is who they say. Enter your password to create a one-time code."}</p>
          <div><Label htmlFor="pp">Your password</Label><Input id="pp" type="password" autoComplete="current-password" value={pw} onChange={(e) => setPw(e.target.value)} /></div>
          <div className="flex justify-end gap-2"><Button onClick={() => { setAsk(null); setPw(""); }}>Cancel</Button>
            <Button variant={ask?.kind === "reset" ? "danger" : "primary"} loading={save.isPending || reset.isPending || approve.isPending} disabled={!pw}
              onClick={() => (ask?.kind === "save" ? save.mutate() : ask?.kind === "reset" ? reset.mutate(ask.row.id) : ask?.kind === "approve" ? approve.mutate(ask.rec.id) : null)}>{ask?.kind === "save" ? "Save" : ask?.kind === "reset" ? "Reset methods" : "Create code"}</Button></div>
        </div>
      </Modal>
      <Modal open={!!issued} onClose={() => setIssued(null)} title="Recovery code" width={440}>
        {issued && (<div className="space-y-4">
          <p className="text-sm text-muted leading-relaxed">One-time code for <span className="text-ink font-medium">{issued.user}</span>. It works once, for 24 hours. {issued.emailed ? `It was also e-mailed to ${issued.to}.` : "No confirmed e-mail address was available, so hand it over yourself, in person or by a channel you trust."}</p>
          <div className="rounded-xl border border-line bg-surface2 py-5 text-center font-mono text-3xl tracking-widest" role="status">{issued.code}</div>
          <p className="text-xs text-muted">This is the only time it is shown.</p>
          <div className="flex justify-end"><Button variant="primary" onClick={() => setIssued(null)}>Done</Button></div>
        </div>)}
      </Modal>
    </div>
  );
}
