import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Check, Fingerprint, KeyRound, Mail, Smartphone, Trash2 } from "lucide-react";
import { useState } from "react";
import { del, get, post, put } from "../lib/api";
import { ago } from "../lib/format";
import { Badge, Button, Card, CardHeader, cx, Input, Label, SkeletonCard, Toggle, useToast } from "./ui";

export interface MethodsState {
  enrolled: string[]; usable: string[]; strength: string; required: string; email: string; email_verified: boolean; email_mfa: boolean; push_enabled: boolean; smtp_ready: boolean;
  remember_days: number; methods: Record<string, { label: string; strength: number; note: string }>; allowed: Record<string, boolean>;
  trusted_devices: { id: number; label: string; ip: string; created: number; last_used: number; expires: number }[];
  history: { ts: number; ip: string; device: string; risk: number; reasons: string[]; outcome: string; method: string }[];
}
export const useMethods = () => useQuery({ queryKey: ["mfa-methods"], queryFn: () => get<MethodsState>("/api/auth/mfa/methods") });
const tone = (s: string) => (s === "phishing-resistant" ? "low" : s === "strong" ? "low" : s === "weak" ? "med" : "crit") as "low" | "med" | "crit";
const riskTone = (n: number) => (n >= 40 ? "crit" : n >= 20 ? "med" : "low") as "crit" | "med" | "low";
const OUTCOME: Record<string, string> = { success: "Signed in", trusted: "Signed in (trusted device)", password_failed: "Wrong password" };

/** Your own sign-in methods: what is enrolled, e-mail codes and phone approval, remembered devices, and where you signed in from. `compact` shows only what can be added. */
export function SignInMethods({ compact = false }: { compact?: boolean }) {
  const qc = useQueryClient();
  const toast = useToast();
  const { data: m } = useMethods();
  const [email, setEmail] = useState("");
  const [pw, setPw] = useState("");
  const [code, setCode] = useState("");
  const [asked, setAsked] = useState(false);
  const refresh = () => { qc.invalidateQueries({ queryKey: ["mfa-methods"] }); qc.invalidateQueries({ queryKey: ["me"] }); };
  const err = (e: unknown) => toast((e as Error).message, "error");
  const sendConfirm = useMutation({ mutationFn: () => post("/api/auth/email", { email, password: pw }), onSuccess: () => { setAsked(true); setPw(""); toast("A confirmation code is on its way.", "info"); refresh(); }, onError: err });
  const confirm = useMutation({ mutationFn: () => post("/api/auth/email/verify", { code }), onSuccess: () => { setAsked(false); setCode(""); toast("Address confirmed.", "ok"); refresh(); }, onError: err });
  const emailOn = useMutation({ mutationFn: (enabled: boolean) => put("/api/auth/mfa/email", { enabled }), onSuccess: refresh, onError: err });
  const pushOn = useMutation({ mutationFn: (enabled: boolean) => put("/api/auth/mfa/push", { enabled }), onSuccess: refresh, onError: err });
  const forget = useMutation({ mutationFn: (id: number | "all") => del(id === "all" ? "/api/auth/trusted" : `/api/auth/trusted/${id}`), onSuccess: refresh, onError: err });
  if (!m) return <SkeletonCard rows={4} />;
  const pending = !!m.email && !m.email_verified;

  return (
    <div className="space-y-6">
      <Card>
        <CardHeader title="Sign-in methods" icon={<KeyRound size={16} />} sub="Each method has a strength. Your role needs at least the level shown. Passkeys cannot be phished, an authenticator app is strong, and an e-mail code is only as safe as the mailbox."
          action={<div className="flex items-center gap-2 text-xs"><span className="text-muted">Yours</span><Badge tone={tone(m.strength)} className="capitalize">{m.strength}</Badge><span className="text-muted">Required</span><Badge tone="neutral" className="capitalize">{m.required}</Badge></div>} />
        <ul className="divide-y divide-line border-t border-line">
          {!compact && (<>
            <Row icon={<KeyRound size={16} />} name="Authenticator app" note={m.methods.totp?.note} on={m.enrolled.includes("totp")} off={!m.allowed.totp} hint="Set it up above." />
            <Row icon={<Fingerprint size={16} />} name="Passkey or security key" note={m.methods.passkey?.note} on={m.enrolled.includes("passkey")} off={!m.allowed.passkey} hint="Add one above." />
          </>)}
          <li className="px-5 py-4 space-y-3">
            <div className="flex items-start gap-3">
              <span className="size-9 rounded-lg bg-surface2 grid place-items-center shrink-0"><Mail size={16} /></span>
              <div className="min-w-0 flex-1">
                <div className="flex items-center gap-2 flex-wrap"><span className="font-medium text-sm">E-mail codes</span><Badge tone="med">weak</Badge>{m.email_mfa && <Badge tone="low" dot>On</Badge>}{!m.allowed.email && <Badge tone="neutral">Turned off by your administrator</Badge>}</div>
                <p className="text-xs text-muted mt-0.5">{m.methods.email?.note} {!m.smtp_ready && "No mail server is set up yet, so codes cannot be sent. An administrator adds one under Settings, Notifications."}</p>
              </div>
              {m.email_verified && <Toggle checked={m.email_mfa} onChange={(v) => emailOn.mutate(v)} label="Use e-mail codes" />}
            </div>
            {m.email && m.email_verified && <p className="text-xs text-muted pl-12 flex items-center gap-1.5"><Check size={13} className="text-low" />{m.email} confirmed. Sign-in codes and new-sign-in notices go here.</p>}
            {(!m.email_verified || !m.email) && m.allowed.email && (
              <div className="pl-12 space-y-3 max-w-md">
                {!pending && !asked ? (<>
                  <div><Label htmlFor="sm-e">E-mail address</Label><Input id="sm-e" type="email" value={email} onChange={(e) => setEmail(e.target.value)} placeholder="you@example.com" autoComplete="email" /></div>
                  <div><Label htmlFor="sm-p">Your password</Label><Input id="sm-p" type="password" value={pw} onChange={(e) => setPw(e.target.value)} autoComplete="current-password" /></div>
                  <Button size="sm" variant="primary" loading={sendConfirm.isPending} disabled={!email.includes("@") || !pw} onClick={() => sendConfirm.mutate()}>Send a confirmation code</Button>
                </>) : (<>
                  <p className="text-xs text-muted">We sent a 6-digit code to <span className="text-ink font-medium">{m.email || email}</span>.</p>
                  <div><Label htmlFor="sm-c">Confirmation code</Label><Input id="sm-c" inputMode="numeric" maxLength={6} value={code} onChange={(e) => setCode(e.target.value.replace(/\D/g, ""))} className="font-mono tracking-widest" autoComplete="one-time-code" /></div>
                  <div className="flex gap-2"><Button size="sm" variant="primary" loading={confirm.isPending} disabled={code.length !== 6} onClick={() => confirm.mutate()}>Confirm</Button><Button size="sm" variant="ghost" onClick={() => { setAsked(false); setEmail(m.email); }}>Use a different address</Button></div>
                </>)}
              </div>
            )}
          </li>
          <li className="px-5 py-4 flex items-start gap-3">
            <span className="size-9 rounded-lg bg-surface2 grid place-items-center shrink-0"><Smartphone size={16} /></span>
            <div className="min-w-0 flex-1">
              <div className="flex items-center gap-2 flex-wrap"><span className="font-medium text-sm">Approve on another device</span><Badge tone="low">strong</Badge>{m.push_enabled && <Badge tone="low" dot>On</Badge>}{!m.allowed.push && <Badge tone="neutral">Turned off by your administrator</Badge>}</div>
              <p className="text-xs text-muted mt-0.5">{m.methods.push?.note} You need Aegis open and signed in on another device to approve. Several refused or ignored requests pause the method.</p>
            </div>
            <Toggle checked={m.push_enabled} onChange={(v) => pushOn.mutate(v)} label="Use phone approval" />
          </li>
        </ul>
      </Card>

      {!compact && (<>
        <Card>
          <CardHeader title="Remembered devices" sub={m.remember_days > 0 ? `A device you chose to remember skips the second step for up to ${m.remember_days} days, but only while the sign-in still looks normal.` : "Your administrator has not turned device memory on, so every sign-in asks for the second step."}
            action={m.trusted_devices.length > 0 && <Button size="sm" variant="danger" icon={<Trash2 size={13} />} onClick={() => forget.mutate("all")}>Forget all</Button>} />
          {m.trusted_devices.length === 0 ? <p className="px-5 pb-5 text-sm text-muted">No remembered devices.</p> : (
            <ul className="divide-y divide-line border-t border-line">{m.trusted_devices.map((d) => (
              <li key={d.id} className="px-5 py-3 flex items-center gap-3 text-sm"><div className="min-w-0 flex-1"><div className="font-medium">{d.label}</div><div className="text-xs text-muted">{d.ip} · last used {ago(d.last_used)}</div></div><Button size="sm" variant="ghost" onClick={() => forget.mutate(d.id)}>Forget</Button></li>
            ))}</ul>
          )}
        </Card>
        <Card>
          <CardHeader title="Recent sign-ins" sub="Every sign-in is scored for risk: a new device, a new network, an odd hour, failed attempts, or a bad reputation. A higher score means a second step is asked for even on a remembered device." />
          <div className="overflow-x-auto"><table className="w-full text-sm"><thead><tr className="text-xs text-muted text-left border-b border-line"><th className="font-medium px-5 py-2.5">When</th><th className="font-medium px-3 py-2.5">From</th><th className="font-medium px-3 py-2.5">Result</th><th className="font-medium px-3 py-2.5">Risk</th><th className="font-medium px-5 py-2.5">Why</th></tr></thead>
            <tbody className="divide-y divide-line">{m.history.map((h) => (
              <tr key={`${h.ts}-${h.ip}-${h.outcome}`}><td className="px-5 py-2.5 whitespace-nowrap">{ago(h.ts)}</td><td className="px-3 py-2.5"><div>{h.device}</div><div className="text-xs text-muted font-mono">{h.ip}</div></td>
                <td className={cx("px-3 py-2.5", h.outcome === "password_failed" && "text-crit")}>{OUTCOME[h.outcome] ?? h.outcome}{h.method && h.outcome !== "password_failed" ? <span className="block text-xs text-muted">{h.method}</span> : null}</td>
                <td className="px-3 py-2.5"><Badge tone={riskTone(h.risk)} className="num">{h.risk}</Badge></td><td className="px-5 py-2.5 text-xs text-muted">{h.reasons.join("; ") || "nothing unusual"}</td></tr>
            ))}</tbody></table></div>
        </Card>
      </>)}
    </div>
  );
}

function Row({ icon, name, note, on, off, hint }: { icon: React.ReactNode; name: string; note?: string; on: boolean; off: boolean; hint: string }) {
  return (
    <li className="px-5 py-4 flex items-start gap-3">
      <span className="size-9 rounded-lg bg-surface2 grid place-items-center shrink-0">{icon}</span>
      <div className="min-w-0 flex-1"><div className="flex items-center gap-2 flex-wrap"><span className="font-medium text-sm">{name}</span>{on ? <Badge tone="low" dot>Set up</Badge> : <Badge tone="neutral">Not set up</Badge>}{off && <Badge tone="neutral">Turned off by your administrator</Badge>}</div>
        <p className="text-xs text-muted mt-0.5">{note} {!on && hint}</p></div>
    </li>
  );
}
