import { CodeTimer } from "./CodeTimer";
import { Check, ChevronLeft, KeyRound, LifeBuoy, Mail, MessageSquare, Smartphone, X } from "lucide-react";
import { useEffect, useRef, useState, type ReactNode } from "react";
import { ApiError, get, post, setCsrf } from "../lib/api";
import type { Me } from "../lib/types";
import { Button, cx, Input, useToast } from "./ui";

export interface MfaInfo { methods: string[]; risk?: { level: string; reasons: string[] }; remember_days?: number; email_to?: string; phone_to?: string }
type Method = "totp" | "email" | "sms" | "push" | "backup";
const LABEL: Record<Method, { text: string; icon: ReactNode }> = {
  totp: { text: "Authenticator", icon: <KeyRound size={14} /> }, email: { text: "E-mail", icon: <Mail size={14} /> }, sms: { text: "Phone or Telegram", icon: <MessageSquare size={14} /> },
  push: { text: "Other device", icon: <Smartphone size={14} /> }, backup: { text: "Recovery code", icon: <LifeBuoy size={14} /> },
};

function SixDigits({ onComplete, busy }: { onComplete: (code: string) => void; busy?: boolean }) {
  const [v, setV] = useState("");
  const ref = useRef<HTMLInputElement>(null);
  useEffect(() => ref.current?.focus(), []);
  return (
    <input ref={ref} value={v} inputMode="numeric" autoComplete="one-time-code" maxLength={6} aria-label="6-digit code" disabled={busy}
      onChange={(e) => { const d = e.target.value.replace(/\D/g, "").slice(0, 6); setV(d); if (d.length === 6) onComplete(d); }} placeholder="000000"
      className="w-full h-14 rounded-lg border border-line bg-surface text-center text-2xl font-mono tracking-[0.5em] pl-[0.5em] outline-none focus:border-brand disabled:opacity-60" />
  );
}

/** The second step of signing in: every method the account has, the reason it was asked for, and a way out for someone who has lost them all. */
export function MfaStep({ info, onBack, onAuthed }: { info: MfaInfo; onBack: () => void; onAuthed: (me: Me) => void }) {
  const toast = useToast();
  const order: Method[] = ["totp", "push", "sms", "email", "backup"];
  const methods = order.filter((m) => info.methods.includes(m));
  const [method, setMethod] = useState<Method>(methods[0] ?? "backup");
  const [view, setView] = useState<"verify" | "recover">("verify");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [remember, setRemember] = useState(false);
  const [recoveryCode, setRecoveryCode] = useState("");
  const canRemember = (info.remember_days ?? 0) > 0 && view === "verify";

  const finish = (r: { user: Me; recovery_login?: boolean }) => {
    setCsrf(r.user.csrf);
    if (r.recovery_login) toast("You signed in with a recovery code. Your other devices were signed out. Review your sign-in methods under Settings.", "info");
    onAuthed(r.user);
  };
  const verify = async (code: string, m: string = method) => {
    setBusy(true); setError("");
    try { finish(await post<{ user: Me; recovery_login?: boolean }>("/api/auth/mfa", { code, method: m === "backup" ? "backup" : m, remember: canRemember && remember })); }
    catch (e) { if (!(m === "push" && (e as ApiError).status === 409)) setError((e as Error).message); } finally { setBusy(false); }
  };

  /* e-mail */
  const [sent, setSent] = useState<{ to: string; wait: number } | null>(null);
  const sendMail = async () => {
    setBusy(true); setError("");
    try { const r = await post<{ sent_to: string; resend_after: number }>("/api/auth/mfa/email/send"); setSent({ to: r.sent_to, wait: r.resend_after }); }
    catch (e) { setError((e as Error).message); } finally { setBusy(false); }
  };
  useEffect(() => { if (!sent || sent.wait <= 0) return; const t = setTimeout(() => setSent({ ...sent, wait: sent.wait - 1 }), 1000); return () => clearTimeout(t); }, [sent]);

  /* phone number */
  const [sentSms, setSentSms] = useState<{ to: string; wait: number; route: string; expires: number } | null>(null);
  const sendText = async () => {
    setBusy(true); setError("");
    try { const r = await post<{ sent_to: string; resend_after: number; route: string; expires_in: number }>("/api/auth/mfa/sms/send"); setSentSms({ to: r.sent_to, wait: r.resend_after, route: r.route, expires: Date.now() / 1000 + r.expires_in }); }
    catch (e) { setError((e as Error).message); } finally { setBusy(false); }
  };
  useEffect(() => { if (!sentSms || sentSms.wait <= 0) return; const t = setTimeout(() => setSentSms({ ...sentSms, wait: sentSms.wait - 1 }), 1000); return () => clearTimeout(t); }, [sentSms]);

  /* push with number matching */
  const [push, setPush] = useState<{ number: number; state: "waiting" | "denied" | "expired" } | null>(null);
  const startPush = async () => {
    setBusy(true); setError(""); setPush(null);
    try { const r = await post<{ number: number }>("/api/auth/mfa/push/start"); setPush({ number: r.number, state: "waiting" }); }
    catch (e) { setError((e as Error).message); } finally { setBusy(false); }
  };
  // biome-ignore lint/correctness/useExhaustiveDependencies: a request is made when the method or view changes, not whenever startPush is recreated
  useEffect(() => {
    if (method !== "push" || view !== "verify") { setPush(null); return; }
    void startPush();
  }, [method, view]);
  // biome-ignore lint/correctness/useExhaustiveDependencies: polling restarts only when the request state changes
  useEffect(() => {
    if (push?.state !== "waiting") return;
    const t = setInterval(async () => {
      try {
        const s = await get<{ status: string }>("/api/auth/mfa/push/status");
        if (s.status === "approved") { clearInterval(t); void verify("", "push"); }
        else if (s.status === "denied" || s.status === "expired") { clearInterval(t); setPush((p) => (p ? { ...p, state: s.status as "denied" | "expired" } : p)); }
      } catch { /* the next poll tries again */ }
    }, 2000);
    return () => clearInterval(t);
  }, [push?.state]);

  /* recovery by an administrator */
  const [rec, setRec] = useState<{ status: string } | null>(null);
  const [reason, setReason] = useState("");
  const askRecovery = async () => {
    setBusy(true); setError("");
    try { setRec(await post<{ status: string }>("/api/auth/mfa/recovery/request", { reason })); } catch (e) { setError((e as Error).message); } finally { setBusy(false); }
  };
  useEffect(() => {
    if (view !== "recover" || !rec || rec.status === "used") return;
    const t = setInterval(async () => { try { setRec(await get<{ status: string }>("/api/auth/mfa/recovery/status")); } catch { /* try again */ } }, 4000);
    return () => clearInterval(t);
  }, [view, rec]);

  const reasons = info.risk && info.risk.level !== "low" ? info.risk.reasons : [];
  return (
    <div className="space-y-5">
      <button type="button" onClick={onBack} className="text-sm text-muted hover:text-ink inline-flex items-center gap-1"><ChevronLeft size={15} />Back</button>
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">{view === "recover" ? "Get back into your account" : "Two-step verification"}</h1>
        <p className="text-sm text-muted mt-1.5">{view === "recover" ? "If you cannot use any of your methods, an administrator can approve a one-time recovery code for you." : "Confirm it is you. Choose how."}</p>
      </div>
      {reasons.length > 0 && view === "verify" && (
        <div className="rounded-lg border border-line bg-surface2 px-3 py-2.5 text-xs leading-relaxed" role="note"><span className="font-medium">We are asking because this sign-in looks different:</span><ul className="mt-1 list-disc pl-4 text-muted">{reasons.map((r) => <li key={r}>{r}</li>)}</ul></div>
      )}

      {view === "verify" && (<>
        {methods.length > 1 && (
          <div role="tablist" aria-label="Verification method" className="flex flex-wrap gap-1.5">
            {methods.map((m) => (
              <button key={m} type="button" role="tab" aria-selected={method === m} onClick={() => { setMethod(m); setError(""); }}
                className={cx("h-8 px-3 rounded-lg border text-xs font-medium inline-flex items-center gap-1.5 transition-colors", method === m ? "border-brand bg-brand/10 text-ink" : "border-line text-muted hover:text-ink hover:bg-surface2")}>{LABEL[m].icon}{LABEL[m].text}</button>
            ))}
          </div>
        )}
        {method === "totp" && (<div className="space-y-3"><p className="text-sm text-muted">Enter the 6-digit code from your authenticator app.</p><SixDigits onComplete={(c) => verify(c, "totp")} busy={busy} /></div>)}
        {method === "backup" && (
          <form onSubmit={(e) => { e.preventDefault(); void verify(recoveryCode.trim(), "backup"); }} className="space-y-3">
            <p className="text-sm text-muted">Enter one of your recovery codes. Each code works once.</p>
            <Input value={recoveryCode} onChange={(e) => setRecoveryCode(e.target.value)} placeholder="xxxxx-xxxxx" autoFocus maxLength={11} aria-label="Recovery code" className="font-mono text-center h-12 text-lg tracking-widest" />
            <Button type="submit" variant="primary" className="w-full" loading={busy}>Verify</Button>
          </form>
        )}
        {method === "email" && (
          <div className="space-y-3">
            {!sent ? (<><p className="text-sm text-muted">We will send a 6-digit code to {info.email_to || "your e-mail address"}.</p><Button variant="primary" className="w-full" loading={busy} icon={<Mail size={14} />} onClick={sendMail}>E-mail me a code</Button></>) : (
              <><p className="text-sm text-muted" role="status">Code sent to <span className="text-ink font-medium">{sent.to}</span>. It lasts a few minutes and works once.</p><SixDigits onComplete={(c) => verify(c, "email")} busy={busy} />
                <button type="button" disabled={sent.wait > 0 || busy} onClick={sendMail} className="text-sm text-brand hover:underline disabled:text-muted disabled:no-underline">{sent.wait > 0 ? `Send again in ${sent.wait}s` : "Send a new code"}</button></>
            )}
          </div>
        )}
        {method === "sms" && (
          <div className="space-y-3">
            {!sentSms ? (<><p className="text-sm text-muted">We will send a 6-digit code to {info.phone_to || "your phone"}.</p><Button variant="primary" className="w-full" loading={busy} icon={<MessageSquare size={14} />} onClick={sendText}>Text me a code</Button></>) : (
              <><p className="text-sm text-muted" role="status">Code sent to <span className="text-ink font-medium">{sentSms.to}</span>{sentSms.route === "telegram" ? " on Telegram" : sentSms.route === "callmebot" ? " on WhatsApp" : sentSms.route === "demo" ? " (demo mode: an administrator reads it in Settings, Sign-in policy)" : ""}. It lasts a few minutes and works once.</p><CodeTimer expires={sentSms.expires} /><SixDigits onComplete={(c) => verify(c, "sms")} busy={busy} />
                <button type="button" disabled={sentSms.wait > 0 || busy} onClick={sendText} className="text-sm text-brand hover:underline disabled:text-muted disabled:no-underline">{sentSms.wait > 0 ? `Send again in ${sentSms.wait}s` : "Send a new code"}</button></>
            )}
          </div>
        )}
        {method === "push" && (
          <div className="space-y-3" aria-live="polite">
            {!push && !error && <p className="text-sm text-muted">Contacting your other device…</p>}
            {push?.state === "waiting" && (<>
              <p className="text-sm text-muted">On a device where you are already signed in to Aegis, choose this number:</p>
              <div className="rounded-xl border border-line bg-surface2 py-6 text-center text-5xl font-semibold font-mono tracking-widest num" role="img" aria-label={`Number ${push.number}`}>{push.number}</div>
              <p className="text-xs text-muted text-center">Waiting for approval…</p></>)}
            {(push?.state === "denied" || push?.state === "expired") && (<><p className="text-sm text-crit" role="alert">{push.state === "denied" ? "The request was refused or the wrong number was chosen." : "The request timed out."}</p><Button className="w-full" onClick={startPush} loading={busy}>Send a new request</Button></>)}
          </div>
        )}
        {canRemember && <label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={remember} onChange={(e) => setRemember(e.target.checked)} />Remember this device for {info.remember_days} day{info.remember_days === 1 ? "" : "s"}</label>}
        {error && <p role="alert" className="text-sm text-crit">{error}</p>}
        <button type="button" onClick={() => { setView("recover"); setError(""); }} className="text-sm text-brand hover:underline">I cannot use any of these</button>
      </>)}

      {view === "recover" && (
        <div className="space-y-4">
          {!rec && (<><label htmlFor="rr" className="block text-xs font-medium text-muted">What happened? <span className="font-normal">(optional, the administrator sees it)</span></label>
            <Input id="rr" value={reason} onChange={(e) => setReason(e.target.value)} maxLength={300} placeholder="Lost my phone" />
            <Button variant="primary" className="w-full" loading={busy} onClick={askRecovery}>Ask an administrator</Button></>)}
          {rec?.status === "pending" && <p className="text-sm text-muted" role="status">Request sent. An administrator has to approve it, and cannot be you. This page checks every few seconds.</p>}
          {rec?.status === "approved" && (
            <form onSubmit={(e) => { e.preventDefault(); void verify(recoveryCode.trim(), "recovery"); }} className="space-y-3">
              <p className="text-sm flex items-center gap-1.5"><Check size={15} className="text-low" />Approved. Enter the one-time code you were given or e-mailed.</p>
              <Input value={recoveryCode} onChange={(e) => setRecoveryCode(e.target.value)} placeholder="xxxxx-xxxxx" autoFocus maxLength={11} aria-label="Recovery code" className="font-mono text-center h-12 text-lg tracking-widest" />
              <Button type="submit" variant="primary" className="w-full" loading={busy}>Sign in</Button>
            </form>
          )}
          {(rec?.status === "denied" || rec?.status === "expired") && <p className="text-sm text-crit flex items-center gap-1.5" role="alert"><X size={15} />{rec.status === "denied" ? "The request was declined." : "The code expired. Ask again."}</p>}
          {error && <p role="alert" className="text-sm text-crit">{error}</p>}
          <button type="button" onClick={() => { setView("verify"); setError(""); }} className="text-sm text-brand hover:underline">Back to the other methods</button>
        </div>
      )}
    </div>
  );
}
