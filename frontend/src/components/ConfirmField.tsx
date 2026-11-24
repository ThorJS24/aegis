import { useQuery } from "@tanstack/react-query";
import { Fingerprint, KeyRound, Mail, MessageSquare, ShieldCheck, Smartphone } from "lucide-react";
import { type FormEvent, useEffect, useState } from "react";
import { get, post } from "../lib/api";
import { type GetOptions, getPasskey, passkeyMessage, passkeysSupported } from "../lib/webauthn";
import { Button, cx, Input, Label, Modal } from "./ui";

/** What the server puts in front of a confirmation token. A password never needs to be typed in this form. */
export const CONFIRM_PREFIX = "aegis-confirm:";
type Method = "password" | "passkey" | "totp" | "email" | "sms";
interface MethodInfo { id: Method; label: string; hint: string }
interface Methods { sso: boolean; methods: MethodInfo[] }

const ICON = { password: KeyRound, passkey: Fingerprint, totp: Smartphone, email: Mail, sms: MessageSquare } as const;
const SHORT: Record<Method, string> = { password: "your password", passkey: "a passkey", totp: "your authenticator app", email: "an e-mail code", sms: "a phone code" };

/**
 * The step in front of a sensitive action. It looks like the password box it replaces, and under it is "Use another way to confirm": a pop-up that
 * offers every way this account has, so losing the password (or preferring a passkey) never blocks a backup, a key change or a deletion. Choosing a
 * way proves it to the server, which hands back a single-use token; the token goes in `value` where the password used to, so the form around this
 * does not change.
 */
export function ConfirmField({ id, label, hint, value, onChange, autoFocus }: { id: string; label: string; hint?: string; value: string; onChange: (v: string) => void; autoFocus?: boolean }) {
  const [open, setOpen] = useState(false);
  const [how, setHow] = useState<Method | null>(null);
  const confirmed = value.startsWith(CONFIRM_PREFIX);
  return (
    <div>
      <Label htmlFor={id} hint={hint}>{label}</Label>
      {confirmed ? (
        <div className="flex items-center gap-2 h-9 rounded-lg border border-low/50 bg-low/5 px-3 text-sm" role="status" title="This confirmation works for one action">
          <ShieldCheck size={15} className="text-low shrink-0" aria-hidden />
          <span className="min-w-0 truncate">Confirmed with {how ? SHORT[how] : "another way"}</span>
          <button type="button" className="ml-auto text-xs text-brand hover:underline shrink-0" onClick={() => { onChange(""); setHow(null); }}>Change</button>
        </div>
      ) : (
        <>
          <Input id={id} type="password" autoComplete="current-password" value={value} onChange={(e) => onChange(e.target.value)} maxLength={200} autoFocus={autoFocus} />
          <button type="button" className="mt-1.5 text-xs text-brand hover:underline" onClick={() => setOpen(true)}>Use another way to confirm</button>
        </>
      )}
      <ConfirmDialog open={open} onClose={() => setOpen(false)} onDone={(token, method) => { onChange(token); setHow(method); setOpen(false); }} />
    </div>
  );
}

/** The pop-up itself: pick a way, do it, and get a token. Also usable on its own. */
export function ConfirmDialog({ open, onClose, onDone }: { open: boolean; onClose: () => void; onDone: (token: string, method: Method) => void }) {
  const q = useQuery({ queryKey: ["confirm-methods"], queryFn: () => get<Methods>("/api/auth/confirm/methods"), enabled: open, staleTime: 0 });
  const [pick, setPick] = useState<Method | null>(null);
  useEffect(() => { if (!open) setPick(null); }, [open]);
  const methods = (q.data?.methods ?? []).filter((m) => m.id !== "passkey" || passkeysSupported());
  return (
    <Modal open={open} onClose={onClose} title="Confirm it's you" width={460}>
      {q.isLoading && <p className="text-sm text-muted">Checking what you can use…</p>}
      {q.data?.sso && methods.length === 0 && <p className="text-sm text-muted leading-relaxed">You sign in through single sign-on, so there is nothing more to confirm here.</p>}
      {pick === null && methods.length > 0 && (
        <div>
          <p className="text-sm text-muted leading-relaxed">Choose how you want to prove it. Any one of these is enough.</p>
          <ul className="mt-3 space-y-2">
            {methods.map((m) => {
              const I = ICON[m.id];
              return (
                <li key={m.id}>
                  <button type="button" onClick={() => setPick(m.id)} className="w-full flex items-center gap-3 rounded-xl border border-line bg-surface hover:bg-surface2 px-3.5 py-3 text-left transition-colors">
                    <span className="size-9 rounded-lg bg-surface2 grid place-items-center text-muted shrink-0"><I size={17} /></span>
                    <span className="min-w-0"><span className="block text-sm font-medium">{m.label}</span><span className="block text-xs text-muted mt-0.5">{m.hint}</span></span>
                  </button>
                </li>
              );
            })}
          </ul>
        </div>
      )}
      {pick && <Way method={pick} info={methods.find((m) => m.id === pick)} onBack={() => setPick(null)} onDone={(t) => onDone(t, pick)} />}
    </Modal>
  );
}

/** One way, carried out. A wrong answer says so and stays here; the way back to the list is always one click. */
function Way({ method, info, onBack, onDone }: { method: Method; info?: MethodInfo; onBack: () => void; onDone: (token: string) => void }) {
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [sent, setSent] = useState<string | null>(null);
  const confirm = async (extra: object = {}) => {
    setBusy(true); setError("");
    try { const r = await post<{ token: string }>("/api/auth/confirm", { method, code, ...extra }); onDone(r.token); }
    catch (e) { setError(method === "passkey" ? passkeyMessage(e) : (e as Error).message); }
    finally { setBusy(false); }
  };
  const send = async () => {
    setBusy(true); setError("");
    try { const r = await post<{ sent_to?: string }>("/api/auth/confirm/start", { method }); setSent(r.sent_to ?? "you"); }
    catch (e) { setError((e as Error).message); }
    finally { setBusy(false); }
  };
  const passkey = async () => {
    setBusy(true); setError("");
    try {
      const o = await post<{ token: string; options: GetOptions }>("/api/auth/confirm/start", { method: "passkey" });
      const credential = await getPasskey(o.options);
      const r = await post<{ token: string }>("/api/auth/confirm", { method: "passkey", token: o.token, credential });
      onDone(r.token);
    } catch (e) { setError(passkeyMessage(e)); } finally { setBusy(false); }
  };
  // a passkey or a code by e-mail or phone starts on its own as soon as it is chosen; a password or app code waits to be typed
  // biome-ignore lint/correctness/useExhaustiveDependencies: runs once when the way is chosen
  useEffect(() => { if (method === "passkey") passkey(); else if (method === "email" || method === "sms") send(); }, []);
  const submit = (e: FormEvent) => { e.preventDefault(); confirm(); };
  const Icon = ICON[method];
  return (
    <div>
      <div className="flex items-center gap-3"><span className="size-9 rounded-lg bg-surface2 grid place-items-center text-muted"><Icon size={17} /></span><div><div className="text-sm font-medium">{info?.label}</div><div className="text-xs text-muted">{info?.hint}</div></div></div>
      {method === "passkey" ? (
        <div className="mt-4 space-y-3">
          <p className="text-sm text-muted leading-relaxed">{busy ? "Waiting for your passkey. Your browser or password manager will ask you to approve." : "Approve it when your browser or password manager asks."}</p>
          {!busy && <Button variant="primary" icon={<Fingerprint size={15} />} onClick={passkey}>Try the passkey again</Button>}
        </div>
      ) : (
        <form onSubmit={submit} className="mt-4 space-y-3">
          {(method === "email" || method === "sms") && !sent ? (
            <p className="text-sm text-muted">{busy ? "Sending the code…" : "No code has been sent yet."}</p>
          ) : (
            <div>
              <Label htmlFor="cf-code" hint={method === "totp" ? "or a backup code" : method === "password" ? undefined : sent ? `sent to ${sent}` : undefined}>{method === "password" ? "Your password" : "Code"}</Label>
              <Input id="cf-code" type={method === "password" ? "password" : "text"} inputMode={method === "password" ? undefined : "numeric"} autoComplete={method === "password" ? "current-password" : "one-time-code"} value={code} onChange={(e) => setCode(e.target.value)} maxLength={method === "password" ? 200 : 20} autoFocus required />
            </div>
          )}
          <div className="flex items-center gap-2">
            <Button type="submit" variant="primary" loading={busy} disabled={!code.trim()}>Confirm</Button>
            {(method === "email" || method === "sms") && <Button type="button" variant="ghost" onClick={send} disabled={busy}>Send a new code</Button>}
          </div>
        </form>
      )}
      {error && <p role="alert" className={cx("text-sm text-crit mt-3 leading-relaxed")}>{error}</p>}
      <button type="button" className="mt-4 text-xs text-brand hover:underline" onClick={onBack}>Choose another way</button>
    </div>
  );
}
