// biome-ignore-all lint/suspicious/noArrayIndexKey: these lists are built in place and never reordered or filtered while shown, and their items have no identity of their own, so the position is the key
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { QRCodeSVG } from "qrcode.react";
import { Building2, Check, Circle, Cloud, Copy, Cpu, Eye, EyeOff, Fingerprint, GraduationCap, HeartPulse, KeyRound, LogOut, ShieldCheck, Store } from "lucide-react";
import { useEffect, useRef, useState, type FormEvent, type ReactNode } from "react";
import { Logo } from "../components/Brand";
import { MfaStep, type MfaInfo } from "../components/MfaStep";
import { Passkeys } from "../components/Passkeys";
import { SignInMethods } from "../components/SignInMethods";
import { Button, cx, Input, Label, Modal, Toggle, useToast, GroupLabel } from "../components/ui";
import { ApiError, get, post, setCsrf } from "../lib/api";
import { type GetOptions, forgetPasskey, getPasskey, passkeyMessage, passkeysSupported } from "../lib/webauthn";
import type { Me } from "../lib/types";

export function Shell({ children, wide }: { children: ReactNode; wide?: boolean }) {
  return (
    <div className="min-h-full grid lg:grid-cols-[minmax(0,5fr)_minmax(0,6fr)]">
      <div className="hidden lg:flex flex-col justify-between p-12 bg-surface border-r border-line">
        <div className="flex items-center gap-2.5"><Logo size={30} /><span className="text-lg font-semibold tracking-tight">Aegis</span></div>
        <div className="max-w-md">
          <h2 className="text-3xl font-semibold tracking-tight leading-tight">Know your risks, prove your controls, respond on time.</h2>
          <p className="text-muted mt-4 leading-relaxed">
            A security and privacy framework for a small organisation: risk register, control assessment, Indian legal mapping, response procedures,
            and a live SIEM that checks it all against what is actually happening.
          </p>
          <ul className="mt-8 space-y-3 text-sm">
            {[
              [Cloud, "Cloud, IoT, network, e-mail and e-commerce risks"],
              [ShieldCheck, "DPDP Act, IT Act, CERT-In and PCI DSS obligations"],
              [Cpu, "Detections mapped to MITRE ATT&CK, with 6-hour and 72-hour reporting clocks"],
            ].map(([Icon, text], i) => {
              const I = Icon as typeof Cloud;
              return <li key={i} className="flex items-start gap-3"><I size={17} className="text-muted mt-0.5 shrink-0" /><span>{text as string}</span></li>;
            })}
          </ul>
        </div>
        <p className="text-xs text-muted">System Security (IT845E02) · CIA 3 mini project</p>
      </div>
      <div className="grid place-items-center p-6 sm:p-10">
        <div className={cx("w-full", wide ? "max-w-[520px]" : "max-w-[380px]")}>
          <div className="lg:hidden flex items-center gap-2.5 mb-8"><Logo size={28} /><span className="text-lg font-semibold tracking-tight">Aegis</span></div>
          {children}
        </div>
      </div>
    </div>
  );
}

function CodeInput({ onComplete, busy }: { onComplete: (code: string) => void; busy?: boolean }) {
  const [v, setV] = useState("");
  const ref = useRef<HTMLInputElement>(null);
  useEffect(() => ref.current?.focus(), []);
  return (
    <input ref={ref} value={v} inputMode="numeric" autoComplete="one-time-code" maxLength={6} aria-label="6-digit code" disabled={busy}
      onChange={(e) => { const d = e.target.value.replace(/\D/g, "").slice(0, 6); setV(d); if (d.length === 6) onComplete(d); }}
      placeholder="000000"
      className="w-full h-14 rounded-lg border border-line bg-surface text-center text-2xl font-mono tracking-[0.5em] pl-[0.5em] outline-none focus:border-brand disabled:opacity-60" />
  );
}

/* ----------------------------------------------------------------- login */
export function Login({ onAuthed }: { onAuthed: (me: Me) => void }) {
  const [step, setStep] = useState<"creds" | "mfa">("creds");
  const [info, setInfo] = useState<MfaInfo>({ methods: ["totp"] });
  const [sso, setSso] = useState<{ enabled: boolean; label: string } | null>(null);
  useEffect(() => {
    get<{ enabled: boolean; label: string }>("/api/auth/sso/status").then(setSso).catch(() => setSso(null));
    const q = new URLSearchParams(window.location.search);
    if (q.get("sso_error")) { setError(q.get("sso_error")!.slice(0, 200)); window.history.replaceState({}, "", window.location.pathname); }
  }, []);
  const passkey = async () => {
    setBusy(true); setError("");
    try {
      const o = await post<{ token: string; options: GetOptions }>("/api/auth/passkeys/login/options");
      const credential = await getPasskey(o.options);
      let r: { user: Me };
      try { r = await post<{ user: Me }>("/api/auth/passkeys/login/verify", { token: o.token, credential }); }
      catch (e) {  // the server does not know this passkey: ask the browser to forget it so it stops being offered
        if (/does not have/.test((e as Error).message)) forgetPasskey(String((credential as { id?: string }).id ?? ""), window.location.hostname);
        throw e;
      }
      setCsrf(r.user.csrf); onAuthed(r.user);
    } catch (err) { setError(passkeyMessage(err)); } finally { setBusy(false); }
  };
  const [other, setOther] = useState(false);
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [show, setShow] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true); setError("");
    try {
      const r = await post<(MfaInfo & { mfa_required: boolean; user?: Me })>("/api/auth/login", { username, password });
      if (r.mfa_required) { setInfo({ methods: r.methods ?? ["totp"], risk: r.risk, remember_days: r.remember_days, email_to: r.email_to }); setStep("mfa"); }
      else if (r.user) { setCsrf(r.user.csrf); onAuthed(r.user); }
    } catch (err) { setError((err as Error).message); } finally { setBusy(false); }
  };
  return (
    <Shell>
      {step === "creds" ? (
        <>
        <form onSubmit={submit} className="space-y-5">
          <div><h1 className="text-2xl font-semibold tracking-tight">Sign in</h1><p className="text-sm text-muted mt-1.5">Use your Aegis account.</p></div>
          <div><Label htmlFor="u">Username</Label><Input id="u" value={username} onChange={(e) => setUsername(e.target.value)} autoComplete="username" autoFocus required /></div>
          <div>
            <Label htmlFor="p">Password</Label>
            <div className="relative">
              <Input id="p" type={show ? "text" : "password"} value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" required className="pr-10" />
              <button type="button" onClick={() => setShow(!show)} aria-label={show ? "Hide password" : "Show password"} className="absolute right-2 top-1/2 -translate-y-1/2 size-7 grid place-items-center rounded text-muted hover:text-ink">{show ? <EyeOff size={15} /> : <Eye size={15} />}</button>
            </div>
          </div>
          {error && <p role="alert" className="text-sm text-crit">{error}</p>}
          <Button type="submit" variant="primary" className="w-full" loading={busy}>Sign in</Button>
          <button type="button" onClick={() => setOther(true)} className="block w-full text-center text-sm text-brand hover:underline">Other ways to sign in</button>
          {(passkeysSupported() || sso?.enabled) && (
            <div className="space-y-2.5 pt-1">
              <div className="flex items-center gap-3 text-xs text-muted"><span className="h-px flex-1 bg-line" />or<span className="h-px flex-1 bg-line" /></div>
              {passkeysSupported() && <Button type="button" className="w-full" icon={<Fingerprint size={15} />} onClick={passkey} disabled={busy}>Sign in with a passkey</Button>}
              {sso?.enabled && <a href="/api/auth/sso/start" className="block"><Button type="button" className="w-full" icon={<Building2 size={15} />}>Continue with {sso.label}</Button></a>}
            </div>
          )}
        </form>
        <Modal open={other} onClose={() => setOther(false)} title="Other ways to sign in" width={460}>
          <p className="text-sm text-muted leading-relaxed">You do not have to use a password. Choose what suits you.</p>
          <ul className="mt-3 space-y-2">
            {passkeysSupported() && <li><button type="button" onClick={() => { setOther(false); passkey(); }} className="w-full flex items-center gap-3 rounded-xl border border-line bg-surface hover:bg-surface2 px-3.5 py-3 text-left transition-colors"><span className="size-9 rounded-lg bg-surface2 grid place-items-center text-muted shrink-0"><Fingerprint size={17} /></span><span><span className="block text-sm font-medium">A passkey</span><span className="block text-xs text-muted mt-0.5">Your fingerprint, face, PIN or security key. No username, password or code to type.</span></span></button></li>}
            {sso?.enabled && <li><a href="/api/auth/sso/start" className="w-full flex items-center gap-3 rounded-xl border border-line bg-surface hover:bg-surface2 px-3.5 py-3 text-left transition-colors"><span className="size-9 rounded-lg bg-surface2 grid place-items-center text-muted shrink-0"><Building2 size={17} /></span><span><span className="block text-sm font-medium">{sso.label}</span><span className="block text-xs text-muted mt-0.5">Sign in with your organisation's account.</span></span></a></li>}
            <li><button type="button" onClick={() => { setOther(false); document.getElementById("u")?.focus(); }} className="w-full flex items-center gap-3 rounded-xl border border-line bg-surface hover:bg-surface2 px-3.5 py-3 text-left transition-colors"><span className="size-9 rounded-lg bg-surface2 grid place-items-center text-muted shrink-0"><KeyRound size={17} /></span><span><span className="block text-sm font-medium">Username and password</span><span className="block text-xs text-muted mt-0.5">Then a code from your authenticator app, an e-mail or your phone, or a recovery code.</span></span></button></li>
          </ul>
          <div className="mt-4 rounded-lg bg-surface2 p-3.5 text-xs text-muted leading-relaxed"><span className="font-medium text-ink">Cannot use any of these?</span> If you forgot your password, another administrator can set a new one for you. If you lost your codes, enter your password and choose that you cannot use them: another administrator can vouch for you. Once you are in, add a passkey under Settings, Account, so neither can lock you out again.</div>
        </Modal>
        </>
      ) : (
        <MfaStep info={info} onBack={() => { setStep("creds"); setError(""); }} onAuthed={onAuthed} />
      )}
    </Shell>
  );
}

/* ----------------------------------------------------------------- setup */
const KIND_ICON = { college: GraduationCap, retailer: Store, clinic: HeartPulse };
const RULES: [string, (p: string, u: string) => boolean][] = [
  ["10 or more characters", (p) => p.length >= 10],
  ["Upper and lower case letters", (p) => /[a-z]/.test(p) && /[A-Z]/.test(p)],
  ["A digit and a symbol", (p) => /\d/.test(p) && /[^A-Za-z0-9]/.test(p)],
  ["Does not contain the username", (p, u) => !u || !p.toLowerCase().includes(u.toLowerCase())],
];

export function Setup({ profiles, onAuthed }: { profiles: Record<string, { label: string; blurb: string }>; onAuthed: (me: Me) => void }) {
  const [step, setStep] = useState(0);
  const [kind, setKind] = useState<"college" | "retailer" | "clinic">("college");
  const [org, setOrg] = useState("");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [demo, setDemo] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  const passOk = RULES.every(([, f]) => f(password, username));
  const canNext = step === 0 || (step === 1 && org.trim().length >= 2 && /^[A-Za-z0-9_.-]{3,32}$/.test(username) && passOk);

  const finish = async () => {
    setBusy(true); setError("");
    try {
      const me = await post<Me>("/api/auth/setup", { username, password, org_name: org, kind, demo });
      setCsrf(me.csrf); onAuthed(me);
    } catch (err) { setError((err as Error).message); setBusy(false); }
  };

  return (
    <Shell wide>
      <div className="flex gap-1.5 mb-6" role="img" aria-label={`Step ${step + 1} of 3`}>
        {[0, 1, 2].map((i) => <span key={i} className={cx("h-1 flex-1 rounded-full", i <= step ? "bg-brand" : "bg-line")} />)}
      </div>
      {step === 0 && (
        <div className="space-y-5">
          <div><h1 className="text-2xl font-semibold tracking-tight">Set up Aegis</h1><p className="text-sm text-muted mt-1.5">What kind of organisation are you protecting? This selects the risks and laws that apply. You can change it later.</p></div>
          <div className="space-y-2.5">
            {Object.entries(profiles).map(([k, p]) => {
              const Icon = KIND_ICON[k as keyof typeof KIND_ICON];
              const on = kind === k;
              return (
                <button type="button" key={k} onClick={() => setKind(k as typeof kind)} aria-pressed={on}
                  className={cx("w-full flex items-start gap-4 p-4 rounded-xl border text-left transition-colors", on ? "border-brand bg-brand/5" : "border-line hover:bg-surface")}>
                  <span className={cx("size-10 rounded-lg grid place-items-center shrink-0", on ? "bg-brand text-[var(--on-brand)]" : "bg-surface2 text-muted")}><Icon size={19} /></span>
                  <span className="flex-1"><span className="block font-medium">{p.label}</span><span className="block text-sm text-muted mt-0.5">{p.blurb}</span></span>
                  <span className={cx("size-5 rounded-full border grid place-items-center mt-1", on ? "bg-brand border-brand text-[var(--on-brand)]" : "border-line")}>{on && <Check size={12} strokeWidth={3} />}</span>
                </button>
              );
            })}
          </div>
        </div>
      )}
      {step === 1 && (
        <div className="space-y-5">
          <div><h1 className="text-2xl font-semibold tracking-tight">Organisation and administrator</h1><p className="text-sm text-muted mt-1.5">The administrator must enable two-step verification on first sign-in.</p></div>
          <div><Label htmlFor="o">Organisation name</Label><Input id="o" value={org} onChange={(e) => setOrg(e.target.value)} placeholder={kind === "college" ? "Northbridge College" : kind === "retailer" ? "Kerala Spice Co." : "Lakeview Clinic"} autoFocus /></div>
          <div className="grid sm:grid-cols-2 gap-4">
            <div><Label htmlFor="su">Administrator username</Label><Input id="su" value={username} onChange={(e) => setUsername(e.target.value)} autoComplete="username" /></div>
            <div><Label htmlFor="sp">Password</Label><Input id="sp" type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="new-password" /></div>
          </div>
          <ul className="grid sm:grid-cols-2 gap-x-4 gap-y-1.5 text-sm">
            {RULES.map(([label, f]) => {
              const ok = f(password, username);
              return <li key={label} className={cx("flex items-center gap-2", ok ? "text-low" : "text-muted")}>{ok ? <Check size={14} /> : <Circle size={14} />}{label}</li>;
            })}
          </ul>
        </div>
      )}
      {step === 2 && (
        <div className="space-y-5">
          <div><h1 className="text-2xl font-semibold tracking-tight">Ready to launch</h1><p className="text-sm text-muted mt-1.5">Review and create your workspace.</p></div>
          <div className="card divide-y divide-line text-sm">
            {[["Organisation", org], ["Type", profiles[kind].label], ["Administrator", username]].map(([k, v]) => (
              <div key={k} className="flex justify-between px-4 py-3"><span className="text-muted">{k}</span><span className="font-medium">{v}</span></div>
            ))}
          </div>
          <div className="flex items-start justify-between gap-4 p-4 rounded-xl border border-line">
            <div><div className="font-medium">Load sample assessment and live events</div><p className="text-sm text-muted mt-0.5">Fills the questionnaire with realistic answers and starts the event simulator so every screen has data. Turn off to start empty.</p></div>
            <Toggle checked={demo} onChange={setDemo} label="Load sample data" />
          </div>
          {error && <p role="alert" className="text-sm text-crit">{error}</p>}
        </div>
      )}
      <div className="flex justify-between mt-8">
        <Button variant="ghost" onClick={() => setStep(step - 1)} disabled={step === 0 || busy}>Back</Button>
        {step < 2 ? <Button variant="primary" onClick={() => setStep(step + 1)} disabled={!canNext}>Continue</Button>
          : <Button variant="primary" onClick={finish} loading={busy}>Create workspace</Button>}
      </div>
    </Shell>
  );
}

/* ----------------------------------------------------------- MFA enrolment */
export function MfaEnroll({ onDone, title = true }: { onDone: () => void; title?: boolean }) {
  const toast = useToast();
  const [info, setInfo] = useState<{ secret: string; uri: string } | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const started = useRef(false);

  useEffect(() => {
    if (started.current) return;
    started.current = true;
    post<{ secret: string; uri: string }>("/api/auth/mfa/setup").then(setInfo).catch((e) => setError((e as Error).message));
  }, []);

  const [codes, setCodes] = useState<string[] | null>(null);
  const enable = async (code: string) => {
    setBusy(true); setError("");
    try { const r = await post<{ backup_codes: string[] }>("/api/auth/mfa/enable", { code }); setCodes(r.backup_codes); toast("Two-step verification enabled", "ok"); }
    catch (e) { setError((e as Error).message); setBusy(false); }
  };
  if (codes) return <RecoveryCodes codes={codes} onDone={onDone} />;

  return (
    <div className="space-y-5">
      {title && <div><h2 className="text-xl font-semibold tracking-tight">Turn on two-step verification</h2><p className="text-sm text-muted mt-1.5">Scan the code with an authenticator app (Google Authenticator, Microsoft Authenticator, Authy), then enter the 6-digit code it shows.</p></div>}
      {info ? (
        <div className="flex flex-wrap items-center gap-6">
          <div className="p-3 bg-white rounded-xl border border-line"><QRCodeSVG value={info.uri} size={164} level="M" /></div>
          <div className="min-w-0 flex-1 space-y-3">
            <div>
              <div className="text-xs text-muted mb-1">Can't scan? Enter this key manually</div>
              <div className="flex items-center gap-2">
                <code className="font-mono text-sm px-2.5 h-9 grid items-center rounded-lg bg-surface2 border border-line break-all">{info.secret.match(/.{1,4}/g)?.join(" ")}</code>
                <button type="button" onClick={() => { navigator.clipboard?.writeText(info.secret); toast("Key copied", "ok"); }} aria-label="Copy key" className="size-9 grid place-items-center rounded-lg border border-line hover:bg-surface2 text-muted"><Copy size={14} /></button>
              </div>
            </div>
            <div><GroupLabel>Verification code</GroupLabel><CodeInput onComplete={enable} busy={busy} /></div>
          </div>
        </div>
      ) : <div className="skeleton h-44" />}
      {error && <p role="alert" className="text-sm text-crit">{error}</p>}
    </div>
  );
}

export function MfaGate({ me }: { me: Me }) {
  const qc = useQueryClient();
  const refresh = () => qc.invalidateQueries({ queryKey: ["me"] });
  const logout = async () => { try { await post("/api/auth/logout"); } catch { /* ignore */ } setCsrf(""); qc.clear(); window.location.href = "/"; };
  return (
    <Shell wide>
      <div className="flex items-center justify-between mb-6">
        <span className="text-sm text-muted">Signed in as <span className="text-ink font-medium">{me.username}</span></span>
        <button type="button" onClick={logout} className="text-sm text-muted hover:text-ink inline-flex items-center gap-1.5"><LogOut size={14} />Sign out</button>
      </div>
      {me.mfa_required && <p className="text-sm text-muted mb-5 leading-relaxed" role="note">Your organisation requires <span className="text-ink font-medium">{me.mfa_required}</span> sign-in for your role{me.mfa_strength && me.mfa_strength !== "none" ? <>, and you currently have <span className="text-ink font-medium">{me.mfa_strength}</span></> : null}.</p>}
      {me.mfa_required !== "phishing-resistant" && <MfaEnroll onDone={refresh} />}
      <div className={me.mfa_required === "phishing-resistant" ? "" : "mt-8 pt-6 border-t border-line"}><div className="text-xs text-muted mb-3">{me.mfa_required === "phishing-resistant" ? "Add a passkey or security key" : "Or skip the authenticator app and use a passkey instead"}</div><Passkeys onChange={refresh} /></div>
      {me.mfa_required === "weak" && <div className="mt-8 pt-6 border-t border-line"><SignInMethods compact /></div>}
    </Shell>
  );
}

export function useSetupStatus() {
  return useQuery({ queryKey: ["status"], queryFn: () => get<{ setup_needed: boolean; profiles: Record<string, { label: string; blurb: string }> }>("/api/auth/status"), staleTime: 30_000, retry: (n, e) => !(e instanceof ApiError) && n < 2 });
}

export function RecoveryCodes({ codes, onDone }: { codes: string[]; onDone: () => void }) {
  const toast = useToast();
  const [saved, setSaved] = useState(false);
  const text = codes.join("\n");
  return (
    <div className="space-y-5">
      <div><h2 className="text-xl font-semibold tracking-tight">Save your recovery codes</h2>
        <p className="text-sm text-muted mt-1.5">If you lose your phone, each of these codes signs you in once. They are shown only now and stored as hashes. Keep them somewhere safe, away from your phone.</p></div>
      <ul className="grid grid-cols-2 gap-2 font-mono text-sm">{codes.map((c) => <li key={c} className="px-3 py-2 rounded-lg bg-surface2 border border-line text-center">{c}</li>)}</ul>
      <div className="flex flex-wrap gap-2">
        <Button icon={<Copy size={14} />} onClick={() => { navigator.clipboard?.writeText(text); toast("Codes copied", "ok"); }}>Copy</Button>
        <Button onClick={() => { const a = document.createElement("a"); a.href = URL.createObjectURL(new Blob([text + "\n"], { type: "text/plain" })); a.download = "aegis-recovery-codes.txt"; a.click(); }}>Download</Button>
      </div>
      <label className="flex items-center gap-3 text-sm"><input type="checkbox" checked={saved} onChange={(e) => setSaved(e.target.checked)} className="size-4 accent-[var(--brand)]" />I have saved these codes</label>
      <Button variant="primary" disabled={!saved} onClick={onDone}>Continue</Button>
    </div>
  );
}

export function ForceChange({ me }: { me: Me }) {
  const qc = useQueryClient();
  const toast = useToast();
  const [cur, setCur] = useState("");
  const [next, setNext] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const ok = RULES.every(([, f]) => f(next, me.username));
  const submit = async (e: FormEvent) => {
    e.preventDefault(); setBusy(true); setError("");
    try { await post("/api/auth/password", { current: cur, new: next }); toast("Password changed", "ok"); qc.invalidateQueries({ queryKey: ["me"] }); }
    catch (err) { setError((err as Error).message); } finally { setBusy(false); }
  };
  return (
    <Shell>
      <form onSubmit={submit} className="space-y-5">
        <div><h1 className="text-2xl font-semibold tracking-tight">Choose a new password</h1><p className="text-sm text-muted mt-1.5">An administrator reset your password. Set your own before continuing.</p></div>
        <div><Label htmlFor="cp">Temporary password</Label><Input id="cp" type="password" value={cur} onChange={(e) => setCur(e.target.value)} autoComplete="current-password" required /></div>
        <div><Label htmlFor="np2">New password</Label><Input id="np2" type="password" value={next} onChange={(e) => setNext(e.target.value)} autoComplete="new-password" required /></div>
        <ul className="grid gap-1.5 text-sm">{RULES.map(([label, f]) => { const good = f(next, me.username); return <li key={label} className={cx("flex items-center gap-2", good ? "text-low" : "text-muted")}>{good ? <Check size={14} /> : <Circle size={14} />}{label}</li>; })}</ul>
        {error && <p role="alert" className="text-sm text-crit">{error}</p>}
        <Button type="submit" variant="primary" className="w-full" loading={busy} disabled={!ok || !cur}>Change password</Button>
      </form>
    </Shell>
  );
}
