import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Check, KeyRound, Lock, Plus, Trash2, Upload, X } from "lucide-react";
import { useEffect, useState } from "react";
import { Badge, Button, Card, CardHeader, cx, Input, Label, Modal, PageHeader, Segmented, Select, Skeleton, Toggle, useToast, GroupLabel } from "../components/ui";
import { ConfirmField } from "../components/ConfirmField";
import { AccessGovernance, ImportModal, InviteModal } from "../components/AccessAdmin";
import { PrivacyAdmin } from "../components/PrivacyRights";
import { Integrations } from "../components/Integrations";
import { AiSettings } from "../components/AiSettings";
import { ApiAccess, Webhooks } from "../components/ApiAccess";
import { Backups } from "../components/Backups";
import { KeysCard } from "../components/KeysCard";
import { CapacityCard } from "../components/CapacityCard";
import { StatusPageSettings } from "../components/StatusPageSettings";
import { RoleDashboards } from "../components/DashboardLayout";
import { SystemHealth } from "../components/SystemHealth";
import { HistoryButton, HistoryDrawer } from "../components/RecordHistory";
import { Trash } from "../components/Trash";
import { Passkeys } from "../components/Passkeys";
import { MailTemplates } from "../components/MailTemplates";
import { ProfilePage } from "../components/ProfilePage";
import { SessionsCard, YourDataCard } from "../components/ProfileCards";
import { SignInMethods } from "../components/SignInMethods";
import { SignInPolicy } from "../components/SignInPolicy";
import { usePrefs } from "../lib/prefs";
import { SsoSettings } from "../components/SsoSettings";
import { MfaEnroll, RecoveryCodes } from "./Auth";
import { del, get, patch, post, put } from "../lib/api";
import { dateOnly, dateTime } from "../lib/format";
import { useDemo, useMeta, useMySecurity } from "../lib/queries";
import type { Me, NotifySettings, Org, PostureCheck, Role, UserRow } from "../lib/types";

type Tab = "profile" | "sessions" | "mydata" | "methods" | "appearance" | "policy" | "security" | "org" | "users" | "access" | "privacy" | "notify" | "sso" | "ai" | "intel" | "api" | "health" | "data" | "backup" | "keys" | "capacity" | "trash" | "layout" | "status";

type Item = { id: Tab; label: string; need?: "analyst" | "admin" };
/** Grouped the way the main sidebar is: by what you are doing, not by what the code is called. Everything to do with
 * proving who you are (password, authenticator app, passkeys, e-mail codes, phone approval, remembered devices, sign-in
 * history) lives on one "Sign-in and security" tab, so nothing points a user to check "under Account" for a setting
 * that is actually on a different page. */
const GROUPS: { group: string; items: Item[] }[] = [
  { group: "Personal", items: [{ id: "profile", label: "Profile" }, { id: "methods", label: "Sign-in and security" }, { id: "appearance", label: "Appearance" }, { id: "sessions", label: "Sessions" }, { id: "mydata", label: "Your data" }, { id: "api", label: "API access" }] },
  { group: "Workspace", items: [{ id: "org", label: "Organisation profile", need: "analyst" }, { id: "layout", label: "Dashboard layout", need: "admin" }, { id: "status", label: "Status page", need: "admin" }, { id: "trash", label: "Recently deleted", need: "analyst" }] },
  { group: "Security", items: [{ id: "security", label: "Security posture" }, { id: "policy", label: "Sign-in policy", need: "admin" }, { id: "users", label: "Users and roles", need: "admin" }, { id: "access", label: "Access governance", need: "admin" }, { id: "privacy", label: "Privacy requests", need: "admin" }, { id: "sso", label: "Single sign-on", need: "admin" }, { id: "keys", label: "Encryption keys", need: "admin" }] },
  { group: "Integrations", items: [{ id: "intel", label: "Threat intelligence", need: "admin" }, { id: "ai", label: "AI assistant", need: "admin" }, { id: "notify", label: "Notifications and webhooks", need: "admin" }] },
  { group: "System", items: [{ id: "health", label: "System health", need: "admin" }, { id: "capacity", label: "Capacity", need: "admin" }, { id: "backup", label: "Backup and restore", need: "admin" }, { id: "data", label: "Demo data", need: "admin" }] },
];

export default function SettingsPage({ me }: { me: Me }) {
  const [tab, setTab] = useState<Tab>("profile");
  const allowed = (i: Item) => !i.need || me.role === "admin" || (i.need === "analyst" && me.role !== "viewer");
  const groups = GROUPS.map((g) => ({ ...g, items: g.items.filter(allowed) })).filter((g) => g.items.length > 0);
  return (
    <div className="space-y-6">
      <PageHeader title="Settings" sub="Your account, how the application protects itself, and who can do what." />
      <div className="grid lg:grid-cols-[13.5rem_minmax(0,1fr)] gap-6 items-start">
        <div className="lg:hidden"><Select aria-label="Settings section" value={tab} onChange={(e) => setTab(e.target.value as Tab)}>{groups.map((g) => <optgroup key={g.group} label={g.group}>{g.items.map((i) => <option key={i.id} value={i.id}>{i.label}</option>)}</optgroup>)}</Select></div>
        <nav aria-label="Settings sections" className="hidden lg:block lg:sticky lg:top-20 lg:max-h-[calc(100vh-6rem)] lg:overflow-y-auto lg:pr-1 space-y-4">
          <div role="tablist" aria-orientation="vertical" className="space-y-4">
            {groups.map((g) => (
              <div key={g.group} role="presentation">
                <div className="px-3 mb-1 text-[11px] uppercase tracking-wide text-muted">{g.group}</div>
                {g.items.map((i) => (
                  <button type="button" key={i.id} role="tab" aria-selected={tab === i.id} onClick={() => setTab(i.id)}
                    className={cx("w-full text-left h-8 px-3 rounded-lg text-sm transition-colors", tab === i.id ? "bg-brand/12 text-ink font-medium" : "text-muted hover:bg-surface2 hover:text-ink")}>{i.label}</button>
                ))}
              </div>
            ))}
          </div>
        </nav>
        <div className="min-w-0 space-y-6">
      {tab === "profile" && <ProfilePage me={me} go={(t) => setTab(t as Tab)} />}
      {tab === "sessions" && <SessionsCard />}
      {tab === "mydata" && <YourDataCard me={me} />}
      {tab === "methods" && <><AuthSettings me={me} /><SignInMethods /></>}
      {tab === "appearance" && <Appearance />}
      {tab === "policy" && <SignInPolicy />}
      {tab === "security" && <Posture />}
      {tab === "org" && <OrgForm />}
      {tab === "users" && <Users me={me} />}
      {tab === "access" && <AccessGovernance me={me} />}
      {tab === "privacy" && <PrivacyAdmin />}
      {tab === "notify" && <><Notifications /><Webhooks /><MailTemplates /></>}
      {tab === "sso" && <SsoSettings />}
      {tab === "ai" && <AiSettings />}
      {tab === "intel" && <Integrations />}
      {tab === "api" && <ApiAccess me={me} />}
      {tab === "health" && <SystemHealth />}
      {tab === "data" && <DataDemo />}
      {tab === "backup" && <Backups me={me} />}
      {tab === "keys" && <KeysCard me={me} />}
      {tab === "capacity" && <CapacityCard admin />}
      {tab === "status" && <StatusPageSettings />}
      {tab === "trash" && <Trash me={me} />}
      {tab === "layout" && <RoleDashboards me={me} />}
        </div>
      </div>
    </div>
  );
}

/* ---------------------------------------------------------------- account */
const RULES: [string, (p: string, u: string) => boolean][] = [
  ["10 or more characters", (p) => p.length >= 10], ["Upper and lower case letters", (p) => /[a-z]/.test(p) && /[A-Z]/.test(p)],
  ["A digit and a symbol", (p) => /\d/.test(p) && /[^A-Za-z0-9]/.test(p)], ["Does not contain your username", (p, u) => !u || !p.toLowerCase().includes(u.toLowerCase())],
];

function AuthSettings({ me }: { me: Me }) {
  const qc = useQueryClient();
  const toast = useToast();
  const { data: sec } = useMySecurity();
  const [cur, setCur] = useState("");
  const [next, setNext] = useState("");
  const [regen, setRegen] = useState(false);
  const [pw, setPw] = useState("");
  const [codes, setCodes] = useState<string[] | null>(null);
  const change = useMutation({
    mutationFn: () => post("/api/auth/password", { current: cur, new: next }),
    onSuccess: () => { setCur(""); setNext(""); toast("Password changed. Other devices were signed out.", "ok"); }, onError: (e) => toast((e as Error).message, "error"),
  });
  const gen = useMutation({
    mutationFn: () => post<{ backup_codes: string[] }>("/api/auth/mfa/backup-codes", { password: pw }),
    onSuccess: (r) => { setCodes(r.backup_codes); setRegen(false); setPw(""); qc.invalidateQueries({ queryKey: ["my-security"] }); }, onError: (e) => toast((e as Error).message, "error"),
  });
  const ok = RULES.every(([, f]) => f(next, me.username));
  return (
    <div className="grid lg:grid-cols-2 gap-4 items-start">
      <Card className="p-6">
        <h3 className="font-semibold">Change password</h3>
        <form onSubmit={(e) => { e.preventDefault(); change.mutate(); }} className="mt-4 space-y-4">
          <ConfirmField id="a1" label="Current password" value={cur} onChange={(v) => setCur(v)} />
          <div><Label htmlFor="a2">New password</Label><Input id="a2" type="password" value={next} onChange={(e) => setNext(e.target.value)} autoComplete="new-password" required /></div>
          <ul className="grid sm:grid-cols-2 gap-1.5 text-sm">{RULES.map(([l, f]) => { const g = f(next, me.username); return <li key={l} className={cx("flex items-center gap-2", g ? "text-low" : "text-muted")}>{g ? <Check size={14} /> : <X size={14} className="opacity-40" />}{l}</li>; })}</ul>
          <Button type="submit" variant="primary" loading={change.isPending} disabled={!ok || !cur}>Change password</Button>
        </form>
      </Card>
      <Card className="p-6">
        {me.mfa_enabled ? (
          <div>
            <div className="flex items-center gap-4"><span className="size-10 rounded-full bg-low/10 text-low grid place-items-center"><Check size={20} /></span>
              <div><div className="font-semibold">Two-step verification is on</div><p className="text-sm text-muted mt-0.5">Used codes cannot be replayed.</p></div></div>
            <div className="mt-6 pt-5 border-t border-line">
              <div className="flex items-center justify-between gap-3"><div><div className="text-sm font-medium">Recovery codes</div><div className="text-xs text-muted mt-0.5">{sec ? `${sec.backup_codes_left} of 10 unused` : "…"}</div></div>
                <Button size="sm" icon={<KeyRound size={13} />} onClick={() => setRegen(true)}>Generate new codes</Button></div>
              {sec && sec.backup_codes_left <= 2 && <p className="text-xs text-high mt-3">Running low. Generate a new set and store it safely.</p>}
            </div>
          </div>
        ) : <MfaEnroll onDone={() => { qc.invalidateQueries({ queryKey: ["me"] }); qc.invalidateQueries({ queryKey: ["my-security"] }); }} />}
      </Card>
      <Card className="p-6 lg:col-span-2"><Passkeys /></Card>
      <Modal open={regen} onClose={() => setRegen(false)} title="Generate new recovery codes">
        <form onSubmit={(e) => { e.preventDefault(); gen.mutate(); }} className="space-y-4">
          <p className="text-sm text-muted">Your current codes stop working. Confirm with your password.</p>
          <ConfirmField id="rp" label="Password" value={pw} onChange={(v) => setPw(v)} autoFocus />
          <div className="flex justify-end gap-2"><Button type="button" variant="ghost" onClick={() => setRegen(false)}>Cancel</Button><Button type="submit" variant="primary" loading={gen.isPending}>Generate</Button></div>
        </form>
      </Modal>
      <Modal open={!!codes} onClose={() => setCodes(null)} title="New recovery codes">{codes && <RecoveryCodes codes={codes} onDone={() => setCodes(null)} />}</Modal>
    </div>
  );
}

/* -------------------------------------------------------------- appearance */
function Appearance() {
  const [prefs, setPrefs] = usePrefs();
  return (
    <Card className="p-6">
      <h3 className="font-semibold">Display</h3>
      <p className="text-sm text-muted mt-1">Kept in this browser only.</p>
      <div className="mt-4 grid sm:grid-cols-3 gap-5">
        <div><div className="text-sm font-medium mb-2">Contrast</div><Segmented value={prefs.contrast} onChange={(v) => setPrefs({ contrast: v })} options={[{ value: "normal", label: "Standard" }, { value: "high", label: "High" }]} /></div>
        <div><div className="text-sm font-medium mb-2">Text size</div><Segmented value={prefs.text} onChange={(v) => setPrefs({ text: v })} options={[{ value: "normal", label: "Standard" }, { value: "large", label: "Large" }, { value: "larger", label: "Larger" }]} /></div>
        <div><div className="text-sm font-medium mb-2">Motion</div><Segmented value={prefs.motion} onChange={(v) => setPrefs({ motion: v })} options={[{ value: "normal", label: "Standard" }, { value: "reduce", label: "Reduced" }]} /></div>
      </div>
    </Card>
  );
}

/* ---------------------------------------------------------------- posture */
function Posture() {
  const { data, isLoading } = useQuery({ queryKey: ["posture"], queryFn: () => get<PostureCheck[]>("/api/security/posture") });
  return (
    <Card>
      <CardHeader title="Security posture" sub="The same controls the framework recommends, applied to Aegis itself" icon={<Lock size={16} />} />
      {isLoading ? <div className="p-5 pt-0 space-y-3">{[0, 1, 2, 3].map((i) => <Skeleton key={i} className="h-10" />)}</div> : (
        <ul className="divide-y divide-line border-t border-line">
          {data?.map((c) => (
            <li key={c.name} className="px-5 py-3.5 flex items-start gap-4">
              <span className={c.ok ? "text-low mt-0.5" : "text-med mt-0.5"}>{c.ok ? <Check size={17} /> : <X size={17} />}</span>
              <div className="flex-1 min-w-0"><div className="text-sm font-medium">{c.name}</div><div className="text-sm text-muted mt-0.5">{c.detail}</div></div>
              <Badge tone={c.ok ? "low" : "med"}>{c.ok ? "Pass" : "Review"}</Badge>
            </li>
          ))}
        </ul>
      )}
    </Card>
  );
}

/* ----------------------------------------------------------- organisation */
function OrgForm() {
  const qc = useQueryClient();
  const toast = useToast();
  const { data: meta } = useMeta();
  const { data: org } = useQuery({ queryKey: ["org"], queryFn: () => get<Org>("/api/org") });
  const [name, setName] = useState("");
  const [kind, setKind] = useState<Org["kind"]>("college");
  const [tags, setTags] = useState<string[]>([]);
  useEffect(() => { if (org) { setName(org.name); setKind(org.kind); setTags(org.tags); } }, [org]);
  const save = useMutation({
    mutationFn: () => put("/api/org", { name, kind, tags }),
    onSuccess: () => { qc.invalidateQueries(); toast("Organisation updated. Risks and obligations were recalculated.", "ok"); }, onError: (e) => toast((e as Error).message, "error"),
  });
  if (!meta || !org) return <Skeleton className="h-80 max-w-2xl" />;
  return (
    <Card className="p-6 max-w-2xl space-y-5">
      <div><Label htmlFor="on">Organisation name</Label><Input id="on" value={name} onChange={(e) => setName(e.target.value)} maxLength={80} /></div>
      <div><GroupLabel>Type</GroupLabel><Segmented value={kind} onChange={(k) => { setKind(k); setTags(meta.profiles[k].tags); }} options={Object.entries(meta.profiles).map(([k, p]) => ({ value: k as Org["kind"], label: p.label }))} /></div>
      <div>
        <GroupLabel hint="decides which risks and laws apply">What the organisation uses</GroupLabel>
        <ul className="divide-y divide-line border border-line rounded-lg">
          {Object.entries(meta.tags).map(([k, label]) => (
            <li key={k} className="flex items-center justify-between px-4 py-2.5 text-sm"><span>{label}</span><Toggle checked={tags.includes(k)} onChange={(v) => setTags(v ? [...tags, k] : tags.filter((t) => t !== k))} label={label} /></li>
          ))}
        </ul>
      </div>
      <div className="flex justify-end"><Button variant="primary" onClick={() => save.mutate()} loading={save.isPending}>Save changes</Button></div>
    </Card>
  );
}

/* ------------------------------------------------------------------ users */
/** The actions for the people ticked in the list. Every one goes through the same checks as a single change (never yourself, never the last administrator). */
function BulkBar({ ids, onDone }: { ids: number[]; onDone: () => void }) {
  const toast = useToast();
  const [why, setWhy] = useState<string | null>(null);
  const run = useMutation({
    mutationFn: (body: object) => post<{ results: { ok: boolean; error: string }[] }>("/api/users/bulk", { ids, ...body }),
    onSuccess: (r) => {
      const bad = r.results.filter((x) => !x.ok);
      toast(bad.length ? `${r.results.length - bad.length} done, ${bad.length} not: ${bad[0].error}` : `${r.results.length} done`, bad.length ? "error" : "ok");
      setWhy(null); onDone();
    }, onError: (e) => toast((e as Error).message, "error"),
  });
  return (
    <section className="px-5 py-2.5 bg-brand/8 border-b border-line flex flex-wrap items-center gap-2 text-sm" aria-label="Actions for the selected people">
      <span className="font-medium">{ids.length} selected</span>
      <Select aria-label="Set the role of the selected people" value="" onChange={(e) => e.target.value && run.mutate({ action: "role", role: e.target.value })} className="h-8 w-auto text-xs"><option value="">Set role…</option><option value="viewer">Viewer</option><option value="analyst">Analyst</option><option value="admin">Administrator</option></Select>
      <Button size="sm" onClick={() => run.mutate({ action: "sign-out" })}>Sign out</Button>
      <Button size="sm" onClick={() => run.mutate({ action: "enable" })}>Switch on</Button>
      <Button size="sm" variant="danger" onClick={() => setWhy("")}>Switch off…</Button>
      <Button size="sm" variant="ghost" className="ml-auto" onClick={onDone}>Clear</Button>
      <Modal open={why !== null} onClose={() => setWhy(null)} title={`Switch off ${ids.length} account${ids.length === 1 ? "" : "s"}?`}>
        <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); run.mutate({ action: "disable", reason: why }); }}>
          <p className="text-sm text-muted">They cannot sign in and their sessions end. Nothing is deleted.</p>
          <div><Label htmlFor="bk-r">Reason</Label><Input id="bk-r" value={why ?? ""} onChange={(e) => setWhy(e.target.value)} maxLength={200} autoFocus /></div>
          <div className="flex justify-end gap-2"><Button type="button" variant="ghost" onClick={() => setWhy(null)}>Cancel</Button><Button type="submit" variant="danger" loading={run.isPending} disabled={(why ?? "").trim().length < 3}>Switch off</Button></div>
        </form>
      </Modal>
    </section>
  );
}

function Users({ me }: { me: Me }) {
  const qc = useQueryClient();
  const toast = useToast();
  const { data: users, isLoading } = useQuery({ queryKey: ["users"], queryFn: () => get<UserRow[]>("/api/users") });
  const [open, setOpen] = useState(false);
  const [inviting, setInviting] = useState(false);
  const [importing, setImporting] = useState(false);
  const [picked, setPicked] = useState<number[]>([]);
  const [f, setF] = useState({ username: "", password: "", role: "viewer" as Role });
  const [reset, setReset] = useState<UserRow | null>(null);
  const [tmp, setTmp] = useState("");
  const refresh = () => qc.invalidateQueries({ queryKey: ["users"] });
  const add = useMutation({
    mutationFn: () => post("/api/users", f),
    onSuccess: () => { refresh(); setOpen(false); setF({ username: "", password: "", role: "viewer" }); toast("User created", "ok"); }, onError: (e) => toast((e as Error).message, "error"),
  });
  const upd = useMutation({ mutationFn: ({ id, body }: { id: number; body: object }) => patch(`/api/users/${id}`, body), onSuccess: refresh, onError: (e) => toast((e as Error).message, "error") });
  const [gone, setGone] = useState<UserRow | null>(null);
  const [why, setWhy] = useState("");
  const [hist, setHist] = useState<UserRow | null>(null);
  const undo = useMutation({ mutationFn: (id: number) => post(`/api/trash/user/${id}/restore`), onSuccess: () => { refresh(); toast("Account restored", "ok"); }, onError: (e) => toast((e as Error).message, "error") });
  const rm = useMutation({
    mutationFn: ({ id }: { id: number; name: string }) => del(`/api/users/${id}?reason=${encodeURIComponent(why.trim())}`),
    onSuccess: (_r, v) => { refresh(); setGone(null); setWhy(""); toast(`${v.name} was deactivated and moved to the trash`, "ok", { label: "Undo", onClick: () => undo.mutate(v.id) }); },
    onError: (e) => toast((e as Error).message, "error"),
  });
  const resetMfa = useMutation({ mutationFn: (id: number) => post(`/api/users/${id}/reset-mfa`), onSuccess: () => { refresh(); toast("Two-step verification removed. The user was signed out and must enrol again.", "ok"); }, onError: (e) => toast((e as Error).message, "error") });
  const resetPw = useMutation({
    mutationFn: () => post(`/api/users/${reset!.id}/reset-password`, { password: tmp }),
    onSuccess: () => { refresh(); setReset(null); setTmp(""); toast("Temporary password set. The user must change it at next sign-in.", "ok"); }, onError: (e) => toast((e as Error).message, "error"),
  });

  return (
    <Card>
      <CardHeader title="Users and roles" sub="Viewer: read only. Analyst: assess, triage and simulate (two-step verification required). Administrator: everything, including users." action={<div className="flex gap-2"><Button size="sm" icon={<Upload size={14} />} onClick={() => setImporting(true)}>Add many</Button><Button size="sm" onClick={() => setOpen(true)}>Add with a password</Button><Button variant="primary" size="sm" icon={<Plus size={14} />} onClick={() => setInviting(true)}>Invite</Button></div>} />
      {isLoading ? <div className="p-5 pt-0"><Skeleton className="h-24" /></div> : (
        <div className="overflow-x-auto border-t border-line">
          {picked.length > 0 && <BulkBar ids={picked} onDone={() => { setPicked([]); refresh(); }} />}
          <table className="w-full text-sm">
            <thead><tr className="text-xs text-muted text-left border-b border-line"><th className="w-8 pl-5 py-3"><input type="checkbox" aria-label="Select everyone" className="size-4" checked={!!users?.length && picked.length === users.filter((x) => x.id !== me.id).length} onChange={(e) => setPicked(e.target.checked ? (users ?? []).filter((x) => x.id !== me.id).map((x) => x.id) : [])} /></th><th className="font-medium px-3 py-3">User</th><th className="font-medium px-3 py-3">Role</th><th className="font-medium px-3 py-3">Two-step</th><th className="font-medium px-3 py-3">Created</th><th className="px-5 py-3" /></tr></thead>
            <tbody className="divide-y divide-line">
              {users?.map((u) => {
                const locked = u.locked_until > Date.now() / 1000, self = u.id === me.id;
                return (
                  <tr key={u.id}>
                    <td className="w-8 pl-5 py-3">{!self && <input type="checkbox" className="size-4" aria-label={`Select ${u.username}`} checked={picked.includes(u.id)} onChange={(e) => setPicked(e.target.checked ? [...picked, u.id] : picked.filter((x) => x !== u.id))} />}</td><td className="px-3 py-3 font-medium">{u.username}{self && <span className="text-muted font-normal"> (you)</span>}{locked && <Badge tone="crit" className="ml-2">Locked</Badge>}{(u.disabled && !(u.disabled_until && u.disabled_until <= Date.now() / 1000)) || (u.expires && u.expires <= Date.now() / 1000) ? <Badge tone="crit" className="ml-2">Switched off</Badge> : u.expires ? <Badge tone="med" className="ml-2">Ends {dateOnly(u.expires)}</Badge> : null}{u.must_change ? <Badge tone="med" className="ml-2">Must change password</Badge> : null}</td>
                    <td className="px-3 py-3"><Select value={u.role} disabled={self} onChange={(e) => upd.mutate({ id: u.id, body: { role: e.target.value } })} className="h-8 w-auto text-xs" aria-label={`Role of ${u.username}`}><option value="viewer">Viewer</option><option value="analyst">Analyst</option><option value="admin">Administrator</option></Select></td>
                    <td className="px-3 py-3">{u.mfa_enabled ? <Badge tone="low">On</Badge> : <Badge tone={u.role === "viewer" ? "neutral" : "med"}>Off</Badge>}</td>
                    <td className="px-3 py-3 text-muted num">{dateTime(u.created)}</td>
                    <td className="px-5 py-3 text-right whitespace-nowrap">
                      {locked && <Button size="sm" onClick={() => upd.mutate({ id: u.id, body: { unlock: true } })}>Unlock</Button>}
                      {!self && u.mfa_enabled ? <Button size="sm" variant="ghost" className="ml-1" onClick={() => confirm(`Remove two-step verification for ${u.username}? They will be signed out.`) && resetMfa.mutate(u.id)}>Reset MFA</Button> : null}
                      {!self && <Button size="sm" variant="ghost" className="ml-1" onClick={() => setReset(u)}>Reset password</Button>}
                      <HistoryButton name={u.username} onClick={() => setHist(u)} />
                      {!self && <button type="button" onClick={() => { setWhy(""); setGone(u); }} aria-label={`Delete ${u.username}`} className="size-8 inline-grid place-items-center rounded-lg text-muted hover:text-crit hover:bg-crit/10 ml-1"><Trash2 size={15} /></button>}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
      <InviteModal open={inviting} onClose={() => setInviting(false)} />
      <ImportModal open={importing} onClose={() => setImporting(false)} />
      <HistoryDrawer kind="user" id={hist?.id ?? null} title={hist?.username ?? ""} onClose={() => setHist(null)} />
      <Modal open={!!gone} onClose={() => setGone(null)} title={`Delete ${gone?.username ?? ""}?`}>
        <form onSubmit={(e) => { e.preventDefault(); gone && rm.mutate({ id: gone.id, name: gone.username }); }} className="space-y-4">
          <p className="text-sm text-muted leading-relaxed">The account is deactivated at once: it cannot sign in and its sessions end. It stays in Recently deleted for 30 days, where you can restore it, then is removed for good. Their past actions stay in the audit trail.</p>
          <div><Label htmlFor="du">Reason</Label><Input id="du" value={why} onChange={(e) => setWhy(e.target.value)} maxLength={200} placeholder="Left the college, role ended…" autoFocus /></div>
          <div className="flex justify-end gap-2"><Button type="button" variant="ghost" onClick={() => setGone(null)}>Cancel</Button><Button type="submit" variant="danger" loading={rm.isPending} disabled={why.trim().length < 5}>Delete account</Button></div>
        </form>
      </Modal>
      <Modal open={open} onClose={() => setOpen(false)} title="Add a user">
        <form onSubmit={(e) => { e.preventDefault(); add.mutate(); }} className="space-y-4">
          <div><Label htmlFor="nu">Username</Label><Input id="nu" value={f.username} onChange={(e) => setF({ ...f, username: e.target.value })} autoComplete="off" required /></div>
          <div><Label htmlFor="np" hint="12+ characters; a few words together work well">Temporary password</Label><Input id="np" type="password" value={f.password} onChange={(e) => setF({ ...f, password: e.target.value })} autoComplete="new-password" required /></div>
          <div><Label htmlFor="nr">Role</Label><Select id="nr" value={f.role} onChange={(e) => setF({ ...f, role: e.target.value as Role })}><option value="viewer">Viewer</option><option value="analyst">Analyst</option><option value="admin">Administrator</option></Select></div>
          <div className="flex justify-end gap-2 pt-2"><Button type="button" variant="ghost" onClick={() => setOpen(false)}>Cancel</Button><Button type="submit" variant="primary" loading={add.isPending}>Create user</Button></div>
        </form>
      </Modal>
      <Modal open={!!reset} onClose={() => setReset(null)} title={`Reset password for ${reset?.username ?? ""}`}>
        <form onSubmit={(e) => { e.preventDefault(); resetPw.mutate(); }} className="space-y-4">
          <p className="text-sm text-muted">Sets a temporary password, signs the user out everywhere and forces a change at next sign-in.</p>
          <div><Label htmlFor="tp">Temporary password</Label><Input id="tp" type="password" value={tmp} onChange={(e) => setTmp(e.target.value)} autoComplete="new-password" required autoFocus /></div>
          <div className="flex justify-end gap-2"><Button type="button" variant="ghost" onClick={() => setReset(null)}>Cancel</Button><Button type="submit" variant="primary" loading={resetPw.isPending}>Set password</Button></div>
        </form>
      </Modal>
    </Card>
  );
}

/* ---------------------------------------------------------- notifications */
function Notifications() {
  const qc = useQueryClient();
  const toast = useToast();
  const { data } = useQuery({ queryKey: ["notify"], queryFn: () => get<NotifySettings>("/api/settings/notify") });
  const [f, setF] = useState<(NotifySettings & { smtp_password?: string }) | null>(null);
  useEffect(() => { if (data) setF({ ...data }); }, [data]);
  const save = useMutation({
    mutationFn: () => { const { smtp_password_set: _s, ...body } = f!; return put<NotifySettings>("/api/settings/notify", body); },
    onSuccess: (d) => { qc.setQueryData(["notify"], d); toast("Notification settings saved", "ok"); }, onError: (e) => toast((e as Error).message, "error"),
  });
  const test = useMutation({
    mutationFn: () => post<{ webhook: string | null; email: string | null }>("/api/settings/notify/test"),
    onSuccess: (r) => toast(`Webhook: ${r.webhook ?? "not configured"} · E-mail: ${r.email ?? "not configured"}`, "info"), onError: (e) => toast((e as Error).message, "error"),
  });
  if (!f) return <Skeleton className="h-96 max-w-2xl" />;
  const set = (patch: Partial<typeof f>) => setF({ ...f, ...patch });
  return (
    <Card className="p-6 max-w-2xl space-y-6">
      <div><h3 className="font-semibold">Alert and deadline notifications</h3><p className="text-sm text-muted mt-1">Get a message when a serious alert fires and when a CERT-In or DPDP reporting deadline is about to pass. Webhook URLs to internal addresses are refused.</p></div>
      <div><Label htmlFor="wh" hint="Slack, Teams or any JSON webhook">Webhook URL</Label><Input id="wh" value={f.webhook_url} onChange={(e) => set({ webhook_url: e.target.value })} placeholder="https://hooks.example.com/services/…" maxLength={300} /></div>
      <div><Label htmlFor="ms">Notify from severity</Label><Select id="ms" value={f.min_severity} onChange={(e) => set({ min_severity: Number(e.target.value) })}><option value={2}>Medium and up</option><option value={3}>High and up (recommended)</option><option value={4}>Critical only</option></Select></div>
      <div className="pt-5 border-t border-line space-y-4">
        <h4 className="text-sm font-semibold">E-mail (SMTP)</h4>
        <div className="grid sm:grid-cols-3 gap-4">
          <div className="sm:col-span-2"><Label htmlFor="sh">Host</Label><Input id="sh" value={f.smtp_host} onChange={(e) => set({ smtp_host: e.target.value })} placeholder="smtp.example.com" /></div>
          <div><Label htmlFor="sp">Port</Label><Input id="sp" type="number" value={f.smtp_port} onChange={(e) => set({ smtp_port: Number(e.target.value) })} /></div>
          <div><Label htmlFor="su">Username</Label><Input id="su" value={f.smtp_user} onChange={(e) => set({ smtp_user: e.target.value })} autoComplete="off" /></div>
          <div><Label htmlFor="spw" hint={f.smtp_password_set ? "saved, leave blank to keep" : undefined}>Password</Label><Input id="spw" type="password" value={f.smtp_password ?? ""} onChange={(e) => set({ smtp_password: e.target.value })} autoComplete="new-password" /></div>
          <div className="flex items-end justify-between gap-3 pb-1"><span className="text-sm">Use STARTTLS</span><Toggle checked={f.smtp_tls} onChange={(v) => set({ smtp_tls: v })} label="Use STARTTLS" /></div>
          <div><Label htmlFor="sf">From</Label><Input id="sf" value={f.smtp_from} onChange={(e) => set({ smtp_from: e.target.value })} placeholder="aegis@example.com" /></div>
          <div className="sm:col-span-2"><Label htmlFor="st">To</Label><Input id="st" value={f.smtp_to} onChange={(e) => set({ smtp_to: e.target.value })} placeholder="security@example.com" /></div>
        </div>
      </div>
      <div className="flex justify-end gap-2"><Button onClick={() => test.mutate()} loading={test.isPending}>Send test</Button><Button variant="primary" onClick={() => save.mutate()} loading={save.isPending}>Save</Button></div>
    </Card>
  );
}

/* ------------------------------------------------------------ data & demo */
function DataDemo() {
  const qc = useQueryClient();
  const toast = useToast();
  const { data } = useDemo();
  const pause = useMutation({ mutationFn: (paused: boolean) => post("/api/siem/sim", { paused }), onSuccess: () => { qc.invalidateQueries({ queryKey: ["demo"] }); qc.invalidateQueries({ queryKey: ["siem-stats"] }); } });
  const reset = useMutation({
    mutationFn: () => post<{ events: number; alerts: number; incidents: number }>("/api/demo/reset"),
    onSuccess: (r) => { qc.invalidateQueries(); toast(`Removed ${r.events} events, ${r.alerts} alerts, ${r.incidents} incidents`, "ok"); }, onError: (e) => toast((e as Error).message, "error"),
  });
  return (
    <Card className="p-6 space-y-5 max-w-2xl">
      <div><h3 className="font-semibold">Demo data</h3><p className="text-sm text-muted mt-1">The simulator creates realistic background traffic and the attacks you trigger. Everything it makes is labelled Simulated.</p></div>
      <dl className="grid grid-cols-3 gap-3">
        {([["Simulated events", data?.simulated_events], ["Simulated alerts", data?.simulated_alerts], ["Real events", data?.real_events]] as const).map(([k, v]) => <div key={k}><dt className="text-xs text-muted">{k}</dt><dd className="text-xl font-semibold num mt-0.5">{v ?? "–"}</dd></div>)}
      </dl>
      <label className="flex items-center justify-between gap-4 text-sm"><span>Background traffic simulator<span className="block text-xs text-muted">Turn off to see only real events</span></span>
        <Toggle checked={!!data && !data.sim.paused && data.sim.running} onChange={(on) => pause.mutate(!on)} label="Background simulator" /></label>
      <div className="pt-4 border-t border-line"><Button variant="danger" loading={reset.isPending} onClick={() => confirm("Remove all simulated events, alerts and incidents? Real data, the audit trail and your assessment are kept.") && reset.mutate()}>Reset demo data</Button></div>
      {data && data.dropped > 0 && <p className="text-xs text-high">{data.dropped} events were dropped because the write queue was full.</p>}
    </Card>
  );
}
