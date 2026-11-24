import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Camera, Check, CircleAlert, Trash2 } from "lucide-react";
import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { del, get, put } from "../lib/api";
import { ago, dateTime, formatDateTime } from "../lib/format";
import type { Me } from "../lib/types";
import { Avatar, AVATAR_COLORS, shrinkPhoto } from "./Avatar";
import { useStructure } from "./StructureView";
import { Badge, Button, Card, CardHeader, cx, Input, Label, Ring, Select, SkeletonCard, Textarea, Toggle, useToast } from "./ui";

export interface Profile {
  username: string; role: string; full_name: string; pronouns: string; bio: string; job_title: string; department: string; location: string; employee_id: string; phone: string; timezone: string;
  unit_id: number | null; manager_id: number | null; avatar_color: string; notice_signin: boolean; email: string; email_verified: boolean; created: number; time_format: string; date_format: string; landing_page: string; availability: string;
  ooo_until: number | null; delegate_id: number | null; delegate: string; responsibilities: string[]; show_phone: boolean; show_email: boolean; directory_visible: boolean; photo_v: number | null;
  previous_sign_in: number | null; health: { items: { id: string; label: string; ok: boolean; hint: string; tab: string }[]; score: number };
  options: { colors: string[]; responsibilities: Record<string, string>; landing: Record<string, string>; availability: Record<string, string> };
}
type Keys = keyof Profile;
const FALLBACK_ZONES = ["UTC", "Asia/Kolkata", "Asia/Dubai", "Asia/Singapore", "Asia/Tokyo", "Europe/London", "Europe/Berlin", "America/New_York", "America/Chicago", "America/Los_Angeles", "Australia/Sydney"];
const zones = (): string[] => { try { return (Intl as unknown as { supportedValuesOf: (k: string) => string[] }).supportedValuesOf("timeZone"); } catch { return FALLBACK_ZONES; } };
const toDate = (ts: number | null) => (ts ? new Date(ts * 1000).toLocaleDateString("en-CA") : "");
const fromDate = (v: string) => (v ? new Date(`${v}T23:59:59`).getTime() / 1000 : null);

/** One part of the profile with its own Save button, so changing your phone number cannot also save a half-typed bio. */
function Section({ title, sub, keys, draft, saved, save, saving, children }: { title: string; sub: string; keys: Keys[]; draft: Profile; saved: Profile; save: (k: Keys[]) => void; saving: boolean; children: ReactNode }) {
  const dirty = keys.some((k) => JSON.stringify(draft[k]) !== JSON.stringify(saved[k]));
  return (
    <Card>
      <CardHeader title={title} sub={sub} action={<Button variant="primary" size="sm" disabled={!dirty} loading={saving} onClick={() => save(keys)}>Save</Button>} />
      <div className="px-5 pb-5">{children}</div>
    </Card>
  );
}

/** Everything about you in Aegis: a picture, who you are, what you are responsible for, what you share, whether you are around, and how times are written for you. */
export function ProfilePage({ me, go }: { me: Me; go: (tab: string) => void }) {
  const qc = useQueryClient();
  const toast = useToast();
  const file = useRef<HTMLInputElement>(null);
  const { data: saved } = useQuery({ queryKey: ["profile"], queryFn: () => get<Profile>("/api/auth/profile") });
  const { data: dir } = useQuery({ queryKey: ["people"], queryFn: () => get<{ colleagues: { id: number; name: string }[] }>("/api/people") });
  const { data: org } = useStructure();
  const { data: act } = useQuery({ queryKey: ["activity"], queryFn: () => get<{ events: { ts: string; event: string; severity: string; detail: string; ip: string }[] }>("/api/auth/activity") });
  const [draft, setDraft] = useState<Profile | null>(null);
  useEffect(() => { if (saved) setDraft((d) => d ?? saved); }, [saved]);
  const refresh = () => { for (const k of ["profile", "me", "people", "activity"]) qc.invalidateQueries({ queryKey: [k] }); };
  const send = useMutation({
    mutationFn: (keys: Keys[]) => { if (!saved || !draft) return Promise.resolve(null); const body = { ...saved, ...Object.fromEntries(keys.map((k) => [k, draft[k]])) }; return put("/api/auth/profile", body); },
    onSuccess: () => { toast("Saved.", "ok"); setDraft(null); refresh(); }, onError: (e) => toast((e as Error).message, "error"),
  });
  const upload = useMutation({
    mutationFn: async (f: File) => put("/api/auth/avatar", { data: await shrinkPhoto(f) }),
    onSuccess: () => { toast("Picture updated.", "ok"); refresh(); }, onError: (e) => toast((e as Error).message, "error"),
  });
  const remove = useMutation({ mutationFn: () => del("/api/auth/avatar"), onSuccess: () => { toast("Picture removed.", "ok"); refresh(); }, onError: (e) => toast((e as Error).message, "error") });
  const tz = useMemo(() => { const z = zones(); return draft?.timezone && !z.includes(draft.timezone) ? [draft.timezone, ...z] : z; }, [draft?.timezone]);
  if (!saved || !draft) return <div className="space-y-4"><SkeletonCard rows={4} /><SkeletonCard rows={3} /></div>;
  const set = (p: Partial<Profile>) => setDraft({ ...draft, ...p });
  const sec = { draft, saved, save: (k: Keys[]) => send.mutate(k), saving: send.isPending };
  const toggleResp = (k: string) => set({ responsibilities: draft.responsibilities.includes(k) ? draft.responsibilities.filter((x) => x !== k) : [...draft.responsibilities, k] });
  const open = saved.health.items.filter((i) => !i.ok);

  return (
    <div className="space-y-6">
      <Card>
        <div className="p-5 flex flex-wrap items-center gap-6">
          <div className="relative">
            <Avatar name={draft.full_name} username={me.username} color={draft.avatar_color} size={96} userId={me.id} photo={saved.photo_v} />
          </div>
          <div className="min-w-0 flex-1 space-y-1">
            <div className="text-xl font-semibold tracking-tight truncate">{draft.full_name || me.username}{draft.pronouns && <span className="text-sm font-normal text-muted ml-2">{draft.pronouns}</span>}</div>
            <div className="text-sm text-muted">{[draft.job_title, draft.department].filter(Boolean).join(" · ") || "Add your job title and team"}</div>
            <div className="flex flex-wrap items-center gap-2 pt-1"><Badge tone="neutral" className="capitalize">{saved.role}</Badge><span className="text-xs text-muted">Member since {new Date(saved.created * 1000).toLocaleDateString()}{saved.previous_sign_in ? ` · previous sign-in ${ago(saved.previous_sign_in)}` : ""}</span></div>
            <div className="flex flex-wrap gap-2 pt-2">
              <input ref={file} type="file" accept="image/jpeg,image/png,image/webp" className="sr-only" aria-label="Choose a profile picture" onChange={(e) => { const f = e.target.files?.[0]; if (f) upload.mutate(f); e.target.value = ""; }} />
              <Button size="sm" icon={<Camera size={13} />} loading={upload.isPending} onClick={() => file.current?.click()}>{saved.photo_v ? "Change picture" : "Add a picture"}</Button>
              {saved.photo_v && <Button size="sm" variant="ghost" icon={<Trash2 size={13} />} onClick={() => remove.mutate()}>Remove</Button>}
            </div>
          </div>
          <div className="flex items-center gap-4">
            <Ring value={saved.health.score} size={84} stroke={8} color={saved.health.score >= 80 ? "var(--low)" : saved.health.score >= 50 ? "var(--med)" : "var(--crit)"}><div className="text-lg font-semibold num">{saved.health.score}%</div></Ring>
            <div className="text-sm"><div className="font-medium">Account health</div><div className="text-xs text-muted">{open.length ? `${open.length} thing${open.length === 1 ? "" : "s"} to do` : "Nothing to do"}</div></div>
          </div>
        </div>
        {open.length > 0 && (
          <ul className="border-t border-line divide-y divide-line">{open.map((i) => (
            <li key={i.id} className="px-5 py-2.5 flex items-center gap-3 text-sm"><CircleAlert size={15} className="text-med shrink-0" /><div className="min-w-0 flex-1"><span className="font-medium">{i.label}.</span> <span className="text-muted">{i.hint}</span></div>
              <Button size="sm" variant="ghost" onClick={() => go(i.tab)}>Fix</Button></li>
          ))}</ul>
        )}
      </Card>

      <Section title="About you" sub="The name and few words colleagues see next to what you do. Pronouns are optional and shown only if you add them." keys={["full_name", "pronouns", "bio", "avatar_color"]} {...sec}>
        <div className="grid sm:grid-cols-2 gap-4">
          <div><Label htmlFor="pf-n">Full name</Label><Input id="pf-n" value={draft.full_name} maxLength={80} onChange={(e) => set({ full_name: e.target.value })} placeholder="Asha Rao" autoComplete="name" /></div>
          <div><Label htmlFor="pf-pr" hint="optional">Pronouns</Label><Input id="pf-pr" value={draft.pronouns} maxLength={30} onChange={(e) => set({ pronouns: e.target.value })} placeholder="she/her, he/him, they/them" /></div>
          <div className="sm:col-span-2"><Label htmlFor="pf-b" hint={`${draft.bio.length}/300`}>About</Label><Textarea id="pf-b" rows={3} value={draft.bio} maxLength={300} onChange={(e) => set({ bio: e.target.value })} placeholder="What you look after, and when to ask you." /></div>
          <div className="sm:col-span-2"><div className="text-xs font-medium text-muted mb-1.5">Colour when there is no picture</div>
            <div role="radiogroup" aria-label="Avatar colour" className="flex flex-wrap gap-2">{saved.options.colors.map((c) => (
              // biome-ignore lint/a11y/useSemanticElements: a colour swatch group is a radio group built from buttons
              <button key={c} type="button" role="radio" aria-checked={draft.avatar_color === c} aria-label={c} onClick={() => set({ avatar_color: c })} className={cx("size-7 rounded-full border-2 transition", draft.avatar_color === c ? "border-ink scale-110" : "border-transparent")} style={{ background: AVATAR_COLORS[c] }} />
            ))}</div></div>
        </div>
      </Section>

      <Section title="Work" sub="Your role in the organisation and in the security programme. Responsibilities show on your card, so people know whom to ask." keys={["job_title", "department", "unit_id", "manager_id", "location", "employee_id", "responsibilities"]} {...sec}>
        <div className="grid sm:grid-cols-2 gap-4">
          <div><Label htmlFor="pf-j">Job title</Label><Input id="pf-j" value={draft.job_title} maxLength={80} onChange={(e) => set({ job_title: e.target.value })} placeholder="Network engineer" autoComplete="organization-title" /></div>
          <div><Label htmlFor="pf-d">Team or department</Label><Input id="pf-d" value={draft.department} maxLength={80} onChange={(e) => set({ department: e.target.value })} placeholder="IT services" /></div>
          <div><Label htmlFor="pf-un" hint="from the structure">Organisational unit</Label><Select id="pf-un" value={draft.unit_id ?? ""} onChange={(e) => set({ unit_id: e.target.value ? Number(e.target.value) : null })}><option value="">Not set</option>{(org?.units ?? []).map((u) => <option key={u.id} value={u.id}>{u.name}</option>)}</Select></div>
          <div><Label htmlFor="pf-mg">Reports to</Label><Select id="pf-mg" value={draft.manager_id ?? ""} onChange={(e) => set({ manager_id: e.target.value ? Number(e.target.value) : null })}><option value="">Nobody</option>{(dir?.colleagues ?? []).map((c) => <option key={c.id} value={c.id}>{c.name}</option>)}</Select></div>
          <div><Label htmlFor="pf-l">Location</Label><Input id="pf-l" value={draft.location} maxLength={80} onChange={(e) => set({ location: e.target.value })} placeholder="Block C, room 12" /></div>
          <div><Label htmlFor="pf-i" hint="optional">Employee or student ID</Label><Input id="pf-i" value={draft.employee_id} maxLength={32} onChange={(e) => set({ employee_id: e.target.value })} placeholder="EMP/0042" /></div>
          <fieldset className="sm:col-span-2"><legend className="text-xs font-medium text-muted mb-2">Responsibilities</legend>
            <div className="grid sm:grid-cols-2 gap-x-6 gap-y-2">{Object.entries(saved.options.responsibilities).map(([k, v]) => (
              <label key={k} className="flex items-center gap-2 text-sm"><input type="checkbox" checked={draft.responsibilities.includes(k)} onChange={() => toggleResp(k)} />{v}</label>
            ))}</div></fieldset>
        </div>
      </Section>

      <Section title="Contact and privacy" sub="Choose what colleagues can see. You always see your own details, and administrators cannot make a hidden field visible." keys={["phone", "show_phone", "show_email", "directory_visible"]} {...sec}>
        <div className="space-y-4 max-w-xl">
          <div><Label htmlFor="pf-p" hint="optional">Phone</Label><Input id="pf-p" type="tel" value={draft.phone} maxLength={24} onChange={(e) => set({ phone: e.target.value })} placeholder="+91 98765 43210" autoComplete="tel" /></div>
          <div><Label htmlFor="pf-e">E-mail</Label>
            <div className="flex items-center gap-2"><Input id="pf-e" value={saved.email || "None added"} disabled />{saved.email && <Badge tone={saved.email_verified ? "low" : "med"}>{saved.email_verified ? "Confirmed" : "Not confirmed"}</Badge>}</div>
            <p className="text-xs text-muted mt-1.5">Added and confirmed under <button type="button" className="text-brand hover:underline" onClick={() => go("methods")}>Sign-in methods</button>.</p></div>
          {([["directory_visible", "List me in the People directory", "Turn this off and you will not appear to others at all."], ["show_email", "Show my e-mail to colleagues", "Only a confirmed address is ever shown."], ["show_phone", "Show my phone to colleagues", "Off by default."]] as const).map(([k, t, d]) => (
            <div key={k} className="flex items-start gap-3"><Toggle checked={draft[k]} onChange={(v) => set({ [k]: v } as Partial<Profile>)} label={t} /><div><div className="text-sm font-medium">{t}</div><p className="text-xs text-muted">{d}</p></div></div>
          ))}
        </div>
      </Section>

      <Section title="Availability" sub="Say when you are away and who covers for you. Out of office ends by itself on the date you give." keys={["availability", "ooo_until", "delegate_id"]} {...sec}>
        <div className="grid sm:grid-cols-3 gap-4">
          <div><Label htmlFor="pf-a">Status</Label><Select id="pf-a" value={draft.availability} onChange={(e) => set({ availability: e.target.value })}>{Object.entries(saved.options.availability).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</Select></div>
          <div><Label htmlFor="pf-u" hint="last day away">Back after</Label><Input id="pf-u" type="date" value={toDate(draft.ooo_until)} disabled={draft.availability !== "ooo"} min={new Date().toLocaleDateString("en-CA")} onChange={(e) => set({ ooo_until: fromDate(e.target.value) })} /></div>
          <div><Label htmlFor="pf-c">Covered by</Label><Select id="pf-c" value={draft.delegate_id ?? ""} onChange={(e) => set({ delegate_id: e.target.value ? Number(e.target.value) : null })}><option value="">Nobody</option>{(dir?.colleagues ?? []).map((c) => <option key={c.id} value={c.id}>{c.name}</option>)}</Select></div>
        </div>
      </Section>

      <Section title="Preferences" sub="How times and dates are written for you everywhere in Aegis, and the page you land on after signing in." keys={["timezone", "time_format", "date_format", "landing_page"]} {...sec}>
        <div className="grid sm:grid-cols-2 gap-4">
          <div><Label htmlFor="pf-t">Time zone</Label><Select id="pf-t" value={draft.timezone} onChange={(e) => set({ timezone: e.target.value })}><option value="">This browser&apos;s</option>{tz.map((z) => <option key={z} value={z}>{z.replace(/_/g, " ")}</option>)}</Select></div>
          <div><Label htmlFor="pf-h">Clock</Label><Select id="pf-h" value={draft.time_format} onChange={(e) => set({ time_format: e.target.value })}><option value="">Follow this browser</option><option value="24">24-hour (14:30)</option><option value="12">12-hour (2:30 pm)</option></Select></div>
          <div><Label htmlFor="pf-f">Date</Label><Select id="pf-f" value={draft.date_format} onChange={(e) => set({ date_format: e.target.value })}><option value="">Follow this browser</option><option value="dmy">13 Nov 2026</option><option value="mdy">Nov 13, 2026</option><option value="ymd">2026-11-13</option></Select></div>
          <div><Label htmlFor="pf-s">Start page</Label><Select id="pf-s" value={draft.landing_page} onChange={(e) => set({ landing_page: e.target.value })}>{Object.entries(saved.options.landing).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</Select></div>
          <p className="sm:col-span-2 text-xs text-muted">Example: {formatDateTime(Date.now() / 1000, draft)}</p>
        </div>
      </Section>

      <Section title="Notices" sub="What Aegis e-mails you about your own account." keys={["notice_signin"]} {...sec}>
        <div className="flex items-start gap-3 max-w-xl"><Toggle checked={draft.notice_signin} onChange={(v) => set({ notice_signin: v })} label="Tell me about unusual sign-ins" />
          <div><div className="text-sm font-medium">Tell me about unusual sign-ins</div><p className="text-xs text-muted">E-mail me when my account is signed in from a new device or place. Notices about password changes, lock-outs and sign-in methods are always sent.</p></div></div>
      </Section>

      <Card>
        <CardHeader title="Recent activity" sub="The last things this account did, from the tamper-evident audit trail. An action you do not remember is a reason to change your password." />
        {(act?.events.length ?? 0) === 0 ? <p className="px-5 pb-5 text-sm text-muted">Nothing yet.</p> : (
          <ul className="divide-y divide-line border-t border-line max-h-96 overflow-y-auto">{act?.events.map((e) => (
            <li key={`${e.ts}-${e.event}`} className="px-5 py-2.5 flex items-start gap-3 text-sm"><Check size={14} className="text-muted mt-1 shrink-0" /><div className="min-w-0 flex-1"><div className="font-mono text-xs">{e.event}</div><div className="text-muted text-xs break-words">{e.detail}</div></div><div className="text-xs text-muted whitespace-nowrap">{dateTime(Date.parse(e.ts) / 1000)}</div></li>
          ))}</ul>
        )}
      </Card>
    </div>
  );
}
