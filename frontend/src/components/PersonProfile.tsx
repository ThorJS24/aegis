import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Clock, EyeOff, KeyRound, Lock, Mail, MapPin, Phone, ShieldAlert, ShieldCheck } from "lucide-react";
import { type ReactNode, useState } from "react";
import { Link } from "react-router";
import { del, get, patch, post, put } from "../lib/api";
import { LogOut } from "lucide-react";
import { ago, cap, dateOnly, dateTime } from "../lib/format";
import type { Me } from "../lib/types";
import { Avatar } from "./Avatar";
import { QueryBoundary } from "./states";
import { ask } from "./AskConfirm";
import { Badge, Button, Drawer, Input, Label, Modal, Select, useToast } from "./ui";

interface Profile {
  id: number; username: string; name: string; pronouns: string; role: string; bio: string; job_title: string; department: string; location: string; employee_id: string; timezone: string;
  avatar_color: string; photo: number | null; unit: string; manager: string; responsibilities: string[]; availability: string; ooo_until: number | null; covered_by: string;
  email: string; email_verified: boolean; email_hidden: boolean; phone: string; phone_hidden: boolean; you: boolean; in_directory: boolean; created: number;
  security: { methods: string[]; second_step: boolean; sso: boolean; locked: boolean; temp_role: { until: number; base: string } | null; break_glass: boolean; break_glass_tested: number | null; invite_pending: boolean; disabled: boolean; disabled_until: number | null; disabled_reason: string; expires: number | null; failed_attempts: number; must_change_password: boolean; last_sign_in: number | null; last_method: string; open_sessions: number };
  sign_ins: { ts: number; outcome: string; method: string; device: string; ip: string; net: string; risk: number }[];
  activity: { ts: number; event: string; severity: string; detail: string }[];
  responsibility_names: Record<string, string>; availability_names: Record<string, string>;
}

const METHOD: Record<string, string> = { totp: "Authenticator app", passkey: "Passkey", email: "E-mail code", sms: "Phone code", push: "Phone approval", sso: "Single sign-on" };
const OUTCOME_TONE: Record<string, "low" | "crit" | "med" | "neutral"> = { success: "low", trusted: "low", failed: "crit", blocked: "crit", challenged: "med" };
const AVAIL_TONE = { available: "low", busy: "med", away: "med", ooo: "crit" } as const;

function Block({ title, children, aside }: { title: string; children: ReactNode; aside?: ReactNode }) {
  return (
    <section>
      <div className="flex items-center justify-between mb-2"><h3 className="text-xs font-semibold uppercase tracking-wide text-muted">{title}</h3>{aside}</div>
      {children}
    </section>
  );
}

const ROLES = [["viewer", "Viewer"], ["analyst", "Analyst"], ["admin", "Administrator"]] as const;

/** What an administrator can do to another person's account, without leaving their profile. */
function Manage({ p, onClose }: { p: Profile; onClose: () => void }) {
  const qc = useQueryClient();
  const toast = useToast();
  const [pw, setPw] = useState<string | null>(null);
  const [gone, setGone] = useState<string | null>(null);
  const [off, setOff] = useState<{ reason: string; until: string } | null>(null);
  const [end, setEnd] = useState<string | null>(null);
  const [lift, setLift] = useState<{ role: string; hours: number; reason: string } | null>(null);
  const [leave, setLeave] = useState<{ reason: string; heir: string } | null>(null);
  const prev = useQuery({ queryKey: ["offboard", p.id], queryFn: () => get<{ sessions: number; tokens: number; passkeys: number; trusted_devices: number; owned: { label: string; count: number }[]; last_admin: boolean }>(`/api/users/${p.id}/offboard-preview`), enabled: leave !== null });
  const people = useQuery({ queryKey: ["people"], queryFn: () => get<{ people: { id: number; username: string; name: string }[] }>("/api/people"), enabled: leave !== null });
  const refresh = () => { qc.invalidateQueries({ queryKey: ["person", p.id] }); qc.invalidateQueries({ queryKey: ["people"] }); qc.invalidateQueries({ queryKey: ["users"] }); };
  const fail = (e: unknown) => toast((e as Error).message, "error");
  const upd = useMutation({ mutationFn: (body: object) => patch(`/api/users/${p.id}`, body), onSuccess: () => { refresh(); toast("Account updated", "ok"); }, onError: fail });
  const mfa = useMutation({ mutationFn: () => post(`/api/users/${p.id}/reset-mfa`), onSuccess: () => { refresh(); toast("Two-step verification removed. They were signed out and must set it up again.", "ok"); }, onError: fail });
  const out = useMutation({ mutationFn: () => post<{ ended: number }>(`/api/users/${p.id}/sign-out`), onSuccess: (r) => { refresh(); toast(r.ended ? `Signed out of ${r.ended} open session${r.ended === 1 ? "" : "s"}` : "They had no open sessions", "ok"); }, onError: fail });
  const sw = useMutation({
    mutationFn: () => post(`/api/users/${p.id}/disable`, { reason: off!.reason.trim(), until: off!.until ? new Date(`${off!.until}T00:00:00`).getTime() / 1000 : null }),
    onSuccess: () => { refresh(); setOff(null); toast("Account switched off. Any open sessions ended.", "ok"); }, onError: fail,
  });
  const on = useMutation({ mutationFn: () => post(`/api/users/${p.id}/enable`), onSuccess: () => { refresh(); toast("Account switched back on", "ok"); }, onError: fail });
  const expiry = useMutation({
    mutationFn: (v: string | null) => put(`/api/users/${p.id}/expiry`, { expires: v ? new Date(`${v}T23:59:59`).getTime() / 1000 : null }),
    onSuccess: (_r, v) => { refresh(); setEnd(null); toast(v ? "End date set" : "End date removed", "ok"); }, onError: fail,
  });
  const raise = useMutation({ mutationFn: () => post(`/api/users/${p.id}/temp-role`, lift), onSuccess: () => { refresh(); setLift(null); toast("Role raised for a limited time. It goes back by itself.", "ok"); }, onError: fail });
  const endRaise = useMutation({ mutationFn: () => del(`/api/users/${p.id}/temp-role`), onSuccess: () => { refresh(); toast("Back to their usual role", "ok"); }, onError: fail });
  const glass = useMutation({ mutationFn: (on: boolean) => post(`/api/users/${p.id}/break-glass`, { on }), onSuccess: () => { refresh(); toast("Saved", "ok"); }, onError: fail });
  const reinvite = useMutation({ mutationFn: () => post<{ link: string; emailed: boolean }>(`/api/users/${p.id}/reinvite?base=${encodeURIComponent(window.location.origin)}`), onSuccess: (r) => { refresh(); if (r.emailed) toast("A new invitation was e-mailed", "ok"); else { navigator.clipboard?.writeText(r.link.startsWith("http") ? r.link : window.location.origin + r.link); toast("New link copied. Send it to them.", "ok"); } }, onError: fail });
  const leaver = useMutation({
    mutationFn: () => post<{ tokens: number; passkeys: number; trusted_devices: number; handed_over: number; unassigned: number }>(`/api/users/${p.id}/offboard`, { reason: leave!.reason.trim(), hand_over_to: leave!.heir ? Number(leave!.heir) : null }),
    onSuccess: (r) => { refresh(); setLeave(null); toast(`Offboarded. ${r.tokens} token${r.tokens === 1 ? "" : "s"}, ${r.passkeys} passkey${r.passkeys === 1 ? "" : "s"} and ${r.trusted_devices} remembered device${r.trusted_devices === 1 ? "" : "s"} removed${r.handed_over ? `; ${r.handed_over} item${r.handed_over === 1 ? "" : "s"} handed over` : ""}${r.unassigned ? `; ${r.unassigned} item${r.unassigned === 1 ? " still has" : "s still have"} them as owner` : ""}.`, "ok"); }, onError: fail,
  });
  const setPass = useMutation({ mutationFn: () => post(`/api/users/${p.id}/reset-password`, { password: pw }), onSuccess: () => { refresh(); setPw(null); toast("Temporary password set. They must change it at next sign-in.", "ok"); }, onError: fail });
  const rm = useMutation({
    mutationFn: () => del(`/api/users/${p.id}?reason=${encodeURIComponent((gone ?? "").trim())}`),
    onSuccess: () => { refresh(); setGone(null); onClose(); toast(`${p.name || p.username} was deactivated and moved to Recently deleted`, "ok"); }, onError: fail,
  });
  const own = p.security.methods.filter((m) => m !== "sso").length > 0;
  return (
    <Block title="Manage account">
      <div className="space-y-3 text-sm">
        <div className="flex items-center justify-between gap-3">
          <Label htmlFor="pr">Role</Label>
          <Select id="pr" value={p.role} onChange={(e) => upd.mutate({ role: e.target.value })} disabled={upd.isPending} className="h-8 w-auto text-xs">{ROLES.map(([v, l]) => <option key={v} value={v}>{l}</option>)}</Select>
        </div>
        <div className="flex flex-wrap gap-2">
          {p.security.disabled ? <Button size="sm" variant="primary" loading={on.isPending} onClick={() => on.mutate()}>Switch back on</Button> : <Button size="sm" onClick={() => setOff({ reason: "", until: "" })}>Switch off</Button>}
          <Button size="sm" onClick={() => setEnd(p.security.expires ? new Date(p.security.expires * 1000).toISOString().slice(0, 10) : "")}>{p.security.expires ? "Change end date" : "Set end date"}</Button>
          {p.security.locked && <Button size="sm" onClick={() => upd.mutate({ unlock: true })} loading={upd.isPending}>Unlock account</Button>}
          {own && <Button size="sm" loading={mfa.isPending} onClick={async () => { if (await ask(`Remove two-step verification for ${p.name || p.username}? They will be signed out.`, { action: "Remove", danger: true })) mfa.mutate(); }}>Reset two-step</Button>}
          {p.security.open_sessions > 0 && <Button size="sm" loading={out.isPending} onClick={async () => { if (await ask(`Sign ${p.name || p.username} out of all ${p.security.open_sessions} open session${p.security.open_sessions === 1 ? "" : "s"}?`, { action: "Sign out", danger: true })) out.mutate(); }}>Sign out everywhere</Button>}
          <Button size="sm" onClick={() => setPw("")}>Reset password</Button>
          {p.security.invite_pending && <Button size="sm" loading={reinvite.isPending} onClick={() => reinvite.mutate()}>Send a new invitation</Button>}
          {p.role !== "admin" && !p.security.disabled && (p.security.temp_role ? <Button size="sm" loading={endRaise.isPending} onClick={() => endRaise.mutate()}>End the raised role</Button> : <Button size="sm" onClick={() => setLift({ role: p.role === "viewer" ? "analyst" : "admin", hours: 4, reason: "" })}>Raise role for a while</Button>)}
          {p.role === "admin" && <Button size="sm" loading={glass.isPending} onClick={() => glass.mutate(!p.security.break_glass)}>{p.security.break_glass ? "Not an emergency account" : "Make emergency account"}</Button>}
          {!p.security.disabled && <Button size="sm" icon={<LogOut size={13} />} onClick={() => setLeave({ reason: "", heir: "" })}>Offboard (leaver)</Button>}
          <Button size="sm" variant="danger" onClick={() => setGone("")}>Delete account</Button>
        </div>
        {p.security.temp_role && <p className="text-xs text-muted">Raised to {p.role} until {dateTime(p.security.temp_role.until)}, then back to {p.security.temp_role.base}.</p>}
        {p.security.break_glass && <p className="text-xs text-muted">Emergency account: every sign-in raises a critical alert. {p.security.break_glass_tested ? `Last used ${ago(p.security.break_glass_tested)}.` : "Never used."}{!p.security.break_glass_tested || Date.now() / 1000 - p.security.break_glass_tested > 90 * 86400 ? " Test it: an untested emergency account may not work when you need it." : ""}</p>}
      </div>
      <Modal open={lift !== null} onClose={() => setLift(null)} title={`Raise the role of ${p.username}`}>
        <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); raise.mutate(); }}>
          <p className="text-sm text-muted leading-relaxed">For a task that needs more rights than they usually have. The extra rights end by themselves, so nobody keeps access they no longer need.</p>
          <div className="grid grid-cols-2 gap-4">
            <div><Label htmlFor="lr">Role</Label><Select id="lr" value={lift?.role ?? "analyst"} onChange={(e) => setLift({ ...lift!, role: e.target.value })}>{p.role === "viewer" && <option value="analyst">Analyst</option>}<option value="admin">Administrator</option></Select></div>
            <div><Label htmlFor="lh">For (hours)</Label><Input id="lh" type="number" min={1} max={72} value={lift?.hours ?? 4} onChange={(e) => setLift({ ...lift!, hours: Math.max(1, Math.min(72, Number(e.target.value) || 1)) })} /></div>
          </div>
          <div><Label htmlFor="lw" hint="optional">Why</Label><Input id="lw" value={lift?.reason ?? ""} onChange={(e) => setLift({ ...lift!, reason: e.target.value })} maxLength={200} /></div>
          <div className="flex justify-end gap-2"><Button type="button" variant="ghost" onClick={() => setLift(null)}>Cancel</Button><Button type="submit" variant="primary" loading={raise.isPending}>Raise for {lift?.hours ?? 4} h</Button></div>
        </form>
      </Modal>
      <Modal open={leave !== null} onClose={() => setLeave(null)} title={`Offboard ${p.username}`} width={520}>
        <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); leaver.mutate(); }}>
          <p className="text-sm text-muted leading-relaxed">Switching off only the main account leaves other doors open. This does all of it at once:</p>
          {!prev.data ? <p className="text-sm text-muted" aria-busy="true">Checking what they have…</p> : (
            <ul className="text-sm space-y-1 list-disc pl-5">
              <li>Switch the account off and end {prev.data.sessions} open session{prev.data.sessions === 1 ? "" : "s"}</li>
              <li>Delete {prev.data.tokens} API token{prev.data.tokens === 1 ? "" : "s"}, {prev.data.passkeys} passkey{prev.data.passkeys === 1 ? "" : "s"} and {prev.data.trusted_devices} remembered device{prev.data.trusted_devices === 1 ? "" : "s"}</li>
              <li>{prev.data.owned.length ? `Work they own: ${prev.data.owned.map((o) => `${o.count} ${o.label.toLowerCase()}`).join(", ")}` : "They own no tasks, policies or registers (matched by name)"}</li>
            </ul>
          )}
          {prev.data?.last_admin && <p role="alert" className="text-sm text-crit">They are the only active administrator, so Aegis will refuse. Make someone else an administrator first.</p>}
          {prev.data && prev.data.owned.length > 0 && <div><Label htmlFor="lv-h">Hand their work to</Label><Select id="lv-h" value={leave?.heir ?? ""} onChange={(e) => setLeave({ ...leave!, heir: e.target.value })}><option value="">Nobody (leave the owner as it is)</option>{(people.data?.people ?? []).filter((x) => x.id !== p.id).map((x) => <option key={x.id} value={x.id}>{x.name || x.username}</option>)}</Select></div>}
          <div><Label htmlFor="lv-r">Reason</Label><Input id="lv-r" value={leave?.reason ?? ""} onChange={(e) => setLeave({ ...leave!, reason: e.target.value })} maxLength={150} placeholder="Left the college" autoFocus /></div>
          <div className="flex justify-end gap-2"><Button type="button" variant="ghost" onClick={() => setLeave(null)}>Cancel</Button><Button type="submit" variant="danger" loading={leaver.isPending} disabled={(leave?.reason ?? "").trim().length < 3 || !!prev.data?.last_admin}>Offboard</Button></div>
        </form>
      </Modal>
      <Modal open={off !== null} onClose={() => setOff(null)} title={`Switch off ${p.username}?`}>
        <form onSubmit={(e) => { e.preventDefault(); sw.mutate(); }} className="space-y-4">
          <p className="text-sm text-muted leading-relaxed">They cannot sign in and any open session or API token stops working. Nothing is deleted: their work, history and settings stay, and you can switch the account back on at any time.</p>
          <div><Label htmlFor="of">Reason</Label><Input id="of" value={off?.reason ?? ""} onChange={(e) => setOff({ ...off!, reason: e.target.value })} maxLength={200} placeholder="On leave, under investigation…" autoFocus /></div>
          <div><Label htmlFor="ou" hint="optional">Switch back on by itself on</Label><Input id="ou" type="date" value={off?.until ?? ""} min={new Date(Date.now() + 864e5).toISOString().slice(0, 10)} onChange={(e) => setOff({ ...off!, until: e.target.value })} /></div>
          <div className="flex justify-end gap-2"><Button type="button" variant="ghost" onClick={() => setOff(null)}>Cancel</Button><Button type="submit" variant="danger" loading={sw.isPending} disabled={(off?.reason ?? "").trim().length < 3}>Switch off</Button></div>
        </form>
      </Modal>
      <Modal open={end !== null} onClose={() => setEnd(null)} title={`End date for ${p.username}`}>
        <form onSubmit={(e) => { e.preventDefault(); expiry.mutate(end || null); }} className="space-y-4">
          <p className="text-sm text-muted leading-relaxed">For a contractor, student or intern: after this day the account stops working by itself. Leave it empty to remove the end date.</p>
          <div><Label htmlFor="ed">Last day of access</Label><Input id="ed" type="date" value={end ?? ""} min={new Date(Date.now() + 864e5).toISOString().slice(0, 10)} onChange={(e) => setEnd(e.target.value)} autoFocus /></div>
          <div className="flex justify-end gap-2"><Button type="button" variant="ghost" onClick={() => setEnd(null)}>Cancel</Button><Button type="submit" variant="primary" loading={expiry.isPending}>{end ? "Save end date" : "Remove end date"}</Button></div>
        </form>
      </Modal>
      <Modal open={pw !== null} onClose={() => setPw(null)} title={`Reset password for ${p.username}`}>
        <form onSubmit={(e) => { e.preventDefault(); setPass.mutate(); }} className="space-y-4">
          <p className="text-sm text-muted">Sets a temporary password, signs them out everywhere and requires a change at next sign-in.</p>
          <div><Label htmlFor="pp">Temporary password</Label><Input id="pp" type="password" value={pw ?? ""} onChange={(e) => setPw(e.target.value)} autoComplete="new-password" required autoFocus /></div>
          <div className="flex justify-end gap-2"><Button type="button" variant="ghost" onClick={() => setPw(null)}>Cancel</Button><Button type="submit" variant="primary" loading={setPass.isPending}>Set password</Button></div>
        </form>
      </Modal>
      <Modal open={gone !== null} onClose={() => setGone(null)} title={`Delete ${p.username}?`}>
        <form onSubmit={(e) => { e.preventDefault(); rm.mutate(); }} className="space-y-4">
          <p className="text-sm text-muted leading-relaxed">The account is deactivated at once. It stays in Recently deleted for 30 days, where it can be restored. Their past actions stay in the audit trail.</p>
          <div><Label htmlFor="pd">Reason</Label><Input id="pd" value={gone ?? ""} onChange={(e) => setGone(e.target.value)} maxLength={200} placeholder="Left the college, role ended…" autoFocus /></div>
          <div className="flex justify-end gap-2"><Button type="button" variant="ghost" onClick={() => setGone(null)}>Cancel</Button><Button type="submit" variant="danger" loading={rm.isPending} disabled={(gone ?? "").trim().length < 5}>Delete account</Button></div>
        </form>
      </Modal>
    </Block>
  );
}

/** Another person's full profile, for analysts and administrators. Opening it is recorded in the audit trail, and the panel says so. */
export function PersonProfile({ id, me, onClose }: { id: number | null; me: Me; onClose: () => void }) {
  const q = useQuery({ queryKey: ["person", id], queryFn: () => get<Profile>(`/api/people/${id}/profile`), enabled: id !== null, staleTime: 0 });
  const h = q.data;
  return (
    <Drawer open={id !== null} onClose={onClose} title={h?.name ?? "Profile"} sub={h ? `${cap(h.role)}${h.username ? ` · ${h.username}` : ""}` : undefined} width={520}>
      <QueryBoundary query={q} empty={{ title: "No profile to show" }} skeleton={<p className="text-sm text-muted" aria-busy="true">Loading the profile…</p>}>
        {(p) => (
          <div className="space-y-6">
            <div className="flex items-start gap-4">
              <Avatar name={p.name === p.username ? "" : p.name} username={p.username} color={p.avatar_color} size={64} userId={p.id} photo={p.photo} />
              <div className="min-w-0 flex-1 space-y-1.5">
                <div className="text-sm">{[p.job_title, p.department].filter(Boolean).join(" · ") || <span className="text-muted">No job title set</span>}{p.pronouns && <span className="text-xs text-muted ml-2">{p.pronouns}</span>}</div>
                {p.location && <div className="text-xs text-muted flex items-center gap-1"><MapPin size={11} />{p.location}</div>}
                {(p.unit || p.manager) && <div className="text-xs text-muted">{[p.unit, p.manager ? `reports to ${p.manager}` : ""].filter(Boolean).join(" · ")}</div>}
                <div className="flex flex-wrap gap-1.5 pt-1">
                  <Badge tone={AVAIL_TONE[p.availability as keyof typeof AVAIL_TONE] ?? "neutral"} dot>{p.availability_names[p.availability] ?? p.availability}</Badge>
                  {!p.in_directory && <Badge tone="neutral"><EyeOff size={11} />Hidden from the directory</Badge>}
                </div>
                {p.availability === "ooo" && <p className="text-xs text-muted">Back {p.ooo_until ? `after ${dateOnly(p.ooo_until)}` : "later"}.{p.covered_by ? ` ${p.covered_by} is covering.` : ""}</p>}
              </div>
            </div>
            {p.bio && <p className="text-sm leading-relaxed">{p.bio}</p>}
            {p.responsibilities.length > 0 && <div className="flex flex-wrap gap-1.5">{p.responsibilities.map((r) => <span key={r} className="px-2 h-6 inline-flex items-center rounded border border-line bg-surface2 text-xs">{p.responsibility_names[r] ?? r}</span>)}</div>}

            {(p.security.disabled || p.security.expires) && (
              <div role="status" className="rounded-lg border border-high/40 bg-high/10 px-3 py-2.5 text-sm flex items-start gap-2">
                <ShieldAlert size={15} className="text-high mt-0.5 shrink-0" />
                <div>{p.security.disabled
                  ? (p.security.expires && p.security.expires * 1000 <= Date.now() ? `This account ended on ${dateOnly(p.security.expires)} and cannot sign in.` : `Switched off${p.security.disabled_reason ? `: ${p.security.disabled_reason}` : ""}. ${p.security.disabled_until ? `It switches back on ${dateOnly(p.security.disabled_until)}.` : "It stays off until an administrator switches it on."}`)
                  : `Access ends ${dateOnly(p.security.expires as number)}.`}</div>
              </div>
            )}

            <Block title="Contact">
              <ul className="space-y-1.5 text-sm">
                {p.email ? <li className="flex items-center gap-2"><Mail size={14} className="text-muted" /><a className="text-brand hover:underline break-all" href={`mailto:${p.email}`}>{p.email}</a>{!p.email_verified && <Badge tone="med">Not confirmed</Badge>}</li> : <li className="text-muted">No e-mail address.</li>}
                {p.phone ? <li className="flex items-center gap-2"><Phone size={14} className="text-muted" /><a className="text-brand hover:underline" href={`tel:${p.phone.replace(/[^+\d]/g, "")}`}>{p.phone}</a></li> : <li className="text-muted">No phone number.</li>}
                {p.employee_id && <li className="text-xs text-muted">Employee ID <span className="font-mono text-ink">{p.employee_id}</span></li>}
                {p.timezone && <li className="text-xs text-muted flex items-center gap-1.5"><Clock size={12} />{p.timezone}</li>}
              </ul>
              {(p.email_hidden || p.phone_hidden) && me.role === "admin" && !p.you && <p className="text-xs text-muted mt-2 flex items-start gap-1.5"><EyeOff size={12} className="mt-0.5 shrink-0" />{[p.email_hidden && "E-mail", p.phone_hidden && (p.email_hidden ? "phone number" : "Phone number")].filter(Boolean).join(" and ")} {p.email_hidden && p.phone_hidden ? "are" : "is"} hidden from colleagues. You see {p.email_hidden && p.phone_hidden ? "them" : "it"} as an administrator.</p>}
            </Block>

            <Block title="Account security">
              <div className="grid grid-cols-2 gap-2 text-sm">
                <div className="rounded-lg border border-line p-3">
                  <div className="text-xs text-muted flex items-center gap-1.5">{p.security.second_step ? <ShieldCheck size={13} className="text-low" /> : <ShieldAlert size={13} className="text-high" />}Second step</div>
                  <div className="mt-1 font-medium">{p.security.sso ? "Handled by single sign-on" : p.security.second_step ? "On" : "Not set up"}</div>
                  {p.security.methods.filter((m) => m !== "sso").length > 0 && <div className="flex flex-wrap gap-1 mt-1.5">{p.security.methods.filter((m) => m !== "sso").map((m) => <span key={m} className="px-1.5 h-5 inline-flex items-center rounded border border-line text-[11px] text-muted"><KeyRound size={10} className="mr-1" />{METHOD[m] ?? m}</span>)}</div>}
                </div>
                <div className="rounded-lg border border-line p-3">
                  <div className="text-xs text-muted flex items-center gap-1.5"><Lock size={13} />Account</div>
                  <div className="mt-1 font-medium">{p.security.locked ? <span className="text-crit">Locked</span> : "Open"}</div>
                  <div className="text-xs text-muted mt-1">{p.security.failed_attempts > 0 ? `${p.security.failed_attempts} wrong attempt${p.security.failed_attempts === 1 ? "" : "s"} since the last good sign-in` : "No recent wrong attempts"}{p.security.must_change_password ? " · must change password" : ""}</div>
                </div>
                <div className="rounded-lg border border-line p-3"><div className="text-xs text-muted">Last signed in</div><div className="mt-1 font-medium">{p.security.last_sign_in ? ago(p.security.last_sign_in) : "Never"}</div>{p.security.last_sign_in && <div className="text-xs text-muted mt-0.5">{dateTime(p.security.last_sign_in)}{p.security.last_method ? ` · ${METHOD[p.security.last_method] ?? cap(p.security.last_method)}` : ""}</div>}</div>
                <div className="rounded-lg border border-line p-3"><div className="text-xs text-muted">Open sessions</div><div className="mt-1 font-medium num">{p.security.open_sessions}</div><div className="text-xs text-muted mt-0.5">Account created {dateOnly(p.created)}</div></div>
              </div>
            </Block>

            <Block title="Recent sign-ins">
              {p.sign_ins.length === 0 ? <p className="text-sm text-muted">No sign-ins recorded.</p> : (
                <ul className="divide-y divide-line rounded-lg border border-line">
                  {p.sign_ins.map((s) => (
                    <li key={`${s.ts}-${s.ip}-${s.outcome}`} className="px-3 py-2 flex items-center gap-3 text-sm">
                      <Badge tone={OUTCOME_TONE[s.outcome] ?? "neutral"}>{cap(s.outcome || "unknown")}</Badge>
                      <div className="min-w-0 flex-1"><div className="truncate">{s.device || "Unknown device"}<span className="text-muted"> · {s.ip}</span></div><div className="text-xs text-muted truncate">{[s.method && (METHOD[s.method] ?? cap(s.method)), s.net, s.risk > 0 ? `risk ${s.risk}` : ""].filter(Boolean).join(" · ")}</div></div>
                      <time className="text-xs text-muted shrink-0" dateTime={new Date(s.ts * 1000).toISOString()} title={dateTime(s.ts)}>{ago(s.ts)}</time>
                    </li>
                  ))}
                </ul>
              )}
            </Block>

            <Block title="Recent activity">
              {p.activity.length === 0 ? <p className="text-sm text-muted">Nothing recorded.</p> : (
                <ul className="space-y-1.5">
                  {p.activity.map((a) => (
                    <li key={`${a.ts}-${a.event}`} className="text-sm flex items-baseline gap-2"><time className="text-xs text-muted shrink-0 w-16" title={dateTime(a.ts)}>{ago(a.ts)}</time><span className="font-mono text-xs">{a.event}</span>{a.detail && <span className="text-xs text-muted truncate">{a.detail}</span>}</li>
                  ))}
                </ul>
              )}
              <p className="text-xs text-muted mt-3">Opening this profile is recorded in the audit trail.</p>
            </Block>

            {me.role === "admin" && !p.you && <Manage p={p} onClose={onClose} />}

            <div className="flex flex-wrap items-center gap-3 pt-1 border-t border-line text-sm">
              {p.you ? <Link to="/settings" className="text-brand hover:underline" onClick={onClose}>Edit my profile and account</Link> : me.role === "admin" ? <Link to="/settings" className="text-brand hover:underline" onClick={onClose}>All accounts in Settings</Link> : null}
              <Link to="/audit" className="text-brand hover:underline ml-auto" onClick={onClose}>Open the audit trail</Link>
            </div>
          </div>
        )}
      </QueryBoundary>
    </Drawer>
  );
}
