import { useQuery } from "@tanstack/react-query";
import { Clock, EyeOff, KeyRound, Lock, Mail, MapPin, Phone, ShieldAlert, ShieldCheck } from "lucide-react";
import type { ReactNode } from "react";
import { Link } from "react-router";
import { get } from "../lib/api";
import { ago, cap, dateOnly, dateTime } from "../lib/format";
import type { Me } from "../lib/types";
import { Avatar } from "./Avatar";
import { QueryBoundary } from "./states";
import { Badge, Drawer } from "./ui";

interface Profile {
  id: number; username: string; name: string; pronouns: string; role: string; bio: string; job_title: string; department: string; location: string; employee_id: string; timezone: string;
  avatar_color: string; photo: number | null; unit: string; manager: string; responsibilities: string[]; availability: string; ooo_until: number | null; covered_by: string;
  email: string; email_verified: boolean; email_hidden: boolean; phone: string; phone_hidden: boolean; you: boolean; in_directory: boolean; created: number;
  security: { methods: string[]; second_step: boolean; sso: boolean; locked: boolean; failed_attempts: number; must_change_password: boolean; last_sign_in: number | null; last_method: string; open_sessions: number };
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

            <div className="flex flex-wrap items-center gap-3 pt-1 border-t border-line text-sm">
              {p.you ? <Link to="/settings" className="text-brand hover:underline" onClick={onClose}>Edit my profile</Link> : me.role === "admin" ? <Link to="/settings" className="text-brand hover:underline" onClick={onClose}>Manage accounts in Settings</Link> : null}
              <Link to="/audit" className="text-brand hover:underline ml-auto" onClick={onClose}>Open the audit trail</Link>
            </div>
          </div>
        )}
      </QueryBoundary>
    </Drawer>
  );
}
