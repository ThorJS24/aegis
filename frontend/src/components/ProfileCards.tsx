import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Download, LogOut, MonitorSmartphone, Trash2 } from "lucide-react";
import { useState } from "react";
import { del, get, post } from "../lib/api";
import { ago } from "../lib/format";
import type { Me } from "../lib/types";
import { Badge, Button, Card, CardHeader, Input, Label, Modal, useToast } from "./ui";
import { ConfirmField } from "./ConfirmField";

import { RightsCard } from "./PrivacyRights";

type Session = { id: string; created: number; last_seen: number; ip: string; device: string; current: boolean; waiting_for_second_step: boolean };

/** Every place this account is signed in, so a forgotten browser can be signed out from somewhere else. */
export function SessionsCard() {
  const qc = useQueryClient();
  const toast = useToast();
  const { data } = useQuery({ queryKey: ["sessions"], queryFn: () => get<{ sessions: Session[]; limits?: { idle_minutes: number; max_hours: number } }>("/api/auth/sessions"), refetchInterval: 20_000 });
  const done = () => qc.invalidateQueries({ queryKey: ["sessions"] });
  const one = useMutation({ mutationFn: (id: string) => del(`/api/auth/sessions/${id}`), onSuccess: () => { toast("Signed out.", "ok"); done(); }, onError: (e) => toast((e as Error).message, "error") });
  const others = useMutation({ mutationFn: () => post<{ ended: number }>("/api/auth/sessions/end-others"), onSuccess: (r) => { toast(r.ended ? `Signed out of ${r.ended} other session${r.ended === 1 ? "" : "s"}.` : "There were no other sessions.", "ok"); done(); }, onError: (e) => toast((e as Error).message, "error") });
  const rows = data?.sessions ?? [];
  return (
    <Card>
      <CardHeader title="Where you are signed in" icon={<MonitorSmartphone size={16} />} sub="If you see a device or network you do not recognise, sign it out and change your password. Sessions also end by themselves after a period of inactivity."
        action={rows.length > 1 && <Button size="sm" variant="danger" icon={<LogOut size={13} />} loading={others.isPending} onClick={() => others.mutate()}>Sign out everywhere else</Button>} />
      {data?.limits && <p className="px-5 pb-3 text-xs text-muted">A session ends after {data.limits.idle_minutes} minutes without use, or {data.limits.max_hours} hours after you signed in, whichever comes first. Signing out ends it at once on the server.</p>}
      <ul className="divide-y divide-line border-t border-line">
        {rows.map((s) => (
          <li key={s.id} className="px-5 py-3.5 flex items-center gap-3 flex-wrap">
            <span className="size-9 rounded-lg bg-surface2 grid place-items-center shrink-0"><MonitorSmartphone size={16} /></span>
            <div className="min-w-0 flex-1">
              <div className="text-sm font-medium flex items-center gap-2 flex-wrap">{s.device}{s.current && <Badge tone="low" dot>This device</Badge>}{s.waiting_for_second_step && <Badge tone="med">Waiting for second step</Badge>}</div>
              <div className="text-xs text-muted"><span className="font-mono">{s.ip || "unknown network"}</span> · active {ago(s.last_seen)} · signed in {ago(s.created)}</div>
            </div>
            {!s.current && <Button size="sm" variant="ghost" loading={one.isPending && one.variables === s.id} onClick={() => one.mutate(s.id)}>Sign out</Button>}
          </li>
        ))}
      </ul>
    </Card>
  );
}

/** A copy of what Aegis holds about you, and a way to leave. Both are plain to find and say exactly what they do. */
export function YourDataCard({ me }: { me: Me }) {
  const toast = useToast();
  const [open, setOpen] = useState(false);
  const [pw, setPw] = useState("");
  const [confirm, setConfirm] = useState("");
  const close = useMutation({
    mutationFn: () => post("/api/auth/delete-account", { password: pw, confirm }),
    onSuccess: () => { window.location.href = "/"; },
    onError: (e) => toast((e as Error).message, "error"),
  });
  return (
    <div className="space-y-6">
      <Card>
        <CardHeader title="Download your data" icon={<Download size={16} />} sub="A single file with your profile, sign-in methods and history, sessions, remembered devices, API token names, and every entry in the audit trail that records something you did. Passwords, authenticator seeds, token values and recovery codes are left out, because they are keys, not information about you." />
        <div className="px-5 pb-5"><a href="/api/auth/export"><Button icon={<Download size={14} />}>Download my data (JSON)</Button></a></div>
      </Card>
      <RightsCard />
      <Card className="border-crit/40">
        <CardHeader title="Close your account" icon={<Trash2 size={16} />} sub="This signs you out everywhere and stops the account from working." />
        <div className="px-5 pb-5 space-y-4">
          <ul className="text-sm space-y-2 list-disc pl-5 text-muted">
            <li><span className="text-ink font-medium">Closed at once.</span> The account cannot sign in, every session and remembered device ends.</li>
            <li><span className="text-ink font-medium">Held for 30 days.</span> An administrator can restore it during that time, in case of a mistake. After that it is removed.</li>
            <li><span className="text-ink font-medium">What stays.</span> The audit trail keeps a record of what the account did. It is a tamper-evident chain used as evidence, so entries cannot be removed without breaking it for everyone.</li>
            {me.role === "admin" && <li><span className="text-ink font-medium">Administrators.</span> You cannot close the only administrator account.</li>}
          </ul>
          <Button variant="danger" icon={<Trash2 size={14} />} onClick={() => setOpen(true)}>Close my account</Button>
        </div>
      </Card>
      <Modal open={open} onClose={() => { setOpen(false); setPw(""); setConfirm(""); }} title="Close your account?" width={460}>
        <div className="space-y-4">
          <p className="text-sm text-muted leading-relaxed">You will be signed out everywhere and will not be able to sign in again unless an administrator restores the account within 30 days. Download your data first if you want a copy.</p>
          <ConfirmField id="dl-p" label="Your password" value={pw} onChange={(v) => setPw(v)} />
          <div><Label htmlFor="dl-c" hint={`type ${me.username}`}>Confirm your username</Label><Input id="dl-c" value={confirm} onChange={(e) => setConfirm(e.target.value)} autoComplete="off" /></div>
          <div className="flex justify-end gap-2"><Button onClick={() => { setOpen(false); setPw(""); setConfirm(""); }}>Keep my account</Button>
            <Button variant="danger" loading={close.isPending} disabled={!pw || confirm.trim().toLowerCase() !== me.username.toLowerCase()} onClick={() => close.mutate()}>Close account</Button></div>
        </div>
      </Modal>
    </div>
  );
}
