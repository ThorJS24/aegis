import { useMutation } from "@tanstack/react-query";
import { DatabaseBackup, Download, RotateCcw, ShieldAlert, Upload } from "lucide-react";
import { useRef, useState } from "react";
import { saveAs, sendRaw } from "../lib/api";
import { dateTime } from "../lib/format";
import { useDemo } from "../lib/queries";
import type { Me } from "../lib/types";
import { Badge, Button, Card, CardHeader, Input, Label, useDone, useToast } from "./ui";

interface Inspect { applied: boolean; created: number; uploads: number; keys: string[]; users: number; audit_entries: number; incidents: number; kept_aside?: string; relogin?: boolean }

const MIN = 12;

/** Encrypted full backups (database, uploaded files and key files) and a verified restore. */
export function Backups({ me }: { me: Me }) {
  const toast = useToast();
  const { data: demo } = useDemo();
  const pg = demo?.backend === "postgresql";
  return (
    <div className="space-y-4">
      {pg && (
        <div className="flex gap-3 rounded-xl border border-high/40 bg-high/5 px-4 py-3 text-sm"><ShieldAlert size={18} className="text-high shrink-0 mt-0.5" /><span>This install runs on PostgreSQL. In-app backups cover SQLite installs only; back the database up with <code className="font-mono text-xs">pg_dump</code> (see the README) and keep the uploads folder and key files with it.</span></div>
      )}
      <Card className="p-5 flex items-center justify-between gap-4 flex-wrap">
        <div><h3 className="font-semibold text-sm">Quick snapshot</h3><p className="text-xs text-muted mt-0.5 max-w-xl">An unencrypted copy of just the database, for a fast local copy. Key files and uploaded evidence are not included, so it cannot restore a working install on its own; for that, use the encrypted backup below.</p></div>
        <a href="/api/admin/backup"><Button icon={<Download size={14} />} disabled={pg}>Download database snapshot</Button></a>
      </Card>
      <div className="grid lg:grid-cols-2 gap-4 items-start">
        <Create me={me} disabled={pg} toast={toast} />
        <Restore me={me} disabled={pg} toast={toast} />
      </div>
      <Card className="p-5 text-sm text-muted leading-relaxed">
        <p><span className="text-ink font-medium">What is in a backup:</span> the whole database (users, assessments, incidents, registers, audit trail), every uploaded file (already encrypted) and the key files that open them, all sealed together with your passphrase using AES-256-GCM. Without the key files the uploads and saved secrets would be unreadable, which is why they travel with the backup.</p>
        <p className="mt-2"><span className="text-ink font-medium">Keep it safe:</span> the passphrase is never stored and cannot be recovered. Keep the file and the passphrase in different places, and test a restore on a spare machine now and then; an untested backup is a hope, not a backup.</p>
      </Card>
    </div>
  );
}

function Create({ me, disabled, toast }: { me: Me; disabled: boolean; toast: ReturnType<typeof useToast> }) {
  const [pass, setPass] = useState("");
  const [again, setAgain] = useState("");
  const [pw, setPw] = useState("");
  const make = useMutation({
    mutationFn: () => saveAs("/api/admin/backup/encrypted", { method: "POST", body: { passphrase: pass, password: pw } }),
    onSuccess: (name) => { setPass(""); setAgain(""); setPw(""); toast(`Saved ${name}`, "ok"); },
    onError: (e) => toast((e as Error).message, "error"),
  });
  const ok = pass.length >= MIN && pass === again && (me.sso || pw.length > 0) && !disabled;
  const madeDone = useDone(make.isSuccess);
  return (
    <Card>
      <CardHeader title="Create an encrypted backup" icon={<DatabaseBackup size={16} />} sub="Downloads a single file you can restore from." />
      <form onSubmit={(e) => { e.preventDefault(); ok && make.mutate(); }} className="px-5 pb-5 space-y-4">
        <div><Label htmlFor="bk1" hint={`at least ${MIN} characters`}>Backup passphrase</Label><Input id="bk1" type="password" autoComplete="new-password" value={pass} onChange={(e) => setPass(e.target.value)} maxLength={200} /></div>
        <div><Label htmlFor="bk2">Repeat the passphrase</Label><Input id="bk2" type="password" autoComplete="new-password" value={again} onChange={(e) => setAgain(e.target.value)} maxLength={200} aria-invalid={!!again && again !== pass} />
          {again && again !== pass && <p className="text-xs text-crit mt-1">The two passphrases differ.</p>}</div>
        {!me.sso && <div><Label htmlFor="bk3">Your account password</Label><Input id="bk3" type="password" autoComplete="current-password" value={pw} onChange={(e) => setPw(e.target.value)} maxLength={200} /></div>}
        <Button type="submit" variant="primary" icon={<Download size={14} />} loading={make.isPending} done={madeDone} disabled={!ok}>Create and download</Button>
      </form>
    </Card>
  );
}

function Restore({ me, disabled, toast }: { me: Me; disabled: boolean; toast: ReturnType<typeof useToast> }) {
  const pick = useRef<HTMLInputElement>(null);
  const [file, setFile] = useState<File | null>(null);
  const [pass, setPass] = useState("");
  const [pw, setPw] = useState("");
  const [word, setWord] = useState("");
  const [info, setInfo] = useState<Inspect | null>(null);
  const headers = { "X-Backup-Passphrase": pass, "X-Confirm-Password": pw };
  const check = useMutation({
    mutationFn: () => sendRaw<Inspect>("/api/admin/restore", file!, headers),
    onSuccess: (r) => { setInfo(r); setWord(""); },
    onError: (e) => { setInfo(null); toast((e as Error).message, "error"); },
  });
  const apply = useMutation({
    mutationFn: () => sendRaw<Inspect>("/api/admin/restore?confirm=RESTORE", file!, headers),
    onSuccess: (r) => { setInfo(r); toast(r.relogin ? "Backup restored. Please sign in again." : "Backup restored. Reloading…", "ok"); setTimeout(() => { window.location.href = "/"; }, 2500); },
    onError: (e) => toast((e as Error).message, "error"),
  });
  const ready = !!file && pass.length > 0 && (me.sso || pw.length > 0) && !disabled;
  const checkedDone = useDone(check.isSuccess);
  return (
    <Card>
      <CardHeader title="Restore from a backup" icon={<RotateCcw size={16} />} sub="Replaces everything in this install with the backup's contents." />
      <div className="px-5 pb-5 space-y-4">
        <div>
          <Label htmlFor="rs0">Backup file</Label>
          <div className="flex items-center gap-3">
            <input ref={pick} id="rs0" type="file" accept=".aegisbak" className="sr-only" onChange={(e) => { setFile(e.target.files?.[0] ?? null); setInfo(null); }} />
            <Button type="button" icon={<Upload size={14} />} onClick={() => pick.current?.click()} disabled={disabled}>Choose file</Button>
            <span className="text-sm text-muted truncate">{file ? `${file.name} (${(file.size / 1024 / 1024).toFixed(1)} MB)` : "No file chosen"}</span>
          </div>
        </div>
        <div><Label htmlFor="rs1">Backup passphrase</Label><Input id="rs1" type="password" autoComplete="off" value={pass} onChange={(e) => { setPass(e.target.value); setInfo(null); }} maxLength={200} /></div>
        {!me.sso && <div><Label htmlFor="rs2">Your account password</Label><Input id="rs2" type="password" autoComplete="current-password" value={pw} onChange={(e) => setPw(e.target.value)} maxLength={200} /></div>}
        <Button onClick={() => check.mutate()} loading={check.isPending} done={checkedDone} disabled={!ready}>Check the backup</Button>

        {info && !info.applied && (
          <div className="rounded-xl border border-line p-4 space-y-3" role="status">
            <div className="flex items-center gap-2"><Badge tone="low">Verified</Badge><span className="text-sm">Made {dateTime(info.created)}</span></div>
            <ul className="text-sm text-muted grid grid-cols-2 gap-x-4 gap-y-1">
              <li>{info.users} user{info.users === 1 ? "" : "s"}</li><li>{info.incidents} incident{info.incidents === 1 ? "" : "s"}</li>
              <li>{info.audit_entries} audit entries</li><li>{info.uploads} uploaded file{info.uploads === 1 ? "" : "s"}</li>
              <li className="col-span-2">Key files: {info.keys.length ? info.keys.join(", ") : "none (this install takes its keys from the environment)"}</li>
            </ul>
            <div className="rounded-lg border border-crit/40 bg-crit/5 px-3 py-2 text-xs leading-relaxed">Restoring <strong>replaces</strong> the current database, uploads and keys with the backup&rsquo;s. Everything done since it was made is gone from the application, <strong>including security changes</strong>: passwords, two-step settings, passkeys and API tokens go back to how they were, so review Users and API access afterwards. Everyone else is signed out. The current state is kept in a <code className="font-mono">before-restore-…</code> folder inside the data directory.</div>
            <div><Label htmlFor="rs3" hint="type RESTORE to confirm">Confirmation</Label><Input id="rs3" value={word} onChange={(e) => setWord(e.target.value)} autoComplete="off" /></div>
            <Button variant="danger" icon={<RotateCcw size={14} />} loading={apply.isPending} disabled={word !== "RESTORE"} onClick={() => apply.mutate()}>Restore now</Button>
          </div>
        )}
        {info?.applied && <p className="text-sm text-low" role="status">Restored. The previous state is kept at <code className="font-mono text-xs break-all">{info.kept_aside}</code>.</p>}
      </div>
    </Card>
  );
}
