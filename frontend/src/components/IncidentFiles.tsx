import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Download, FileText, Paperclip, ShieldCheck, Trash2 } from "lucide-react";
import { useRef, useState } from "react";
import { del, saveAs, upload } from "../lib/api";
import { dateTime } from "../lib/format";
import { useUploadStatus } from "../lib/queries";
import type { IncidentFile } from "../lib/types";
import { Badge, Button, Card, Input, useToast } from "./ui";

const size = (n: number) => (n < 1024 ? `${n} B` : n < 1024 * 1024 ? `${(n / 1024).toFixed(1)} KB` : `${(n / 1024 / 1024).toFixed(1)} MB`);

/** Files attached to an incident case: screenshots, log extracts, e-mails, reports. Stored encrypted with a recorded SHA-256. */
export function IncidentFiles({ id, files, canAct, isAdmin, closed }: { id: number; files: IncidentFile[]; canAct: boolean; isAdmin: boolean; closed: boolean }) {
  const qc = useQueryClient();
  const toast = useToast();
  const { data: status } = useUploadStatus();
  const pick = useRef<HTMLInputElement>(null);
  const [note, setNote] = useState("");
  const refresh = () => qc.invalidateQueries({ queryKey: ["incident", id] });
  const send = useMutation({
    mutationFn: (f: File) => upload(`/api/incidents/${id}/attachments?name=${encodeURIComponent(f.name)}&note=${encodeURIComponent(note)}`, f),
    onSuccess: () => { setNote(""); refresh(); toast("File attached", "ok"); },
    onError: (e) => toast((e as Error).message, "error"),
  });
  const remove = useMutation({ mutationFn: (fid: number) => del(`/api/incident-files/${fid}`), onSuccess: () => { refresh(); toast("File removed", "ok"); }, onError: (e) => toast((e as Error).message, "error") });
  const get = (f: IncidentFile) => saveAs(`/api/incident-files/${f.id}`).catch((e) => toast((e as Error).message, "error"));

  return (
    <Card className="p-6">
      <div className="flex items-center justify-between gap-3 mb-4">
        <h3 className="font-semibold flex items-center gap-2"><Paperclip size={16} />Attachments</h3>
        <span className="text-xs text-muted num">{files.length} file{files.length === 1 ? "" : "s"}</span>
      </div>
      {files.length === 0 ? <p className="text-sm text-muted mb-4">No files yet. Attach screenshots, log extracts, the reported e-mail or the CERT-In acknowledgement.</p> : (
        <ul className="divide-y divide-line mb-4 border border-line rounded-xl">
          {files.map((f) => (
            <li key={f.id} className="flex items-start gap-3 p-3">
              <FileText size={18} className="text-muted mt-0.5 shrink-0" />
              <div className="min-w-0 flex-1">
                <div className="text-sm font-medium break-all">{f.name}</div>
                {f.note && <div className="text-xs text-muted mt-0.5 break-words">{f.note}</div>}
                <div className="text-xs text-muted mt-1 num flex flex-wrap gap-x-3 gap-y-0.5">
                  <span>{size(f.size)}</span><span>{f.by || "unknown"} · {dateTime(f.added)}</span>
                  <span className="font-mono" title={`SHA-256 ${f.sha256}`}>sha256 {f.sha256.slice(0, 12)}…</span>
                  {f.scanned === "clean" && <Badge tone="low"><ShieldCheck size={11} />Scanned clean</Badge>}
                </div>
              </div>
              <button type="button" onClick={() => get(f)} aria-label={`Download ${f.name}`} title="Download" className="size-8 grid place-items-center rounded-lg text-muted hover:text-ink hover:bg-surface2"><Download size={15} /></button>
              {canAct && (!closed || isAdmin) && <button type="button" onClick={() => confirm(`Remove ${f.name}? The audit trail keeps its hash.`) && remove.mutate(f.id)} aria-label={`Remove ${f.name}`} title="Remove" className="size-8 grid place-items-center rounded-lg text-muted hover:text-crit hover:bg-crit/10"><Trash2 size={15} /></button>}
            </li>
          ))}
        </ul>
      )}
      {canAct && (
        <div className="flex flex-wrap items-center gap-3">
          <Input value={note} onChange={(e) => setNote(e.target.value)} placeholder="Note for the next file (optional)" maxLength={400} aria-label="Note for the next file" className="flex-1 min-w-48 h-9 text-xs" />
          <input ref={pick} type="file" className="sr-only" aria-label="Choose a file to attach" tabIndex={-1} onChange={(e) => { const f = e.target.files?.[0]; if (f) send.mutate(f); e.target.value = ""; }} />
          <Button icon={<Paperclip size={14} />} loading={send.isPending} onClick={() => pick.current?.click()}>Attach a file</Button>
        </div>
      )}
      {status && <p className="text-xs text-muted mt-3">Up to {status.max_mb} MB. Types: {status.types.join(", ")}. Files are checked by content, encrypted at rest and hashed; every download is recorded in the audit trail{status.scanner === "clamav" ? ", and scanned for malware" : ""}.</p>}
    </Card>
  );
}
