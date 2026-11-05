import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useMemo, useState } from "react";
import { Badge, Bar, Card, cx, Input, Label, PageHeader, Segmented, Skeleton, useToast } from "../components/ui";
import { del, post, put, upload } from "../lib/api";
import { ago, utc } from "../lib/format";
import { useControls, useEvidence, useMeta, useUploadStatus } from "../lib/queries";
import type { Control, Me } from "../lib/types";

export default function Controls({ me }: { me: Me }) {
  const { data: controls, isLoading } = useControls();
  const { data: meta } = useMeta();
  const qc = useQueryClient();
  const toast = useToast();
  const [filter, setFilter] = useState<"all" | "todo">("all");
  const [q, setQ] = useState("");
  const canEdit = me.role !== "viewer";

  const save = useMutation({
    mutationFn: ({ id, level, note, evidence }: { id: string; level: number; note: string; evidence: string }) => put(`/api/controls/${id}`, { level, note, evidence }),
    onMutate: async ({ id, level, note, evidence }) => {
      await qc.cancelQueries({ queryKey: ["controls"] });
      const prev = qc.getQueryData<Control[]>(["controls"]);
      qc.setQueryData<Control[]>(["controls"], (s) => s?.map((c) => (c.id === id ? { ...c, level, note, evidence: evidence || c.evidence } : c)));
      return { prev };
    },
    onError: (e, _v, ctx) => { qc.setQueryData(["controls"], ctx?.prev); toast((e as Error).message, "error"); },
    onSettled: () => { for (const k of ["overview", "risks", "compliance", "roadmap", "procedures"]) qc.invalidateQueries({ queryKey: [k] }); },
  });

  const verify = useMutation({
    mutationFn: (id: string) => post(`/api/controls/${id}/verify`),
    onSuccess: () => { for (const k of ["controls", "overview", "risks", "compliance", "roadmap"]) qc.invalidateQueries({ queryKey: [k] }); toast("Rating verified", "ok"); },
    onError: (e) => toast((e as Error).message, "error"),
  });

  const groups = useMemo(() => {
    const out = new Map<string, Control[]>();
    for (const c of controls ?? []) {
      if (filter === "todo" && c.level !== null) continue;
      if (q && !`${c.title} ${c.question} ${c.id}`.toLowerCase().includes(q.toLowerCase())) continue;
      out.set(c.domain, [...(out.get(c.domain) ?? []), c]);
    }
    return [...out.entries()];
  }, [controls, filter, q]);

  const total = controls?.length ?? 0, done = controls?.filter((c) => c.level !== null).length ?? 0;
  const levels = meta?.levels ?? ["Not in place", "Ad hoc", "Defined", "Managed", "Optimised"];

  return (
    <div className="space-y-6">
      <PageHeader title="Controls and assessment" sub="Rate how well each control is implemented. Every answer updates the risk register, legal status, maturity score and roadmap straight away." />
      <Card className="p-5">
        <div className="flex flex-wrap items-center gap-x-8 gap-y-3 justify-between">
          <div className="min-w-60 flex-1 max-w-md"><div className="flex justify-between text-sm mb-2"><span className="font-medium">Assessment progress</span><span className="text-muted num">{done} of {total}</span></div><Bar value={total ? (done / total) * 100 : 0} /></div>
          <div className="flex flex-wrap items-center gap-3">
            <Input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search controls" className="w-52" aria-label="Search controls" />
            <Segmented value={filter} onChange={setFilter} size="sm" options={[{ value: "all", label: "All controls" }, { value: "todo", label: "Not assessed" }]} />
          </div>
        </div>
        <div className="mt-4 pt-4 border-t border-line flex flex-wrap gap-x-5 gap-y-1 text-xs text-muted">
          {levels.map((l, i) => <span key={l}><span className="font-medium text-ink num">{i}</span> {l}</span>)}
        </div>
      </Card>

      {isLoading ? <div className="space-y-3">{[0, 1, 2].map((i) => <Skeleton key={i} className="h-40" />)}</div> : groups.length === 0 ? (
        <Card className="p-10 text-center text-sm text-muted">Nothing to show for this filter.</Card>
      ) : groups.map(([key, list]) => {
        const answered = list.filter((c) => c.level !== null).length;
        return (
          <section key={key}>
            <div className="flex items-baseline justify-between mb-2 px-1">
              <h2 className="text-base font-semibold">{meta?.domains[key]?.name ?? key}</h2>
              <span className="text-xs text-muted">{meta?.domains[key]?.chapter} · <span className="num">{answered}/{list.length}</span> assessed</span>
            </div>
            <Card className="divide-y divide-line">
              {list.map((c) => <ControlRow key={c.id} c={c} me={me} levels={levels} canEdit={canEdit} onChange={(level, note, evidence) => save.mutate({ id: c.id, level, note, evidence })} onVerify={() => verify.mutate(c.id)} />)}
            </Card>
          </section>
        );
      })}
    </div>
  );
}

function ControlRow({ c, me, levels, canEdit, onChange, onVerify }: { c: Control; me: Me; levels: string[]; canEdit: boolean; onChange: (level: number, note: string, evidence: string) => void; onVerify: () => void }) {
  const [note, setNote] = useState(c.note);
  const [evidence, setEvidence] = useState(c.evidence);
  const [open, setOpen] = useState(false);
  const needsEvidence = c.level !== null && c.level >= 3 && !c.evidence.trim() && !c.reviewed_by;
  const canVerify = canEdit && c.level !== null && c.level >= 3 && !c.reviewed_by && c.updated_by !== me.username;
  return (
    <div className="p-5 grid lg:grid-cols-[minmax(0,1fr)_auto] gap-x-8 gap-y-3 items-start">
      <div className="min-w-0">
        <div className="flex flex-wrap items-center gap-2">
          <h3 className="text-sm font-semibold">{c.title}</h3><Badge>{c.id}</Badge><Badge className="capitalize">{c.type}</Badge>
          {needsEvidence && <Badge tone="med">Evidence needed</Badge>}
          {c.stale && <Badge tone="med">Review overdue</Badge>}
          {c.reviewed_by && <Badge tone="low">Verified by {c.reviewed_by}</Badge>}
        </div>
        <p className="text-sm mt-1.5">{c.question}</p>
        <p className="text-xs text-muted mt-1.5">{c.guide}</p>
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-muted mt-2.5">
          <span>ISO 27001: {c.iso}</span><span>Effort {c.effort}/5</span><span>{c.risks.length} risks</span><span>{c.laws.length} legal obligations</span>
          {c.updated && <span title={utc(c.updated)}>Rated {ago(c.updated)} by {c.updated_by}</span>}
          {canEdit && <button type="button" onClick={() => setOpen(!open)} className="text-brand hover:underline">{open ? "Hide evidence and note" : "Evidence and note"}</button>}
          {canVerify && <button type="button" onClick={onVerify} className="text-brand hover:underline">Verify this rating</button>}
        </div>
        {open && (
          <div className="mt-3 grid sm:grid-cols-2 gap-3">
            <div><Label htmlFor={`ev-${c.id}`} hint={c.level !== null && c.level >= 3 ? "required for Managed or better" : "optional"}>Evidence</Label>
              <Input id={`ev-${c.id}`} value={evidence} onChange={(e) => setEvidence(e.target.value)} onBlur={() => c.level !== null && evidence !== c.evidence && onChange(c.level, note, evidence)} placeholder="Policy v3, audit report 2026-09, screenshot link" maxLength={500} /></div>
            <div><Label htmlFor={`nt-${c.id}`}>Note</Label>
              <Input id={`nt-${c.id}`} value={note} onChange={(e) => setNote(e.target.value)} onBlur={() => c.level !== null && note !== c.note && onChange(c.level, note, "")} placeholder="Comment" maxLength={500} /></div>
          </div>
        )}
        {open && <EvidenceLog id={c.id} />}
        {!open && c.evidence && <p className="text-xs mt-2 text-muted">Evidence: {c.evidence}</p>}
        {!open && c.note && <p className="text-xs mt-1 text-muted italic">“{c.note}”</p>}
      </div>
      <div className={cx("lg:justify-self-end", !canEdit && "pointer-events-none opacity-70")}>
        <Segmented value={c.level} onChange={(v) => onChange(v, note, evidence)} options={[0, 1, 2, 3, 4].map((n) => ({ value: n, label: String(n), title: levels[n] }))} />
        <div className="text-xs text-muted mt-1.5 lg:text-right h-4">{c.level !== null ? levels[c.level] : "Not assessed"}{c.capped ? " · counted as Defined" : ""}</div>
      </div>
    </div>
  );
}

const kb = (n: number) => (n < 1024 * 1024 ? `${Math.max(1, Math.round(n / 1024))} KB` : `${(n / 1024 / 1024).toFixed(1)} MB`);

/** Evidence register for one control: links, notes and files, each with who added it and when. Files are encrypted at rest and hashed. */
function EvidenceLog({ id }: { id: string }) {
  const qc = useQueryClient();
  const toast = useToast();
  const { data } = useEvidence(id);
  const { data: up } = useUploadStatus();
  const [title, setTitle] = useState("");
  const [url, setUrl] = useState("");
  const [file, setFile] = useState<File | null>(null);
  const refresh = () => { qc.invalidateQueries({ queryKey: ["evidence", id] }); };
  const err = (e: unknown) => toast((e as Error).message, "error");
  const done = () => { refresh(); setTitle(""); setUrl(""); setFile(null); };
  const add = useMutation({
    mutationFn: () => (file
      ? upload(`/api/evidence/upload?control_id=${encodeURIComponent(id)}&name=${encodeURIComponent(file.name)}&title=${encodeURIComponent(title)}`, file)
      : post("/api/evidence", { control_id: id, title, url })),
    onSuccess: done, onError: err,
  });
  const restoreEv = useMutation({ mutationFn: (rid: number) => post(`/api/trash/evidence/${rid}/restore`), onSuccess: () => { refresh(); toast("Evidence restored", "ok"); }, onError: err });
  const remove = useMutation({ mutationFn: (rid: number) => del(`/api/evidence/${rid}`), onSuccess: (_r, rid) => { refresh(); toast("Evidence moved to the trash", "ok", { label: "Undo", onClick: () => restoreEv.mutate(rid) }); }, onError: err });
  const tooBig = !!file && !!up && file.size > up.max_mb * 1024 * 1024;
  return (
    <div className="mt-4 rounded-xl border border-line bg-surface2 p-3.5">
      <div className="text-xs font-medium mb-2">Evidence register</div>
      {data?.length ? (
        <ul className="space-y-1.5 mb-3">
          {data.map((e) => (
            <li key={e.id} className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-xs">
              {e.file_id ? <a href={`/api/files/${e.file_id}`} className="text-brand hover:underline truncate">{e.title}</a>
                : e.url ? <a href={e.url} target="_blank" rel="noreferrer noopener" className="text-brand hover:underline truncate">{e.title}</a> : <span className="truncate">{e.title}</span>}
              {e.file_id && <span className="text-muted num" title={`SHA-256 ${e.file_sha256}`}>{e.file_name} · {kb(e.file_size ?? 0)} · {e.file_sha256?.slice(0, 8)}{e.file_scanned === "clean" ? " · scanned" : ""}</span>}
              <span className="text-muted shrink-0">{e.by} · {ago(e.added)}</span>
              <button type="button" onClick={() => remove.mutate(e.id)} aria-label={`Remove evidence ${e.title}`} className="ml-auto text-muted hover:text-crit">Remove</button>
            </li>
          ))}
        </ul>
      ) : <p className="text-xs text-muted mb-3">Nothing attached yet.</p>}
      <form className="flex flex-wrap gap-2" onSubmit={(e) => { e.preventDefault(); if (!tooBig) add.mutate(); }}>
        <Input value={title} onChange={(e) => setTitle(e.target.value)} placeholder="What it shows" aria-label="Evidence title" className="flex-1 min-w-40" maxLength={140} required={!file} />
        {!file && <Input value={url} onChange={(e) => setUrl(e.target.value)} placeholder="https:// link (optional)" aria-label="Evidence link" className="flex-1 min-w-40" type="url" maxLength={400} />}
        <input type="file" aria-label="Evidence file" className="text-xs max-w-56" accept={up?.types.map((t) => `.${t}`).join(",")} onChange={(e) => setFile(e.target.files?.[0] ?? null)} />
        <button type="submit" disabled={add.isPending || tooBig} className="h-9 px-3 rounded-lg border border-line bg-surface text-xs font-medium hover:bg-surface2 disabled:opacity-50">{add.isPending ? "Saving" : file ? "Upload" : "Attach"}</button>
      </form>
      {tooBig && <p className="text-[11px] text-crit mt-2" role="alert">That file is larger than {up?.max_mb} MB.</p>}
      <p className="text-[11px] text-muted mt-2">Files up to {up?.max_mb ?? 10} MB ({up?.types.join(", ") ?? "pdf, png, jpg, txt, csv, docx, xlsx"}) are encrypted on the server and fingerprinted with SHA-256; the fingerprint is written to the audit trail and checked on every download.{up?.scanner === "clamav" ? " Files are scanned for malware before they are stored." : " No malware scanner is connected, so open downloaded files with care."}</p>
    </div>
  );
}
