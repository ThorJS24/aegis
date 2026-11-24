import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowLeft, Download, FolderOpen, Play, Printer, ShieldCheck, Siren, Trash2 } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { Link, useNavigate, useParams, useSearchParams } from "react-router";
import { CommandConsole, type Ran } from "../components/CommandConsole";
import { List, PublicRecord } from "../components/CaseParts";
import { LookupPanel } from "../components/LookupPanel";
import { IncidentFiles } from "../components/IncidentFiles";
import { Objectives } from "../components/Objectives";
import { QueryBoundary } from "../components/states";
import { Badge, bandTone, Bar, Button, Card, CardHeader, Empty, Modal, PageHeader, Segmented, Skeleton, Tabs, Textarea, useToast } from "../components/ui";
import { useUnsavedGuard } from "../components/Safety";
import { del, get, patch, post, saveAs } from "../lib/api";
import { buildReport, type Report, toMarkdown } from "../lib/caseReport";
import { countdown, dateTime, sevBand, utc } from "../lib/format";
import { adopt } from "../lib/labStore";
import type { World } from "../lib/labshell";
import { type Case, caseById, CASES } from "../lib/malwareCase";
import { met, objectivesFor } from "../lib/objectives";
import { useNow } from "../lib/state";
import type { CaseSummary, CaseWorkspace, HashLookup, Me } from "../lib/types";

/** What the server already knows about the case's sample, so a report does not depend on a lookup made in this browser tab. */
const useCachedVt = (sha?: string) => useQuery({ queryKey: ["vt-cached", sha], enabled: !!sha, staleTime: 30_000, queryFn: () => get<HashLookup & { found: boolean | null }>(`/api/intel/cached/${sha}`) }).data ?? null;

const KIND_LABEL = Object.fromEntries(CASES.map((c) => [c.id, c.label]));

/** Case list, and the page for one case. */
export default function Cases({ me }: { me: Me }) {
  const { id } = useParams();
  const [params] = useSearchParams();
  if (id && params.get("view") === "report") return <ReportPage id={Number(id)} />;
  return id ? <Workspace id={Number(id)} me={me} /> : <CaseList me={me} />;
}

function CaseList({ me }: { me: Me }) {
  const nav = useNavigate();
  const toast = useToast();
  const canAct = me.role !== "viewer";
  const q = useQuery({ queryKey: ["cases"], queryFn: () => get<{ cases: CaseSummary[] }>("/api/cases") });
  const open = useMutation({ mutationFn: (kind: string) => post<{ id: number }>("/api/cases", { kind }), onSuccess: (r) => nav(`/cases/${r.id}`), onError: (e) => toast((e as Error).message, "error") });
  return (
    <div className="space-y-6 max-w-5xl">
      <PageHeader title="Cases" sub="A case keeps the incident, its files and scanner results, the hash lookup, the lab and the legal clocks in one place. Start one from a malware template." />
      {canAct && (
        <Card>
          <CardHeader title="Open a case" sub="Nothing is sent to the SIEM until you start the incident on the case page." />
          <div className="px-5 pb-5 grid grid-cols-[repeat(auto-fit,minmax(min(100%,13rem),1fr))] gap-3">
            {CASES.map((c) => (
              <button key={c.id} type="button" disabled={open.isPending} onClick={() => open.mutate(c.id)} className="text-left rounded-xl border border-line p-4 hover:border-brand hover:bg-surface2 transition-colors disabled:opacity-60">
                <div className="font-medium text-sm">{c.label}</div><div className="text-xs text-muted mt-0.5">{c.kind}</div>
                <div className="text-xs text-muted mt-2">{objectivesFor(c.id).length} objectives</div>
              </button>
            ))}
          </div>
        </Card>
      )}
      <Card>
        <CardHeader title="Your cases" />
        <QueryBoundary query={q} isEmpty={(d) => d.cases.length === 0} empty={{ title: "No cases yet", hint: canAct ? "Open one from a template above." : "An analyst can open one." }} skeleton={<Skeleton className="h-32 m-5" />}>
          {(d) => (
            <ul className="divide-y divide-line">
              {d.cases.map((c) => (
                <li key={c.id}>
                  <Link to={`/cases/${c.id}`} className="flex flex-wrap items-center gap-x-3 gap-y-1 px-5 py-3 hover:bg-surface2">
                    <span className="font-medium text-sm">{c.title}</span><Badge>{KIND_LABEL[c.kind] ?? c.kind}</Badge>
                    <Badge tone={c.status === "open" ? "accent" : "neutral"}>{c.status === "open" ? "Open" : "Closed"}</Badge>
                    {c.severity !== null && <Badge tone={bandTone(sevBand(c.severity))} className="capitalize">{sevBand(c.severity)}</Badge>}
                    <span className="ml-auto text-xs text-muted num">{c.incident_id ? `Incident #${c.incident_id}` : "Incident not started"} · {c.objectives_done} of {objectivesFor(c.kind).length} objectives · {dateTime(c.created)}</span>
                  </Link>
                </li>
              ))}
            </ul>
          )}
        </QueryBoundary>
      </Card>
    </div>
  );
}

type Tab = "lab" | "files" | "intel" | "ref" | "timeline" | "notes";

function Clock({ label, due, done }: { label: string; due: number | null; done: number | null }) {
  const now = useNow();
  if (!due) return <div><div className="text-xs text-muted">{label}</div><div className="text-sm text-muted mt-1">Not applicable</div></div>;
  const c = countdown(due, done ?? now);
  return (
    <div><div className="text-xs text-muted">{label}</div>
      <div className={`font-mono text-xl font-semibold num mt-0.5 ${!done && c.overdue ? "text-crit" : ""}`}>{done ? "Reported" : c.text}</div>
      <div className="text-xs text-muted">{done ? `on ${dateTime(done)}` : c.overdue ? "Overdue" : `due ${dateTime(due)}`}</div></div>
  );
}

function Workspace({ id, me }: { id: number; me: Me }) {
  const q = useQuery({ queryKey: ["case", id], queryFn: () => get<CaseWorkspace>(`/api/cases/${id}`), refetchInterval: 20_000 });
  return (
    <QueryBoundary query={q} empty={{ title: "Case not found" }} skeleton={<div className="space-y-4"><Skeleton className="h-9 w-72" /><Skeleton className="h-32" /><Skeleton className="h-96" /></div>}>
      {(ws) => <Loaded ws={ws} me={me} />}
    </QueryBoundary>
  );
}

function Loaded({ ws, me }: { ws: CaseWorkspace; me: Me }) {
  const qc = useQueryClient();
  const toast = useToast();
  const nav = useNavigate();
  const canAct = me.role !== "viewer";
  const c: Case = caseById(ws.kind);
  const key = `case:${ws.id}`;
  const [params, setParams] = useSearchParams();
  const tab = (params.get("tab") as Tab) || "lab";
  const objs = objectivesFor(ws.kind);
  const inc = ws.incident;
  const [notes, setNotes] = useState(ws.notes);
  const synced = useRef(ws.notes);
  useUnsavedGuard(canAct && notes !== synced.current);

  // A lab saved on the server (another browser, an earlier visit) is picked up if this tab has none of its own.
  useEffect(() => { if (ws.lab) adopt(key, ws.kind, ws.lab as unknown as World); }, [ws.lab, ws.kind, key]);
  const refresh = () => { for (const k of ["case", "cases", "incidents", "incident", "siem-stats", "overview", "alerts"]) qc.invalidateQueries({ queryKey: [k] }); };

  const start = useMutation({
    mutationFn: () => post<{ incident_id: number; events: number; rule: string }>(`/api/cases/${ws.id}/start`),
    onSuccess: (r) => { refresh(); toast(`${r.events} events sent. The ${r.rule} rule fired and incident #${r.incident_id} opened.`, "ok"); },
    onError: (e) => toast((e as Error).message, "error"),
  });
  const save = useMutation({
    mutationFn: (b: { sh: string; command: string; world: unknown; done: Record<string, string>; detections: { name: string; signature: string; sha256: string }[] }) => post(`/api/cases/${ws.id}/lab`, b),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ["case", ws.id] }); qc.invalidateQueries({ queryKey: ["incident"] }); qc.invalidateQueries({ queryKey: ["alerts"] }); },
  });
  const upd = useMutation({ mutationFn: (b: Record<string, unknown>) => patch<CaseWorkspace>(`/api/cases/${ws.id}`, b), onSuccess: (d) => { qc.setQueryData(["case", ws.id], d); qc.invalidateQueries({ queryKey: ["cases"] }); }, onError: (e) => toast((e as Error).message, "error") });

  const onRan = (r: Ran) => {
    if (!canAct) return;
    const done = met(ws.kind, r.world);
    const same = Object.keys(done).length === Object.keys(ws.objectives).length && Object.keys(done).every((k) => k in ws.objectives);
    if (!r.changed && !r.detections.length && same) return; // reading the lab changes nothing worth recording
    save.mutate({ sh: r.sh, command: r.changed || r.detections.length ? r.command : "", world: r.world, done, detections: r.detections });
  };
  const onReset = () => { if (canAct) post(`/api/cases/${ws.id}/lab/reset`).then(() => qc.invalidateQueries({ queryKey: ["case", ws.id] })).catch((e) => toast((e as Error).message, "error")); };

  const vt = useCachedVt(c.sha256);
  const [gone, setGone] = useState(false);
  const sign = useMutation({
    mutationFn: () => saveAs(`/api/cases/${ws.id}/report/sign`, { method: "POST", body: { markdown: toMarkdown(buildReport(ws, c, vt)) } }),
    onSuccess: (name) => toast(`Signed and saved as ${name}`, "ok"), onError: (e) => toast((e as Error).message, "error"),
  });
  const remove = useMutation({ mutationFn: () => del(`/api/cases/${ws.id}`), onSuccess: () => { refresh(); toast("Case deleted", "ok"); nav("/cases"); }, onError: (e) => toast((e as Error).message, "error") });
  const doneN = Object.keys(ws.objectives).length;
  const download = () => {
    const report = buildReport(ws, c, vt);
    const url = URL.createObjectURL(new Blob([toMarkdown(report)], { type: "text/markdown;charset=utf-8" }));
    const a = document.createElement("a");
    a.href = url; a.download = `aegis-case-${ws.id}-${ws.kind}.md`; document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 10_000);
  };

  return (
    <div className="space-y-6 max-w-7xl">
      <Link to="/cases" className="inline-flex items-center gap-1 text-sm text-muted hover:text-ink"><ArrowLeft size={14} aria-hidden />All cases</Link>
      <PageHeader title={ws.title} sub={`${c.label}: ${c.kind.toLowerCase()}. Opened by ${ws.by || "unknown"} on ${dateTime(ws.created)}. Host in the SIEM: ${ws.host}.`}
        actions={<div className="flex flex-wrap items-center gap-2">
          <Button icon={<Download size={14} />} onClick={download}>Report (.md)</Button>
          <Button icon={<Printer size={14} />} onClick={() => nav(`/cases/${ws.id}?view=report`)}>Print or save as PDF</Button>
          {canAct && <Button icon={<ShieldCheck size={14} />} loading={sign.isPending} onClick={() => sign.mutate()} title="A zip with the report, a signature from this server's key, the public key and how to verify it offline">Signed package (.zip)</Button>}
          {me.role === "admin" && <Button variant="ghost" icon={<Trash2 size={14} />} onClick={() => setGone(true)}>Delete</Button>}
          {canAct && <Segmented value={ws.status} onChange={(s) => upd.mutate({ status: s })} options={[{ value: "open", label: "Open" }, { value: "closed", label: "Closed" }]} />}
        </div>} />

      {!inc ? (
        <Card className="p-5 flex flex-wrap items-center gap-4">
          <div className="min-w-0 flex-1"><div className="font-medium text-sm">Start the incident</div>
            <p className="text-sm text-muted mt-0.5">Sends this case's synthetic events to the SIEM, the way an endpoint agent would. The detection rule fires, an alert is raised and an incident opens with its CERT-In and DPDP clocks. Nothing is attacked.</p></div>
          {canAct ? <Button variant="primary" icon={<Play size={14} />} loading={start.isPending} onClick={() => start.mutate()}>Start the incident</Button> : <span className="text-sm text-muted">An analyst can start it.</span>}
        </Card>
      ) : (
        <Card className="p-5 grid grid-cols-2 md:grid-cols-3 xl:grid-cols-5 gap-x-5 gap-y-4">
          <div><div className="text-xs text-muted">Incident</div>
            <div className="mt-0.5 flex items-center gap-2"><Badge tone={bandTone(sevBand(inc.severity))} className="capitalize">{sevBand(inc.severity)}</Badge><Badge className="capitalize">{inc.status}</Badge></div>
            <Link to={`/incidents/${inc.id}`} className="text-sm text-brand hover:underline inline-flex items-center gap-1 mt-1"><Siren size={13} aria-hidden />#{inc.id}, open the incident</Link></div>
          <Clock label="CERT-In report (6 hours)" due={inc.certin_deadline} done={inc.certin_reported} />
          <Clock label="DPDP Board report (72 hours)" due={inc.dpdp_deadline} done={inc.dpdp_reported} />
          <div><div className="text-xs text-muted">Objectives</div><div className="font-mono text-xl font-semibold num mt-0.5">{doneN} of {objs.length}</div><Bar value={(100 * doneN) / objs.length} className="mt-1.5" /></div>
          <div><div className="text-xs text-muted">Files</div><div className="font-mono text-xl font-semibold num mt-0.5">{inc.files.length}</div><div className="text-xs text-muted">{ws.blocked.length ? `${ws.blocked.length} blocked by the scanner` : "none blocked"}</div></div>
        </Card>
      )}

      <Modal open={gone} onClose={() => setGone(false)} title={`Delete ${ws.title}?`}>
        <p className="text-sm text-muted leading-relaxed">The case, its lab state and its timeline are removed. The incident it opened, its alerts and any files stay where they are, because they are records in their own right. The deletion is written to the audit trail.</p>
        <div className="flex justify-end gap-2 mt-4"><Button variant="ghost" onClick={() => setGone(false)}>Cancel</Button><Button variant="danger" loading={remove.isPending} onClick={() => remove.mutate()}>Delete case</Button></div>
      </Modal>
      <Tabs<Tab> value={tab} onChange={(t) => setParams({ tab: t }, { replace: true })} tabs={[
        { id: "lab", label: "Lab" }, { id: "files", label: "Files", count: (inc?.files.length ?? 0) + ws.blocked.length || undefined }, { id: "intel", label: "Hash lookup" },
        { id: "ref", label: "Reference" }, { id: "timeline", label: "Timeline", count: ws.timeline.length }, { id: "notes", label: "Notes" },
      ]} />

      {tab === "lab" && (
        <div className="space-y-6">
          <Objectives caseId={ws.kind} sessionKey={key} />
          <Card>
            <CardHeader title="Lab" sub="An emulated Windows machine (PowerShell and CMD share it) and an Ubuntu machine. What you change here is saved with the case and shows on the incident timeline." />
            <div className="px-5 pb-5"><CommandConsole commands={c.commands} caseId={ws.kind} sessionKey={key} layout="split" title={c.label} seed={ws.lab as unknown as World | null} onRan={onRan} onReset={onReset} /></div>
          </Card>
        </div>
      )}
      {tab === "files" && (inc ? <IncidentFiles id={inc.id} files={inc.files} blocked={ws.blocked} canAct={canAct} isAdmin={me.role === "admin"} closed={inc.status === "closed"} caseId={ws.id} />
        : <Card><Empty icon={<FolderOpen size={20} />} title="Start the incident first" hint="Files and scanner results attach to the incident." /></Card>)}
      {tab === "intel" && <div className="space-y-6"><LookupPanel c={c} /><PublicRecord c={c} /></div>}
      {tab === "ref" && <div className="grid lg:grid-cols-2 gap-6 items-start"><List title="How it gets in and spreads" items={c.chain} numbered /><List title="What it does" items={c.effects} /><List title="Removal and recovery" items={c.removal} /><List title="Tools used" items={c.tools} /></div>}
      {tab === "timeline" && (
        <Card>
          <CardHeader title="Timeline" sub="Events from the SIEM, what you did in the lab, objectives met and uploads the scanner refused, in order." />
          {ws.timeline.length === 0 ? <p className="px-5 pb-5 text-sm text-muted">Nothing yet.</p> : (
            <ol className="px-5 pb-5 border-l border-line ml-6 space-y-3 max-h-[36rem] overflow-y-auto" tabIndex={0} aria-label="Case timeline">
              {ws.timeline.map((t, i) => (
                // biome-ignore lint/suspicious/noArrayIndexKey: the timeline is rebuilt in order from the server; items have no id of their own
                <li key={i} className="relative pl-5"><span className="absolute -left-[4.5px] top-1.5 size-2 rounded-full bg-brand" />
                  <div className="text-xs text-muted num" title={utc(t.ts)}>{new Date(t.ts * 1000).toLocaleTimeString([], { hour12: false })} · {t.kind === "event" ? t.source : t.kind}{t.by ? ` · ${t.by}` : ""}</div>
                  <div className={`text-sm break-words [overflow-wrap:anywhere] ${t.kind === "command" ? "font-mono text-xs" : ""}`}>{t.text}</div></li>
              ))}
            </ol>
          )}
        </Card>
      )}
      {tab === "notes" && (
        <Card className="p-5">
          <h3 className="font-semibold mb-3">Analyst notes</h3>
          <Textarea value={notes} onChange={(e) => setNotes(e.target.value)} disabled={!canAct} maxLength={4000} className="min-h-48" placeholder="What you found, what you decided, what is left…" aria-label="Case notes"
            onBlur={() => { if (canAct && notes !== synced.current) { synced.current = notes; upd.mutate({ notes }); } }} />
          <p className="text-xs text-muted mt-2">Saved when you click away. The notes go into the report.</p>
        </Card>
      )}
    </div>
  );
}

function ReportPage({ id }: { id: number }) {
  const q = useQuery({ queryKey: ["case", id], queryFn: () => get<CaseWorkspace>(`/api/cases/${id}`) });
  return (
    <QueryBoundary query={q} empty={{ title: "Case not found" }} skeleton={<Skeleton className="h-96" />}>
      {(ws) => {
        const c = caseById(ws.kind);
        return <PrintableReport ws={ws} c={c} id={id} />;
      }}
    </QueryBoundary>
  );
}

function PrintableReport({ ws, c, id }: { ws: CaseWorkspace; c: Case; id: number }) {
  const r: Report = buildReport(ws, c, useCachedVt(c.sha256));
  return (
          <article className="max-w-4xl space-y-6">
            <div className="flex items-center justify-between gap-3 no-print"><Link to={`/cases/${id}`} className="inline-flex items-center gap-1 text-sm text-muted hover:text-ink"><ArrowLeft size={14} aria-hidden />Back to the case</Link><Button icon={<Printer size={14} />} variant="primary" onClick={() => window.print()}>Print or save as PDF</Button></div>
            <header><h1 className="text-2xl font-semibold tracking-tight">{r.title}</h1><p className="text-sm text-muted mt-1">{r.sub}</p></header>
            {r.sections.map((s) => (
              <section key={s.h} className="break-inside-avoid-page space-y-2">
                <h2 className="text-lg font-semibold">{s.h}</h2>
                {s.p?.map((x) => <p key={x} className="text-sm break-words">{x}</p>)}
                {s.ul && <ul className="list-disc pl-5 text-sm space-y-1">{s.ul.map((x) => <li key={x}>{x}</li>)}</ul>}
                {s.ol && <ol className="list-decimal pl-5 text-sm space-y-1">{s.ol.map((x) => <li key={x}>{x}</li>)}</ol>}
                {s.table && (
                  <div className="overflow-x-auto"><table className="w-full text-xs"><thead><tr className="text-left border-b border-line">{s.table.head.map((h) => <th key={h} className="py-1 pr-3 font-medium">{h}</th>)}</tr></thead>
                    <tbody>{s.table.rows.map((row, i) => (
                      // biome-ignore lint/suspicious/noArrayIndexKey: rows are static for this render
                      <tr key={i} className="border-b border-line align-top">{row.map((x, j) => <td key={`${i}-${j}-${s.table?.head[j]}`} className="py-1 pr-3 break-words [overflow-wrap:anywhere]">{x}</td>)}</tr>))}</tbody></table></div>
                )}
              </section>
            ))}
          </article>
  );
}
