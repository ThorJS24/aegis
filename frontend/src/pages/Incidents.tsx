import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Check, FolderOpen, Siren } from "lucide-react";
import { useEffect, useState } from "react";
import { Link, useNavigate, useParams } from "react-router";
import { IncidentFiles } from "../components/IncidentFiles";
import { PresenceBar } from "../components/Presence";
import { useUnsavedGuard } from "../components/Safety";
import { HistoryButton, HistoryDrawer } from "../components/RecordHistory";
import { usePresence } from "../lib/live";
import { Badge, bandTone, Button, Card, cx, Empty, Input, Label, Modal, PageHeader, Segmented, Skeleton, Textarea, Toggle, useToast } from "../components/ui";
import { del, get, patch, post } from "../lib/api";
import { clock, countdown, dateTime, sevBand, utc } from "../lib/format";
import { useIncidents } from "../lib/queries";
import { goTo } from "../lib/nav";
import { useNow } from "../lib/state";
import { ClockBasis, type ClockRule, useClockRules } from "../components/ClockBasis";
import { KillChain } from "../components/KillChain";
import type { Incident, IncidentDetail, Me } from "../lib/types";

export default function Incidents({ me }: { me: Me }) {
  const { id } = useParams();
  const nav = useNavigate();
  const { data: list, isLoading } = useIncidents();
  const selected = id ? Number(id) : list?.[0]?.id;
  const canAct = me.role !== "viewer";

  return (
    <div className="space-y-6">
      <PageHeader title="Incidents" sub="Critical alerts open an incident automatically. Each one carries the CERT-In 6-hour and DPDP 72-hour clocks and a response checklist built from your procedures." />
      <div className="grid lg:grid-cols-[320px_minmax(0,1fr)] gap-4 items-start">
        <div className="space-y-2 lg:sticky lg:top-24">
          {isLoading ? [0, 1, 2].map((i) => <Skeleton key={i} className="h-20" />) : !list?.length ? (
            <Card><Empty icon={<Siren size={20} />} title="No incidents yet" hint="Run the phishing or brute-force scenario in the SIEM to open one." action={<Link to="/siem"><Button size="sm">Go to SIEM</Button></Link>} /></Card>
          ) : list.map((i) => (
            <button type="button" key={i.id} onClick={() => nav(`/incidents/${i.id}`)} aria-pressed={selected === i.id}
              className={cx("w-full text-left p-4 rounded-xl border transition-colors", selected === i.id ? "border-brand bg-surface ring-1 ring-brand" : "border-line bg-surface hover:bg-surface2")}>
              <div className="flex items-center gap-2"><Badge tone={bandTone(sevBand(i.severity))} className="capitalize">{sevBand(i.severity)}</Badge><Badge className="capitalize">{i.status}</Badge><span className="ml-auto text-xs text-muted num">#{i.id}</span></div>
              <div className="text-sm font-medium mt-2">{i.title}</div>
              <div className="text-xs text-muted mt-1 num">{dateTime(i.ts_open)} · checklist {i.progress}%</div>
            </button>
          ))}
        </div>
        {selected ? <Detail id={selected} canAct={canAct} isAdmin={me.role === "admin"} /> : null}
      </div>
    </div>
  );
}

function Clock({ label, sub, deadline, reported, onReport, canAct, onEnable, rule, reviewedBy }: {
  rule?: ClockRule; reviewedBy?: string; label: string; sub: string; deadline: number | null; reported: number | null; onReport: (v: boolean) => void; canAct: boolean; onEnable?: () => void;
}) {
  const now = useNow();
  if (!deadline) {
    return (
      <div className="rounded-xl border border-line p-4">
        <div className="text-xs text-muted">{label}</div><div className="text-sm mt-2 text-muted">Not applicable to this incident.</div>
        {canAct && onEnable && <button type="button" onClick={onEnable} className="text-xs text-brand hover:underline mt-2">Mark as applicable</button>}
      </div>
    );
  }
  const c = countdown(deadline, reported ?? now);
  return (
    <div className={cx("rounded-xl border p-4", reported ? "border-low/40 bg-low/5" : c.overdue ? "border-crit/50 bg-crit/5" : "border-line")}>
      <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1.5 min-w-0"><div className="text-xs text-muted">{label}</div>{reported ? <Badge tone="low">Reported</Badge> : c.overdue ? <Badge tone="crit">Overdue</Badge> : <Badge>{sub}</Badge>}</div>
      <div className={cx("font-mono text-3xl font-semibold num mt-2", !reported && c.overdue && "text-crit")}>{reported ? "Done" : c.text}</div>
      <div className="text-xs text-muted mt-1">Due {dateTime(deadline)}</div>
      {canAct && <label className="flex items-center justify-between mt-4 text-sm"><span>Report submitted</span><Toggle checked={!!reported} onChange={onReport} label={`${label} reported`} /></label>}
      <ClockBasis rule={rule} reviewedBy={reviewedBy} />
    </div>
  );
}

function Detail({ id, canAct, isAdmin }: { id: number; canAct: boolean; isAdmin: boolean }) {
  const go = goTo;
  const qc = useQueryClient();
  const toast = useToast();
  const [removed, setRemoved] = useState(false); // once deleted, stop asking the server for it (it would answer 404)
  const { data: rules } = useClockRules();
  const { data: inc } = useQuery({ queryKey: ["incident", id], queryFn: () => get<IncidentDetail>(`/api/incidents/${id}`), refetchInterval: removed ? false : 20_000, enabled: !removed });
  const [notes, setNotes] = useState("");
  const [comment, setComment] = useState("");
  const [gone, setGone] = useState(false);
  const [why, setWhy] = useState("");
  const [hist, setHist] = useState(false);
  const [base, setBase] = useState({ notes: "", rev: 0 }); // the server copy the textarea was last in step with
  const [loadedId, setLoadedId] = useState(0);
  const dirty = !!inc && notes !== base.notes;
  // biome-ignore lint/correctness/useExhaustiveDependencies: deliberate: it runs for the stated trigger only; the other values are read fresh when it fires, or are stable handlers
  useEffect(() => {
    if (!inc) return;
    if (loadedId !== inc.id || !dirty) { setNotes(inc.notes); setBase({ notes: inc.notes, rev: inc.rev ?? 0 }); setLoadedId(inc.id); }
  }, [inc?.id, inc?.rev]); // eslint-disable-line react-hooks/exhaustive-deps
  const changedUnderMe = dirty && !!inc && (inc.rev ?? 0) !== base.rev;
  const others = usePresence(`incident:${id}`, dirty);
  useUnsavedGuard(dirty);

  const upd = useMutation({
    mutationFn: (body: Record<string, unknown>) => patch<IncidentDetail>(`/api/incidents/${id}`, body),
    onSuccess: (d) => { qc.setQueryData(["incident", id], d); for (const k of ["incidents", "siem-stats", "overview"]) qc.invalidateQueries({ queryKey: [k] }); },
    onError: (e) => toast((e as Error).message, "error"),
  });

  const addComment = useMutation({
    mutationFn: () => post(`/api/incidents/${id}/comments`, { body: comment }),
    onSuccess: () => { setComment(""); qc.invalidateQueries({ queryKey: ["incident", id] }); }, onError: (e) => toast((e as Error).message, "error"),
  });
  // the toast outlives this page (deleting navigates away), so Undo is a plain call rather than a mutation tied to this component
  const undo = () => post(`/api/trash/incident/${id}/restore`).then(() => { for (const k of ["incidents", "incident", "siem-stats", "overview"]) qc.invalidateQueries({ queryKey: [k] }); toast("Incident restored", "ok"); go(`/incidents/${id}`); }).catch((e) => toast((e as Error).message, "error"));
  const remove = useMutation({
    mutationFn: () => del(`/api/incidents/${id}?reason=${encodeURIComponent(why.trim())}`),
    onSuccess: () => { setRemoved(true); setGone(false); setWhy(""); qc.setQueryData<Incident[]>(["incidents"], (l) => l?.filter((i) => i.id !== id)); for (const k of ["incidents", "siem-stats", "overview"]) qc.invalidateQueries({ queryKey: [k] }); go("/incidents"); toast(`Incident #${id} moved to the trash`, "ok", { label: "Undo", onClick: undo }); },
    onError: (e) => toast((e as Error).message, "error"),
  });
  if (!inc) return <Skeleton className="h-96" />;
  const phases = [...new Set(inc.checklist.map((c) => c.phase))];
  const done = inc.checklist.filter((c) => c.done).length;

  return (
    <div className="space-y-4 min-w-0">
      <PresenceBar others={others} />
      <Card className="p-6">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="min-w-0"><div className="flex items-center gap-2"><Badge tone={bandTone(sevBand(inc.severity))} className="capitalize">{sevBand(inc.severity)}</Badge><span className="text-xs text-muted num">Incident #{inc.id} · opened {dateTime(inc.ts_open)}</span></div>
            <h2 className="text-xl font-semibold tracking-tight mt-2">{inc.title}</h2></div>
          <div className="flex items-center gap-3 flex-wrap"><Input aria-label="Assignee" defaultValue={inc.assignee} key={inc.id + inc.assignee} disabled={!canAct} placeholder="Assign to…" maxLength={40} className="h-8 w-36 text-xs" onBlur={(e) => e.target.value !== inc.assignee && upd.mutate({ assignee: e.target.value, rev: inc.rev })} />
          <HistoryButton name={`incident ${inc.id}`} onClick={() => setHist(true)} />
          {isAdmin && <Button size="sm" variant="ghost" onClick={() => setGone(true)}>Delete</Button>}
          {inc.case && <Link to={`/cases/${inc.case.id}`}><Button size="sm" icon={<FolderOpen size={13} />}>Open the case</Button></Link>}
          <Link to={`/legal?incident=${inc.id}`}><Button size="sm">Legal guidance</Button></Link>
          <Segmented value={inc.status} onChange={(s) => canAct && upd.mutate({ status: s })} options={[{ value: "open", label: "Open" }, { value: "contained", label: "Contained" }, { value: "closed", label: "Closed" }]} className={canAct ? "" : "pointer-events-none opacity-70"} /></div>
        </div>
        <div className="grid grid-cols-[repeat(auto-fit,minmax(min(100%,16rem),1fr))] gap-4 mt-6">
          <Clock rule={rules?.clocks.find((c) => c.id === "certin")} reviewedBy={rules?.reviewed_by} label="CERT-In report (6 hours)" sub="Time remaining" deadline={inc.certin_deadline} reported={inc.certin_reported} canAct={canAct}
            onReport={(v) => upd.mutate({ certin_reported: v })} onEnable={() => upd.mutate({ certin_reportable: true })} />
          <Clock rule={rules?.clocks.find((c) => c.id === "dpdp")} reviewedBy={rules?.reviewed_by} label={rules?.clocks.find((c) => c.id === "dpdp")?.status === "not_yet" ? "DPDP Board report (72 hours), readiness drill" : "DPDP Board report (72 hours)"} sub={rules?.clocks.find((c) => c.id === "dpdp")?.status === "not_yet" ? "Drill" : "Time remaining"} deadline={inc.dpdp_deadline} reported={inc.dpdp_reported} canAct={canAct}
            onReport={(v) => upd.mutate({ dpdp_reported: v })} />
        </div>
        <label className="flex items-center justify-between gap-4 mt-5 pt-5 border-t border-line text-sm">
          <span><span className="font-medium">Personal data affected</span><span className="block text-muted text-xs mt-0.5">Adds the breach notification steps and starts the 72-hour clock.</span></span>
          <Toggle checked={!!inc.personal_data} onChange={(v) => canAct && upd.mutate({ personal_data: v })} label="Personal data affected" />
        </label>
      </Card>
      <KillChain alerts={inc.alerts} incidentId={inc.id} />

      <Card className="p-6">
        <div className="flex items-center justify-between mb-5"><h3 className="font-semibold">Response checklist</h3><span className="text-sm text-muted num">{done} of {inc.checklist.length} done</span></div>
        <div className="space-y-6">
          {phases.map((ph) => (
            <section key={ph}>
              <h4 className="text-xs font-medium text-muted mb-2">{ph}</h4>
              <ul className="space-y-1">
                {inc.checklist.filter((c) => c.phase === ph).map((c) => (
                  <li key={c.id}>
                    <button type="button" disabled={!canAct} onClick={() => upd.mutate({ toggle: c.id })} className="w-full flex items-start gap-3 p-2.5 -mx-2.5 rounded-lg text-left hover:bg-surface2 disabled:pointer-events-none">
                      <span className={cx("size-5 rounded-md border grid place-items-center shrink-0 mt-px transition-colors", c.done ? "bg-brand border-brand text-[var(--on-brand)]" : "border-line")}>{c.done && <Check size={13} strokeWidth={3} />}</span>
                      <span className="min-w-0 flex-1"><span className={cx("block text-sm", c.done && "line-through text-muted")}>{c.step}</span>
                        <span className="block text-xs text-muted mt-0.5">{c.owner} · target {c.sla}{c.done_at ? ` · done ${clock(c.done_at)}` : ""}</span></span>
                    </button>
                  </li>
                ))}
              </ul>
            </section>
          ))}
        </div>
      </Card>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        <Card className="p-6 min-w-0">
          <h3 className="font-semibold mb-4">Timeline</h3>
          {inc.timeline.length === 0 ? <p className="text-sm text-muted">No events attached.</p> : (
            <ol tabIndex={0} aria-label="Incident timeline" className="border-l border-line ml-1.5 space-y-3 max-h-80 overflow-y-auto pr-2">
              {inc.timeline.map((e) => <li key={e.id} className="relative pl-5"><span className="absolute -left-[4.5px] top-1.5 size-2 rounded-full bg-brand" /><div className="text-xs text-muted num">{clock(e.ts)} · {e.source}</div><div className="text-sm break-words [overflow-wrap:anywhere]">{e.msg}</div></li>)}
            </ol>
          )}
        </Card>
        <Card className="p-6 min-w-0">
          <h3 className="font-semibold mb-4">Notes</h3>
          <Textarea aria-label="Incident notes" value={notes} onChange={(e) => setNotes(e.target.value)} onBlur={() => canAct && notes !== base.notes && upd.mutate({ notes, rev: base.rev })} disabled={!canAct} placeholder="What happened, decisions taken, who was told…" className="min-h-40" maxLength={2000} />
          {changedUnderMe && <p role="alert" className="text-xs mt-2 rounded-lg border border-med/50 bg-med/5 px-2.5 py-1.5">Someone saved these notes while you were typing. Saving now will be refused so their words are not lost; copy yours, reload the page, and add them.</p>}
          <p className="text-xs text-muted mt-2">Saved when you click away. Every change is written to the audit trail.</p>
        </Card>
      </div>
      <HistoryDrawer kind="incident" id={hist ? inc.id : null} title={`Incident #${inc.id}: ${inc.title}`} onClose={() => setHist(false)} />
      <Modal open={gone} onClose={() => setGone(false)} title={`Delete incident #${inc.id}?`}>
        <form onSubmit={(e) => { e.preventDefault(); remove.mutate(); }} className="space-y-4">
          <p className="text-sm text-muted leading-relaxed">The incident leaves the list and its CERT-In and DPDP clocks stop being tracked and reminded. It waits in Recently deleted for 30 days and can be restored. Use this for duplicates and test data, not to hide a real incident; the reason is kept.</p>
          <div><Label htmlFor="di">Reason</Label><Input id="di" value={why} onChange={(e) => setWhy(e.target.value)} maxLength={200} placeholder="Duplicate of #12, test run…" autoFocus /></div>
          <div className="flex justify-end gap-2"><Button type="button" variant="ghost" onClick={() => setGone(false)}>Cancel</Button><Button type="submit" variant="danger" loading={remove.isPending} disabled={why.trim().length < 5}>Delete incident</Button></div>
        </form>
      </Modal>
      <IncidentFiles id={inc.id} files={inc.attachments ?? []} canAct={canAct} isAdmin={isAdmin} closed={inc.status === "closed"} blocked={inc.blocked ?? []} caseId={inc.case?.id} />
      <Card className="p-6">
        <h3 className="font-semibold mb-4">Discussion</h3>
        {inc.comments.length === 0 ? <p className="text-sm text-muted mb-4">No comments yet.</p> : (
          <ul className="space-y-4 mb-5">{inc.comments.map((c) => (
            <li key={c.id} className="flex gap-3"><span className="size-7 rounded-full bg-surface2 text-xs font-semibold grid place-items-center uppercase shrink-0">{c.author.slice(0, 2)}</span>
              <div className="min-w-0"><div className="text-xs text-muted"><span className="text-ink font-medium">{c.author}</span> · <span title={utc(c.ts)}>{dateTime(c.ts)}</span></div><p className="text-sm mt-0.5 whitespace-pre-wrap break-words">{c.body}</p></div></li>
          ))}</ul>
        )}
        {canAct && (
          <form onSubmit={(e) => { e.preventDefault(); comment.trim() && addComment.mutate(); }} className="flex gap-3 items-start">
            <Textarea value={comment} onChange={(e) => setComment(e.target.value)} placeholder="Add an update for the team…" className="min-h-16" maxLength={1000} aria-label="New comment" />
            <Button type="submit" variant="primary" loading={addComment.isPending} disabled={!comment.trim()}>Post</Button>
          </form>
        )}
      </Card>
    </div>
  );
}
