import { useInfiniteQuery, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Check, Download, EyeOff, Pause, Play, Search, Siren, Zap } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { Link } from "react-router";
import { Area, AreaChart, ResponsiveContainer, Tooltip, XAxis } from "recharts";
import { BaseRate } from "../components/BaseRate";
import { DriftCard, LinkChecker, ModelsCard } from "../components/ModelsCard";
import { IpReputation, isPublicIp } from "../components/IpReputation";
import { Badge, bandTone, Button, Card, CardHeader, cx, Drawer, Empty, Input, PageHeader, Segmented, Select, Skeleton, Tabs, useToast } from "../components/ui";
import { get, patch, post } from "../lib/api";
import { ago, clock, sevBand, sevColor, sevName, utc } from "../lib/format";
import { useAlertPages, useMeta, useStats } from "../lib/queries";
import { useLive } from "../lib/state";
import type { Alert, AlertDetail, Me, SiemEvent } from "../lib/types";

const TACTICS = ["Reconnaissance", "Resource Development", "Initial Access", "Execution", "Persistence", "Privilege Escalation", "Defense Evasion", "Credential Access", "Discovery", "Lateral Movement", "Collection", "Command and Control", "Exfiltration", "Impact"];
const SRC_LABEL: Record<string, string> = { web: "Web", iot: "IoT", mail: "Mail", cloud: "Cloud", network: "Network", payments: "Payments", auth: "Auth", app: "Aegis", endpoint: "Endpoint" };
const RANGES: [string, number][] = [["15 min", 0.25], ["1 hour", 1], ["24 hours", 24], ["7 days", 168]];

function useMedia(q: string) {
  const [m, setM] = useState(() => window.matchMedia(q).matches);
  useEffect(() => {
    const mm = window.matchMedia(q), h = () => setM(mm.matches);
    mm.addEventListener("change", h);
    return () => mm.removeEventListener("change", h);
  }, [q]);
  return m;
}

export default function Siem({ me }: { me: Me }) {
  const live = useLive();
  const { data: stats } = useStats();
  const [tab, setTab] = useState<"monitor" | "coverage" | "simulator" | "models">("monitor");
  const canAct = me.role !== "viewer";

  return (
    <div className="space-y-6">
      <PageHeader title="SIEM" sub="Events from web, IoT, mail, cloud, network, payments, endpoints and this application. Detection rules, attack-chain correlation and models trained on public datasets raise alerts mapped to MITRE ATT&CK."
        actions={<Button variant="outline" icon={live.paused ? <Play size={14} /> : <Pause size={14} />} onClick={() => live.setPaused(!live.paused)}>{live.paused ? "Resume stream" : "Pause stream"}</Button>} />
      <div className="grid grid-cols-3 sm:grid-cols-5 xl:grid-cols-9 gap-2 sm:gap-3">
        {Object.keys(SRC_LABEL).map((s) => {
          const seen = stats?.last_seen[s], fresh = seen && Date.now() / 1000 - seen < 60;
          return (
            <div key={s} className="card p-2.5 sm:p-3 min-w-0">
              <div className="flex items-center justify-between text-xs text-muted"><span>{SRC_LABEL[s]}</span><span className={cx("size-1.5 rounded-full", fresh ? "bg-low live-dot" : "bg-line")} /></div>
              <div className="text-xl font-semibold num mt-1">{stats?.by_source[s] ?? 0}</div>
              <div className="text-xs text-muted truncate"><span className="sm:hidden">15 min</span><span className="max-sm:hidden">last 15 min</span></div>
            </div>
          );
        })}
      </div>
      <Tabs value={tab} onChange={setTab} tabs={[{ id: "monitor", label: "Monitor" }, { id: "coverage", label: "ATT&CK coverage" }, { id: "simulator", label: "Attack simulator" }, { id: "models", label: "Models and link checker" }]} />
      {tab === "monitor" && <Monitor canAct={canAct} />}
      {tab === "coverage" && <Coverage />}
      {tab === "simulator" && <Simulator canAct={canAct} />}
      {tab === "models" && <div className="space-y-4"><ModelsCard /><BaseRate /><DriftCard /><LinkChecker /></div>}
    </div>
  );
}

/* ---------------------------------------------------------------- monitor */
function Monitor({ canAct }: { canAct: boolean }) {
  const [list, setList] = useState<"alerts" | "events">("alerts");
  const [sel, setSel] = useState<{ kind: "alert" | "event"; id: number; ev?: SiemEvent } | null>(null);
  const wide = useMedia("(min-width: 1280px)");
  const panel = sel && (sel.kind === "alert" ? <AlertPanel id={sel.id} canAct={canAct} /> : <EventPanel ev={sel.ev!} />);

  return (
    <div className="grid xl:grid-cols-[minmax(0,1fr)_minmax(0,1fr)] gap-4 items-start">
      <Card className="overflow-hidden">
        <div className="px-5 pt-4 pb-3 flex items-center justify-between gap-3 flex-wrap">
          <Segmented value={list} onChange={(v) => { setList(v); setSel(null); }} options={[{ value: "alerts", label: "Alerts" }, { value: "events", label: "Events" }]} />
          <div className="flex gap-2">
            <a href="/api/siem/export?kind=alerts&hours=168"><Button size="sm" variant="ghost" icon={<Download size={13} />}>Alerts CSV</Button></a>
            <a href="/api/siem/export?kind=events&hours=24"><Button size="sm" variant="ghost" icon={<Download size={13} />}>Events CSV</Button></a>
          </div>
        </div>
        {list === "alerts" ? <AlertList sel={sel?.kind === "alert" ? sel.id : null} onSelect={(id) => setSel({ kind: "alert", id })} canAct={canAct} /> : <EventList sel={sel?.kind === "event" ? sel.id : null} onSelect={(ev) => setSel({ kind: "event", id: ev.id, ev })} />}
      </Card>
      {wide ? (
        <div className="xl:sticky xl:top-24">
          <Card className="min-h-[300px]">{panel ? <div className="p-5 max-h-[calc(100vh-8rem)] overflow-y-auto">{panel}</div> : <Empty icon={<Search size={20} />} title="Select an alert or event" hint="Details, evidence and the recommended response appear here." />}</Card>
        </div>
      ) : (
        <Drawer open={!!sel} onClose={() => setSel(null)} title={sel?.kind === "alert" ? "Alert" : "Event"} width={560}>{panel}</Drawer>
      )}
    </div>
  );
}

function AlertList({ sel, onSelect, canAct }: { sel: number | null; onSelect: (id: number) => void; canAct: boolean }) {
  const qc = useQueryClient();
  const toast = useToast();
  const pages = useAlertPages();
  const alerts = pages.data?.pages.flatMap((p) => p.rows);
  const total = pages.data?.pages[0]?.total ?? 0;
  const isLoading = pages.isLoading;
  const [view, setView] = useState<"open" | "all">("open");
  const shown = (alerts ?? []).filter((a) => view === "all" || ["new", "ack", "incident"].includes(a.status));
  const act = useMutation({
    mutationFn: ({ id, action }: { id: number; action: string }) => patch<{ incident_id: number | null }>(`/api/siem/alerts/${id}`, { action }),
    onSuccess: (r, v) => { for (const k of ["alerts", "siem-stats", "incidents", "overview", "alert"]) qc.invalidateQueries({ queryKey: [k] }); if (v.action === "escalate" && r.incident_id) toast(`Incident #${r.incident_id} opened`, "ok"); },
    onError: (e) => toast((e as Error).message, "error"),
  });
  return (
    <div className="border-t border-line">
      <div className="px-5 py-2.5 flex items-center justify-between text-xs text-muted">
        <span>{alerts?.filter((a) => ["new", "ack", "incident"].includes(a.status)).length ?? 0} open</span>
        <Segmented value={view} onChange={setView} size="sm" options={[{ value: "open", label: "Open" }, { value: "all", label: "All" }]} />
      </div>
      <section tabIndex={0} aria-label="Alert queue" className="max-h-[600px] overflow-y-auto border-t border-line">
        {isLoading ? <div className="p-4 space-y-3">{[0, 1, 2].map((i) => <Skeleton key={i} className="h-24" />)}</div> : shown.length === 0 ? (
          <Empty icon={<Check size={20} />} title="No open alerts" hint="Run a scenario in the Attack simulator tab to see detection and correlation." />
        ) : (
          <ul className="divide-y divide-line">
            {shown.map((a: Alert) => (
              <li key={a.id} className={cx("p-4", sel === a.id && "bg-brand/5")}>
                <button type="button" onClick={() => onSelect(a.id)} className="w-full text-left">
                  <div className="flex items-center gap-2 flex-wrap">
                    <Badge tone={bandTone(sevBand(a.severity))} className="capitalize">{sevBand(a.severity)}</Badge>
                    {a.sim === 1 && <Badge>Simulated</Badge>}
                    {a.incident_id && <Badge tone="brand">Incident #{a.incident_id}</Badge>}{a.status === "ack" && <Badge>Acknowledged</Badge>}{a.status === "false_positive" && <Badge>False positive</Badge>}
                    {(a.count ?? 1) > 1 && <span title={`Repeated ${a.count} times; the latest was ${a.last_ts ? ago(a.last_ts) : "recently"}. Repeats within 30 minutes join this alert instead of opening new ones.`}><Badge tone="accent">×{a.count}</Badge></span>}
                    <span className="ml-auto text-xs text-muted num">{ago(a.last_ts ?? a.ts)}</span>
                  </div>
                  <div className="text-sm font-medium mt-2">{a.title}</div>
                  <div className="text-xs text-muted mt-1 leading-relaxed">{a.summary}</div>
                  <div className="text-xs text-muted mt-2">{a.tactic}{a.technique !== "-" && ` · ${a.technique}`}</div>
                </button>
                {canAct && ["new", "ack"].includes(a.status) && (
                  <div className="flex gap-2 mt-3 flex-wrap">
                    {a.status === "new" && <Button size="sm" onClick={() => act.mutate({ id: a.id, action: "ack" })}>Acknowledge</Button>}
                    <Button size="sm" icon={<Siren size={13} />} onClick={() => act.mutate({ id: a.id, action: "escalate" })}>Open incident</Button>
                    <Button size="sm" variant="ghost" icon={<EyeOff size={13} />} onClick={() => act.mutate({ id: a.id, action: "false_positive" })}>False positive</Button>
                  </div>
                )}
              </li>
            ))}
            {pages.hasNextPage && <li className="p-3 text-center"><Button size="sm" loading={pages.isFetchingNextPage} onClick={() => pages.fetchNextPage()}>Load more ({Math.max(0, total - (alerts?.length ?? 0))} older)</Button></li>}
          </ul>
        )}
      </section>
    </div>
  );
}

function EventList({ sel, onSelect }: { sel: number | null; onSelect: (e: SiemEvent) => void }) {
  const live = useLive();
  const [mode, setMode] = useState<"live" | "history">("live");
  const [hours, setHours] = useState(1);
  const [source, setSource] = useState("");
  const [minSev, setMinSev] = useState(0);
  const [q, setQ] = useState("");
  const [qq, setQq] = useState("");
  useEffect(() => { const t = setTimeout(() => setQq(q), 350); return () => clearTimeout(t); }, [q]);
  const { data: initial } = useQuery({ queryKey: ["events-initial"], queryFn: () => get<{ rows: SiemEvent[] }>("/api/siem/history?hours=1&limit=60"), staleTime: Infinity });
  const hist = useInfiniteQuery({
    queryKey: ["history", hours, source, minSev, qq], enabled: mode === "history", initialPageParam: 0,
    queryFn: ({ pageParam }) => get<{ rows: SiemEvent[]; next_before: number | null }>(`/api/siem/history?hours=${hours}&source=${source}&min_sev=${minSev}&q=${encodeURIComponent(qq)}&before_id=${pageParam}&limit=100`),
    getNextPageParam: (l) => l.next_before ?? undefined,
  });
  const liveRows = useMemo(() => {
    const seen = new Set(live.events.map((e) => e.id));
    const all = [...live.events, ...(initial?.rows ?? []).filter((e) => !seen.has(e.id))];
    const s = qq.toLowerCase();
    return all.filter((e) => (!source || e.source === source) && e.severity >= minSev && (!s || `${e.msg} ${e.actor} ${e.ip} ${e.kind}`.toLowerCase().includes(s))).slice(0, 150);
  }, [live.events, initial, source, minSev, qq]);
  const rows = mode === "live" ? liveRows : hist.data?.pages.flatMap((p) => p.rows) ?? [];

  return (
    <div className="border-t border-line">
      <div className="px-5 py-3 flex flex-wrap items-center gap-2">
        <Segmented value={mode} onChange={setMode} size="sm" options={[{ value: "live", label: live.paused ? "Live (paused)" : "Live" }, { value: "history", label: "Search history" }]} />
        {mode === "history" && <Select value={hours} onChange={(e) => setHours(Number(e.target.value))} className="h-8 w-auto text-xs" aria-label="Time range">{RANGES.map(([l, h]) => <option key={h} value={h}>Last {l}</option>)}</Select>}
        <Select value={source} onChange={(e) => setSource(e.target.value)} className="h-8 w-auto text-xs" aria-label="Source"><option value="">All sources</option>{Object.entries(SRC_LABEL).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</Select>
        <Select value={minSev} onChange={(e) => setMinSev(Number(e.target.value))} className="h-8 w-auto text-xs" aria-label="Minimum severity"><option value={0}>All severities</option><option value={2}>Medium and up</option><option value={3}>High and up</option></Select>
        <div className="relative flex-1 min-w-32"><Search size={13} className="absolute left-2.5 top-1/2 -translate-y-1/2 text-muted" /><Input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search" className="h-8 pl-8 text-xs" aria-label="Search events" /></div>
      </div>
      <section tabIndex={0} aria-label="Event list" className="h-[560px] overflow-y-auto border-t border-line font-mono text-[12.5px]">
        {rows.length === 0 ? <Empty title={mode === "live" ? "Waiting for events" : "No events in this range"} hint={mode === "live" ? "If this stays empty, the simulator is paused and no sources are sending." : "Widen the time range or clear the filters."} /> : (
          <ul>
            {rows.map((e) => (
              <li key={e.id}>
                <button type="button" onClick={() => onSelect(e)} className={cx("w-full flex items-baseline gap-3 px-5 py-1.5 border-b border-line/60 hover:bg-surface2 text-left", sel === e.id && "bg-brand/5", mode === "live" && "row-in")}>
                  <span className="text-muted num shrink-0" title={utc(e.ts)}>{clock(e.ts)}</span>
                  <span className="w-14 shrink-0 text-muted">{SRC_LABEL[e.source] ?? e.source}</span>
                  <span className="size-1.5 rounded-full shrink-0 translate-y-[-1px]" style={{ background: sevColor[e.severity] }} title={sevName[e.severity]} />
                  <span className={cx("flex-1 min-w-0 truncate", e.severity >= 3 && "text-ink font-medium")}>{e.msg}</span>
                  {e.sim === 1 && <span className="text-[10px] text-muted border border-line rounded px-1 shrink-0">sim</span>}
                </button>
              </li>
            ))}
            {mode === "history" && hist.hasNextPage && <li className="p-3 text-center"><Button size="sm" loading={hist.isFetchingNextPage} onClick={() => hist.fetchNextPage()}>Load more</Button></li>}
          </ul>
        )}
      </section>
    </div>
  );
}

function EventPanel({ ev }: { ev: SiemEvent }) {
  return (
    <div className="space-y-4">
      <div className="flex items-center gap-2 flex-wrap"><Badge tone={bandTone(sevBand(ev.severity))} className="capitalize">{sevName[ev.severity]}</Badge>{ev.sim === 1 ? <Badge>Simulated</Badge> : <Badge tone="low">Real event</Badge>}<span className="text-xs text-muted num" title={utc(ev.ts)}>{new Date(ev.ts * 1000).toLocaleString()}</span></div>
      <p className="text-sm break-words">{ev.msg}</p>
      <dl className="grid grid-cols-2 gap-3 text-sm">
        {([["Source", SRC_LABEL[ev.source] ?? ev.source], ["Kind", ev.kind], ["Actor", ev.actor ?? "–"], ["Address", ev.ip ?? "–"]] as const).map(([k, v]) => <div key={k}><dt className="text-xs text-muted">{k}</dt><dd className="font-mono text-xs mt-0.5 break-all">{v}</dd></div>)}
      </dl>
      <IpReputation ip={ev.ip} />
      <div><div className="text-xs text-muted mb-1.5">Data</div><pre className="font-mono text-[12px] p-3 rounded-lg bg-surface2 border border-line overflow-x-auto whitespace-pre-wrap">{JSON.stringify(ev.data, null, 2)}</pre></div>
    </div>
  );
}

function AlertPanel({ id, canAct }: { id: number; canAct: boolean }) {
  const { data } = useQuery({ queryKey: ["alert", id], queryFn: () => get<AlertDetail>(`/api/siem/alerts/${id}`) });
  if (!data) return <Skeleton className="h-60" />;
  const a = data;
  return (
    <div className="space-y-5">
      <div>
        <div className="flex items-center gap-2 flex-wrap mb-2"><Badge tone={bandTone(sevBand(a.severity))} className="capitalize">{sevBand(a.severity)}</Badge>{a.sim === 1 ? <Badge>Simulated event</Badge> : <Badge tone="low">Real event</Badge>}<span className="text-xs text-muted">confidence {a.score}%</span></div>
        <h3 className="text-lg font-semibold tracking-tight">{a.title}</h3>
        <div className="text-xs text-muted mt-1">{a.tactic}{a.technique !== "-" ? ` · ${a.technique}` : ""}</div>
      </div>
      <p className="text-sm leading-relaxed">{a.summary}</p>
      <IpReputation ip={a.events.find((e) => isPublicIp(e.ip))?.ip ?? a.entity} />
      <div className="rounded-lg border border-line p-4 text-sm"><div className="text-xs font-medium text-muted mb-1">Recommended response</div>{a.action}</div>
      {a.reportable && <div className="rounded-lg border border-high/40 bg-high/5 p-4 text-sm">This type of incident is likely reportable to CERT-In within 6 hours of detection.</div>}
      {a.risk && <div className="text-sm"><span className="text-muted">Linked risk: </span><Link to="/framework/risks" className="text-brand hover:underline">{a.risk.title}</Link></div>}
      {a.incident_id && <div className="flex gap-2 flex-wrap"><Link to={`/incidents/${a.incident_id}`}><Button variant="primary">Go to incident #{a.incident_id}</Button></Link><Link to={`/legal?incident=${a.incident_id}`}><Button>Legal guidance</Button></Link></div>}
      <section>
        <h4 className="text-sm font-semibold mb-3">Evidence ({a.events.length} events)</h4>
        <ol className="border-l border-line ml-1.5 space-y-3">
          {a.events.map((e) => (
            <li key={e.id} className="relative pl-5"><span className="absolute -left-[4.5px] top-1.5 size-2 rounded-full" style={{ background: sevColor[e.severity] }} />
              <div className="text-xs text-muted num" title={utc(e.ts)}>{clock(e.ts)} · {SRC_LABEL[e.source] ?? e.source}{e.ip ? ` · ${e.ip}` : ""}</div><div className="text-sm mt-0.5 break-words">{e.msg}</div></li>
          ))}
        </ol>
      </section>
      {!canAct && <p className="text-xs text-muted">Analyst or administrator role required to act on alerts.</p>}
    </div>
  );
}

/* --------------------------------------------------------- other tabs */
function Coverage() {
  const { data: stats } = useStats();
  const tacticCount = Object.fromEntries((stats?.tactics ?? []).map((t) => [t.tactic, t.n]));
  const series = (stats?.series ?? []).map((v, i) => ({ i, v, hi: stats?.sev_series[i] ?? 0 }));
  return (
    <Card>
      <CardHeader title="MITRE ATT&CK coverage" sub="Tactics with alerts in the last 24 hours. Red cells had detections." />
      <div className="px-5 pb-5 grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-7 gap-2">
        {TACTICS.map((t) => {
          const n = tacticCount[t] ?? 0;
          return <div key={t} className={cx("rounded-lg border p-2.5 min-h-[64px]", n ? "border-crit/40 bg-crit/5" : "border-line")}><div className="text-xs leading-tight text-muted">{t}</div><div className={cx("text-lg font-semibold num mt-1", n ? "text-crit" : "text-line")}>{n || "·"}</div></div>;
        })}
      </div>
      <div className="px-5 pb-5 h-36"><div className="text-xs text-muted mb-1">Events per 10 seconds, last 5 minutes (red: high severity)</div>
        <ResponsiveContainer width="100%" height="100%"><AreaChart data={series} margin={{ top: 4, right: 0, left: 0, bottom: 16 }}><XAxis dataKey="i" hide />
          <Area type="monotone" dataKey="v" stroke="var(--brand)" strokeWidth={1.5} fill="var(--brand)" fillOpacity={0.1} isAnimationActive={false} />
          <Area type="monotone" dataKey="hi" stroke="var(--crit)" strokeWidth={1.5} fill="var(--crit)" fillOpacity={0.15} isAnimationActive={false} />
          <Tooltip contentStyle={{ background: "var(--surface)", border: "1px solid var(--line)", borderRadius: 8, fontSize: 12 }} labelFormatter={() => ""} /></AreaChart></ResponsiveContainer></div>
    </Card>
  );
}

function Simulator({ canAct }: { canAct: boolean }) {
  const qc = useQueryClient();
  const toast = useToast();
  const { data: meta } = useMeta();
  const { data: stats } = useStats();
  const sim = useMutation({ mutationFn: (scenario: string) => post("/api/siem/simulate", { scenario }), onSuccess: (_r, s) => toast(`Started: ${meta?.scenarios[s]}`, "info"), onError: (e) => toast((e as Error).message, "error") });
  const toggle = useMutation({ mutationFn: (paused: boolean) => post("/api/siem/sim", { paused }), onSuccess: () => { qc.invalidateQueries({ queryKey: ["siem-stats"] }); qc.invalidateQueries({ queryKey: ["demo"] }); } });
  return (
    <Card>
      <CardHeader title="Attack simulator" icon={<Zap size={16} />} sub="Inject a realistic attack to demonstrate detection. Everything it creates is labelled Simulated and can be removed with Reset demo data."
        action={canAct && <Button variant="outline" size="sm" onClick={() => toggle.mutate(!stats?.sim.paused)}>{stats?.sim.paused ? "Resume background traffic" : "Pause background traffic"}</Button>} />
      <div className="px-5 pb-5 grid sm:grid-cols-2 xl:grid-cols-3 gap-2">
        {meta && Object.entries(meta.scenarios).map(([k, label]) => (
          <button type="button" key={k} disabled={!canAct || sim.isPending} onClick={() => sim.mutate(k)} className="flex items-center justify-between h-10 px-3 rounded-lg border border-line text-sm hover:bg-surface2 disabled:opacity-50 disabled:pointer-events-none transition-colors">
            <span>{label}</span><Play size={13} className="text-muted" />
          </button>
        ))}
      </div>
      {!canAct && <p className="px-5 pb-5 text-xs text-muted">Analyst or administrator role required.</p>}
    </Card>
  );
}
