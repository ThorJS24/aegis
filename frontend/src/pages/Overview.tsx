import { ArrowRight, Compass, LayoutDashboard, Play, Radar as RadarIcon, ShieldAlert, Siren, TrendingDown, TrendingUp } from "lucide-react";
import { Fragment, useCallback, useEffect, useState, type ReactNode } from "react";
import { Link, useSearchParams } from "react-router";
import { Area, AreaChart, PolarAngleAxis, PolarGrid, Radar, RadarChart, ResponsiveContainer, Tooltip, XAxis } from "recharts";
import { Heatmap } from "../components/Heatmap";
import { CustomiseOverview } from "../components/DashboardLayout";
import { NumbersMethod } from "../components/NumbersMethod";
import { GettingStarted } from "../components/GettingStarted";
import { GuidedDemo } from "../components/GuidedDemo";
import { OverviewExtras } from "../components/OverviewExtras";
import { AnimatedNumber, Badge, bandTone, Bar, Button, Card, CardHeader, cx, Empty, Info, PageHeader, Ring, Skeleton } from "../components/ui";
import { ago, countdown, sevBand } from "../lib/format";
import { useLive, useNow } from "../lib/state";
import { useAlerts, useDashboard, useIncidents, useMeta, useOverview, useStats } from "../lib/queries";
import type { Me, WidgetId } from "../lib/types";
import { useLiveEvent, type PostureEvent } from "../lib/live";

const SHORT: Record<string, string> = {
  governance: "Governance", access: "Access", network: "Network", intrusion: "Detection", cloud: "Cloud", iot: "IoT", email: "E-mail", ecommerce: "E-commerce", privacy: "Privacy",
};

const FOCUS: Record<string, { name: string; line: string; links: [string, string][] }> = {
  admin: { name: "Running the programme", line: "Keep the framework honest, the keys fresh and the audit trail provable.", links: [["Risk register", "/framework/risks"], ["Audit and anchors", "/audit"], ["Encryption keys", "/settings"], ["Scope and limits", "/scope"]] },
  analyst: { name: "Watching and responding", line: "Triage what the detections found, run the incident, then close the gap that let it in.", links: [["Alerts", "/siem"], ["Incidents", "/incidents"], ["Detection rules", "/detections"], ["Network map", "/network"]] },
  viewer: { name: "Reviewing posture", line: "See where the organisation stands, what is due, and what the law requires.", links: [["Executive summary", "/framework/summary"], ["Inbox", "/inbox"], ["Legal advisor", "/legal"], ["Walkthrough", "/learn"]] },
};
/** The role decides where the home page points: what this person most likely came to do. */
function FocusStrip({ role }: { role: string }) {
  const f = FOCUS[role] ?? FOCUS.viewer;
  return (
    <div className="flex flex-wrap items-center gap-x-4 gap-y-2 rounded-xl border border-line bg-surface px-4 py-3 text-sm">
      <div className="min-w-0"><span className="font-medium">{f.name}</span><span className="text-muted"> · {f.line}</span></div>
      <div className="flex flex-wrap gap-1.5 ml-auto">{f.links.map(([t, to]) => <Link key={to + t} to={to} className="h-7 px-2.5 rounded-full border border-line text-xs font-medium grid items-center hover:bg-surface2 hover:border-brand">{t}</Link>)}</div>
    </div>
  );
}

export default function Overview({ me }: { me?: Me }) {
  const { data: o, isLoading } = useOverview();
  const { data: meta } = useMeta();
  const { data: stats } = useStats();
  const { data: incidents } = useIncidents();
  const { data: alerts } = useAlerts();
  const live = useLive();
  const { data: dash } = useDashboard();
  const [customise, setCustomise] = useState(false);
  const [demo, setDemo] = useState(false);
  const [params, setParams] = useSearchParams();
  useEffect(() => { if (params.get("demo") && me && me.role !== "viewer") { setDemo(true); setParams({}, { replace: true }); } }, [params, me, setParams]);
  const [nudge, setNudge] = useState<PostureEvent | null>(null);
  useLiveEvent("posture", useCallback((e: PostureEvent) => setNudge(e), []));
  useEffect(() => { if (!nudge) return; const t = window.setTimeout(() => setNudge(null), 25_000); return () => window.clearTimeout(t); }, [nudge]);
  const now = useNow();

  if (isLoading || !o || !o.org) {
    return <div className="space-y-4"><Skeleton className="h-10 w-72" /><div className="grid lg:grid-cols-4 gap-4"><Skeleton className="h-44" /><Skeleton className="h-44" /><Skeleton className="h-44" /><Skeleton className="h-44" /></div><div className="grid grid-cols-1 lg:grid-cols-3 gap-4"><Skeleton className="h-80" /><Skeleton className="h-80" /><Skeleton className="h-80" /></div></div>;
  }

  const open = incidents?.filter((i) => i.status !== "closed") ?? [];
  const urgent = open.map((i) => ({ i, d: i.certin_deadline && !i.certin_reported ? i.certin_deadline : i.dpdp_deadline && !i.dpdp_reported ? i.dpdp_deadline : null })).filter((x) => x.d).sort((a, b) => a.d! - b.d!)[0];
  const feed = live.alerts.length ? live.alerts : alerts ?? [];
  const radar = o.domains.map((d) => ({ name: SHORT[d.key] ?? d.name, score: d.score }));
  const series = (stats?.series ?? []).map((v, i) => ({ i, v }));
  const comp = o.compliance, compTotal = Math.max(1, o.compliance_total);
  const kind = meta?.profiles[o.org.kind]?.label;
  const next: { text: string; why: string; to: string }[] = [];
  if (urgent) next.push({ text: `Report incident #${urgent.i.id} before its deadline`, why: urgent.i.title, to: `/incidents/${urgent.i.id}` });
  const crit = o.top_risks.find((r) => r.band === "critical" || r.band === "high");
  if (crit) next.push({ text: `Reduce the risk: ${crit.title}`, why: `${crit.band} (score ${crit.live}); strengthen ${crit.controls.length} linked controls`, to: "/framework/risks" });
  if (o.assessed < o.controls_total) next.push({ text: `Finish the assessment: ${o.controls_total - o.assessed} controls not rated`, why: "Unrated controls count as not in place", to: "/framework/controls" });
  if (o.capped > 0) next.push({ text: `Add evidence for ${o.capped} claims of Managed or better`, why: "Without evidence or a second person's sign-off they count as Defined", to: "/framework/controls" });
  const qw = o.roadmap_preview.find((r) => r.quick_win);
  if (qw) next.push({ text: `Quick win: ${qw.title}`, why: `${qw.risks.length} risks and ${qw.laws.length} legal obligations, effort ${qw.effort} of 5`, to: "/framework/roadmap" });
  next.splice(4);

  const ALL: WidgetId[] = ["urgent", "next", "kpis", "domains", "detections", "extras"];
  const layout = dash?.layout ?? { order: ALL, hidden: [] };
  const parts: Record<WidgetId, ReactNode> = {
    urgent: urgent ? (
        <Link to={`/incidents/${urgent.i.id}`} className="flex flex-wrap items-center gap-x-4 gap-y-1 px-4 py-3 rounded-xl border border-crit/40 bg-crit/5 hover:bg-crit/10 transition-colors">
          <Siren size={17} className="text-crit" />
          <span className="text-sm font-medium">Incident #{urgent.i.id}: {urgent.i.title}</span>
          <span className="text-sm text-muted">{urgent.i.certin_deadline && !urgent.i.certin_reported ? "CERT-In report due in" : "DPDP report due in"}</span>
          {(() => { const c = countdown(urgent.d!, now); return <span className={cx("font-mono text-sm font-semibold num", c.overdue ? "text-crit" : "text-ink")}>{c.text}</span>; })()}
          <ArrowRight size={15} className="ml-auto text-muted" />
        </Link>
    ) : null,
    next: next.length > 0 ? (
        <Card>
          <CardHeader title="Do this next" sub="The most useful things to do right now, in order" />
          <ol className="border-t border-line divide-y divide-line">
            {next.map((n, i) => (
              <li key={n.text}><Link to={n.to} className="flex items-center gap-4 px-5 py-3 hover:bg-surface2 transition-colors">
                <span className="size-6 rounded-full bg-surface2 text-xs font-semibold grid place-items-center num shrink-0">{i + 1}</span>
                <span className="flex-1 text-sm">{n.text}<span className="block text-xs text-muted mt-0.5">{n.why}</span></span><ArrowRight size={15} className="text-muted" /></Link></li>
            ))}
          </ol>
        </Card>
    ) : null,
    kpis: (
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <Card className="p-5 flex items-center gap-5">
          <Ring value={o.posture} size={104} stroke={9}><div><AnimatedNumber value={o.posture} className="text-3xl font-semibold" /><div className="text-xs text-muted">of 100</div></div></Ring>
          <div className="min-w-0"><div className="text-xs text-muted flex items-center gap-1 whitespace-nowrap">Security posture<Info text="Weighted average of control levels (0 to 4) over the controls that apply to you, as a percentage. Claims of Managed or better without evidence or a second person's sign-off count as Defined." /></div><div className="text-sm mt-1">Control coverage</div></div>
        </Card>
        <Card className="p-5">
          <div className="text-xs text-muted flex items-center gap-1">Maturity level<Info text="Posture score mapped to five levels: under 20 informal, 20 to 40 planned, 40 to 60 well defined, 60 to 80 quantitatively controlled, 80 and above continuously improving." /></div>
          <div className="flex items-baseline gap-2 mt-1"><span className="text-3xl font-semibold num">{o.maturity.level}</span><span className="text-sm text-muted">of 5 · {o.maturity.name}</span></div>
          <div className="flex gap-1.5 mt-4">{[1, 2, 3, 4, 5].map((n) => <span key={n} className={cx("h-1.5 flex-1 rounded-full", n <= o.maturity.level ? "bg-brand" : "bg-line")} />)}</div>
          <div className="text-xs text-muted mt-3">Scale based on the SSE-CMM maturity model (book ch. 38)</div>
        </Card>
        <Card className="p-5">
          <div className="text-xs text-muted flex items-center gap-1">Risk remaining after controls<Info text="Sum of residual risk divided by sum of inherent risk. Each risk is likelihood x impact, reduced by up to 85% as its linked controls approach level 4. The second figure adds the effect of live alerts and critical assets." /></div>
          <div className="flex items-baseline gap-2 mt-1"><span className="text-3xl font-semibold num">{o.residual_index}%</span>
            {o.live_index > o.residual_index && <span className="text-sm text-high">{o.live_index}% with live alerts</span>}</div>
          <div className="grid grid-cols-4 gap-2 mt-4">
            {(["critical", "high", "medium", "low"] as const).map((b) => (
              <div key={b}><div className="text-lg font-semibold num" style={{ color: `var(--${b === "critical" ? "crit" : b === "medium" ? "med" : b})` }}>{o.risk_counts[b]}</div><div className="text-xs text-muted capitalize">{b}</div></div>
            ))}
          </div>
        </Card>
        <Card className="p-5">
          <div className="text-xs text-muted flex items-center gap-1">Legal obligations<Info text="An obligation is met when its linked controls average at least 75% of level 4, partial from 40%, otherwise a gap." /></div>
          <div className="flex items-baseline gap-2 mt-1"><span className="text-3xl font-semibold num">{comp.met}</span><span className="text-sm text-muted">of {o.compliance_total} met</span></div>
          <div className="flex h-2 rounded-full overflow-hidden mt-4 bg-line gap-px">
            <span style={{ width: `${(comp.met / compTotal) * 100}%`, background: "var(--low)" }} />
            <span style={{ width: `${(comp.partial / compTotal) * 100}%`, background: "var(--med)" }} />
            <span style={{ width: `${(comp.gap / compTotal) * 100}%`, background: "var(--crit)" }} />
          </div>
          <div className="flex gap-4 text-xs text-muted mt-3"><span>{comp.partial} partial</span><span>{comp.gap} gaps</span></div>
        </Card>
      </div>
    ),
    domains: (
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <Card className="flex flex-col">
          <CardHeader title="Maturity by domain" sub="Mapped to the book's chapters" />
          <div className="px-2 pb-4 flex-1 min-h-[300px]">
            <ResponsiveContainer width="100%" height="100%">
              <RadarChart data={radar} outerRadius="60%" margin={{ top: 8, right: 36, bottom: 8, left: 36 }}>
                <PolarGrid stroke="var(--line)" />
                <PolarAngleAxis dataKey="name" tick={{ fill: "var(--muted)", fontSize: 11 }} />
                <Radar dataKey="score" stroke="var(--brand)" fill="var(--brand)" fillOpacity={0.14} strokeWidth={2} isAnimationActive={false} />
                <Tooltip contentStyle={{ background: "var(--surface)", border: "1px solid var(--line)", borderRadius: 8, fontSize: 12 }} formatter={(v) => [`${v}%`, "Score"]} />
              </RadarChart>
            </ResponsiveContainer>
          </div>
        </Card>
        <Card className="flex flex-col">
          <CardHeader title="Risk heatmap" sub={`${o.risks_total} risks apply to this organisation`} action={<Link to="/framework/risks" className="text-xs text-brand hover:underline">Open register</Link>} />
          <div className="px-5 pb-5 flex-1 grid content-center"><Heatmap cells={o.heatmap} /></div>
        </Card>
        <Card>
          <CardHeader title="Highest risks right now" sub="Includes the effect of live alerts" icon={<ShieldAlert size={16} />} />
          <ul className="px-5 pb-4 divide-y divide-line">
            {o.top_risks.map((r) => (
              <li key={r.id} className="py-3 first:pt-0">
                <Link to="/framework/risks" className="flex items-start gap-3 group">
                  <Badge tone={bandTone(r.band)} className="mt-0.5 capitalize w-[68px] justify-center">{r.band}</Badge>
                  <span className="min-w-0 flex-1"><span className="block text-sm group-hover:underline">{r.title}</span>
                    <span className="block text-xs text-muted mt-0.5 num">{r.observed > 0 ? `${r.observed} alert${r.observed > 1 ? "s" : ""} in 24 h · ` : ""}score {r.live}</span></span>
                </Link>
              </li>
            ))}
          </ul>
        </Card>
      </div>
    ),
    detections: (
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <Card className="lg:col-span-2">
          <CardHeader title="Detections" sub="Latest alerts from the SIEM" icon={<RadarIcon size={16} />} action={<Link to="/siem" className="text-xs text-brand hover:underline">Open SIEM</Link>} />
          <div className="px-5 pb-1 h-24 -mb-1">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={series} margin={{ top: 4, right: 0, left: 0, bottom: 0 }}>
                <XAxis dataKey="i" hide />
                <Area type="monotone" dataKey="v" stroke="var(--brand)" strokeWidth={1.5} fill="var(--brand)" fillOpacity={0.1} isAnimationActive={false} />
                <Tooltip contentStyle={{ background: "var(--surface)", border: "1px solid var(--line)", borderRadius: 8, fontSize: 12 }} formatter={(v) => [`${v} events`, "per 10 s"]} labelFormatter={() => ""} />
              </AreaChart>
            </ResponsiveContainer>
          </div>
          {feed.length === 0 ? <Empty icon={<RadarIcon size={20} />} title="No alerts yet" hint="Run an attack simulation from the SIEM page to see detections here." /> : (
            <ul className="divide-y divide-line border-t border-line">
              {feed.slice(0, 6).map((a) => (
                <li key={a.id} className="px-5 py-3 flex items-start gap-3 row-in">
                  <Badge tone={bandTone(sevBand(a.severity))} className="mt-0.5 capitalize w-[68px] justify-center">{sevBand(a.severity)}</Badge>
                  <div className="min-w-0 flex-1"><div className="text-sm font-medium">{a.title}</div><div className="text-xs text-muted mt-0.5 truncate">{a.summary}</div></div>
                  <div className="text-xs text-muted shrink-0 num">{ago(a.ts)}</div>
                </li>
              ))}
            </ul>
          )}
        </Card>
        <Card>
          <CardHeader title="Next best actions" sub="Highest risk reduction for the effort" action={<Link to="/framework/roadmap" className="text-xs text-brand hover:underline">Full roadmap</Link>} />
          <ul className="px-5 pb-5 space-y-4">
            {o.roadmap_preview.map((r) => (
              <li key={r.control_id}>
                <div className="flex items-start justify-between gap-3"><span className="text-sm font-medium min-w-0 break-words">{r.title}</span><Badge tone={r.quick_win ? "low" : "neutral"}>{r.quick_win ? "Quick win" : r.phase}</Badge></div>
                <div className="text-xs text-muted mt-1">{r.risks.length} risks · {r.laws.length} laws · effort {r.effort}/5</div>
                <Bar value={(r.current / 4) * 100} className="mt-2" height={4} />
              </li>
            ))}
          </ul>
        </Card>
      </div>
    ),
    extras: <OverviewExtras />,
  };

  return (
    <div className="space-y-6">
      <PageHeader title="Overview" sub={<>{o.org.name}{kind ? ` · ${kind}` : ""} · {o.assessed} of {o.controls_total} controls assessed</>}
        actions={<div className="flex flex-wrap items-center justify-start sm:justify-end gap-2">{me && me.role !== "viewer" && <Button variant="outline" icon={<Play size={14} />} onClick={() => setDemo(true)}>Guided demo</Button>}<Link to="/learn"><Button variant="ghost" icon={<Compass size={14} />}>Walkthrough</Button></Link><Button variant="ghost" icon={<LayoutDashboard size={15} />} onClick={() => setCustomise(true)}>Customise</Button><Link to="/framework/controls"><Button variant="outline">Update assessment</Button></Link></div>} />
      {layout.hidden.includes("urgent") ? null : parts.urgent}
      {me && <FocusStrip role={me.role} />}
      {me && <GettingStarted me={me} overview={o} />}
      <NumbersMethod />
      {nudge && (
        <div role="status" className={cx("flex flex-wrap items-center gap-x-3 gap-y-1 rounded-xl border px-4 py-2.5 text-sm row-in", nudge.delta >= 0 ? "border-low/40 bg-low/5" : "border-crit/40 bg-crit/5")}>
          {nudge.delta >= 0 ? <TrendingUp size={16} className="text-low" /> : <TrendingDown size={16} className="text-crit" />}
          <span className="font-medium num">Posture {nudge.was} to {nudge.posture} ({nudge.delta > 0 ? "+" : ""}{nudge.delta})</span>
          <span className="text-muted">after {nudge.because}</span>
          {nudge.residual_delta !== 0 && <span className="text-muted num">· remaining risk {nudge.residual_delta > 0 ? "+" : ""}{nudge.residual_delta} points</span>}
        </div>
      )}
      {layout.order.filter((id) => id !== "urgent" && !layout.hidden.includes(id)).map((id) => <Fragment key={id}>{parts[id]}</Fragment>)}
      {layout.hidden.length > 0 && <p className="text-xs text-muted">{layout.hidden.length} section{layout.hidden.length > 1 ? "s are" : " is"} hidden. <button type="button" className="text-brand hover:underline" onClick={() => setCustomise(true)}>Customise this page</button>.</p>}
      <GuidedDemo open={demo} onClose={() => setDemo(false)} canRun={!!me && me.role !== "viewer"} />
      <CustomiseOverview open={customise} onClose={() => setCustomise(false)} />
    </div>
  );
}
