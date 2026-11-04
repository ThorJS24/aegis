import { Printer } from "lucide-react";
import { Badge, bandTone, Bar, Button, Card, CardHeader, PageHeader, Skeleton, Stat } from "../components/ui";
import { ScheduledReports } from "../components/ScheduledReports";
import { useSummary } from "../lib/queries";
import type { Me } from "../lib/types";

/** One printable page for management review (ISO 27001 clause 9.3). Use Print, then Save as PDF. */
export default function Summary({ me }: { me: Me }) {
  const { data: s, isLoading } = useSummary();
  if (isLoading || !s) return <Skeleton className="h-96" />;
  const o = s.operations, k = s.kpis;
  return (
    <div className="space-y-6">
      <PageHeader title="Executive summary" sub={`${s.org.name} · generated ${new Date(s.generated * 1000).toLocaleString()}`}
        actions={<Button variant="primary" icon={<Printer size={14} />} onClick={() => window.print()} className="no-print">Print or save as PDF</Button>} />
      <Card className="p-6 grid grid-cols-2 lg:grid-cols-4 gap-6">
        <Stat label="Security posture" value={`${s.posture} / 100`} sub={s.posture_change === null ? "No trend yet" : `${s.posture_change >= 0 ? "+" : ""}${s.posture_change} since first reading`} />
        <Stat label="Risk remaining" value={`${s.residual_index}%`} sub={`${s.risk_counts.critical} critical · ${s.risk_counts.high} high`} tone={s.risk_counts.critical ? "crit" : undefined} />
        <Stat label="Legal obligations met" value={`${s.compliance.met} / ${s.compliance_total}`} sub={`${s.compliance.partial} partly · ${s.compliance.gap} gaps`} />
        <Stat label="Controls assessed" value={`${s.assessed} / ${s.controls_total}`} />
      </Card>
      <div className="grid lg:grid-cols-2 gap-4 items-start">
        <Card>
          <CardHeader title="Top risks right now" />
          <ul className="divide-y divide-line border-t border-line">
            {s.top_risks.map((r) => <li key={r.id} className="px-5 py-3 flex items-center gap-3 text-sm"><Badge tone={bandTone(r.band)} className="capitalize">{r.band}</Badge><span className="flex-1">{r.title}</span><span className="num text-muted">{r.live}</span></li>)}
          </ul>
        </Card>
        <Card>
          <CardHeader title="Priority actions" sub="From the 90-day roadmap" />
          <ul className="divide-y divide-line border-t border-line">
            {s.roadmap.map((r) => <li key={r.title} className="px-5 py-3 flex items-center gap-3 text-sm"><span className="flex-1">{r.title}</span><span className="text-xs text-muted">{r.phase}</span></li>)}
          </ul>
        </Card>
      </div>
      <Card>
        <CardHeader title="Operations" sub="Counts that need a management decision or follow-up" />
        <div className="px-5 pb-5 grid grid-cols-2 sm:grid-cols-4 gap-6">
          <Stat label="Open incidents" value={o.open_incidents} tone={o.open_incidents ? "high" : undefined} />
          <Stat label="Open alerts" value={o.open_alerts} />
          <Stat label="Overdue tasks" value={o.overdue_tasks} sub={`${o.open_tasks} open`} tone={o.overdue_tasks ? "high" : undefined} />
          <Stat label="Overdue data requests" value={o.overdue_requests} tone={o.overdue_requests ? "crit" : undefined} />
          <Stat label="Vendors without breach clause" value={o.high_risk_vendors} sub="critical and handling personal data" />
          <Stat label="Untested recovery plans" value={o.untested_systems} />
          <Stat label="Risks needing a decision" value={s.treatment.needs_decision} />
          <Stat label="Mean hours to close incident" value={k.mean_hours_to_close ?? "–"} />
        </div>
      </Card>
      <Card>
        <CardHeader title="Self-assessments" />
        <div className="px-5 pb-5 grid sm:grid-cols-3 gap-6">
          {Object.values(s.checklists).map((c) => (
            <div key={c.title}><div className="text-sm font-medium">{c.title}</div><div className="text-xs text-muted num mt-0.5">{c.answered} of {c.total} answered</div><div className="text-xl font-semibold num mt-2">{c.score === null ? "–" : `${c.score}%`}</div><Bar value={c.score ?? 0} className="mt-2" /></div>
          ))}
        </div>
      </Card>
      <p className="text-xs text-muted max-w-3xl">{s.caveat}</p>
      {me.role === "admin" && <ScheduledReports />}
    </div>
  );
}
