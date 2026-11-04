import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Camera } from "lucide-react";
import { Bar, BarChart, CartesianGrid, Legend, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { Button, Card, CardHeader, Info, PageHeader, Skeleton, useToast } from "../components/ui";
import { post } from "../lib/api";
import { useMetrics } from "../lib/queries";
import type { Me } from "../lib/types";

const tip = { background: "var(--surface)", border: "1px solid var(--line)", borderRadius: 8, fontSize: 12 };
const tick = { fill: "var(--muted)", fontSize: 11 };
const fmt = (ts: number) => new Date(ts * 1000).toLocaleString([], { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" });

export default function Metrics({ me }: { me: Me }) {
  const { data, isLoading } = useMetrics();
  const qc = useQueryClient();
  const toast = useToast();
  const snap = useMutation({ mutationFn: () => post("/api/metrics/snapshot"), onSuccess: () => { qc.invalidateQueries({ queryKey: ["metrics"] }); toast("Snapshot recorded", "ok"); }, onError: (e) => toast((e as Error).message, "error") });
  if (isLoading || !data) return <div className="space-y-4"><Skeleton className="h-10 w-64" /><Skeleton className="h-72" /></div>;
  const { snapshots: s, kpis: k } = data;
  const last = s[s.length - 1], first = s[0];
  const delta = (a: number, b: number) => (a - b > 0 ? `+${a - b}` : `${a - b}`);
  const series = s.map((x) => ({ t: x.ts, Posture: x.posture, "Risk remaining": x.residual, "With live alerts": x.live }));
  const cert = k.certin_reports;

  return (
    <div className="space-y-6">
      <PageHeader title="Metrics and trends" sub="How posture, risk and response change over time. History is real: it starts when the app starts and is recorded about every 30 minutes, never back-filled."
        actions={me.role !== "viewer" && <Button variant="outline" icon={<Camera size={14} />} loading={snap.isPending} onClick={() => snap.mutate()}>Take snapshot now</Button>} />
      <div className="grid sm:grid-cols-2 xl:grid-cols-4 gap-4">
        <Card className="p-5"><div className="text-xs text-muted flex items-center gap-1">Posture score<Info text="Weighted control coverage, 0 to 100." /></div><div className="text-3xl font-semibold num mt-1">{last.posture}</div><div className="text-xs text-muted mt-1">{s.length > 1 ? `${delta(last.posture, first.posture)} since ${fmt(first.ts)}` : "First reading. Trends appear as time passes."}</div></Card>
        <Card className="p-5"><div className="text-xs text-muted">Risk remaining</div><div className="text-3xl font-semibold num mt-1">{last.residual}%</div><div className="text-xs text-muted mt-1">{last.risks_critical} critical, {last.risks_high} high risks</div></Card>
        <Card className="p-5"><div className="text-xs text-muted flex items-center gap-1">Mean time to close incidents<Info text="Average time from an incident opening to it being closed, over closed incidents." /></div><div className="text-3xl font-semibold num mt-1">{k.mean_hours_to_close === null ? "–" : `${k.mean_hours_to_close} h`}</div><div className="text-xs text-muted mt-1">{k.closed_incidents} closed · {k.open_incident_ages_h.length} open</div></Card>
        <Card className="p-5"><div className="text-xs text-muted flex items-center gap-1">CERT-In reports on time<Info text="Incidents with a 6-hour CERT-In clock where the report was marked submitted before the deadline." /></div><div className="text-3xl font-semibold num mt-1">{cert.due ? `${cert.on_time} / ${cert.due}` : "–"}</div><div className="text-xs text-muted mt-1">{cert.due ? `${cert.late_or_missing} late or not yet filed` : "No reportable incidents yet"}</div></Card>
      </div>
      <Card>
        <CardHeader title="Posture and risk over time" sub={`${s.length} reading${s.length === 1 ? "" : "s"}${s.length < 3 ? ". The line fills in as more readings are taken." : ""}`} />
        <div className="px-3 pb-4 h-72">
          <ResponsiveContainer width="100%" height="100%">
            <LineChart data={series} margin={{ top: 8, right: 16, left: 0, bottom: 0 }}>
              <CartesianGrid stroke="var(--line)" strokeDasharray="3 3" />
              <XAxis dataKey="t" type="number" domain={["dataMin", "dataMax"]} tickFormatter={(v) => new Date(v * 1000).toLocaleDateString([], { day: "numeric", month: "short" })} tick={tick} />
              <YAxis domain={[0, 100]} tick={tick} width={32} />
              <Tooltip contentStyle={tip} labelFormatter={(v) => fmt(Number(v))} />
              <Legend wrapperStyle={{ fontSize: 12 }} />
              <Line type="monotone" dataKey="Posture" stroke="var(--brand)" strokeWidth={2} dot={s.length < 12} isAnimationActive={false} />
              <Line type="monotone" dataKey="Risk remaining" stroke="var(--high)" strokeWidth={2} dot={s.length < 12} isAnimationActive={false} />
              <Line type="monotone" dataKey="With live alerts" stroke="var(--crit)" strokeWidth={1.5} strokeDasharray="4 3" dot={false} isAnimationActive={false} />
            </LineChart>
          </ResponsiveContainer>
        </div>
      </Card>
      <div className="grid lg:grid-cols-2 gap-4">
        <Card>
          <CardHeader title="Alerts per day" sub="Last 14 days (high severity highlighted)" />
          <div className="px-3 pb-4 h-60">
            {k.alerts_per_day.length === 0 ? <p className="text-sm text-muted px-3">No alerts yet.</p> : (
              <ResponsiveContainer width="100%" height="100%"><BarChart data={k.alerts_per_day} margin={{ top: 8, right: 16, left: 0, bottom: 0 }}>
                <CartesianGrid stroke="var(--line)" strokeDasharray="3 3" vertical={false} /><XAxis dataKey="date" tick={tick} tickFormatter={(v) => String(v).slice(5)} /><YAxis allowDecimals={false} tick={tick} width={28} />
                <Tooltip contentStyle={tip} /><Bar dataKey="alerts" name="All alerts" fill="var(--brand)" radius={[4, 4, 0, 0]} isAnimationActive={false} /><Bar dataKey="high" name="High and critical" fill="var(--crit)" radius={[4, 4, 0, 0]} isAnimationActive={false} />
              </BarChart></ResponsiveContainer>
            )}
          </div>
        </Card>
        <Card>
          <CardHeader title="Open work" sub="From the latest reading" />
          <dl className="px-5 pb-5 grid grid-cols-2 gap-4">
            {([["Open alerts", last.open_alerts], ["Open incidents", last.open_incidents], ["Controls assessed", last.assessed], ["Legal obligations met", `${last.legal_met} of ${last.legal_total}`]] as const).map(([a, b]) => <div key={a}><dt className="text-xs text-muted">{a}</dt><dd className="text-xl font-semibold num mt-0.5">{b}</dd></div>)}
          </dl>
          {k.open_incident_ages_h.length > 0 && <p className="px-5 pb-5 text-xs text-muted">Oldest open incident: {Math.max(...k.open_incident_ages_h)} hours.</p>}
        </Card>
      </div>
    </div>
  );
}
