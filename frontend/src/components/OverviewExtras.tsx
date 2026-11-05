import { Check, Circle, Compass, X } from "lucide-react";
import { useState } from "react";
import { HelpCenter } from "./HelpCenter";
import { Link } from "react-router";
import { Area, AreaChart, ResponsiveContainer, Tooltip, XAxis } from "recharts";
import { Bar, Card, CardHeader } from "./ui";
import { useAssets, useAwareness, useChecklists, useContinuity, useFrameworks, useMetrics, useNetwork, usePolicies, useRopa, useTreatments, useVendors } from "../lib/queries";

const pct = (v: number | null | undefined) => (v == null ? null : Math.round(v));

/** Guided first steps, a posture trend and framework coverage. Each step is ticked from real data, never by hand. */
export function OverviewExtras() {
  const assets = useAssets(), vendors = useVendors(), ropa = useRopa(), net = useNetwork(), pol = usePolicies(), bcp = useContinuity(), aw = useAwareness(), cl = useChecklists(), tr = useTreatments();
  const fw = useFrameworks(), m = useMetrics();

  const steps = [
    { done: (assets.data?.assets.length ?? 0) > 0, text: "List the assets that matter most", to: "/assets" },
    { done: (vendors.data?.length ?? 0) > 0, text: "Record the vendors that hold your data", to: "/assets" },
    { done: (ropa.data?.length ?? 0) > 0, text: "Map what personal data you process", to: "/privacy" },
    { done: !!net.data && !net.data.sample, text: "Draw your own network and review the findings", to: "/network" },
    { done: (pol.data ?? []).some((p) => p.status === "approved"), text: "Approve at least one policy", to: "/framework/policies" },
    { done: (bcp.data?.systems.length ?? 0) > 0, text: "Set recovery targets for critical systems", to: "/framework/continuity" },
    { done: (aw.data?.campaigns.length ?? 0) > 0, text: "Log a training or phishing exercise", to: "/framework/awareness" },
    { done: !!cl.data && Object.values(cl.data).some((c) => c.answered > 0), text: "Start a guided checklist (cloud, cards or audit)", to: "/framework/checklists" },
    { done: !!tr.data && tr.data.summary.needs_decision === 0, text: "Decide how to treat risks above your appetite", to: "/framework/treatment" },
  ];
  const ready = [assets, vendors, ropa, net, pol, bcp, aw, cl, tr].every((q) => !q.isLoading);
  const left = steps.filter((s) => !s.done).length;
  const snaps = m.data?.snapshots ?? [];
  const series = snaps.map((s) => ({ t: s.ts, Posture: s.posture, "Risk remaining": s.residual }));
  const f = fw.data;
  const rows = f ? [
    { name: "ISO 27001:2022 Annex A", detail: `${f.iso.reduce((a, t) => a + t.referenced, 0)} of ${f.iso.reduce((a, t) => a + t.total, 0)} controls referenced`, v: pct(f.iso.reduce((a, t) => a + (t.maturity ?? 0), 0) / Math.max(1, f.iso.filter((t) => t.maturity !== null).length)) },
    { name: "NIST CSF 2.0", detail: `${f.csf.reduce((a, t) => a + t.covered, 0)} of ${f.csf.reduce((a, t) => a + t.total, 0)} categories covered`, v: pct(f.csf.reduce((a, t) => a + (t.maturity ?? 0), 0) / Math.max(1, f.csf.filter((t) => t.maturity !== null).length)) },
    { name: "CIS Controls v8", detail: `${f.cis.filter((c) => c.controls.length).length} of ${f.cis.length} controls addressed`, v: pct(f.cis.reduce((a, t) => a + (t.maturity ?? 0), 0) / Math.max(1, f.cis.filter((t) => t.maturity !== null).length)) },
  ] : [];

  const [tour, setTour] = useState(false);
  const [hideTour, setHideTour] = useState(() => { try { return localStorage.getItem("aegis-tour") === "done"; } catch { return false; } });
  const dismiss = () => { setHideTour(true); try { localStorage.setItem("aegis-tour", "done"); } catch { /* ignore */ } };
  return (
    <>
    {!hideTour && (
      <div className="flex flex-wrap items-center gap-3 rounded-xl border border-line bg-surface px-4 py-3 text-sm">
        <Compass size={16} className="text-brand" /><span className="flex-1 min-w-48">New here? A two-minute tour shows where everything is. Press <kbd className="font-mono text-xs border border-line rounded px-1">?</kbd> any time for shortcuts and a glossary.</span>
        <button type="button" className="text-brand underline underline-offset-2" onClick={() => setTour(true)}>Take the tour</button>
        <button type="button" aria-label="Dismiss the tour prompt" onClick={dismiss} className="size-7 grid place-items-center rounded text-muted hover:text-ink"><X size={14} /></button>
      </div>
    )}
    <HelpCenter open={tour} onClose={() => { setTour(false); dismiss(); }} start="tour" />
    <div className="grid lg:grid-cols-3 gap-4 items-start">
      {ready && left > 0 && (
        <Card>
          <CardHeader title="Getting started" sub={`${steps.length - left} of ${steps.length} done`} />
          <ul className="px-5 pb-5 space-y-2.5">
            {steps.map((s) => (
              <li key={s.text}>
                <Link to={s.to} className="flex items-start gap-2.5 text-sm group">
                  {s.done ? <Check size={16} className="text-low mt-0.5 shrink-0" aria-label="Done" /> : <Circle size={16} className="text-muted mt-0.5 shrink-0" aria-label="To do" />}
                  <span className={s.done ? "text-muted line-through decoration-line" : "group-hover:text-brand"}>{s.text}</span>
                </Link>
              </li>
            ))}
          </ul>
        </Card>
      )}
      <Card className={ready && left > 0 ? "" : "lg:col-span-2"}>
        <CardHeader title="Posture over time" sub={snaps.length > 1 ? `${snaps.length} readings` : "Readings build up as time passes"} action={<Link to="/framework/metrics" className="text-xs text-brand hover:underline">All metrics</Link>} />
        <div className="h-40 px-3 pb-3">
          {series.length > 1 ? (
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={series} margin={{ top: 6, right: 8, left: 8, bottom: 0 }}>
                <XAxis dataKey="t" hide />
                <Tooltip contentStyle={{ background: "var(--surface)", border: "1px solid var(--line)", borderRadius: 8, fontSize: 12 }} labelFormatter={(t) => new Date(Number(t) * 1000).toLocaleString()} />
                <Area dataKey="Posture" stroke="var(--brand)" fill="var(--brand)" fillOpacity={0.12} strokeWidth={2} />
                <Area dataKey="Risk remaining" stroke="var(--high)" fill="none" strokeWidth={2} />
              </AreaChart>
            </ResponsiveContainer>
          ) : <p className="text-sm text-muted px-2 pt-6">One reading so far. A new one is taken about every 30 minutes while the app runs.</p>}
        </div>
      </Card>
      <Card>
        <CardHeader title="Framework coverage" sub="How your controls map to the standards" action={<Link to="/framework/frameworks" className="text-xs text-brand hover:underline">Crosswalk</Link>} />
        <ul className="px-5 pb-5 space-y-4">
          {rows.map((r) => (
            <li key={r.name}>
              <div className="flex justify-between text-sm"><span className="font-medium">{r.name}</span><span className="num text-muted">{r.v === null ? "Not rated" : `${r.v}%`}</span></div>
              <Bar value={r.v ?? 0} className="mt-1.5" height={5} />
              <div className="text-xs text-muted mt-1">{r.detail}</div>
            </li>
          ))}
          {!f && <li className="text-sm text-muted">Loading</li>}
        </ul>
      </Card>
    </div>
    </>
  );
}
