import { useQuery } from "@tanstack/react-query";
import { ArrowDownRight, ArrowLeft, ArrowRight, ArrowUpRight, CheckCircle2, Mail, Printer, ShieldAlert, Siren } from "lucide-react";
import { type ReactNode, useEffect, useMemo, useState } from "react";
import { type BriefingData, deltas, DETAIL_NOTE, type Delta, type Detail, type Meta, type Sections } from "../lib/briefing";
import { dateOnly, dateTime } from "../lib/format";
import { BandStack, DataTable2, DeltaChip, Meter, Radar, RiskGrid, TierChip, TrendChart, valueText } from "./BriefingCharts";
import { MembersPie, StatusMix, VulnChart } from "./BriefingInteractive";
import { Bullet, Chip, Donut, Gauge, type Item, type ItemView, Items as PlainItems, SparkCard } from "./BriefingVisuals";
import { cx, Ring, Segmented, Select, Skeleton } from "./ui";

const LEVEL_NAMES = ["Informal", "Tracked", "Defined", "Measured", "Improving"];
const NAME: Record<string, string> = {
  headline: "Overall position", domains: "Strength by area", trend: "Progress over time", risk: "Risk reduction", legal: "Legal obligations", frameworks: "Standards coverage", incidents: "Incident response",
  people: "People and awareness", vulnerabilities: "Known vulnerabilities", resilience: "Recovery readiness", vendors: "Suppliers", delivery: "Improvement plan", assurance: "Assurance",
};
const SHORT: Record<string, string> = { headline: "Overview", domains: "Areas", trend: "Progress", risk: "Risk", legal: "Law", frameworks: "Standards", incidents: "Incidents", people: "People", vulnerabilities: "Vulnerabilities", resilience: "Recovery", vendors: "Suppliers", delivery: "Plan", assurance: "Assurance" };
const ORDER = ["headline", "domains", "trend", "risk", "legal", "frameworks", "incidents", "people", "vulnerabilities", "resilience", "vendors", "delivery", "assurance"] as const;

interface Block { id: string; title: string; short: string; takeaway?: ReactNode; detail?: Detail; wide?: boolean; tools?: ReactNode; node: ReactNode }

function Sec({ b, big }: { b: Block; big?: boolean }) {
  return (
    <section id={`sec-${b.id}`} className={cx("card scroll-mt-20 break-inside-avoid", big ? "p-6 sm:p-8" : "p-5 sm:p-6")} aria-labelledby={`h-${b.id}`}>
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <h2 id={`h-${b.id}`} className={cx("font-semibold", big ? "text-xl" : "text-base")}>{b.title}</h2>
          {b.takeaway && <p className={cx("text-muted mt-1 max-w-2xl", big ? "text-base" : "text-sm")}>{b.takeaway}</p>}
        </div>
        <div className="flex items-center gap-2 no-print-tools">{b.tools}{b.detail && b.detail !== "exact" && <span className="text-xs text-muted border border-line rounded-md px-2 h-6 grid place-items-center whitespace-nowrap">{b.detail === "rounded" ? "Rounded" : "Band only"}</span>}</div>
      </div>
      <div className="mt-4 @container">{b.node}</div>
    </section>
  );
}

type AnyView = ItemView | "mix";
/** The measures as bars, bullets, cards, a heat grid or a table, or as a pie of how many fall in each band. */
function Items(props: { items: Item[]; view: AnyView; rag: Meta["rag"]; target?: number | null; baseLabel?: string | null; wide?: boolean }) {
  if (props.view === "mix") return <StatusMix items={props.items.map((i) => ({ label: i.label, band: i.pv?.band ?? null }))} noun="measures" />;
  return <PlainItems {...props} view={props.view} />;
}

/** A handful of plain sentences, drawn from the figures that are actually on the page, so the page can be read in ten seconds. */
export function glance(s: Sections, m: Meta, ch: Delta[], baseLabel: string | null): string[] {
  const out: string[] = [];
  const h = s.headline;
  if (h) out.push(h.posture.v !== null ? `Overall security posture is ${h.posture.v} out of 100: ${h.posture.band}, at maturity level ${h.maturity.level} of 5.` : `Overall security posture is rated ${h.posture.band ?? "not yet measured"}.`);
  const t = s.trend;
  if (t && t.points.length > 1) out.push(`Progress is ${t.direction === "up" ? "improving" : t.direction === "down" ? "slipping" : "steady"}${t.change ? `, ${t.change > 0 ? "up" : "down"} ${Math.abs(t.change)} points` : ""}${m.target !== null ? `. The target is ${m.target}` : ""}.`);
  const dom = s.domains?.items.filter((i) => i.v !== null).sort((a, b) => (b.v ?? 0) - (a.v ?? 0));
  if (dom && dom.length > 1) out.push(`Strongest area: ${dom[0].name} (${dom[0].v}%). Most room to grow: ${dom[dom.length - 1].name} (${dom[dom.length - 1].v}%).`);
  if (s.legal) out.push(s.legal.met.v !== null ? `About ${s.legal.met.v}% of applicable laws are fully met.` : `Legal position is rated ${s.legal.met.band}.`);
  if (s.incidents?.on_time.v != null) out.push(`${s.incidents.on_time.v}% of incident reports to CERT-In were made on time.`);
  if (s.assurance) out.push(s.assurance.state === "clear" ? "No security incident is open and every automatic check is passing." : s.assurance.state === "attention" ? "No incident is open, but a self-check needs attention." : "A security incident is being handled.");
  if (ch.length && baseLabel) out.push(`Since ${baseLabel}: ${ch.filter((x) => x.c.verdict === "better").length} figures better, ${ch.filter((x) => x.c.verdict === "worse").length} worse.`);
  return out.slice(0, 5);
}

const trendLine = (t: NonNullable<Sections["trend"]>): string => {
  const dir = { up: "Improving", down: "Slipping", steady: "Holding steady" }[t.direction];
  const last = t.points[t.points.length - 1]?.posture;
  const gap = t.target !== null && last != null ? (last >= t.target ? ` Target of ${t.target} reached.` : ` ${t.target - last} points to the target of ${t.target}.`) : "";
  const amount = t.change !== null && t.change !== 0 ? ` ${t.change > 0 ? "Up" : "Down"} ${Math.abs(t.change)} points over ${t.weeks} week${t.weeks === 1 ? "" : "s"}.` : "";
  return `${dir}.${amount}${gap}`;
};

export function BriefingView({ d, mode = "public" }: { d: BriefingData; mode?: "public" | "admin" }) {
  const s = d.data.sections, b = d.base?.sections, det = d.data.details, vw = d.data.views, bl = d.base_label, m = d.meta, rag = m.rag;
  const [tbl, setTbl] = useState<Record<string, boolean>>({});
  const [slide, setSlide] = useState(0);
  const ch = useMemo(() => (b ? deltas(s, b) : []), [s, b]);
  const view = (id: string) => (tbl[id] ? "table" : vw[id] ?? "");
  const tableTool = (id: string, has: boolean) => has && vw[id] !== "table" && <Segmented size="sm" value={tbl[id] ? "t" : "c"} onChange={(v) => setTbl((x) => ({ ...x, [id]: v === "t" }))} options={[{ value: "c", label: "Chart" }, { value: "t", label: "Table" }]} />;

  const blocks: Block[] = [];
  const add = (x: Omit<Block, "short"> & { short?: string }) => blocks.push({ short: SHORT[x.id] ?? x.title, ...x });

  if (m.components.includes("summary")) {
    const g = glance(s, m, ch, bl);
    if (g.length) add({ id: "c-glance", title: "At a glance", short: "At a glance", wide: true, node: <ul className="space-y-2 text-[15px] leading-relaxed">{g.map((x) => <li key={x} className="flex gap-2.5"><span className="mt-2 size-1.5 rounded-full bg-brand shrink-0" aria-hidden />{x}</li>)}</ul> });
  }
  if (d.base && ch.length > 0) add({ id: "c-changes", title: "What changed", short: "Changes", wide: true, node: <Changes list={ch} was={bl ?? "before"} now={d.view_label} /> });

  for (const id of ORDER) {
    if (!s[id]) continue;
    const v = view(id), dt = det[id];
    if (id === "headline" && s.headline) {
      const h = s.headline;
      add({ id, title: NAME[id], detail: dt, wide: true, takeaway: h.posture.v !== null ? `Security posture is ${h.posture.v} out of 100, at maturity level ${h.maturity.level} of ${h.maturity.scale}: ${h.maturity.name.toLowerCase()}.` : `Overall posture is ${h.posture.band ?? "not yet measured"}, working practice is ${h.maturity.name.toLowerCase()}.`,
        node: (
          <div className="grid @xl:grid-cols-[auto_1fr] gap-x-10 gap-y-6 items-center">
            <div className="flex items-center gap-5 min-w-0">
              {v === "gauge" ? <div className="w-48"><Gauge pv={h.posture} rag={rag} target={m.target} /></div>
                : v === "bullet" ? <div className="w-64 max-w-full space-y-2"><div className="text-4xl font-semibold num">{h.posture.v ?? "–"}<span className="text-base text-muted font-normal"> / 100</span></div><Bullet pv={h.posture} rag={rag} target={m.target} base={b?.headline?.posture} baseLabel={bl} label="Posture" /></div>
                  : <Ring value={h.posture.v ?? ({ strong: 85, moderate: 55, "needs work": 25 } as const)[h.posture.band ?? "needs work"]} size={132} stroke={11}><div>{h.posture.v !== null ? <><div className="text-3xl font-semibold num">{h.posture.v}</div><div className="text-xs text-muted">of 100</div></> : <div className="text-sm font-semibold px-3">{h.posture.band}</div>}</div></Ring>}
              <div className="space-y-1.5"><div className="text-xs text-muted">Overall</div><TierChip tier={h.posture.band} />{b?.headline && <div><DeltaChip now={h.posture} was={b.headline.posture} label={bl} /></div>}{m.target !== null && <div className="text-xs text-muted">Target {m.target}</div>}</div>
            </div>
            <div className="min-w-0">
              <div className="text-xs text-muted mb-2">Maturity of security practice</div>
              <ol className="grid grid-cols-5 gap-1.5" aria-label={`Maturity level ${h.maturity.level ?? "n/a"} of 5`}>
                {LEVEL_NAMES.map((n, i) => { const on = h.maturity.level != null && i < h.maturity.level, cur = h.maturity.level === i + 1; return <li key={n} className="min-w-0"><div className={cx("h-2 rounded-full", on ? "bg-brand" : "bg-surface2")} /><div className={cx("mt-1.5 text-[11px] truncate", cur ? "font-semibold text-ink" : "text-muted")}>{n}</div></li>; })}
              </ol>
              <div className="text-xs text-muted mt-3">{h.maturity.name}</div>
              <div className="mt-3"><Meter label="Controls assessed" hint="Share of applicable controls that have been rated" pv={h.assessed} base={b?.headline?.assessed} baseLabel={bl} /></div>
            </div>
          </div>
        ) });
    } else if (id === "domains" && s.domains) {
      const items: Item[] = [...s.domains.items].sort((x, y) => (y.v ?? -1) - (x.v ?? -1)).map((i) => ({ label: i.name, pv: i, base: b?.domains?.items.find((x) => x.name === i.name) }));
      const num = items.filter((i) => i.pv?.v != null);
      const canRadar = items.length >= 3 && num.length === items.length;
      add({ id, title: NAME[id], detail: dt, takeaway: num.length ? `Strongest: ${num[0].label} (${num[0].pv?.v}%). Most room to grow: ${num[num.length - 1].label} (${num[num.length - 1].pv?.v}%).` : `${items.filter((i) => i.pv?.band === "strong").length} of ${items.length} areas are strong.`, tools: tableTool(id, vw[id] !== "table"),
        node: v === "radar" && canRadar ? <Radar items={s.domains.items} base={b?.domains?.items} baseLabel={bl} /> : <Items items={items} view={(v === "radar" ? "meters" : v) as AnyView} rag={rag} target={m.target} baseLabel={bl} wide /> });
    } else if (id === "trend" && s.trend) {
      const t = s.trend;
      add({ id, title: NAME[id], detail: dt, wide: true, takeaway: trendLine(t), tools: tableTool(id, t.points.length > 1),
        node: t.points.length < 2 ? <p className="text-sm text-muted">{t.points.length === 0 ? "Direction is shown without figures on this page." : "History builds up as weeks pass. One reading so far."}</p>
          : v === "table" ? <DataTable2 head={["Date", "Posture"]} rows={t.points.map((p) => [dateOnly(p.ts), `${p.posture}`])} />
            : v === "spark" ? <SparkCard points={t.points} target={t.target} /> : <TrendChart points={t.points} target={t.target} baseTs={d.base?.asof} baseLabel={bl} area={v === "area"} /> });
    } else if (id === "risk" && s.risk) {
      const r = s.risk;
      add({ id, title: NAME[id], detail: dt, takeaway: r.reduction.v !== null ? `Controls remove about ${r.reduction.v}% of the risk the organisation would otherwise carry.` : `Risk reduction is rated ${r.reduction.band}.`,
        node: v === "compact" || (!r.bands && !r.grid) ? <Meter label="Share of risk removed by controls" pv={r.reduction} base={b?.risk?.reduction} baseLabel={bl} />
          : v === "pie" && r.bands ? <MembersPie donut={false} unit={r.bands.some((x) => x.n !== undefined) ? "" : "%"} label="Risks remaining by level" note="Click a slice to focus on one level."
            slices={r.bands.filter((x) => (x.n ?? x.share ?? 0) > 0).map((x) => ({ key: x.band, label: x.band[0].toUpperCase() + x.band.slice(1), value: x.n ?? x.share ?? 0, color: ({ critical: "var(--crit)", high: "var(--high)", medium: "var(--med)", low: "var(--low)" } as const)[x.band] }))} />
          : v === "donut" && r.bands ? <Donut bands={r.bands} centre={r.reduction.v !== null ? `${r.reduction.v}%` : "–"} sub="of the risk is removed by controls" />
            : (
              <div className="grid @3xl:grid-cols-[minmax(0,1fr)_auto] gap-8 items-start">
                <div className="space-y-5"><Meter label="Share of risk removed by controls" pv={r.reduction} base={b?.risk?.reduction} baseLabel={bl} />{r.bands && <div><div className="text-xs text-muted mb-2">What remains, by level</div><BandStack bands={r.bands} /></div>}</div>
                {r.grid && <div><div className="text-xs text-muted mb-2">Where the risks sit</div><RiskGrid cells={r.grid} /></div>}
              </div>
            ) });
    } else if (id === "legal" && s.legal) {
      const l = s.legal;
      add({ id, title: NAME[id], detail: dt, takeaway: l.met.v !== null ? `${l.total !== null ? `${Math.round((l.met.v / 100) * l.total)} of ${l.total}` : `About ${l.met.v}%`} applicable laws are fully met.` : `Legal position is rated ${l.met.band}.`,
        node: (
          <>
            <Meter label="Laws fully met" pv={l.met} base={b?.legal?.met} baseLabel={bl} />
            {l.laws && v === "pie" && <div className="mt-4"><MembersPie unit="" label="Applicable laws by status" note="Click a slice to list the laws."
              slices={(["met", "partial", "gap"] as const).map((k) => ({ key: k, label: k === "met" ? "Met" : k === "partial" ? "Partly met" : "Gap", color: k === "met" ? "var(--low)" : k === "partial" ? "var(--med)" : "var(--high)", value: l.laws?.filter((x) => x.status === k).length ?? 0, members: l.laws?.filter((x) => x.status === k).map((x) => x.name) ?? [] }))} /></div>}
            {l.laws && v !== "summary" && v !== "pie" && (v === "list" ? <DataTable2 head={["Law", "Status", ...(b ? [bl ?? "Before"] : [])]} rows={l.laws.map((x) => [x.name, x.status === "met" ? "Met" : x.status === "partial" ? "Partly met" : "Gap", ...(b ? [b.legal?.laws?.find((y) => y.name === x.name)?.status ?? "–"] : [])])} /> : (
              <ul className="mt-3 grid grid-cols-1 @xl:grid-cols-2 gap-2">{l.laws.map((x) => {
                const was = b?.legal?.laws?.find((y) => y.name === x.name)?.status;
                return (
                  <li key={x.name} className="min-w-0 rounded-lg border border-line px-3 py-2.5 flex items-center gap-3">
                    <div className="min-w-0 flex-1"><div className="text-sm font-medium truncate" title={x.name}>{x.name}</div>{x.coverage !== undefined && <div className="text-xs text-muted num">{x.coverage}% of obligations</div>}</div>
                    {was && was !== x.status && <span className="text-xs text-muted whitespace-nowrap">was {was === "partial" ? "partly" : was}</span>}
                    <Chip tone={x.status === "met" ? "low" : x.status === "partial" ? "med" : "high"}>{x.status === "met" ? "Met" : x.status === "partial" ? "Partly met" : "Gap"}</Chip>
                  </li>
                );
              })}</ul>
            ))}
          </>
        ) });
    } else if (id === "frameworks" && s.frameworks) {
      const f = s.frameworks, bf = b?.frameworks;
      const mk = (rows: { name: string; v: number | null; band: PVBand }[], was?: { name: string; v: number | null; band: PVBand }[]): Item[] => rows.map((i) => ({ label: i.name, pv: i, base: was?.find((x) => x.name === i.name) }));
      const iv = (v === "radar" ? "meters" : v) as AnyView;
      add({ id, title: NAME[id], detail: dt, takeaway: "Maturity of the controls mapped to each part of three widely used standards. The mapping is indicative, not a certification.", tools: tableTool(id, vw[id] !== "table"),
        node: v === "radar" && f.csf.every((i) => i.v !== null) ? <div className="grid @3xl:grid-cols-2 gap-6 items-center"><Radar items={f.csf} base={bf?.csf} baseLabel={bl} /><div><div className="text-xs font-semibold text-muted uppercase tracking-wide mb-1">ISO/IEC 27001:2022 Annex A themes</div><Items items={mk(f.iso, bf?.iso)} view="meters" rag={rag} baseLabel={bl} /><div className="text-xs font-semibold text-muted uppercase tracking-wide mt-4 mb-1">CIS Controls v8</div><Items items={[{ label: "Average across the 18 controls", pv: f.cis, base: bf?.cis }]} view="meters" rag={rag} baseLabel={bl} /></div></div> : (
          <div className="grid @3xl:grid-cols-2 gap-x-10 gap-y-4">
            <div><div className="text-xs font-semibold text-muted uppercase tracking-wide mb-1">NIST Cybersecurity Framework 2.0</div><Items items={mk(f.csf, bf?.csf)} view={iv} rag={rag} baseLabel={bl} /></div>
            <div><div className="text-xs font-semibold text-muted uppercase tracking-wide mb-1">ISO/IEC 27001:2022 Annex A themes</div><Items items={mk(f.iso, bf?.iso)} view={iv} rag={rag} baseLabel={bl} />
              <div className="text-xs font-semibold text-muted uppercase tracking-wide mt-4 mb-1">CIS Controls v8</div><Items items={[{ label: "Average across the 18 controls", pv: f.cis, base: bf?.cis }]} view={iv} rag={rag} baseLabel={bl} /></div>
          </div>
        ) });
    } else if (id === "incidents" && s.incidents) {
      const i = s.incidents;
      add({ id, title: NAME[id], detail: dt, takeaway: "How quickly incidents are closed and whether the regulator's six-hour reporting window is met. No incident is named.", node: (
        <div className="grid grid-cols-2 @2xl:grid-cols-4 gap-x-6 gap-y-4 mb-2">
          <Fig label="Incidents closed" value={i.closed.label} /><Fig label="Open now" value={i.open.label} />
          <Fig label="Average time to close" value={i.mean_hours.v !== null ? `${i.mean_hours.v} h` : i.mean_hours.band ? <TierChip tier={i.mean_hours.band} /> : "None yet"} />
          <Fig label="CERT-In reports on time" value={valueText(i.on_time)} extra={<DeltaChip now={i.on_time} was={b?.incidents?.on_time} label={bl} />} />
        </div>) });
    } else if (id === "people" && s.people) {
      const p = s.people, bp = b?.people;
      add({ id, title: NAME[id], detail: dt, takeaway: "Most breaches begin with a person. These show how many are protected and how they handled a practice phishing test.", tools: tableTool(id, vw[id] !== "table"),
        node: <Items view={v as AnyView} rag={rag} baseLabel={bl} items={[{ label: "Two-step sign-in in use", hint: "Share of active accounts", pv: p.mfa, base: bp?.mfa }, { label: "Clicked the practice phishing link", hint: "Lower is better", pv: p.click, base: bp?.click, lower: true },
          { label: "Reported the practice phishing mail", pv: p.report, base: bp?.report }, { label: "Completed security training", pv: p.training, base: bp?.training }]} /> });
    } else if (id === "vulnerabilities" && s.vulnerabilities) {
      const x = s.vulnerabilities;
      const hi = x.levels?.find((l) => l.level === "high")?.v;
      add({ id, title: NAME[id], detail: dt, wide: true, tools: tableTool(id, !!x.nodes && vw[id] !== "table"),
        takeaway: !x.inventory ? "No software has been recorded yet." : x.levels ? `${x.total.label} open known vulnerabilities${x.unit === "count" && hi !== undefined ? `, ${hi} of them high` : ""}. Choose a level to see which systems carry it.` : "Shown as a single status on this page.",
        node: <VulnChart v={x} view={v} /> });
    } else if (id === "resilience" && s.resilience) {
      const r = s.resilience, br = b?.resilience;
      add({ id, title: NAME[id], detail: dt, takeaway: "If a system fails or is attacked, can it be brought back, and has that been tried?", tools: tableTool(id, vw[id] !== "table"),
        node: <Items view={v as AnyView} rag={rag} baseLabel={bl} items={[{ label: "Systems with a tested recovery plan", hint: "Tested in the last 12 months", pv: r.tested, base: br?.tested }, { label: "Systems with a recent backup", hint: "Within the agreed data-loss limit", pv: r.backup, base: br?.backup }]} /> });
    } else if (id === "vendors" && s.vendors) {
      const x = s.vendors, bx = b?.vendors;
      add({ id, title: NAME[id], detail: dt, takeaway: "Outside services that handle our data are checked and bound to tell us about a breach.", tools: tableTool(id, vw[id] !== "table"),
        node: <Items view={v as AnyView} rag={rag} baseLabel={bl} items={[{ label: "Suppliers reviewed in the last year", pv: x.reviewed, base: bx?.reviewed }, { label: "Data handlers bound by a breach-notice clause", pv: x.clause, base: bx?.clause }]} /> });
    } else if (id === "delivery" && s.delivery) {
      const x = s.delivery, bx = b?.delivery;
      add({ id, title: NAME[id], detail: dt, takeaway: "Findings are turned into tasks with owners and dates. This is how much has been delivered.", tools: tableTool(id, vw[id] !== "table"),
        node: <Items view={v as AnyView} rag={rag} baseLabel={bl} items={[{ label: "Plan completed", pv: x.done, base: bx?.done }, { label: "Plan overdue", hint: "Lower is better", pv: x.late, base: bx?.late, lower: true }]} /> });
    } else if (id === "assurance" && s.assurance) {
      const x = s.assurance, bx = b?.assurance;
      add({ id, title: NAME[id], detail: dt, takeaway: "Checks that run on their own, a record of activity that cannot be quietly edited, and policies people have accepted.", tools: tableTool(id, vw[id] !== "table"),
        node: <><State state={x.state} audit={x.audit_intact} /><div className="mt-2"><Items view={v as AnyView} rag={rag} baseLabel={bl} items={[{ label: "Automatic self-checks passing", pv: x.checks, base: bx?.checks }, { label: "Policies approved", pv: x.policies, base: bx?.policies }, { label: "Policies acknowledged by staff", pv: x.acknowledged, base: bx?.acknowledged }]} /></div></> });
    }
  }

  if (m.steps.length) add({ id: "c-steps", title: "Decisions and next steps", short: "Next steps", wide: true, node: <ol className="space-y-2.5">{m.steps.map((x, i) => <li key={`${x.text}-${x.when}`} className="grid grid-cols-[1.75rem_1fr_auto] gap-3 items-start text-[15px]"><span className="size-6 rounded-full bg-brand/10 text-brand text-xs font-semibold grid place-items-center mt-0.5">{i + 1}</span><span className="leading-relaxed">{x.text}</span>{x.when && <Chip tone="neutral">{x.when}</Chip>}</li>)}</ol> });
  if (m.attest.length) add({ id: "c-attest", title: "Assurance and certifications", short: "Assurance docs", wide: true, takeaway: "Standards and audits held or being worked towards, with their status and dates.", node: (
    <ul className="divide-y divide-line">{m.attest.map((x) => <li key={x.name} className="py-2.5 grid grid-cols-[minmax(0,1fr)_auto] gap-x-4 gap-y-1 items-center"><div className="min-w-0"><div className="text-sm font-medium">{x.name}</div>{x.note && <div className="text-xs text-muted">{x.note}</div>}</div>
      <div className="flex items-center gap-2 justify-end">{x.date && <span className="text-xs text-muted num whitespace-nowrap">{x.date}</span>}<Chip tone={x.status === "in_place" ? "low" : x.status === "in_progress" ? "med" : "neutral"}>{x.status === "in_place" ? "In place" : x.status === "in_progress" ? "In progress" : "Planned"}</Chip></div></li>)}</ul>) });
  if (m.faq.length) add({ id: "c-faq", title: "Questions and answers", short: "Questions", wide: true, node: <div className="divide-y divide-line">{m.faq.map((x) => <details key={x.q} className="group py-3"><summary className="cursor-pointer text-sm font-medium list-none flex items-center justify-between gap-3">{x.q}<span className="text-muted text-xs group-open:hidden">Show</span><span className="text-muted text-xs hidden group-open:inline">Hide</span></summary><p className="text-sm text-muted leading-relaxed mt-2 whitespace-pre-line">{x.a}</p></details>)}</div> });
  if (m.components.includes("method")) add({ id: "c-method", title: "How to read this page", short: "How to read", wide: true, node: <Method m={m} d={d} /> });
  if (m.contact && (m.contact.name || m.contact.email || m.next_review)) add({ id: "c-contact", title: "Contact and review", short: "Contact", wide: true, node: (
    <div className="flex flex-wrap items-start gap-x-10 gap-y-3 text-sm">
      {(m.contact.name || m.contact.email) && <div><div className="text-xs text-muted">Questions about this page</div><div className="font-medium mt-0.5">{m.contact.name}</div>{m.contact.email && <a className="text-brand hover:underline inline-flex items-center gap-1.5 mt-0.5" href={`mailto:${m.contact.email}?subject=${encodeURIComponent(m.title || "Security briefing")}`}><Mail size={13} aria-hidden />{m.contact.email}</a>}{m.contact.note && <div className="text-xs text-muted mt-1 max-w-sm">{m.contact.note}</div>}</div>}
      {m.next_review && <div><div className="text-xs text-muted">Next review</div><div className="font-medium mt-0.5">{m.next_review}</div></div>}
    </div>) });

  const layout = m.layout;
  const idx = Math.min(slide, Math.max(blocks.length - 1, 0));
  useEffect(() => {
    if (layout !== "slides") return;
    const k = (e: KeyboardEvent) => {
      if (e.target instanceof HTMLElement && /^(INPUT|SELECT|TEXTAREA)$/.test(e.target.tagName)) return;
      if (e.key === "ArrowRight" || e.key === "PageDown") setSlide((n) => Math.min(blocks.length - 1, n + 1));
      if (e.key === "ArrowLeft" || e.key === "PageUp") setSlide((n) => Math.max(0, n - 1));
    };
    window.addEventListener("keydown", k);
    return () => window.removeEventListener("keydown", k);
  }, [layout, blocks.length]);

  return (
    <div className="@container space-y-4">
      <Header d={d} mode={mode} />
      {m.message && <blockquote className="card p-5 sm:p-6 text-[15px] leading-relaxed border-l-4 border-l-brand whitespace-pre-line">{m.message}</blockquote>}
      {blocks.length === 0 && <div className="card p-8 text-center text-sm text-muted">Nothing is switched on for this page yet.</div>}
      {layout === "slides" && blocks.length > 0 ? (
        <div>
          <Sec b={blocks[idx]} big />
          <div className="flex flex-wrap items-center gap-3 mt-4 no-print">
            <button type="button" onClick={() => setSlide(Math.max(0, idx - 1))} disabled={idx === 0} className="h-9 px-3 rounded-lg border border-line bg-surface text-sm inline-flex items-center gap-1.5 disabled:opacity-40 hover:bg-surface2"><ArrowLeft size={14} aria-hidden />Back</button>
            <button type="button" onClick={() => setSlide(Math.min(blocks.length - 1, idx + 1))} disabled={idx >= blocks.length - 1} className="h-9 px-3 rounded-lg border border-line bg-surface text-sm inline-flex items-center gap-1.5 disabled:opacity-40 hover:bg-surface2">Next<ArrowRight size={14} aria-hidden /></button>
            <span className="text-sm text-muted num">{idx + 1} of {blocks.length}</span>
            <div className="flex gap-1.5 ml-auto" role="tablist" aria-label="Slides">{blocks.map((x, i) => <button type="button" key={x.id} role="tab" aria-selected={i === idx} aria-label={`${i + 1}: ${x.title}`} title={x.title} onClick={() => setSlide(i)} className={cx("h-2.5 rounded-full transition-all", i === idx ? "w-6 bg-brand" : "w-2.5 bg-line hover:bg-muted")} />)}</div>
          </div>
          <p className="text-xs text-muted mt-2 no-print">Left and right arrow keys move between slides.</p>
        </div>
      ) : (
        <>
          {blocks.length > 2 && layout === "report" && <nav aria-label="Sections" className="flex gap-1.5 overflow-x-auto pb-1 no-print">{blocks.map((x) => <a key={x.id} href={`#sec-${x.id}`} className="h-8 px-3 grid place-items-center rounded-lg border border-line bg-surface text-xs font-medium text-muted hover:text-ink whitespace-nowrap">{x.short}</a>)}</nav>}
          <div className={cx(layout === "scorecard" ? "grid @3xl:grid-cols-2 gap-4 items-start" : "space-y-4")}>
            {blocks.map((x, i) => {
              // in the scorecard, wide parts take a whole row, and a half-width part with no partner beside it takes a whole row too, so nothing sits alone next to a gap
              let alone = false;
              if (layout === "scorecard" && !x.wide) {
                let start = i; while (start > 0 && !blocks[start - 1].wide) start--;
                let end = i; while (end < blocks.length - 1 && !blocks[end + 1].wide) end++;
                alone = (end - start + 1) % 2 === 1 && i === end;
              }
              return <div key={x.id} className={cx(layout === "scorecard" && (x.wide || alone) && "@3xl:col-span-2")}><Sec b={x} /></div>;
            })}
          </div>
        </>
      )}
      <Footer d={d} />
    </div>
  );
}

type PVBand = "strong" | "moderate" | "needs work" | null;

function Fig({ label, value, extra }: { label: string; value: ReactNode; extra?: ReactNode }) {
  return <div><div className="text-xs text-muted">{label}</div><div className="text-xl font-semibold num mt-0.5">{value}</div>{extra && <div className="mt-0.5">{extra}</div>}</div>;
}

function State({ state, audit }: { state: "clear" | "attention" | "incident"; audit: boolean }) {
  const x = {
    clear: { t: "No security incident is open and every automatic check is passing.", icon: <CheckCircle2 size={20} className="text-low" />, cls: "border-low/30 bg-low/5" },
    attention: { t: "No incident is open, but a self-check needs attention.", icon: <ShieldAlert size={20} className="text-med" />, cls: "border-med/30 bg-med/5" },
    incident: { t: "A security incident is being handled.", icon: <Siren size={20} className="text-crit" />, cls: "border-crit/30 bg-crit/5" },
  }[state];
  return <div className={cx("rounded-xl border px-4 py-3 flex items-start gap-3 text-sm", x.cls)}>{x.icon}<div><div className="font-medium">{x.t}</div><div className="text-xs text-muted mt-0.5">{audit ? "The activity log is unbroken: no entry has been altered or removed." : "The activity log needs review."}</div></div></div>;
}

function Method({ m, d }: { m: Meta; d: BriefingData }) {
  const levels = new Set(Object.values(d.data.details));
  const rows: [string, ReactNode][] = [
    ["What the score is", "A 0 to 100 measure of how mature the organisation's security controls are, weighted by how much each one matters. It is built from the organisation's own assessment of each control, supported by automatic checks."],
    ["What the bands mean", <>Strong is {m.rag.strong} or above, moderate is {m.rag.moderate} to {m.rag.strong - 1}, and needs work is below {m.rag.moderate}. For measures where less is better, such as clicks on a practice phishing mail, the bands are mirrored. Each band is shown with its word as well as its colour.</>],
    ["Maturity levels", "1 informal, 2 planned and tracked, 3 well defined, 4 measured, 5 continuously improving."],
    ...(m.target !== null ? [["The target", `A posture of ${m.target}. It is the goal the organisation set for itself, not a legal requirement.`] as [string, ReactNode]] : []),
    ...(levels.has("rounded") || levels.has("band") ? [["Rounded and banded figures", "Some figures are deliberately shown to the nearest 5, as ranges, or only as a band. That is a choice about how much detail to share, not a measurement limit."] as [string, ReactNode]] : []),
    ["How fresh it is", d.data.asof ? `Figures are as of ${dateOnly(d.data.asof)}. The live page refreshes while it is open.` : "Figures are live."],
    ["What it cannot tell you", "Scores come from self-assessed answers, automatic checks and recorded activity. They are a management view, not an audit certificate or a guarantee. Mapping to external standards is indicative."],
  ];
  return <dl className="grid @2xl:grid-cols-[13rem_1fr] gap-x-8 gap-y-3 text-sm">{rows.map(([k, v]) => <div key={k} className="contents"><dt className="font-medium">{k}</dt><dd className="text-muted leading-relaxed">{v}</dd></div>)}</dl>;
}

function Changes({ list, was, now }: { list: Delta[]; was: string; now: string }) {
  const up = list.filter((x) => x.c.verdict === "better").sort((a, z) => Math.abs(z.c.pts ?? 0) - Math.abs(a.c.pts ?? 0));
  const down = list.filter((x) => x.c.verdict === "worse").sort((a, z) => Math.abs(z.c.pts ?? 0) - Math.abs(a.c.pts ?? 0));
  const same = list.length - up.length - down.length;
  const row = (x: Delta, good: boolean) => (
    <li key={`${x.section}-${x.label}`} className="flex items-center gap-2 text-sm py-1">{good ? <ArrowUpRight size={14} className="text-low shrink-0" aria-hidden /> : <ArrowDownRight size={14} className="text-high shrink-0" aria-hidden />}
      <span className="flex-1 min-w-0 truncate" title={x.label}>{x.label}</span><span className="text-muted num whitespace-nowrap text-xs">{valueText(x.was)} → {valueText(x.now)}</span></li>
  );
  return (
    <div>
      <p className="text-sm text-muted">{now} compared with {was}: {up.length} better, {down.length} worse, {same} unchanged.</p>
      <div className="grid @xl:grid-cols-2 gap-x-10 gap-y-4 mt-4">
        <div><div className="text-xs font-semibold text-muted uppercase tracking-wide mb-1">Improved</div>{up.length ? <ul>{up.slice(0, 6).map((x) => row(x, true))}</ul> : <p className="text-sm text-muted">Nothing has moved up.</p>}</div>
        <div><div className="text-xs font-semibold text-muted uppercase tracking-wide mb-1">Slipped</div>{down.length ? <ul>{down.slice(0, 6).map((x) => row(x, false))}</ul> : <p className="text-sm text-muted">Nothing has slipped.</p>}</div>
      </div>
    </div>
  );
}

function Header({ d, mode }: { d: BriefingData; mode: "public" | "admin" }) {
  const asof = d.data.asof;
  return (
    <header className="px-1 pt-1">
      {d.data.organisation && <div className="text-sm text-muted">{d.data.organisation}</div>}
      <h1 className="text-2xl sm:text-3xl font-semibold tracking-tight mt-0.5">{d.meta.title || "Security summary"}</h1>
      <p className="text-sm text-muted mt-1.5">
        {d.meta.prepared_for && <>Prepared for {d.meta.prepared_for}. </>}
        {asof && <>Figures as of {dateOnly(asof)}{d.view_label !== "Now" ? ` (${d.view_label})` : ""}. </>}
        {d.base_label && <>Compared with {d.base_label}{d.base?.asof ? `, ${dateOnly(d.base.asof)}` : ""}. </>}
        {mode === "public" && d.expires && <>Link valid until {dateOnly(d.expires)}.</>}
      </p>
    </header>
  );
}

function Footer({ d }: { d: BriefingData }) {
  const levels = new Set(Object.values(d.data.details));
  return (
    <footer className="text-xs text-muted leading-relaxed px-1 pt-2 space-y-1">
      {(levels.has("rounded") || levels.has("band")) && <p>Some figures are shown rounded or as bands on purpose. {levels.has("rounded") ? `${DETAIL_NOTE.rounded}. ` : ""}{levels.has("band") ? `Bands: strong is ${d.meta.rag.strong} or above, moderate ${d.meta.rag.moderate} to ${d.meta.rag.strong - 1}, needs work below ${d.meta.rag.moderate}.` : ""}</p>}
      <p>Scores come from self-assessed answers, automatic checks and recorded activity. They are a management view, not an audit certificate or a guarantee. Mapping to standards is indicative.</p>
      {d.generated && <p>Generated {dateTime(d.generated)}.</p>}
    </footer>
  );
}

/** The toolbar and the data behind a briefing. The public page, the builder's preview and the comparison tab all use this, so what the builder
 *  shows is the real response, not a lookalike. */
export function BriefingScreen({ queryKey, load, mode = "public", noPoints, extraTools, initialBase }: {
  queryKey: unknown[]; load: (view: string, base: string) => Promise<BriefingData>; mode?: "public" | "admin"; noPoints?: ReactNode; extraTools?: ReactNode; initialBase?: string;
}) {
  const [view, setView] = useState("live");
  const [base, setBase] = useState(initialBase ?? "");
  const q = useQuery({ queryKey: [...queryKey, view, base], queryFn: () => load(view, base), retry: false, placeholderData: (p) => p, refetchInterval: mode === "public" ? 60_000 : false });
  const d = q.data;
  const pts = d?.points ?? [];
  return (
    <div>
      <div className="flex flex-wrap items-end gap-x-4 gap-y-2 mb-4 no-print">
        {pts.length > 0 && (
          <>
            <label className="text-xs text-muted">Showing<Select className="mt-1 block !w-44" value={view} onChange={(e) => { setView(e.target.value); if (e.target.value === base) setBase(""); }}><option value="live">Now</option>{pts.map((p) => <option key={p.id} value={String(p.id)}>{p.label}</option>)}</Select></label>
            <label className="text-xs text-muted">Compare with<Select className="mt-1 block !w-44" value={base} onChange={(e) => setBase(e.target.value)}><option value="">Nothing</option>{pts.filter((p) => String(p.id) !== view).map((p) => <option key={p.id} value={String(p.id)}>{p.label}</option>)}</Select></label>
          </>
        )}
        {pts.length === 0 && noPoints}
        <div className="ml-auto flex items-center gap-2">{extraTools}<button type="button" onClick={() => window.print()} className="h-9 px-3 rounded-lg border border-line bg-surface text-xs font-medium inline-flex items-center gap-1.5 hover:bg-surface2"><Printer size={14} aria-hidden />Print or save as PDF</button></div>
      </div>
      {q.isError && !d ? <div className="card p-8 text-center"><h2 className="text-lg font-semibold">This page is not available</h2><p className="text-sm text-muted mt-2">The link may have been replaced or expired, or the page switched off.</p></div>
        : q.isLoading || !d ? <div className="space-y-4"><Skeleton className="h-28" /><Skeleton className="h-64" /><Skeleton className="h-64" /></div> : <BriefingView d={d} mode={mode} />}
    </div>
  );
}
