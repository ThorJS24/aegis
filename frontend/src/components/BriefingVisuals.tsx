import type { ReactNode } from "react";
import { TIER_LABEL, type PV, type Rag, type Tier } from "../lib/briefing";
import { bandColor } from "../lib/format";
import { DataTable2, DeltaChip, Meter, valueText } from "./BriefingCharts";
import { cx } from "./ui";

/* Other ways to draw the same figures. The numbers never change with the picture: only how they are laid out. Status colour is used for what the band means and is always
   accompanied by the band's word, so no picture relies on colour alone. */

export interface Item { label: string; pv?: PV; base?: PV; lower?: boolean; hint?: string }
export type ItemView = "meters" | "bullets" | "tiles" | "heat" | "table";

const TIER_VAR: Record<Tier, string> = { strong: "var(--low)", moderate: "var(--med)", "needs work": "var(--high)" };
const tier = (pv?: PV): Tier | null => pv?.band ?? null;

/** A bar on top of the bands it is judged against, with a tick where the target is and where it used to be. */
export function Bullet({ pv, rag, lower, target, base, baseLabel, label }: { pv: PV; rag: Rag; lower?: boolean; target?: number | null; base?: PV; baseLabel?: string | null; label: string }) {
  if (pv.v === null) return null;
  // bands in order along the bar: for a "lower is better" measure the good band is on the left
  const cuts = lower ? [100 - rag.strong, 100 - rag.moderate] : [rag.moderate, rag.strong];
  const cols = lower ? ["var(--low)", "var(--med)", "var(--high)"] : ["var(--high)", "var(--med)", "var(--low)"];
  const seg = [[0, cuts[0], cols[0]], [cuts[0], cuts[1], cols[1]], [cuts[1], 100, cols[2]]] as const;
  return (
    <div className="relative h-5 rounded-md overflow-hidden bg-surface2" role="img" aria-label={`${label}: ${pv.v} percent, ${pv.band ?? ""}${target != null ? `, target ${target}` : ""}${base?.v != null ? `, was ${base.v}` : ""}`}>
      {seg.map(([a, b, c]) => <span key={a} className="absolute inset-y-0" style={{ left: `${a}%`, width: `${b - a}%`, background: `color-mix(in srgb, ${c} 16%, transparent)` }} />)}
      <span className="absolute left-0 top-1.5 bottom-1.5 rounded-r bg-ink" style={{ width: `${pv.v}%` }} />
      {target != null && <span className="absolute top-0.5 bottom-0.5 w-0.5 bg-brand" style={{ left: `calc(${target}% - 1px)` }} title={`Target ${target}`} />}
      {base?.v != null && <span className="absolute top-0 bottom-0 w-px bg-muted" style={{ left: `${base.v}%` }} title={`${baseLabel ?? "Before"}: ${base.v}%`} />}
    </div>
  );
}

export function Gauge({ pv, rag, target, size = 190 }: { pv: PV; rag: Rag; target?: number | null; size?: number }) {
  const W = size, H = size * 0.62, r = size * 0.4, cx0 = W / 2, cy0 = H - 8;
  const pt = (v: number, rad = r) => { const a = Math.PI * (1 - v / 100); return [cx0 + Math.cos(a) * rad, cy0 - Math.sin(a) * rad] as const; };
  const arc = (a: number, b: number, rad = r) => { const [x1, y1] = pt(a, rad), [x2, y2] = pt(b, rad); return `M${x1.toFixed(1)},${y1.toFixed(1)} A${rad},${rad} 0 0 1 ${x2.toFixed(1)},${y2.toFixed(1)}`; };
  const bands = [[0, rag.moderate, "var(--high)"], [rag.moderate, rag.strong, "var(--med)"], [rag.strong, 100, "var(--low)"]] as const;
  const v = pv.v ?? ({ strong: 85, moderate: 55, "needs work": 25 } as const)[pv.band ?? "needs work"];
  return (
    <svg viewBox={`0 0 ${W} ${H}`} className="w-full" style={{ maxWidth: size }} role="img" aria-label={`Posture ${pv.v ?? pv.band ?? "not measured"}${pv.v !== null ? " out of 100" : ""}`}>
      {bands.map(([a, b, c]) => <path key={a} d={arc(a, b)} fill="none" stroke={`color-mix(in srgb, ${c} 28%, transparent)`} strokeWidth={14} />)}
      <path d={arc(0, Math.max(v, 0.5))} fill="none" stroke="var(--brand)" strokeWidth={14} strokeLinecap="butt" />
      {target != null && (() => { const [x1, y1] = pt(target, r - 12), [x2, y2] = pt(target, r + 12); return <line x1={x1} y1={y1} x2={x2} y2={y2} stroke="var(--ink)" strokeWidth={2} />; })()}
      <text x={cx0} y={cy0 - 6} textAnchor="middle" fontSize={size * 0.2} fontWeight={600} fill="var(--ink)" className="num">{pv.v ?? ""}</text>
      <text x={cx0} y={cy0 + 6} textAnchor="middle" fontSize={11} fill="var(--muted)">{pv.v !== null ? "of 100" : ""}</text>
    </svg>
  );
}

export function Donut({ bands, centre, sub }: { bands: { band: string; share: number | null }[]; centre: string; sub: string }) {
  const R = 54, C = 2 * Math.PI * R, tot = bands.reduce((s, b) => s + (b.share ?? 0), 0) || 1;
  let off = 0;
  return (
    <div className="flex flex-wrap items-center gap-6">
      <svg viewBox="0 0 140 140" className="size-36 shrink-0 -rotate-90" role="img" aria-label={`Risks remaining by level: ${bands.map((b) => `${b.band} ${b.share ?? 0} percent`).join(", ")}`}>
        <circle cx={70} cy={70} r={R} fill="none" stroke="var(--line)" strokeWidth={16} />
        {bands.filter((b) => (b.share ?? 0) > 0).map((b) => {
          const len = ((b.share ?? 0) / tot) * C, el = <circle key={b.band} cx={70} cy={70} r={R} fill="none" stroke={bandColor[b.band as keyof typeof bandColor]} strokeWidth={16} strokeDasharray={`${Math.max(len - 2, 0)} ${C}`} strokeDashoffset={-off} />;
          off += len;
          return el;
        })}
      </svg>
      <div className="min-w-0">
        <div className="text-3xl font-semibold num">{centre}</div><div className="text-xs text-muted">{sub}</div>
        <ul className="mt-3 space-y-1 text-sm">{bands.map((b) => <li key={b.band} className="flex items-center gap-2"><span className="size-2.5 rounded-sm" style={{ background: bandColor[b.band as keyof typeof bandColor] }} aria-hidden /><span className="capitalize text-muted w-16">{b.band}</span><span className="font-semibold num">{b.share ?? 0}%</span></li>)}</ul>
      </div>
    </div>
  );
}

/** The latest figure, how it moved, and a small line with no axes: for a card, not for reading exact values. */
export function SparkCard({ points, target, unit = "" }: { points: { ts: number; posture: number | null }[]; target: number | null; unit?: string }) {
  const pts = points.filter((p) => p.posture !== null) as { ts: number; posture: number }[];
  const last = pts[pts.length - 1]?.posture, first = pts[0]?.posture;
  const W = 260, H = 56;
  const t0 = pts[0]?.ts ?? 0, span = Math.max((pts[pts.length - 1]?.ts ?? 1) - t0, 1);
  const lo = Math.min(...pts.map((p) => p.posture), target ?? 100), hi = Math.max(...pts.map((p) => p.posture), target ?? 0), rng = Math.max(hi - lo, 10);
  const x = (t: number) => 4 + ((t - t0) / span) * (W - 8), y = (v: number) => H - 6 - ((v - lo) / rng) * (H - 12);
  const d = pts.map((p, i) => `${i ? "L" : "M"}${x(p.ts).toFixed(1)},${y(p.posture).toFixed(1)}`).join(" ");
  const diff = last != null && first != null ? last - first : 0;
  return (
    <div className="flex flex-wrap items-end gap-x-8 gap-y-3">
      <div><div className="text-4xl font-semibold num">{last ?? "–"}{unit}</div><div className="text-xs text-muted mt-0.5">{diff === 0 ? "No change over the period" : `${diff > 0 ? "Up" : "Down"} ${Math.abs(diff)} over ${pts.length} readings`}{target != null && last != null ? `. Target ${target}` : ""}</div></div>
      {pts.length > 1 && (
        <svg viewBox={`0 0 ${W} ${H}`} className="w-52 h-14" role="img" aria-label={`Trend from ${first} to ${last}`}>
          {target != null && <line x1={0} x2={W} y1={y(target)} y2={y(target)} stroke="var(--muted)" strokeWidth={1} strokeDasharray="4 3" />}
          <path d={d} fill="none" stroke="var(--brand)" strokeWidth={2} strokeLinejoin="round" strokeLinecap="round" />
          <circle cx={x(pts[pts.length - 1].ts)} cy={y(pts[pts.length - 1].posture)} r={3.5} fill="var(--brand)" stroke="var(--surface)" strokeWidth={2} />
        </svg>
      )}
    </div>
  );
}

/** A list of measures in any of five layouts. Bars and bullets are for comparing, cards and the heat grid are for glancing, the table is for exactness. */
export function Items({ items, view, rag, target, baseLabel, wide = false }: { items: Item[]; view: ItemView; rag: Rag; target?: number | null; baseLabel?: string | null; wide?: boolean }) {
  const hasBase = items.some((i) => i.base);
  if (view === "table") {
    return <DataTable2 head={["Measure", "Now", "Status", ...(hasBase ? [baseLabel ?? "Before"] : [])]} rows={items.map((i) => [i.label, valueText(i.pv), i.pv?.band ? TIER_LABEL[i.pv.band] : "Not measured", ...(hasBase ? [valueText(i.base)] : [])])} />;
  }
  if (view === "tiles" || view === "heat") {
    return (
      <ul className={cx("grid gap-2.5", wide ? "grid-cols-2 @xl:grid-cols-3 @3xl:grid-cols-4" : "grid-cols-1 @md:grid-cols-2 @3xl:grid-cols-3")}>
        {items.map((i) => {
          const t = tier(i.pv);
          const heat = view === "heat" && t;
          return (
            <li key={i.label} className="rounded-lg border border-line p-3 min-w-0" style={heat ? { background: `color-mix(in srgb, ${TIER_VAR[t]} 12%, var(--surface))`, borderLeft: `4px solid ${TIER_VAR[t]}` } : undefined}>
              <div className="text-xs text-muted leading-snug">{i.label}</div>
              <div className="mt-1 flex items-baseline gap-2 flex-wrap"><span className="text-2xl font-semibold num">{i.pv?.v != null ? `${i.pv.v}%` : t ? TIER_LABEL[t] : "–"}</span>{i.pv?.v != null && t && <span className="text-xs text-muted">{TIER_LABEL[t]}</span>}</div>
              <div className="mt-1 min-h-4"><DeltaChip now={i.pv} was={i.base} lower={i.lower} label={baseLabel} /></div>
            </li>
          );
        })}
      </ul>
    );
  }
  return (
    <div className="divide-y divide-line/60">
      {items.map((i) => view === "bullets" && i.pv?.v != null ? (
        <div key={i.label} className="grid grid-cols-[minmax(0,1fr)_auto] @md:grid-cols-[minmax(0,12rem)_minmax(0,1fr)_auto] items-center gap-x-4 gap-y-1.5 py-2.5">
          <div className="min-w-0"><div className="text-sm font-medium">{i.label}</div>{i.hint && <div className="text-xs text-muted">{i.hint}</div>}</div>
          <div className="flex items-center justify-end gap-3 @md:order-3 min-w-[6.5rem]"><span className="text-sm font-semibold num">{i.pv.v}%</span><DeltaChip now={i.pv} was={i.base} lower={i.lower} label={baseLabel} /></div>
          <div className="col-span-2 @md:col-span-1 @md:order-2"><Bullet pv={i.pv} rag={rag} lower={i.lower} target={i.lower ? null : target} base={i.base} baseLabel={baseLabel} label={i.label} /></div>
        </div>
      ) : <Meter key={i.label} label={i.label} hint={i.hint} pv={i.pv} base={i.base} lower={i.lower} baseLabel={baseLabel} />)}
      {view === "bullets" && <p className="pt-3 text-xs text-muted flex flex-wrap items-center gap-x-4 gap-y-1"><span>Behind each bar: red needs work, amber moderate, green strong.</span>{target != null && <span className="inline-flex items-center gap-1.5"><span className="w-0.5 h-3 bg-brand" aria-hidden />Target {target}</span>}</p>}
    </div>
  );
}

export function Chip({ children, tone }: { children: ReactNode; tone: "low" | "med" | "high" | "neutral" }) {
  const c = { low: "text-low border-low/30 bg-low/10", med: "text-med border-med/30 bg-med/10", high: "text-high border-high/30 bg-high/10", neutral: "text-muted border-line bg-surface2" }[tone];
  return <span className={cx("inline-flex items-center h-6 px-2 rounded-md border text-xs font-medium whitespace-nowrap", c)}>{children}</span>;
}

