import { ArrowDownRight, ArrowUpRight, CheckCircle2, CircleAlert, CircleDot, Minus } from "lucide-react";
import { useId, useState, type KeyboardEvent, type PointerEvent, type ReactNode } from "react";
import { change, TIER_LABEL, type PV, type Tier } from "../lib/briefing";
import { dateOnly } from "../lib/format";
import { bandColor } from "../lib/format";
import { cx } from "./ui";

/* Charts for the briefing pages. One accent for "this organisation", muted ink for what it is compared with, and status colour only where
   something is actually good or bad. Every mark has a text equivalent: a value beside it, a label, or a table. */

const TIER_TONE: Record<Tier, { cls: string; icon: ReactNode }> = {
  strong: { cls: "text-low border-low/30 bg-low/10", icon: <CheckCircle2 size={13} aria-hidden /> },
  moderate: { cls: "text-med border-med/30 bg-med/10", icon: <CircleDot size={13} aria-hidden /> },
  "needs work": { cls: "text-high border-high/30 bg-high/10", icon: <CircleAlert size={13} aria-hidden /> },
};

export function TierChip({ tier, className }: { tier: Tier | null; className?: string }) {
  if (!tier) return <span className="text-sm text-muted">Not measured yet</span>;
  const t = TIER_TONE[tier];
  return <span className={cx("inline-flex items-center gap-1.5 h-6 px-2 rounded-md border text-xs font-medium whitespace-nowrap", t.cls, className)}>{t.icon}{TIER_LABEL[tier]}</span>;
}

/** Says how a figure moved in words and an arrow, never by colour alone. */
export function DeltaChip({ now, was, lower, label }: { now?: PV; was?: PV; lower?: boolean; label?: string | null }) {
  const c = change(now, was, lower);
  if (c.verdict === "unknown") return null;
  const tone = c.verdict === "better" ? "text-low" : c.verdict === "worse" ? "text-high" : "text-muted";
  const icon = c.verdict === "same" ? <Minus size={12} aria-hidden /> : (c.pts ?? (c.verdict === "better" ? 1 : -1)) > 0 ? <ArrowUpRight size={12} aria-hidden /> : <ArrowDownRight size={12} aria-hidden />;
  const text = c.pts !== null ? (c.pts === 0 ? "No change" : `${c.pts > 0 ? "+" : "−"}${Math.abs(c.pts)} pts`) : c.moved ? `Was ${c.moved[0]}` : "No change";
  return <span className={cx("inline-flex items-center gap-1 text-xs font-medium num whitespace-nowrap", tone)} title={label ? `Compared with ${label}` : undefined}>{icon}{text}<span className="sr-only">{c.verdict === "better" ? ", better" : c.verdict === "worse" ? ", worse" : ""}</span></span>;
}

export const valueText = (pv: PV | undefined) => (!pv ? "–" : pv.v !== null ? `${pv.v}%` : pv.band ? TIER_LABEL[pv.band] : "–");

/** One measure as a label, a bar from 0 to 100 and the figure. A tick marks where the comparison point was. */
export function Meter({ label, hint, pv, base, lower, baseLabel }: { label: string; hint?: string; pv?: PV; base?: PV; lower?: boolean; baseLabel?: string | null }) {
  if (!pv) return null;
  const has = pv.v !== null;
  return (
    <div className="grid grid-cols-[minmax(0,1fr)_auto] @md:grid-cols-[minmax(0,12rem)_minmax(0,1fr)_auto] items-center gap-x-4 gap-y-1.5 py-2.5">
      <div className="min-w-0"><div className="text-sm font-medium">{label}</div>{hint && <div className="text-xs text-muted">{hint}</div>}</div>
      <div className="text-right @md:order-3 flex items-center justify-end gap-3 min-w-[6.5rem]">
        {has ? <span className="text-sm font-semibold num">{pv.v}%</span> : <TierChip tier={pv.band} />}
        <DeltaChip now={pv} was={base} lower={lower} label={baseLabel} />
      </div>
      {has ? (
        <div className="col-span-2 @md:col-span-1 @md:order-2 relative h-2 rounded-full bg-surface2" role="img" aria-label={`${label}: ${pv.v} percent${base?.v != null ? `, was ${base.v} percent` : ""}`}>
          <div className="absolute inset-y-0 left-0 rounded-full bg-brand" style={{ width: `${pv.v}%` }} />
          {base?.v != null && <span className="absolute -top-1 -bottom-1 w-0.5 rounded bg-ink/70" style={{ left: `calc(${base.v}% - 1px)` }} title={`${baseLabel ?? "Before"}: ${base.v}%`} />}
        </div>
      ) : <div className="hidden @md:block @md:order-2" />}
    </div>
  );
}

/* ------------------------------------------------------------------ trend */
export function TrendChart({ points, target, baseTs, baseLabel, area }: { points: { ts: number; posture: number | null }[]; target: number | null; baseTs?: number; baseLabel?: string | null; area?: boolean }) {
  const [hover, setHover] = useState<number | null>(null);
  const id = useId();
  const pts = points.filter((p) => p.posture !== null) as { ts: number; posture: number }[];
  const W = 640, H = 240, L = 38, R = 20, T = 14, B = 28;
  const t0 = pts[0].ts, t1 = pts[pts.length - 1].ts, span = Math.max(t1 - t0, 1);
  const x = (ts: number) => L + ((ts - t0) / span) * (W - L - R);
  const y = (v: number) => T + (1 - v / 100) * (H - T - B);
  const path = pts.map((p, i) => `${i ? "L" : "M"}${x(p.ts).toFixed(1)},${y(p.posture).toFixed(1)}`).join(" ");
  const near = (clientX: number, el: SVGSVGElement) => {
    const r = el.getBoundingClientRect(), px = ((clientX - r.left) / r.width) * W;
    return pts.reduce((best, p, i) => (Math.abs(x(p.ts) - px) < Math.abs(x(pts[best].ts) - px) ? i : best), 0);
  };
  const onKey = (e: KeyboardEvent) => {
    if (e.key === "ArrowLeft") { e.preventDefault(); setHover((h) => Math.max(0, (h ?? pts.length) - 1)); }
    if (e.key === "ArrowRight") { e.preventDefault(); setHover((h) => Math.min(pts.length - 1, (h ?? -1) + 1)); }
    if (e.key === "Escape") setHover(null);
  };
  const h = hover !== null ? pts[hover] : null;
  const showBase = baseTs !== undefined && baseTs >= t0 && baseTs <= t1;
  return (
    <div className="relative">
      <svg viewBox={`0 0 ${W} ${H}`} className="w-full h-auto touch-none" role="img" tabIndex={0} aria-labelledby={`${id}-t`} onKeyDown={onKey} onBlur={() => setHover(null)}
        onPointerMove={(e: PointerEvent<SVGSVGElement>) => setHover(near(e.clientX, e.currentTarget))} onPointerLeave={() => setHover(null)}>
        <title id={`${id}-t`}>{`Posture from ${dateOnly(t0)} to ${dateOnly(t1)}, from ${pts[0].posture} to ${pts[pts.length - 1].posture} out of 100. Use the left and right arrow keys to read each point.`}</title>
        {[0, 25, 50, 75, 100].map((g) => (
          <g key={g}><line x1={L} x2={W - R} y1={y(g)} y2={y(g)} stroke="var(--line)" strokeWidth={1} opacity={g === 0 ? 1 : 0.6} /><text x={L - 8} y={y(g) + 4} textAnchor="end" fontSize={11} fill="var(--muted)" className="num">{g}</text></g>
        ))}
        {target !== null && (
          <g><line x1={L} x2={W - R} y1={y(target)} y2={y(target)} stroke="var(--muted)" strokeWidth={1.5} strokeDasharray="5 4" />
            <text x={W - R} y={y(target) - 6} textAnchor="end" fontSize={11} fontWeight={600} fill="var(--muted)">{`Target ${target}`}</text></g>
        )}
        {showBase && baseTs !== undefined && (
          <g><line x1={x(baseTs)} x2={x(baseTs)} y1={T} y2={H - B} stroke="var(--ink)" strokeWidth={1} strokeDasharray="2 3" opacity={0.6} />
            <text x={x(baseTs) + 5} y={T + 10} fontSize={11} fill="var(--muted)">{baseLabel ?? "Before"}</text></g>
        )}
        {area && <path d={`${path} L${x(t1).toFixed(1)},${y(0)} L${x(t0).toFixed(1)},${y(0)} Z`} fill="var(--brand)" fillOpacity={0.12} />}
        <path d={path} fill="none" stroke="var(--brand)" strokeWidth={2} strokeLinejoin="round" strokeLinecap="round" />
        {pts.length <= 14 && pts.slice(0, -1).map((p) => <circle key={p.ts} cx={x(p.ts)} cy={y(p.posture)} r={3} fill="var(--brand)" stroke="var(--surface)" strokeWidth={2} />)}
        <circle cx={x(t1)} cy={y(pts[pts.length - 1].posture)} r={5} fill="var(--brand)" stroke="var(--surface)" strokeWidth={2} />
        <text x={L} y={H - 8} fontSize={11} fill="var(--muted)">{dateOnly(t0)}</text>
        <text x={W - R} y={H - 8} textAnchor="end" fontSize={11} fill="var(--muted)">{dateOnly(t1)}</text>
        {h && <g><line x1={x(h.ts)} x2={x(h.ts)} y1={T} y2={H - B} stroke="var(--ink)" strokeWidth={1} opacity={0.5} /><circle cx={x(h.ts)} cy={y(h.posture)} r={6} fill="var(--brand)" stroke="var(--surface)" strokeWidth={2} /></g>}
      </svg>
      {h && (
        <div className="absolute pointer-events-none z-10 rounded-lg border border-line bg-surface px-2.5 py-1.5 text-xs shadow-sm -translate-x-1/2 -translate-y-full whitespace-nowrap"
          style={{ left: `${Math.min(88, Math.max(12, (x(h.ts) / W) * 100))}%`, top: `${(y(h.posture) / H) * 100 - 3}%` }} role="status">
          <div className="text-muted">{dateOnly(h.ts)}</div><div className="font-semibold num">{h.posture} of 100</div>
        </div>
      )}
    </div>
  );
}

/* ------------------------------------------------------------------ radar */
export function Radar({ items, base, baseLabel }: { items: { name: string; v: number | null }[]; base?: { name: string; v: number | null }[]; baseLabel?: string | null }) {
  const n = items.length, cx0 = 190, cy0 = 160, R = 105;
  const ang = (i: number) => -Math.PI / 2 + (i / n) * 2 * Math.PI;
  const pt = (i: number, v: number) => [cx0 + Math.cos(ang(i)) * R * (v / 100), cy0 + Math.sin(ang(i)) * R * (v / 100)] as const;
  const poly = (vals: (number | null)[]) => vals.map((v, i) => pt(i, v ?? 0).join(",")).join(" ");
  const bv = base ? items.map((it) => base.find((b) => b.name === it.name)?.v ?? null) : null;
  return (
    <svg viewBox="0 0 380 330" className="w-full max-w-md h-auto mx-auto" role="img" aria-label={`Strength by area: ${items.map((i) => `${i.name} ${i.v ?? "n/a"}`).join(", ")}`}>
      {[25, 50, 75, 100].map((g) => <polygon key={g} points={items.map((_, i) => pt(i, g).join(",")).join(" ")} fill="none" stroke="var(--line)" strokeWidth={1} />)}
      {items.map((it, i) => {
        const [lx, ly] = pt(i, 100), [tx, ty] = pt(i, 118), side = Math.cos(ang(i));
        const name = it.name.length > 20 ? `${it.name.slice(0, 19)}…` : it.name;
        return <g key={it.name}><line x1={cx0} y1={cy0} x2={lx} y2={ly} stroke="var(--line)" strokeWidth={1} />
          <text x={tx} y={ty + 4} fontSize={11} fill="var(--muted)" textAnchor={Math.abs(side) < 0.2 ? "middle" : side > 0 ? "start" : "end"}>{name}</text></g>;
      })}
      {bv && <polygon points={poly(bv)} fill="none" stroke="var(--muted)" strokeWidth={1.5} strokeDasharray="4 3" />}
      <polygon points={poly(items.map((i) => i.v))} fill="var(--brand)" fillOpacity={0.14} stroke="var(--brand)" strokeWidth={2} strokeLinejoin="round" />
      {items.map((it, i) => it.v !== null && <circle key={it.name} cx={pt(i, it.v)[0]} cy={pt(i, it.v)[1]} r={3.5} fill="var(--brand)" stroke="var(--surface)" strokeWidth={2}><title>{`${it.name}: ${it.v}`}</title></circle>)}
      {bv && <g fontSize={11} fill="var(--muted)"><line x1={14} x2={34} y1={16} y2={16} stroke="var(--muted)" strokeWidth={1.5} strokeDasharray="4 3" /><text x={40} y={20}>{baseLabel ?? "Before"}</text>
        <line x1={14} x2={34} y1={34} y2={34} stroke="var(--brand)" strokeWidth={2} /><text x={40} y={38}>Now</text></g>}
    </svg>
  );
}

/* ------------------------------------------------------------------ risk */
const cellBand = (score: number) => (score >= 16 ? "critical" : score >= 10 ? "high" : score >= 5 ? "medium" : "low") as keyof typeof bandColor;
const SHADE = [8, 20, 34, 52];

export function RiskGrid({ cells }: { cells: { l: number; i: number; n?: number; level: number }[] }) {
  const at = (l: number, i: number) => cells.find((c) => c.l === l && c.i === i);
  return (
    <div className="inline-block max-w-full">
      <div className="grid grid-cols-[1.5rem_repeat(5,minmax(2.25rem,3.25rem))] gap-1.5 items-center" role="img" aria-label={`Risks by likelihood and impact. ${cells.length} cells hold risks.`}>
        {[5, 4, 3, 2, 1].flatMap((i) => [
          <div key={`i${i}`} className="text-right text-xs text-muted num">{i}</div>,
          ...[1, 2, 3, 4, 5].map((l) => {
            const c = at(l, i), lvl = c?.level ?? 0;
            return <div key={`${l}${i}`} className="aspect-square rounded-md grid place-items-center text-sm font-semibold num" title={c ? (c.n !== undefined ? `${c.n} risk${c.n === 1 ? "" : "s"}` : "Some risks here") : "None"}
              style={{ background: `color-mix(in srgb, ${bandColor[cellBand(l * i)]} ${SHADE[lvl]}%, transparent)`, color: "var(--ink)" }}>{c?.n ?? ""}</div>;
          }),
        ])}
        <div />{[1, 2, 3, 4, 5].map((l) => <div key={l} className="text-center text-xs text-muted num">{l}</div>)}
      </div>
      <div className="mt-1.5 flex flex-wrap justify-between gap-x-4 text-xs text-muted pl-6"><span>Impact is up, likelihood is across</span><span>Darker means more risks</span></div>
    </div>
  );
}

export function BandStack({ bands }: { bands: { band: "critical" | "high" | "medium" | "low"; n?: number; share: number | null }[] }) {
  const total = bands.reduce((s, b) => s + (b.share ?? 0), 0) || 1;
  return (
    <div>
      <div className="flex h-3 gap-0.5 rounded-full overflow-hidden" role="img" aria-label={`Risks by level: ${bands.map((b) => `${b.band} ${b.share ?? 0} percent`).join(", ")}`}>
        {bands.filter((b) => (b.share ?? 0) > 0).map((b) => <span key={b.band} style={{ width: `${((b.share ?? 0) / total) * 100}%`, background: bandColor[b.band] }} title={`${b.band}: ${b.share}%`} />)}
      </div>
      <ul className="mt-3 grid grid-cols-2 @md:grid-cols-4 gap-x-4 gap-y-2 text-sm">
        {bands.map((b) => <li key={b.band} className="flex items-center gap-2"><span className="size-2.5 rounded-sm shrink-0" style={{ background: bandColor[b.band] }} aria-hidden /><span className="capitalize text-muted">{b.band}</span><span className="font-semibold num ml-auto">{b.n ?? `${b.share ?? 0}%`}</span></li>)}
      </ul>
    </div>
  );
}

/** A plain table of the same numbers, for people who prefer one, screen readers and print. */
export function DataTable2({ head, rows }: { head: string[]; rows: (string | number)[][] }) {
  return (
    <div className="overflow-x-auto"><table className="w-full text-sm"><thead><tr className="text-left text-xs text-muted border-b border-line">{head.map((h) => <th key={h} scope="col" className="py-2 pr-4 font-medium">{h}</th>)}</tr></thead>
      <tbody>{rows.map((r) => <tr key={String(r[0])} className="border-b border-line/60 last:border-0">{r.map((c, i) => <td key={`${r[0]}-${head[i]}`} className={cx("py-2 pr-4", i > 0 && "num")}>{c}</td>)}</tr>)}</tbody></table></div>
  );
}
