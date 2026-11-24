import { type KeyboardEvent, type ReactNode, useId, useState } from "react";
import type { Sections, Tier } from "../lib/briefing";
import { DataTable2 } from "./BriefingCharts";
import { Chip } from "./BriefingVisuals";
import { cx } from "./ui";

/* Interactive charts. Everything that can be clicked can be reached with the keyboard, says what it is to a screen reader, and has a plain list beside it, so
   the picture is a convenience and never the only way to read a number. Hovering or focusing shows the figure; clicking filters. */

export interface Slice { key: string; label: string; value: number; color: string; members?: string[]; text?: string }

const arc = (cx0: number, cy0: number, r: number, a0: number, a1: number) => [cx0 + r * Math.cos(a0), cy0 + r * Math.sin(a0), cx0 + r * Math.cos(a1), cy0 + r * Math.sin(a1)];

/** A pie or donut. Slices lift when chosen, the others fade, and the legend does the same job as the slices. */
export function PieChart({ slices, donut = false, centre, sub, selected, onSelect, size = 220, unit = "", label }: {
  slices: Slice[]; donut?: boolean; centre?: string; sub?: string; selected: string | null; onSelect: (k: string | null) => void; size?: number; unit?: string; label: string;
}) {
  const [hover, setHover] = useState<string | null>(null);
  const id = useId();
  const total = slices.reduce((s, x) => s + x.value, 0);
  const R = size / 2 - 14, r0 = donut ? R * 0.58 : 0, c = size / 2;
  let a = -Math.PI / 2;
  const parts = slices.filter((s) => s.value > 0).map((s) => {
    const sweep = (s.value / (total || 1)) * Math.PI * 2, a0 = a, a1 = a + sweep; a = a1;
    const mid = (a0 + a1) / 2, [x0, y0, x1, y1] = arc(c, c, R, a0, a1), [x2, y2, x3, y3] = arc(c, c, r0, a1, a0), large = sweep > Math.PI ? 1 : 0;
    const d = sweep >= Math.PI * 2 - 1e-6 ? `M${c},${c - R} A${R},${R} 0 1 1 ${c},${c + R} A${R},${R} 0 1 1 ${c},${c - R} Z${donut ? ` M${c},${c - r0} A${r0},${r0} 0 1 0 ${c},${c + r0} A${r0},${r0} 0 1 0 ${c},${c - r0} Z` : ""}`
      : donut ? `M${x0},${y0} A${R},${R} 0 ${large} 1 ${x1},${y1} L${x2},${y2} A${r0},${r0} 0 ${large} 0 ${x3},${y3} Z` : `M${c},${c} L${x0},${y0} A${R},${R} 0 ${large} 1 ${x1},${y1} Z`;
    return { ...s, d, mid, pct: Math.round((s.value / (total || 1)) * 100) };
  });
  const shown = parts.find((p) => p.key === (hover ?? selected));
  const toggle = (k: string) => onSelect(selected === k ? null : k);
  const onKey = (e: KeyboardEvent, k: string) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); toggle(k); } };
  if (!total) return <p className="text-sm text-muted">Nothing to show.</p>;
  return (
    <div className="flex flex-wrap items-center gap-x-8 gap-y-4">
      <div className="relative shrink-0" style={{ width: size, height: size }}>
        {/* biome-ignore lint/a11y/useSemanticElements: an SVG cannot be a fieldset; the group role keeps the slices reachable and named */}
        <svg viewBox={`0 0 ${size} ${size}`} width={size} height={size} role="group" aria-label={label}>
          {parts.map((p) => {
            const on = selected === p.key, dim = (selected && !on) || (hover && hover !== p.key && !selected);
            const dx = on ? Math.cos(p.mid) * 7 : 0, dy = on ? Math.sin(p.mid) * 7 : 0;
            return (
              // biome-ignore lint/a11y/useSemanticElements: an SVG slice cannot be a <button>; it has the role, a label, focus and the keys instead
              <path key={p.key} d={p.d} fill={p.color} fillRule="evenodd" stroke="var(--surface)" strokeWidth={2} role="button" tabIndex={0} aria-pressed={on} aria-label={`${p.label}: ${p.value}${unit} (${p.pct} percent)`}
                opacity={dim ? 0.4 : 1} transform={`translate(${dx} ${dy})`} className="cursor-pointer outline-none focus-visible:stroke-[var(--ink)] transition-[opacity,transform] duration-150"
                onClick={() => toggle(p.key)} onKeyDown={(e) => onKey(e, p.key)} onMouseEnter={() => setHover(p.key)} onMouseLeave={() => setHover(null)} onFocus={() => setHover(p.key)} onBlur={() => setHover(null)} />
            );
          })}
          {donut && <g pointerEvents="none"><text x={c} y={c - 2} textAnchor="middle" fontSize={size * 0.15} fontWeight={600} fill="var(--ink)" className="num">{shown ? `${shown.value}${unit}` : centre}</text>
            <text x={c} y={c + 16} textAnchor="middle" fontSize={11} fill="var(--muted)">{shown ? shown.label : sub}</text></g>}
        </svg>
        {!donut && shown && <div className="absolute left-1/2 -translate-x-1/2 top-full mt-1 z-10 pointer-events-none rounded-lg border border-line bg-surface px-2.5 py-1.5 text-xs shadow-sm whitespace-nowrap" role="status"><span className="font-semibold">{shown.label}</span> <span className="num">{shown.value}{unit}</span> <span className="text-muted">({shown.pct}%)</span></div>}
      </div>
      <ul className="space-y-1.5 min-w-0" aria-labelledby={`${id}-l`}>
        <li id={`${id}-l`} className="sr-only">{label}</li>
        {parts.map((p) => (
          <li key={p.key}>
            <button type="button" aria-pressed={selected === p.key} onClick={() => toggle(p.key)} onMouseEnter={() => setHover(p.key)} onMouseLeave={() => setHover(null)}
              className={cx("w-full flex items-center gap-2.5 rounded-lg border px-2.5 py-1.5 text-sm text-left transition-colors", selected === p.key ? "border-ink/40 bg-surface2" : "border-transparent hover:bg-surface2")}>
              <span className="size-3 rounded-sm shrink-0" style={{ background: p.color }} aria-hidden /><span className="flex-1 min-w-0">{p.label}</span>
              <span className="font-semibold num">{p.value}{unit}</span>{unit !== "%" && <span className="text-xs text-muted num w-10 text-right">{p.pct}%</span>}
            </button>
          </li>
        ))}
        {selected && <li><button type="button" className="text-xs text-brand hover:underline px-2.5" onClick={() => onSelect(null)}>Show everything</button></li>}
      </ul>
    </div>
  );
}

/* ----------------------------------------------------------------- status mix */
const TIER_COLOR: Record<Tier, string> = { strong: "var(--low)", moderate: "var(--med)", "needs work": "var(--high)" };
const TIER_ORDER: Tier[] = ["strong", "moderate", "needs work"];

/** How many measures fall in each band, as a pie. Choosing a slice lists which measures they are. */
export function StatusMix({ items, noun = "measures", donut }: { items: { label: string; band: Tier | null }[]; noun?: string; donut?: boolean }) {
  const [sel, setSel] = useState<string | null>(null);
  const slices: Slice[] = TIER_ORDER.map((t) => ({ key: t, label: t === "needs work" ? "Needs work" : t[0].toUpperCase() + t.slice(1), color: TIER_COLOR[t], value: items.filter((i) => i.band === t).length, members: items.filter((i) => i.band === t).map((i) => i.label) }));
  const open = slices.find((s) => s.key === sel);
  return (
    <div className="space-y-4">
      <PieChart slices={slices} donut={donut} selected={sel} onSelect={setSel} label={`How many ${noun} are strong, moderate or need work`} centre={`${items.length}`} sub={noun} />
      <div aria-live="polite" className="min-h-6">{open ? <p className="text-sm"><span className="font-medium">{open.label}: </span><span className="text-muted">{open.members?.length ? open.members.join(", ") : "none"}</span></p> : <p className="text-xs text-muted">Click a slice to see which {noun} it covers.</p>}</div>
    </div>
  );
}

/** A generic list of named things under each slice, for the legal and risk pies. */
export function MembersPie({ slices, donut, unit, label, centre, sub, note }: { slices: Slice[]; donut?: boolean; unit?: string; label: string; centre?: string; sub?: string; note?: ReactNode }) {
  const [sel, setSel] = useState<string | null>(null);
  const open = slices.find((s) => s.key === sel);
  return (
    <div className="space-y-4">
      <PieChart slices={slices} donut={donut} selected={sel} onSelect={setSel} unit={unit} label={label} centre={centre} sub={sub} />
      <div aria-live="polite" className="min-h-6">{open?.members ? <p className="text-sm"><span className="font-medium">{open.label}: </span><span className="text-muted">{open.members.length ? open.members.join(", ") : "none"}</span></p> : <p className="text-xs text-muted">{note ?? "Click a slice for the detail."}</p>}</div>
    </div>
  );
}

/* ------------------------------------------------------------- vulnerabilities */
type Level = "high" | "medium" | "low";
const LEVELS: Level[] = ["high", "medium", "low"];
const L_COLOR: Record<Level, string> = { high: "var(--crit)", medium: "var(--med)", low: "var(--accent)" };
const L_LABEL: Record<Level, string> = { high: "High", medium: "Medium", low: "Low" };
type V = NonNullable<Sections["vulnerabilities"]>;
type NodeRow = NonNullable<V["nodes"]>[number];

/** Known vulnerabilities at three levels, and across the systems they sit on. Pick a level to see which systems carry it; pick a system to see its mix. */
export function VulnChart({ v, view }: { v: V; view: string }) {
  const [lvl, setLvl] = useState<Level | null>(null);
  const [node, setNode] = useState<string | null>(null);
  if (!v.inventory) return <p className="text-sm text-muted rounded-lg border border-dashed border-line p-4">No software has been recorded yet, so there is nothing to report. That is different from having no vulnerabilities.</p>;
  const unit = v.unit === "percent" ? "%" : "";
  if (!v.levels || !v.nodes) {
    return <div className="flex items-center gap-3 text-sm"><Chip tone={v.band === "needs work" ? "high" : v.band === "moderate" ? "med" : "low"}>{v.band === "needs work" ? "Needs work" : v.band === "moderate" ? "Moderate" : "Strong"}</Chip><span className="text-muted">{v.total.n === 0 || v.band === "strong" ? "No open known vulnerabilities." : "Counts are not shown on this page."}</span></div>;
  }
  if (v.total.n === 0 && v.levels.every((l) => l.v === 0)) return <p className="text-sm rounded-lg bg-low/5 border border-low/30 px-4 py-3">No open known vulnerabilities in the software recorded.</p>;
  const nodes = v.nodes;
  const value = (n: NodeRow, l: Level) => n[l];
  const rows = [...nodes].sort((a, b) => (lvl ? b[lvl] - a[lvl] : b.high - a.high || b.medium - a.medium || b.low - a.low)).filter((n) => !lvl || n[lvl] > 0);
  const max = Math.max(1, ...nodes.map((n) => (lvl ? n[lvl] : n.high + n.medium + n.low)));
  const slices: Slice[] = LEVELS.map((l) => ({ key: l, label: L_LABEL[l], color: L_COLOR[l], value: v.levels?.find((x) => x.level === l)?.v ?? 0 }));
  const pick = (l: Level | null) => { setLvl(l); setNode(null); };
  const sel = node ? nodes.find((n) => n.name === node) : null;
  const top = (v.top ?? []).filter((t) => (!lvl || t.level === lvl) && (!node || t.node === node));
  const unitWord = v.unit === "percent" ? "of the findings" : "findings";
  const summary = lvl ? `${L_LABEL[lvl]}: ${slices.find((s) => s.key === lvl)?.value}${unit} ${unitWord} across ${rows.length} system${rows.length === 1 ? "" : "s"}.` : `${v.total.label} open ${v.unit === "percent" ? "findings" : "findings"} across ${nodes.length} system${nodes.length === 1 ? "" : "s"}.`;

  const Legend = (
    <fieldset className="flex flex-wrap gap-1.5 min-w-0 border-0 p-0 m-0"><legend className="sr-only">Filter by level</legend>
      {LEVELS.map((l) => <button type="button" key={l} aria-pressed={lvl === l} onClick={() => pick(lvl === l ? null : l)} className={cx("h-8 px-3 rounded-lg border text-xs font-medium inline-flex items-center gap-2", lvl === l ? "border-ink/40 bg-surface2" : "border-line hover:bg-surface2")}><span className="size-2.5 rounded-sm" style={{ background: L_COLOR[l] }} aria-hidden />{L_LABEL[l]}<span className="num text-muted">{slices.find((s) => s.key === l)?.value}{unit}</span></button>)}
      {(lvl || node) && <button type="button" className="text-xs text-brand hover:underline px-1" onClick={() => { setLvl(null); setNode(null); }}>Clear</button>}
    </fieldset>
  );

  const Bars = (
    <ul className="space-y-1.5" aria-label="Systems">
      {rows.map((n) => {
        const parts = (lvl ? [lvl] : LEVELS).filter((l) => value(n, l) > 0);
        return (
          <li key={n.name}>
            <button type="button" aria-pressed={node === n.name} onClick={() => setNode(node === n.name ? null : n.name)} className={cx("w-full grid grid-cols-[minmax(0,9rem)_minmax(0,1fr)_auto] items-center gap-3 rounded-lg px-2 py-1.5 text-left", node === n.name ? "bg-surface2" : "hover:bg-surface2/60")}>
              <span className="text-sm truncate" title={n.name}>{n.name}</span>
              <span className="flex h-4 gap-0.5 min-w-0" role="img" aria-label={`${n.name}: ${LEVELS.map((l) => `${n[l]}${unit} ${l}`).join(", ")}`}>
                {parts.map((l) => <span key={l} className="h-full rounded-[3px] first:rounded-l-md last:rounded-r-md" style={{ width: `${(value(n, l) / max) * 100}%`, background: L_COLOR[l], minWidth: 3 }} title={`${n.name}: ${value(n, l)}${unit} ${l}`} />)}
              </span>
              <span className="text-sm font-semibold num w-12 text-right">{parts.reduce((s, l) => s + value(n, l), 0)}{unit}</span>
            </button>
          </li>
        );
      })}
    </ul>
  );

  const body = view === "table" ? <DataTable2 head={["System", "High", "Medium", "Low"]} rows={nodes.map((n) => [n.name, `${n.high}${unit}`, `${n.medium}${unit}`, `${n.low}${unit}`])} />
    : view === "heat" ? (
      <div className="overflow-x-auto"><table className="w-full text-sm border-separate border-spacing-1"><thead><tr className="text-left text-xs text-muted"><th scope="col" className="font-medium px-2">System</th>{LEVELS.map((l) => <th key={l} scope="col" className="font-medium text-center">{L_LABEL[l]}</th>)}</tr></thead>
        <tbody>{nodes.map((n) => <tr key={n.name}><th scope="row" className="text-left font-normal px-2 py-1 max-w-[12rem] truncate" title={n.name}>{n.name}</th>
          {LEVELS.map((l) => { const x = n[l], k = x / Math.max(1, ...nodes.map((m) => m[l])); return (
            <td key={l}><button type="button" aria-label={`${n.name}, ${l}: ${x}${unit}`} aria-pressed={lvl === l && node === n.name} onClick={() => { setLvl(l); setNode(n.name); }} className={cx("w-full h-9 rounded-md num font-semibold text-sm border", lvl === l && node === n.name ? "border-ink" : "border-transparent")}
              style={{ background: x ? `color-mix(in srgb, ${L_COLOR[l]} ${14 + k * 46}%, var(--surface))` : "var(--surface2)", color: x ? "var(--ink)" : "var(--muted)" }}>{x || "–"}{x ? unit : ""}</button></td>); })}</tr>)}</tbody></table></div>
    ) : view === "bars" ? <div className="space-y-3">{Legend}{Bars}</div>
      : (
        <div className="grid @3xl:grid-cols-[auto_minmax(0,1fr)] gap-x-10 gap-y-5 items-start">
          <PieChart slices={slices} donut={view === "donut"} selected={lvl} onSelect={(k) => pick(k as Level | null)} unit={unit} label="Open known vulnerabilities by level" centre={v.unit === "percent" ? "100%" : `${v.total.label}`} sub="open findings" size={210} />
          <div className="min-w-0"><div className="text-xs text-muted mb-2">{lvl ? `Systems with ${L_LABEL[lvl].toLowerCase()} findings` : "Systems, most exposed first"}</div>{Bars}</div>
        </div>
      );
  return (
    <div className="space-y-4">
      {view !== "bars" && view !== "pie" && view !== "donut" ? Legend : null}
      {body}
      <div aria-live="polite" className="text-sm min-h-6"><span className="text-muted">{summary}</span></div>
      {(sel || (top.length > 0 && (lvl || node))) && (
        <div className="rounded-lg border border-line p-3 space-y-2">
          {sel && <div className="text-sm"><span className="font-medium">{sel.name}</span> <span className="text-muted">{LEVELS.map((l) => `${sel[l]}${unit} ${l}`).join(", ")}</span></div>}
          {top.length > 0 && <ul className="space-y-1 text-xs">{top.map((t) => <li key={`${t.id}-${t.node}`} className="flex flex-wrap gap-x-3 items-center"><span className="font-mono">{t.id}</span><Chip tone={t.level === "high" ? "high" : t.level === "medium" ? "med" : "neutral"}>{L_LABEL[t.level]}{t.score != null ? ` ${t.score}` : ""}</Chip><span className="text-muted">{t.product}{!node ? `, ${t.node}` : ""}</span></li>)}</ul>}
        </div>
      )}
    </div>
  );
}
