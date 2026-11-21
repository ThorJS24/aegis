// biome-ignore-all lint/suspicious/noArrayIndexKey: arrows, rows and lifelines are built in place from a fixed list and never reordered
import { type MutableRefObject, useEffect, useMemo, useReducer, useRef, useState } from "react";
import type { Pkt, Protocol, PTone } from "../lib/protocols";
import { deviceTop, IsoDevice } from "./IsoDevice";
import type { Playback } from "./ProtocolStage";

/**
 * The same conversation as a ladder: one vertical line per device, one arrow per packet, time running down. Arrows draw themselves in as
 * the lesson plays (the current one grows from its sender), earlier ones stay, later ones are faint so the whole shape is visible from the start.
 */
const TONE: Record<PTone, string> = { out: "var(--brand)", in: "var(--ink)", ctl: "var(--muted)", bad: "var(--crit)" };
const ROW = 50, HEAD = 106, STEP_H = 34, SLANT = 16, LEFT = 58, BREAK_H = 46;
/** Times are small numbers of milliseconds for most of a lesson, and seconds once a pause has passed. */
const fmtT = (s: number) => (s < 1 ? `${(s * 1000).toFixed(s * 1000 < 10 ? 2 : 1)} ms` : `${s.toFixed(s < 10 ? 2 : 1)} s`);
const later = (s: number) => (s < 60 ? `${s < 10 ? s.toFixed(1) : Math.round(s)} s later` : `${(s / 60).toFixed(s < 600 ? 1 : 0)} min later`);
const clamp = (x: number, a = 0, b = 1) => Math.min(b, Math.max(a, x));
const ease = (x: number) => 1 - (1 - x) ** 3;

interface Arrow { i: number; pkt: Pkt; x1: number; x2: number; y1: number; y2: number; cut: boolean; lane: number; first: boolean; mid: number }
interface Layout { ids: string[]; xs: number[]; width: number; height: number; arrows: Arrow[]; steps: { y: number; title: string; si: number }[]; breaks: { y: number; seconds: number; at: number }[] }

export function layoutSequence(proto: Protocol, flat: { p: Pkt; si: number }[], width: number): Layout {
  const used = new Set(flat.flatMap(({ p }) => [p.from, ...(Array.isArray(p.to) ? p.to : [p.to]), ...(typeof p.drop === "string" ? [p.drop] : [])]));
  const order = proto.lanes ?? proto.nodes.map((n) => n.id);
  const ids = order.filter((id) => used.has(id));
  const w = Math.max(width, LEFT + ids.length * 128 + 24);
  const xs = ids.map((_, k) => LEFT + ((w - LEFT - 16) / ids.length) * (k + 0.5));
  const at = (id: string) => xs[ids.indexOf(id)] ?? xs[0];
  const arrows: Arrow[] = [], steps: Layout["steps"] = [], breaks: Layout["breaks"] = [];
  let y = HEAD, lastStep = -1;
  for (const [i, { p, si }] of flat.entries()) {
    // a long pause between two packets (a cached lookup twenty seconds later, a keepalive) is drawn as a break, so time that passes looks like time that passes
    const gap = i > 0 ? p.t - flat[i - 1].p.t : 0;
    if (gap >= 1) { y += BREAK_H / 2; breaks.push({ y, seconds: gap, at: i }); y += BREAK_H / 2; }
    if (si !== lastStep) { lastStep = si; y += STEP_H / 2; steps.push({ y, title: proto.steps[si].title, si }); y += STEP_H / 2 + 6; }
    y += ROW / 2;
    for (const [k, to] of (Array.isArray(p.to) ? p.to : [p.to]).entries()) {
      const x1 = at(p.from), full = at(to);
      const dropX = p.drop === undefined ? full : typeof p.drop === "string" ? at(p.drop) : x1 + (full - x1) * Math.min(0.62, Math.max(0.35, p.drop));
      arrows.push({ i, pkt: p, x1, x2: dropX, y1: y, y2: y + SLANT, cut: p.drop !== undefined, lane: k, first: k === 0, mid: (x1 + dropX) / 2 });
    }
    y += ROW / 2;
  }
  return { ids, xs, width: w, height: y + 22, arrows, steps, breaks };
}

export interface SeqProps { onHeight?: (h: number) => void; proto: Protocol; flat: { p: Pkt; si: number }[]; mref: MutableRefObject<Playback>; sel: number | null; onSelect: (i: number) => void; still: boolean }

export function SequenceView({ proto, flat, mref, sel, onSelect, still, onHeight }: SeqProps) {
  const [, tick] = useReducer((x: number) => x + 1, 0);
  const box = useRef<HTMLDivElement>(null);
  const [cw, setCw] = useState(640);
  const reportHeight = useRef(onHeight); reportHeight.current = onHeight;
  const lay = useMemo(() => layoutSequence(proto, flat, cw), [proto, flat, cw]);
  useEffect(() => { reportHeight.current?.(lay.height); }, [lay.height]);
  useEffect(() => {
    const el = box.current;
    if (!el || typeof ResizeObserver === "undefined") return;
    const ro = new ResizeObserver(() => setCw(Math.floor(el.clientWidth)));
    ro.observe(el);
    return () => ro.disconnect();
  }, []);
  const lastPos = useRef(-9), pending = useRef(true);

  // redraw while an arrow is growing, and keep the current arrow in view
  useEffect(() => {
    let raf = 0;
    const loop = () => {
      raf = requestAnimationFrame(loop);
      const s = mref.current;
      if (s.pos !== lastPos.current) {
        lastPos.current = s.pos; pending.current = true;
        const a = lay.arrows.find((x) => x.i === s.pos), el = box.current;
        if (a && el) el.scrollTo({ top: Math.max(0, a.y1 - el.clientHeight / 2), behavior: still ? "auto" : "smooth" });
        else if (s.pos < 0 && el) el.scrollTo({ top: 0 });
      }
      if (pending.current || (s.pos >= 0 && s.t < 1)) { pending.current = s.pos >= 0 && s.t < 1; tick(); }
    };
    raf = requestAnimationFrame(loop);
    return () => cancelAnimationFrame(raf);
  }, [lay, mref, still]);

  const { pos, t } = mref.current;
  const W = lay.width, H = lay.height;
  const cur = pos >= 0 ? flat[pos]?.p : undefined;
  const active = new Set<string>(cur ? [cur.from, ...(Array.isArray(cur.to) ? cur.to : [cur.to])] : []);
  // a bracket over the lines of every zone that has at least one device in this conversation
  const spans = (proto.zones ?? []).flatMap((z) => { const xs = z.nodes.flatMap((id) => (lay.ids.includes(id) ? [lay.xs[lay.ids.indexOf(id)]] : [])); return xs.length ? [{ label: z.label, x0: Math.max(4, Math.min(...xs) - 54), x1: Math.min(W - 4, Math.max(...xs) + 54), bad: z.tone === "bad" }] : []; });
  return (
    <section ref={box} className="relative h-full overflow-y-auto" style={{ overflowX: lay.width > cw + 1 ? "auto" : "hidden" }} tabIndex={0} aria-label="Sequence diagram: one arrow per packet, time runs downward">
      <svg viewBox={`0 0 ${W} ${HEAD}`} width={W} height={HEAD} className="block min-w-full sticky top-0 z-10 bg-surface" style={{ minWidth: W }} aria-hidden>
        <rect width={W} height={HEAD} fill="var(--surface)" />
        {spans.map((z) => (
          <g key={z.label}>
            <path d={`M${z.x0},20 V12 H${z.x1} V20`} fill="none" stroke={z.bad ? "var(--crit)" : "var(--line)"} strokeWidth="1.5" />
            <g transform={`translate(${(z.x0 + z.x1) / 2} 12)`}><rect x={-(z.label.length * 3.6 + 10)} y={-9} width={z.label.length * 7.2 + 20} height={18} rx={9} fill="var(--surface)" stroke={z.bad ? "var(--crit)" : "var(--line)"} strokeWidth="1.2" /><text y="4" textAnchor="middle" fontSize="10.5" fontWeight="650" fill="var(--muted)">{z.label}</text></g>
          </g>
        ))}
        {lay.ids.map((id, k) => {
          const n = proto.nodes.find((x) => x.id === id);
          if (!n) return null;
          const on = active.has(id), top = deviceTop(n.kind), sc = Math.min(0.46, 42 / (top + 28));
          return (
            <g key={id}>
              <line x1={lay.xs[k]} y1={HEAD - 5} x2={lay.xs[k]} y2={HEAD} stroke={on ? "var(--brand)" : "var(--line)"} strokeWidth="1.5" strokeDasharray="4 5" />
              <g className="iso-stage" transform={`translate(${lay.xs[k]} ${28 + top * sc}) scale(${sc})`}><IsoDevice kind={n.kind} led={on ? "ok" : "off"} /></g>
              <text x={lay.xs[k]} y={HEAD - 29} textAnchor="middle" fontSize="13" fontWeight="650" fill={on ? "var(--brand)" : "var(--ink)"}>{n.label}</text>
              <text x={lay.xs[k]} y={HEAD - 13} textAnchor="middle" fontSize="10.5" fill="var(--muted)" className="font-mono">{n.sub}</text>
              <circle cx={lay.xs[k]} cy={HEAD - 4} r="2.6" fill={on ? "var(--brand)" : "var(--line)"} />
            </g>
          );
        })}
        <line x1="0" y1={HEAD - 0.5} x2={W} y2={HEAD - 0.5} stroke="var(--line)" />
      </svg>
      <svg viewBox={`0 ${HEAD} ${W} ${H - HEAD}`} width={W} height={H - HEAD} className="block min-w-full" style={{ minWidth: W }} role="img" aria-label={`${proto.name} as a sequence of packets between ${lay.ids.length} devices`}>
        <defs>{(["out", "in", "ctl", "bad"] as const).map((k) => <marker key={k} id={`sa-${k}`} viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,.8 L10,5 L0,9.2z" fill={TONE[k]} /></marker>)}</defs>
        {lay.ids.map((id, k) => <line key={id} x1={lay.xs[k]} y1={0} x2={lay.xs[k]} y2={H} stroke={active.has(id) ? "var(--brand)" : "var(--line)"} strokeWidth={active.has(id) ? 2 : 1.5} strokeDasharray="4 5" opacity={active.has(id) ? 0.7 : 1} />)}
        {lay.breaks.map((b) => (
          <g key={b.at} transform={`translate(0 ${b.y})`} opacity={pos < 0 || pos >= b.at ? 1 : 0.35}>
            <rect x="0" y={-BREAK_H / 2 + 5} width={W} height={BREAK_H - 10} fill="var(--surface2)" opacity="0.55" />
            <path d={`M0 -7${" q3 -3 6 0 q3 3 6 0".repeat(Math.ceil(W / 12))} M0 7${" q3 -3 6 0 q3 3 6 0".repeat(Math.ceil(W / 12))}`} fill="none" stroke="var(--line)" strokeWidth="1.2" />
            <g transform={`translate(${W / 2} 0)`}><rect x={-(later(b.seconds).length * 3.5 + 12)} y={-10} width={later(b.seconds).length * 7 + 24} height={20} rx={10} fill="var(--surface)" stroke="var(--line)" /><text y="4" textAnchor="middle" fontSize="11" fontWeight="650" fill="var(--muted)">{later(b.seconds)}</text></g>
          </g>
        ))}
        {lay.steps.map((s) => (
          <g key={s.si} opacity={pos < 0 || s.si <= (flat[pos]?.si ?? -1) ? 1 : 0.35}>
            <rect x="0" y={s.y - STEP_H / 2 + 4} width={W} height={STEP_H - 8} fill="var(--surface2)" />
            <text x="10" y={s.y + 4.5} fontSize="11" fontWeight="650" fill="var(--muted)" style={{ letterSpacing: "0.04em" }}>STEP {s.si + 1} <tspan fontWeight="500" fill="var(--ink)">{s.title}</tspan></text>
          </g>
        ))}
        {lay.arrows.map((a, k) => {
          const done = pos > a.i || (pos === a.i && t >= 1), now = pos === a.i && t < 1, future = pos < a.i && pos >= 0, ghost = pos < 0;
          const g = done || future || ghost ? 1 : now ? ease(clamp(t)) : 0, color = TONE[a.pkt.tone], on = sel === a.i || (sel === null && pos === a.i);
          const ex = a.x1 + (a.x2 - a.x1) * g, ey = a.y1 + (a.y2 - a.y1) * g;
          const w = 16 + a.pkt.label.length * 6.4, canClick = (done || now) && !future;
          const stop = a.x2;
          return (
            // biome-ignore lint/a11y/noStaticElementInteractions: an SVG arrow cannot be a button element; it is given the button role, focus and Enter or Space handling when it can be clicked
            <g key={k} opacity={future || ghost ? 0.2 : 1} onClick={canClick ? () => onSelect(a.i) : undefined} onKeyDown={canClick ? (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); onSelect(a.i); } } : undefined} tabIndex={canClick ? 0 : undefined} role={canClick ? "button" : undefined} aria-label={`Packet ${a.i + 1}: ${a.pkt.info}`} className={canClick ? "cursor-pointer outline-none" : undefined}>
              <title>{`#${a.i + 1} · ${a.pkt.t.toFixed(6)} · ${a.pkt.src} → ${a.pkt.dst} · ${a.pkt.proto} · ${a.pkt.info}`}</title>
              {a.first && <text x={LEFT - 10} y={a.y1 + 4} textAnchor="end" fontSize="10" fill="var(--muted)" className="font-mono">{fmtT(a.pkt.t)}</text>}
              <line x1={a.x1} y1={a.y1} x2={a.x2} y2={a.y2} stroke="transparent" strokeWidth="18" />
              <circle cx={a.x1} cy={a.y1} r="3.4" fill={color} opacity={g > 0 ? 1 : 0} />
              {g > 0 && <line x1={a.x1} y1={a.y1} x2={ex} y2={ey} stroke={color} strokeWidth={on ? 3.4 : 2.2} strokeLinecap="round" markerEnd={g > 0.9 && !a.cut ? `url(#sa-${a.pkt.tone})` : undefined} strokeDasharray={a.pkt.tone === "ctl" ? "6 4" : undefined} />}
              {a.cut && g >= 1 && <g transform={`translate(${stop} ${a.y2})`}><circle r="9" fill="var(--surface)" stroke="var(--crit)" strokeWidth="2" /><path d="M-3.5 -3.5l7 7M3.5 -3.5l-7 7" stroke="var(--crit)" strokeWidth="2" strokeLinecap="round" /></g>}
              {a.cut && g >= 1 && <text x={stop} y={a.y2 + 24} textAnchor="middle" fontSize="10.5" fontWeight="600" fill="var(--crit)">{typeof a.pkt.drop === "string" ? "discarded here" : "lost in transit"}</text>}
              {a.first && g > 0.25 && (
                <g transform={`translate(${a.mid} ${a.y1 + (a.y2 - a.y1) / 2 - 15})`} opacity={clamp((g - 0.25) / 0.35)}>
                  <rect x={-w / 2} y={-10} width={w} height={20} rx={5} fill="var(--surface)" stroke={on ? color : "var(--line)"} strokeWidth={on ? 1.8 : 1} />
                  <text textAnchor="middle" y="4" fontSize="10.5" fontWeight="650" fill={a.pkt.tone === "bad" ? "var(--crit)" : "var(--ink)"} style={{ letterSpacing: "0.04em" }}>{a.pkt.label}</text>
                </g>
              )}
            </g>
          );
        })}
      </svg>
    </section>
  );
}
