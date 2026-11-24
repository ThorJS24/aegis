// biome-ignore-all lint/suspicious/noArrayIndexKey: rings, trail dots and burst rays are short-lived and drawn in order
import { type MutableRefObject, type KeyboardEvent as ReactKeyboardEvent, type PointerEvent as ReactPointerEvent, useCallback, useEffect, useMemo, useReducer, useRef } from "react";
import type { Chip, DTone, Pkt, PNode, Protocol, PTone, TableData } from "../lib/protocolkit";
import { arrowStep } from "../lib/arrange";
import { worldAt } from "../lib/protocoldetails";
import { deviceTop, IsoDevice } from "./IsoDevice";

/**
 * The stage: an isometric scene with a camera. Devices slide in the first time a conversation reaches them, links draw themselves
 * between devices that are present, the camera glides to frame whoever is talking, and the packet is a dot with a comet trail,
 * a tag and a shadow on the floor that bounces each device it passes and rings the one it reaches. All motion is driven by one
 * frame loop that reads the playback position from `mref`, so the page around it does not have to redraw 60 times a second.
 */
interface Pt { x: number; y: number }
export interface Playback { pos: number; t: number; hold: number }
/** Which extra details the stage shows. Each can be turned off on its own. */
export interface DetailOpts { card: boolean; states: boolean; tables: boolean; ttl: boolean; links: boolean; keys: boolean }
export const ALL_DETAILS: DetailOpts = { card: true, states: true, tables: true, ttl: true, links: true, keys: true };
/** How far to slide something centred on `x`, half of it `half` wide, so it stays inside what the camera shows. */
const slide = (x: number, half: number, view: { x: number; w: number }) => Math.min(view.x + view.w - half, Math.max(view.x + half, x)) - x;
const ROUTERS = new Set(["router", "firewall", "vpn"]);
const TONE_VAR: Record<DTone | "none", string> = { ok: "var(--low)", bad: "var(--crit)", warn: "var(--med)", none: "var(--muted)" };

const ASPECT = 2, MIN_W = 460, PAD = 26, EDGE = 44, TONE: Record<PTone, string> = { out: "var(--brand)", in: "var(--ink)", ctl: "var(--muted)", bad: "var(--crit)" };
const ease = (x: number) => 1 - (1 - x) ** 3;
const clamp = (x: number, a = 0, b = 1) => Math.min(b, Math.max(a, x));

/** The shortest chain of devices between two nodes. Packets follow it, passing through every device on the way. */
export function routeNodes(nodes: PNode[], edges: [string, string][], a: string, b: string): PNode[] {
  const by = new Map(nodes.map((n) => [n.id, n]));
  const adj = new Map<string, string[]>();
  for (const [x, y] of edges) { adj.set(x, [...(adj.get(x) ?? []), y]); adj.set(y, [...(adj.get(y) ?? []), x]); }
  const prev = new Map<string, string>([[a, ""]]), q = [a];
  for (let i = 0; i < q.length && !prev.has(b); i++) for (const n of adj.get(q[i]) ?? []) if (!prev.has(n)) { prev.set(n, q[i]); q.push(n); }
  const chain: string[] = [];
  for (let c: string | undefined = b; c; c = prev.get(c) || undefined) chain.unshift(c);
  return chain.map((id) => by.get(id)).filter((n): n is PNode => !!n);
}
const segLens = (p: Pt[]) => p.slice(1).map((q, i) => Math.hypot(q.x - p[i].x, q.y - p[i].y));
export const routeLength = (p: Pt[]) => segLens(p).reduce((s, v) => s + v, 0);
function pointAt(p: Pt[], d: number): Pt {
  const ls = segLens(p);
  let left = Math.max(0, d);
  for (let i = 0; i < ls.length; i++) { if (left <= ls[i] || i === ls.length - 1) { const f = ls[i] ? Math.min(1, left / ls[i]) : 0; return { x: p[i].x + (p[i + 1].x - p[i].x) * f, y: p[i].y + (p[i + 1].y - p[i].y) * f }; } left -= ls[i]; }
  return p[0];
}
const distToNode = (p: Pt[], n: Pt) => { let d = 0; const ls = segLens(p); for (let i = 0; i < p.length; i++) { if (p[i].x === n.x && p[i].y === n.y) return d; d += ls[i] ?? 0; } return -1; };

/** How far along its route a packet travels: to the far device, or only as far as the place it is lost or discarded. */
function stopDistance(p: Pkt, nodes: PNode[]): number {
  const pts = nodes.map((n) => ({ x: n.x, y: n.y })), L = routeLength(pts);
  if (p.drop === undefined) return L - EDGE;
  if (typeof p.drop === "number") return EDGE + p.drop * (L - 2 * EDGE);
  const at = nodes.find((n) => n.id === p.drop), d = at ? distToNode(pts, at) : -1;
  return d < 0 ? L - EDGE : Math.max(EDGE, d - EDGE);
}

/** The box a device and its label need, so the camera can frame a set of devices. */
const boxOf = (n: PNode, below = 0, zoned = false) => ({ x0: n.x - 92 - (zoned ? 14 : 0), x1: n.x + 92 + (zoned ? 14 : 0), y0: n.y - deviceTop(n.kind) - 34 - (zoned ? 8 : 0), y1: n.y + 88 + below + (zoned ? 20 : 0) });
function frameFor(nodes: PNode[], aspect = ASPECT, below: (id: string) => number = () => 0, zoned = false, top = 0): { x: number; y: number; w: number; h: number } {
  const bs = nodes.map((n) => boxOf(n, below(n.id), zoned));
  const x0 = Math.min(...bs.map((b) => b.x0)) - PAD, x1 = Math.max(...bs.map((b) => b.x1)) + PAD, y0 = Math.min(...bs.map((b) => b.y0)) - PAD - top, y1 = Math.max(...bs.map((b) => b.y1)) + PAD;
  const w = Math.max(MIN_W, x1 - x0, (y1 - y0) * aspect), h = w / aspect;
  return { x: (x0 + x1) / 2 - w / 2, y: (y0 + y1) / 2 - h / 2, w, h };
}

interface Ring { x: number; y: number; color: string; t0: number; burst?: boolean }
export interface StageProps { proto: Protocol; mref: MutableRefObject<Playback>; cur: Pkt | null; routes: PNode[][]; visible: Set<string>; frame: string[]; still: boolean; badNodes: Set<string>; packets: Pkt[]; opts: DetailOpts; onMoveNode?: (id: string, x: number, y: number) => void; cardOff?: Pt; onCardOff?: (o: Pt) => void }

export function ProtocolStage(props: StageProps) {
  const { proto, mref, cur, routes, visible, frame, still, badNodes, packets, opts, onMoveNode, cardOff = { x: 0, y: 0 }, onCardOff } = props;
  const [, tick] = useReducer((x: number) => x + 1, 0);
  const P = useRef(props); P.current = props;
  const cam = useRef(frameFor(proto.nodes.filter((n) => frame.includes(n.id) || frame.length === 0)));
  const np = useRef<Record<string, number>>({}), lp = useRef<Record<string, number>>({}), up = useRef<Record<string, boolean>>({});
  const rings = useRef<Ring[]>([]), lastPos = useRef(-9), fired = useRef(true);
  // the camera frames to the shape of the box it is drawn in, so a panel dragged taller or wider shows more of the scene instead of leaving bands
  const svgRef = useRef<SVGSVGElement>(null), aspect = useRef(ASPECT), tablesAt = useRef<Set<string>>(new Set());
  // a pointer position in the drawing's own coordinates, whatever the camera is doing at that moment
  const toSvg = useCallback((e: { clientX: number; clientY: number }): Pt | null => {
    const svg = svgRef.current, m = svg?.getScreenCTM();
    if (!svg || !m) return null;
    const q = svg.createSVGPoint(); q.x = e.clientX; q.y = e.clientY;
    const r = q.matrixTransform(m.inverse());
    return { x: r.x, y: r.y };
  }, []);
  /** Pick a device up and put it somewhere else. The links, the packets' routes and the zones follow it. */
  const grab = (n: PNode) => (e: ReactPointerEvent) => {
    if (!onMoveNode || e.button !== 0) return;
    const start = toSvg(e);
    if (!start) return;
    e.preventDefault(); e.stopPropagation();
    const dx = n.x - start.x, dy = n.y - start.y;
    const move = (ev: PointerEvent) => { const p = toSvg(ev); if (p) onMoveNode(n.id, Math.round(p.x + dx), Math.round(p.y + dy)); };
    const up = () => { window.removeEventListener("pointermove", move); window.removeEventListener("pointerup", up); window.removeEventListener("pointercancel", up); };
    window.addEventListener("pointermove", move); window.addEventListener("pointerup", up); window.addEventListener("pointercancel", up);
  };
  const sorted = useMemo(() => [...proto.nodes].sort((a, b) => a.y - b.y || a.x - b.x), [proto]);
  const pr = useMemo(() => routes.map((r) => r.map((n) => ({ x: n.x, y: n.y }))), [routes]);

  useEffect(() => {
    let raf = 0, last = performance.now();
    const loop = (now: number) => {
      raf = requestAnimationFrame(loop);
      if (document.hidden) { last = now; return; }
      const dt = Math.min(0.05, (now - last) / 1000); last = now;
      const p = P.current, s = p.mref.current;
      let dirty = false;
      // the camera glides to whoever is on stage
      const fnodes = p.frame.length ? p.proto.nodes.filter((n) => p.frame.includes(n.id)) : p.proto.nodes;
      const tgt = frameFor(fnodes.length ? fnodes : p.proto.nodes, aspect.current, (id) => (tablesAt.current.has(id) ? 112 : 0), !!p.proto.zones?.length, p.opts.card && p.cur ? 84 : 0), c = cam.current, k = p.still ? 1 : 1 - Math.exp(-dt * 4.6);
      const nx = c.x + (tgt.x - c.x) * k, ny = c.y + (tgt.y - c.y) * k, nw = c.w + (tgt.w - c.w) * k;
      if (Math.abs(tgt.x - nx) + Math.abs(tgt.y - ny) + Math.abs(tgt.w - nw) > 0.25) dirty = true;
      cam.current = { x: nx, y: ny, w: nw, h: nw / aspect.current };
      // devices slide in and out
      for (const n of p.proto.nodes) {
        const want = p.visible.has(n.id) ? 1 : 0, cur0 = np.current[n.id];
        if (cur0 === undefined) { np.current[n.id] = want; up.current[n.id] = want === 1; continue; }
        const v = p.still ? want : clamp(cur0 + (want ? dt / 0.65 : -dt / 0.38));
        if (v !== cur0) { dirty = true; np.current[n.id] = v; }
        if (v >= 1 && !up.current[n.id]) { up.current[n.id] = true; if (!p.still) rings.current.push({ x: n.x, y: n.y, color: "var(--brand)", t0: now }); }
        if (v <= 0) up.current[n.id] = false;
      }
      // links draw themselves between devices that are both present
      for (const [a, b] of p.proto.edges) {
        const key = `${a}>${b}`, want = (np.current[a] ?? 0) >= 0.95 && (np.current[b] ?? 0) >= 0.95 ? 1 : 0, cur0 = lp.current[key] ?? want;
        const v = p.still ? want : clamp(cur0 + (want ? dt / 0.52 : -dt / 0.3));
        if (v !== lp.current[key]) { lp.current[key] = v; dirty = true; }
      }
      // a packet arriving (or dying) rings the device it reaches
      if (s.pos !== lastPos.current) { lastPos.current = s.pos; fired.current = false; }
      if (!fired.current && s.pos >= 0 && s.t >= 1) {
        fired.current = true;
        if (p.cur && !p.still) {
          const color = TONE[p.cur.tone];
          if (p.cur.drop !== undefined) { const spot = dropSpot(p.cur, p.routes); if (spot) rings.current.push({ ...spot, color: "var(--crit)", t0: now, burst: true }); }
          else for (const r of p.routes) { const n = r[r.length - 1]; if (n) rings.current.push({ x: n.x, y: n.y, color, t0: now }); }
        }
      }
      rings.current = rings.current.filter((r) => now - r.t0 < 900);
      if (rings.current.length || (s.pos >= 0 && s.t < 1)) dirty = true;
      if (dirty) tick();
    };
    raf = requestAnimationFrame(loop);
    const el = svgRef.current, ro = typeof ResizeObserver !== "undefined" && el ? new ResizeObserver(() => { const r = el.getBoundingClientRect(); if (r.width > 40 && r.height > 40) { aspect.current = r.width / r.height; tick(); } }) : null;
    if (el) ro?.observe(el);
    return () => { cancelAnimationFrame(raf); ro?.disconnect(); };
  }, []);

  const c = cam.current, s = mref.current, t = s.t, now = performance.now();
  const zoom = (svgRef.current?.getBoundingClientRect().width ?? 800) / c.w;
  const lanesOn = new Set(routes.flatMap((r) => r.slice(1).map((n, i) => [r[i].id, n.id].sort().join("|"))));
  const flight = cur && !still ? t : 1;
  const world = worldAt(proto.initial, packets, s.pos, t >= 1 || still);
  tablesAt.current = new Set(opts.tables ? Object.keys(world.tables) : []);
  const ttl = opts.ttl && cur ? ttlChips(cur, routes, flight) : new Map<string, { text: string; bad: boolean }>();
  const small = clamp(1.02 / Math.max(zoom, 0.01), 0.7, 1.45);

  // where each device is along the packet's route, for the bounce as it passes
  const bounce = (n: PNode) => {
    if (!cur || still || t >= 1) return 0;
    let best = 0;
    pr.forEach((r, i) => { const dn = distToNode(r, n); if (dn < 0) return; const d = EDGE + (stopDistance(cur, routes[i]) - EDGE) * t; best = Math.max(best, clamp(1 - Math.abs(d - dn) / 60)); });
    return -5 * Math.sin(Math.PI * best);
  };

  return (
    <svg viewBox={`${c.x.toFixed(1)} ${c.y.toFixed(1)} ${c.w.toFixed(1)} ${c.h.toFixed(1)}`} preserveAspectRatio="xMidYMid meet" ref={svgRef} className="iso-stage w-full h-full block" role="img" aria-label={cur ? `${proto.name}. ${cur.say}` : `${proto.name}: ${proto.nodes.map((n) => n.label).join(", ")}`}>
      <defs>
        <pattern id="iso-grid" width="62.354" height="36" patternUnits="userSpaceOnUse" x="9" y="4"><path d="M0,0 L62.354,36 M62.354,0 L0,36" stroke="var(--line)" strokeWidth="1" fill="none" /></pattern>
        <radialGradient id="iso-fade" gradientUnits="userSpaceOnUse" cx={proto.nodes.reduce((a, n) => a + n.x, 0) / proto.nodes.length} cy={proto.nodes.reduce((a, n) => a + n.y, 0) / proto.nodes.length} r="620">
          <stop offset="0" stopColor="var(--surface)" stopOpacity="0" /><stop offset="0.6" stopColor="var(--surface)" stopOpacity="0.45" /><stop offset="1" stopColor="var(--surface)" stopOpacity="1" />
        </radialGradient>
        {(["out", "in", "ctl", "bad"] as const).map((k) => <marker key={k} id={`pa-${k}`} viewBox="0 0 10 10" refX="7" refY="5" markerWidth="6" markerHeight="6" orient="auto"><path d="M0,.6 L10,5 L0,9.4z" fill={TONE[k]} /></marker>)}
      </defs>
      <rect x="-700" y="-700" width="2600" height="1800" fill="url(#iso-grid)" />
      <rect x="-700" y="-700" width="2600" height="1800" fill="url(#iso-fade)" />
      {proto.zones?.map((z) => {
        // the region wraps whichever of its devices are on stage now, so a site whose other devices never take part in a packet still gets drawn
        const present = z.nodes.flatMap((id) => proto.nodes.find((n) => n.id === id) ?? []).filter((n) => (np.current[n.id] ?? (visible.has(n.id) ? 1 : 0)) > 0.02);
        if (!present.length) return null;
        const ms = present, vis = Math.max(...ms.map((n) => np.current[n.id] ?? 1));
        const x0 = Math.min(...ms.map((n) => n.x)) - 80, x1 = Math.max(...ms.map((n) => n.x)) + 80, y0 = Math.min(...ms.map((n) => n.y - deviceTop(n.kind))) - 34, y1 = Math.max(...ms.map((n) => n.y)) + 100;
        const col = z.tone === "bad" ? "var(--crit)" : "var(--muted)", lw = 22 + z.label.length * 7.2;
        return (
          <g key={z.label} opacity={ease(vis)} aria-hidden>
            <rect x={x0} y={y0} width={x1 - x0} height={y1 - y0} rx={26} fill={`color-mix(in srgb, ${col} 5%, transparent)`} stroke={col} strokeWidth={1.5} strokeDasharray="7 6" opacity={0.75} />
            <g transform={`translate(${x0 + 22} ${y1})`}><rect x={0} y={-11} width={lw} height={22} rx={11} fill="var(--surface)" stroke={col} strokeWidth={1.3} /><text x={lw / 2} y={4.2} textAnchor="middle" fontSize="11.5" fontWeight="650" fill="var(--ink)" style={{ letterSpacing: "0.02em" }}>{z.label}</text></g>
          </g>
        );
      })}

      {proto.edges.map(([a, b]) => {
        const A = proto.nodes.find((n) => n.id === a), B = proto.nodes.find((n) => n.id === b), p = lp.current[`${a}>${b}`] ?? 1;
        if (!A || !B || p <= 0.005) return null;
        const len = Math.hypot(B.x - A.x, B.y - A.y), hot = lanesOn.has([a, b].sort().join("|"));
        return <line key={`${a}-${b}`} x1={A.x} y1={A.y} x2={B.x} y2={B.y} stroke="var(--line)" strokeWidth={hot ? 3.5 : 3} strokeLinecap="round" strokeDasharray={`${len} ${len}`} strokeDashoffset={len * (1 - ease(p))} opacity={hot ? 1 : 0.9} />;
      })}
      {cur && routes.map((r, i) => r.slice(1).map((n, j) => {
        const a = r[j], len = Math.hypot(n.x - a.x, n.y - a.y), ux = (n.x - a.x) / len, uy = (n.y - a.y) / len, k = cur.tone;
        return <line key={`${i}-${j}`} x1={a.x + ux * 52} y1={a.y + uy * 52} x2={n.x - ux * 52} y2={n.y - uy * 52} stroke={TONE[k]} strokeWidth={2.4} strokeLinecap="round" markerEnd={`url(#pa-${k})`} opacity={0.75} />;
      }))}

      {sorted.map((n) => {
        const p = np.current[n.id] ?? (visible.has(n.id) ? 1 : 0);
        if (p <= 0.004) return null;
        const e = ease(p), active = !!cur && routes.some((r) => r[0]?.id === n.id || r[r.length - 1]?.id === n.id), bad = badNodes.has(n.id);
        return (
          <g key={n.id} transform={`translate(${n.x} ${(n.y - 46 * (1 - e) + bounce(n)).toFixed(1)})`} opacity={Math.min(1, p * 2.4)} onPointerDown={grab(n)} style={onMoveNode ? { cursor: "grab", touchAction: "none" } : undefined}
            {...(onMoveNode ? { tabIndex: 0, role: "button", "aria-label": `${n.label}. Use the arrow keys to move it, Shift for bigger steps.`, onKeyDown: (e: ReactKeyboardEvent) => { const d = arrowStep(e); if (d) onMoveNode(n.id, n.x + d.dx, n.y + d.dy); } } : {})}>
            {active && <ellipse cx="0" cy="0" rx="78" ry="45" fill="color-mix(in srgb, var(--brand) 9%, transparent)" stroke="var(--brand)" strokeWidth="1.8" />}
            <IsoDevice kind={n.kind} led={bad ? "bad" : active ? "ok" : "off"} />
            <text y="62" textAnchor="middle" fontSize="15" fontWeight="650" fill="var(--ink)" stroke="var(--surface)" strokeWidth="5" paintOrder="stroke" strokeLinejoin="round">{n.label}</text>
            {n.sub && <text y="80" textAnchor="middle" fontSize="12" fill="var(--muted)" stroke="var(--surface)" strokeWidth="5" paintOrder="stroke" strokeLinejoin="round" className="font-mono">{n.sub}</text>}
            {opts.states && world.states[n.id] && <StateChip chip={world.states[n.id]} y={-deviceTop(n.kind) - 20} s={small} nx={n.x} view={c} />}
            {ttl.get(n.id) && <TtlChip text={ttl.get(n.id)?.text ?? ""} bad={ttl.get(n.id)?.bad ?? false} y={-deviceTop(n.kind) - 46} s={small} nx={n.x} view={c} />}
            {opts.tables && world.tables[n.id] && <TableCard data={world.tables[n.id]} y={proto.zones?.length ? 116 : 96} s={small} nx={n.x} view={c} />}
          </g>
        );
      })}

      {rings.current.map((r, i) => {
        const x = clamp((now - r.t0) / (r.burst ? 650 : 800));
        if (r.burst) return <g key={i} transform={`translate(${r.x} ${r.y - 26})`} opacity={1 - x}>{Array.from({ length: 8 }, (_, k) => { const a = (k / 8) * Math.PI * 2; return <line key={k} x1={Math.cos(a) * (8 + x * 8)} y1={Math.sin(a) * (8 + x * 8)} x2={Math.cos(a) * (14 + x * 30)} y2={Math.sin(a) * (14 + x * 30)} stroke={r.color} strokeWidth="2.4" strokeLinecap="round" />; })}</g>;
        const rx = 34 + ease(x) * 74;
        return <ellipse key={i} cx={r.x} cy={r.y} rx={rx} ry={rx * 0.577} fill="none" stroke={r.color} strokeWidth="2" opacity={0.7 * (1 - x)} />;
      })}

      {opts.links && cur && routes.map((r, i) => <LinkLabel key={`l${i}`} pkt={cur} pts={pr[i]} nodes={r} s={small} />)}
      {cur && routes.map((_, i) => <PacketMark key={i} pkt={cur} pts={pr[i]} stop={stopDistance(cur, routes[i])} t={flight} zoom={zoom} view={c} full={opts.card} nodes={proto.nodes} off={cardOff} setOff={onCardOff} toSvg={toSvg} />)}
    </svg>
  );
}

/** Where a lost packet dies, as a point on the floor. */
function dropSpot(p: Pkt, routes: PNode[][]): Pt | null {
  const r = routes[0];
  if (!r || p.drop === undefined) return null;
  return pointAt(r.map((n) => ({ x: n.x, y: n.y })), stopDistance(p, r));
}

const SHORT: Record<string, string> = { "Ethernet II": "Eth", "IEEE 802.11": "802.11", "802.11 SAE": "SAE", "802.11 Beacon": "Beacon", "802.11 Association": "Assoc", "802.11 protected data": "CCMP", "EAPOL / EAP": "EAP", "EAPOL-Key": "EAPOL", "TLS 1.3": "TLS", "HTTP response (part)": "HTTP", "HTTP request": "HTTP", "HTTP response": "HTTP" };
const clip = (s: string, n: number) => (s.length > n ? `${s.slice(0, n - 1)}…` : s);

/**
 * The packet in flight: a dot with a comet trail and a shadow on the floor, and above it a small card saying what it is: the protocol and size,
 * who sent it to whom, the decoded summary, and a bar showing how it nests (Ethernet, IP, TCP, data). The card is scaled against the camera zoom
 * so it reads at about the same size whether the camera is far out or close in on one device.
 */
function PacketMark({ pkt, pts, stop, t, zoom, view, full, nodes, off, setOff, toSvg }: { pkt: Pkt; pts: Pt[]; stop: number; t: number; zoom: number; view: { x: number; y: number; w: number }; full: boolean; nodes: PNode[]; off: Pt; setOff?: (o: Pt) => void; toSvg: (e: { clientX: number; clientY: number }) => Pt | null }) {
  const lost = pkt.drop !== undefined, color = TONE[pkt.tone];
  const d = EDGE + (stop - EDGE) * clamp(t), at = pointAt(pts, d), grow = clamp(t / 0.07);
  const LIFT = 34;
  const trail = t < 1 ? [10, 21, 33].map((back, k) => ({ p: pointAt(pts, Math.max(EDGE, d - back)), r: 4.4 - k * 1.1, o: 0.5 - k * 0.14 })) : [];
  const gone = lost && t >= 1;
  const card = useMemo(() => {
    const sizes = pkt.layers.map((l) => l.fields.reduce((a, f) => a + f.bytes.length, 0)), total = sizes.reduce((a, v) => a + v, 0) || 1;
    const secret = pkt.layers.some((l) => l.fields.some((f) => /^encrypted|^ciphertext|protected/i.test(f.name) || /encrypted/i.test(l.name))), lines = [`${pkt.proto}  ·  ${total} bytes${secret ? "  ·  encrypted" : ""}`, `${clip(pkt.src, 18)} → ${clip(pkt.dst, 18)}`, clip(pkt.info, 42)];
    const w = Math.min(300, Math.max(160, 40 + pkt.label.length * 6.8, ...lines.map((l) => 20 + l.length * 6.5)));
    const inner = w - 20, raw = sizes.map((n) => Math.max(10, (inner * n) / total)), k = inner / raw.reduce((a, v) => a + v, 0);
    let acc = 0;
    const segs = raw.map((v, i) => { const seg = { x: acc, w: v * k, name: SHORT[pkt.layers[i].name] ?? clip(pkt.layers[i].name, 6) }; acc += v * k; return seg; });
    return { segs, lines, w, secret, h: 22 + 12 + lines.length * 14 + 16 };
  }, [pkt]);
  const s = clamp(1.05 / Math.max(zoom, 0.01), 0.42, 1.5);
  // keep the card inside what the camera shows: near an edge it slides along instead of running off the stage
  const half = (card.w / 2) * s + 10, shift = Math.min(view.x + view.w - half, Math.max(view.x + half, at.x + off.x)) - at.x, fg = pkt.tone === "in" || pkt.tone === "ctl" ? "var(--surface)" : "#fff";
  // above or below the packet, whichever covers fewer devices; no room above also sends it below
  const ch = (full ? card.h : 22) * s, cx = at.x + shift, cy = at.y - LIFT;
  const covered = (y0: number) => nodes.reduce((a, n) => {
    const w = Math.min(cx + card.w * s / 2, n.x + 70) - Math.max(cx - card.w * s / 2, n.x - 70), h = Math.min(y0 + ch, n.y + 86) - Math.max(y0, n.y - deviceTop(n.kind) - 8);
    return a + (w > 0 && h > 0 ? w * h : 0);
  }, 0);
  const above = cy - 30 - ch, flip = above < view.y + 8 || covered(above) > covered(cy + 46) + 200;
  // a card the viewer has moved keeps its place relative to the packet, and is dragged by its title bar or anywhere on it
  const dragCard = (e: ReactPointerEvent) => {
    if (!setOff || e.button !== 0) return;
    const a = toSvg(e);
    if (!a) return;
    e.preventDefault(); e.stopPropagation();
    const o0 = off, g = Math.max(grow, 0.001);
    const move = (ev: PointerEvent) => { const b = toSvg(ev); if (b) setOff({ x: o0.x + (b.x - a.x) / g, y: o0.y + (b.y - a.y) / g }); };
    const up = () => { window.removeEventListener("pointermove", move); window.removeEventListener("pointerup", up); window.removeEventListener("pointercancel", up); };
    window.addEventListener("pointermove", move); window.addEventListener("pointerup", up); window.addEventListener("pointercancel", up);
  };
  return (
    <g>
      <ellipse aria-hidden cx={at.x} cy={at.y} rx={9 * grow} ry={4.6 * grow} fill="var(--iso-shadow)" style={{ ["--iso-shadow" as string]: "color-mix(in srgb, var(--ink) 22%, transparent)" }} />
      {trail.map((q, k) => <circle aria-hidden key={k} cx={q.p.x} cy={q.p.y - LIFT} r={q.r} fill={color} opacity={q.o} />)}
      {gone ? (
        <g aria-hidden transform={`translate(${at.x} ${at.y - LIFT})`}><circle r="11" fill="var(--surface)" stroke="var(--crit)" strokeWidth="2" /><path d="M-4 -4l8 8M4 -4l-8 8" stroke="var(--crit)" strokeWidth="2.2" strokeLinecap="round" /></g>
      ) : (
        <g transform={`translate(${at.x} ${at.y - LIFT}) scale(${grow})`}>
          <circle aria-hidden r="14" fill={color} opacity="0.18" /><circle r="6.5" fill={color} stroke="var(--surface)" strokeWidth="2" />
          <g transform={`translate(${shift / Math.max(grow, 0.001)} ${(flip ? 46 : -30) + off.y}) scale(${s})`} onPointerDown={dragCard} style={setOff ? { cursor: "grab", touchAction: "none" } : undefined}
            {...(setOff ? { tabIndex: 0, role: "button", "aria-label": `Packet card: ${pkt.label}. Use the arrow keys to move it, Shift for bigger steps.`, onKeyDown: (e: ReactKeyboardEvent) => { const d = arrowStep(e); if (d) setOff({ x: off.x + d.dx, y: off.y + d.dy }); } } : {})}>
            <g transform={`translate(0 ${flip ? 0 : full ? -card.h : -22})`}>
              {full && <rect x={-card.w / 2} y={0} width={card.w} height={card.h} rx={7} fill="var(--surface)" stroke={color} strokeWidth={1.6} />}
              <path d={`M${-card.w / 2},22 L${-card.w / 2},7 Q${-card.w / 2},0 ${-card.w / 2 + 7},0 L${card.w / 2 - 7},0 Q${card.w / 2},0 ${card.w / 2},7 L${card.w / 2},22 Z`} fill={color} />
              <text x={-card.w / 2 + 10} y="15" fontSize="11.5" fontWeight="700" fill={fg} style={{ letterSpacing: "0.05em" }}>{pkt.label}</text>
              {card.secret && <g transform={`translate(${card.w / 2 - 20} 5)`} fill="none" stroke={fg} strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round"><path d="M3.2 6V4.2a3.4 3.4 0 0 1 6.8 0V6" /><rect x="1.6" y="6" width="10" height="7.2" rx="1.6" fill={fg} /></g>}
              {full && card.lines.map((l, i) => <text key={i} x={-card.w / 2 + 10} y={22 + 18 + i * 14} fontSize="10.5" fill={i === 2 ? "var(--ink)" : "var(--muted)"} fontWeight={i === 0 ? 600 : 400} className="font-mono">{l}</text>)}
              {full && card.segs.map((g, i) => (
                <g key={i}>
                  <rect x={-card.w / 2 + 10 + g.x} y={card.h - 15} width={Math.max(2, g.w - 1.5)} height={9} rx={2} fill={`color-mix(in srgb, ${color} ${14 + i * 14}%, var(--surface))`} stroke={color} strokeWidth={0.6} />
                  {g.w > 30 && <text x={-card.w / 2 + 10 + g.x + (g.w - 1.5) / 2} y={card.h - 8} textAnchor="middle" fontSize="7" fontWeight="600" fill="var(--ink)">{g.name}</text>}
                </g>
              ))}
            </g>
          </g>
        </g>
      )}
    </g>
  );
}

/** A short word on a device for what it is doing right now: SYN-SENT, port blocked, tunnel up. */
function StateChip({ chip, y, s, nx, view }: { chip: Chip; y: number; s: number; nx: number; view: { x: number; w: number } }) {
  const w = 18 + chip.text.length * 6.6, c = TONE_VAR[chip.tone ?? "none"];
  return (
    <g transform={`translate(${slide(nx, (w / 2) * s + 6, view)} ${y}) scale(${s})`}>
      <rect x={-w / 2} y={-10} width={w} height={20} rx={10} fill="var(--surface)" stroke={c} strokeWidth={1.5} />
      <circle cx={-w / 2 + 9} cy={0} r={3} fill={c} />
      <text x={-w / 2 + 17} y={4} fontSize="10.5" fontWeight="650" fill="var(--ink)" className="font-mono">{chip.text}</text>
    </g>
  );
}

/** A small table of something the device keeps: a cache, a NAT mapping, a key store. */
function TableCard({ data, y, s, nx, view }: { data: TableData; y: number; s: number; nx: number; view: { x: number; w: number } }) {
  const kw = Math.max(...data.rows.map(([k]) => k.length)) * 6.3 + 8, vw = Math.max(...data.rows.map(([, v]) => v.length)) * 6.3;
  const w = Math.max(132, 22 + kw + vw, 14 + data.title.length * 6.8), h = 24 + data.rows.length * 15 + 4;
  return (
    <g transform={`translate(${slide(nx, (w / 2) * s + 6, view)} ${y}) scale(${s})`}>
      <rect x={-w / 2} y={0} width={w} height={h} rx={6} fill="var(--surface)" stroke="var(--line)" strokeWidth={1.3} />
      <path d={`M${-w / 2},20 L${-w / 2},6 Q${-w / 2},0 ${-w / 2 + 6},0 L${w / 2 - 6},0 Q${w / 2},0 ${w / 2},6 L${w / 2},20 Z`} fill="var(--surface2)" />
      <text x={-w / 2 + 8} y={14} fontSize="10.5" fontWeight="700" fill="var(--ink)">{data.title}</text>
      {data.rows.map(([k, v, tone], i) => (
        <g key={`${k}${i}`}>
          <text x={-w / 2 + 8} y={36 + i * 15} fontSize="10" fill="var(--muted)" className="font-mono">{k}</text>
          <text x={-w / 2 + 8 + kw} y={36 + i * 15} fontSize="10" fontWeight={tone ? 650 : 400} fill={tone ? TONE_VAR[tone] : "var(--ink)"} className="font-mono">{v}</text>
        </g>
      ))}
    </g>
  );
}

function TtlChip({ text, bad, y, s, nx, view }: { text: string; bad: boolean; y: number; s: number; nx: number; view: { x: number; w: number } }) {
  const w = 16 + text.length * 6.4, c = bad ? "var(--crit)" : "var(--muted)";
  return (
    <g transform={`translate(${slide(nx, (w / 2) * s + 6, view)} ${y}) scale(${s})`}>
      <rect x={-w / 2} y={-9} width={w} height={18} rx={4} fill="var(--surface)" stroke={c} strokeWidth={1.3} />
      <text x={0} y={4} textAnchor="middle" fontSize="10" fontWeight="650" fill={bad ? "var(--crit)" : "var(--ink)"} className="font-mono">{text}</text>
    </g>
  );
}

/** The time-to-live a packet carries, as each router it has reached sees it: one lower at every router, and gone at zero. Read from the packet's own IPv4 header. */
function ttlChips(pkt: Pkt, routes: PNode[][], progress: number): Map<string, { text: string; bad: boolean }> {
  const out = new Map<string, { text: string; bad: boolean }>();
  const ip = pkt.layers.find((l) => l.name === "IPv4"), field = ip?.fields.find((f) => f.name === "Time to live");
  const start = Number(field?.value);
  if (!field || Number.isNaN(start)) return out;
  for (const r of routes) {
    const pts = r.map((n) => ({ x: n.x, y: n.y })), stop = stopDistance(pkt, r), d = EDGE + (stop - EDGE) * clamp(progress);
    out.set(r[0].id, { text: `TTL ${start}`, bad: false });
    let hops = 0;
    r.forEach((n, i) => {
      if (i === 0 || !ROUTERS.has(n.kind)) return;
      const dn = distToNode(pts, n);
      if (dn < 0 || d < dn - EDGE - 1) return;
      hops += 1;
      const left = start - hops;
      out.set(n.id, left <= 0 ? { text: "TTL 0: dropped", bad: true } : { text: `TTL ${left}`, bad: false });
    });
  }
  return out;
}

/** What to call the link a packet is on: the transport and ports when it has them, otherwise the protocol. */
function linkText(pkt: Pkt): string {
  const l4 = pkt.layers.find((l) => l.name === "TCP" || l.name === "UDP");
  if (l4) { const sp = l4.fields.find((f) => f.name === "Source port")?.value, dp = l4.fields.find((f) => f.name === "Destination port")?.value; return `${l4.name} ${sp} → ${dp}`; }
  if (pkt.layers.some((l) => l.name === "ESP")) return "ESP · IP protocol 50";
  if (pkt.layers.some((l) => l.name === "ICMP")) return "ICMP";
  return pkt.proto;
}

/** A small pill on the link a packet is crossing, saying what runs over it: UDP 53211 → 53, TCP 51514 → 80. */
function LinkLabel({ pkt, pts, nodes, s }: { pkt: Pkt; pts: Pt[]; nodes: PNode[]; s: number }) {
  if (pts.length < 2 || nodes.length < 2) return null;
  const ls = segLens(pts), k = ls.indexOf(Math.max(...ls)), a = pts[k], b = pts[k + 1];
  const text = linkText(pkt), w = 16 + text.length * 6.4;
  return (
    <g transform={`translate(${(a.x + b.x) / 2} ${(a.y + b.y) / 2 + 22}) scale(${s})`} aria-hidden>
      <rect x={-w / 2} y={-9} width={w} height={18} rx={9} fill="var(--surface)" stroke={TONE[pkt.tone]} strokeWidth={1.3} />
      <text textAnchor="middle" y="4" fontSize="10" fontWeight="600" fill="var(--ink)" className="font-mono">{text}</text>
    </g>
  );
}
