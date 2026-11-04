import type { Flow, LNode } from "./lessons";

/**
 * Geometry of the attack-lesson drawing. Lessons give rough positions on a 600 x 300 sketch; this turns them into a roomier drawing,
 * routes each link around any device in its way, and gives every label a spot that clears the devices, the markers and the other labels.
 */
export const W = 760, H = 352, NW = 84, NH = 78;
export interface Box { x: number; y: number; w: number; h: number }
export interface Pt { x: number; y: number }
export const PILL_PAD = 14, LABEL_FONT_PX = 10, LABEL_LINE = 11, LABEL_MAX_LINE = 66;

const SX = 1.3, SY = 1.15, OX = -10, OY = 4;
/** The lesson's sketch coordinates become drawing coordinates. */
export const layoutNodes = (nodes: LNode[]): LNode[] => nodes.map((n) => ({ ...n, x: Math.round(n.x * SX + OX), y: Math.round(n.y * SY + OY) }));

export const nodeBox = (n: Pt): Box => ({ x: n.x - NW / 2, y: n.y - NH / 2, w: NW, h: NH });
const grow = (b: Box, p: number): Box => ({ x: b.x - p, y: b.y - p, w: b.w + 2 * p, h: b.h + 2 * p });
const overlap = (a: Box, b: Box) => Math.max(0, Math.min(a.x + a.w, b.x + b.w) - Math.max(a.x, b.x)) * Math.max(0, Math.min(a.y + a.h, b.y + b.h) - Math.max(a.y, b.y));
export const boxesOverlap = (a: Box, b: Box) => overlap(a, b) > 0;
const inside = (p: Pt, b: Box) => p.x > b.x && p.x < b.x + b.w && p.y > b.y && p.y < b.y + b.h;

/** Where a ray from a device's centre towards `to` leaves its box (plus a small gap), so lines stop at the box and not at its centre. */
export function edgePoint(from: Pt, to: Pt): Pt {
  const dx = to.x - from.x, dy = to.y - from.y;
  const t = Math.min((NW / 2 + 4) / Math.abs(dx || 1e-6), (NH / 2 + 4) / Math.abs(dy || 1e-6));
  return { x: from.x + dx * t, y: from.y + dy * t };
}

export interface Route { p1: Pt; end: Pt; ctrl: Pt | null; blocked: boolean; d: string; at: (t: number) => Pt; normal: (t: number) => Pt }

const quad = (a: Pt, c: Pt, b: Pt, t: number): Pt => ({ x: (1 - t) ** 2 * a.x + 2 * (1 - t) * t * c.x + t * t * b.x, y: (1 - t) ** 2 * a.y + 2 * (1 - t) * t * c.y + t * t * b.y });

/** A link from one device to another: straight if nothing is in the way, otherwise a gentle curve that clears every other device. */
export function route(a: Pt, b: Pt, tone: Flow["tone"], others: Pt[]): Route {
  const mid = { x: (a.x + b.x) / 2, y: (a.y + b.y) / 2 };
  const dx = b.x - a.x, dy = b.y - a.y, len = Math.hypot(dx, dy) || 1;
  const nrm = { x: -dy / len, y: dx / len };
  const blockers = others.map((o) => grow(nodeBox(o), 6));
  const build = (bend: number): Route => {
    const ctrl = bend === 0 ? null : { x: mid.x + nrm.x * bend, y: mid.y + nrm.y * bend };
    const aim = ctrl ?? b, aimBack = ctrl ?? a;
    const p1 = edgePoint(a, aim), p2 = edgePoint(b, aimBack);
    const blocked = tone === "blocked";
    let end = p2, c = ctrl;
    if (blocked) { // a blocked link stops partway, at the marker
      if (ctrl) { end = quad(p1, ctrl, p2, 0.58); c = { x: p1.x + (ctrl.x - p1.x) * 0.58, y: p1.y + (ctrl.y - p1.y) * 0.58 }; }
      else end = { x: p1.x + (p2.x - p1.x) * 0.58, y: p1.y + (p2.y - p1.y) * 0.58 };
    }
    const at = (t: number): Pt => (c ? quad(p1, c, end, t) : { x: p1.x + (end.x - p1.x) * t, y: p1.y + (end.y - p1.y) * t });
    const normal = (t: number): Pt => { const e = 0.01, p = at(Math.max(0, t - e)), q = at(Math.min(1, t + e)); const l = Math.hypot(q.x - p.x, q.y - p.y) || 1; return { x: -(q.y - p.y) / l, y: (q.x - p.x) / l }; };
    return { p1, end, ctrl: c, blocked, d: c ? `M${p1.x},${p1.y} Q${c.x},${c.y} ${end.x},${end.y}` : `M${p1.x},${p1.y} L${end.x},${end.y}`, at, normal };
  };
  const clear = (r: Route) => {
    for (let i = 0; i <= 28; i++) { const p = r.at(i / 28); if (p.x < 6 || p.y < 6 || p.x > W - 6 || p.y > H - 6) return false; if (blockers.some((bx) => inside(p, bx))) return false; }
    return true;
  };
  for (const bend of [0, 46, -46, 78, -78, 112, -112, 150, -150]) { const r = build(bend); if (clear(r)) return r; }
  return build(0);
}

/** Split a label into at most two short lines so its pill stays narrow. */
export function labelLines(text: string, m: (t: string) => number): string[] {
  if (m(text) <= LABEL_MAX_LINE + 10) return [text];
  const words = text.split(/\s+/);
  let best = [text], bestW = Infinity;
  for (let i = 1; i < words.length; i++) {
    const pair = [words.slice(0, i).join(" "), words.slice(i).join(" ")];
    const w = Math.max(m(pair[0]), m(pair[1]));
    if (w < bestW) { best = pair; bestW = w; }
  }
  return best;
}

export interface Spot { box: Box; lines: string[] }

/**
 * Choose a spot for every flow label. Candidates run along each link and to either side of it; a spot is rejected if its pill would touch
 * a device, a blocked-marker, another label, or leave the drawing. If nothing is fully clear the least-overlapping one is used.
 */
export function placeLabels(nodes: LNode[], flows: Flow[], routes: (Route | null)[], measureText: (t: string) => number): (Spot | null)[] {
  const obstacles: Box[] = nodes.map((n) => grow(nodeBox(n), 2));
  routes.forEach((r) => { if (r?.blocked) obstacles.push({ x: r.end.x - 12, y: r.end.y - 12, w: 24, h: 24 }); });
  const placed: Box[] = [];
  return flows.map((f, i) => {
    const r = routes[i];
    if (!f.label || !r) return null;
    const lines = labelLines(f.label, measureText);
    const w = Math.max(...lines.map(measureText)) + PILL_PAD, h = lines.length * LABEL_LINE + 7;
    let best: { box: Box; cost: number } | null = null;
    for (const d of [0, -(h / 2 + 9), h / 2 + 9, -(h + 16), h + 16, -(h + 34), h + 34]) {
      for (const t of [0.5, 0.4, 0.6, 0.3, 0.7, 0.2, 0.8]) {
        const p = r.at(t), n = r.normal(t);
        const box: Box = { x: p.x + n.x * d - w / 2, y: p.y + n.y * d - h / 2, w, h };
        let cost = [...obstacles, ...placed].reduce((s, o) => s + overlap(box, o), 0);
        if (box.x < 4 || box.y < 4 || box.x + w > W - 4 || box.y + h > H - 4) cost += 1000;
        cost += Math.abs(d) * 0.01 + Math.abs(t - 0.5) * 0.01; // prefer the middle of the link, close to it
        if (!best || cost < best.cost) best = { box, cost };
      }
    }
    placed.push(best!.box);
    return { box: best!.box, lines };
  });
}
