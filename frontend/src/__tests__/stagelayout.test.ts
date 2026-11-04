import { describe, expect, it } from "vitest";
import { LESSONS, type LNode } from "../lib/lessons";
import { boxesOverlap, H, labelLines, layoutNodes, nodeBox, NW, placeLabels, route, W, type Box } from "../lib/stagelayout";
import { ellipsize, fitLine, wrap } from "../lib/textfit";

// A deliberately generous width model (wider than Inter), so passing here means passing with the real font.
const label = (t: string) => t.length * 6.2;
const fake = (t: string, f: string) => t.length * parseFloat(/(\d+(?:\.\d+)?)px/.exec(f)?.[1] ?? "12") * 0.6;
const inBox = (p: { x: number; y: number }, b: Box) => p.x > b.x && p.x < b.x + b.w && p.y > b.y && p.y < b.y + b.h;

describe("attack lesson drawings", () => {
  for (const l of LESSONS) {
    const nodes: LNode[] = layoutNodes(l.nodes);
    const by = new Map(nodes.map((n) => [n.id, n]));
    it(`${l.id}: every device sits inside the drawing and clear of the others`, () => {
      for (const n of nodes) { const b = nodeBox(n); expect(b.x >= 0 && b.y >= 0 && b.x + b.w <= W && b.y + b.h <= H, `${n.label} leaves the drawing`).toBe(true); }
      for (const a of nodes) for (const b of nodes) if (a.id < b.id) expect(boxesOverlap(nodeBox(a), nodeBox(b)), `${a.label} overlaps ${b.label}`).toBe(false);
    });
    for (const [variant, phases] of [["no defences", l.phases], ["with defences", l.defended.phases]] as const) {
      phases.forEach((p, i) => {
        const flows = p.flows.filter((f) => by.has(f.from) && by.has(f.to));
        const routes = flows.map((f) => route(by.get(f.from)!, by.get(f.to)!, f.tone, nodes.filter((n) => n.id !== f.from && n.id !== f.to)));
        it(`${l.id}, ${variant}, step ${i + 1}: no link passes under a third device or leaves the drawing`, () => {
          flows.forEach((f, k) => {
            for (let s = 0; s <= 24; s++) {
              const pt = routes[k].at(s / 24);
              expect(pt.x >= 0 && pt.y >= 0 && pt.x <= W && pt.y <= H, `${f.from} -> ${f.to} leaves the drawing`).toBe(true);
              for (const n of nodes) if (n.id !== f.from && n.id !== f.to) expect(inBox(pt, nodeBox(n)), `${f.from} -> ${f.to} passes under ${n.label}`).toBe(false);
            }
          });
        });
        it(`${l.id}, ${variant}, step ${i + 1}: labels clear every device, marker and each other`, () => {
          const spots = placeLabels(nodes, flows, routes, label);
          const markers = routes.filter((r) => r.blocked).map((r) => ({ x: r.end.x - 10, y: r.end.y - 10, w: 20, h: 20 }));
          spots.forEach((sp, k) => {
            if (!flows[k].label) { expect(sp).toBeNull(); return; }
            const where = `"${flows[k].label}"`;
            expect(sp, where).not.toBeNull();
            const b = sp!.box;
            expect(b.x >= 0 && b.y >= 0 && b.x + b.w <= W && b.y + b.h <= H, `${where} leaves the drawing`).toBe(true);
            for (const n of nodes) expect(boxesOverlap(b, nodeBox(n)), `${where} covers ${n.label}`).toBe(false);
            for (const m of markers) expect(boxesOverlap(b, m), `${where} covers a blocked marker`).toBe(false);
            spots.forEach((o, j) => { if (j !== k && o) expect(boxesOverlap(b, o.box), `${where} overlaps another label`).toBe(false); });
          });
        });
      });
    }
    it(`${l.id}: device names fit in two lines inside their box`, () => {
      for (const n of nodes) {
        const lines = wrap(n.label, NW - 8, "500 10.5px Inter", 2, fake);
        expect(lines.length, n.label).toBeLessThanOrEqual(2);
        for (const ln of lines) expect(fake(ln, "500 10.5px Inter"), `${n.label} -> ${ln}`).toBeLessThanOrEqual(NW - 8);
      }
    });
  }
});

describe("routing", () => {
  it("keeps a clear link straight and curves one that would cross a device", () => {
    const a = { x: 100, y: 150 }, b = { x: 500, y: 150 };
    expect(route(a, b, "attack", []).ctrl).toBeNull();
    const around = route(a, b, "attack", [{ x: 300, y: 150 }]);
    expect(around.ctrl).not.toBeNull();
    for (let i = 0; i <= 20; i++) expect(inBox(around.at(i / 20), nodeBox({ x: 300, y: 150 }))).toBe(false);
  });
  it("stops a blocked link partway", () => {
    const r = route({ x: 100, y: 150 }, { x: 500, y: 150 }, "blocked", []);
    expect(r.end.x).toBeGreaterThan(200);
    expect(r.end.x).toBeLessThan(400);
  });
});

describe("text fitting", () => {
  it("splits a long link label onto two short lines", () => {
    expect(labelLines("short", label)).toEqual(["short"]);
    const two = labelLines("attachment removed", label);
    expect(two).toHaveLength(2);
    expect(two.every((x) => label(x) < label("attachment removed"))).toBe(true);
  });
  it("wraps on words and ends a cut line with an ellipsis", () => {
    expect(wrap("Payment gateway", 60, "500 10px x", 2, fake)).toEqual(["Payment", "gateway"]);
    const cut = wrap("A very long device name that cannot possibly fit", 60, "500 10px x", 2, fake);
    expect(cut).toHaveLength(2);
    expect(cut[1].endsWith("…")).toBe(true);
  });
  it("shrinks before cutting, and never exceeds the width", () => {
    const f = fitLine("227 endpoints · 12.4/s", 100, 9.5, 8, 500, fake);
    expect(fake(f.text, `500 ${f.size}px x`)).toBeLessThanOrEqual(100);
    expect(ellipsize("short", 100, "500 10px x", fake)).toBe("short");
  });
});
