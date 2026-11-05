import { BaseEdge, EdgeLabelRenderer, getBezierPath, useNodes, type EdgeProps } from "@xyflow/react";
import { useLayoutEffect, useRef, useState } from "react";
import { fontOf, measure } from "../lib/textfit";

interface Rect { x: number; y: number; w: number; h: number }
const hit = (a: Rect, b: Rect) => Math.max(0, Math.min(a.x + a.w, b.x + b.w) - Math.max(a.x, b.x)) * Math.max(0, Math.min(a.y + a.h, b.y + b.h) - Math.max(a.y, b.y));
// Where each link's label currently sits, so two labels on a crowded map do not choose the same gap. Order-dependent and approximate on purpose.
const placed = new Map<string, Rect>();

/**
 * A link whose label goes where it covers no device. React Flow puts a label at the middle of the link, which on a crowded map is often on top
 * of a device. Here the label tries other points along the link, then either side of it, using the devices' real positions and sizes.
 */
export function AvoidEdge(props: EdgeProps) {
  const { id, sourceX, sourceY, targetX, targetY, sourcePosition, targetPosition, markerEnd, style, label, interactionWidth, labelStyle } = props;
  const [path, mx, my] = getBezierPath({ sourceX, sourceY, sourcePosition, targetX, targetY, targetPosition });
  const nodes = useNodes();
  const ref = useRef<SVGPathElement>(null);
  const [pos, setPos] = useState({ x: mx, y: my });
  const text = typeof label === "string" ? label : "";
  const w = text ? measure(text, fontOf(10, 500)) + 14 : 0, h = 18;

  // biome-ignore lint/correctness/useExhaustiveDependencies: path is a trigger: the effect re-runs when it changes and does not read the value
  useLayoutEffect(() => {
    if (!text) { placed.delete(id); return; }
    const el = ref.current;
    const rects: Rect[] = nodes.map((n) => ({ x: n.position.x - 3, y: n.position.y - 3, w: (n.measured?.width ?? n.width ?? 180) + 6, h: (n.measured?.height ?? n.height ?? 52) + 6 }));
    const others = [...placed.entries()].filter(([k]) => k !== id).map(([, r]) => r);
    let best = { x: mx, y: my }, bestCost = Infinity;
    const len = el?.getTotalLength() ?? 0;
    search: for (const off of [0, -22, 22, -40, 40]) {
      for (const t of [0.5, 0.4, 0.6, 0.3, 0.7, 0.2, 0.8, 0.12, 0.88]) {
        let x = mx, y = my, nx = 0, ny = 1;
        if (el && len > 0) {
          const p = el.getPointAtLength(len * t), a = el.getPointAtLength(Math.max(0, len * t - 2)), b = el.getPointAtLength(Math.min(len, len * t + 2));
          const l = Math.hypot(b.x - a.x, b.y - a.y) || 1;
          x = p.x; y = p.y; nx = -(b.y - a.y) / l; ny = (b.x - a.x) / l;
        }
        const c = { x: x + nx * off, y: y + ny * off };
        const box: Rect = { x: c.x - w / 2, y: c.y - h / 2, w, h };
        const cost = [...rects, ...others].reduce((s, r) => s + hit(box, r), 0) + Math.abs(off) * 0.02 + Math.abs(t - 0.5) * 0.02;
        if (cost < bestCost) { best = c; bestCost = cost; }
        if (cost < 0.05) break search;
      }
    }
    placed.set(id, { x: best.x - w / 2, y: best.y - h / 2, w, h });
    setPos((p) => (Math.abs(p.x - best.x) < 0.5 && Math.abs(p.y - best.y) < 0.5 ? p : best));
    return () => { placed.delete(id); };
  }, [id, path, nodes, text, w, mx, my]);

  const stroke = (style as { stroke?: string } | undefined)?.stroke;
  return (
    <>
      <path ref={ref} d={path} fill="none" stroke="none" aria-hidden />
      <BaseEdge id={id} path={path} markerEnd={markerEnd} style={style} interactionWidth={interactionWidth} />
      {text && (
        <EdgeLabelRenderer>
          <div className="nodrag nopan absolute pointer-events-none rounded-md border bg-surface px-[6px] leading-[16px] whitespace-nowrap text-ink"
            style={{ transform: `translate(-50%, -50%) translate(${pos.x}px, ${pos.y}px)`, height: h, borderColor: stroke ?? "var(--line)", ...(labelStyle as object) }}>{text}</div>
        </EdgeLabelRenderer>
      )}
    </>
  );
}

export const edgeTypes = { avoid: AvoidEdge };
