import { Handle, MarkerType, Position, type Edge, type Node, type NodeProps } from "@xyflow/react";
import { useSyncExternalStore } from "react";
import { IsoIcon, isoKindFor } from "./IsoDevice";
import { DeviceGlyph, type Led } from "./DeviceGlyph";
import { cx } from "./ui";
import type { NodeState } from "../lib/lessons";
import type { NetEdge, NetNode, NetworkState } from "../lib/types";

export const ZONE_COLOR: Record<string, string> = { internet: "var(--crit)", dmz: "var(--high)", corp: "var(--brand)", servers: "var(--accent)", iot: "var(--med)", guest: "var(--muted)", cloud: "var(--low)", mgmt: "var(--ink)", ot: "var(--crit)" };
export const RISKY = new Set([22, 23, 135, 139, 445, 1433, 3306, 3389, 5432, 5900]);

/** Whether map devices are drawn as the flat icons or as isometric devices. A tiny shared store, so the toolbar switch and every node on the map agree without passing props through the map. */
export type MapIcons = "flat" | "iso";
const iconListeners = new Set<() => void>();
let iconStyle: MapIcons = (() => { try { return localStorage.getItem("aegis:map-icons") === "iso" ? "iso" : "flat"; } catch { return "flat"; } })();
export const mapIcons = {
  get: () => iconStyle,
  set: (v: MapIcons) => { iconStyle = v; try { localStorage.setItem("aegis:map-icons", v); } catch { /* the choice just is not remembered */ } for (const l of iconListeners) l(); },
  subscribe: (l: () => void) => { iconListeners.add(l); return () => { iconListeners.delete(l); }; },
};
export const useMapIcons = (): MapIcons => useSyncExternalStore(mapIcons.subscribe, mapIcons.get, () => "flat");

export type NData = { label: string; kind: string; zone: string; kindLabel: string; zoneLabel: string; flagged: boolean; led: Led; play?: NodeState; hits?: number };
export type NNode = Node<NData, "net">;
export type EData = { proto: string; port: number };

const PLAY_RING: Record<NodeState, string> = { ok: "", warn: "var(--med)", crit: "var(--crit)", blocked: "var(--low)", seen: "var(--brand)" };
const PLAY_TEXT: Record<NodeState, string> = { ok: "", warn: "Under attack", crit: "Compromised", blocked: "Protected", seen: "Watching" };
function NetNodeView({ data, selected }: NodeProps<NNode>) {
  const ring = data.play ? PLAY_RING[data.play] : "";
  const iso = useMapIcons() === "iso";
  return (
    <div className={cx("relative rounded-lg border bg-surface pl-2 pr-3 py-2 min-w-44 shadow-sm flex items-center gap-2.5", selected ? "border-brand" : "border-line", data.flagged && "ring-2 ring-crit", !data.flagged && !!data.hits && "ring-2 ring-high")} style={{ borderLeft: `4px solid ${ZONE_COLOR[data.zone] ?? "var(--line)"}`, ...(ring ? { outline: `3px solid ${ring}`, outlineOffset: 2 } : {}) }}>
      {!!data.hits && <span className="absolute -top-2.5 left-2 px-1.5 h-4 rounded text-[10px] font-semibold text-white grid place-items-center num" style={{ background: "var(--high)" }} title="Simulated events on this node in the last 30 minutes">{data.hits > 99 ? "99+" : data.hits} events</span>}
      {ring && <span className="absolute -top-2.5 right-2 px-1.5 h-4 rounded text-[10px] font-semibold text-[var(--on-brand)] grid place-items-center" style={{ background: ring }}>{PLAY_TEXT[data.play!]}</span>}
      <Handle type="target" position={Position.Left} className="!bg-muted !size-2" />
      {iso ? <IsoIcon kind={isoKindFor(data.kind, data.label)} size={60} led={data.led === "crit" || data.led === "warn" ? "bad" : "off"} className="-my-1" /> : <DeviceGlyph kind={data.kind} size={34} led={data.led} className="text-ink" />}
      <div className="min-w-0">
        <div className="text-[13px] font-medium leading-tight">{data.label}</div>
        <div className="text-[11px] text-muted mt-0.5">{data.kindLabel} · {data.zoneLabel}</div>
      </div>
      <Handle type="source" position={Position.Right} className="!bg-muted !size-2" />
    </div>
  );
}
export const nodeTypes = { net: NetNodeView };

export function edgeOf(id: string, source: string, target: string, proto: string, port: number): Edge<EData> {
  const risky = RISKY.has(port);
  return { id, source, target, type: "avoid", data: { proto, port }, label: port ? `${proto.toUpperCase()} ${port}` : undefined, labelShowBg: true, labelBgPadding: [5, 2] as [number, number], labelBgBorderRadius: 6, labelBgStyle: { fill: "var(--surface)", fillOpacity: 0.96, stroke: "var(--line)" }, labelStyle: { fontSize: 10, fontWeight: 500, fill: "var(--ink)" }, markerEnd: { type: MarkerType.ArrowClosed, color: risky ? "var(--crit)" : undefined }, style: risky ? { stroke: "var(--crit)" } : undefined, animated: risky };
}

const SEV_RANK = { critical: 3, high: 2, medium: 1, low: 0 } as const;
export function ledOf(d: Pick<NetworkState, "analysis">, id: string): Led {
  const hits = d.analysis.findings.filter((f) => f.nodes.includes(id));
  if (!hits.length) return "ok";
  return Math.max(...hits.map((f) => SEV_RANK[f.severity])) >= 2 ? "crit" : "warn";
}

/** The overlay edge drawn for one step of an attack playback. */
export function playEdge(e: { id: string; source: string; target: string; tone: "normal" | "attack" | "blocked" | "alert"; label?: string }): Edge {
  const col = e.tone === "attack" ? "var(--crit)" : e.tone === "blocked" ? "var(--low)" : e.tone === "alert" ? "var(--brand)" : "var(--muted)";
  return { id: e.id, source: e.source, target: e.target, type: "avoid", label: e.label, labelShowBg: true, labelBgPadding: [5, 2] as [number, number], labelBgBorderRadius: 6, labelBgStyle: { fill: "var(--surface)", fillOpacity: 0.96, stroke: "var(--line)" }, animated: e.tone === "attack" || e.tone === "alert", selectable: false, deletable: false, focusable: false, zIndex: 20,
    markerEnd: { type: MarkerType.ArrowClosed, color: col }, style: { stroke: col, strokeWidth: 3, strokeDasharray: e.tone === "blocked" ? "2 6" : undefined }, labelStyle: { fontSize: 11, fontWeight: 600, fill: "var(--ink)" } };
}

/** Flow nodes and edges for a read-only picture of a topology (used by the side-by-side comparison). */
export function toFlow(nodes: NetNode[], edges: NetEdge[], kinds: Record<string, string>, zones: Record<string, string>, led: (id: string) => Led) {
  return {
    nodes: nodes.map((n) => ({ id: n.id, type: "net" as const, position: { x: n.x, y: n.y }, draggable: false, data: { label: n.label, kind: n.kind, zone: n.zone, kindLabel: kinds[n.kind] ?? n.kind, zoneLabel: zones[n.zone] ?? n.zone, flagged: false, led: led(n.id) } })) as NNode[],
    edges: edges.map((e) => edgeOf(e.id, e.src, e.dst, e.proto, e.port)),
  };
}
