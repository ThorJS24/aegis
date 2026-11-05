import { Background, BackgroundVariant, ReactFlow, type Edge } from "@xyflow/react";
import { useQuery } from "@tanstack/react-query";
import { Pause, Play, RotateCcw, SkipBack, SkipForward, X } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { get } from "../lib/api";
import { LESSONS } from "../lib/lessons";
import { useTheme } from "../lib/state";
import type { NetEdge, NetNode, NetworkState } from "../lib/types";
import { AutoFit } from "./AutoFit";
import { frameOf, resolveRoles } from "./MapPlayback";
import { edgeTypes } from "./AvoidEdge";
import { ledOf, nodeTypes, playEdge, toFlow } from "./NetFlow";
import { Badge, Button, Card, cx } from "./ui";

interface Templates { flat: { nodes: NetNode[]; edges: NetEdge[]; score: number }; segmented: { nodes: NetNode[]; edges: NetEdge[]; score: number } }
const reduced = () => typeof matchMedia === "function" && matchMedia("(prefers-reduced-motion: reduce)").matches;

function Side({ title, score, tone, nodes, edges, data, phase, lesson, flagged }: { flagged: boolean; title: string; score: number; tone: "crit" | "low"; nodes: NetNode[]; edges: NetEdge[]; data: NetworkState; phase: (typeof LESSONS)[number]["phases"][number]; lesson: (typeof LESSONS)[number] }) {
  const { theme } = useTheme();
  const base = useMemo(() => toFlow(nodes, edges, data.kinds, data.zones, (id) => (flagged ? ledOf(data, id) : "ok")), [nodes, edges, data, flagged]);
  const frame = useMemo(() => frameOf(phase, resolveRoles(lesson.nodes, nodes), lesson.nodes), [phase, lesson, nodes]);
  const flowNodes = useMemo(() => base.nodes.map((n) => ({ ...n, data: { ...n.data, play: frame.states[n.id] } })), [base, frame]);
  const flowEdges = useMemo(() => [...base.edges.map((e) => ({ ...e, style: { ...e.style, opacity: 0.35 } })), ...frame.edges.map(playEdge)] as Edge[], [base, frame]);
  return (
    <div className="min-w-0 rounded-xl border border-line overflow-hidden bg-bg">
      <div className="flex items-center justify-between gap-2 px-3 py-2 border-b border-line bg-surface"><span className="text-sm font-medium truncate">{title}</span><Badge tone={tone} className="num shrink-0">Score {score}</Badge></div>
      <div className="h-[340px]" role="img" aria-label={`${title}. ${phase.title}.`}>
        <ReactFlow nodes={flowNodes} edges={flowEdges} nodeTypes={nodeTypes} edgeTypes={edgeTypes} nodesDraggable={false} nodesConnectable={false} elementsSelectable={false} panOnDrag={false} zoomOnScroll={false} zoomOnPinch={false} zoomOnDoubleClick={false} preventScrolling={false}
          colorMode={theme} fitView fitViewOptions={{ padding: 0.08 }} proOptions={{ hideAttribution: true }}>
          <AutoFit deps={String(nodes.length)} padding={0.08} />
          <Background variant={BackgroundVariant.Dots} gap={18} size={1} />
        </ReactFlow>
      </div>
    </div>
  );
}

/** The same attack played twice at the same moment: on the map as it is today with no defences, and on the recommended segmented design with them. */
export function MapCompare({ data, onClose }: { data: NetworkState; onClose: () => void }) {
  const { data: t } = useQuery({ queryKey: ["net-templates"], queryFn: () => get<Templates>("/api/network/templates"), staleTime: 300_000 });
  const [lid, setLid] = useState(LESSONS[0].id);
  const [idx, setIdx] = useState(0);
  const [playing, setPlaying] = useState(() => !reduced());
  const lesson = LESSONS.find((l) => l.id === lid)!;
  const steps = Math.max(lesson.phases.length, lesson.defended.phases.length);
  const last = idx >= steps - 1;
  // biome-ignore lint/correctness/useExhaustiveDependencies: lid is a trigger: the effect re-runs when it changes and does not read the value
  useEffect(() => { setIdx(0); setPlaying(!reduced()); }, [lid]);
  // biome-ignore lint/correctness/useExhaustiveDependencies: idx is a trigger: the effect re-runs when it changes and does not read the value
  useEffect(() => {
    if (!playing) return;
    if (last) { setPlaying(false); return; }
    const timer = setTimeout(() => setIdx((i) => i + 1), 5800);
    return () => clearTimeout(timer);
  }, [playing, idx, last]);
  if (!t) return <Card className="p-6 text-sm text-muted">Loading the recommended design…</Card>;
  const left = lesson.phases[Math.min(idx, lesson.phases.length - 1)];
  const right = lesson.defended.phases[Math.min(idx, lesson.defended.phases.length - 1)];
  const you = data.analysis.score;
  return (
    <section className="border-b border-line bg-surface2 p-4 space-y-3" aria-label="Side-by-side attack comparison">
      <div className="flex flex-wrap items-center gap-2">
        <select aria-label="Attack to compare" value={lid} onChange={(e) => setLid(e.target.value)} className="h-8 rounded-lg border border-line bg-surface px-2 text-xs">{LESSONS.map((l) => <option key={l.id} value={l.id}>{l.title}</option>)}</select>
        <Button size="sm" variant="ghost" icon={<SkipBack size={14} />} aria-label="Previous step" disabled={idx === 0} onClick={() => { setPlaying(false); setIdx((i) => Math.max(0, i - 1)); }} />
        {last ? <Button size="sm" variant="primary" icon={<RotateCcw size={13} />} onClick={() => { setIdx(0); setPlaying(true); }}>Replay</Button>
          : <Button size="sm" variant="primary" icon={playing ? <Pause size={13} /> : <Play size={13} />} onClick={() => setPlaying((p) => !p)}>{playing ? "Pause" : "Play"}</Button>}
        <Button size="sm" variant="ghost" icon={<SkipForward size={14} />} aria-label="Next step" disabled={last} onClick={() => { setPlaying(false); setIdx((i) => Math.min(steps - 1, i + 1)); }} />
        <span className="text-xs text-muted num">Step {idx + 1} of {steps}</span>
        <button type="button" data-present="map-compare-close" onClick={onClose} aria-label="Close comparison" className="ml-auto size-8 grid place-items-center rounded-lg text-muted hover:bg-surface"><X size={15} /></button>
      </div>
      <div className="grid lg:grid-cols-2 gap-3">
        <div className="space-y-2 min-w-0"><Side flagged title="Your map, no defences" score={you} tone={you >= 70 ? "low" : "crit"} nodes={data.nodes} edges={data.edges} data={data} phase={left} lesson={lesson} /><p className={cx("text-xs leading-relaxed min-h-10")} aria-live="polite"><span className="font-medium">{left.title}. </span><span className="text-muted">{left.text}</span></p></div>
        <div className="space-y-2 min-w-0"><Side flagged={false} title="Recommended design, with defences" score={t.segmented.score} tone="low" nodes={t.segmented.nodes} edges={t.segmented.edges} data={{ ...data, nodes: t.segmented.nodes }} phase={right} lesson={lesson} /><p className="text-xs leading-relaxed min-h-10"><span className="font-medium">{right.title}. </span><span className="text-muted">{right.text}</span></p></div>
      </div>
    </section>
  );
}
