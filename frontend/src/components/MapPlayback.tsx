import { Pause, Play, RotateCcw, SkipBack, SkipForward, X } from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";
import { LESSONS, type NodeState, type Phase } from "../lib/lessons";
import { Button, cx, Segmented } from "./ui";

export interface Frame {
  edges: { id: string; source: string; target: string; tone: "normal" | "attack" | "blocked" | "alert"; label?: string }[];
  states: Record<string, NodeState>;
  missing: string[];
}
const reduced = () => typeof matchMedia === "function" && matchMedia("(prefers-reduced-motion: reduce)").matches;

/** Which node on the real map plays each part of a lesson. Parts of the same kind take different nodes when the map has several. */
export function resolveRoles(lessonNodes: { id: string; kind: string; label: string }[], mapNodes: { id: string; kind: string }[]) {
  const used = new Map<string, number>(), out = new Map<string, string | null>();
  for (const ln of lessonNodes) {
    const kind = ln.kind === "ids" ? "ids" : ln.kind;
    const pool = mapNodes.filter((m) => m.kind === kind);
    if (!pool.length) { out.set(ln.id, null); continue; }
    const n = used.get(kind) ?? 0; used.set(kind, n + 1);
    out.set(ln.id, pool[Math.min(n, pool.length - 1)].id);
  }
  return out;
}

/** The picture of one phase on a particular map: overlay edges and node states, with the lesson parts that have no match listed. */
export function frameOf(phase: Phase, roles: Map<string, string | null>, lessonNodes: { id: string; label: string }[]): Frame {
  const edges: Frame["edges"] = [];
  phase.flows.forEach((f, i) => { const a = roles.get(f.from), b = roles.get(f.to); if (a && b && a !== b) edges.push({ id: `play-${i}`, source: a, target: b, tone: f.tone, label: f.label }); });
  const states: Frame["states"] = {};
  for (const [k, v] of Object.entries(phase.states ?? {})) { const m = roles.get(k); if (m) states[m] = v; }
  return { edges, states, missing: lessonNodes.filter((n) => !roles.get(n.id)).map((n) => n.label) };
}

/** Plays an attack lesson on the user's own network map: the same story, but along their actual links and devices. */
export function MapPlayback({ mapNodes, onFrame, onClose }: { mapNodes: { id: string; kind: string }[]; onFrame: (f: Frame | null) => void; onClose: () => void }) {
  const root = useRef<HTMLDivElement>(null);
  useEffect(() => { root.current?.scrollIntoView({ block: "start", behavior: reduced() ? "auto" : "smooth" }); }, []); // bring the map and the controls into view together
  const [lid, setLid] = useState(LESSONS[0].id);
  const [defended, setDefended] = useState(false);
  const [idx, setIdx] = useState(0);
  const [playing, setPlaying] = useState(() => !reduced());
  const lesson = LESSONS.find((l) => l.id === lid)!;
  const phases = defended ? lesson.defended.phases : lesson.phases;
  const phase = phases[Math.min(idx, phases.length - 1)];
  const last = idx >= phases.length - 1;
  // The parent hands over a fresh array every render; key on its content so a re-render does not restart the frame.
  const sig = mapNodes.map((n) => `${n.id}:${n.kind}`).join("|");
  // biome-ignore lint/correctness/useExhaustiveDependencies: sig is a trigger: the effect re-runs when it changes and does not read the value
  const roles = useMemo(() => resolveRoles(lesson.nodes, mapNodes), [lesson, sig]); // eslint-disable-line react-hooks/exhaustive-deps

  // biome-ignore lint/correctness/useExhaustiveDependencies: lid, defended is a trigger: the effect re-runs when it changes and does not read the value
  useEffect(() => { setIdx(0); setPlaying(!reduced()); }, [lid, defended]);
  // biome-ignore lint/correctness/useExhaustiveDependencies: idx is a trigger: the effect re-runs when it changes and does not read the value
  useEffect(() => {
    if (!playing) return;
    if (last) { setPlaying(false); return; }
    const t = setTimeout(() => setIdx((i) => i + 1), 5800);
    return () => clearTimeout(t);
  }, [playing, idx, last]);

  useEffect(() => { onFrame(frameOf(phase, roles, lesson.nodes)); }, [phase, roles, lesson, onFrame]);
  useEffect(() => () => onFrame(null), [onFrame]);

  const missing = lesson.nodes.filter((n) => !roles.get(n.id));
  return (
    <section ref={root} className="scroll-mt-20 border-b border-line bg-surface2 px-4 py-3 space-y-2.5" aria-label="Attack playback on this map">
      <div className="flex flex-wrap items-center gap-2">
        <select aria-label="Attack to play" value={lid} onChange={(e) => setLid(e.target.value)} className="h-8 rounded-lg border border-line bg-surface px-2 text-xs">{LESSONS.map((l) => <option key={l.id} value={l.id}>{l.title}</option>)}</select>
        <Segmented size="sm" value={defended ? "on" : "off"} onChange={(v) => setDefended(v === "on")} options={[{ value: "off", label: "No defences" }, { value: "on", label: "With defences" }]} />
        <Button size="sm" variant="ghost" icon={<SkipBack size={14} />} aria-label="Previous step" disabled={idx === 0} onClick={() => { setPlaying(false); setIdx((i) => Math.max(0, i - 1)); }} />
        {last ? <Button size="sm" variant="primary" icon={<RotateCcw size={13} />} onClick={() => { setIdx(0); setPlaying(true); }}>Replay</Button>
          : <Button size="sm" variant="primary" icon={playing ? <Pause size={13} /> : <Play size={13} />} onClick={() => setPlaying((p) => !p)}>{playing ? "Pause" : "Play"}</Button>}
        <Button size="sm" variant="ghost" icon={<SkipForward size={14} />} aria-label="Next step" disabled={last} onClick={() => { setPlaying(false); setIdx((i) => Math.min(phases.length - 1, i + 1)); }} />
        <button type="button" data-present="map-play-close" onClick={onClose} aria-label="Close playback" className="ml-auto size-8 grid place-items-center rounded-lg text-muted hover:bg-surface"><X size={15} /></button>
      </div>
      <div aria-live="polite">
        <div className="flex items-baseline gap-2"><span className="text-xs text-muted num">Step {idx + 1} of {phases.length}</span><span className="text-sm font-medium">{phase.title}</span></div>
        <p className="text-xs text-muted leading-relaxed mt-0.5 max-w-3xl">{phase.text}</p>
        {missing.length > 0 && <p className={cx("text-xs mt-1.5")}><span className="font-medium">Not on this map: </span><span className="text-muted">{missing.map((m) => m.label).join(", ")}. {missing.some((m) => /Aegis SIEM/.test(m.label)) ? "A map with no detection sensor is itself a finding." : "Those steps are skipped here."}</span></p>}
      </div>
    </section>
  );
}
