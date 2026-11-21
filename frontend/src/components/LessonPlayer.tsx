// biome-ignore-all lint/suspicious/noArrayIndexKey: these lists are built in place and never reordered or filtered while shown, and their items have no identity of their own, so the position is the key
import { useMutation } from "@tanstack/react-query";
import { ArrowRight, ExternalLink, FileDown, LayoutGrid, Pause, Play, Radar, RotateCcw, SkipBack, SkipForward, Volume2, VolumeX } from "lucide-react";
import { type KeyboardEvent as ReactKeyboardEvent, type PointerEvent as ReactPointerEvent, useEffect, useMemo, useRef, useState } from "react";
import { Link } from "react-router";
import { post } from "../lib/api";
import type { Flow, Lesson, LNode, NodeState, Phase } from "../lib/lessons";
import { fontOf, measure, wrap } from "../lib/textfit";
import { arrowStep, useArrangement } from "../lib/arrange";
import { H, LABEL_FONT_PX, LABEL_LINE, layoutNodes, NH, NW, placeLabels, route, W } from "../lib/stagelayout";
import { lessonCase } from "../lib/malwareCase";
import { CommandConsole } from "./CommandConsole";
import { type Led } from "./DeviceGlyph";
import { deviceTop, IsoDevice, isoKindFor } from "./IsoDevice";
import { DetailsMenu, loadChoices, saveChoices } from "./DetailsMenu";
import { ALL_ATTACK_DETAILS, type AttackDetails, layoutExtras, PACKET_LESSON } from "../lib/callouts";
import { Provenance } from "./Provenance";
import { AttackPathGraph } from "./AttackPathGraph";
import { Badge, bandTone, Button, Card, cx, Segmented, useToast } from "./ui";

const STATE: Record<NodeState, { ring: string; text: string; tone: string; led: Led }> = {
  ok: { ring: "var(--line)", text: "", tone: "", led: "ok" },
  warn: { ring: "var(--med)", text: "Under attack", tone: "var(--med)", led: "warn" },
  crit: { ring: "var(--crit)", text: "Compromised", tone: "var(--crit)", led: "crit" },
  blocked: { ring: "var(--low)", text: "Protected", tone: "var(--low)", led: "ok" },
  seen: { ring: "var(--brand)", text: "Watching", tone: "var(--brand)", led: "ok" },
};
const FLOW_COLOR = { normal: "var(--muted)", attack: "var(--crit)", blocked: "var(--low)", alert: "var(--brand)" } as const;
const ATTACK_ITEMS: { id: keyof AttackDetails; label: string; hint: string }[] = [
  { id: "tables", label: "Logs and evidence", hint: "The attacker's terminal, the victim's log and the Aegis rule, at each step" },
  { id: "links", label: "Protocols and ports", hint: "What runs on each link: HTTPS 443, SQL 3306, SMB 445" },
  { id: "technique", label: "ATT&CK technique", hint: "The MITRE technique, on the attacker" },
];
const reduced = () => typeof matchMedia === "function" && matchMedia("(prefers-reduced-motion: reduce)").matches;

export function Stage({ nodes: sketch, phase, defended: _defended, still = false, playing = true, allFlows, lesson, details }: { nodes: LNode[]; phase: Phase; defended: boolean; still?: boolean; playing?: boolean; allFlows?: Flow[]; lesson?: Lesson; details?: AttackDetails }) {
  const svgRef = useRef<SVGSVGElement>(null);
  // Pausing the lesson pauses the moving dots and the dashed flow too, so a paused diagram is really still (and uses no CPU).
  // biome-ignore lint/correctness/useExhaustiveDependencies: phase is a trigger: the effect re-runs when it changes and does not read the value
  useEffect(() => { const s = svgRef.current; if (!s || typeof s.pauseAnimations !== "function") return; if (playing) s.unpauseAnimations(); else s.pauseAnimations(); }, [playing, phase]);
  // The viewer can drag a device (or move it with the arrow keys); links, labels and the extras all re-lay themselves around it, and it is remembered.
  const arr = useArrangement(!still && lesson ? `lesson:${lesson.id}` : undefined);
  const nodes = useMemo(() => layoutNodes(sketch).map((n) => (arr.moved[n.id] ? { ...n, ...arr.moved[n.id] } : n)), [sketch, arr.moved]);
  const place = (id: string, x: number, y: number) => arr.move(id, Math.round(Math.min(W - NW / 2, Math.max(NW / 2, x))), Math.round(Math.min(H - NH / 2, Math.max(NH / 2, y))));
  const grab = (n: LNode) => (e: ReactPointerEvent) => {
    const svg = svgRef.current, m = svg?.getScreenCTM();
    if (still || !svg || !m || e.button !== 0) return;
    const at = (ev: { clientX: number; clientY: number }) => { const q = svg.createSVGPoint(); q.x = ev.clientX; q.y = ev.clientY; return q.matrixTransform(m.inverse()); };
    const a = at(e), dx = n.x - a.x, dy = n.y - a.y;
    e.preventDefault(); e.stopPropagation();
    const move = (ev: PointerEvent) => { const p = at(ev); place(n.id, p.x + dx, p.y + dy); };
    const up = () => { window.removeEventListener("pointermove", move); window.removeEventListener("pointerup", up); window.removeEventListener("pointercancel", up); };
    window.addEventListener("pointermove", move); window.addEventListener("pointerup", up); window.addEventListener("pointercancel", up);
  };
  const by = useMemo(() => new Map(nodes.map((n) => [n.id, n])), [nodes]);
  const motionOk = !reduced() && !still;
  const flows = useMemo(() => phase.flows.filter((f) => by.has(f.from) && by.has(f.to)), [phase, by]);
  // Links that would pass under a third device curve around it; every label is measured and given a spot that clears devices, markers and other labels.
  const routes = useMemo(() => flows.map((f) => route(by.get(f.from)!, by.get(f.to)!, f.tone, nodes.filter((n) => n.id !== f.from && n.id !== f.to))), [flows, by, nodes]);
  const spots = useMemo(() => placeLabels(nodes, flows, routes, (t) => measure(t, fontOf(LABEL_FONT_PX, 500))), [nodes, flows, routes]);
  const names = useMemo(() => new Map(nodes.map((n) => [n.id, wrap(n.label, NW - 8, fontOf(10.5, 500), 2)])), [nodes]);
  // The optional extras (logs, protocols and ports, the ATT&CK technique) are each given a clear spot, so turning them on never hides a device or a label.
  const extras = useMemo(() => (lesson && details ? layoutExtras({ lesson, phase, nodes, flows, routes, labelBoxes: spots.flatMap((sp) => (sp ? [sp.box] : [])), details }) : []), [lesson, details, phase, nodes, flows, routes, spots]);
  // Ambient background traffic: every link this lesson ever uses, quietly present the whole time, so the
  // diagram reads as a live network rather than only showing a link the instant it becomes part of the story.
  // The active step's own flows (drawn below, on top) are excluded here so nothing is drawn twice.
  const activeKeys = useMemo(() => new Set(flows.map((f) => `${f.from}>${f.to}`)), [flows]);
  const bg = useMemo(() => (allFlows ?? []).filter((f) => by.has(f.from) && by.has(f.to) && !activeKeys.has(`${f.from}>${f.to}`)), [allFlows, by, activeKeys]);
  const bgRoutes = useMemo(() => bg.map((f) => route(by.get(f.from)!, by.get(f.to)!, "normal", nodes.filter((n) => n.id !== f.from && n.id !== f.to))), [bg, by, nodes]);
  const drawing = (
    <svg ref={svgRef} viewBox={`0 0 ${W} ${H}`} className={cx("w-full h-auto", !still && "min-w-[560px]", !playing && "paused")} role="img" aria-label={`Diagram. ${phase.title}. ${phase.text}`}>
      <defs>
        {(["normal", "attack", "blocked", "alert"] as const).map((t) => (
          <marker key={t} id={`ah-${t}`} viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0 1l8 4-8 4z" fill={FLOW_COLOR[t]} /></marker>
        ))}
      </defs>
      {bg.map((f, i) => {
        const r = bgRoutes[i];
        return (
          <g key={`bg-${f.from}-${f.to}`} opacity={0.3}>
            <path d={r.d} stroke="var(--muted)" strokeWidth={1} fill="none" />
            {motionOk && <circle r="2" fill="var(--muted)"><animateMotion dur="3.4s" repeatCount="indefinite" path={r.d} /></circle>}
          </g>
        );
      })}
      {flows.map((f: Flow, i) => {
        const r = routes[i], spot = spots[i];
        return (
          <g key={`${phase.title}-${i}`} className="row-in">
            <path d={r.d} stroke={FLOW_COLOR[f.tone]} strokeWidth={f.tone === "normal" ? 1.5 : 2} fill="none" className={f.tone === "attack" ? "flow-fast" : f.tone === "alert" ? "flow" : undefined} markerEnd={r.blocked ? undefined : `url(#ah-${f.tone})`} />
            {r.blocked && <g transform={`translate(${r.end.x},${r.end.y})`}><circle r="9" fill="var(--surface)" stroke="var(--low)" strokeWidth="2" /><path d="M-3.5 -3.5l7 7M3.5 -3.5l-7 7" stroke="var(--low)" strokeWidth="2" strokeLinecap="round" /></g>}
            {motionOk && !r.blocked && [0, 0.5].map((o) => <circle key={o} r="3.2" fill={FLOW_COLOR[f.tone]}><animateMotion dur={f.tone === "attack" ? "1.1s" : "1.8s"} begin={`${o}s`} repeatCount="indefinite" path={r.d} /></circle>)}
            {f.label && spot && (
              <g transform={`translate(${spot.box.x},${spot.box.y})`}>
                <rect width={spot.box.w} height={spot.box.h} rx={Math.min(9, spot.box.h / 2)} fill="var(--surface)" stroke={FLOW_COLOR[f.tone]} strokeWidth="1" />
                {spot.lines.map((ln, k) => <text key={k} x={spot.box.w / 2} y={(spot.box.h - spot.lines.length * LABEL_LINE) / 2 + LABEL_LINE * (k + 1) - 2.5} textAnchor="middle" fontSize={LABEL_FONT_PX} fill="var(--ink)" fontWeight="500">{ln}</text>)}
              </g>
            )}
          </g>
        );
      })}
      {nodes.map((n) => {
        const st = STATE[phase.states?.[n.id] ?? "ok"];
        const lines = names.get(n.id) ?? [n.label];
        const y0 = lines.length > 1 ? 62 : 69; // two-line names start higher so the status line below never touches them
        const ik = isoKindFor(n.kind, n.label), top = deviceTop(ik), sc = Math.min(0.62, 50 / (top + 28));
        return (
          <g key={n.id} transform={`translate(${n.x - NW / 2},${n.y - NH / 2})`} onPointerDown={grab(n)} style={still ? undefined : { cursor: "grab", touchAction: "none" }}
            {...(still ? {} : { tabIndex: 0, role: "button", "aria-label": `${n.label}. Use the arrow keys to move it, Shift for bigger steps.`, onKeyDown: (e: ReactKeyboardEvent) => { const d = arrowStep(e, 6, 24); if (d) place(n.id, n.x + d.dx, n.y + d.dy); } })}>
            <rect width={NW} height={NH} rx="10" fill="var(--surface)" stroke={st.ring} strokeWidth={st.text ? 2 : 1} style={{ transition: "stroke 0.3s" }} />
            <g className="iso-stage" transform={`translate(${NW / 2},${(3 + top * sc).toFixed(1)}) scale(${sc.toFixed(3)})`}><IsoDevice kind={ik} led={st.led === "crit" || st.led === "warn" ? "bad" : "off"} /></g>
            {lines.map((ln, k) => <text key={k} x={NW / 2} y={y0 + k * 11} textAnchor="middle" fontSize="10.5" fontWeight="500" fill="var(--ink)">{ln}</text>)}
            <text x={NW / 2} y={NH - 6} textAnchor="middle" fontSize="9" fill={st.tone || "var(--muted)"} fontWeight="500">{st.text}</text>
          </g>
        );
      })}
      {extras.map((e, i) => {
        const tone = (t?: string) => (t === "bad" ? "var(--crit)" : t === "warn" ? "var(--med)" : t === "ok" ? "var(--low)" : "var(--ink)");
        if (e.kind === "table") return (
          <g key={`x${i}`} className="row-in" aria-hidden>
            {e.lead && <line x1={e.lead.x} y1={e.lead.y} x2={e.x + e.w / 2} y2={e.y + e.h / 2} stroke="var(--muted)" strokeWidth="1" strokeDasharray="2 3" opacity="0.7" />}
            <g transform={`translate(${e.x},${e.y})`}>
            <rect width={e.w} height={e.h} rx="6" fill="var(--surface)" stroke="var(--line)" strokeWidth="1.2" />
            <path d={`M0,19 L0,6 Q0,0 6,0 L${e.w - 6},0 Q${e.w},0 ${e.w},6 L${e.w},19 Z`} fill="var(--surface2)" />
            <text x="8" y="13" fontSize="10" fontWeight="700" fill="var(--ink)">{e.title}</text>
            {e.rows?.map((r, k) => <text key={k} x="8" y={32 + k * 13} fontSize="9.5" fill={tone(r.tone)} fontWeight={r.tone ? 650 : 400} className="font-mono">{r.text}</text>)}
            </g>
          </g>
        );
        if (e.kind === "pill") return (
          <g key={`x${i}`} transform={`translate(${e.x},${e.y})`} aria-hidden>
            <rect width={e.w} height={e.h} rx={e.h / 2} fill="var(--surface)" stroke={e.tone === "bad" ? "var(--crit)" : e.tone === "ok" ? "var(--low)" : "var(--line)"} strokeWidth="1.1" />
            <text x={e.w / 2} y={e.h / 2 + 3.4} textAnchor="middle" fontSize="9.5" fontWeight="600" fill="var(--ink)" className="font-mono">{e.text}</text>
          </g>
        );
        return (
          <g key={`x${i}`} transform={`translate(${e.x},${e.y})`} aria-hidden>
            <rect width={e.w} height={e.h} rx="4" fill="color-mix(in srgb, var(--crit) 10%, var(--surface))" stroke="var(--crit)" strokeWidth="1.1" />
            <text x={e.w / 2} y={e.h / 2 + 3.4} textAnchor="middle" fontSize="9.5" fontWeight="650" fill="var(--crit)" className="font-mono">{e.text}</text>
          </g>
        );
      })}
    </svg>
  );
  // On screen the drawing keeps a readable size and scrolls sideways on a narrow screen; on paper it simply scales to the page.
  if (still) return drawing;
  return (
    <div className="relative">
      <section className="overflow-x-auto" tabIndex={0} aria-label="Attack diagram, scrolls sideways on narrow screens">{drawing}</section>
      <div className="absolute top-1 right-1 flex items-center">
        {arr.arranged
          ? <Button size="sm" variant="ghost" icon={<LayoutGrid size={13} />} onClick={arr.reset} title="Put the devices back where they started">Reset layout</Button>
          : <span className="text-[11px] text-muted px-2 hidden sm:block">Drag a device to move it</span>}
      </div>
    </div>
  );
}

/** One console line. A freshly-added line (autoType) reveals character by character with a
 * blinking caret, like it is being typed or streamed in live; an already-settled line from an
 * earlier step renders instantly, so stepping forward never re-types the whole transcript. */
function TypedLine({ text, tone, delay, autoType }: { text: string; tone?: string; delay: number; autoType: boolean }) {
  const [shown, setShown] = useState(autoType ? "" : text);
  const [done, setDone] = useState(!autoType);
  useEffect(() => {
    if (!autoType) { setShown(text); setDone(true); return; }
    let cancelled = false;
    setShown(""); setDone(false);
    const perTick = Math.max(1, Math.ceil(text.length / 36)); // every line finishes in ~36 ticks, however long it is
    const tick = (i: number) => {
      if (cancelled) return;
      setShown(text.slice(0, i));
      if (i >= text.length) { setDone(true); return; }
      setTimeout(() => tick(i + perTick), 18);
    };
    const start = setTimeout(() => tick(perTick), delay);
    return () => { cancelled = true; clearTimeout(start); };
  }, [text, autoType, delay]);
  return (
    <div className={cx("whitespace-pre-wrap break-words", tone)}>
      {shown}{autoType && !done && <span className="caret">{"█"}</span>}
    </div>
  );
}

function Console({ title, rows, phaseIdx, tone }: { title: string; rows: { t: string; tone?: string; phase: number }[]; phaseIdx: number; tone: "atk" | "sys" }) {
  const box = useRef<HTMLDivElement>(null);
  // biome-ignore lint/correctness/useExhaustiveDependencies: phaseIdx is a trigger: the effect re-runs when it changes and does not read the value
  useEffect(() => { box.current?.scrollTo({ top: box.current.scrollHeight }); }, [phaseIdx, rows.length]);
  let newCount = 0;
  return (
    <div className="rounded-lg overflow-hidden border border-line min-w-0">
      <div className="px-3 h-7 flex items-center text-[11px] text-[#7d869a] bg-[#12151c] border-b border-[#242936] font-mono">{title}</div>
      <div ref={box} className="term px-3 py-2 h-[150px] overflow-y-auto" role="log" aria-label={title}>
        {rows.length === 0 && <div className="dim">{tone === "atk" ? "(nothing from the attacker yet)" : "(nothing logged yet)"}</div>}
        {rows.map((r, i) => {
          const isNew = r.phase === phaseIdx;
          const delay = isNew ? newCount++ * 160 : 0;
          return <TypedLine key={`${r.phase}-${i}`} text={r.t} tone={r.tone} delay={delay} autoType={isNew} />;
        })}
      </div>
    </div>
  );
}

/** One attack, played as a story on a small network: the cause, what happens step by step, what Aegis sees, and what would have stopped it. */
export function LessonPlayer({ lesson, canRun }: { lesson: Lesson; canRun: boolean }) {
  const toast = useToast();
  const [defended, setDefended] = useState(false);
  const [idx, setIdx] = useState(0);
  const [playing, setPlaying] = useState(() => !reduced());
  const [speak, setSpeak] = useState(false);
  const phases = defended ? lesson.defended.phases : lesson.phases;
  const phase = phases[Math.min(idx, phases.length - 1)];
  const last = idx >= phases.length - 1;
  const allFlows = useMemo(() => {
    const seen = new Map<string, Flow>();
    for (const p of phases) for (const f of p.flows) { const k = `${f.from}>${f.to}`; if (!seen.has(k)) seen.set(k, f); }
    return [...seen.values()];
  }, [phases]);
  // biome-ignore lint/correctness/useExhaustiveDependencies: lesson.id, defended is a trigger: the effect re-runs when it changes and does not read the value
  useEffect(() => { setIdx(0); setPlaying(!reduced()); }, [lesson.id, defended]);
  // biome-ignore lint/correctness/useExhaustiveDependencies: idx is a trigger: the effect re-runs when it changes and does not read the value
  useEffect(() => {
    if (!playing) return;
    if (last) { setPlaying(false); return; }
    const dwell = speak ? Math.max(5800, (phase.title.length + phase.text.length) * 68) : 5800; // leave time for the voice to finish
    const t = setTimeout(() => setIdx((i) => i + 1), dwell);
    return () => clearTimeout(t);
  }, [playing, idx, last, speak, phase]);
  // Read each step aloud with the browser's own voice when asked. Nothing is sent anywhere.
  // biome-ignore lint/correctness/useExhaustiveDependencies: idx, lesson.id, defended is a trigger: the effect re-runs when it changes and does not read the value
  useEffect(() => {
    if (!speak || typeof speechSynthesis === "undefined") return;
    speechSynthesis.cancel();
    speechSynthesis.speak(new SpeechSynthesisUtterance(`${phase.title}. ${phase.text}`));
    return () => speechSynthesis.cancel();
  }, [speak, idx, phase, lesson.id, defended]);

  const run = useMutation({ mutationFn: () => post("/api/siem/simulate", { scenario: lesson.scenario }), onSuccess: () => toast("Attack started. Alerts will appear on the SIEM page within seconds.", "ok"), onError: (e) => toast((e as Error).message, "error") });
  const [details, setDetailsRaw] = useState<AttackDetails>(() => loadChoices("aegis:attack-details", ALL_ATTACK_DETAILS));
  const setDetails = (d: AttackDetails) => { setDetailsRaw(d); saveChoices("aegis:attack-details", d); };
  const packetLesson = PACKET_LESSON[lesson.id];
  const upTo = phases.slice(0, idx + 1);
  const atkRows = upTo.flatMap((p, pi) => (p.attacker ?? []).map((l) => ({ ...l, phase: pi })));
  const sysRows = upTo.flatMap((p, pi) => (p.victim ?? []).map((l) => ({ ...l, phase: pi })));

  return (
    <div className="space-y-5">
      <Card className="p-5">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="min-w-0">
            <div className="flex items-center gap-2 flex-wrap"><h2 className="text-lg font-semibold tracking-tight">{lesson.title}</h2><Badge>{lesson.mitre}</Badge><Provenance kind="teaching" /></div>
            <p className="text-sm text-muted mt-1">{lesson.tagline}</p>
            {packetLesson && <Link to={`/protocols?p=${packetLesson}&g=attacks`} className="inline-flex items-center gap-1 text-xs text-brand hover:underline mt-1.5">See this attack as packets<ArrowRight size={12} /></Link>}
          </div>
          <Segmented size="sm" value={defended ? "on" : "off"} onChange={(v) => setDefended(v === "on")} options={[{ value: "off", label: "No defences" }, { value: "on", label: "With defences", present: "defences-on" }]} />
        </div>
        <div className="mt-4 rounded-lg bg-surface2 p-4">
          <div className="text-xs font-medium text-muted">{defended ? "What changes" : "Why it happens"}</div>
          <p className="text-sm font-medium mt-1">{defended ? lesson.defended.headline : lesson.cause.headline}</p>
          {!defended && <ul className="mt-2 space-y-1.5 text-sm text-muted list-disc pl-5">{lesson.cause.points.map((p) => <li key={p}>{p}</li>)}</ul>}
        </div>
      </Card>

      <div className="grid grid-cols-1 xl:grid-cols-[minmax(0,1.5fr)_minmax(0,1fr)] gap-5 items-start">
        <Card className="p-4 min-w-0">
          <Stage nodes={lesson.nodes} phase={phase} defended={defended} playing={playing} allFlows={allFlows} lesson={lesson} details={details} />
          <div className="mt-3 h-1 rounded-full bg-surface2 overflow-hidden" aria-hidden><div className="h-full bg-brand transition-all duration-500" style={{ width: `${((idx + 1) / phases.length) * 100}%` }} /></div>
          <div className="mt-3 flex items-center gap-2 flex-wrap">
            <Button size="sm" variant="ghost" onClick={() => { setPlaying(false); setIdx((i) => Math.max(0, i - 1)); }} disabled={idx === 0} icon={<SkipBack size={14} />} aria-label="Previous step" />
            {last ? <Button size="sm" variant="primary" icon={<RotateCcw size={14} />} onClick={() => { setIdx(0); setPlaying(true); }}>Replay</Button>
              : <Button size="sm" variant="primary" icon={playing ? <Pause size={14} /> : <Play size={14} />} onClick={() => setPlaying((p) => !p)}>{playing ? "Pause" : "Play"}</Button>}
            <Button size="sm" variant="ghost" onClick={() => { setPlaying(false); setIdx((i) => Math.min(phases.length - 1, i + 1)); }} disabled={last} icon={<SkipForward size={14} />} aria-label="Next step" />
            {typeof speechSynthesis !== "undefined" && <Button size="sm" variant={speak ? "primary" : "ghost"} aria-pressed={speak} aria-label={speak ? "Stop reading aloud" : "Read aloud"} title={speak ? "Stop reading aloud" : "Read each step aloud"} icon={speak ? <Volume2 size={14} /> : <VolumeX size={14} />} onClick={() => setSpeak((v) => !v)} />}
            <DetailsMenu className="ml-auto" items={ATTACK_ITEMS} value={details} onChange={setDetails} />
            <ol className="flex gap-1 flex-wrap" aria-label="Steps">
              {phases.map((p, i) => <li key={p.title}><button type="button" onClick={() => { setPlaying(false); setIdx(i); }} aria-current={i === idx ? "step" : undefined} title={p.title} className={cx("size-7 rounded-md text-xs font-medium num border", i === idx ? "bg-brand text-[var(--on-brand)] border-brand" : i < idx ? "bg-brand/10 text-brand border-brand/25" : "border-line text-muted hover:text-ink")}>{i + 1}</button></li>)}
            </ol>
          </div>
        </Card>

        <div className="space-y-4">
          <Card className="p-5" aria-live="polite">
            <div className="text-xs text-muted num">Step {idx + 1} of {phases.length}</div>
            <h3 className="text-base font-semibold mt-1">{phase.title}</h3>
            <p className="text-sm text-muted leading-relaxed mt-2">{phase.text}</p>
            {phase.aegis && (
              <div className="mt-4 rounded-lg border border-brand/30 bg-brand/5 p-3.5 row-in" key={phase.aegis.rule + idx}>
                <div className="flex items-center gap-2 text-xs font-medium text-brand"><Radar size={14} />Aegis raises an alert<Badge tone={bandTone(phase.aegis.sev)} className="ml-auto capitalize">{phase.aegis.sev}</Badge></div>
                <div className="text-sm font-medium mt-1.5">{phase.aegis.rule}</div>
                <p className="text-xs text-muted mt-1 leading-relaxed">{phase.aegis.text}</p>
              </div>
            )}
          </Card>
          <div className="grid sm:grid-cols-2 xl:grid-cols-1 gap-3">
            <Console title="attacker's screen" rows={atkRows} phaseIdx={idx} tone="atk" />
            <Console title="what the system logs" rows={sysRows} phaseIdx={idx} tone="sys" />
          </div>
        </div>
      </div>

      {/* The attack-path graph sits right after the live narrative, before the reference material
          below it (What stops it, artifacts) -- so the one thing worth seeing at a glance doesn't
          need four sections of scrolling past to reach. */}
      <AttackPathGraph lesson={lesson} defended={defended} step={idx} />

      <div className="grid md:grid-cols-[minmax(0,1.3fr)_minmax(0,1fr)] gap-5 items-start">
        <Card className="p-5">
          <h3 className="text-sm font-semibold">What stops it</h3>
          <ul className="mt-3 space-y-2.5">
            {lesson.controls.map((c) => (
              <li key={c.text} className="flex gap-3 text-sm"><Badge tone={c.kind === "prevent" ? "low" : c.kind === "detect" ? "brand" : "med"} className="capitalize shrink-0 h-5">{c.kind}</Badge><span className="text-muted leading-relaxed">{c.text}</span></li>
            ))}
          </ul>
          {lesson.legal && <p className="mt-4 pt-4 border-t border-line text-xs text-muted leading-relaxed"><span className="font-medium text-ink">Legal: </span>{lesson.legal}</p>}
        </Card>
        <Card className="p-5">
          <h3 className="text-sm font-semibold">See it in Aegis</h3>
          <p className="text-xs text-muted mt-1 leading-relaxed">{lesson.scenario ? "This button runs the same scenario through the real detection engine. Every event it makes is marked simulated." : "Take the lesson away as a handout."}</p>
          {lesson.scenario ? (<>
            <Button className="mt-3" variant="primary" icon={<Play size={14} />} loading={run.isPending} disabled={!canRun} onClick={() => run.mutate()}>Run this attack for real</Button>
            {!canRun && <p className="text-xs text-muted mt-2">Analysts and administrators can run it.</p>}
          </>) : <p className="text-xs text-muted mt-3 leading-relaxed">This one has no simulator scenario yet, because Aegis has no built-in rule for it. The lesson says where a custom rule or another control would catch it.</p>}
          <div className="mt-3"><a href={`/learn/print?lesson=${lesson.id}`} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1.5 text-xs text-brand hover:underline"><FileDown size={13} />Handout (print or save as PDF)</a></div>
          {lesson.attackLayer && (
            <div className="mt-3 pt-3 border-t border-line">
              <div className="text-xs font-medium">Open in the real MITRE ATT&amp;CK Navigator</div>
              <p className="text-xs text-muted mt-1 leading-relaxed">This lesson's techniques ({lesson.attackLayer.note}), as a layer file for the official tool{"—"}not a reimplementation.</p>
              <div className="mt-2 flex flex-wrap gap-x-4 gap-y-1">
                <a href={lesson.attackLayer.file} download className="inline-flex items-center gap-1 text-xs text-brand hover:underline">Download layer (.json)</a>
                <a href="https://mitre-attack.github.io/attack-navigator/" target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 text-xs text-brand hover:underline">Open ATT&amp;CK Navigator<ExternalLink size={11} /></a>
              </div>
              <p className="text-[11px] text-muted mt-1.5">In the Navigator: Open Existing Layer {"→"} Upload from local {"→"} pick the downloaded file.</p>
            </div>
          )}
          {(lesson.sigmaRule || lesson.stixBundle) && (
            <div className="mt-3 pt-3 border-t border-line flex flex-wrap gap-x-6 gap-y-3">
              {lesson.sigmaRule && (
                <div>
                  <div className="text-xs font-medium">Sigma rule</div>
                  <p className="text-xs text-muted mt-1 leading-relaxed max-w-xs">The custom rule this lesson calls for ({lesson.sigmaRule.note}), written the way an analyst actually would{"—"}real Sigma YAML, not reworded prose.</p>
                  <a href={lesson.sigmaRule.file} download className="inline-flex items-center gap-1 text-xs text-brand hover:underline mt-1">Download rule (.yml)</a>
                </div>
              )}
              {lesson.stixBundle && (
                <div>
                  <div className="text-xs font-medium">STIX 2.1 bundle</div>
                  <p className="text-xs text-muted mt-1 leading-relaxed max-w-xs">This case study's techniques and synthetic indicators ({lesson.stixBundle.note}), packaged the way threat intel is actually shared between teams.</p>
                  <a href={lesson.stixBundle.file} download className="inline-flex items-center gap-1 text-xs text-brand hover:underline mt-1">Download bundle (.json)</a>
                </div>
              )}
            </div>
          )}
          <div className="mt-4 flex flex-wrap gap-2">{lesson.look.map((l) => <Link key={l.to} to={l.to} className="inline-flex items-center gap-1 text-xs text-brand hover:underline">{l.label}<ArrowRight size={12} /></Link>)}</div>
        </Card>
      </div>

      <Card className="p-5">
        <div className="flex flex-wrap items-baseline justify-between gap-2">
          <h3 className="text-sm font-semibold">Terminal: commands for this lesson</h3>
          <Link to={`/malware?case=${lessonCase(lesson.id).id}`} className="inline-flex items-center gap-1 text-xs text-brand hover:underline">Full case: {lessonCase(lesson.id).label}<ArrowRight size={12} /></Link>
        </div>
        <p className="text-xs text-muted mt-1 mb-3 leading-relaxed">The commands a responder would use, by phase. Run one with Show in console, or type your own; pick the machine and the phase above.</p>
        <CommandConsole commands={lessonCase(lesson.id).commands} caseId={lessonCase(lesson.id).id} layout="split" title={lessonCase(lesson.id).label} />
      </Card>
    </div>
  );
}
