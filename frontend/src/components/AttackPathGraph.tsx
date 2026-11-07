import { Download, Eye, EyeOff, Info, Maximize2, Minimize2, Sparkles, TerminalSquare } from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import type { Core, ElementDefinition, LayoutOptions, NodeSingular } from "cytoscape";
import { profileOf, type Ctx } from "../lib/devices";
import type { Flow, Lesson, NodeState, Phase } from "../lib/lessons";
import { useTheme } from "../lib/state";
import type { NetEdge, NetFinding, NetNode } from "../lib/types";
import { DeviceGlyph } from "./DeviceGlyph";
import { Terminal } from "./Terminal";
import { Card, cx, Modal, Segmented, Tip } from "./ui";

/** Renders the same hand-drawn device glyph used on the real network map and in the lesson's own
 * step diagram, as a flat image Cytoscape can use for a node's background -- so a node here is a
 * database/server/firewall icon, not an undifferentiated circle. Cytoscape nodes live outside the
 * page's DOM/CSS, so `currentColor` and `var(--token)` (which the glyph normally relies on) are
 * baked to real hex values first; one render per distinct kind, not per node. */
function glyphDataUri(kind: string, inkHex: string, mutedHex: string): string {
  const svg = renderToStaticMarkup(DeviceGlyph({ kind, size: 64, led: "off", blink: false }))
    .replace("<svg ", '<svg xmlns="http://www.w3.org/2000/svg" ') // a standalone SVG document needs its own namespace; inline JSX never did
    .replace('stroke="currentColor"', `stroke="${inkHex}"`)
    .replace(/var\(--muted\)/g, mutedHex);
  return `data:image/svg+xml,${encodeURIComponent(svg)}`;
}

const CONSOLE_SUGGEST: Record<string, string[]> = {
  netos: ["enable", "sh ip int br", "show running-config", "audit"],
  linux: ["ls -la", "ss -tlnp", "cat /opt/app/config.yml", "cat /var/log/auth.log | grep Failed", "audit"],
  sql: ["sudo mysql", "ss -tlnp", "cat /opt/app/config.yml | grep password", "audit"],
  windows: ["ipconfig", "netstat -an", "tasklist", "dir", "audit"],
  cloud: ["aws s3 ls", "aws iam get-account-summary", "audit"],
  gateway: ["gw status", "gw tail", "audit"],
  attacker: ["nmap all", "nmap -sV all", "help"],
};

/** Turns a lesson's own nodes and every flow it ever uses (undefended + defended) into the same
 * Ctx shape the real Network map feeds its device-profile engine and Terminal with -- so a node
 * here gets a genuine, typeable console (lib/shell.ts), not a second, weaker console system.
 * Every lesson node kind (internet/endpoint/server/database/cloud/web/firewall/ids) already
 * matches a real device spec, so nothing new had to be added there either. Nodes that end up
 * "crit" anywhere in the undefended run are flagged, so their console shows the realistic,
 * outdated firmware/CVEs a compromised box like that would actually be running. */
function lessonCtx(lesson: Lesson, nodeId: string): Ctx {
  const nodes: NetNode[] = lesson.nodes.map((n) => ({ id: n.id, label: n.label.replace(/\n/g, " "), kind: n.kind, zone: "case", x: n.x, y: n.y }));
  const seen = new Set<string>();
  const edges: NetEdge[] = [];
  for (const p of [...lesson.phases, ...lesson.defended.phases]) {
    for (const f of p.flows) {
      const key = `${f.from}>${f.to}`;
      if (seen.has(key)) continue;
      seen.add(key);
      edges.push({ id: key, src: f.from, dst: f.to, proto: "tcp", port: 0 });
    }
  }
  const crit = new Set<string>();
  for (const p of lesson.phases) for (const [id, st] of Object.entries(p.states ?? {})) if (st === "crit") crit.add(id);
  const findings: NetFinding[] = [...crit].map((id) => ({ severity: "high", title: "Compromised in this case study", why: "", fix: "", controls: [], nodes: [id], risks: [] }));
  return { node: nodes.find((n) => n.id === nodeId) ?? nodes[0], nodes, edges, findings, kinds: {}, zones: { case: "Case study network" } };
}

/**
 * A BloodHound-style attack-path graph: just the compromise chain (who reached whom, and how),
 * not the full curated network map. Built with Cytoscape.js (loaded on demand, not in the main
 * bundle) because it ships real graph layouts -- React Flow, used by the main network map, is
 * built for editing a graph a person laid out by hand, not for auto-arranging one.
 *
 * Three lenses on the same data (Map / Tree / Mesh), a "Follow step" mode that grows the graph
 * as the lesson plays rather than always showing the finished chain, a resize handle on the
 * inline card (same drag pattern as the device Terminal), an Expand button that opens the same
 * graph larger in the shared Modal, and clicking a node shows what it was involved in.
 */

type Mode = "map" | "tree" | "mesh";
const MODES: { value: Mode; label: string }[] = [{ value: "map", label: "Map" }, { value: "tree", label: "Tree" }, { value: "mesh", label: "Mesh" }];
const SCOPES: { value: "full" | "step"; label: string }[] = [{ value: "full", label: "Full chain" }, { value: "step", label: "Follow step" }];

const PALETTE = {
  dark: { brand: "#7a9bff", crit: "#f0575e", low: "#3fbf86", med: "#e3b341", muted: "#8c94a8", ink: "#e9ebf1", surface: "#12151c", line: "#242936" },
  light: { brand: "#2d58e0", crit: "#c42a32", low: "#0f6a40", med: "#7f5800", muted: "#5f6878", ink: "#12151c", surface: "#ffffff", line: "#e3e6ec" },
};
const reducedMotion = () => typeof matchMedia === "function" && matchMedia("(prefers-reduced-motion: reduce)").matches;
const TONE_RANK: Record<Flow["tone"], number> = { normal: 0, blocked: 1, alert: 2, attack: 3 };
const BORDER_W: Record<NodeState, number> = { ok: 2, seen: 2.5, blocked: 2.5, warn: 3, crit: 4 };
const STATE_RANK: Record<NodeState, number> = { ok: 0, seen: 1, blocked: 1, warn: 2, crit: 3 };
const STATE_TEXT: Record<NodeState, string> = { ok: "Untouched", warn: "Under attack", crit: "Compromised", blocked: "Protected", seen: "Watching" };

/** Flattens the given phases' flows/states into one deduped compromise-chain graph: the worst
 * tone seen on each edge, the worst state seen on each node, and which phase titles touched it. */
function buildGraph(phases: Phase[]) {
  const nodeIds = new Set<string>();
  const edges = new Map<string, Flow>();
  const worst: Partial<Record<string, NodeState>> = {};
  const involvedIn: Record<string, Set<string>> = {};
  const touch = (id: string, title: string) => {
    nodeIds.add(id);
    if (!involvedIn[id]) involvedIn[id] = new Set();
    involvedIn[id].add(title);
  };
  for (const p of phases) {
    for (const f of p.flows) {
      touch(f.from, p.title); touch(f.to, p.title);
      const key = `${f.from}>${f.to}`;
      const prev = edges.get(key);
      if (!prev || TONE_RANK[f.tone] > TONE_RANK[prev.tone]) edges.set(key, f);
    }
    for (const [id, st] of Object.entries(p.states ?? {})) {
      touch(id, p.title);
      if (!worst[id] || STATE_RANK[st] > STATE_RANK[worst[id] as NodeState]) worst[id] = st;
    }
  }
  return { nodeIds: [...nodeIds], edges: [...edges.values()], worst, involvedIn };
}

function layoutFor(mode: Mode, pos: (id: string) => { x: number; y: number }): LayoutOptions {
  if (mode === "tree") return { name: "breadthfirst", directed: true, roots: "#atk", spacingFactor: 1.35, animate: true, animationDuration: 450, fit: true, padding: 30 } as LayoutOptions;
  if (mode === "mesh") return { name: "cose", animate: true, animationDuration: 500, idealEdgeLength: 90, nodeRepulsion: 9000, randomize: false, fit: true, padding: 30 } as unknown as LayoutOptions;
  return { name: "preset", positions: (n: NodeSingular) => pos(n.id()), animate: true, animationDuration: 450, fit: true, padding: 30 } as LayoutOptions;
}

export type Selection = { kind: "node"; id: string } | { kind: "edge"; from: string; to: string; tone: Flow["tone"] };
interface CanvasProps {
  lesson: Lesson; phases: Phase[]; mode: Mode; height: number; hideHeld: boolean; sweep: boolean;
  describedBy: string; exportRef: React.RefObject<(() => void) | null>; onSelect: (sel: Selection | null) => void;
}

/** Owns the Cytoscape instance's whole lifecycle. A fresh instance per mount keeps the inline
 * card and the expanded modal from ever running two instances against the same data at once. */
function GraphCanvas({ lesson, phases, mode, height, hideHeld, sweep, describedBy, exportRef, onSelect }: CanvasProps) {
  const { theme } = useTheme();
  const hostRef = useRef<HTMLDivElement>(null);
  const cyRef = useRef<Core | null>(null);
  const [ready, setReady] = useState(false);

  // biome-ignore lint/correctness/useExhaustiveDependencies: lesson.id/theme/phases/hideHeld are the trigger (onSelect is stable); mode changes are handled by the effect below
  useEffect(() => {
    let disposed = false;
    setReady(false);
    (async () => {
      const { default: cytoscape } = await import("cytoscape");
      if (disposed || !hostRef.current) return;

      const c = PALETTE[theme];
      const toneColor: Record<Flow["tone"], string> = { attack: c.crit, blocked: c.low, alert: c.brand, normal: c.muted };
      const stateColor: Record<NodeState, string> = { ok: c.line, warn: c.med, crit: c.crit, blocked: c.low, seen: c.brand };
      const { nodeIds, edges, worst } = buildGraph(phases);
      const touched = new Set(nodeIds); // includes the attacker itself (a flow endpoint, never a severity state) -- "worst" alone would wrongly call it held
      const byId = new Map(lesson.nodes.map((n) => [n.id, n]));
      const pos = (id: string) => { const n = byId.get(id); return n ? { x: n.x * 1.3, y: n.y * 1.3 } : { x: 0, y: 0 }; };

      // Every real node from the lesson's own topology is shown, not only the ones a flow touches
      // -- the same choice Wiz's Security Graph and AWS Security Hub's attack-path view make: keep
      // the untouched, "held" nodes in view (faded, below) rather than cut them from the picture,
      // since "this was never reachable" is as much the point as "this was".
      const shownNodes = hideHeld ? lesson.nodes.filter((n) => touched.has(n.id)) : lesson.nodes;
      const elements: ElementDefinition[] = [
        ...shownNodes.map((n) => ({ data: { id: n.id, kind: n.kind, label: n.label.replace(/\n/g, " ") }, position: pos(n.id) })),
        ...edges.map((e, i) => ({ data: { id: `e${i}`, source: e.from, target: e.to, tone: e.tone } })),
      ];
      const glyphCache = new Map<string, string>();
      const glyphFor = (kind: string) => {
        let uri = glyphCache.get(kind);
        if (!uri) { uri = glyphDataUri(kind, c.ink, c.muted); glyphCache.set(kind, uri); }
        return uri;
      };

      // Cytoscape adds a <style> element (one rule: position: relative on its container) when it starts, and the page's security policy refuses
      // a style element without a nonce. It skips that step if an element with its id already exists, and index.css carries the same rule.
      if (!document.getElementById("__________cytoscape_stylesheet")) { const marker = document.createElement("meta"); marker.id = "__________cytoscape_stylesheet"; document.head.appendChild(marker); }
      const cy = cytoscape({
        container: hostRef.current,
        elements,
        style: [
          { selector: "node", style: {
            "background-color": c.surface, "background-image": (ele) => glyphFor(ele.data("kind")), "background-fit": "contain", "background-clip": "none",
            "background-width": "72%", "background-height": "72%", "overlay-shape": "ellipse",
            // severity is colour-coded AND sized, so it still reads for colour-blind viewers: a
            // thicker ring on its own says "worse", the way AWS Security Hub's attack-path view
            // sizes its severity markers rather than relying on hue alone.
            "border-width": (ele) => BORDER_W[(worst[ele.id()] ?? "ok") as NodeState],
            "border-color": (ele) => stateColor[(worst[ele.id()] ?? "ok") as NodeState], shape: "ellipse",
            // nodes nothing in this chain ever reaches recede instead of disappearing -- "held"
            // is as much the point as "compromised" (Wiz's Security Graph, AWS's attack-path view).
            opacity: (ele: NodeSingular) => (touched.has(ele.id()) ? 1 : 0.4),
            label: "data(label)", color: c.ink, "font-size": 9.5, "text-valign": "bottom", "text-margin-y": 6,
            width: 38, height: 38, "text-wrap": "wrap", "text-max-width": "78px", "text-halign": "center",
          } },
          { selector: "node:selected", style: { "border-width": 4, opacity: 1, "overlay-opacity": 0.12, "overlay-color": c.brand } },
          { selector: "edge", style: {
            width: 2, "curve-style": "bezier", "target-arrow-shape": "triangle", "arrow-scale": 1.1,
            "line-color": (ele) => toneColor[ele.data("tone") as Flow["tone"]],
            "target-arrow-color": (ele) => toneColor[ele.data("tone") as Flow["tone"]],
            "line-style": (ele) => (ele.data("tone") === "blocked" ? "dashed" : "solid"),
          } },
          // attack/alert edges get a travelling dash pattern (the loop below animates its offset) -- live
          // traffic on the line it's actually happening on, not just a static arrow.
          { selector: 'edge[tone="attack"], edge[tone="alert"]', style: { "line-dash-pattern": [7, 5] } },
        ],
        layout: layoutFor(mode, pos),
        wheelSensitivity: 0.25,
        minZoom: 0.3,
        maxZoom: 2.5,
      });
      cy.on("tap", "node", (e) => onSelect({ kind: "node", id: e.target.id() }));
      cy.on("tap", "edge", (e) => onSelect({ kind: "edge", from: e.target.data("source"), to: e.target.data("target"), tone: e.target.data("tone") }));
      cy.on("tap", (e) => { if (e.target === cy) onSelect(null); });
      setReady(true);

      // Level-of-detail labels (the fix Neo4j's own D3-to-PIXI scaling writeup landed on for a
      // cluttered graph): edges and icons always show; text labels only once you're at least at
      // the view's own natural "fit" zoom, so zooming further out (Mesh especially, with more
      // nodes spread wider) declutters instead of overlapping.
      let fitZoom = cy.zoom();
      const applyLod = () => { cy.nodes().style("text-opacity", cy.zoom() >= fitZoom * 0.92 ? 1 : 0); };
      cy.on("layoutstop", () => { fitZoom = cy.zoom(); applyLod(); });
      cy.on("zoom", applyLod);
      applyLod();

      // Marching-ants flow on the live edges, and a pulsing red halo on every compromised node --
      // the same "this is happening right now" read the Stage diagram gives with moving dots and
      // flow-fast dashes, done here with Cytoscape's own canvas style, not CSS (there's no DOM to
      // style: the graph is drawn to a <canvas>). Off entirely for prefers-reduced-motion.
      const live = cy.edges('[tone="attack"], [tone="alert"]');
      const crit = cy.nodes().filter((n) => (worst[n.id()] ?? "ok") === "crit");
      let raf = 0;
      if (!reducedMotion() && (live.length > 0 || crit.length > 0)) {
        let t = 0;
        const tick = () => {
          t += 1;
          live.style("line-dash-offset", -(t % 48));
          const pulse = 0.1 + 0.22 * (0.5 + 0.5 * Math.sin(t / 22));
          crit.style({ "overlay-opacity": pulse, "overlay-color": c.crit, "overlay-padding": 6 });
          raf = requestAnimationFrame(tick);
        };
        raf = requestAnimationFrame(tick);
      }
      cyRef.current = cy;
      (cy as Core & { _stopMotion?: () => void })._stopMotion = () => cancelAnimationFrame(raf);
      exportRef.current = () => {
        const uri = cy.png({ full: true, scale: 2, bg: c.surface });
        const a = document.createElement("a");
        a.href = uri;
        a.download = `attack-path-${lesson.id}.png`;
        a.click();
      };
    })();
    return () => {
      disposed = true;
      (cyRef.current as (Core & { _stopMotion?: () => void }) | null)?._stopMotion?.();
      cyRef.current?.destroy();
      cyRef.current = null;
      exportRef.current = null;
    };
  }, [lesson.id, phases, theme, hideHeld]);

  useEffect(() => {
    if (!cyRef.current) return;
    const byId = new Map(lesson.nodes.map((n) => [n.id, n]));
    const pos = (id: string) => { const n = byId.get(id); return n ? { x: n.x * 1.3, y: n.y * 1.3 } : { x: 0, y: 0 }; };
    cyRef.current.layout(layoutFor(mode, pos)).run();
  }, [mode, lesson.nodes]);

  // Keeps Cytoscape's canvas in step with its container, so dragging the resize handle (or the
  // modal opening at a different size) does not leave the drawing stuck at its old dimensions.
  useEffect(() => {
    if (!hostRef.current) return;
    const ro = new ResizeObserver(() => cyRef.current?.resize());
    ro.observe(hostRef.current);
    return () => ro.disconnect();
  }, []);

  return (
    <div className="relative rounded-lg border border-line overflow-hidden" style={{ height }} role="img" aria-label={`Attack path graph for ${lesson.title}`} aria-describedby={describedBy}>
      <div className="graph-grid absolute inset-0" aria-hidden />
      {sweep && <div className="graph-sweep" aria-hidden />}
      <div ref={hostRef} className="relative w-full h-full" />
      {!ready && <div className="absolute inset-0 grid place-items-center text-xs text-muted">Loading graph engine{"…"}</div>}
    </div>
  );
}

const LEGEND: { label: string; color: "crit" | "low" | "brand" | "muted" }[] = [
  { label: "attack", color: "crit" }, { label: "blocked", color: "low" }, { label: "alert", color: "brand" }, { label: "normal", color: "muted" },
];
const EDGE_TONE_NOTE: Record<Flow["tone"], string> = {
  attack: "Live at this step — the marching dashes above are this link actually in use.",
  blocked: "Attempted and refused — no route, a different credential, or a control that held.",
  alert: "A detection or response action, not an attacker move.",
  normal: "Ordinary traffic the attacker's path happened to pass through.",
};

export function AttackPathGraph({ lesson, defended, step }: { lesson: Lesson; defended: boolean; step: number }) {
  const [mode, setMode] = useState<Mode>("tree");
  const [scope, setScope] = useState<"full" | "step">("full");
  const [h, setH] = useState(380);
  const [expanded, setExpanded] = useState(false);
  const [selection, setSelection] = useState<Selection | null>(null);
  const [hideHeld, setHideHeld] = useState(false);
  // The command-center pattern real SOC tools follow keeps ambient motion for browsing, off during
  // active analysis: on by default for "Full chain" (looking the story over), off for "Follow step"
  // (working through it). A user who explicitly flips it keeps their own choice either way.
  const [sweepManual, setSweepManual] = useState<boolean | null>(null);
  const sweep = sweepManual ?? scope === "full";
  const inlineExportRef = useRef<(() => void) | null>(null);
  const modalExportRef = useRef<(() => void) | null>(null);
  const describedBy = `attack-path-desc-${lesson.id}`;
  const allPhases = defended ? lesson.defended.phases : lesson.phases;
  const phases = scope === "step" ? allPhases.slice(0, step + 1) : allPhases;
  const byId = useMemo(() => new Map(lesson.nodes.map((n) => [n.id, n])), [lesson.nodes]);
  const { nodeIds, edges: allEdges, worst, involvedIn } = useMemo(() => buildGraph(phases), [phases]);
  const shownForA11y = useMemo(() => {
    const touched = new Set(nodeIds);
    const nodes = (hideHeld ? lesson.nodes.filter((n) => touched.has(n.id)) : lesson.nodes);
    return { nodes, edges: allEdges };
  }, [nodeIds, allEdges, hideHeld, lesson.nodes]);

  // Grab and drag the bottom edge to resize, exactly like the device console's own resize handle.
  const grow = (e: React.PointerEvent) => {
    const sy = e.clientY - h;
    const el = e.currentTarget as HTMLElement;
    el.setPointerCapture(e.pointerId);
    const move = (m: PointerEvent) => setH(Math.min(800, Math.max(260, m.clientY - sy)));
    const up = () => { el.removeEventListener("pointermove", move); el.removeEventListener("pointerup", up); };
    el.addEventListener("pointermove", move); el.addEventListener("pointerup", up);
  };

  const [consoleNode, setConsoleNode] = useState<string | null>(null);
  const selNode = selection?.kind === "node" ? byId.get(selection.id) : null;
  const detail = selection && (
    selection.kind === "node" ? (
      <div className="mt-2 rounded-lg border border-line bg-surface2 p-3 text-xs">
        <div className="flex items-center justify-between gap-2 flex-wrap">
          <span className="font-medium text-ink">{selNode?.label.replace(/\n/g, " ") ?? selection.id}</span>
          <div className="flex items-center gap-3">
            <span className="text-muted">{STATE_TEXT[(worst[selection.id] ?? "ok") as NodeState]}</span>
            <button type="button" onClick={() => { setExpanded(false); setConsoleNode(selection.id); }} className="inline-flex items-center gap-1.5 text-brand hover:underline"><TerminalSquare size={13} />Open console</button>
          </div>
        </div>
        <div className="text-muted mt-1">Involved in: {[...(involvedIn[selection.id] ?? [])].join(" • ") || "nothing in this chain"}</div>
      </div>
    ) : (
      <div className="mt-2 rounded-lg border border-line bg-surface2 p-3 text-xs">
        <div className="flex items-center justify-between gap-2 flex-wrap">
          <span className="font-medium text-ink">{(byId.get(selection.from)?.label ?? selection.from).replace(/\n/g, " ")} {"→"} {(byId.get(selection.to)?.label ?? selection.to).replace(/\n/g, " ")}</span>
          <span className="text-muted capitalize">{selection.tone}</span>
        </div>
        <div className="text-muted mt-1">{EDGE_TONE_NOTE[selection.tone]}</div>
      </div>
    )
  );
  const consoleCtx = useMemo(() => (consoleNode ? lessonCtx(lesson, consoleNode) : null), [lesson, consoleNode]);
  const consoleProfile = useMemo(() => (consoleCtx ? profileOf(consoleCtx) : null), [consoleCtx]);

  const controls = (
    <div className="flex items-center justify-between mb-3 flex-wrap gap-2">
      <div className="min-w-0">
        <h3 className="text-sm font-semibold">Attack path</h3>
        <p className="text-xs text-muted mt-0.5">Just the compromise chain, laid out three ways. Click a node or a link for detail.</p>
      </div>
      <div className="flex items-center gap-2.5 flex-wrap min-w-0 max-w-full">
        <div className="flex items-center gap-2 flex-wrap">
          <Segmented size="sm" value={scope} onChange={setScope} options={SCOPES} />
          <Segmented size="sm" value={mode} onChange={setMode} options={MODES} />
          <Tip label={<div className="max-w-[220px] space-y-1"><p><b>Map</b> — the lesson's own curated layout.</p><p><b>Tree</b> — a breadthfirst kill chain, rooted at the attacker.</p><p><b>Mesh</b> — force-directed; nodes cluster by how connected they are.</p></div>}>
            <span className="size-7 grid place-items-center rounded-lg border border-line text-muted"><Info size={13} /></span>
          </Tip>
        </div>
        <div className="w-px h-5 bg-line" aria-hidden />
        <div className="flex items-center gap-2">
          <button type="button" onClick={() => setHideHeld((v) => !v)} title={hideHeld ? "Show held nodes" : "Hide nodes nothing in this chain ever reaches"}
            aria-pressed={hideHeld} className={cx("size-7 grid place-items-center rounded-lg border", hideHeld ? "border-brand text-brand bg-brand/10" : "border-line text-muted hover:text-ink hover:bg-surface2")}>
            {hideHeld ? <EyeOff size={14} /> : <Eye size={14} />}
          </button>
          <button type="button" onClick={() => setSweepManual((v) => !(v ?? sweep))} title={sweep ? "Turn off the background sweep" : "Turn on the background sweep"}
            aria-pressed={sweep} className={cx("size-7 grid place-items-center rounded-lg border", sweep ? "border-brand text-brand bg-brand/10" : "border-line text-muted hover:text-ink hover:bg-surface2")}>
            <Sparkles size={14} />
          </button>
        </div>
        <div className="w-px h-5 bg-line" aria-hidden />
        <div className="flex items-center gap-2">
          <button type="button" onClick={() => inlineExportRef.current?.()} title="Save as image (.png)" className="size-7 grid place-items-center rounded-lg border border-line text-muted hover:text-ink hover:bg-surface2"><Download size={14} /></button>
          <button type="button" onClick={() => setExpanded(true)} title="Expand" className="size-7 grid place-items-center rounded-lg border border-line text-muted hover:text-ink hover:bg-surface2"><Maximize2 size={14} /></button>
        </div>
      </div>
    </div>
  );
  const legend = (
    <div className="flex items-center gap-3 mt-2 text-[11px] text-muted flex-wrap">
      {LEGEND.map((l) => <span key={l.label} className="inline-flex items-center gap-1.5"><i className={cx("inline-block w-3 h-0.5", l.color === "crit" ? "bg-crit" : l.color === "low" ? "bg-low" : l.color === "brand" ? "bg-brand" : "bg-muted")} />{l.label}</span>)}
      <span className="ml-1">{"•"} node ring = how it ended up (grey/amber/blue/green/red)</span>
    </div>
  );

  return (
    <Card className="p-4">
      {controls}
      <GraphCanvas lesson={lesson} phases={phases} mode={mode} height={h} hideHeld={hideHeld} sweep={sweep} describedBy={describedBy} exportRef={inlineExportRef} onSelect={setSelection} />
      <ul id={describedBy} className="sr-only">
        {shownForA11y.nodes.map((n) => <li key={n.id}>{n.label.replace(/\n/g, " ")}: {STATE_TEXT[(worst[n.id] ?? "ok") as NodeState]}</li>)}
        {shownForA11y.edges.map((e) => <li key={`${e.from}>${e.to}`}>{(byId.get(e.from)?.label ?? e.from).replace(/\n/g, " ")} to {(byId.get(e.to)?.label ?? e.to).replace(/\n/g, " ")}: {e.tone}</li>)}
      </ul>
      {/* biome-ignore lint/a11y/useSemanticElements: a draggable splitter has no native element; role=separator with an orientation is the standard pattern */}
      <div role="separator" aria-orientation="horizontal" aria-label="Drag to resize the graph" title="Drag to resize" onPointerDown={grow} onDoubleClick={() => setH(380)}
        className="h-2.5 cursor-row-resize grid place-items-center touch-none"><span className="block w-8 h-0.5 rounded bg-line" /></div>
      {legend}
      {detail}

      <Modal open={expanded} onClose={() => setExpanded(false)} title={`Attack path — ${lesson.title}`} width={1200}>
        <div className="flex items-center justify-between mb-3 gap-2 flex-wrap">
          <Segmented size="sm" value={scope} onChange={setScope} options={SCOPES} />
          <Segmented size="sm" value={mode} onChange={setMode} options={MODES} />
          <div className="flex items-center gap-3">
            <button type="button" onClick={() => modalExportRef.current?.()} title="Save as image (.png)" className="inline-flex items-center gap-1.5 text-xs text-muted hover:text-ink"><Download size={13} />Save as image</button>
            <button type="button" onClick={() => setExpanded(false)} className="inline-flex items-center gap-1.5 text-xs text-muted hover:text-ink"><Minimize2 size={13} />Collapse</button>
          </div>
        </div>
        {expanded && <GraphCanvas lesson={lesson} phases={phases} mode={mode} height={Math.min(640, window.innerHeight * 0.65)} hideHeld={hideHeld} sweep={sweep} describedBy={describedBy} exportRef={modalExportRef} onSelect={setSelection} />}
        {legend}
        {detail}
      </Modal>

      {consoleCtx && consoleProfile && (
        <Modal open={!!consoleNode} onClose={() => setConsoleNode(null)} title={`Console — ${consoleCtx.node.label}`} width={760}>
          <p className="text-xs text-muted -mt-2 mb-3">A real, typeable console (the same engine as the Network map's device lab), answering as this node's kind really would. Nothing runs anywhere and nothing leaves the browser.</p>
          <Terminal ctx={consoleCtx} profile={consoleProfile} suggest={CONSOLE_SUGGEST[consoleProfile.family] ?? []} height={320} />
        </Modal>
      )}
    </Card>
  );
}
