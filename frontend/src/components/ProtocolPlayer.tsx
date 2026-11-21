// biome-ignore-all lint/suspicious/noArrayIndexKey: these lists are built in place and never reordered or filtered while shown, and their items have no identity of their own, so the position is the key
import { useMutation } from "@tanstack/react-query";
import { Columns2, Download, Maximize2, Minus, Network, Pause, Play, Plus, LayoutGrid, RotateCcw, ShieldAlert, SkipBack, SkipForward, Waypoints } from "lucide-react";
import { memo, useCallback, useEffect, useMemo, useReducer, useRef, useState } from "react";
import { frameLen, type Pkt, type Protocol } from "../lib/protocols";
import { frameBytes, layerBytes } from "../lib/wire";
import { hasKeys, KeyMeter } from "./KeyMeter";
import { ALL_DETAILS, type DetailOpts, type Playback, ProtocolStage, routeLength, routeNodes } from "./ProtocolStage";
import { SequenceView } from "./SequenceView";
import { post } from "../lib/api";
import { buildPcap, downloadPcap } from "../lib/pcap";
import { protoColor, protocolsIn } from "../lib/protocolcolors";
import { DetailsMenu, loadChoices, saveChoices } from "./DetailsMenu";
import { Button, cx, Segmented, useToast } from "./ui";

/** The extra details the stage can show, and what each one is. The viewer picks which; the choice is remembered. */
const DETAILS: { id: keyof DetailOpts; label: string; hint: string }[] = [
  { id: "card", label: "Packet card", hint: "Protocol, size, who to whom, the decoded line and its layers" },
  { id: "states", label: "Device states", hint: "SYN-SENT, port blocked, tunnel up" },
  { id: "tables", label: "Tables on devices", hint: "ARP cache, NAT table, DNS cache, key store, counters" },
  { id: "ttl", label: "TTL at each router", hint: "The number dropping by one at every hop" },
  { id: "links", label: "Link labels", hint: "The transport and ports on the link, like UDP 53 or TCP 443" },
  { id: "keys", label: "Key progress", hint: "No keys, keys agreed, encrypted" },
];
const loadDetails = (): DetailOpts => loadChoices("aegis:protocol-details", ALL_DETAILS);
const BOX_MIN = 240, BOX_MAX = 1200, BOX_DEFAULT = 420;
const FLIGHT_MIN = 0.8, FLIGHT_MAX = 2.1, GAP = 0.5, STEP_GAP = 1.5;
const reduced = () => typeof matchMedia === "function" && matchMedia("(prefers-reduced-motion: reduce)").matches;

const OSI: [2 | 3 | 4 | 7, string][] = [[7, "Application"], [4, "Transport"], [3, "Network"], [2, "Link"]];
const tint = (i: number) => `color-mix(in srgb, var(--brand) ${6 + i * 6}%, transparent)`;

export function ProtocolPlayer({ proto: base, canRun = false }: { proto: Protocol; canRun?: boolean }) {
  // Devices can be dragged to where the viewer wants them, and so can the packet card. Everything is drawn from the moved copy.
  const [moved, setMoved] = useState<Record<string, { x: number; y: number }>>({});
  const [cardOff, setCardOff] = useState({ x: 0, y: 0 });
  const proto = useMemo(() => (Object.keys(moved).length ? { ...base, nodes: base.nodes.map((n) => (moved[n.id] ? { ...n, ...moved[n.id] } : n)) } : base), [base, moved]);
  const arranged = Object.keys(moved).length > 0 || cardOff.x !== 0 || cardOff.y !== 0;
  const resetLayout = () => { setMoved({}); setCardOff({ x: 0, y: 0 }); };
  const flat = useMemo(() => proto.steps.flatMap((s, si) => s.pkts.map((p) => ({ p, si }))), [proto]);
  const first = useMemo(() => proto.steps.map((_, si) => flat.findIndex((f) => f.si === si)), [proto, flat]);
  const n = flat.length;
  const m = useRef<Playback>({ pos: -1, t: 0, hold: 0 });
  const flightRef = useRef(1);
  const [, force] = useReducer((x: number) => x + 1, 0);
  const [playing, setPlaying] = useState(false);
  const playRef = useRef(false);
  const [finished, setFinished] = useState(false);
  const [speed, setSpeed] = useState<0.5 | 1 | 2>(1);
  const speedRef = useRef<number>(1);
  const [sel, setSel] = useState<number | null>(null);
  const [opts, setOptsRaw] = useState<DetailOpts>(loadDetails);
  const setOpts = (o: DetailOpts) => { setOptsRaw(o); saveChoices("aegis:protocol-details", o); };
  const toast = useToast();
  const simulate = useMutation({ mutationFn: () => post("/api/siem/simulate", { scenario: proto.scenario }), onSuccess: () => toast("Attack started. Alerts will appear on the SIEM page within seconds.", "ok"), onError: (e) => toast((e as Error).message, "error") });
  const packets = useMemo(() => flat.map((f) => f.p), [flat]);
  const [boxH, setBoxHRaw] = useState<number>(() => { try { const v = Number(localStorage.getItem("aegis:protocol-height")); return v >= BOX_MIN && v <= BOX_MAX ? v : BOX_DEFAULT; } catch { return BOX_DEFAULT; } });
  const boxRef = useRef(boxH);
  const setBoxH = (h: number) => { const v = Math.round(Math.min(BOX_MAX, Math.max(BOX_MIN, h))); boxRef.current = v; setBoxHRaw(v); try { localStorage.setItem("aegis:protocol-height", String(v)); } catch { /* the size just is not remembered */ } };
  const drag = useRef<{ y: number; h: number } | null>(null);
  const wrapRef = useRef<HTMLDivElement>(null), seqH = useRef(0);
  const [wide, setWideRaw] = useState<boolean>(() => { try { return localStorage.getItem("aegis:protocol-wide") === "1"; } catch { return false; } });
  const setWide = (v: boolean) => { setWideRaw(v); try { localStorage.setItem("aegis:protocol-wide", v ? "1" : "0"); } catch { /* not remembered */ } };
  const [view, setViewRaw] = useState<"network" | "sequence">(() => { try { return localStorage.getItem("aegis:protocol-view") === "sequence" ? "sequence" : "network"; } catch { return "network"; } });
  const setView = (v: "network" | "sequence") => { setViewRaw(v); try { localStorage.setItem("aegis:protocol-view", v); } catch { /* the choice just is not remembered */ } };
  const [pick, setPick] = useState<{ li: number; fi: number } | null>(null);
  const [hover, setHover] = useState<{ li: number; fi: number } | null>(null);
  const listRef = useRef<HTMLDivElement>(null);
  const still = reduced();
  speedRef.current = speed;

  const setPlay = (v: boolean) => { playRef.current = v; setPlaying(v); };
  const go = useCallback((pos: number, play = playRef.current) => { m.current = { pos, t: play && !still ? 0 : 1, hold: 0 }; setSel(null); setPick(null); setFinished(false); force(); }, [still]);

  useEffect(() => {
    if (!playing) return;
    let raf = 0, last = performance.now();
    const tick = (now: number) => {
      const dt = Math.min(0.1, (now - last) / 1000) * speedRef.current; last = now;
      const s = m.current, before = s.pos;
      if (s.pos < 0) { s.pos = 0; s.t = still ? 1 : 0; }
      else if (s.t < 1) s.t = still ? 1 : Math.min(1, s.t + dt / flightRef.current);
      else {
        s.hold += dt;
        const stepEnd = s.pos + 1 >= n || flat[s.pos + 1].si !== flat[s.pos].si;
        if (s.hold >= (stepEnd ? STEP_GAP : GAP)) {
          if (s.pos + 1 < n) { s.pos += 1; s.t = still ? 1 : 0; s.hold = 0; setSel(null); }
          else { playRef.current = false; setPlaying(false); setFinished(true); }
        }
      }
      if (s.pos !== before) force(); // the stage animates itself; the page only needs to follow when the packet changes
      if (playRef.current) raf = requestAnimationFrame(tick);
    };
    raf = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(raf);
  }, [playing, n, flat, still]);

  const { pos } = m.current;
  const step = pos >= 0 ? flat[pos].si : -1;
  const curStep = (si: number) => { go(first[si]); };
  const prev = () => { if (pos < 0) return; const si = flat[pos].si; if (pos > first[si]) go(first[si]); else if (si > 0) go(first[si - 1]); else { setPlay(false); go(-1, false); } };
  const next = () => { if (pos < 0) return go(0); const si = flat[pos].si; if (si + 1 < proto.steps.length) go(first[si + 1]); else { setPlay(false); m.current = { pos: n - 1, t: 1, hold: 0 }; setFinished(true); force(); } };
  const toggle = () => { if (playing) return setPlay(false); if (finished || pos >= n - 1) { setPlay(true); go(0, true); return; } setPlay(true); setFinished(false); force(); };
  const replay = () => { setPlay(true); go(0, true); };
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const el = e.target as HTMLElement | null;
      if (el && /^(INPUT|TEXTAREA|SELECT|BUTTON|A)$/.test(el.tagName)) return;
      if (e.key === " ") { e.preventDefault(); toggle(); } else if (e.key === "ArrowRight") next(); else if (e.key === "ArrowLeft") prev(); else if (e.key.toLowerCase() === "v") setView(view === "network" ? "sequence" : "network");
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  });
  // biome-ignore lint/correctness/useExhaustiveDependencies: pos is a trigger: keep the newest row in view without moving the page
  useEffect(() => { const el = listRef.current; if (el) el.scrollTo({ top: el.scrollHeight, behavior: still ? "auto" : "smooth" }); }, [pos]);

  const cur = pos >= 0 ? flat[pos].p : null;
  const ei = sel ?? (pos >= 0 ? pos : null);
  const shown = ei !== null ? flat[ei].p : null;
  const routes = useMemo(() => (cur ? (Array.isArray(cur.to) ? cur.to : [cur.to]).map((to) => routeNodes(proto.nodes, proto.edges, cur.from, to)) : []), [cur, proto]);
  const goodSteps = proto.steps.length;
  // Devices join the scene the first time a conversation reaches them, and the camera frames whoever is talking in this step.
  const allIds = useMemo(() => new Set(proto.nodes.map((x) => x.id)), [proto]);
  const touched = useCallback((p: Pkt) => (Array.isArray(p.to) ? p.to : [p.to]).flatMap((to) => routeNodes(proto.nodes, proto.edges, p.from, to).map((x) => x.id)), [proto]);
  const showAll = pos < 0 || (finished && !playing);
  const visible = useMemo(() => (showAll ? allIds : new Set(flat.slice(0, pos + 1).flatMap(({ p }) => touched(p)))), [showAll, allIds, flat, pos, touched]);
  const frame = useMemo(() => (showAll || step < 0 ? [] : [...new Set(proto.steps[step].pkts.flatMap(touched))]), [showAll, step, proto, touched]);
  const badNodes = useMemo(() => new Set(cur?.tone === "bad" ? [cur.from] : []), [cur]);
  flightRef.current = routes.length ? Math.min(FLIGHT_MAX, Math.max(FLIGHT_MIN, Math.max(...routes.map((r) => routeLength(r))) / 290)) : 1;

  return (
    <div className="space-y-4">
      <div className={cx("grid gap-4 items-start", !wide && "lg:grid-cols-[minmax(0,1fr)_340px]")}>
        <section className="card overflow-hidden" aria-label="Network diagram">
          <div className="flex items-center gap-1.5 px-4 pt-3 flex-wrap">
            {OSI.map(([l, name]) => {
              const on = shown ? shown.layers.some((x) => x.osi === l) : l === proto.osi;
              return <span key={l} className={cx("text-[11px] px-2 h-6 inline-flex items-center rounded-md border", on ? "border-brand text-ink bg-brand/10" : "border-line text-muted", l === proto.osi && "font-semibold")}>{name} <span className="num ml-1 text-muted">{l}</span></span>;
            })}
            <Segmented size="sm" className="ml-auto" value={view} onChange={setView} options={[{ value: "network", label: <span className="inline-flex items-center gap-1.5"><Network size={12} />Network</span>, title: "Devices and links (V)" }, { value: "sequence", label: <span className="inline-flex items-center gap-1.5"><Waypoints size={12} />Sequence</span>, title: "One arrow per packet, time running down (V)" }]} />
          </div>
          <div ref={wrapRef} style={{ height: boxH }} className="relative min-w-0">
            {opts.keys && hasKeys(proto, packets) && <KeyMeter proto={proto} packets={packets} mref={m} still={still} />}
            {view === "network"
            ? <ProtocolStage proto={proto} mref={m} cur={cur} routes={routes} visible={visible} frame={frame} still={still} badNodes={badNodes} packets={packets} opts={opts} onMoveNode={(id, x, y) => setMoved((m) => ({ ...m, [id]: { x, y } }))} cardOff={cardOff} onCardOff={setCardOff} />
                           : <SequenceView onHeight={(h) => { seqH.current = h; }} proto={proto} flat={flat} mref={m} sel={sel} onSelect={(i) => { setPlay(false); setSel(i); setPick(null); }} still={still} />}
          </div>
          {/* biome-ignore lint/a11y/useSemanticElements: a draggable divider is a separator widget; <hr> cannot take focus or a value */}
          <div role="separator" aria-orientation="horizontal" aria-label="Resize the diagram: drag, or use the up and down arrow keys. Double-click to reset." aria-valuemin={BOX_MIN} aria-valuemax={BOX_MAX} aria-valuenow={boxH} tabIndex={0}
            title="Drag to resize. Double-click to reset."
            className="group h-6 cursor-row-resize grid place-items-center border-t border-line bg-surface2/60 touch-none select-none hover:bg-surface2 focus-visible:bg-surface2"
            onPointerDown={(e) => { e.currentTarget.setPointerCapture(e.pointerId); drag.current = { y: e.clientY, h: boxRef.current }; }}
            onPointerMove={(e) => { if (drag.current) setBoxH(drag.current.h + e.clientY - drag.current.y); }}
            onPointerUp={(e) => { drag.current = null; e.currentTarget.releasePointerCapture(e.pointerId); }}
            onPointerCancel={() => { drag.current = null; }}
            onDoubleClick={() => setBoxH(BOX_DEFAULT)}
            onKeyDown={(e) => { const step = e.shiftKey ? 96 : 24; if (e.key === "ArrowDown") { e.preventDefault(); setBoxH(boxRef.current + step); } else if (e.key === "ArrowUp") { e.preventDefault(); setBoxH(boxRef.current - step); } else if (e.key === "Home") { e.preventDefault(); setBoxH(BOX_DEFAULT); } }}>
            <span className="flex items-center gap-2 text-[10px] text-muted group-hover:text-ink"><span className="h-1 w-8 rounded-full bg-muted/50 group-hover:bg-muted group-focus-visible:bg-brand transition-colors" />drag to resize<span className="h-1 w-8 rounded-full bg-muted/50 group-hover:bg-muted group-focus-visible:bg-brand transition-colors" /></span>
          </div>
          <div className="px-4 pb-3 min-h-[3.25rem] flex items-center text-[13px]" aria-live="polite">
            {cur ? <p><span className="font-medium">{proto.nodes.find((x) => x.id === cur.from)?.label}</span><span className="text-muted"> · {cur.say}</span></p> : <p className="text-muted">Press play, or step through with the arrow keys. Drag a device or the packet card to rearrange them. Select any packet below to take it apart.</p>}
            <span className="ml-auto pl-4 text-[11px] text-muted hidden md:block shrink-0">Capture point: {proto.capture}</span>
          </div>
          <div className="flex items-center gap-2 px-4 py-3 border-t border-line flex-wrap">
            <Button size="sm" variant="ghost" icon={<SkipBack size={14} />} onClick={prev} disabled={pos < 0} aria-label="Previous step">Back</Button>
            <Button size="sm" variant="primary" icon={playing ? <Pause size={14} /> : <Play size={14} />} onClick={toggle}>{playing ? "Pause" : pos < 0 ? "Play" : finished ? "Play again" : "Play"}</Button>
            <Button size="sm" variant="ghost" icon={<SkipForward size={14} />} onClick={next} aria-label="Next step">Next</Button>
            <Button size="sm" variant="ghost" icon={<RotateCcw size={14} />} onClick={replay} disabled={pos < 0}>Replay</Button>
            {proto.scenario && <Button size="sm" variant="outline" icon={<ShieldAlert size={14} />} loading={simulate.isPending} disabled={!canRun} onClick={() => simulate.mutate()} title={canRun ? "Runs this same attack through the real detection engine and raises simulated alerts" : "Analyst or administrator role required"}>Run in the simulator</Button>}
            <span className="ml-auto flex items-center gap-1.5">
              {arranged && <Button size="sm" variant="ghost" icon={<LayoutGrid size={14} />} onClick={resetLayout} title="Put the devices and the packet card back where they started">Reset layout</Button>}
              <DetailsMenu items={DETAILS} value={opts} onChange={setOpts} />
            </span>
            <div className="flex items-center gap-1">
              <Button size="sm" variant="ghost" icon={<Minus size={14} />} onClick={() => setBoxH(boxRef.current - 120)} aria-label="Make the diagram shorter" title="Shorter">Shorter</Button>
              <Button size="sm" variant="ghost" icon={<Plus size={14} />} onClick={() => setBoxH(boxRef.current + 120)} aria-label="Make the diagram taller" title="Taller">Taller</Button>
              <Button size="sm" variant="ghost" icon={<Maximize2 size={14} />} onClick={() => setBoxH(view === "sequence" && seqH.current ? seqH.current + 2 : (wrapRef.current?.clientWidth ?? 800) / 2)} title="Size the diagram to show everything at once">Fit</Button>
              <Button size="sm" variant={wide ? "outline" : "ghost"} icon={<Columns2 size={14} />} onClick={() => setWide(!wide)} aria-pressed={wide} title="Use the full width: the explanation moves below">Wide</Button>
            </div>
            <Segmented size="sm" value={speed} onChange={setSpeed} options={[{ value: 0.5, label: "0.5×" }, { value: 1, label: "1×" }, { value: 2, label: "2×" }]} />
          </div>
        </section>

        <aside className="card p-5 lg:sticky lg:top-4" aria-label="Step explanation">
          {pos < 0 && (
            <div>
              <div className="text-[11px] text-muted num">{proto.steps.length} steps · {flat.length} packets</div>
              <h2 className="text-lg font-semibold mt-1">{proto.title}</h2>
              <p className="text-sm text-muted leading-relaxed mt-2">{proto.blurb}</p>
              <Facts rows={proto.facts} />
            </div>
          )}
          {pos >= 0 && !(finished && !playing) && (
            <div key={step} className="step-in">
              <div className="flex items-center gap-1.5">
                {proto.steps.map((s, i) => <button key={s.title} type="button" aria-label={`Step ${i + 1}: ${s.title}`} aria-current={i === step} onClick={() => curStep(i)} className={cx("h-1.5 rounded-full transition-all", i === step ? "w-8 bg-brand" : i < step ? "w-4 bg-brand/50" : "w-4 bg-line hover:bg-muted/50")} />)}
                <span className="ml-auto text-[11px] text-muted num">Step {step + 1} of {goodSteps}</span>
              </div>
              <h2 className="text-lg font-semibold mt-3">{proto.steps[step].title}</h2>
              <div className="text-xs text-muted mt-0.5">{proto.steps[step].desc}</div>
              <p className="text-sm leading-relaxed mt-3">{proto.steps[step].detail}</p>
              <Facts rows={proto.steps[step].facts} />
              {proto.steps[step].security && <div className="mt-4 border-l-2 border-brand pl-3"><div className="text-[11px] font-semibold text-muted">Where this goes wrong</div><p className="text-[13px] leading-relaxed mt-1">{proto.steps[step].security}</p></div>}
            </div>
          )}
          {pos >= 0 && finished && !playing && (
            <div>
              <div className="text-[11px] text-muted">Lesson complete</div>
              <h2 className="text-lg font-semibold mt-1">{proto.outro.title}</h2>
              <p className="text-sm leading-relaxed mt-2">{proto.outro.text}</p>
              <Facts rows={proto.outro.facts} />
              <Button className="mt-4" size="sm" variant="primary" icon={<RotateCcw size={13} />} onClick={replay}>Watch again</Button>
            </div>
          )}
        </aside>
      </div>

      <section className="card overflow-hidden" aria-label="Packets">
        <div className="px-4 h-10 flex items-center gap-2 border-b border-line text-sm font-semibold">Packets <span className="text-xs font-normal text-muted num">{pos >= 0 ? pos + 1 : 0} of {n}</span>
          <span className="hidden md:flex items-center gap-3 ml-3 text-xs font-normal text-muted">{protocolsIn(packets).map((pr) => <span key={pr} className="inline-flex items-center gap-1.5"><span className="size-2 rounded-full" style={{ background: protoColor(pr) }} aria-hidden />{pr}</span>)}</span>
          <Button size="sm" variant="ghost" className="ml-auto" icon={<Download size={14} />} title="Download every packet of this lesson as a capture file that Wireshark opens" onClick={() => { const r = buildPcap(packets); downloadPcap(proto.id, r); toast(r.skipped ? `Saved ${r.count} packets. ${r.skipped} frames of another link type were left out, because one file holds one.` : `Saved ${r.count} packets. Open the file in Wireshark.`, "ok"); }}>Download .pcap</Button>
        </div>
        <div ref={listRef} className="max-h-56 overflow-auto">
          <table className="w-full text-xs font-mono num min-w-[640px]">
            <thead className="sticky top-0 bg-surface2 text-muted text-left"><tr>{["No.", "Time", "Source", "Destination", "Protocol", "Length", "Info"].map((h) => <th key={h} scope="col" className="px-3 py-1.5 font-medium">{h}</th>)}</tr></thead>
            <tbody>
              {flat.slice(0, pos + 1).map(({ p }, i) => (
                <tr key={i} onClick={() => { setPlay(false); setSel(i); setPick(null); }} className={cx("cursor-pointer border-t border-line/60 hover:bg-surface2", i === ei && "bg-brand/10", p.tone === "bad" && "text-crit")} aria-selected={i === ei}>
                  <td className="px-3 py-1.5">{i + 1}</td><td className="px-3 py-1.5">{p.t.toFixed(6)}</td><td className="px-3 py-1.5">{p.src}</td><td className="px-3 py-1.5">{p.dst}</td>
                  <td className="px-3 py-1.5"><span className="inline-flex items-center gap-1.5"><span className="size-2 rounded-full shrink-0" style={{ background: protoColor(p.proto) }} aria-hidden />{p.proto}</span></td><td className="px-3 py-1.5">{frameLen(p)}</td><td className="px-3 py-1.5 font-sans">{p.info}</td>
                </tr>
              ))}
              {pos < 0 && <tr><td colSpan={7} className="px-3 py-6 text-center text-muted font-sans">Nothing captured yet. Packets appear here as they are sent.</td></tr>}
            </tbody>
          </table>
        </div>
      </section>

      <Inspector pkt={shown} index={ei} pick={pick} setPick={setPick} hover={hover} setHover={setHover} />
    </div>
  );
}

function Facts({ rows }: { rows: [string, string][] }) {
  return <dl className="mt-4 grid grid-cols-[auto_1fr] gap-x-4 gap-y-1.5 text-xs">{rows.map(([k, v]) => <div key={k} className="contents"><dt className="text-muted">{k}</dt><dd className="font-medium text-right sm:text-left">{v}</dd></div>)}</dl>;
}

type Sel = { li: number; fi: number } | null;
/** The packet taken apart: how the frame nests (Ethernet around IP around TCP around data), every field with what it means, and the raw bytes with each field lit up. */
const Inspector = memo(function Inspector({ pkt, index, pick, setPick, hover, setHover }: { pkt: Pkt | null; index: number | null; pick: Sel; setPick: (s: Sel) => void; hover: Sel; setHover: (s: Sel) => void }) {
  const layout = useMemo(() => {
    if (!pkt) return null;
    const bytes = frameBytes(pkt.layers);
    const ranges: { li: number; fi: number; start: number; end: number }[] = [];
    let o = 0;
    for (const [li, l] of pkt.layers.entries()) for (const [fi, f] of l.fields.entries()) { ranges.push({ li, fi, start: o, end: o + f.bytes.length }); o += f.bytes.length; }
    const owner = new Array<number>(bytes.length);
    for (const [k, r] of ranges.entries()) for (let i = r.start; i < r.end; i++) owner[i] = k;
    return { bytes, ranges, owner };
  }, [pkt]);
  const act = hover ?? pick;
  const isOn = (k: number) => { if (!act || !layout) return false; const r = layout.ranges[k]; return r.li === act.li && (act.fi < 0 || r.fi === act.fi); };
  const note = act && pkt && act.fi >= 0 ? pkt.layers[act.li]?.fields[act.fi] : null;
  const sizes = pkt?.layers.map((l) => layerBytes(l).length) ?? [];
  const sum = sizes.reduce((s, v) => s + v, 0) || 1;
  return (
    <section className="card overflow-hidden" aria-label="Packet inspector">
      <div className="px-4 h-10 flex items-center border-b border-line text-sm font-semibold">Inspector{pkt && index !== null && <span className="ml-2 text-xs font-normal text-muted num">packet {index + 1} · {sum} bytes</span>}</div>
      {!pkt || !layout ? <div className="p-8 text-center text-sm text-muted">Play the lesson or select a packet to see its headers and raw bytes.</div> : (
        <div className="p-4 space-y-4">
          <div>
            <div className="flex h-9 rounded-lg overflow-hidden border border-line">
              {pkt.layers.map((l, li) => <button type="button" key={li} onClick={() => setPick({ li, fi: -1 })} title={`${l.name}: ${sizes[li]} bytes`} style={{ width: `${Math.max(9, (sizes[li] / sum) * 100)}%`, flexGrow: sizes[li] > 200 ? 1 : 0, background: tint(li) }}
                className={cx("text-[11px] truncate px-2 border-r border-line last:border-r-0 text-left", pick?.li === li && pick.fi < 0 && "outline outline-2 -outline-offset-2 outline-brand")}>{l.name} <span className="num text-muted">{sizes[li]}</span></button>)}
            </div>
            <p className="text-[11px] text-muted mt-1.5">Each layer wraps the next. Routers read only the IP header; the receiving host peels them off in order.</p>
          </div>
          <div className="grid lg:grid-cols-2 gap-4">
            <div className="min-w-0">
              <div className="max-h-80 overflow-auto rounded-lg border border-line">
                {pkt.layers.map((l, li) => (
                  <div key={li}>
                    <button type="button" onClick={() => setPick({ li, fi: -1 })} onMouseEnter={() => setHover({ li, fi: -1 })} onMouseLeave={() => setHover(null)} className="w-full text-left px-3 h-8 flex items-center gap-2 text-xs font-semibold sticky top-0 border-b border-line" style={{ background: `color-mix(in srgb, var(--surface) 70%, ${tint(li)})` }}>
                      <span className="size-2 rounded-sm" style={{ background: "var(--brand)", opacity: 0.3 + li * 0.12 }} />{l.name}<span className="ml-auto text-muted font-normal num">{sizes[li]} bytes</span>
                    </button>
                    {l.fields.map((f, fi) => {
                      const on = act?.li === li && act.fi === fi;
                      return (
                        <button type="button" key={fi} onClick={() => setPick({ li, fi })} onMouseEnter={() => setHover({ li, fi })} onMouseLeave={() => setHover(null)} onFocus={() => setHover({ li, fi })} onBlur={() => setHover(null)}
                          className={cx("w-full text-left px-3 py-1.5 grid grid-cols-[minmax(0,9rem)_1fr] gap-3 text-xs border-b border-line/50 hover:bg-surface2", on && "bg-brand/10")}>
                          <span className="text-muted">{f.name}</span><span className="font-medium break-words min-w-0">{f.value}</span>
                        </button>
                      );
                    })}
                  </div>
                ))}
              </div>
              <div className="mt-2 min-h-[3.5rem] text-[13px] leading-relaxed rounded-lg bg-surface2 px-3 py-2" aria-live="polite">
                {note ? <><span className="font-semibold">{note.name}. </span>{note.note ?? `${note.bytes.length} byte${note.bytes.length === 1 ? "" : "s"}: ${note.value}`}</> : <span className="text-muted">Hover or select a field to see what it does and which bytes hold it.</span>}
              </div>
            </div>
            <Hex bytes={layout.bytes} owner={layout.owner} ranges={layout.ranges} isOn={isOn} />
          </div>
        </div>
      )}
    </section>
  );
});

function Hex({ bytes, owner, ranges, isOn }: { bytes: number[]; owner: number[]; ranges: { li: number }[]; isOn: (k: number) => boolean }) {
  const rows = Math.ceil(bytes.length / 16);
  return (
    <div className="min-w-0 rounded-lg border border-line bg-surface2/40 font-mono text-[11.5px] leading-6 max-h-96 overflow-auto p-2">
      {Array.from({ length: rows }, (_, r) => {
        const row = bytes.slice(r * 16, r * 16 + 16);
        return (
          <div key={r} className="flex gap-3 whitespace-pre">
            <span className="text-muted select-none num w-10 shrink-0">{(r * 16).toString(16).padStart(4, "0")}</span>
            <span className="flex">{row.map((b, i) => { const k = owner[r * 16 + i], on = isOn(k); return <span key={i} className={cx("px-[3px] rounded-sm", i === 8 && "ml-2", on && "text-[var(--on-brand)]")} style={{ background: on ? "var(--brand)" : tint(ranges[k].li) }}>{b.toString(16).padStart(2, "0")}</span>; })}</span>
            <span className="text-muted hidden sm:flex">{row.map((b, i) => { const k = owner[r * 16 + i]; return <span key={i} className={cx(isOn(k) && "text-brand font-semibold")}>{b >= 32 && b < 127 ? String.fromCharCode(b) : "·"}</span>; })}</span>
          </div>
        );
      })}
    </div>
  );
}
