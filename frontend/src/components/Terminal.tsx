// biome-ignore-all lint/suspicious/noArrayIndexKey: these lists are built in place and never reordered or filtered while shown, and their items have no identity of their own, so the position is the key
import { Keyboard, Maximize2, Minimize2, Minus, Monitor, Moon, Plus, Sun, WrapText } from "lucide-react";
import { useCallback, useEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import type { Ctx, Line, Profile } from "../lib/devices";
import { banner, complete, newShell, promptOf, run, type Result, type Shell } from "../lib/shell";
import { useTermScheme } from "../lib/termScheme";
import { KeyBar } from "./KeyBar";
import { cx } from "./ui";

const KEY = (id: string) => `aegis-console-${id}`;
const VIEW = "aegis-console-view";
type Row = Line | { t: string; prompt: string };
interface Saved { rows: Row[]; hist: string[]; sh: Shell }
interface View { size: number; wrap: boolean }
const load = (id: string): Saved | null => { try { return JSON.parse(sessionStorage.getItem(KEY(id)) ?? "null"); } catch { return null; } };
const loadView = (): View => { try { const v = JSON.parse(localStorage.getItem(VIEW) ?? "null"); if (v && typeof v.size === "number") return { size: Math.min(24, Math.max(9, v.size)), wrap: !!v.wrap }; } catch { /* storage unavailable */ } return { size: 12.5, wrap: false }; };

/** Colours a bash-style prompt (user@host:path$) the way a real terminal does; other prompts stay plain. */
function Prompt({ text }: { text: string }) {
  const m = /^(.+?@.+?):(.*)([$#])$/.exec(text);
  if (!m) return <span className="text-[var(--term-accent)]">{text}</span>;
  return <><span className="text-[var(--term-prompt)]">{m[1]}</span><span className="text-[var(--term-ink)]">:</span><span className="text-[var(--term-accent)]">{m[2]}</span><span className="text-[var(--term-ink)]">{m[3]}</span></>;
}

const iconBtn = "grid place-items-center size-6 rounded text-[var(--term-dim)] hover:text-[var(--term-ink)] hover:bg-[var(--term-key-on)] focus-visible:outline-2 focus-visible:outline-[var(--term-accent)]";

/**
 * A console for one simulated device. Commands are answered the way the real tools answer, with their timing (ping and scans stream,
 * Ctrl+C stops them), from the device profile and the map. Nothing leaves the browser.
 * It can be zoomed (buttons or Ctrl+wheel), switched between scrolling and wrapping long lines, resized by its bottom edge, and opened in a
 * movable, resizable window so wide output has room. The session is the same wherever it is shown.
 */
export function Terminal({ ctx, profile, suggest = [], height = 300 }: { ctx: Ctx; profile: Profile; suggest?: string[]; height?: number }) {
  const saved = useRef(load(ctx.node.id));
  const shell = useRef<Shell>(saved.current?.sh ?? newShell(profile));
  const [rows, setRows] = useState<Row[]>(() => saved.current?.rows ?? banner(profile, ctx));
  const [value, setValue] = useState("");
  const [hist, setHist] = useState<string[]>(() => saved.current?.hist ?? []);
  const [pos, setPos] = useState(-1);
  const [busy, setBusy] = useState(false);
  const [tick, setTick] = useState(0);
  const [view, setView] = useState<View>(loadView);
  const [h, setH] = useState(height);
  const [open, setOpen] = useState(false);
  const scheme = useTermScheme();
  const [keys, setKeys] = useState(() => typeof matchMedia === "function" && matchMedia("(pointer: coarse)").matches);
  const [win, setWin] = useState({ x: 0, y: 0 });
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);
  const job = useRef<{ res: Result; printed: number } | null>(null);
  const box = useRef<HTMLDivElement>(null);
  const input = useRef<HTMLInputElement>(null);
  const prompt = promptOf(profile, shell.current);

  const stop = useCallback(() => { if (timer.current) clearTimeout(timer.current); timer.current = null; job.current = null; setBusy(false); }, []);
  const setSize = (f: (n: number) => number) => setView((v) => ({ ...v, size: Math.min(24, Math.max(9, Math.round(f(v.size) * 2) / 2)) }));

  // A different device is a different console, and each one remembers its own session until the tab closes.
  // biome-ignore lint/correctness/useExhaustiveDependencies: deliberate: it runs for the stated trigger only; the other values are read fresh when it fires, or are stable handlers
  useEffect(() => {
    stop();
    const l = load(ctx.node.id);
    saved.current = l;
    shell.current = l?.sh ?? newShell(profile);
    setRows(l?.rows ?? banner(profile, ctx)); setHist(l?.hist ?? []); setValue("");
    return stop;
  }, [ctx.node.id]); // eslint-disable-line react-hooks/exhaustive-deps
  // biome-ignore lint/correctness/useExhaustiveDependencies: tick is a trigger: the effect re-runs when it changes and does not read the value
  useEffect(() => { try { sessionStorage.setItem(KEY(ctx.node.id), JSON.stringify({ rows: rows.slice(-300), hist: hist.slice(-50), sh: shell.current })); } catch { /* storage unavailable */ } }, [rows, hist, ctx.node.id, tick]);
  useEffect(() => { try { localStorage.setItem(VIEW, JSON.stringify(view)); } catch { /* storage unavailable */ } }, [view]);
  // biome-ignore lint/correctness/useExhaustiveDependencies: rows, busy, open, view.size, view.wrap is a trigger: the effect re-runs when it changes and does not read the value
  useEffect(() => { box.current?.scrollTo({ top: box.current.scrollHeight }); }, [rows, busy, open, view.size, view.wrap]);
  // biome-ignore lint/correctness/useExhaustiveDependencies: open is a trigger: the effect re-runs when it changes and does not read the value
  useEffect(() => { if (!busy) input.current?.focus({ preventScroll: true }); }, [busy, open]);
  useEffect(() => { if (!open) return; const k = (e: KeyboardEvent) => { if (e.key === "Escape") setOpen(false); }; window.addEventListener("keydown", k); return () => window.removeEventListener("keydown", k); }, [open]);
  // Ctrl + wheel zooms the text, like a real terminal. The listener is not passive so the page does not zoom as well.
  // biome-ignore lint/correctness/useExhaustiveDependencies: open is a trigger: the effect re-runs when it changes and does not read the value
  useEffect(() => {
    const el = box.current;
    if (!el) return;
    const w = (e: WheelEvent) => { if (e.ctrlKey) { e.preventDefault(); setSize((n) => n + (e.deltaY < 0 ? 1 : -1)); } };
    el.addEventListener("wheel", w, { passive: false });
    return () => el.removeEventListener("wheel", w);
  }, [open]);

  /** Prints the lines of a running command: lines without a delay go out together, the others wait their turn. */
  const play = useCallback((res: Result) => {
    const j = { res, printed: 0 };
    job.current = j;
    setBusy(true);
    const step = () => {
      if (job.current !== j) return;
      const lines = j.res.lines;
      if (j.printed >= lines.length) { stop(); setTick((t) => t + 1); return; }
      const batch: Line[] = [lines[j.printed]];
      j.printed++;
      while (j.printed < lines.length && !lines[j.printed].delay) batch.push(lines[j.printed++]);
      setRows((r) => [...r, ...batch]);
      timer.current = setTimeout(step, j.printed < lines.length ? lines[j.printed].delay : 0);
    };
    timer.current = setTimeout(step, res.lines[0]?.delay ?? 0);
  }, [stop]);

  const exec = (cmd: string) => {
    const p0 = promptOf(profile, shell.current);
    const res = run(cmd, ctx, profile, shell.current);
    setHist((x) => (cmd.trim() && x[x.length - 1] !== cmd && shell.current.mode !== "mysql" ? [...x, cmd] : x));
    setPos(-1); setValue("");
    if (res.clear) { setRows([]); return; }
    setRows((r) => [...r, { t: cmd, prompt: p0 }]);
    if (cmd.trim() === "history") { setRows((r) => [...r, ...hist.map((x, i) => ({ t: `${String(i + 1).padStart(5)}  ${x}` }))]); return; }
    if (res.lines.length) play(res); else setTick((t) => t + 1);
  };
  const interrupt = () => {
    const j = job.current;
    const tail = j?.res.interrupt ? j.res.interrupt(j.printed) : [{ t: "^C" } as Line];
    stop();
    setRows((r) => [...r, ...tail]);
    setTick((t) => t + 1);
  };

  const onKey = (e: React.KeyboardEvent<HTMLInputElement>) => {
    if (e.ctrlKey && e.key === "c") { e.preventDefault(); if (busy) interrupt(); else { setRows((r) => [...r, { t: `${value}^C`, prompt }]); setValue(""); if (shell.current.sql) { shell.current.sql = ""; setTick((t) => t + 1); } } return; }
    if (e.ctrlKey && (e.key === "=" || e.key === "+")) { e.preventDefault(); setSize((n) => n + 1); return; }
    if (e.ctrlKey && e.key === "-") { e.preventDefault(); setSize((n) => n - 1); return; }
    if (busy) { e.preventDefault(); return; }
    if (e.key === "Enter") exec(value);
    else if (e.key === "ArrowUp") { e.preventDefault(); const i = pos < 0 ? hist.length - 1 : Math.max(0, pos - 1); if (hist[i] !== undefined) { setPos(i); setValue(hist[i]); } }
    else if (e.key === "ArrowDown") { e.preventDefault(); const i = pos + 1; if (pos >= 0 && i < hist.length) { setPos(i); setValue(hist[i]); } else { setPos(-1); setValue(""); } }
    else if (e.key === "Tab") {
      e.preventDefault();
      const opts = complete(value, profile, shell.current);
      if (opts.length === 1) setValue(opts[0] + (opts[0].endsWith("/") ? "" : " "));
      else if (opts.length > 1) {
        let pre = opts[0]; for (const o of opts) while (!o.startsWith(pre)) pre = pre.slice(0, -1);
        if (pre.length > value.length) setValue(pre);
        else setRows((r) => [...r, { t: prompt + " " + value, prompt: "" } as Row, { t: opts.map((o) => o.slice(o.lastIndexOf(" ") + 1)).join("   "), tone: "dim" }]);
      }
    }
    else if (e.key === "l" && e.ctrlKey) { e.preventDefault(); setRows([]); }
  };

  // Drag the window by its title bar.
  const drag = (e: React.PointerEvent) => {
    if ((e.target as HTMLElement).closest("button")) return;
    const sx = e.clientX - win.x, sy = e.clientY - win.y;
    const el = e.currentTarget as HTMLElement;
    el.setPointerCapture(e.pointerId);
    const move = (m: PointerEvent) => setWin({ x: m.clientX - sx, y: m.clientY - sy });
    const up = () => { el.removeEventListener("pointermove", move); el.removeEventListener("pointerup", up); };
    el.addEventListener("pointermove", move); el.addEventListener("pointerup", up);
  };
  // Drag the bottom edge of the docked console to change its height.
  const grow = (e: React.PointerEvent) => {
    const sy = e.clientY - h;
    const el = e.currentTarget as HTMLElement;
    el.setPointerCapture(e.pointerId);
    const move = (m: PointerEvent) => setH(Math.min(900, Math.max(140, m.clientY - sy)));
    const up = () => { el.removeEventListener("pointermove", move); el.removeEventListener("pointerup", up); };
    el.addEventListener("pointermove", move); el.addEventListener("pointerup", up);
  };

  const header = (
    <div className={cx("flex items-center gap-1.5 px-3 h-8 bg-[var(--term-bar)] border-b border-[var(--term-line)] shrink-0", open && "cursor-move select-none")} onPointerDown={open ? drag : undefined}>
      <span className="size-2.5 rounded-full bg-[var(--term-line)]" aria-hidden /><span className="size-2.5 rounded-full bg-[var(--term-line)]" aria-hidden /><span className="size-2.5 rounded-full bg-[var(--term-line)]" aria-hidden />
      <span className="ml-2 text-[11px] text-[var(--term-dim)] font-mono truncate min-w-0">{profile.hostname} · {profile.ip}</span>
      <span className="ml-auto flex items-center gap-0.5 shrink-0">
        <span className="hidden sm:inline text-[10px] uppercase tracking-wide text-[var(--term-dim)] mr-1.5">emulated</span>
        <button type="button" className={iconBtn} onClick={() => setSize((n) => n - 1)} aria-label="Smaller text" title="Smaller text (Ctrl -)"><Minus size={13} /></button>
        <span className="text-[10px] text-[var(--term-dim)] font-mono w-7 text-center tabular-nums" aria-hidden>{view.size}</span>
        <button type="button" className={iconBtn} onClick={() => setSize((n) => n + 1)} aria-label="Larger text" title="Larger text (Ctrl +, or Ctrl and the wheel)"><Plus size={13} /></button>
        <button type="button" className={cx(iconBtn, view.wrap && "bg-[var(--term-key-on)] text-[var(--term-ink)]")} onClick={() => setView((v) => ({ ...v, wrap: !v.wrap }))} aria-pressed={view.wrap} aria-label="Wrap long lines" title={view.wrap ? "Long lines wrap" : "Long lines scroll sideways"}><WrapText size={13} /></button>
        <button type="button" className={iconBtn} onClick={scheme.next} aria-label={`Terminal colours: ${scheme.label}. Change`} title={`Terminal colours: ${scheme.label}. Click to change: match the site, light, dark`}>{scheme.pref === "light" ? <Sun size={13} /> : scheme.pref === "dark" ? <Moon size={13} /> : <Monitor size={13} />}</button>
        <button type="button" className={cx(iconBtn, keys && "bg-[var(--term-key-on)] text-[var(--term-ink)]")} onClick={() => setKeys((k) => !k)} aria-pressed={keys} aria-label="Show the on-screen keys" title="On-screen keys (Tab, arrows, Ctrl+C, symbols)"><Keyboard size={13} /></button>
        <button type="button" className={iconBtn} onClick={() => setOpen((o) => !o)} aria-label={open ? "Dock the console" : "Open the console in a window"} title={open ? "Dock (Esc)" : "Open in a window"}>{open ? <Minimize2 size={13} /> : <Maximize2 size={13} />}</button>
      </span>
    </div>
  );
  const log = (
    // biome-ignore lint/a11y/useKeyWithClickEvents: a click anywhere in the console moves focus to its input, which is reachable and operable from the keyboard
    <div className={cx("term px-3 py-2 overflow-auto cursor-text focus-within:shadow-[inset_0_0_0_1px_color-mix(in_srgb,var(--term-accent)_35%,transparent)]", open && "flex-1 min-h-0")} style={{ ...(open ? {} : { height: h }), fontSize: view.size }} ref={box} onClick={() => input.current?.focus()} role="log" aria-label={`Console of ${ctx.node.label}`}>
      {rows.map((r, i) => (
        <div key={i} className={cx(view.wrap ? "whitespace-pre-wrap break-all" : "whitespace-pre", "prompt" in r ? "text-[var(--term-ink)]" : (r as Line).tone)}>
          {"prompt" in r ? <>{r.prompt && <><Prompt text={r.prompt} /> </>}{r.t}</> : r.t || " "}
        </div>
      ))}
      <div className={cx("flex items-center gap-2", busy && "h-0 overflow-hidden")}>
        <span className="shrink-0 whitespace-pre"><Prompt text={prompt} /></span>
        <input ref={input} value={value} onChange={(e) => setValue(e.target.value)} onKeyDown={onKey} spellCheck={false} autoCapitalize="off" autoComplete="off" aria-label="Console command"
          style={{ outline: "none", boxShadow: "none", fontSize: view.size }} className="flex-1 min-w-[8ch] bg-transparent border-0 text-[var(--term-ink)] font-mono caret-[var(--term-accent)]" />
      </div>
    </div>
  );
  const keybar = keys && <KeyBar input={input} />;
  const tries = suggest.length > 0 && (
    <div className="flex flex-wrap items-center gap-1.5 px-3 py-2 bg-surface2 border-t border-line shrink-0">
      <span className="text-[11px] text-muted self-center mr-1">Try</span>
      {suggest.map((s) => <button key={s} type="button" disabled={busy} onClick={() => { exec(s); input.current?.focus(); }} className="h-6 px-2 rounded border border-line bg-surface text-[11px] font-mono hover:border-brand disabled:opacity-50">{s}</button>)}
      {busy && <span className="ml-auto text-[11px] text-muted">Ctrl+C to stop</span>}
    </div>
  );

  if (open) {
    return (
      <>
        <div className="rounded-lg border border-dashed border-line p-4 text-sm text-muted flex items-center justify-between gap-3" style={{ minHeight: 96 }}>
          <span>This console is open in a window. Wide output has room there.</span>
          <button type="button" onClick={() => setOpen(false)} className="h-7 px-2.5 rounded border border-line bg-surface text-xs hover:border-brand shrink-0">Dock it here</button>
        </div>
        {createPortal(
          <div className="fixed inset-0 z-[70] grid place-items-center bg-black/50 p-4" onPointerDown={(e) => { if (e.target === e.currentTarget) setOpen(false); }}>
            <div className={cx("flex flex-col rounded-lg border border-[var(--term-line)] shadow-2xl overflow-hidden bg-[var(--term-bg)]", scheme.cls)} role="dialog" aria-label={`Console of ${ctx.node.label}`}
              style={{ width: "min(1100px, 94vw)", height: "min(640px, 86vh)", minWidth: 320, minHeight: 220, maxWidth: "98vw", maxHeight: "96vh", resize: "both", transform: `translate(${win.x}px, ${win.y}px)` }}>
              {header}{log}{keybar}{tries}
            </div>
          </div>, document.body)}
      </>
    );
  }
  return (
    <div className={cx("rounded-lg overflow-hidden border border-line", scheme.cls)}>
      {header}{log}{keybar}{tries}
      {/* biome-ignore lint/a11y/useSemanticElements: a draggable splitter has no native element; role=separator with an orientation is the standard pattern */}
      <div role="separator" aria-orientation="horizontal" aria-label="Drag to resize the console" title="Drag to resize" onPointerDown={grow} onDoubleClick={() => setH(height)}
        className="h-2 cursor-row-resize bg-[var(--term-bar)] border-t border-[var(--term-line)] grid place-items-center touch-none"><span className="block w-8 h-0.5 rounded bg-[var(--term-line)]" /></div>
    </div>
  );
}
