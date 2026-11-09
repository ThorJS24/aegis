import { Copy, Keyboard, Maximize2, Minimize2, Monitor, Moon, Play, RotateCcw, Sun, Trash2 } from "lucide-react";
import { useCallback, useEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { change, reset as resetSession, type Row, useSession } from "../lib/labStore";
import { useTermScheme } from "../lib/termScheme";
import { completeLab, type Detection, execLab, promptFor, type Out, type World } from "../lib/labshell";
import { type Cmd, MACHINES, PHASES, type Phase, type Sh } from "../lib/malwareCase";
import { Badge, Button, cx, Segmented, useToast } from "./ui";
import { KeyBar } from "./KeyBar";

const TONE: Record<string, string> = { crit: "text-[var(--term-crit)]", warn: "text-[var(--term-warn)]", ok: "text-[var(--term-ok)]", dim: "text-[var(--term-dim)]", "": "text-[var(--term-ink)]" };
const btn = "grid place-items-center size-6 rounded text-[var(--term-dim)] hover:text-[var(--term-ink)] hover:bg-[var(--term-key-on)] focus-visible:outline-2 focus-visible:outline-[var(--term-accent)] shrink-0";

/** What one command did, for a page that wants to follow along (save the lab, tick objectives). */
export interface Ran { sh: Sh; command: string; changed: boolean; world: World; detections: Detection[] }

const coarse = () => typeof matchMedia === "function" && matchMedia("(pointer: coarse)").matches;

/**
 * An interactive lab terminal plus the commands for the case, by machine (Windows PowerShell, Windows CMD, Ubuntu) and phase.
 * "Show in console" runs a command in the lab, and you can type your own: the lab keeps its state (stop a service and it stays
 * stopped), supports pipes and `&&`, history (arrow keys, `history`, and Ctrl+R to search it), Tab completion, `--help` and `man`.
 * The session lives in lib/labStore, so it survives leaving the page and coming back. It is an emulation: nothing runs on any
 * real machine. The terminal can be popped out into a window. `split` puts the list and terminal side by side. On a phone a row of
 * keys (Tab, arrows, Ctrl+C, symbols) sits under the terminal.
 */
export function CommandConsole({ commands, caseId, layout = "stack", title, sessionKey, seed, onRan, onReset }: {
  commands: Cmd[]; caseId: string; layout?: "split" | "stack"; title?: string; sessionKey?: string; seed?: World | null; onRan?: (r: Ran) => void; onReset?: () => void;
}) {
  const toast = useToast();
  const scheme = useTermScheme();
  const key = sessionKey ?? `ref:${caseId}`;
  const sess = useSession(key, caseId, seed);
  const [sh, setSh] = useState<Sh>("ps");
  const mine = commands.filter((c) => c.sh === sh);
  const phases = PHASES.filter((p) => mine.some((c) => c.phase === p));
  const [phase, setPhase] = useState<Phase>(phases[0] ?? "Detect");
  const shown = phases.includes(phase) ? phase : (phases[0] ?? "Detect");
  const list = mine.filter((c) => c.phase === shown);
  const host = MACHINES.find((m) => m.sh === sh)?.host ?? "";

  const [pos, setPos] = useState(-1);
  const [value, setValue] = useState("");
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [keys, setKeys] = useState(coarse);
  const [search, setSearch] = useState<{ saved: string; skip: number } | null>(null);
  const timers = useRef<ReturnType<typeof setTimeout>[]>([]);
  const pending = useRef<(() => void) | null>(null);
  const box = useRef<HTMLDivElement>(null);
  const input = useRef<HTMLInputElement>(null);
  const rows = sess.logs[sh];

  // biome-ignore lint/correctness/useExhaustiveDependencies: rows, open are triggers: keep the newest line in view
  useEffect(() => { if (box.current) box.current.scrollTop = box.current.scrollHeight; }, [rows, open]);
  useEffect(() => { if (!open) return; const k = (e: KeyboardEvent) => { if (e.key === "Escape") setOpen(false); }; window.addEventListener("keydown", k); return () => window.removeEventListener("keydown", k); }, [open]);
  // Leaving the page mid-output must not lose the rest of it: print what is left into the session.
  useEffect(() => () => { pending.current?.(); }, []);

  const push = useCallback((target: Sh, rs: Row[]) => change(key, caseId, (s) => { s.logs[target] = [...s.logs[target], ...rs].slice(-600); }), [key, caseId]);
  const matches = (q: string) => (q ? [...sess.hist].reverse().filter((h, i, a) => h.toLowerCase().includes(q.toLowerCase()) && a.indexOf(h) === i) : []);
  const found = search ? matches(value)[search.skip % Math.max(1, matches(value).length)] : undefined;

  /** Prints the command, then its output a line at a time (a long output finishes within about a second, as a live terminal's would). */
  const exec = (cmd: string) => {
    const text = cmd.trim();
    const target = sh;
    let out: Out = { lines: [] };
    let changed = false;
    let prompt = "";
    if (text === "history" && sh !== "cmd") {
      out = { lines: sess.hist.map((h, i) => ({ t: `${String(i + 1).padStart(5)}  ${h}` })) };
    }
    change(key, caseId, (s) => {
      prompt = promptFor(s.world, target);
      if (text !== "history" || sh === "cmd") {
        const before = JSON.stringify(s.world);
        out = execLab(s.world, target, text);
        changed = JSON.stringify(s.world) !== before;
      }
      if (out.clear) { s.logs[target] = []; return; }
      s.logs[target] = [...s.logs[target], { id: s.next++, text: cmd, prompt }].slice(-600);
      if (text && s.hist[s.hist.length - 1] !== text) s.hist = [...s.hist, text].slice(-100);
    });
    setPos(-1); setValue(""); setSearch(null);
    if (out.clear) return;
    if (text) onRan?.({ sh: target, command: text, changed, world: sess.world, detections: out.detections ?? [] });
    const rowsOut: Row[] = out.lines.map((x) => ({ id: 0, text: x.t, tone: x.tone }));
    if (!rowsOut.length) return;
    const gap = Math.min(70, 900 / rowsOut.length);
    const flush = () => { for (const t of timers.current) clearTimeout(t); timers.current = []; pending.current = null; setBusy(false); };
    setBusy(true);
    let shownCount = 0;
    const withId = (r: Row): Row => ({ ...r, id: sess.next++ });
    pending.current = () => { push(target, rowsOut.slice(shownCount).map(withId)); flush(); };
    rowsOut.forEach((r, i) => {
      timers.current.push(setTimeout(() => { shownCount = i + 1; push(target, [withId(r)]); if (i === rowsOut.length - 1) flush(); }, 120 + gap * i));
    });
  };
  const copy = async (c: Cmd) => { try { await navigator.clipboard.writeText(c.cmd); toast("Command copied"); } catch { toast("Copy is blocked in this browser"); } };
  const clear = () => change(key, caseId, (s) => { s.logs[sh] = []; });
  const reset = () => { for (const t of timers.current) clearTimeout(t); timers.current = []; pending.current = null; setBusy(false); resetSession(key, caseId); setValue(""); setSearch(null); onReset?.(); };

  const onKey = (e: React.KeyboardEvent<HTMLInputElement>) => {
    if (busy) { if (e.key === "c" && e.ctrlKey) { e.preventDefault(); pending.current?.(); } else if (e.key !== "Tab") e.preventDefault(); return; }
    if (search) {
      if (e.key === "Escape" || (e.ctrlKey && (e.key === "g" || e.key === "c"))) { e.preventDefault(); setValue(search.saved); setSearch(null); }
      else if (e.key === "Enter") { e.preventDefault(); setValue(found ?? search.saved); setSearch(null); }
      else if (e.key === "r" && e.ctrlKey) { e.preventDefault(); setSearch({ ...search, skip: search.skip + 1 }); }
      else if (e.key === "ArrowUp" || e.key === "ArrowDown" || e.key === "Tab") e.preventDefault();
      return;
    }
    if (e.key === "Enter") exec(value);
    else if (e.key === "r" && e.ctrlKey) { e.preventDefault(); setSearch({ saved: value, skip: 0 }); setValue(""); }
    else if (e.key === "ArrowUp") { e.preventDefault(); const i = pos < 0 ? sess.hist.length - 1 : Math.max(0, pos - 1); if (sess.hist[i] !== undefined) { setPos(i); setValue(sess.hist[i]); } }
    else if (e.key === "ArrowDown") { e.preventDefault(); const i = pos + 1; if (pos >= 0 && i < sess.hist.length) { setPos(i); setValue(sess.hist[i]); } else { setPos(-1); setValue(""); } }
    else if (e.key === "l" && e.ctrlKey) { e.preventDefault(); clear(); }
    else if (e.key === "c" && e.ctrlKey) { e.preventDefault(); change(key, caseId, (s) => { s.logs[sh] = [...s.logs[sh], { id: s.next++, text: `${value}^C`, prompt: promptFor(s.world, sh) }]; }); setValue(""); }
    else if (e.key === "Tab") {
      e.preventDefault();
      const opts = completeLab(sess.world, sh, value);
      if (opts.length === 1) setValue(`${opts[0]} `);
      else if (opts.length > 1) change(key, caseId, (s) => { s.logs[sh] = [...s.logs[sh], { id: s.next++, text: opts.map((o) => o.slice(o.lastIndexOf(" ") + 1)).join("   "), tone: "dim" }]; });
    }
  };

  const prompt = promptFor(sess.world, sh);
  const terminal = (
    <div className={cx("rounded-lg overflow-hidden border border-[var(--term-line)] bg-[var(--term-bg)] min-w-0 flex flex-col", scheme.cls, open && "h-full")}>
      <div className="flex items-center gap-1.5 px-3 h-8 bg-[var(--term-bar)] border-b border-[var(--term-line)] shrink-0">
        <span className="text-[11px] text-[var(--term-dim)] font-mono truncate mr-auto">{title ? `${title} · ${host}` : host}</span>
        <button type="button" onClick={scheme.next} aria-label={`Terminal colours: ${scheme.label}. Change`} title={`Terminal colours: ${scheme.label}. Click to change: match the site, light, dark`} className={btn}>{scheme.pref === "light" ? <Sun size={13} /> : scheme.pref === "dark" ? <Moon size={13} /> : <Monitor size={13} />}</button>
        <button type="button" onClick={() => setKeys((k) => !k)} aria-pressed={keys} aria-label="Show the on-screen keys" title="On-screen keys (Tab, arrows, Ctrl+C, symbols)" className={cx(btn, keys && "bg-[var(--term-key-on)] text-[var(--term-ink)]")}><Keyboard size={13} /></button>
        <button type="button" onClick={clear} aria-label="Clear the console" title="Clear (Ctrl+L)" className={btn}><Trash2 size={13} /></button>
        <button type="button" onClick={reset} aria-label="Reset the lab to its starting state" title="Reset the lab" className={btn}><RotateCcw size={13} /></button>
        <button type="button" onClick={() => setOpen((o) => !o)} aria-label={open ? "Dock the terminal" : "Pop the terminal out into a window"} title={open ? "Dock (Esc)" : "Pop out"} className={btn}>{open ? <Minimize2 size={13} /> : <Maximize2 size={13} />}</button>
      </div>
      {/* biome-ignore lint/a11y/useKeyWithClickEvents: a click anywhere in the terminal moves focus to its input, which is reachable from the keyboard */}
      <div ref={box} role="log" aria-label="Lab terminal" onClick={() => input.current?.focus()} className={cx("term px-3 py-2 overflow-auto cursor-text", open ? "flex-1 min-h-0" : layout === "split" ? "h-80" : "h-72")}>
        {rows.map((r) => (
          <div key={r.id} className="whitespace-pre-wrap break-all">{r.prompt ? <><span className="text-[var(--term-prompt)]">{r.prompt}</span> <span className="text-[var(--term-ink)]">{r.text}</span></> : <span className={TONE[r.tone ?? ""]}>{r.text || " "}</span>}</div>
        ))}
        <div className={cx("flex items-baseline gap-2", busy && "h-0 overflow-hidden")}>
          <span className="text-[var(--term-prompt)] whitespace-pre shrink-0">{search ? "(reverse-i-search)" : prompt}</span>
          <input ref={input} value={value} onChange={(e) => { setValue(e.target.value); if (search) setSearch({ ...search, skip: 0 }); }} onKeyDown={onKey} spellCheck={false} autoCapitalize="off" autoCorrect="off" autoComplete="off" enterKeyHint="go"
            aria-label={search ? "Search the command history" : "Terminal command"}
            style={{ outline: "none", boxShadow: "none" }} className="flex-1 min-w-[8ch] bg-transparent border-0 text-[var(--term-ink)] font-mono text-[12.5px] caret-[var(--term-accent)] p-0" />
        </div>
        {search && <div className="text-[var(--term-dim)] whitespace-pre-wrap break-all" aria-live="polite">{found ? `-> ${found}` : value ? "(no match in the history)" : "type to search the history"}  <span className="opacity-80">Enter uses it, Ctrl+R finds the next, Esc cancels</span></div>}
      </div>
      {keys && <KeyBar input={input} />}
    </div>
  );

  const picker = (
    <ul className={cx("space-y-2 min-w-0 overflow-y-auto pr-1", layout === "stack" ? "max-h-[26rem]" : "max-h-80")}>
      {list.map((c) => (
        <li key={c.cmd} className="rounded-lg border border-line p-3 min-w-0">
          <div className="mb-1"><Badge tone="brand">{c.tool}</Badge></div>
          <code className="block font-mono text-xs break-all">{c.cmd}</code>
          <p className="text-xs text-muted mt-1">{c.why}</p>
          <div className="flex flex-wrap gap-1.5 mt-2">
            <Button size="sm" icon={<Play size={13} />} disabled={busy} onClick={() => { exec(c.cmd); input.current?.focus({ preventScroll: true }); }}>Show in console</Button>
            <Button size="sm" variant="ghost" icon={<Copy size={13} />} onClick={() => copy(c)} aria-label={`Copy command: ${c.cmd}`}>Copy</Button>
          </div>
        </li>
      ))}
    </ul>
  );

  const controls = (
    <div className="flex flex-wrap items-center gap-2">
      <Segmented value={sh} onChange={(v) => { setSh(v); setSearch(null); }} size="sm" options={MACHINES.map((m) => ({ value: m.sh, label: m.label }))} />
      <Segmented value={shown} onChange={setPhase} size="sm" options={phases.map((p) => ({ value: p, label: p }))} />
    </div>
  );

  return (
    <div className="space-y-3 min-w-0">
      {controls}
      {list.length === 0 && <p className="text-xs text-muted">No commands for this machine in this case yet.</p>}
      {open ? (
        <>
          {picker}
          <div className="rounded-lg border border-dashed border-line p-3 text-sm text-muted flex items-center justify-between gap-3">
            <span>The terminal is open in a window.</span>
            <Button size="sm" onClick={() => setOpen(false)}>Dock it here</Button>
          </div>
          {createPortal(
            <div className="fixed inset-0 z-[70] grid place-items-center bg-black/50 p-4" onPointerDown={(e) => { if (e.target === e.currentTarget) setOpen(false); }}>
              <div role="dialog" aria-label="Lab terminal" className={cx("flex flex-col gap-2 rounded-lg border border-[var(--term-line)] shadow-2xl bg-[var(--term-bg)] p-2", scheme.cls)} style={{ width: "min(1000px, 94vw)", height: "min(620px, 86vh)", resize: "both", overflow: "auto" }}>
                <div className="flex items-center gap-2 px-1">{controls}</div>
                <div className="flex-1 min-h-0">{terminal}</div>
              </div>
            </div>, document.body)}
        </>
      ) : layout === "split" ? <div className="grid lg:grid-cols-2 gap-4 items-start"><div className="order-2 lg:order-1 min-w-0">{picker}</div><div className="order-1 lg:order-2 min-w-0">{terminal}</div></div> : <>{terminal}{picker}</>}
    </div>
  );
}
