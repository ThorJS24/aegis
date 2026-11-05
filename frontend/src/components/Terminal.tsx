import { useCallback, useEffect, useRef, useState } from "react";
import type { Ctx, Line, Profile } from "../lib/devices";
import { banner, complete, newShell, promptOf, run, type Result, type Shell } from "../lib/shell";
import { cx } from "./ui";

const KEY = (id: string) => `aegis-console-${id}`;
type Row = Line | { t: string; prompt: string };
interface Saved { rows: Row[]; hist: string[]; sh: Shell }
const load = (id: string): Saved | null => { try { return JSON.parse(sessionStorage.getItem(KEY(id)) ?? "null"); } catch { return null; } };

/** Colours a bash-style prompt (user@host:path$) the way a real terminal does; other prompts stay plain. */
function Prompt({ text }: { text: string }) {
  const m = /^(.+?@.+?):(.*)([$#])$/.exec(text);
  if (!m) return <span className="text-[#7a9bff]">{text}</span>;
  return <><span className="text-[#46c58f]">{m[1]}</span><span className="text-[#cfd6e4]">:</span><span className="text-[#7a9bff]">{m[2]}</span><span className="text-[#cfd6e4]">{m[3]}</span></>;
}

/**
 * A console for one simulated device. Commands are answered the way the real tools answer, with their timing (ping and scans stream,
 * Ctrl+C stops them), from the device profile and the map. Nothing leaves the browser.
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
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);
  const job = useRef<{ res: Result; printed: number } | null>(null);
  const box = useRef<HTMLDivElement>(null);
  const input = useRef<HTMLInputElement>(null);
  const prompt = promptOf(profile, shell.current);

  const stop = useCallback(() => { if (timer.current) clearTimeout(timer.current); timer.current = null; job.current = null; setBusy(false); }, []);

  // A different device is a different console, and each one remembers its own session until the tab closes.
  useEffect(() => {
    stop();
    const l = load(ctx.node.id);
    saved.current = l;
    shell.current = l?.sh ?? newShell(profile);
    setRows(l?.rows ?? banner(profile, ctx)); setHist(l?.hist ?? []); setValue("");
    return stop;
  }, [ctx.node.id]); // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => { try { sessionStorage.setItem(KEY(ctx.node.id), JSON.stringify({ rows: rows.slice(-300), hist: hist.slice(-50), sh: shell.current })); } catch { /* storage unavailable */ } }, [rows, hist, ctx.node.id, tick]);
  useEffect(() => { box.current?.scrollTo({ top: box.current.scrollHeight }); }, [rows, busy]);
  useEffect(() => { if (!busy) input.current?.focus({ preventScroll: true }); }, [busy]);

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
    setHist((h) => (cmd.trim() && h[h.length - 1] !== cmd && shell.current.mode !== "mysql" ? [...h, cmd] : h));
    setPos(-1); setValue("");
    if (res.clear) { setRows([]); return; }
    setRows((r) => [...r, { t: cmd, prompt: p0 }]);
    if (cmd.trim() === "history") { setRows((r) => [...r, ...hist.map((h, i) => ({ t: `${String(i + 1).padStart(5)}  ${h}` }))]); return; }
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

  return (
    <div className="rounded-lg overflow-hidden border border-line">
      <div className="flex items-center gap-1.5 px-3 h-8 bg-[#12151c] border-b border-[#242936]" aria-hidden>
        <span className="size-2.5 rounded-full bg-[#3a4152]" /><span className="size-2.5 rounded-full bg-[#3a4152]" /><span className="size-2.5 rounded-full bg-[#3a4152]" />
        <span className="ml-2 text-[11px] text-[#7d869a] font-mono truncate">{profile.hostname} · {profile.ip}</span>
        <span className="ml-auto text-[10px] uppercase tracking-wide text-[#5d667a] shrink-0">emulated</span>
      </div>
      <div className="term px-3 py-2 overflow-auto cursor-text focus-within:shadow-[inset_0_0_0_1px_#7a9bff55]" style={{ height }} ref={box} onClick={() => input.current?.focus()} role="log" aria-label={`Console of ${ctx.node.label}`}>
        {rows.map((r, i) => (
          <div key={i} className={cx("whitespace-pre", "prompt" in r ? "text-[#e9ebf1]" : (r as Line).tone)}>
            {"prompt" in r ? <>{r.prompt && <><Prompt text={r.prompt} /> </>}{r.t}</> : r.t || " "}
          </div>
        ))}
        <div className={cx("flex items-center gap-2", busy && "h-0 overflow-hidden")}>
          <span className="shrink-0 whitespace-pre"><Prompt text={prompt} /></span>
          <input ref={input} value={value} onChange={(e) => setValue(e.target.value)} onKeyDown={onKey} spellCheck={false} autoCapitalize="off" autoComplete="off" aria-label="Console command"
            style={{ outline: "none", boxShadow: "none" }} className="flex-1 min-w-[8ch] bg-transparent border-0 text-[#e9ebf1] font-mono text-[12.5px] caret-[#7a9bff]" />
        </div>
      </div>
      {suggest.length > 0 && (
        <div className="flex flex-wrap items-center gap-1.5 px-3 py-2 bg-surface2 border-t border-line">
          <span className="text-[11px] text-muted self-center mr-1">Try</span>
          {suggest.map((s) => <button key={s} type="button" disabled={busy} onClick={() => { exec(s); input.current?.focus(); }} className="h-6 px-2 rounded border border-line bg-surface text-[11px] font-mono hover:border-brand disabled:opacity-50">{s}</button>)}
          {busy && <span className="ml-auto text-[11px] text-muted">Ctrl+C to stop</span>}
        </div>
      )}
    </div>
  );
}
