import { Eraser, Pencil } from "lucide-react";
import { type KeyboardEvent, useEffect, useRef, useState } from "react";
import { cx } from "./ui";

export interface TLine { t: string; tone?: string }
export interface TerminalApi {
  /** Runs one typed line and returns what to print. The terminal itself handles clear and history. */
  exec: (line: string) => Promise<TLine[]>;
  /** Command names for Tab completion. */
  commands: string[];
  /** Ready-made lines. Choosing one only puts it in the prompt, so it can be changed before it is sent. */
  examples: string[];
  banner: TLine[];
  prompt: string;
  title: string;
  disabled?: boolean;
  disabledNote?: string;
}

const TONE: Record<string, string> = { crit: "text-[var(--term-crit)]", warn: "text-[var(--term-warn)]", ok: "text-[var(--term-ok)]", dim: "text-[var(--term-dim)]", cmd: "text-[var(--term-ink)] font-semibold" };

/** One session per terminal key, kept while the page is open, so switching between views does not lose the history or the screen. */
type Row = TLine & { k: number };
let next = 0;
const rows = (ls: TLine[]): Row[] => ls.map((l) => ({ ...l, k: next++ }));
const sessions = new Map<string, { out: Row[]; hist: string[] }>();

/** A real prompt you type into. Arrow keys walk the history, Tab completes a command, Ctrl+L clears the screen, and the example lines under it are there to be edited, not just run. */
export function AttackerTerminal({ id, api, height = 360 }: { id: string; api: TerminalApi; height?: number }) {
  const s = sessions.get(id) ?? { out: rows(api.banner), hist: [] };
  sessions.set(id, s);
  const [out, setOut] = useState<Row[]>(s.out);
  const [value, setValue] = useState("");
  const [pos, setPos] = useState(-1);
  const [busy, setBusy] = useState(false);
  const box = useRef<HTMLDivElement>(null);
  const input = useRef<HTMLInputElement>(null);
  // biome-ignore lint/correctness/useExhaustiveDependencies: out is the trigger: keep the newest line in view
  useEffect(() => { if (box.current) box.current.scrollTop = box.current.scrollHeight; }, [out]);
  const print = (lines: TLine[]) => { s.out = [...s.out, ...rows(lines)].slice(-800); setOut(s.out); };

  const submit = async () => {
    const line = value.trim();
    setValue(""); setPos(-1);
    if (!line) { print([{ t: `${api.prompt} `, tone: "dim" }]); return; }
    s.hist = [...s.hist.filter((h) => h !== line), line].slice(-100);
    print([{ t: `${api.prompt} ${line}`, tone: "cmd" }]);
    if (line === "clear") { s.out = []; setOut([]); return; }
    if (line === "history") { print(s.hist.map((h, i) => ({ t: `${String(i + 1).padStart(4)}  ${h}`, tone: "dim" }))); return; }
    setBusy(true);
    try { print(await api.exec(line)); } catch (e) { print([{ t: (e as Error).message || "That did not work.", tone: "warn" }]); } finally { setBusy(false); input.current?.focus(); }
  };

  const onKey = (e: KeyboardEvent<HTMLInputElement>) => {
    if (e.key === "Enter") { e.preventDefault(); if (!busy && !api.disabled) void submit(); }
    else if (e.key === "ArrowUp") { e.preventDefault(); const n = Math.min(s.hist.length - 1, pos + 1); if (n >= 0) { setPos(n); setValue(s.hist[s.hist.length - 1 - n]); } }
    else if (e.key === "ArrowDown") { e.preventDefault(); const n = pos - 1; setPos(n); setValue(n < 0 ? "" : s.hist[s.hist.length - 1 - n]); }
    else if (e.key === "Tab") {
      e.preventDefault();
      const first = value.split(/\s+/)[0];
      if (value && !value.includes(" ")) {
        const hit = api.commands.filter((c) => c.startsWith(first));
        if (hit.length === 1) setValue(`${hit[0]} `);
        else if (hit.length > 1) print([{ t: hit.join("   "), tone: "dim" }]);
      }
    } else if (e.key === "l" && e.ctrlKey) { e.preventDefault(); s.out = []; setOut([]); }
    else if (e.key === "c" && e.ctrlKey) { e.preventDefault(); print([{ t: `${api.prompt} ${value}^C`, tone: "dim" }]); setValue(""); }
  };

  return (
    <div className="space-y-2">
      <div className="rounded-xl overflow-hidden border border-[var(--term-line)] bg-[var(--term-bg)] text-[var(--term-ink)]">
        <div className="flex items-center gap-2 px-3 h-8 bg-[var(--term-bar)] border-b border-[var(--term-line)] text-xs text-[var(--term-dim)]">
          <span className="font-mono truncate flex-1">{api.title}</span>
          <button type="button" aria-label="Clear the screen" title="Clear (Ctrl+L)" className="grid place-items-center size-6 rounded hover:bg-[var(--term-key-on)]" onClick={() => { s.out = []; setOut([]); input.current?.focus(); }}><Eraser size={13} /></button>
        </div>
        {/* biome-ignore lint/a11y/useKeyWithClickEvents: the whole screen focuses the prompt, which is the real keyboard target */}
        <div ref={box} role="log" aria-live="polite" aria-label={api.title} className="px-3 py-2 overflow-y-auto font-mono text-[12.5px] leading-relaxed" style={{ height }} onClick={() => { if (!window.getSelection()?.toString()) input.current?.focus(); }}>
          {out.map((l) => <div key={l.k} className={cx("whitespace-pre-wrap break-words", TONE[l.tone ?? ""] ?? "")}>{l.t || " "}</div>)}
          <div className="flex items-center gap-2">
            <span className="text-[var(--term-prompt)] shrink-0">{api.prompt}</span>
            <input ref={input} value={value} onChange={(e) => setValue(e.target.value)} onKeyDown={onKey} disabled={api.disabled} spellCheck={false} autoCapitalize="off" autoCorrect="off" autoComplete="off" aria-label="Command"
              placeholder={api.disabled ? api.disabledNote : busy ? "running..." : "type a command, or pick an example below"} className="flex-1 min-w-0 bg-transparent outline-none text-[var(--term-ink)] placeholder:text-[var(--term-dim)]" />
          </div>
        </div>
      </div>
      <div>
        <div className="text-xs text-muted mb-1.5 flex items-center gap-1.5"><Pencil size={12} />Examples. Choosing one puts it in the prompt so you can change it before you press Enter.</div>
        <div className="flex flex-wrap gap-1.5">
          {api.examples.map((x) => (
            <button type="button" key={x} disabled={api.disabled} title={x} onClick={() => { setValue(x); setPos(-1); input.current?.focus(); }}
              className="max-w-full h-7 px-2 rounded-md border border-line bg-surface2 text-[11px] font-mono truncate hover:border-brand disabled:opacity-50">{x}</button>
          ))}
        </div>
      </div>
    </div>
  );
}
