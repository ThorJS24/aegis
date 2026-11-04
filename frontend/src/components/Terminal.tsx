import { useEffect, useMemo, useRef, useState } from "react";
import { banner, commandsFor, run, type Ctx, type Line, type Profile } from "../lib/devices";

const KEY = (id: string) => `aegis-console-${id}`;
const load = (id: string): { rows: Row[]; hist: string[]; cwd: string } | null => { try { return JSON.parse(sessionStorage.getItem(KEY(id)) ?? "null"); } catch { return null; } };
import { cx } from "./ui";

type Row = Line | { t: string; prompt: true };

/** A small console for one simulated device. Commands are answered from the device profile and the map, nothing leaves the browser. */
export function Terminal({ ctx, profile, suggest = [], height = 300 }: { ctx: Ctx; profile: Profile; suggest?: string[]; height?: number }) {
  const saved = useRef(load(ctx.node.id));
  const [rows, setRows] = useState<Row[]>(() => saved.current?.rows ?? banner(profile, ctx));
  const [cwd, setCwd] = useState(() => saved.current?.cwd ?? "/home/ops");
  const [value, setValue] = useState("");
  const [hist, setHist] = useState<string[]>(() => saved.current?.hist ?? []);
  const [pos, setPos] = useState(-1);
  const box = useRef<HTMLDivElement>(null);
  const input = useRef<HTMLInputElement>(null);
  const names = useMemo(() => commandsFor(profile), [profile]);

  // A different device is a different console, and each one remembers its own session until the tab closes.
  useEffect(() => { const l = load(ctx.node.id); saved.current = l; setRows(l?.rows ?? banner(profile, ctx)); setHist(l?.hist ?? []); setCwd(l?.cwd ?? "/home/ops"); setValue(""); }, [ctx.node.id]); // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => { try { sessionStorage.setItem(KEY(ctx.node.id), JSON.stringify({ rows: rows.slice(-200), hist: hist.slice(-50), cwd })); } catch { /* storage unavailable */ } }, [rows, hist, cwd, ctx.node.id]);
  const prompt = profile.family === "linux" || profile.family === "sql" ? profile.prompt.replace(":~$", `:${cwd === "/home/ops" ? "~" : cwd}$`) : profile.prompt;
  useEffect(() => { box.current?.scrollTo({ top: box.current.scrollHeight }); }, [rows]);

  const exec = (cmd: string) => {
    const sh = { cwd };
    const res = cmd.trim() === "history" ? { lines: hist.map((h, i) => ({ t: `${String(i + 1).padStart(4)}  ${h}` })) } : run(cmd, ctx, profile, sh);
    if (sh.cwd !== cwd) setCwd(sh.cwd);
    setRows((r) => ("clear" in res && res.clear ? [] : [...r, { t: `${prompt} ${cmd}`, prompt: true }, ...res.lines]));
    if (cmd.trim()) setHist((h) => [...h, cmd]);
    setPos(-1); setValue("");
  };
  const onKey = (e: React.KeyboardEvent<HTMLInputElement>) => {
    if (e.key === "Enter") exec(value);
    else if (e.key === "ArrowUp") { e.preventDefault(); const i = pos < 0 ? hist.length - 1 : Math.max(0, pos - 1); if (hist[i] !== undefined) { setPos(i); setValue(hist[i]); } }
    else if (e.key === "ArrowDown") { e.preventDefault(); const i = pos + 1; if (pos >= 0 && i < hist.length) { setPos(i); setValue(hist[i]); } else { setPos(-1); setValue(""); } }
    else if (e.key === "Tab") { e.preventDefault(); const m = names.filter((n) => n.startsWith(value) && value); if (m.length === 1) setValue(m[0]); else if (m.length > 1) setRows((r) => [...r, { t: m.join("   "), tone: "dim" }]); }
    else if (e.key === "l" && e.ctrlKey) { e.preventDefault(); setRows([]); }
    else if (e.key === "c" && e.ctrlKey) { setRows((r) => [...r, { t: `${prompt} ${value}^C`, prompt: true }]); setValue(""); }
  };

  return (
    <div className="rounded-lg overflow-hidden border border-line">
      <div className="flex items-center gap-1.5 px-3 h-8 bg-[#12151c] border-b border-[#242936]" aria-hidden>
        <span className="size-2.5 rounded-full bg-[#3a4152]" /><span className="size-2.5 rounded-full bg-[#3a4152]" /><span className="size-2.5 rounded-full bg-[#3a4152]" />
        <span className="ml-2 text-[11px] text-[#7d869a] font-mono truncate">{profile.hostname} · {profile.ip}</span>
      </div>
      <div className="term px-3 py-2 overflow-y-auto cursor-text" style={{ height }} ref={box} onClick={() => input.current?.focus()} role="log" aria-label={`Console of ${ctx.node.label}`}>
        {rows.map((r, i) => (
          <div key={i} className={cx("whitespace-pre-wrap break-words", "prompt" in r ? "text-[#e9ebf1]" : (r as Line).tone)}>{r.t || " "}</div>
        ))}
        <div className="flex items-center gap-2">
          <span className="text-[#7a9bff] shrink-0">{prompt}</span>
          <input ref={input} value={value} onChange={(e) => setValue(e.target.value)} onKeyDown={onKey} spellCheck={false} autoCapitalize="off" autoComplete="off" aria-label="Console command"
            className="flex-1 min-w-0 bg-transparent outline-none border-0 text-[#e9ebf1] font-mono text-[12.5px] caret-[#7a9bff]" />
        </div>
      </div>
      {suggest.length > 0 && (
        <div className="flex flex-wrap gap-1.5 px-3 py-2 bg-surface2 border-t border-line">
          <span className="text-[11px] text-muted self-center mr-1">Try</span>
          {suggest.map((s) => <button key={s} onClick={() => { exec(s); input.current?.focus(); }} className="h-6 px-2 rounded border border-line bg-surface text-[11px] font-mono hover:border-brand">{s}</button>)}
        </div>
      )}
    </div>
  );
}
