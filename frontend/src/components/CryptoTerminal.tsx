import { Palette, Trash2 } from "lucide-react";
import { useCallback, useEffect, useRef, useState } from "react";
import { ApiError, get, post } from "../lib/api";
import { useTermScheme } from "../lib/termScheme";
import { cx } from "./ui";

export interface Step { step: string; detail: string }
type Kind = "in" | "title" | "step" | "detail" | "out" | "ok" | "err" | "warn" | "dim";
interface Row { id: number; kind: Kind; text: string }
interface Cipher { label: string; safe: boolean; family: string; about: string; key: number }
export interface Catalogue { ciphers: Record<string, Cipher>; kdfs: Record<string, { label: string; about: string }>; purposes: Record<string, { label: string; mode: "password" | "certificate"; alg: string; kdf: string; why: string }> }
export interface CertLite { serial: string; cn: string; usage: string; state: string; has_key: boolean; can_use: boolean; algo_label: string }

/** What the terminal remembers between commands, so `decrypt` can use what `encrypt` just made. */
interface Memory { env: string; bundle: { signature: string; certificate: string; text: string } | null }

export interface Term {
  rows: Row[]; busy: boolean;
  /** Replay the steps of an operation, one at a time, the way they happened. */
  trace: (title: string, steps: Step[], outcome?: { ok: boolean; text: string }) => Promise<void>;
  say: (kind: Kind, text: string) => void;
  remember: (m: Partial<Memory>) => void;
  run: (line: string) => Promise<void>;
  clear: () => void;
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

/** Split a command line the way a shell does: spaces separate words unless the words are quoted. */
function words(line: string): string[] {
  const out: string[] = [];
  const re = /"([^"]*)"|'([^']*)'|(\S+)/g;
  for (let m = re.exec(line); m; m = re.exec(line)) out.push(m[1] ?? m[2] ?? m[3]);
  return out;
}

const HELP = [
  "Commands (every one prints the steps as it works):",
  "  encrypt [--for <purpose>] [-a <cipher>] [-k <kdf>] (-p <password> | -c <cert>) <text>",
  "  decrypt [-p <password>] [last | <envelope json>]",
  "  tamper               flip one bit of the last encrypted message, then try `decrypt`",
  "  sign -c <cert> <text>          verify [<text>]   check the last signature against text",
  "  hash [-a <algo>] [-k <hmac key>] <text>",
  "  algos   purposes   certs   last   clear   help",
  "Example:  encrypt --for files -p \"correct horse\" \"marks: 91\"",
];

export function useCryptoTerm(getCerts: () => CertLite[]): Term {
  const [rows, setRows] = useState<Row[]>([]);
  const [busy, setBusy] = useState(false);
  const id = useRef(1);
  const chain = useRef<Promise<void>>(Promise.resolve());
  const mem = useRef<Memory>({ env: "", bundle: null });
  const cat = useRef<Catalogue | null>(null);

  const push = useCallback((kind: Kind, text: string) => setRows((r) => [...r.slice(-600), { id: id.current++, kind, text }]), []);
  const queue = useCallback((fn: () => Promise<void>) => { chain.current = chain.current.then(fn, fn); return chain.current; }, []);

  const trace = useCallback((title: string, steps: Step[], outcome?: { ok: boolean; text: string }) => queue(async () => {
    push("title", title);
    let n = 0;
    for (const s of steps) {
      await sleep(170);
      push("step", `${String(++n).padStart(2, " ")}. ${s.step}`);
      if (s.detail) push("detail", `      ${s.detail}`);
    }
    if (outcome) { await sleep(120); push(outcome.ok ? "ok" : "err", outcome.text); }
  }), [push, queue]);

  const catalogue = async (): Promise<Catalogue> => {
    if (!cat.current) cat.current = await get<Catalogue>("/api/pki/algorithms");
    return cat.current;
  };
  const findCert = (q: string, usage?: string): CertLite => {
    const all = getCerts().filter((c) => c.state === "valid" && c.has_key && c.can_use && (!usage || c.usage === usage));
    const hit = all.filter((c) => c.serial.startsWith(q.toLowerCase()) || c.cn.toLowerCase() === q.toLowerCase());
    const part = hit.length ? hit : all.filter((c) => c.cn.toLowerCase().includes(q.toLowerCase()));
    if (part.length === 0) throw new Error(`No usable ${usage ? `${usage} ` : ""}certificate matches "${q}". Type certs to list them.`);
    if (part.length > 1) throw new Error(`"${q}" matches ${part.length} certificates: ${part.map((c) => c.cn).join(", ")}. Be more specific or use the serial.`);
    return part[0];
  };

  const opts = (args: string[]) => {
    const flags: Record<string, string> = {}; const rest: string[] = [];
    for (let i = 0; i < args.length; i++) {
      const a = args[i];
      if (a === "last") { rest.push(a); continue; }
      if (/^-{1,2}[a-z]/i.test(a)) { const key = a.replace(/^-+/, ""); flags[{ password: "p", cert: "c", alg: "a", kdf: "k", key: "k" }[key] ?? key] = args[++i] ?? ""; } else rest.push(a);
    }
    return { flags, rest };
  };

  const fail = (e: unknown) => {
    const body = e instanceof ApiError ? (e.body as { trace?: Step[] } | null) : null;
    return body?.trace?.length ? trace("What happened before it refused", body.trace, { ok: false, text: (e as Error).message }) : Promise.resolve(void push("err", (e as Error).message));
  };

  const run = async (line: string) => {
    const w = words(line);
    if (!w.length) return;
    push("in", line);
    const [cmd, ...args] = w;
    setBusy(true);
    try {
      if (cmd === "help") for (const l of HELP) push("dim", l);
      else if (cmd === "clear") setRows([]);
      else if (cmd === "algos") {
        const c = await catalogue();
        push("title", "Ciphers");
        for (const [k, v] of Object.entries(c.ciphers)) push(v.safe ? "out" : "warn", `  ${k.padEnd(20)} ${v.label}${v.safe ? "" : "   (NO tamper detection)"}`);
        push("title", "Key derivation (password to key)");
        for (const [k, v] of Object.entries(c.kdfs)) push("out", `  ${k.padEnd(20)} ${v.label}`);
        push("dim", "Pick one with -a and -k. The Encrypt panel above explains each choice.");
      } else if (cmd === "purposes") {
        const c = await catalogue();
        for (const [k, v] of Object.entries(c.purposes)) { push("out", `  ${k.padEnd(9)} ${v.label}`); push("dim", `            ${v.alg}, ${v.mode === "certificate" ? "certificate" : v.kdf}`); }
        push("dim", "Use one with: encrypt --for <name> ...");
      } else if (cmd === "certs") {
        const cs = getCerts();
        if (!cs.length) push("dim", "No certificates yet. Issue one on the Certificates tab.");
        for (const c of cs) push(c.state === "valid" ? "out" : "warn", `  ${c.serial.slice(0, 10)}  ${c.cn.padEnd(28)} ${c.usage.padEnd(11)} ${c.algo_label}  ${c.state}${c.has_key ? "" : "  (no key held)"}`);
      } else if (cmd === "last") push(mem.current.env ? "out" : "dim", mem.current.env || "Nothing encrypted yet.");
      else if (cmd === "encrypt") {
        const c = await catalogue();
        const { flags, rest } = opts(args);
        const p = flags.for ? c.purposes[flags.for] : undefined;
        if (flags.for && !p) throw new Error(`Unknown purpose "${flags.for}". Type purposes.`);
        const alg = flags.a ?? p?.alg ?? "aes-256-gcm";
        const kdf = flags.k ?? p?.kdf ?? "scrypt";
        const certMode = flags.c !== undefined || (!flags.p && p?.mode === "certificate");
        const text = rest.join(" ");
        if (!text) throw new Error("Nothing to encrypt. Add the text at the end, in quotes if it has spaces.");
        if (p) push("dim", `Purpose "${p.label}": ${p.why}`);
        const body = certMode
          ? { mode: "certificate", serial: findCert(flags.c ?? "", "encryption").serial, alg, data: text, b64: false }
          : { mode: "password", password: flags.p ?? "", alg, kdf, data: text, b64: false };
        if (!certMode && !flags.p) throw new Error("A password mode needs -p <password>, or use -c <cert> for a certificate holder.");
        const r = await post<{ envelope: string; trace: Step[]; bytes_in: number; bytes_out: number }>("/api/pki/encrypt", body);
        mem.current.env = r.envelope;
        await trace("encrypt", r.trace, { ok: true, text: `Done: ${r.bytes_in} bytes in, ${r.bytes_out} bytes out. Saved as "last".` });
        push("out", r.envelope.length > 200 ? `${r.envelope.slice(0, 200)}…` : r.envelope);
      } else if (cmd === "decrypt") {
        const { flags, rest } = opts(args);
        const env = rest[0] && rest[0] !== "last" ? rest.join(" ") : mem.current.env;
        if (!env) throw new Error("Nothing to decrypt. Run encrypt first, or paste an envelope.");
        const r = await post<{ data: string; text: boolean; bytes: number; trace: Step[] }>("/api/pki/decrypt", { envelope: env, password: flags.p ?? "" });
        await trace("decrypt", r.trace, { ok: true, text: `Recovered ${r.bytes} bytes${r.text ? "" : " (binary, shown as base64)"}:` });
        push("out", `  ${r.data}`);
      } else if (cmd === "tamper") {
        if (!mem.current.env) throw new Error("Nothing to tamper with. Run encrypt first.");
        const e = JSON.parse(mem.current.env) as { ct: string };
        const raw = Uint8Array.from(atob(e.ct), (ch) => ch.charCodeAt(0));
        raw[0] ^= 1;
        e.ct = btoa(String.fromCharCode(...raw));
        mem.current.env = JSON.stringify(e);
        push("warn", "Flipped one bit of the first ciphertext byte. This is what an attacker who can edit the stored message does.");
        push("dim", "Now run: decrypt " + "(with -p if it is a password message)");
      } else if (cmd === "hash") {
        const { flags, rest } = opts(args);
        const r = await post<{ hex: string; trace: Step[] }>("/api/pki/hash", { data: rest.join(" "), algo: flags.a ?? "sha256", hmac_key: flags.k ?? "" });
        await trace(flags.k ? "hmac" : "hash", r.trace);
      } else if (cmd === "sign") {
        const { flags, rest } = opts(args);
        const cert = findCert(flags.c ?? "", "signing");
        const text = rest.join(" ");
        const r = await post<{ signature: string; certificate: string; trace: Step[] }>("/api/pki/sign", { serial: cert.serial, data: text, b64: false });
        mem.current.bundle = { signature: r.signature, certificate: r.certificate, text };
        await trace("sign", r.trace, { ok: true, text: "Signed. Try: verify   or change the text:  verify \"another text\"" });
      } else if (cmd === "verify") {
        const b = mem.current.bundle;
        if (!b) throw new Error("No signature yet. Run sign first.");
        const text = args.length ? args.join(" ") : b.text;
        const r = await post<{ trusted: boolean; signature_valid: boolean; trace: Step[] }>("/api/pki/verify", { data: text, b64: false, signature: b.signature, certificate: b.certificate });
        await trace("verify", r.trace, { ok: r.trusted, text: r.trusted ? "Genuine and trusted." : r.signature_valid ? "Signature matches but the certificate is not trusted." : "Signature does NOT match this data." });
      } else push("err", `${cmd}: not a command. Type help.`);
    } catch (e) {
      await fail(e);
    } finally {
      await chain.current;
      setBusy(false);
    }
  };

  return {
    rows, busy, trace, run,
    say: (kind, text) => push(kind, text),
    remember: (m) => { mem.current = { ...mem.current, ...m }; },
    clear: () => setRows([]),
  };
}

const TONE: Record<Kind, string> = { in: "text-[var(--term-ink)]", title: "text-[var(--term-accent)] font-semibold mt-1.5", step: "text-[var(--term-ink)]", detail: "text-[var(--term-dim)]", out: "text-[var(--term-ink)]", ok: "text-[var(--term-ok)]", err: "text-[var(--term-crit)]", warn: "text-[var(--term-warn)]", dim: "text-[var(--term-dim)]" };

export function CryptoTerminal({ term }: { term: Term }) {
  const [value, setValue] = useState("");
  const hist = useRef<string[]>([]);
  const at = useRef(-1);
  const box = useRef<HTMLDivElement>(null);
  const input = useRef<HTMLInputElement>(null);
  const scheme = useTermScheme();
  // biome-ignore lint/correctness/useExhaustiveDependencies: rows is the trigger: the view follows the newest line
  useEffect(() => { const el = box.current; if (el) el.scrollTop = el.scrollHeight; }, [term.rows]);
  // biome-ignore lint/correctness/useExhaustiveDependencies: runs once, to greet an empty terminal
  useEffect(() => { if (term.rows.length === 0) term.say("dim", "Type help. Everything you do in the panels above also prints its steps here."); }, []);
  const onKey = (e: React.KeyboardEvent<HTMLInputElement>) => {
    if (e.key === "Enter" && !term.busy) {
      const line = value.trim();
      if (line) { hist.current.push(line); at.current = hist.current.length; }
      setValue("");
      void term.run(line);
    } else if (e.key === "ArrowUp" && hist.current.length) { e.preventDefault(); at.current = Math.max(0, at.current - 1); setValue(hist.current[at.current] ?? ""); }
    else if (e.key === "ArrowDown" && hist.current.length) { e.preventDefault(); at.current = Math.min(hist.current.length, at.current + 1); setValue(hist.current[at.current] ?? ""); }
    else if (e.key === "l" && e.ctrlKey) { e.preventDefault(); term.clear(); }
  };
  const tries = ["help", "algos", "purposes", "encrypt --for files -p \"correct horse\" \"marks: 91\"", "decrypt -p \"correct horse\"", "tamper"];
  return (
    <div className={cx("rounded-lg overflow-hidden border border-line", scheme.cls)}>
      <div className="flex items-center gap-1.5 px-3 h-8 bg-[var(--term-bar)] border-b border-[var(--term-line)]">
        <span className="size-2.5 rounded-full bg-[var(--term-line)]" aria-hidden /><span className="size-2.5 rounded-full bg-[var(--term-line)]" aria-hidden /><span className="size-2.5 rounded-full bg-[var(--term-line)]" aria-hidden />
        <span className="ml-2 text-[11px] text-[var(--term-dim)] font-mono">crypto lab · live</span>
        <span className="ml-auto flex items-center gap-0.5">
          <button type="button" onClick={term.clear} className="size-6 grid place-items-center rounded text-[var(--term-dim)] hover:bg-[var(--term-key-on)] hover:text-[var(--term-ink)]" aria-label="Clear the terminal" title="Clear (Ctrl L)"><Trash2 size={13} /></button>
          <button type="button" onClick={scheme.next} className="size-6 grid place-items-center rounded text-[var(--term-dim)] hover:bg-[var(--term-key-on)] hover:text-[var(--term-ink)]" aria-label={`Terminal colours: ${scheme.label}. Change`} title={`Terminal colours: ${scheme.label}`}><Palette size={13} /></button>
        </span>
      </div>
      {/* biome-ignore lint/a11y/useKeyWithClickEvents: a click anywhere in the terminal moves focus to its input, which is operable from the keyboard */}
      <div ref={box} className="term px-3 py-2 overflow-auto cursor-text resize-y" style={{ height: 340, minHeight: 160 }} onClick={() => input.current?.focus()} role="log" aria-live="off" aria-label="Crypto terminal output">
        {term.rows.map((r) => <div key={r.id} className={cx("whitespace-pre-wrap break-all", TONE[r.kind])}>{r.kind === "in" ? <><span className="text-[var(--term-prompt)]">crypto$</span> {r.text}</> : r.text || " "}</div>)}
        <div className={cx("flex items-center gap-2", term.busy && "opacity-40")}>
          <span className="shrink-0 text-[var(--term-prompt)]">crypto$</span>
          <input ref={input} value={value} onChange={(e) => setValue(e.target.value)} onKeyDown={onKey} spellCheck={false} autoCapitalize="off" autoComplete="off" aria-label="Crypto terminal command" disabled={term.busy}
            style={{ outline: "none", boxShadow: "none" }} className="flex-1 min-w-[8ch] bg-transparent border-0 text-[var(--term-ink)] font-mono caret-[var(--term-accent)]" />
        </div>
      </div>
      <div className="flex flex-wrap items-center gap-1.5 px-3 py-2 bg-surface2 border-t border-line">
        <span className="text-[11px] text-muted mr-1">Try</span>
        {tries.map((s) => <button key={s} type="button" disabled={term.busy} onClick={() => { void term.run(s); input.current?.focus(); }} className="h-6 px-2 rounded border border-line bg-surface text-[11px] font-mono hover:border-brand disabled:opacity-50 max-w-full truncate">{s}</button>)}
      </div>
    </div>
  );
}
