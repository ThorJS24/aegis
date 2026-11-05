/**
 * The console emulator's entry point. A device answers the way its real counterpart does (same layouts, same wording, same timing),
 * from its profile and the map. Nothing runs and nothing leaves the browser.
 */
import type { Ctx, Line, Profile } from "./devices";
import { L, newShell, promptOf, sysStamp, ago, tokens, TEACH, TEACH_HELP, type Out, type Result, type Shell, type X } from "./shellcore";
import { attackerNames, cloudNames, execAttacker, execCloud, execGateway, execIos, execWin, gatewayNames, iosNames, winNames } from "./shellnet";
import { abs, execLinux, fsOf, grepFilter, LINUX_HELP, linuxNames, mysqlLine, mysqlNames, pathsFor } from "./shellsys";
import { awkFilter, cutFilter, expandVars, redirect, sedFilter } from "./shellmore";

export { fsOf, newShell, promptOf };
export type { Result, Shell };

/** Filters usable after a pipe: grep, head, tail, wc -l, sort, uniq (and the IOS and Windows spellings of grep). */
function filter(cmd: string, lines: Line[]): Line[] | null {
  const [name, ...a] = tokens(cmd);
  const n = (def: number) => { const i = a.indexOf("-n"); return i >= 0 ? Math.max(0, parseInt(a[i + 1], 10) || def) : a[0] && /^-\d+$/.test(a[0]) ? -parseInt(a[0], 10) : def; };
  switch (name) {
    case "grep": return grepFilter(a, lines);
    case "include": case "findstr": case "find": return grepFilter(name === "include" ? a : ["-i", ...a], lines);
    case "exclude": return grepFilter(["-v", ...a], lines);
    case "begin": { const i = lines.findIndex((l) => l.t.includes(a.join(" "))); return i < 0 ? [] : lines.slice(i); }
    case "head": return lines.slice(0, n(10));
    case "tail": return lines.slice(-n(10));
    case "wc": return [L(String(lines.length))];
    case "sort": return [...lines].sort((x, y) => x.t.localeCompare(y.t));
    case "uniq": return lines.filter((l, i) => i === 0 || l.t !== lines[i - 1].t);
    case "awk": return awkFilter(a, lines);
    case "cut": return cutFilter(a, lines);
    case "sed": return sedFilter(a, lines);
    case "tr": { const m = /^(.)$/.exec(a[0] ?? ""); void m; return lines.map((l) => L(l.t.replace(new RegExp(`[${(a[0] ?? "").replace(/[\]\\^-]/g, "\\$&")}]`, "g"), (a[1] ?? "").charAt(0)))); }
    default: return null;
  }
}
const norm = (o: Out): Result => (Array.isArray(o) ? { lines: o } : o);
const splitPipes = (s: string) => s.split(/\|(?=(?:[^"']|"[^"]*"|'[^']*')*$)/);

function dispatch(head: string, x: X): Out {
  const { p, sh } = x;
  if (sh.mode === "mysql") return mysqlLine(head, x);
  switch (p.family) {
    case "netos": return execIos(head, x);
    case "windows": return execWin(head, x);
    case "cloud": return execCloud(head, x);
    case "gateway": return execGateway(head, x);
    case "attacker": return execAttacker(head, x);
    default: { const [name, ...a] = tokens(head); return TEACH[name] ? TEACH[name](a, x) : execLinux(head, x); }
  }
}

export function run(input: string, c: Ctx, p: Profile, sh: Shell = newShell(p)): Result {
  const raw = input.trim();
  const x: X = { c, p, sh, raw };
  if (sh.mode === "mysql") return norm(mysqlLine(raw, x));
  if (!raw) return { lines: [] };
  if (raw === "clear" || raw === "cls") return { lines: [], clear: true };
  const lineMode = p.family === "linux" || p.family === "sql" || p.family === "attacker" || p.family === "cloud";
  let text = lineMode ? expandVars(raw, x) : raw;
  let redir: { path: string; append: boolean } | null = null;
  const rm = lineMode ? /^(.*?)\s*(>>?)\s*([^\s>|]+)\s*$/.exec(text) : null;
  if (rm && !/["'][^"']*>[^"']*["']\s*$/.test(text)) { text = rm[1]; redir = { path: rm[3], append: rm[2] === ">>" }; }
  if (lineMode && /^!!$/.test(text.trim())) return { lines: [L("bash: !!: event not found", "crit")] };
  const [first, ...pipes] = splitPipes(text);
  const head = first.trim();
  if (head === "help" || (head === "?" && p.family !== "netos")) return { lines: helpFor(p, sh) };
  if (head === "history" && p.family !== "netos") return { lines: [] };
  if (head === "exit" && p.family !== "netos") return { lines: [L(p.family === "windows" ? "This console stays open while the panel is open. Select another device to leave." : "logout: this console stays open while the panel is open. Select another device to leave.", "dim")] };
  const out = norm(dispatch(head, x));
  let lines = out.lines;
  for (const pipe of pipes) {
    const f = filter(pipe, lines);
    if (!f) return { lines: [L(`${tokens(pipe)[0] ?? ""}: cannot be used after a pipe here. Try grep, head, tail, wc or sort.`, "crit")] };
    lines = f;
  }
  if (redir) { const r = redirect(redir.path, lines.map((l) => l.t).join("\n"), redir.append, x); return norm(r); }
  return { ...out, lines };
}

function helpFor(p: Profile, sh: Shell): Line[] {
  const names = commandsFor(p, sh).filter((n) => !["help", "clear", "history", "exit", "cls"].includes(n));
  const tip = L("pipes: | grep [-i] [-v] <text>   | head   | tail   | wc -l   | sort    Ctrl+C stops a command, Tab completes, the arrow keys recall history", "dim");
  if (p.family === "netos") return [L("Type ? for the commands of the current mode. Commands can be abbreviated (sh ip int br).", "dim"), ...names.map((n) => L(`  ${n}`)), tip];
  const known: Record<string, string> = { ...LINUX_HELP, ...TEACH_HELP };
  return [L("commands:", "dim"), ...names.map((n) => L(`  ${n.padEnd(16)}${known[n] ?? ""}`.trimEnd())), tip];
}

/** Command words offered for completion in the current state of this console. */
export function commandsFor(p: Profile, sh: Shell = newShell(p)): string[] {
  const base = ["help", "clear", "history", "exit"];
  if (sh.mode === "mysql") return mysqlNames;
  const set = p.family === "netos" ? iosNames(sh.mode === "config" ? "config" : sh.mode === "priv" ? "priv" : "exec")
    : p.family === "windows" ? winNames() : p.family === "cloud" ? cloudNames().map((n) => n.split(" ")[0]) : p.family === "gateway" ? gatewayNames().map((n) => n.split(" ")[0])
    : p.family === "attacker" ? attackerNames() : [...linuxNames(p), ...Object.keys(TEACH)];
  return [...new Set([...set, ...base])].sort();
}

/** Tab completion: every full line the current input could become. */
export function complete(line: string, p: Profile, sh: Shell): string[] {
  if (/\s$/.test(line) === false && !line.includes(" ")) return commandsFor(p, sh).filter((n) => n.startsWith(line) && line).map((n) => n);
  const idx = line.lastIndexOf(" ");
  const before = line.slice(0, idx + 1), last = line.slice(idx + 1);
  const linuxish = p.family === "linux" || p.family === "sql" || p.family === "attacker" || p.family === "cloud";
  if (linuxish && sh.mode !== "mysql") return pathsFor(p, sh.cwd, last, sh).map((x) => before + x);
  void abs; void sysStamp; void ago;
  return [];
}

/** What a console prints when it opens. */
export function banner(p: Profile, c: Ctx): Line[] {
  switch (p.family) {
    case "attacker": return [L("Training workstation on the internet. It can scan what the map exposes and nothing else.", "dim"), L("Try: nmap -sV <device>   or   nmap all", "dim")];
    case "netos": return [L(""), L(`${p.vendor} ${p.os} ${p.version}`), L(`${p.hostname} line con0 is now available`, "dim"), L(p.legacy ? "WARNING: outdated firmware, telnet enabled. Type audit." : "Authorized access only. Activity is forwarded to the Aegis collector.", p.legacy ? "warn" : "dim"), L("Press RETURN to get started. Type ? for commands.", "dim")];
    case "windows": return [L(p.legacy ? "Microsoft Windows [Version 6.1.7601]" : "Microsoft Windows [Version 10.0.26100.2033]"), L(p.legacy ? "Copyright (c) 2009 Microsoft Corporation.  All rights reserved." : "(c) Microsoft Corporation. All rights reserved."), L(""), ...(p.legacy ? [L("WARNING: this PC runs an unsupported Windows with open file sharing. Type audit.", "warn")] : [])];
    default: {
      const out: Line[] = [L(`Welcome to ${p.vendor} ${p.version} (${p.arch})  [${c.node.label}]`), L(""), L(` * Documentation:  https://help.${p.vendor.split(" ")[0].toLowerCase()}.example`, "dim"), L(""), L(`Last login: ${sysStamp(ago(3590))} from ${p.legacy ? "198.51.100.77" : "10.10.99.4"}`, p.legacy ? "warn" : "dim")];
      if (p.legacy) out.push(L("WARNING: this device runs an outdated firmware image. Type audit.", "warn"));
      out.push(L("Type help for commands.", "dim"));
      return out;
    }
  }
}
