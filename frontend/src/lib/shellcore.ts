/**
 * Shared pieces of the console emulator: prompts, the map seen as a network, and the commands every device has (ping, traceroute and the
 * teaching commands). Everything is derived from the device profile and the map, so it changes when the topology is rewired or the firmware
 * is updated. Nothing runs and nothing leaves the browser. Vendors, addresses and people are fictional.
 */
import { hash, links, profileOf, type Ctx, type Line, type Profile, type Tone } from "./devices";

export interface Result { lines: Line[]; clear?: boolean; interrupt?: (printed: number) => Line[] }
/** What a console remembers between commands. */
/** `fs` holds files the user created or changed (null means removed), `dirs` the directories they made, `env` the variables they exported. */
export interface Shell { cwd: string; mode?: "exec" | "priv" | "config" | "cfgif" | "mysql"; sql?: string; db?: string; host?: string; fs?: Record<string, string | null>; dirs?: string[]; env?: Record<string, string>; iface?: string }
export interface X { c: Ctx; p: Profile; sh: Shell; raw: string }
export type Out = Line[] | Result;
export type Cmd = (a: string[], x: X) => Out;

export const L = (t: string, tone: Tone = "", delay = 0): Line => ({ t, tone: tone || undefined, delay: delay || undefined });
export const pad2 = (n: number) => String(n).padStart(2, "0");
export const MON = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
export const DAY = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
export const hms = (d: Date) => `${pad2(d.getHours())}:${pad2(d.getMinutes())}:${pad2(d.getSeconds())}`;
export const sysStamp = (d: Date) => `${MON[d.getMonth()]} ${String(d.getDate()).padStart(2)} ${hms(d)}`;
export const ago = (sec: number) => new Date(Date.now() - sec * 1000);
export const tokens = (s: string) => (s.match(/"[^"]*"|'[^']*'|\S+/g) ?? []).map((t) => t.replace(/^(["'])(.*)\1$/, "$2"));
export const isIp = (s: string) => /^\d{1,3}(\.\d{1,3}){3}$/.test(s);

/* ------------------------------------------------------------------ who, where, prompts */
export const userOf = (p: Profile) => (p.family === "attacker" ? "attacker" : p.legacy ? "root" : "ops");
export const homeOf = (p: Profile) => (p.family === "attacker" ? "/home/attacker" : p.legacy ? "/root" : "/home/ops");
export const WIN_HOME = "C:\\Users\\staff";

export function newShell(p: Profile): Shell {
  if (p.family === "netos") return { cwd: "/", mode: "exec" };
  if (p.family === "windows") return { cwd: WIN_HOME };
  return { cwd: homeOf(p) };
}

export function promptOf(p: Profile, sh: Shell): string {
  const host = sh.host ?? p.hostname;
  if (p.family === "netos") return `${host}${sh.mode === "cfgif" ? "(config-if)#" : sh.mode === "config" ? "(config)#" : sh.mode === "priv" ? "#" : ">"}`;
  if (p.family === "windows") return `${sh.cwd}>`;
  if (sh.mode === "mysql") return sh.sql ? "    ->" : "mysql>";
  if (p.family === "gateway") return `${host}>`;
  const user = userOf(p);
  const home = homeOf(p);
  const where = p.family === "cloud" ? "~" : sh.cwd === home ? "~" : sh.cwd.startsWith(home + "/") ? "~" + sh.cwd.slice(home.length) : sh.cwd;
  return `${user}@${p.family === "attacker" ? "kali" : p.family === "cloud" ? "cloudshell" : host}:${where}${user === "root" ? "#" : "$"}`;
}

/* ------------------------------------------------------------------ the map as a network */
export const nodeProfile = (c: Ctx, n: Ctx["node"]) => profileOf({ ...c, node: n });
export function resolve(c: Ctx, q: string) {
  const s = q.toLowerCase();
  return c.nodes.find((n) => n.id.toLowerCase() === s) ?? c.nodes.find((n) => n.label.toLowerCase() === s)
    ?? c.nodes.find((n) => { const np = nodeProfile(c, n); return np.hostname === s || np.ip === s; }) ?? c.nodes.find((n) => n.label.toLowerCase().includes(s));
}
/** Shortest chain of devices from here to the target, following the links of the map in either direction. */
export function route(c: Ctx, from: string, to: string): string[] | null {
  const prev = new Map<string, string | null>([[from, null]]);
  const q = [from];
  while (q.length) {
    const cur = q.shift()!;
    if (cur === to) { const out: string[] = []; for (let n: string | null = cur; n; n = prev.get(n) ?? null) out.unshift(n); return out; }
    for (const e of c.edges) {
      const nxt = e.src === cur ? e.dst : e.dst === cur ? e.src : null;
      if (nxt && !prev.has(nxt)) { prev.set(nxt, cur); q.push(nxt); }
    }
  }
  return null;
}
export const rttOf = (id: string, i: number) => 0.4 + ((hash(id) + i * 13) % 160) / 100;
export const uptimeParts = (p: Profile) => { const m = /(\d+) days, (\d+) h/.exec(p.uptime); return { days: Number(m?.[1] ?? 3), h: Number(m?.[2] ?? 0) }; };
export const loadAvg = (p: Profile) => (p.legacy ? "3.41, 3.02, 2.87" : "0.12, 0.09, 0.07");
export const zoneSubnet = (c: Ctx, zone: string) => nodeProfile(c, { ...c.node, id: "zone-probe", zone, kind: "server", label: "probe" }).ip.replace(/\.\d+$/, "");

/** Plain-text columns with a dim header, the way command-line tools print tables. */
export function table(rows: string[][], gap = 2): Line[] {
  const w = rows[0].map((_, i) => Math.max(...rows.map((r) => (r[i] ?? "").length)));
  return rows.map((r, i) => L(r.map((x, j) => (j === r.length - 1 ? x : x.padEnd(w[j] + gap))).join(""), i === 0 ? "dim" : ""));
}

/* ------------------------------------------------------------------ ping and traceroute */
export function pingLinux(a: string[], x: X): Out {
  const { c, p } = x;
  const ci = a.indexOf("-c");
  const count = ci >= 0 ? Math.max(1, Math.min(20, parseInt(a[ci + 1], 10) || 4)) : 30;
  const target = a.find((t, i) => !t.startsWith("-") && !(ci >= 0 && i === ci + 1));
  if (!target) return [L("ping: usage error: Destination address required", "crit")];
  const t = resolve(c, target);
  const tp = t ? nodeProfile(c, t) : null;
  if (!t && !isIp(target)) return [L(`ping: ${target}: Name or service not known`, "crit")];
  const ip = tp?.ip ?? target;
  const name = tp?.hostname ?? target;
  const path = t ? route(c, c.node.id, t.id) : null;
  const head = L(`PING ${name} (${ip}) 56(84) bytes of data.`);
  const stats = (sent: number, ok: number, ms: number, rtts: number[]): Line[] => {
    const lost = Math.round(((sent - ok) / Math.max(1, sent)) * 100);
    const out = [L(""), L(`--- ${name} ping statistics ---`, "", 60), L(`${sent} packets transmitted, ${ok} received,${ok ? "" : ` +${sent} errors,`} ${lost}% packet loss, time ${ms}ms`, ok ? "ok" : "crit")];
    if (ok) {
      const mn = Math.min(...rtts), mx = Math.max(...rtts), av = rtts.reduce((s, v) => s + v, 0) / rtts.length;
      out.push(L(`rtt min/avg/max/mdev = ${mn.toFixed(3)}/${av.toFixed(3)}/${mx.toFixed(3)}/${Math.sqrt(rtts.reduce((s, v) => s + (v - av) ** 2, 0) / rtts.length).toFixed(3)} ms`));
    }
    return out;
  };
  if (!path || !t) {
    const n = Math.min(count, 4);
    return { lines: [head, ...Array.from({ length: n }, (_, i) => L(`From ${p.ip} icmp_seq=${i + 1} Destination Host Unreachable`, "warn", i ? 900 : 1300)), ...stats(n, 0, (n - 1) * 1000 + 1300, [])] };
  }
  const hops = path.length - 1;
  const rtts = Array.from({ length: count }, (_, i) => rttOf(t.id, i) * Math.max(1, hops));
  const body = rtts.map((r, i) => L(`64 bytes from ${name} (${ip}): icmp_seq=${i + 1} ttl=${64 - hops} time=${r.toFixed(3)} ms`, "", i ? 700 : 250));
  if (count < 30) return { lines: [head, ...body, ...stats(count, count, (count - 1) * 1000, rtts)] };
  // no -c: like the real tool, it keeps going until Ctrl+C and then prints the summary of what was sent
  return { lines: [head, ...body], interrupt: (printed) => { const n = Math.max(0, printed - 1); return [L("^C"), ...stats(n, n, Math.max(0, (n - 1) * 1000), rtts.slice(0, n))]; } };
}

export function pingWindows(a: string[], x: X): Out {
  const { c } = x;
  const target = a.find((t) => !t.startsWith("-") && !/^\d+$/.test(t) || isIp(t));
  if (!target) return [L("Usage: ping [-t] [-n count] target_name", "warn")];
  const t = resolve(c, target);
  if (!t && !isIp(target)) return [L(`Ping request could not find host ${target}. Please check the name and try again.`, "crit")];
  const ip = t ? nodeProfile(c, t).ip : target;
  const path = t ? route(c, c.node.id, t.id) : null;
  const out: Line[] = [L(""), L(`Pinging ${ip} with 32 bytes of data:`)];
  if (!path) {
    for (let i = 0; i < 4; i++) out.push(L("Request timed out.", "warn", 1000));
    return [...out, L(""), L(`Ping statistics for ${ip}:`), L("    Packets: Sent = 4, Received = 0, Lost = 4 (100% loss),", "crit")];
  }
  const rt = [0, 1, 2, 3].map((i) => Math.max(1, Math.round(rttOf(t!.id, i) * path.length)));
  for (let i = 0; i < 4; i++) out.push(L(`Reply from ${ip}: bytes=32 time=${rt[i] <= 1 ? "<1" : rt[i]}ms TTL=${128 - path.length + 1}`, "", i ? 800 : 250));
  return [...out, L(""), L(`Ping statistics for ${ip}:`), L("    Packets: Sent = 4, Received = 4, Lost = 0 (0% loss),", "ok"), L("Approximate round trip times in milli-seconds:"), L(`    Minimum = ${Math.min(...rt)}ms, Maximum = ${Math.max(...rt)}ms, Average = ${Math.round(rt.reduce((s, v) => s + v, 0) / 4)}ms`)];
}

export function traceroute(a: string[], x: X, win = false): Out {
  const { c } = x;
  const target = a.find((t) => !t.startsWith("-"));
  if (!target) return [L(win ? "Usage: tracert target_name" : "traceroute: missing host operand", "warn")];
  const t = resolve(c, target);
  if (!t && !isIp(target)) return [L(win ? `Unable to resolve target system name ${target}.` : `${target}: Name or service not known`, "crit")];
  const tp = t ? nodeProfile(c, t) : null;
  const ip = tp?.ip ?? target;
  const path = t ? route(c, c.node.id, t.id) : null;
  const out: Line[] = win ? [L(""), L(`Tracing route to ${tp?.hostname ?? target} [${ip}]`), L("over a maximum of 30 hops:"), L("")] : [L(`traceroute to ${tp?.hostname ?? target} (${ip}), 30 hops max, 60 byte packets`)];
  if (!path || !t) {
    for (let i = 1; i <= 3; i++) out.push(L(win ? `${String(i).padStart(3)}     *        *        *     Request timed out.` : `${String(i).padStart(2)}  * * *`, "warn", 1200));
    return win ? [...out, L(""), L("Trace complete.")] : out;
  }
  path.slice(1).forEach((id, i) => {
    const np = nodeProfile(c, c.nodes.find((q) => q.id === id)!);
    const r = [0, 1, 2].map((k) => rttOf(id, k) * (i + 1));
    out.push(L(win ? `${String(i + 1).padStart(3)}  ${r.map((v) => `${Math.max(1, Math.round(v))} ms`.padStart(6)).join("  ")}  ${np.hostname} [${np.ip}]` : `${String(i + 1).padStart(2)}  ${np.hostname} (${np.ip})  ${r.map((v) => `${v.toFixed(3)} ms`).join("  ")}`, "", 350));
  });
  return win ? [...out, L(""), L("Trace complete.")] : out;
}

/* ------------------------------------------------------------------ the teaching commands every device has */
const audit: Cmd = (_, { c, p }) => {
  const mine = c.findings.filter((f) => f.nodes.includes(c.node.id));
  const out: Line[] = [L(`hardening audit for ${p.hostname}`, "dim")];
  for (const f of p.flags) out.push(L(`  [fail] ${f}`, "crit"));
  for (const k of p.components.filter((k) => k.state !== "ok")) out.push(L(`  [${k.state === "vuln" ? "fail" : "warn"}] ${k.name} ${k.version}: ${k.note}${k.cve ? ` (${k.cve})` : ""}`, k.state === "vuln" ? "crit" : "warn"));
  if (!p.signedImage) out.push(L("  [fail] firmware image is not signature-checked at boot", "crit"));
  if (!p.autoUpdate) out.push(L("  [warn] no automatic security updates", "warn"));
  for (const f of mine) out.push(L(`  [map] ${f.severity}: ${f.title}`, f.severity === "critical" || f.severity === "high" ? "crit" : "warn"));
  if (out.length === 1) out.push(L("  all checks passed", "ok"));
  return out;
};
const firmware: Cmd = (_, { p }) => [L(`${p.vendor} ${p.os} ${p.version}`), L(`build ${p.build}, bootloader ${p.bootloader}`), L(`image signature: ${p.signedImage ? "verified at boot" : "NOT verified"}`, p.signedImage ? "ok" : "crit"), L(`secure boot: ${p.secureBoot ? "on" : "off"}`, p.secureBoot ? "ok" : "warn")];
const neighbors: Cmd = (_, { c }) => {
  const { inb, out } = links(c);
  const rows = [["direction", "device", "zone", "protocol"], ...out.map(({ e, other }) => ["to", other?.label ?? e.dst, other?.zone ?? "?", e.port ? `${e.proto}/${e.port}` : "any"]), ...inb.map(({ e, other }) => ["from", other?.label ?? e.src, other?.zone ?? "?", e.port ? `${e.proto}/${e.port}` : "any"])];
  return rows.length === 1 ? [L("no links on the map", "dim")] : table(rows);
};
const ports: Cmd = (_, { p }) => table([["port", "service", "reachable from", "note"], ...p.services.map((s) => [`${s.proto}/${s.port}`, s.name, s.from.join(", ") || "local only", s.exposed ? "EXPOSED TO INTERNET" : s.risky ? "risky service" : ""])]).map((l, i) => (i && /EXPOSED/.test(l.t) ? { ...l, tone: "crit" as Tone } : i && /risky/.test(l.t) ? { ...l, tone: "warn" as Tone } : l));
export const TEACH: Record<string, Cmd> = { audit, firmware, neighbors, ports };
export const TEACH_HELP: Record<string, string> = { audit: "check this device against the hardening baseline", firmware: "firmware image, signature and secure boot state", neighbors: "devices linked to this one on the map", ports: "listening services and who can reach them" };
