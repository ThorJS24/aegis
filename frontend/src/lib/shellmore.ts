/**
 * More of the everyday Linux commands: creating and changing files (kept in the console's own session, never on disk), name lookups, firewall
 * state, services, and the text tools awk, sed and cut. Registered into the Linux command table from here.
 */
import { hash, PORT_NAME, type Line, type Profile } from "./devices";
import { abs, dirsOf, execLinux, files, procOf, readFile, registerLinux, notFound } from "./shellsys";
import {
  ago, DAY, hms, homeOf, L, MON, nodeProfile, pad2, resolve, route, sysStamp, table, tokens, uptimeParts, userOf,
  type Cmd, type Out, type X,
} from "./shellcore";

type Ln = Line;
const root = (x: X) => userOf(x.p) === "root";
/** A normal user may change their own home and /tmp; root may change anything. */
const canWrite = (path: string, x: X) => root(x) || path === homeOf(x.p) || path.startsWith(homeOf(x.p) + "/") || path === "/tmp" || path.startsWith("/tmp/");
const put = (x: X, path: string, text: string | null) => { x.sh.fs = { ...(x.sh.fs ?? {}), [path]: text }; };
const mkdirOf = (x: X, path: string) => { x.sh.dirs = [...new Set([...(x.sh.dirs ?? []), path])]; };
const here = (x: X, a: string) => abs(x.sh.cwd, a, homeOf(x.p));
const flagsOf = (a: string[]) => a.filter((t) => /^-[a-zA-Z]+$/.test(t)).join("");
const operands = (a: string[]) => a.filter((t) => !/^-[a-zA-Z]+$/.test(t));

/* ------------------------------------------------------------------ writing: the file commands */
const touch: Cmd = (a, x) => {
  const out: Ln[] = [];
  for (const n of operands(a)) {
    const p = here(x, n);
    if (!canWrite(p, x)) { out.push(L(`touch: cannot touch '${n}': Permission denied`, "crit")); continue; }
    if (!dirsOf(x.p, x.sh).has(abs(p, ".."))) { out.push(L(`touch: cannot touch '${n}': No such file or directory`, "crit")); continue; }
    if (!(p in files(x.p, x.sh))) put(x, p, "");
  }
  return out;
};
const mkdir: Cmd = (a, x) => {
  const out: Ln[] = [];
  for (const n of operands(a)) {
    const p = here(x, n);
    if (dirsOf(x.p, x.sh).has(p)) { out.push(L(`mkdir: cannot create directory '${n}': File exists`, "crit")); continue; }
    if (!canWrite(p, x)) { out.push(L(`mkdir: cannot create directory '${n}': Permission denied`, "crit")); continue; }
    if (!dirsOf(x.p, x.sh).has(abs(p, "..")) && !flagsOf(a).includes("p")) { out.push(L(`mkdir: cannot create directory '${n}': No such file or directory`, "crit")); continue; }
    mkdirOf(x, p);
  }
  return out;
};
const rm: Cmd = (a, x) => {
  const f = flagsOf(a), out: Ln[] = [];
  for (const n of operands(a)) {
    const p = here(x, n), fs = files(x.p, x.sh);
    if (p in fs) { if (!canWrite(p, x)) out.push(L(`rm: cannot remove '${n}': Permission denied`, "crit")); else put(x, p, null); continue; }
    if (dirsOf(x.p, x.sh).has(p)) {
      if (!f.includes("r") && !f.includes("R")) { out.push(L(`rm: cannot remove '${n}': Is a directory`, "crit")); continue; }
      if (!canWrite(p, x)) { out.push(L(`rm: cannot remove '${n}': Permission denied`, "crit")); continue; }
      for (const k of Object.keys(fs)) if (k.startsWith(p + "/")) put(x, k, null);
      x.sh.dirs = (x.sh.dirs ?? []).filter((d) => d !== p && !d.startsWith(p + "/"));
      continue;
    }
    if (!f.includes("f")) out.push(L(`rm: cannot remove '${n}': No such file or directory`, "crit"));
  }
  return out;
};
const cp: Cmd = (a, x) => {
  const ops = operands(a);
  if (ops.length < 2) return [L(ops.length ? `cp: missing destination file operand after '${ops[0]}'` : "cp: missing file operand", "crit")];
  const dest = ops[ops.length - 1], out: Ln[] = [];
  for (const n of ops.slice(0, -1)) {
    const r = readFile(here(x, n), x);
    if (r.err) { out.push(L(`cp: cannot stat '${n}': ${r.err}`, "crit")); continue; }
    const d = here(x, dest), into = dirsOf(x.p, x.sh).has(d) ? `${d}/${n.split("/").pop()}` : d;
    if (!canWrite(into, x)) { out.push(L(`cp: cannot create regular file '${dest}': Permission denied`, "crit")); continue; }
    put(x, into, r.lines!.join("\n"));
  }
  return out;
};
const mv: Cmd = (a, x) => {
  const ops = operands(a);
  if (ops.length < 2) return [L(ops.length ? `mv: missing destination file operand after '${ops[0]}'` : "mv: missing file operand", "crit")];
  const src = here(x, ops[0]), r = readFile(src, x);
  if (r.err) return [L(`mv: cannot stat '${ops[0]}': ${r.err}`, "crit")];
  const d = here(x, ops[1]), into = dirsOf(x.p, x.sh).has(d) ? `${d}/${ops[0].split("/").pop()}` : d;
  if (!canWrite(src, x) || !canWrite(into, x)) return [L(`mv: cannot move '${ops[0]}' to '${ops[1]}': Permission denied`, "crit")];
  put(x, into, r.lines!.join("\n")); put(x, src, null);
  return [];
};
const chmod: Cmd = (a, x) => {
  const ops = operands(a).filter((t) => !/^[0-7]{3,4}$|^[ugoa]*[+=-][rwxX]+$/.test(t));
  const out: Ln[] = [];
  for (const n of ops) { const p = here(x, n); if (!(p in files(x.p, x.sh)) && !dirsOf(x.p, x.sh).has(p)) out.push(L(`chmod: cannot access '${n}': No such file or directory`, "crit")); else if (!canWrite(p, x)) out.push(L(`chmod: changing permissions of '${n}': Operation not permitted`, "crit")); }
  return out;
};
const chown: Cmd = (a, x) => {
  const ops = operands(a).slice(1), out: Ln[] = [];
  for (const n of ops) { const p = here(x, n); if (!(p in files(x.p, x.sh)) && !dirsOf(x.p, x.sh).has(p)) out.push(L(`chown: cannot access '${n}': No such file or directory`, "crit")); else if (!root(x)) out.push(L(`chown: changing ownership of '${n}': Operation not permitted`, "crit")); }
  return out;
};
/** Used by `command > file` and `command >> file`. */
export function redirect(path: string, text: string, append: boolean, x: X): Out {
  const p = here(x, path);
  if (dirsOf(x.p, x.sh).has(p)) return [L(`bash: ${path}: Is a directory`, "crit")];
  if (!canWrite(p, x)) return [L(`bash: ${path}: Permission denied`, "crit")];
  if (!dirsOf(x.p, x.sh).has(abs(p, ".."))) return [L(`bash: ${path}: No such file or directory`, "crit")];
  const old = append ? files(x.p, x.sh)[p]?.c : undefined;
  put(x, p, old !== undefined && old !== "" ? `${old}\n${text}` : text);
  return [];
}

/* ------------------------------------------------------------------ looking at files */
const glob = (pat: string) => new RegExp("^" + pat.replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*").replace(/\?/g, ".") + "$");
const find: Cmd = (a, x) => {
  const start = here(x, a.find((t) => !t.startsWith("-")) ?? ".");
  const ni = a.indexOf("-name"), ti = a.indexOf("-type");
  const re = ni >= 0 ? glob(a[ni + 1] ?? "*") : null, ty = ti >= 0 ? a[ti + 1] : "";
  const fs = Object.keys(files(x.p, x.sh)), dirs = [...dirsOf(x.p, x.sh)];
  if (!dirs.includes(start) && !fs.includes(start)) return [L(`find: '${a[0]}': No such file or directory`, "crit")];
  const pre = start === "/" ? "/" : start + "/";
  const all = [...dirs.filter((d) => d === start || d.startsWith(pre)).map((d) => ({ d, dir: true })), ...fs.filter((f) => f.startsWith(pre)).map((d) => ({ d, dir: false }))].sort((p, q) => p.d.localeCompare(q.d));
  const rel = (d: string) => (a.find((t) => !t.startsWith("-")) ?? ".") + (d === start ? "" : d.slice(pre.length - 1)).replace(/^\.\//, "");
  return all.filter((e) => (!re || re.test(e.d.split("/").pop() ?? "")) && (ty === "" || (ty === "d") === e.dir)).filter((e) => !(e.d.startsWith("/proc/") || (!root(x) && /^\/(etc\/shadow)/.test(e.d)))).map((e) => L(rel(e.d)));
};
const stat: Cmd = (a, x) => {
  if (!a[0]) return [L("stat: missing operand", "crit")];
  const p = here(x, a[0]), f = files(x.p, x.sh)[p], dir = dirsOf(x.p, x.sh).has(p);
  if (!f && !dir) return [L(`stat: cannot statx '${a[0]}': No such file or directory`, "crit")];
  const size = dir ? 4096 : f!.c.length + 1, secret = f?.secret, mode = dir ? "0755/drwxr-xr-x" : secret ? "0640/-rw-r-----" : "0644/-rw-r--r--";
  const when = (s: number) => { const d = ago(s); return `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())} ${hms(d)}.000000000 +0000`; };
  return [L(`  File: ${a[0]}`), L(`  Size: ${size}\t\tBlocks: ${Math.ceil(size / 512)}\t   IO Block: 4096   ${dir ? "directory" : size ? "regular file" : "regular empty file"}`), L(`Device: 801h/2049d\tInode: ${131000 + (hash(p) % 9000)}\t Links: ${dir ? 2 : 1}`), L(`Access: (${mode})  Uid: (${p.startsWith(homeOf(x.p)) ? `${root(x) ? 0 : 1001}/${userOf(x.p).padStart(7)}` : "    0/   root"})   Gid: (${secret ? "   42/  shadow" : "    0/   root"})`), L(`Access: ${when(3600)}`), L(`Modify: ${when(86400 * 3)}`), L(`Change: ${when(86400 * 3)}`), L(" Birth: -")];
};
const file: Cmd = (a, x) => a.filter((t) => !t.startsWith("-")).map((n) => { const p = here(x, n), f = files(x.p, x.sh)[p]; return L(`${n}: ${dirsOf(x.p, x.sh).has(p) ? "directory" : !f ? "cannot open (No such file or directory)" : f.c === "" ? "empty" : /^#!/.test(f.c) ? "POSIX shell script, ASCII text executable" : "ASCII text"}`, !f && !dirsOf(x.p, x.sh).has(p) ? "crit" : ""); });
const du: Cmd = (a, x) => {
  const h = flagsOf(a).includes("h"), p = here(x, operands(a)[0] ?? ".");
  const fs = files(x.p, x.sh);
  if (!(p in fs) && !dirsOf(x.p, x.sh).has(p)) return [L(`du: cannot access '${operands(a)[0]}': No such file or directory`, "crit")];
  const bytes = p in fs ? fs[p].c.length + 1 : Object.entries(fs).filter(([k]) => k.startsWith(p + "/")).reduce((s, [, v]) => s + v.c.length + 1, 4096);
  const kb = Math.max(4, Math.ceil(bytes / 4096) * 4);
  return [L(`${h ? `${kb}K` : kb}\t${operands(a)[0] ?? "."}`)];
};
const lessMore: Cmd = (a, x) => execLinux(`cat ${a.join(" ")}`, x);
const editor = (name: string): Cmd => () => [L(`${name}: the full-screen editor is not available in this emulated console.`, "warn"), L("Write a file with:  echo 'text' > file   (use >> to append), and read it with cat.", "dim")];
const man: Cmd = (a) => (a[0] ? [L(`No manual entry for ${a[0]}`, "crit"), L("(this emulated console has no manual pages; try --help or the help command)", "dim")] : [L("What manual page do you want?"), L("For example, try 'man man'.")]);

/* ------------------------------------------------------------------ the network, from this device */
const dnsName = (x: X, q: string) => { const t = resolve(x.c, q.replace(/\.$/, "")); return t ? nodeProfile(x.c, t) : null; };
const dig: Cmd = (a, x) => {
  const q = a.find((t) => !t.startsWith("-") && !t.startsWith("+") && !t.startsWith("@"));
  if (!q) return [L("; <<>> DiG 9.18.28-0ubuntu0.24.04.1-Ubuntu <<>>"), L(";; global options: +cmd"), L(";; no query given", "dim")];
  const tp = dnsName(x, q), id = 10000 + (hash(q) % 50000);
  return [L("; <<>> DiG 9.18.28-0ubuntu0.24.04.1-Ubuntu <<>> " + q), L(";; global options: +cmd"), L(";; Got answer:"), L(`;; ->>HEADER<<- opcode: QUERY, status: ${tp ? "NOERROR" : "NXDOMAIN"}, id: ${id}`), L(`;; flags: qr rd ra; QUERY: 1, ANSWER: ${tp ? 1 : 0}, AUTHORITY: ${tp ? 0 : 1}, ADDITIONAL: 1`), L(""), L(";; QUESTION SECTION:"), L(`;${q}.\t\t\tIN\tA`), L(""), ...(tp ? [L(";; ANSWER SECTION:"), L(`${q}.\t\t300\tIN\tA\t${tp.ip}`)] : [L(";; AUTHORITY SECTION:"), L(".\t\t\t86400\tIN\tSOA\ta.root-servers.net. nstld.verisign-grs.com. 2026110500 1800 900 604800 86400")]), L(""), L(`;; Query time: ${8 + (hash(q) % 30)} msec`), L(";; SERVER: 10.10.99.2#53(10.10.99.2) (UDP)"), L(`;; WHEN: ${DAY[new Date().getDay()]} ${MON[new Date().getMonth()]} ${pad2(new Date().getDate())} ${hms(new Date())} UTC ${new Date().getFullYear()}`), L(`;; MSG SIZE  rcvd: ${tp ? 54 : 112}`), L("")];
};
const nslookup: Cmd = (a, x) => {
  if (!a[0]) return [L("> (interactive mode is not available in this emulated console)", "dim")];
  const tp = dnsName(x, a[0]);
  return [L("Server:\t\t10.10.99.2"), L("Address:\t10.10.99.2#53"), L(""), ...(tp ? [L("Non-authoritative answer:"), L(`Name:\t${a[0]}`), L(`Address: ${tp.ip}`)] : [L(`** server can't find ${a[0]}: NXDOMAIN`, "crit")]), L("")];
};
const host: Cmd = (a, x) => { if (!a[0]) return [L("Usage: host [-aCdilrTvVw] [-c class] [-N ndots] [-t type] [-W time]", "warn")]; const tp = dnsName(x, a[0]); return [tp ? L(`${a[0]} has address ${tp.ip}`) : L(`Host ${a[0]} not found: 3(NXDOMAIN)`, "crit")]; };
const ifconfig: Cmd = (_, x) => (x.p.legacy ? [L("eth0      Link encap:Ethernet  HWaddr " + x.p.mac), L(`          inet addr:${x.p.ip}  Bcast:${x.p.ip.replace(/\.\d+$/, ".255")}  Mask:255.255.255.0`), L("          UP BROADCAST RUNNING MULTICAST  MTU:1500  Metric:1"), L("          RX packets:482211 errors:0 dropped:0 overruns:0 frame:0"), L("          TX packets:401734 errors:0 dropped:0 overruns:0 carrier:0"), L(""), L("lo        Link encap:Local Loopback"), L("          inet addr:127.0.0.1  Mask:255.0.0.0")] : notFound("ifconfig", x));
const arp: Cmd = (_, x) => { const n = [...x.c.edges.filter((e) => e.src === x.c.node.id).map((e) => e.dst), ...x.c.edges.filter((e) => e.dst === x.c.node.id).map((e) => e.src)]; const rows = [["Address", "HWtype", "HWaddress", "Flags Mask", "Iface"], ...[...new Set(n)].map((id) => x.c.nodes.find((q) => q.id === id)).filter(Boolean).map((q) => { const np = nodeProfile(x.c, q!); return [np.ip, "ether", np.mac, "C", "eth0"]; })]; return table(rows, 3); };
const route_: Cmd = (_, x) => table([["Kernel IP routing table"], ["Destination     Gateway         Genmask         Flags Metric Ref    Use Iface"], ["0.0.0.0         " + x.p.ip.replace(/\.\d+$/, ".1").padEnd(16) + "0.0.0.0         UG    0      0        0 eth0"], [x.p.ip.replace(/\.\d+$/, ".0").padEnd(16) + "0.0.0.0         255.255.255.0   U     0      0        0 eth0"]], 0).map((l, i) => ({ ...l, tone: i === 0 ? ("" as const) : l.tone }));
const nc: Cmd = (a, x) => {
  const ops = operands(a);
  if (ops.length < 2) return [L("usage: nc [-46bCDdFhklNnrStUuvZz] [-I length] [-i interval] [-O length]", "warn")];
  const [h, ps] = ops, port = Number(ps), t = resolve(x.c, h);
  if (!t) return [L(`nc: getaddrinfo for host "${h}" port ${ps}: Name or service not known`, "crit")];
  const tp = nodeProfile(x.c, t), open = tp.services.some((s) => s.port === port) && route(x.c, x.c.node.id, t.id) !== null;
  const svc = (PORT_NAME[port] ?? "unknown").toLowerCase();
  return open ? [L(`Connection to ${h} (${tp.ip}) ${port} port [tcp/${svc}] succeeded!`, "ok", 400)] : [L(`nc: connect to ${h} (${tp.ip}) port ${port} (tcp) failed: Connection refused`, "crit", 1000)];
};
const wget: Cmd = (a, x) => {
  const url = a.find((t) => !t.startsWith("-"));
  if (!url) return [L("wget: missing URL", "crit")];
  const hostName = url.replace(/^https?:\/\//, "").split(/[/:]/)[0], t = resolve(x.c, hostName), d = new Date();
  const stamp = `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())} ${hms(d)}`;
  if (!t) return [L(`--${stamp}--  ${url}`), L(`Resolving ${hostName} (${hostName})... failed: Name or service not known.`, "crit", 300), L(`wget: unable to resolve host address '${hostName}'`, "crit")];
  const tp = nodeProfile(x.c, t), port = url.startsWith("https") ? 443 : 80, ok = tp.services.some((s) => s.port === port) && route(x.c, x.c.node.id, t.id) !== null;
  const out: Ln[] = [L(`--${stamp}--  ${url}`), L(`Resolving ${hostName} (${hostName})... ${tp.ip}`, "", 250), L(`Connecting to ${hostName} (${hostName})|${tp.ip}|:${port}... ${ok ? "connected." : "failed: Connection refused."}`, ok ? "" : "crit", 300)];
  if (!ok) return out;
  put(x, here(x, "index.html"), "<!doctype html>\n<title>Northbridge College</title>\n<h1>Welcome</h1>");
  return [...out, L("HTTP request sent, awaiting response... 200 OK", "", 300), L("Length: 4721 (4.6K) [text/html]"), L("Saving to: 'index.html'"), L(""), L("index.html          100%[===================>]   4.61K  --.-KB/s    in 0s", "", 400), L(""), L(`${stamp} (62.1 MB/s) - 'index.html' saved [4721/4721]`), L("")];
};
const remote = (name: string): Cmd => () => [L(`${name}: this console is emulated and cannot open a session to another device. Select that device on the map to use its console.`, "warn")];

/* ------------------------------------------------------------------ system state */
const iptables: Cmd = (a, x) => {
  if (!root(x)) return [L("iptables v1.8.10 (nf_tables): Could not fetch rules, nft not installed? (you must be root)", "crit")];
  if (!a.includes("-L") && !a.includes("-S")) return [L("iptables v1.8.10 (nf_tables): no command specified", "crit")];
  const svc = x.p.services, bad = x.p.legacy;
  const rows: string[][] = [["target", "prot", "opt", "source", "destination"]];
  if (!bad) rows.push(["ACCEPT", "all", "--", "anywhere", "anywhere             ctstate RELATED,ESTABLISHED"]);
  for (const s of svc) rows.push(["ACCEPT", s.proto, "--", bad || s.exposed ? "anywhere" : (s.from[0] ? "10.10.0.0/16" : "10.10.99.0/24"), `anywhere             ${s.proto} dpt:${(PORT_NAME[s.port] ?? String(s.port)).toLowerCase()}`]);
  return [L(`Chain INPUT (policy ${bad ? "ACCEPT" : "DROP"})`, bad ? "crit" : "ok"), ...table(rows, 2), L(""), L("Chain FORWARD (policy DROP)"), L("target     prot opt source               destination"), L(""), L("Chain OUTPUT (policy ACCEPT)"), L("target     prot opt source               destination")];
};
const ufw: Cmd = (a, x) => {
  if (!root(x)) return [L("ERROR: You need to be root to run this script", "crit")];
  if (a[0] !== "status") return [L("Usage: ufw COMMAND", "warn")];
  if (x.p.legacy) return [L("Status: inactive", "crit")];
  return [L("Status: active", "ok"), L(""), ...table([["To", "Action", "From"], ["--", "------", "----"], ...x.p.services.map((s) => [`${s.port}/${s.proto}`, "ALLOW", s.exposed ? "Anywhere" : "10.10.0.0/16"])], 3)];
};
const listUnits: Cmd = (_, x) => {
  const rows = [["UNIT", "LOAD", "ACTIVE", "SUB", "DESCRIPTION"], ["cron.service", "loaded", "active", "running", "Regular background program processing daemon"], ["ssh.service", "loaded", "active", "running", "OpenBSD Secure Shell server"], ["systemd-resolved.service", "loaded", "active", "running", "Network Name Resolution"], ["aegis-agent.service", "loaded", "active", "running", "Aegis log forwarder"], ...x.p.services.filter((s) => s.name !== "ssh").map((s) => [`${procOf(x.p, s)}.service`, "loaded", "active", "running", `${procOf(x.p, s)} service`])];
  return [...table(rows, 2).map((l, i) => (i ? { ...l, tone: /telnet|xrdp|smbd/.test(l.t) ? ("warn" as const) : l.tone } : l)), L(""), L(`LOAD   = Reflects whether the unit definition was properly loaded.`, "dim"), L(`${rows.length - 1} loaded units listed.`)];
};
const service: Cmd = (a, x) => (a.length >= 2 ? execLinux(`systemctl ${a[1]} ${a[0]}`, x) : [L("Usage: service < option > | --status-all | [ service_name [ command | --full-restart ] ]", "warn")]);
const lsblk: Cmd = () => table([["NAME", "MAJ:MIN", "RM", "SIZE", "RO", "TYPE", "MOUNTPOINTS"], ["sda", "8:0", "0", "40G", "0", "disk", ""], ["├─sda1", "8:1", "0", "39.9G", "0", "part", "/"], ["└─sda15", "8:15", "0", "105M", "0", "part", "/boot/efi"]], 2);
const mount: Cmd = () => [L("/dev/sda1 on / type ext4 (rw,relatime,discard,errors=remount-ro)"), L("tmpfs on /dev/shm type tmpfs (rw,nosuid,nodev)"), L("/dev/sda15 on /boot/efi type vfat (rw,relatime,fmask=0077,dmask=0077)"), L("proc on /proc type proc (rw,nosuid,nodev,noexec,relatime)")];
const lsof: Cmd = (_, x) => (root(x) ? table([["COMMAND", "PID", "USER", "FD", "TYPE", "DEVICE", "SIZE/OFF", "NODE", "NAME"], ...x.p.services.map((s, i) => [procOf(x.p, s), String(377 + i * 41), "root", String(3 + i) + "u", "IPv4", String(20000 + i * 13), "0t0", "TCP", `*:${(PORT_NAME[s.port] ?? String(s.port)).toLowerCase()} (LISTEN)`])], 2) : []);
const kill: Cmd = (a, x) => {
  const pid = a.find((t) => /^\d+$/.test(t));
  if (!pid) return [L("bash: kill: usage: kill [-s sigspec | -n signum | -sigspec] pid | jobspec ... or kill -l [sigspec]", "warn")];
  const known = [1, 377, 1042, 2201, 2288, ...x.p.services.map((_, i) => 212 + i * 37)];
  if (!known.includes(Number(pid))) return [L(`bash: kill: (${pid}) - No such process`, "crit")];
  return root(x) && Number(pid) !== 1 ? [] : [L(`bash: kill: (${pid}) - Operation not permitted`, "crit")];
};
const power = (name: string): Cmd => (_, x) => (root(x) ? [L(`${name}: this console is emulated. The device is not restarted.`, "warn")] : [L("Failed to set wall message, ignoring: Interactive authentication required.", "crit"), L(`Failed to ${name === "reboot" ? "reboot system" : "power off system"} via logind: Interactive authentication required.`, "crit"), L("Failed to talk to init daemon.", "crit")]);
const passwd: Cmd = (_, x) => [L(`Changing password for ${userOf(x.p)}.`), L("passwd: this emulated console cannot read a password. Reset one on the Settings page, under Users.", "warn")];
const dmesg: Cmd = (_, x) => (root(x) ? [L(`[    0.000000] Linux version ${x.p.components.find((k) => /kernel/i.test(k.name))?.version ?? "6.x"} (buildd@lcy02) #1 SMP`), L("[    0.412331] x86/fpu: Supporting XSAVE feature 0x001: 'x87 floating point registers'"), L("[    2.101877] EXT4-fs (sda1): mounted filesystem with ordered data mode"), L("[    3.771204] systemd[1]: Started Journal Service."), L(`[ ${String(86400 * uptimeParts(x.p).days).padStart(8)}.0] eth0: Link is Up - 1Gbps/Full`)] : [L("dmesg: read kernel buffer failed: Operation not permitted", "crit")]);
const crontab: Cmd = (a, x) => {
  if (a[0] !== "-l") return [L("crontab: usage error: file name or - (for stdin) must be specified", "warn")];
  return root(x) && x.p.legacy ? [L("# m h  dom mon dow   command"), L("*/5 * * * * /tmp/.update.sh   # not installed by any package", "crit")] : [L(`no crontab for ${userOf(x.p)}`)];
};
const tar: Cmd = (a, x) => {
  const ops = operands(a);
  const archive = ops[0];
  if (!archive) return [L("tar: You must specify one of the '-Acdtrux', '--delete' or '--test-label' options", "crit")];
  const create = a.some((t) => /^-?[a-z]*c[a-z]*f?$/.test(t) && t.includes("c")), p = here(x, archive);
  if (create) { const srcs = ops.slice(1); const miss = srcs.find((s) => !(here(x, s) in files(x.p, x.sh)) && !dirsOf(x.p, x.sh).has(here(x, s))); if (miss) return [L(`tar: ${miss}: Cannot stat: No such file or directory`, "crit"), L("tar: Exiting with failure status due to previous errors", "crit")]; if (!canWrite(p, x)) return [L(`tar: ${archive}: Cannot open: Permission denied`, "crit")]; put(x, p, "(archive)"); return []; }
  return p in files(x.p, x.sh) ? [] : [L(`tar: ${archive}: Cannot open: No such file or directory`, "crit"), L("tar: Error is not recoverable: exiting now", "crit")];
};
const cal: Cmd = () => { const d = new Date(), first = new Date(d.getFullYear(), d.getMonth(), 1).getDay(), days = new Date(d.getFullYear(), d.getMonth() + 1, 0).getDate(); const title = `${["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"][d.getMonth()]} ${d.getFullYear()}`; const out = [L(title.padStart(Math.floor((20 + title.length) / 2))), L("Su Mo Tu We Th Fr Sa")]; let row = "   ".repeat(first); for (let i = 1; i <= days; i++) { row += String(i).padStart(2) + " "; if ((first + i) % 7 === 0) { out.push(L(row.trimEnd())); row = ""; } } if (row) out.push(L(row.trimEnd())); return out; };
const exportCmd: Cmd = (a, x) => { for (const t of a) { const m = /^([A-Za-z_][A-Za-z0-9_]*)=(.*)$/.exec(t); if (m) x.sh.env = { ...(x.sh.env ?? {}), [m[1]]: m[2] }; } return []; };
const alias: Cmd = () => [L("alias egrep='egrep --color=auto'"), L("alias fgrep='fgrep --color=auto'"), L("alias grep='grep --color=auto'"), L("alias l='ls -CF'"), L("alias la='ls -A'"), L("alias ll='ls -alF'"), L("alias ls='ls --color=auto'")];
const printenv: Cmd = (a, x) => { const all = envOf(x); return a[0] ? (a[0] in all ? [L(all[a[0]])] : []) : Object.entries(all).map(([k, v]) => L(`${k}=${v}`, k === "DB_PASSWORD" ? "crit" : "")); };
export const envOf = (x: X): Record<string, string> => ({ USER: userOf(x.p), HOME: homeOf(x.p), SHELL: "/bin/bash", LANG: "en_US.UTF-8", HOSTNAME: x.p.hostname, PWD: x.sh.cwd, PATH: "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", ...(x.p.legacy ? { DB_PASSWORD: "Summer2019!" } : {}), ...(x.sh.env ?? {}) });
/** $NAME and ${NAME} in a command line, the way the shell expands them before running it. */
export const expandVars = (line: string, x: X): string => { const e = envOf(x); return line.split(/('[^']*')/).map((part) => (part.startsWith("'") ? part : part.replace(/\$\{(\w+)\}|\$(\w+)/g, (_m, a, b) => e[a ?? b] ?? ""))).join(""); };

/* ------------------------------------------------------------------ text tools (as commands and after a pipe) */
export function awkFilter(a: string[], lines: Ln[]): Ln[] {
  let sep: RegExp | string = /\s+/, i = 0;
  if (a[i] === "-F") { sep = a[i + 1] ?? " "; i += 2; } else if (a[i]?.startsWith("-F")) { sep = a[i].slice(2); i++; }
  const prog = (a[i] ?? "").trim();
  const m = /^(?:\/(.+)\/\s*)?(?:\{\s*print\s*(.*?)\s*\})?$/.exec(prog);
  if (!m) return [L("awk: this emulated awk understands  '{print $1, $3}'  and  '/pattern/ {print $2}'", "warn")];
  const re = m[1] ? new RegExp(m[1]) : null, cols = (m[2] ?? "").split(",").map((c) => c.trim()).filter(Boolean);
  return lines.filter((l) => !re || re.test(l.t)).map((l) => {
    const f = l.t.trim() === "" ? [] : (typeof sep === "string" ? l.t.split(sep) : l.t.trim().split(sep));
    if (!cols.length) return L(l.t);
    return L(cols.map((c) => (c === "$0" ? l.t : c === "$NF" ? f[f.length - 1] ?? "" : /^\$\d+$/.test(c) ? f[Number(c.slice(1)) - 1] ?? "" : c.replace(/^"|"$/g, ""))).join(" "));
  });
}
export function cutFilter(a: string[], lines: Ln[]): Ln[] {
  const di = a.findIndex((t) => t.startsWith("-d")), fi = a.findIndex((t) => t.startsWith("-f"));
  const d = di < 0 ? "\t" : a[di].length > 2 ? a[di].slice(2) : a[di + 1] ?? "\t", fv = fi < 0 ? "" : a[fi].length > 2 ? a[fi].slice(2) : a[fi + 1] ?? "";
  if (!fv) return [L("cut: you must specify a list of bytes, characters, or fields", "crit")];
  const want = fv.split(",").flatMap((r) => { const [s, e] = r.split("-"); return e === undefined ? [Number(s)] : Array.from({ length: Number(e) - Number(s) + 1 }, (_, k) => Number(s) + k); });
  return lines.map((l) => { const f = l.t.split(d); return L(want.map((n) => f[n - 1]).filter((v) => v !== undefined).join(d)); });
}
export function sedFilter(a: string[], lines: Ln[]): Ln[] {
  const quiet = a.includes("-n"), prog = a.filter((t) => t !== "-n" && !t.startsWith("-"))[0] ?? "";
  let m = /^(\d+)(?:,(\d+))?p$/.exec(prog);
  if (m) return lines.slice(Number(m[1]) - 1, Number(m[2] ?? m[1]));
  m = /^s(.)(.*?)\1(.*?)\1(g?)$/.exec(prog);
  if (m) { const re = new RegExp(m[2], m[4] ? "g" : ""); return lines.map((l) => L(l.t.replace(re, m![3]), l.tone)); }
  m = /^\/(.+)\/d$/.exec(prog);
  if (m) { const re = new RegExp(m[1]); return lines.filter((l) => !re.test(l.t)); }
  void quiet;
  return [L("sed: this emulated sed understands  -n '2,4p'  's/old/new/g'  and  '/pattern/d'", "warn")];
}
const textCmd = (name: "awk" | "cut" | "sed" | "sort" | "uniq", fn: (a: string[], l: Ln[]) => Ln[]): Cmd => (a, x) => {
  const progArgs = name === "awk" ? a.slice(0, a[0]?.startsWith("-F") && a[0].length === 2 ? 3 : a[0]?.startsWith("-F") ? 2 : 1) : a;
  const file = a.length > progArgs.length ? a[a.length - 1] : (name === "sort" || name === "uniq" || name === "cut" || name === "sed") ? operands(a).slice(-1)[0] : undefined;
  const isFile = file && !file.startsWith("-") && (name === "awk" ? a.length > progArgs.length : true) && (file in files(x.p, x.sh) || here(x, file) in files(x.p, x.sh));
  if (!isFile) return [L(`${name}: ${file ?? "missing file operand"}: No such file or directory`, "crit")];
  const r = readFile(here(x, file!), x);
  if (r.err) return [L(`${name}: ${file}: ${r.err}`, "crit")];
  return fn(name === "awk" ? progArgs : a.filter((t) => t !== file), r.lines!.map((t) => L(t)));
};

registerLinux({
  touch, mkdir, rm, cp, mv, chmod, chown, find, stat, file, du, less: lessMore, more: lessMore, nano: editor("nano"), vi: editor("vi"), vim: editor("vim"), man,
  dig, nslookup, host, ifconfig, arp, route: route_, nc, wget, ssh: remote("ssh"), scp: remote("scp"), sftp: remote("sftp"), telnet: (a, x) => (x.p.legacy ? remote("telnet")(a, x) : notFound("telnet", x)), ftp: remote("ftp"),
  iptables, ufw, service, lsblk, mount, lsof, kill, reboot: power("reboot"), shutdown: power("shutdown"), poweroff: power("poweroff"), passwd, dmesg, crontab, tar, cal, export: exportCmd, alias, printenv,
  awk: textCmd("awk", awkFilter), cut: textCmd("cut", cutFilter), sed: textCmd("sed", sedFilter),
  which: (a) => a.filter((n) => !n.startsWith("-") && (n in WHICH || WHICH_EXTRA.has(n))).map((n) => L(`/usr/bin/${n}`)),
  sort: textCmd("sort", (a2, l) => [...l].sort((p, q) => (a2.includes("-r") ? q.t.localeCompare(p.t) : p.t.localeCompare(q.t)))),
  uniq: textCmd("uniq", (_a, l) => l.filter((v, i) => i === 0 || v.t !== l[i - 1].t)),
  su: (_, x) => (root(x) ? [] : [L("Password: ", "dim"), L("su: Authentication failure", "crit", 900)]),
  history: () => [], "__list-units": listUnits,
});
const WHICH: Record<string, true> = { ls: true, cat: true, grep: true, ps: true, ss: true, ip: true, ping: true, curl: true, df: true, free: true, systemctl: true, journalctl: true, sudo: true, bash: true, awk: true, sed: true, find: true, tar: true, ssh: true, wget: true };
const WHICH_EXTRA = new Set(["mysql", "head", "tail", "wc", "uname", "date", "env", "id", "whoami", "hostname", "top", "traceroute"]);
void sysStamp; void DAY;
