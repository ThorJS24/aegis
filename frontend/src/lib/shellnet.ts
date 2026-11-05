/** Network operating system (IOS-style), Windows, cloud shell, payment gateway, and the one scan the training workstation can run. */
import { hash, hex, links, PORT_NAME, RISKY, type Ctx, type Line, type Profile, type Tone } from "./devices";
import {
  ago, DAY, hms, isIp, L, MON, nodeProfile, pad2, pingWindows, promptOf, resolve, route, sysStamp, table, TEACH, TEACH_HELP, tokens, traceroute, uptimeParts, WIN_HOME, zoneSubnet,
  type Cmd, type Out, type X,
} from "./shellcore";
import { pingLinux } from "./shellcore";

type Line_ = Line;
const AT = /eq (22|23|135|139|445|3306|3389|5432|5900)\b/;

/* ------------------------------------------------------------------ IOS-style command line */
type Mode = "exec" | "priv" | "config";
const IOS: Record<string, { help: string; modes: Mode[] }> = {
  "show version": { help: "System hardware and software status", modes: ["exec", "priv"] },
  "show clock": { help: "Display the system clock", modes: ["exec", "priv"] },
  "show ip interface brief": { help: "Brief summary of IP status and configuration", modes: ["exec", "priv"] },
  "show ip route": { help: "IP routing table", modes: ["exec", "priv"] },
  "show arp": { help: "ARP table", modes: ["exec", "priv"] },
  "show access-lists": { help: "List access lists", modes: ["exec", "priv"] },
  "show running-config": { help: "Current operating configuration", modes: ["priv"] },
  "show logging": { help: "Show the contents of the logging buffer", modes: ["exec", "priv"] },
  "show users": { help: "Display information about terminal lines", modes: ["exec", "priv"] },
  "show interfaces": { help: "Interface status and configuration", modes: ["exec", "priv"] },
  ping: { help: "Send echo messages", modes: ["exec", "priv"] },
  traceroute: { help: "Trace route to destination", modes: ["exec", "priv"] },
  enable: { help: "Turn on privileged commands", modes: ["exec"] },
  disable: { help: "Turn off privileged commands", modes: ["priv"] },
  "configure terminal": { help: "Configuration from the terminal", modes: ["priv"] },
  "write memory": { help: "Write configuration to NV memory", modes: ["priv"] },
  "copy running-config startup-config": { help: "Copy the running configuration to NV memory", modes: ["priv"] },
  "terminal length": { help: "Set number of lines on a screen", modes: ["exec", "priv"] },
  audit: { help: TEACH_HELP.audit, modes: ["exec", "priv"] },
  firmware: { help: TEACH_HELP.firmware, modes: ["exec", "priv"] },
  neighbors: { help: TEACH_HELP.neighbors, modes: ["exec", "priv"] },
  ports: { help: TEACH_HELP.ports, modes: ["exec", "priv"] },
  hostname: { help: "Set the system's network name", modes: ["config"] },
  end: { help: "Exit to privileged mode", modes: ["config"] },
  exit: { help: "Exit from the current mode", modes: ["exec", "priv", "config"] },
  no: { help: "Negate a command or set its defaults", modes: ["config"] },
  "access-list": { help: "Add an access list entry", modes: ["config"] },
  line: { help: "Configure a terminal line", modes: ["config"] },
  transport: { help: "Define transport protocols for line", modes: ["config"] },
  "snmp-server": { help: "Modify SNMP parameters", modes: ["config"] },
  ip: { help: "Global IP configuration subcommands", modes: ["config"] },
  username: { help: "Establish User Name Authentication", modes: ["config"] },
};
const ACCEPT = new Set(["no", "access-list", "line", "transport", "snmp-server", "ip", "username"]);
export const iosNames = (mode: Mode) => [...new Set(Object.keys(IOS).filter((k) => IOS[k].modes.includes(mode)).map((k) => k.split(" ")[0]))];

function iosMatch(words: string[], mode: Mode): { key: string; rest: string[] } | { ambiguous: true } | null {
  const hits: { key: string; n: number }[] = [];
  for (const k of Object.keys(IOS).filter((k) => IOS[k].modes.includes(mode))) {
    const kw = k.split(" ");
    if (words.length >= kw.length && kw.every((w, i) => w.startsWith(words[i].toLowerCase()))) hits.push({ key: k, n: kw.length });
  }
  if (!hits.length) return null;
  const exact = hits.filter((h) => h.key.split(" ").every((w, i) => w === words[i].toLowerCase()));
  const pool = exact.length ? exact : hits;
  const best = Math.max(...pool.map((h) => h.n));
  const top = pool.filter((h) => h.n === best);
  return top.length > 1 ? { ambiguous: true } : { key: top[0].key, rest: words.slice(top[0].n) };
}
const ifaces = (c: Ctx) => { const { inb, out } = links(c); return [...out, ...inb].slice(0, 8); };

function running(x: X): Line_[] {
  const { c, p, sh } = x;
  const { inb } = links(c);
  const lines: Line_[] = [L("Building configuration..."), L(""), L(`Current configuration : ${2100 + inb.length * 61} bytes`), L("!"), L(`! Last configuration change at ${sysStamp(ago(86400 * 3))} UTC by admin`), L(`version ${p.version}`), L("service timestamps log datetime msec"), L(p.legacy ? "no service password-encryption" : "service password-encryption", p.legacy ? "warn" : ""), L("!"), L(`hostname ${sh.host ?? p.hostname}`), L("!"), p.legacy ? L("enable password cisco123          ! password in clear text", "crit") : L("enable secret 9 $9$Zy1oQp3kJxM2vH7sT8bN4wC5", "ok"), L("!"), p.legacy ? L("username admin password 0 admin", "crit") : L("username ops privilege 15 secret 9 $9$h2QkL0xV7bT4mP1sN8", "ok"), L("!")];
  for (const [i, x2] of ifaces(c).slice(0, 6).entries()) lines.push(L(`interface GigabitEthernet0/${i}`), L(` description ${x2.other?.label ?? "link"}`), L(` ip address ${i === 0 ? p.ip : zoneSubnet(c, x2.other?.zone ?? "corp") + ".1"} 255.255.255.0`), L(" no shutdown"), L("!"));
  for (const x2 of inb) { const r = `access-list 100 permit ${x2.e.proto === "any" ? "ip" : x2.e.proto} ${x2.other ? `host ${nodeProfile(c, x2.other).ip}` : "any"} any${x2.e.port ? ` eq ${x2.e.port}` : ""}   ! ${x2.other?.label ?? ""}`; lines.push(L(r, AT.test(r) ? "crit" : "")); }
  if (p.legacy) lines.push(L("access-list 100 permit ip any any            ! default allow left in place", "crit"), L("!"), L("line vty 0 4"), L(" transport input telnet ssh        ! telnet still enabled", "warn"), L(" password cisco123"), L(" login", "warn"), L("snmp-server community public RO", "warn"));
  else lines.push(L("access-list 100 deny   ip any any log        ! default deny", "ok"), L("!"), L("line vty 0 4"), L(" transport input ssh", "ok"), L(" login authentication mfa-radius", "ok"), L("snmp-server group MONITOR v3 priv", "ok"));
  lines.push(L("!"), L("end"));
  return lines.map((l, i) => ({ ...l, delay: i > 4 ? 18 : 0 }));
}

function pingIos(a: string[], x: X): Out {
  const { c } = x;
  if (!a[0]) return [L("% Incomplete command.", "warn")];
  const t = resolve(c, a[0]);
  if (!t && !isIp(a[0])) return [L("% Unrecognized host or address, or protocol not running.", "crit")];
  const ip = t ? nodeProfile(c, t).ip : a[0];
  const path = t ? route(c, c.node.id, t.id) : null;
  const head = [L("Type escape sequence to abort."), L(`Sending 5, 100-byte ICMP Echos to ${ip}, timeout is 2 seconds:`)];
  if (!path) return { lines: [...head, L(".....", "warn", 2200), L("Success rate is 0 percent (0/5)", "crit")] };
  const rt = [0, 1, 2, 3, 4].map((i) => Math.max(1, Math.round((0.4 + ((hash(t!.id) + i * 13) % 160) / 100) * path.length)));
  return { lines: [...head, L("!!!!!", "", 600), L(`Success rate is 100 percent (5/5), round-trip min/avg/max = ${Math.min(...rt)}/${Math.round(rt.reduce((s, v) => s + v, 0) / 5)}/${Math.max(...rt)} ms`, "ok")] };
}

export function execIos(line: string, x: X): Out {
  const { c, p, sh } = x;
  const mode: Mode = sh.mode === "config" ? "config" : sh.mode === "priv" ? "priv" : "exec";
  const words = tokens(line);
  if (words[0] === "?") {
    const heads = iosNames(mode).sort();
    return [L(`${mode === "config" ? "Configure" : mode === "priv" ? "Privileged EXEC" : "Exec"} commands:`, "dim"), ...heads.map((h) => L(`  ${h.padEnd(14)}${(IOS[h] ?? IOS[Object.keys(IOS).find((k) => k.startsWith(h + " " ) && IOS[k].modes.includes(mode))!]).help}`))];
  }
  const m = iosMatch(words, mode);
  if (m && "ambiguous" in m) return [L(`% Ambiguous command:  "${line.trim()}"`, "crit")];
  if (!m) {
    const firstOk = words.length > 1 && iosMatch([words[0]], mode) !== null;
    const at = promptOf(p, sh).length + 1 + (firstOk ? line.indexOf(words[1]) : 0);
    return [L(" ".repeat(at) + "^"), L("% Invalid input detected at '^' marker.", "crit")];
  }
  const { key, rest } = m;
  if (mode === "config" && ACCEPT.has(key)) return [];
  switch (key) {
    case "enable": sh.mode = "priv"; return [];
    case "disable": sh.mode = "exec"; return [];
    case "configure terminal": sh.mode = "config"; return [L("Enter configuration commands, one per line.  End with CNTL/Z.")];
    case "end": sh.mode = "priv"; return [];
    case "exit":
      if (mode === "config") { sh.mode = "priv"; return []; }
      if (mode === "priv") { sh.mode = "exec"; return []; }
      return [L("this console stays open while the panel is open. Select another device to leave.", "dim")];
    case "hostname": if (rest[0]) sh.host = rest[0]; return [];
    case "terminal length": return [];
    case "write memory": case "copy running-config startup-config": return [L("Building configuration..."), L("[OK]", "ok", 900)];
    case "show clock": { const d = new Date(); return [L(`*${hms(d)}.${String(d.getMilliseconds()).padStart(3, "0")} UTC ${DAY[d.getDay()]} ${MON[d.getMonth()]} ${d.getDate()} ${d.getFullYear()}`)]; }
    case "show version": return [L(`${p.vendor} ${p.os} Software, Version ${p.version}`), L(`Technical Support: https://support.${p.vendor.toLowerCase()}.example`), L(`Compiled ${p.build} by build-farm`), L(""), L(`ROM: ${p.bootloader}`), L(`${p.hostname} uptime is ${uptimeParts(p).days} days, ${uptimeParts(p).h} hours, 12 minutes`), L(`System image file is "flash:${p.os.toLowerCase()}-${p.version}.bin"`), L(`Image signature: ${p.signedImage ? "valid" : "not checked"}`, p.signedImage ? "ok" : "crit"), L(""), L(`${p.model} (${p.arch}) processor with 2097152K bytes of memory.`), L(`Processor board ID ${p.serial}`), L(`${Math.max(2, ifaces(c).length)} Gigabit Ethernet interfaces`), L("Configuration register is 0x2102")];
    case "show ip interface brief": { const rows = [["Interface", "IP-Address", "OK?", "Method", "Status", "Protocol"], ...ifaces(c).map((x2, i) => [`GigabitEthernet0/${i}`, i === 0 ? p.ip : zoneSubnet(c, x2.other?.zone ?? "corp") + ".1", "YES", "NVRAM", "up", "up"])]; if (rows.length === 1) rows.push(["GigabitEthernet0/0", p.ip, "YES", "NVRAM", "up", "up"]); return table(rows); }
    case "show interfaces": return ifaces(c).slice(0, 3).flatMap((x2, i) => [L(`GigabitEthernet0/${i} is up, line protocol is up`), L(`  Hardware is Gigabit Ethernet, address is ${p.mac}`), L(`  Description: ${x2.other?.label ?? "link"}`), L("  MTU 1500 bytes, BW 1000000 Kbit/sec, DLY 10 usec"), L(`  5 minute input rate ${(hash(p.hostname) % 900) + 100} bits/sec, ${(hash(p.hostname) % 40) + 5} packets/sec`), L("")]);
    case "show ip route": { const zones = [...new Set(ifaces(c).map((x2) => x2.other?.zone).filter(Boolean))] as string[]; const gw = p.ip.replace(/\.\d+$/, ".254"); return [L("Codes: C - connected, S - static, L - local, * - candidate default", "dim"), L(""), L(`Gateway of last resort is ${gw} to network 0.0.0.0`), L(""), L(`S*    0.0.0.0/0 [1/0] via ${gw}`), ...zones.flatMap((z, i) => [L(`C        ${zoneSubnet(c, z)}.0/24 is directly connected, GigabitEthernet0/${i}`), L(`L        ${zoneSubnet(c, z)}.1/32 is directly connected, GigabitEthernet0/${i}`)])]; }
    case "show arp": return table([["Protocol", "Address", "Age (min)", "Hardware Addr", "Type", "Interface"], ...ifaces(c).filter((x2) => x2.other).map((x2, i) => { const op = nodeProfile(c, x2.other!); return ["Internet", op.ip, String(i * 3), op.mac.replace(/(..):(..):(..):(..):(..):(..)/, "$1$2.$3$4.$5$6"), "ARPA", `GigabitEthernet0/${i}`]; })]);
    case "show access-lists": { const { inb } = links(c); return inb.length ? [L("Extended IP access list 100"), ...inb.map((x2, i) => L(`    ${(i + 1) * 10} permit ${x2.e.proto === "any" ? "ip" : x2.e.proto} ${x2.other ? `host ${nodeProfile(c, x2.other).ip}` : "any"} any${x2.e.port ? ` eq ${x2.e.port}` : ""} (${(hash(x2.e.src + i) % 4000) + 12} matches)`, AT.test(`eq ${x2.e.port}`) ? "crit" : "")), p.legacy ? L("    999 permit ip any any (18204 matches)", "crit") : L("    999 deny ip any any log (311 matches)", "ok")] : [L("no rules: nothing is allowed in", "ok")]; }
    case "show running-config": return running(x);
    case "show logging": { const st = (s: number) => `*${sysStamp(ago(s)).slice(0, 6)} ${hms(ago(s))}`; return [L("Syslog logging: enabled (0 messages dropped, 3 flushes, 0 overruns)", "dim"), L("Log Buffer (65536 bytes):", "dim"), L(`*${sysStamp(ago(86400 * 3)).slice(0, 6)} 06:12:03.221: %SYS-5-RESTART: System restarted -- ${p.os} ${p.version}`), L(`${st(3700)}.101: %LINK-3-UPDOWN: Interface GigabitEthernet0/0, changed state to up`), ...(p.legacy ? [L(`${st(3600)}.884: %SEC_LOGIN-4-LOGIN_FAILED: Login failed [user: admin] [Source: 198.51.100.77] [localport: 23]`, "warn"), L(`${st(3590)}.310: %SEC_LOGIN-5-LOGIN_SUCCESS: Login Success [user: admin] [Source: 198.51.100.77] [localport: 23]`, "crit")] : [L(`${st(3600)}.884: %SEC-6-AUTH: MFA challenge issued to ops`, "ok"), L(`${st(1800)}.012: %SYS-6-LOGGINGHOST_STARTSTOP: forwarded to Aegis collector`, "ok")])]; }
    case "show users": return table([["Line", "User", "Host(s)", "Idle", "Location"], ["*  0 con 0", "ops", "idle", "00:00:00", ""], ...(p.legacy ? [["  2 vty 0", "admin", "idle", "00:58:12", "198.51.100.77"]] : [])]);
    case "ping": return pingIos(rest, x);
    case "traceroute": return traceroute(rest, x);
    default: return TEACH[key] ? TEACH[key](rest, x) : [];
  }
}

/* ------------------------------------------------------------------ Windows */
const WIN_FILES: Record<string, string> = {
  [`${WIN_HOME}\\Desktop\\readme.txt`]: "Lab PC. Report faults to the IT desk.",
  [`${WIN_HOME}\\Documents\\notes.txt`]: "Fees reconciliation due on the 5th.",
  "C:\\Windows\\System32\\drivers\\etc\\hosts": "# Copyright (c) Microsoft Corp.\r\n127.0.0.1       localhost\r\n::1             localhost",
};
const winDirs = (): Set<string> => {
  const d = new Set<string>(["C:\\", "C:\\Users", "C:\\Windows", "C:\\Windows\\System32", "C:\\Windows\\System32\\drivers", "C:\\Windows\\System32\\drivers\\etc", WIN_HOME]);
  for (const f of Object.keys(WIN_FILES)) { const parts = f.split("\\"); for (let i = 2; i < parts.length; i++) d.add(parts.slice(0, i).join("\\")); }
  return d;
};
const winAbs = (cwd: string, arg = ""): string => {
  const raw = /^[A-Za-z]:/.test(arg) ? arg : `${cwd}\\${arg}`;
  const out: string[] = [];
  for (const seg of raw.split("\\").slice(1)) { if (!seg || seg === ".") continue; if (seg === "..") out.pop(); else out.push(seg); }
  return out.length ? `C:\\${out.join("\\")}` : "C:\\";
};
const winDate = (i: number) => { const d = ago(86400 * (3 + i)); return `${pad2(d.getMonth() + 1)}/${pad2(d.getDate())}/${d.getFullYear()}  ${pad2(d.getHours() % 12 || 12)}:${pad2(d.getMinutes())} ${d.getHours() < 12 ? "AM" : "PM"}`; };
const isOld = (p: Profile) => p.legacy;
const WIN: Record<string, Cmd> = {
  ver: (_, { p }) => [L(""), L(isOld(p) ? "Microsoft Windows [Version 6.1.7601]" : "Microsoft Windows [Version 10.0.26100.2033]")],
  hostname: (_, { p }) => [L(p.hostname.toUpperCase())],
  whoami: (_, { p }) => [L(`${p.hostname}\\staff${isOld(p) ? " (member of Administrators)" : ""}`)],
  cd: (a, { sh }) => { if (!a[0]) return [L(sh.cwd)]; const t = winAbs(sh.cwd, a.join(" ")); if (!winDirs().has(t)) return [L("The system cannot find the path specified.", "crit")]; sh.cwd = t; return []; },
  dir: (a, { sh }) => {
    const t = a[0] ? winAbs(sh.cwd, a.join(" ")) : sh.cwd;
    if (!winDirs().has(t)) return [L(" Volume in drive C has no label."), L(""), L(` Directory of ${t}`), L(""), L("File Not Found", "crit")];
    const prefix = t.endsWith("\\") ? t : t + "\\";
    const names = new Map<string, boolean>();
    for (const f of [...Object.keys(WIN_FILES), ...winDirs()]) if (f !== t && f.startsWith(prefix)) { const rest = f.slice(prefix.length).split("\\"); names.set(rest[0], rest.length > 1 || winDirs().has(prefix + rest[0])); }
    const rows = [...names].sort((x, y) => x[0].localeCompare(y[0]));
    const files = rows.filter(([, d]) => !d).length;
    return [L(" Volume in drive C has no label."), L(` Volume Serial Number is 4A1F-9C02`), L(""), L(` Directory of ${t}`), L(""), L(`${winDate(0)}    <DIR>          .`), L(`${winDate(0)}    <DIR>          ..`), ...rows.map(([n, d], i) => L(d ? `${winDate(i + 1)}    <DIR>          ${n}` : `${winDate(i + 1)} ${String(WIN_FILES[prefix + n]?.length ?? 0).padStart(14)} ${n}`)), L(`               ${files} File(s) ${String(files * 612).padStart(14)} bytes`), L(`               ${rows.length - files + 2} Dir(s)  ${isOld(L("") as never) ? "" : ""}21,474,836,480 bytes free`)];
  },
  type: (a, { sh }) => { if (!a[0]) return [L("The syntax of the command is incorrect.", "crit")]; const f = WIN_FILES[winAbs(sh.cwd, a.join(" "))]; return f === undefined ? [L("The system cannot find the file specified.", "crit")] : f.split(/\r?\n/).map((t) => L(t)); },
  ping: pingWindows,
  tracert: (a, x) => traceroute(a, x, true),
  ipconfig: (a, { p }) => {
    const base = [L(""), L("Windows IP Configuration"), L(""), L("Ethernet adapter Ethernet0:"), L(""), ...(a.includes("/all") ? [L("   Connection-specific DNS Suffix  . : internal"), L("   Description . . . . . . . . . . . : Intel(R) Gigabit Network Connection"), L(`   Physical Address. . . . . . . . . : ${p.mac.toUpperCase().replace(/:/g, "-")}`), L("   DHCP Enabled. . . . . . . . . . . : Yes")] : [L("   Connection-specific DNS Suffix  . : internal")]), L(`   IPv4 Address. . . . . . . . . . . : ${p.ip}`), L("   Subnet Mask . . . . . . . . . . . : 255.255.255.0"), L(`   Default Gateway . . . . . . . . . : ${p.ip.replace(/\.\d+$/, ".1")}`)];
    return base;
  },
  netstat: (_, { p }) => [L(""), L("Active Connections"), L(""), ...table([["  Proto", "Local Address", "Foreign Address", "State"], ...p.services.map((s) => ["  TCP", `0.0.0.0:${s.port}`, "0.0.0.0:0", "LISTENING"]), ["  TCP", `${p.ip}:49712`, "10.10.99.4:443", "ESTABLISHED"]]).map((l, i) => (i && /:(445|3389)\b/.test(l.t) ? { ...l, tone: "warn" as Tone } : l))],
  tasklist: (_, { p }) => [L(""), ...table([["Image Name", "PID", "Session Name", "Mem Usage"], ["System Idle Process", "0", "Services", "8 K"], ["System", "4", "Services", "144 K"], ["svchost.exe", "892", "Services", "21,408 K"], ["lsass.exe", "640", "Services", "14,992 K"], ...(p.services.some((s) => s.port === 3389) ? [["termsrv (svchost.exe)", "1204", "Services", "12,300 K"]] : []), ["explorer.exe", "3120", "Console", "87,244 K"], [isOld(p) ? "MsMpEng.exe (signatures 412 days old)" : "MsMpEng.exe", "2288", "Services", "142,016 K"], ["cmd.exe", "4012", "Console", "3,560 K"]])],
  "net user": (_, { p }) => [L(""), L(`User accounts for \\\\${p.hostname.toUpperCase()}`), L(""), L("-------------------------------------------------------------------------------"), L("Administrator            DefaultAccount           Guest"), L("staff" + (isOld(p) ? "                    labuser                  helpdesk" : "                    WDAGUtilityAccount"), isOld(p) ? "warn" : ""), L("The command completed successfully.")],
  systeminfo: (_, { p }) => [L(`Host Name:                 ${p.hostname.toUpperCase()}`), L(`OS Name:                   ${isOld(p) ? "Microsoft Windows 7 Professional" : "Microsoft Windows 11 Pro"}`), L(`OS Version:                ${isOld(p) ? "6.1.7601 Service Pack 1 Build 7601" : "10.0.26100 N/A Build 26100"}`), L(`System Boot Time:          ${new Date(Date.now() - 86400000 * uptimeParts(p).days).toLocaleString()}`), L(`Hotfix(s):                 ${isOld(p) ? "3 Hotfix(s) Installed. (last: 2014)" : "14 Hotfix(s) Installed."}`, isOld(p) ? "warn" : "")],
  arp: (_, { c }) => [L(""), L(`Interface: ${nodeProfile(c, c.node).ip} --- 0x4`), ...table([["  Internet Address", "Physical Address", "Type"], ...links(c).out.concat(links(c).inb).filter((y) => y.other).slice(0, 5).map((y) => { const op = nodeProfile(c, y.other!); return [`  ${op.ip}`, op.mac.replace(/:/g, "-"), "dynamic"]; })])],
  echo: (a) => [L(a.join(" "))],
  date: () => [L(`The current date is: ${DAY[new Date().getDay()]} ${pad2(new Date().getMonth() + 1)}/${pad2(new Date().getDate())}/${new Date().getFullYear()}`)],
};
export const winNames = () => [...Object.keys(WIN), "audit", "firmware", "neighbors", "ports"];
export function execWin(line: string, x: X): Out {
  const words = tokens(line);
  const two = words.slice(0, 2).join(" ").toLowerCase();
  const key = WIN[two] ? two : words[0].toLowerCase();
  if (TEACH[key]) return TEACH[key](words.slice(1), x);
  const f = WIN[key];
  if (!f) return [L(`'${words[0]}' is not recognized as an internal or external command,`, "crit"), L("operable program or batch file.", "crit")];
  return f(WIN[two] ? words.slice(2) : words.slice(1), x);
}

/* ------------------------------------------------------------------ cloud shell and payment gateway */
const json = (o: unknown): Line_[] => JSON.stringify(o, null, 4).split("\n").map((t) => L(t, /AllUsers|"AccountMFAEnabled": 0|"MFA": false/.test(t) ? "crit" : ""));
const CLOUD: Record<string, Cmd> = {
  "aws sts get-caller-identity": () => json({ UserId: "AIDAJ3EXAMPLE7KQ2VW", Account: "112233445566", Arn: "arn:aws:iam::112233445566:user/ops" }),
  "aws s3 ls": (_, { p }) => [L(`2024-03-01 10:02:11 student-records${p.legacy ? "   (public)" : ""}`, p.legacy ? "crit" : ""), L("2025-07-14 08:40:52 exam-papers")],
  "aws s3api get-bucket-acl": (a, { p }) => json({ Owner: { ID: "6f1c0e2e9b" }, Grants: [{ Grantee: { Type: "CanonicalUser", ID: "6f1c0e2e9b" }, Permission: "FULL_CONTROL" }, ...(p.legacy && a.includes("student-records") ? [{ Grantee: { Type: "Group", URI: "http://acs.amazonaws.com/groups/global/AllUsers" }, Permission: "READ" }] : [])] }),
  "aws iam get-account-summary": (_, { p }) => json({ SummaryMap: { Users: 14, AccountMFAEnabled: p.legacy ? 0 : 1, AccessKeysPerUserQuota: 2 } }),
  "aws iam list-users": (_, { p }) => json({ Users: [{ UserName: "registrar", MFA: true, KeyAgeDays: 21 }, { UserName: "root-ops", MFA: !p.legacy, KeyAgeDays: p.legacy ? 412 : 0 }] }),
};
const GATEWAY: Record<string, Cmd> = {
  "gw status": (_, { p }) => [L(`PaygateOS ${p.version}: accepting card traffic`, "ok"), L(`  tls: ${p.components[0]?.version}`, p.legacy ? "crit" : "ok"), L(`  tokeniser: ${p.legacy ? "off" : "on"}`, p.legacy ? "crit" : "ok")],
  "gw tail": (_, { p }) => [0, 1, 2].map((i) => L(`${sysStamp(ago(240 - i * 60))} auth ok amount=${[1200, 640, 2050][i].toFixed(2)} card=${p.legacy ? ["4111111111111111", "5500005555555559", "340000000000009"][i] : ["tok_9f3a…", "tok_71c2…", "tok_c408…"][i]}`, p.legacy ? "crit" : "ok", i ? 600 : 100)),
};
export const cloudNames = () => [...Object.keys(CLOUD), "audit", "firmware", "neighbors", "ports"];
export const gatewayNames = () => [...Object.keys(GATEWAY), "audit", "firmware", "neighbors", "ports"];
function byPrefix(table_: Record<string, Cmd>, line: string): { cmd: Cmd; rest: string[] } | null {
  const words = tokens(line);
  const hit = Object.keys(table_).filter((k) => { const kw = k.split(" "); return kw.every((w, i) => words[i] === w); }).sort((a, b) => b.length - a.length)[0];
  return hit ? { cmd: table_[hit], rest: words.slice(hit.split(" ").length) } : null;
}
export function execCloud(line: string, x: X): Out {
  const w = tokens(line);
  if (TEACH[w[0]]) return TEACH[w[0]](w.slice(1), x);
  const h = byPrefix(CLOUD, line);
  if (h) return h.cmd(h.rest, x);
  return [L(w[0] === "aws" ? "usage: aws [options] <command> <subcommand> [<subcommand> ...] [parameters]" : `bash: ${w[0]}: command not found`, "crit")];
}
export function execGateway(line: string, x: X): Out {
  const w = tokens(line);
  if (TEACH[w[0]]) return TEACH[w[0]](w.slice(1), x);
  if (w[0] === "ping") return pingLinux(w.slice(1), x);
  if (w[0] === "traceroute") return traceroute(w.slice(1), x);
  const h = byPrefix(GATEWAY, line);
  return h ? h.cmd(h.rest, x) : [L(`% Unknown command: ${w[0]}. Type help.`, "crit")];
}

/* ------------------------------------------------------------------ the training workstation: one scan, nothing else */
const SERVICE: Record<number, string> = { 22: "ssh", 23: "telnet", 25: "smtp", 53: "domain", 80: "http", 135: "msrpc", 139: "netbios-ssn", 443: "https", 445: "microsoft-ds", 554: "rtsp", 1194: "openvpn", 1433: "ms-sql-s", 3306: "mysql", 3389: "ms-wbt-server", 5432: "postgresql", 5900: "vnc", 8080: "http-proxy" };
const reachable = (c: Ctx, target: Ctx["node"]) => c.edges.filter((e) => e.dst === target.id && (c.nodes.find((n) => n.id === e.src)?.zone === "internet" || c.nodes.find((n) => n.id === e.src)?.kind === "internet"));
function versionOf(tp: Profile, port: number): string {
  const find = (re: RegExp) => tp.components.find((k) => re.test(k.name));
  if (port === 22 || port === 23) { const k = find(/openssh/i); return k ? `OpenSSH ${k.version} (protocol 2.0)` : port === 23 ? "Linux telnetd" : "OpenSSH 9.6p1 Ubuntu (protocol 2.0)"; }
  if (port === 80 || port === 443 || port === 8080) { const k = find(/apache|nginx/i); return k ? `${k.name === "Apache httpd" ? "Apache httpd" : k.name} ${k.version}` : tp.legacy ? "lighttpd 1.4.35" : "nginx"; }
  if (port === 3306) return `MySQL ${find(/mysql/i)?.version ?? "8.x"}`;
  if (port === 445) return "Microsoft Windows microsoft-ds";
  if (port === 3389) return find(/rdp/i)?.version.toLowerCase().includes("no nla") ? "Microsoft Terminal Services (no NLA)" : "Microsoft Terminal Services";
  if (port === 25) { const k = find(/exim|postfix/i); return k ? `${k.name} smtpd ${k.version}` : "smtpd"; }
  return "";
}
function nmap(a: string[], x: X): Out {
  const { c } = x;
  const sv = a.includes("-sV");
  const target = a.find((t) => !t.startsWith("-"));
  if (!target) return [L("Nmap 7.94SVN ( https://nmap.org )", "dim"), L("Usage: nmap [-sV] <target>      nmap all   (every host the internet can reach)", "dim")];
  const d = new Date();
  const header = L(`Starting Nmap 7.94SVN ( https://nmap.org ) at ${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())} ${pad2(d.getHours())}:${pad2(d.getMinutes())} UTC`);
  const nodes = target === "all" ? c.nodes.filter((n) => n.id !== c.node.id && reachable(c, n).length) : (() => { const t = resolve(c, target); return t ? [t] : []; })();
  if (!nodes.length && target !== "all") return [L(`Failed to resolve "${target}".`, "crit"), L("WARNING: No targets were specified, so 0 hosts scanned."), L("Nmap done: 0 IP addresses (0 hosts up) scanned in 0.04 seconds")];
  const out: Line_[] = [header];
  let secs = 1.1;
  for (const n of nodes) {
    const tp = nodeProfile(c, n);
    const open = reachable(c, n);
    secs += 2.4 + (hash(n.id) % 30) / 10;
    if (!open.length) { out.push(L(`Nmap scan report for ${tp.hostname} (${tp.ip})`, "", 700), L("Host is up (0.041s latency)."), L("All 1000 scanned ports on " + tp.ip + " are in ignored states.", "ok"), L("Not shown: 1000 filtered tcp ports (no-response)"), L("")); continue; }
    out.push(L(`Nmap scan report for ${tp.hostname} (${tp.ip})`, "", 700), L(`Host is up (0.0${30 + (hash(n.id) % 40)}s latency).`), L(`Not shown: ${1000 - open.length} filtered tcp ports (no-response)`));
    const rows = [["PORT", "STATE", "SERVICE", ...(sv ? ["VERSION"] : [])]];
    for (const e of open) { if (e.port) rows.push([`${e.port}/${e.proto === "any" ? "tcp" : e.proto}`, "open", SERVICE[e.port] ?? PORT_NAME[e.port]?.toLowerCase() ?? "unknown", ...(sv ? [versionOf(tp, e.port)] : [])]); else rows.push(["1-65535/tcp", "open", "unknown", ...(sv ? ["(this link has no port filter at all)"] : [])]); }
    out.push(...table(rows, 3).map((l, i) => { const port = Number(l.t.split("/")[0]); return i && (port in RISKY || /no port filter/.test(l.t)) ? { ...l, tone: "crit" as Tone, delay: 250 } : { ...l, delay: i ? 250 : 400 }; }));
    for (const e of open) if (e.port && e.port in RISKY) out.push(L(`  note: ${RISKY[e.port]} is an administration or database service. It should never answer the internet.`, "crit", 200));
    if (open.some((e) => !e.port)) out.push(L("  note: this link has no port filter at all, so every port on the host answers.", "crit", 200));
    out.push(L(""));
  }
  if (sv) out.push(L("Service detection performed. Please report any incorrect results at https://nmap.org/submit/ .", "", 400));
  out.push(L(`Nmap done: ${nodes.length || 1} IP address${nodes.length > 1 ? "es" : ""} (${nodes.length} host${nodes.length === 1 ? "" : "s"} up) scanned in ${secs.toFixed(2)} seconds`, "", 300));
  return { lines: out, interrupt: () => [L("^C"), L("Nmap scan interrupted (SIGINT) received", "warn")] };
}
const ATTACKER: Record<string, Cmd> = {
  nmap,
  ping: pingLinux,
  whois: () => [L("netname: DOC-NET-1 (TEST-NET-2, reserved for documentation)", "dim")],
  echo: (a) => [L(a.join(" "))],
  whoami: () => [L("attacker")],
  hostname: () => [L("kali")],
};
export const attackerNames = () => Object.keys(ATTACKER);
export function execAttacker(line: string, x: X): Out {
  const [name, ...a] = tokens(line);
  const f = ATTACKER[name];
  return f ? f(a, x) : [L(`bash: ${name}: command not found`, "crit")];
}
void hex;
