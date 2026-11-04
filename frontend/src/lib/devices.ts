/**
 * Device profiles for the network map: a simulated firmware image, listening services and a console for every node.
 *
 * Everything here is derived from the node's id, kind, zone and its connections, so each device is unique and the profile
 * changes when the topology changes (move the camera into the IoT VLAN and its exposure disappears). It is a teaching model,
 * not a scan: vendors are fictional, and each CVE is attached only where that version range really is affected.
 */
import type { NetEdge, NetFinding, NetNode } from "./types";

export type Family = "netos" | "linux" | "sql" | "cloud" | "attacker" | "gateway";
export type Tone = "ok" | "warn" | "crit" | "dim" | "";
export interface Line { t: string; tone?: Tone }
export interface Comp { name: string; version: string; note: string; cve?: string; state: "ok" | "old" | "vuln" }
export interface Svc { port: number; proto: string; name: string; exposed: boolean; risky: boolean; from: string[] }
export interface Profile {
  vendor: string; model: string; os: string; version: string; build: string; bootloader: string; arch: string; hostname: string;
  serial: string; mac: string; ip: string; uptime: string; family: Family; legacy: boolean; signedImage: boolean; secureBoot: boolean; autoUpdate: boolean;
  components: Comp[]; services: Svc[]; flags: string[]; prompt: string;
}
export interface Ctx { node: NetNode; nodes: NetNode[]; edges: NetEdge[]; findings: NetFinding[]; kinds: Record<string, string>; zones: Record<string, string> }

const RISKY: Record<number, string> = { 22: "SSH", 23: "Telnet", 135: "RPC", 139: "NetBIOS", 445: "SMB", 1433: "SQL Server", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5900: "VNC" };
const PORT_NAME: Record<number, string> = { 25: "SMTP", 53: "DNS", 80: "HTTP", 443: "HTTPS", 554: "RTSP", 1194: "OpenVPN", 8080: "HTTP-alt", ...RISKY };
const SUBNET: Record<string, string> = { internet: "198.51.100", dmz: "10.10.20", corp: "10.10.10", servers: "10.10.30", iot: "10.10.40", guest: "10.10.50", cloud: "203.0.113", mgmt: "10.10.99" };

export function hash(s: string): number { let h = 2166136261; for (let i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 16777619); } return h >>> 0; }
const hex = (n: number, w: number) => n.toString(16).padStart(w, "0").slice(-w);
const pick = <T,>(a: T[], h: number) => a[h % a.length];

interface Spec {
  vendor: string; model: string[]; os: string; family: Family; arch: string; boot: string; prefix: string;
  old: { version: string; build: string; comps: Comp[]; flags: string[]; signed: boolean; secure: boolean; auto: boolean };
  now: { version: string; build: string; comps: Comp[]; flags: string[]; signed: boolean; secure: boolean; auto: boolean };
  base: [number, string][]; // services the device itself listens on
}
const C = (name: string, version: string, note: string, state: Comp["state"] = "ok", cve?: string): Comp => ({ name, version, note, state, cve });

const SPECS: Record<string, Spec> = {
  firewall: { vendor: "Bastion", model: ["NG-300", "NG-500", "Edge-120"], os: "BastionOS", family: "netos", arch: "x86_64", boot: "BastionBoot 2.8", prefix: "BN",
    old: { version: "7.0.4", build: "2021-03-12", signed: false, secure: false, auto: false, flags: ["Admin interface on the same port as traffic", "Default 'any any allow' rule left at the bottom"],
      comps: [C("OpenSSL", "1.1.1k", "end of life since Sep 2023", "old", "CVE-2021-3711"), C("OpenSSH", "8.5p1", "inside the regreSSHion range 8.5p1 to 9.7p1", "vuln", "CVE-2024-6387"), C("Linux kernel", "4.19.190", "no longer receives fixes", "old")] },
    now: { version: "9.4.2", build: "2026-08-19", signed: true, secure: true, auto: true, flags: [], comps: [C("OpenSSL", "3.0.15", "supported branch"), C("OpenSSH", "9.8p1", "regreSSHion fixed"), C("Linux kernel", "6.6.52", "long-term support")] },
    base: [[443, "mgmt-ui"], [22, "ssh"]] },
  router: { vendor: "Meridian", model: ["CX-24", "CX-48", "Core-8"], os: "MeridianOS", family: "netos", arch: "mips32", boot: "U-Boot 2019.07", prefix: "MR",
    old: { version: "3.2.9", build: "2019-11-04", signed: false, secure: false, auto: false, flags: ["Telnet management enabled", "SNMP v2c community 'public'", "No VLAN pruning"],
      comps: [C("BusyBox", "1.30.1", "unmaintained build", "old"), C("OpenSSL", "1.0.2u", "end of life since Dec 2019", "old"), C("Linux kernel", "4.9.168", "no longer receives fixes", "old")] },
    now: { version: "5.1.0", build: "2026-06-30", signed: true, secure: true, auto: true, flags: [], comps: [C("BusyBox", "1.36.1", "supported release"), C("OpenSSL", "3.0.15", "supported branch"), C("Linux kernel", "6.1.112", "long-term support")] },
    base: [[22, "ssh"], [161, "snmp"]] },
  wifi: { vendor: "Skyline", model: ["AP-6", "AP-6E", "Mesh-3"], os: "SkyOS", family: "netos", arch: "armv7", boot: "U-Boot 2020.01", prefix: "SK",
    old: { version: "2.4.1", build: "2018-05-22", signed: false, secure: false, auto: false, flags: ["WPA2-PSK shared by everyone", "WPS enabled", "Management over HTTP"],
      comps: [C("wpa_supplicant", "2.6", "inside the KRACK range", "vuln", "CVE-2017-13077"), C("hostapd", "2.6", "same release train as wpa_supplicant 2.6", "old"), C("Linux kernel", "4.4.60", "no longer receives fixes", "old")] },
    now: { version: "4.0.3", build: "2026-07-11", signed: true, secure: true, auto: true, flags: [], comps: [C("wpa_supplicant", "2.11", "WPA3 and 802.1X"), C("hostapd", "2.11", "supported release"), C("Linux kernel", "6.1.112", "long-term support")] },
    base: [[443, "mgmt-ui"], [1812, "radius-client"]] },
  vpn: { vendor: "Tunnelwright", model: ["TW-100", "TW-250"], os: "TunnelOS", family: "netos", arch: "x86_64", boot: "GRUB 2.06", prefix: "TW",
    old: { version: "2.4.4", build: "2018-02-09", signed: false, secure: false, auto: false, flags: ["Password-only sign-in, no second factor", "Split tunnelling off, TLS 1.0 allowed"],
      comps: [C("OpenSSL", "1.0.2u", "end of life since Dec 2019", "old"), C("OpenVPN", "2.4.4", "several releases behind", "old"), C("Linux kernel", "4.14.30", "no longer receives fixes", "old")] },
    now: { version: "2.6.12", build: "2026-05-14", signed: true, secure: true, auto: true, flags: [], comps: [C("OpenSSL", "3.0.15", "supported branch"), C("OpenVPN", "2.6.12", "supported release"), C("Linux kernel", "6.6.52", "long-term support")] },
    base: [[1194, "openvpn"], [443, "mgmt-ui"]] },
  ids: { vendor: "Sentry", model: ["Watch-1G", "Watch-10G"], os: "SentryOS", family: "netos", arch: "x86_64", boot: "GRUB 2.06", prefix: "SY",
    old: { version: "5.0.2", build: "2020-08-03", signed: false, secure: false, auto: false, flags: ["Rule set last updated 14 months ago", "Mirror port saturated"],
      comps: [C("Suricata engine", "5.0.2", "behind on protocol parsers", "old"), C("libpcap", "1.9.0", "old", "old"), C("Linux kernel", "5.4.49", "end of life", "old")] },
    now: { version: "7.0.6", build: "2026-09-02", signed: true, secure: true, auto: true, flags: [], comps: [C("Suricata engine", "7.0.6", "supported release"), C("libpcap", "1.10.4", "supported release"), C("Linux kernel", "6.6.52", "long-term support")] },
    base: [[443, "mgmt-ui"], [22, "ssh"]] },
  server: { vendor: "Ubuntu LTS", model: ["rack-2U", "vm-8c16g"], os: "Linux", family: "linux", arch: "x86_64", boot: "GRUB 2.06", prefix: "SV",
    old: { version: "18.04.6", build: "2020-02-14", signed: false, secure: false, auto: false, flags: ["Application runs as root", "Unattended upgrades off"],
      comps: [C("sudo", "1.8.21p2", "inside the Baron Samedit range", "vuln", "CVE-2021-3156"), C("Linux kernel", "4.15.0-112", "Ubuntu 18.04 kernel, standard support ended May 2023", "old"), C("log4j-core", "2.14.1", "inside the Log4Shell range", "vuln", "CVE-2021-44228")] },
    now: { version: "24.04.1", build: "2026-04-02", signed: true, secure: true, auto: true, flags: [], comps: [C("sudo", "1.9.15p5", "supported release"), C("Linux kernel", "6.8.0-45", "supported"), C("log4j-core", "2.24.1", "supported release")] },
    base: [[22, "ssh"], [443, "https"]] },
  web: { vendor: "Ubuntu LTS", model: ["vm-4c8g", "container-nginx"], os: "Linux", family: "linux", arch: "x86_64", boot: "GRUB 2.06", prefix: "WB",
    old: { version: "18.04.6", build: "2020-02-14", signed: false, secure: false, auto: false, flags: ["No web application firewall in front", "Directory listing on /uploads"],
      comps: [C("Apache httpd", "2.4.49", "path traversal in this exact release", "vuln", "CVE-2021-41773"), C("PHP", "7.2.34", "end of life", "old"), C("OpenSSL", "1.1.1k", "end of life since Sep 2023", "old")] },
    now: { version: "24.04.1", build: "2026-04-02", signed: true, secure: true, auto: true, flags: [], comps: [C("nginx", "1.26.2", "supported release"), C("PHP", "8.3.12", "supported"), C("OpenSSL", "3.0.15", "supported branch")] },
    base: [[443, "https"], [80, "http"]] },
  mail: { vendor: "Ubuntu LTS", model: ["vm-2c4g"], os: "Linux", family: "linux", arch: "x86_64", boot: "GRUB 2.06", prefix: "ML",
    old: { version: "18.04.6", build: "2020-02-14", signed: false, secure: false, auto: false, flags: ["Open relay for the internal range", "No DKIM signing"],
      comps: [C("Exim", "4.91", "inside the 'Return of the WIZard' range", "vuln", "CVE-2019-10149"), C("OpenSSL", "1.1.1k", "end of life since Sep 2023", "old"), C("Linux kernel", "4.15.0-112", "unsupported", "old")] },
    now: { version: "24.04.1", build: "2026-04-02", signed: true, secure: true, auto: true, flags: [], comps: [C("Postfix", "3.8.6", "supported release"), C("OpenDKIM", "2.11", "signing on"), C("Linux kernel", "6.8.0-45", "supported")] },
    base: [[25, "smtp"], [587, "submission"]] },
  database: { vendor: "Ubuntu LTS", model: ["db-16c64g", "db-replica"], os: "Linux", family: "sql", arch: "x86_64", boot: "GRUB 2.06", prefix: "DB",
    old: { version: "18.04.6", build: "2020-02-14", signed: false, secure: false, auto: false, flags: ["Listens on all interfaces", "Application connects as the database owner", "Backups unencrypted"],
      comps: [C("MySQL", "5.7.31", "end of life since Oct 2023", "old"), C("OpenSSL", "1.1.1k", "end of life since Sep 2023", "old"), C("Linux kernel", "4.15.0-112", "unsupported", "old")] },
    now: { version: "24.04.1", build: "2026-04-02", signed: true, secure: true, auto: true, flags: [], comps: [C("MySQL", "8.4.2", "long-term support"), C("OpenSSL", "3.0.15", "supported branch"), C("Linux kernel", "6.8.0-45", "supported")] },
    base: [[3306, "mysql"], [22, "ssh"]] },
  endpoint: { vendor: "Windows", model: ["Lab desktop", "Staff laptop"], os: "Windows", family: "linux", arch: "x86_64", boot: "UEFI 2.7", prefix: "PC",
    old: { version: "7 SP1", build: "2014-06-01", signed: false, secure: false, auto: false, flags: ["Local admin for every user", "No endpoint protection reporting"],
      comps: [C("SMBv1", "enabled", "the protocol EternalBlue abuses", "vuln", "CVE-2017-0144"), C("RDP", "no NLA", "Windows 7 remote desktop, the BlueKeep range", "vuln", "CVE-2019-0708"), C("Defender signatures", "412 days old", "stale", "old")] },
    now: { version: "11 24H2", build: "2026-10-08", signed: true, secure: true, auto: true, flags: [], comps: [C("SMBv1", "removed", "off by default"), C("RDP", "NLA required", "network level authentication"), C("Defender signatures", "today", "supported release")] },
    base: [[445, "smb"], [3389, "rdp"]] },
  iot: { vendor: "Lumenlink", model: ["CAM-2MP", "CAM-4K", "Sensor-hub"], os: "LinkOS (BusyBox)", family: "linux", arch: "armv5", boot: "U-Boot 1.1.4", prefix: "LL",
    old: { version: "1.0.12", build: "2016-09-30", signed: false, secure: false, auto: false, flags: ["Factory default password never changed", "Telnet on, cleartext", "No update channel"],
      comps: [C("OpenSSL", "1.0.1f", "Heartbleed range", "vuln", "CVE-2014-0160"), C("bash", "4.2", "Shellshock range", "vuln", "CVE-2014-6271"), C("BusyBox", "1.21.1", "unmaintained", "old"), C("Default credentials", "admin / admin", "CWE-1392", "vuln")] },
    now: { version: "2.3.0", build: "2026-03-18", signed: true, secure: true, auto: true, flags: [], comps: [C("OpenSSL", "3.0.15", "supported branch"), C("BusyBox", "1.36.1", "supported release"), C("Credentials", "unique per device", "set at provisioning")] },
    base: [[554, "rtsp"], [80, "http"]] },
  payment: { vendor: "Paygate", model: ["PG-Core"], os: "PaygateOS", family: "gateway", arch: "x86_64", boot: "UEFI 2.7", prefix: "PG",
    old: { version: "3.1.0", build: "2019-04-17", signed: false, secure: false, auto: false, flags: ["TLS 1.0 and 1.1 still accepted", "Card numbers written to the application log"],
      comps: [C("TLS stack", "1.0 to 1.2", "PCI DSS forbids early TLS", "vuln"), C("OpenSSL", "1.0.2u", "end of life since Dec 2019", "old"), C("Tokeniser", "off", "full card numbers stored", "vuln")] },
    now: { version: "5.4.1", build: "2026-09-21", signed: true, secure: true, auto: true, flags: [], comps: [C("TLS stack", "1.2 to 1.3", "early TLS refused"), C("OpenSSL", "3.0.15", "supported branch"), C("Tokeniser", "on", "no stored card numbers")] },
    base: [[443, "https"]] },
  cloud: { vendor: "Skybound Cloud", model: ["Storage + identity"], os: "managed service", family: "cloud", arch: "n/a", boot: "n/a", prefix: "CL",
    old: { version: "2023-01", build: "n/a", signed: true, secure: true, auto: true, flags: ["Storage bucket readable by anyone with the link", "No MFA on the root account"],
      comps: [C("Bucket ACL", "public-read", "anyone with the link can list and read", "vuln"), C("Root account MFA", "off", "single password protects everything", "vuln"), C("Access keys", "412 days old", "never rotated", "old")] },
    now: { version: "2026-10", build: "n/a", signed: true, secure: true, auto: true, flags: [], comps: [C("Bucket ACL", "private", "access through roles only"), C("Root account MFA", "hardware key", "enforced"), C("Access keys", "none", "short-lived role sessions")] },
    base: [[443, "https-api"]] },
  internet: { vendor: "Unknown host", model: ["Attacker workstation"], os: "Kali-style toolkit", family: "attacker", arch: "x86_64", boot: "n/a", prefix: "XX",
    old: { version: "n/a", build: "n/a", signed: false, secure: false, auto: false, flags: [], comps: [] }, now: { version: "n/a", build: "n/a", signed: false, secure: false, auto: false, flags: [], comps: [] }, base: [] },
};

/** NVD product names for the components that have one, so a firmware component can be looked up as a real product. */
const CPE: Record<string, [string, string]> = {
  OpenSSL: ["openssl", "openssl"], OpenSSH: ["openbsd", "openssh"], "Linux kernel": ["linux", "linux_kernel"], BusyBox: ["busybox", "busybox"], wpa_supplicant: ["w1.fi", "wpa_supplicant"],
  hostapd: ["w1.fi", "hostapd"], OpenVPN: ["openvpn", "openvpn"], "Suricata engine": ["oisf", "suricata"], sudo: ["sudo_project", "sudo"], "log4j-core": ["apache", "log4j"],
  "Apache httpd": ["apache", "http_server"], PHP: ["php", "php"], nginx: ["f5", "nginx"], Exim: ["exim", "exim"], Postfix: ["postfix", "postfix"], MySQL: ["oracle", "mysql"], bash: ["gnu", "bash"],
};
/** [vendor, product, version] for NVD, or null when the component is a setting rather than a product (or has no usable version). */
export function cpeOf(c: Comp): [string, string, string] | null {
  const m = CPE[c.name];
  const v = c.version.toLowerCase().replace(/p\d+$/, "").replace(/-.*$/, "");
  return m && /^\d+(\.\d+)*[a-z]?$/.test(v) ? [m[0], m[1], v] : null;
}

export const kindOf = (k: string) => SPECS[k] ?? SPECS.server;

/** Everything that links to this node (inbound) or leaves it (outbound), with the label of the other end. */
export function links(c: Ctx) {
  const name = new Map(c.nodes.map((n) => [n.id, n]));
  const inb = c.edges.filter((e) => e.dst === c.node.id).map((e) => ({ e, other: name.get(e.src) }));
  const out = c.edges.filter((e) => e.src === c.node.id).map((e) => ({ e, other: name.get(e.dst) }));
  return { inb, out, name };
}

export function profileOf(c: Ctx, patched = false): Profile {
  const n = c.node, spec = kindOf(n.kind), h = hash(n.id + n.kind);
  const flagged = c.findings.filter((f) => f.nodes.includes(n.id));
  const exposed = n.kind === "iot" && n.zone !== "iot";
  const legacy = n.kind === "internet" || patched ? false : flagged.length > 0 || exposed;
  const fw = legacy ? spec.old : spec.now;
  const { inb } = links(c);
  const services = new Map<number, Svc>();
  for (const [port, name] of spec.base) services.set(port, { port, proto: "tcp", name, exposed: false, risky: port in RISKY, from: [] });
  for (const { e, other } of inb) {
    if (!e.port) continue;
    const s = services.get(e.port) ?? { port: e.port, proto: e.proto === "any" ? "tcp" : e.proto, name: PORT_NAME[e.port] ?? "service", exposed: false, risky: false, from: [] };
    s.risky = e.port in RISKY; if (other) s.from.push(other.label);
    if (other?.kind === "internet" || other?.zone === "internet") s.exposed = true;
    services.set(e.port, s);
  }
  if (legacy && n.kind === "iot") services.set(23, { port: 23, proto: "tcp", name: "telnet", exposed: false, risky: true, from: ["any host on this segment"] });
  const subnet = SUBNET[n.zone] ?? "10.10.0";
  const host = `${spec.prefix.toLowerCase()}-${hex(h, 4)}`;
  const days = legacy ? 200 + (h % 700) : 3 + (h % 40);
  return {
    vendor: spec.vendor, model: pick(spec.model, h), os: spec.os, version: fw.version, build: fw.build, bootloader: spec.boot, arch: spec.arch, hostname: host,
    serial: `${spec.prefix}${hex(h, 8).toUpperCase()}${hex(h >>> 7, 4).toUpperCase()}`, mac: [0, 8, 16, 24, 32, 40].map((s, i) => hex(i === 0 ? ((h >>> s) & 0xfc) | 2 : (h >>> s) & 255, 2)).join(":"),
    ip: n.kind === "internet" ? "198.51.100.77" : `${subnet}.${2 + (h % 240)}`, uptime: `${days} days, ${h % 24} h`, family: spec.family, legacy,
    signedImage: fw.signed, secureBoot: fw.secure, autoUpdate: fw.auto, components: fw.comps, services: [...services.values()].sort((a, b) => a.port - b.port),
    flags: fw.flags, prompt: spec.family === "netos" ? `${host}#` : spec.family === "attacker" ? "attacker@internet:~$" : spec.family === "sql" ? "mysql>" : spec.family === "cloud" ? "cloud>" : spec.family === "gateway" ? `${host}>` : `ops@${host}:~$`,
  };
}

/* ------------------------------------------------------------------ console */
export interface Result { lines: Line[]; clear?: boolean; cwd?: string }
/** Per-console state a command may change (the working directory). */
export interface Shell { cwd: string }
type Cmd = (args: string[], c: Ctx, p: Profile, sh: Shell) => Line[];

/** A small virtual filesystem for the Linux-style devices. What is in the files follows the device's posture. */
export function fsOf(p: Profile): Record<string, string> {
  const bad = p.legacy;
  const lines = (...l: string[]) => l.join("\n");
  return {
    "/etc/os-release": lines(`NAME="${p.vendor}"`, `VERSION="${p.version}"`, `BUILD_DATE=${p.build}`),
    "/etc/passwd": lines("root:x:0:0:root:/root:/bin/bash", ...(bad ? ["admin:x:1000:0:admin:/home/admin:/bin/bash   # uid 0 group, shared account"] : []), "ops:x:1001:1001:operations:/home/ops:/bin/bash", "aegis-agent:x:998:998::/opt/aegis:/usr/sbin/nologin"),
    "/etc/ssh/sshd_config": lines("Port 22", `PermitRootLogin ${bad ? "yes" : "no"}`, `PasswordAuthentication ${bad ? "yes" : "no"}`, "PubkeyAuthentication yes", `MaxAuthTries ${bad ? "20" : "3"}`),
    "/var/log/auth.log": bad
      ? lines("Failed password for root from 198.51.100.77 port 50122 ssh2", "Failed password for root from 198.51.100.77 port 50124 ssh2", "Accepted password for root from 198.51.100.77 port 50130 ssh2", "session opened for user root")
      : lines("Accepted publickey for ops from 10.10.99.4 port 41022 ssh2", "session opened for user ops", "sudo: ops : TTY=pts/0 ; COMMAND=/usr/bin/systemctl status"),
    "/opt/app/config.yml": bad
      ? lines("database:", "  host: db.internal", "  user: app", "  password: Summer2019!      # stored in clear text", "log_card_numbers: true")
      : lines("database:", "  host: db.internal", "  user: app", "  password: vault://aegis/app-db   # fetched at start, never on disk", "log_card_numbers: false"),
    "/home/ops/notes.txt": bad ? lines("TODO: change the default password", "TODO: update the firmware (last done 2019)") : lines("Patched on the first Tuesday of each month.", "Next review: see the roadmap."),
  };
}
const dirs = (files: string[]) => { const d = new Set<string>(["/"]); for (const f of files) { let cur = ""; for (const part of f.split("/").slice(1, -1)) { cur += "/" + part; d.add(cur); } } return d; };
const absPath = (cwd: string, arg = "") => { const raw = !arg || arg === "~" ? "/home/ops" : arg.startsWith("/") ? arg : `${cwd === "/" ? "" : cwd}/${arg}`; const out: string[] = []; for (const seg of raw.split("/")) { if (!seg || seg === ".") continue; if (seg === "..") out.pop(); else out.push(seg); } return "/" + out.join("/"); };
const L = (t: string, tone?: Tone): Line => ({ t, tone });
const table = (rows: string[][], gap = 2): Line[] => {
  const w = rows[0].map((_, i) => Math.max(...rows.map((r) => (r[i] ?? "").length)));
  return rows.map((r, i) => L(r.map((x, j) => (j === r.length - 1 ? x : x.padEnd(w[j] + gap))).join(""), i === 0 ? "dim" : ""));
};

function findNode(c: Ctx, q: string) {
  const s = q.toLowerCase();
  return c.nodes.find((n) => n.id.toLowerCase() === s) ?? c.nodes.find((n) => n.label.toLowerCase().includes(s)) ?? c.nodes.find((n) => hostnameOf(c, n).toLowerCase() === s);
}
const hostnameOf = (c: Ctx, n: NetNode) => `${kindOf(n.kind).prefix.toLowerCase()}-${hex(hash(n.id + n.kind), 4)}`;

const common: Record<string, Cmd> = {
  echo: (a) => [L(a.join(" "))],
  date: () => [L(new Date().toString())],
  uptime: (_, __, p) => [L(` up ${p.uptime}, 1 user, load average: ${p.legacy ? "3.41, 3.02, 2.87" : "0.12, 0.09, 0.07"}`)],
  hostname: (_, __, p) => [L(p.hostname)],
  whoami: (_, __, p) => [L(p.family === "netos" ? "admin (privilege 15)" : p.family === "attacker" ? "attacker" : p.legacy ? "root" : "ops")],
  neighbors: (_, c) => {
    const { inb, out } = links(c);
    const rows = [["direction", "device", "zone", "protocol"], ...out.map(({ e, other }) => ["to", other?.label ?? e.dst, other?.zone ?? "?", e.port ? `${e.proto}/${e.port}` : "any"]), ...inb.map(({ e, other }) => ["from", other?.label ?? e.src, other?.zone ?? "?", e.port ? `${e.proto}/${e.port}` : "any"])];
    return rows.length === 1 ? [L("no links on the map", "dim")] : table(rows);
  },
  ping: (a, c, p) => {
    if (!a[0]) return [L("usage: ping <device name or id>", "warn")];
    const t = findNode(c, a[0]);
    if (!t) return [L(`ping: unknown host ${a[0]}`, "crit")];
    const { out, inb } = links(c);
    const direct = out.some((x) => x.e.dst === t.id) || inb.some((x) => x.e.src === t.id);
    const ip = profileOf({ ...c, node: t }).ip;
    if (!direct) return [L(`PING ${t.label} (${ip}): no direct link`), L("Request timed out. No route on this map, or a firewall rule drops it.", "warn"), L("1 packets transmitted, 0 received, 100% packet loss", "crit")];
    return [L(`PING ${t.label} (${ip}): 56 data bytes`), ...[0, 1, 2].map((i) => L(`64 bytes from ${ip}: seq=${i} ttl=${60 - (i % 2)} time=${(0.6 + ((hash(t.id) + i * 7) % 90) / 40).toFixed(2)} ms`)), L("3 packets transmitted, 3 received, 0% packet loss", "ok")];
  },
  audit: (_, c, p) => {
    const mine = c.findings.filter((f) => f.nodes.includes(c.node.id));
    const out: Line[] = [L(`hardening audit for ${p.hostname}`, "dim")];
    for (const f of p.flags) out.push(L(`  [fail] ${f}`, "crit"));
    for (const x of p.components.filter((x) => x.state !== "ok")) out.push(L(`  [${x.state === "vuln" ? "fail" : "warn"}] ${x.name} ${x.version}: ${x.note}${x.cve ? ` (${x.cve})` : ""}`, x.state === "vuln" ? "crit" : "warn"));
    if (!p.signedImage) out.push(L("  [fail] firmware image is not signature-checked at boot", "crit"));
    if (!p.autoUpdate) out.push(L("  [warn] no automatic security updates", "warn"));
    for (const f of mine) out.push(L(`  [map] ${f.severity}: ${f.title}`, f.severity === "critical" || f.severity === "high" ? "crit" : "warn"));
    if (out.length === 1) out.push(L("  all checks passed", "ok"));
    return out;
  },
  firmware: (_, __, p) => [L(`${p.vendor} ${p.os} ${p.version}`), L(`build ${p.build}, bootloader ${p.bootloader}`), L(`image signature: ${p.signedImage ? "verified at boot" : "NOT verified"}`, p.signedImage ? "ok" : "crit"), L(`secure boot: ${p.secureBoot ? "on" : "off"}`, p.secureBoot ? "ok" : "warn")],
  ports: (_, __, p) => table([["port", "service", "reachable from", "note"], ...p.services.map((s) => [`${s.proto}/${s.port}`, s.name, s.from.join(", ") || "local only", s.exposed ? "EXPOSED TO INTERNET" : s.risky ? "risky service" : ""])]).map((l, i) => (i && /EXPOSED/.test(l.t) ? { ...l, tone: "crit" as Tone } : i && /risky/.test(l.t) ? { ...l, tone: "warn" as Tone } : l)),
};

const netos: Record<string, Cmd> = {
  "show version": (_, __, p) => [L(`${p.vendor} ${p.os} Software, Version ${p.version}`), L(`Compiled ${p.build}  Bootloader: ${p.bootloader}`), L(`${p.hostname} uptime is ${p.uptime}`), L(`Hardware: ${p.model} (${p.arch}), serial ${p.serial}`), L(`Image signature: ${p.signedImage ? "valid" : "not checked"}`, p.signedImage ? "ok" : "crit")],
  "show interfaces": (_, c, p) => { const { inb, out } = links(c); return table([["interface", "address", "state", "peer"], ["mgmt0", p.ip, "up", "-"], ...[...out, ...inb].map((x, i) => [`eth${i}`, "-", "up", x.other?.label ?? "?"])]); },
  "show running-config": (_, c, p) => {
    const { out, inb } = links(c);
    const rules = inb.map((x, i) => `access-list 100 permit ${x.e.proto === "any" ? "ip" : x.e.proto} ${x.other ? `host ${x.other.id}` : "any"} any${x.e.port ? ` eq ${x.e.port}` : ""}   ! ${x.other?.label ?? ""}`);
    const lines: Line[] = [L(`hostname ${p.hostname}`), L("!"), ...rules.map((r) => L(r, /eq (22|23|135|139|445|3306|3389|5432|5900)\b/.test(r) ? "crit" : ""))];
    if (p.legacy) lines.push(L("access-list 100 permit ip any any            ! default allow left in place", "crit"), L("line vty 0 4", ""), L(" transport input telnet ssh        ! telnet still enabled", "warn"), L("snmp-server community public RO", "warn"));
    else lines.push(L("access-list 100 deny   ip any any log        ! default deny", "ok"), L("line vty 0 4"), L(" transport input ssh", "ok"), L(" login authentication mfa-radius", "ok"));
    return [...lines, L("!"), L(`! ${out.length} outbound and ${inb.length} inbound links on the map`, "dim")];
  },
  "show access-list": (a, c) => { const { inb } = links(c); return inb.length ? table([["#", "action", "source", "port"], ...inb.map((x, i) => [String((i + 1) * 10), "permit", x.other?.label ?? x.e.src, x.e.port ? `${x.e.proto}/${x.e.port}` : "any"])]) : [L("no rules: nothing is allowed in", "ok")]; },
  "show logging": (_, c, p) => [L(`${stamp(0)} %SYS-6-BOOT: ${p.os} ${p.version} started`, "dim"), L(`${stamp(1)} %LINK-3-UPDOWN: Interface eth0 changed state to up`, "dim"), ...(p.legacy ? [L(`${stamp(2)} %SEC-4-LOGIN: 41 failed logins for admin from 198.51.100.77`, "warn"), L(`${stamp(3)} %SEC-2-NOTICE: login succeeded for admin from 198.51.100.77`, "crit")] : [L(`${stamp(2)} %SEC-6-AUTH: MFA challenge issued to admin`, "ok"), L(`${stamp(3)} %SEC-6-SYSLOG: forwarded to Aegis collector`, "ok")])],
};

const linux: Record<string, Cmd> = {
  pwd: (_, __, ___, sh) => [L(sh.cwd)],
  cd: (a, _, p, sh) => { const t = absPath(sh.cwd, a[0]); if (!dirs(Object.keys(fsOf(p))).has(t)) return [L(`cd: ${a[0]}: No such file or directory`, "crit")]; sh.cwd = t; return []; },
  ls: (a, _, p, sh) => {
    const arg = a.find((x) => !x.startsWith("-"));
    const t = arg ? absPath(sh.cwd, arg) : sh.cwd; // no argument means the current directory (only cd treats it as home)
    const files = Object.keys(fsOf(p));
    if (files.includes(t)) return [L(t)];
    if (!dirs(files).has(t)) return [L(`ls: cannot access '${a[0]}': No such file or directory`, "crit")];
    const prefix = t === "/" ? "/" : t + "/";
    const names = new Set(files.filter((f) => f.startsWith(prefix)).map((f) => f.slice(prefix.length).split("/")[0]));
    return names.size ? [L([...names].sort().join("  "))] : [L("")];
  },
  cat: (a, _, p, sh) => { if (!a[0]) return [L("usage: cat <file>", "warn")]; const f = fsOf(p)[absPath(sh.cwd, a[0])]; return f === undefined ? [L(`cat: ${a[0]}: No such file or directory`, "crit")] : f.split("\n").map((t) => L(t, /clear text|PermitRootLogin yes|PasswordAuthentication yes|log_card_numbers: true|Failed password|Accepted password|default password/.test(t) ? "crit" : "")); },
  df: () => table([["Filesystem", "Size", "Used", "Use%", "Mounted on"], ["/dev/sda1", "40G", "22G", "55%", "/"], ["tmpfs", "2.0G", "0", "0%", "/dev/shm"]]),
  free: () => table([["", "total", "used", "free"], ["Mem:", "8.0G", "3.1G", "4.9G"]]),
  uname: (_, __, p) => [L(`Linux ${p.hostname} ${p.components.find((x) => /kernel/i.test(x.name))?.version ?? "6.x"} #1 SMP ${p.arch} GNU/Linux`)],
  "uname -a": (_, __, p) => [L(`Linux ${p.hostname} ${p.components.find((x) => /kernel/i.test(x.name))?.version ?? "6.x"} #1 SMP ${p.build} ${p.arch} GNU/Linux`)],
  "cat /etc/os-release": (_, __, p) => [L(`NAME="${p.vendor}"`), L(`VERSION="${p.version}"`), L(`BUILD_DATE=${p.build}`)],
  "ss -tlnp": (_, __, p) => table([["state", "local address", "process"], ...p.services.map((s) => ["LISTEN", `0.0.0.0:${s.port}`, s.name])]),
  ps: (_, __, p) => table([["pid", "user", "command"], ["1", "root", "init"], ["212", p.legacy ? "root" : "svc", p.services[0]?.name ?? "app"], ["377", "root", "sshd"], ["1042", "root", "aegis-agent --forward"]]),
  "ip addr": (_, __, p) => [L("2: eth0: <BROADCAST,MULTICAST,UP> mtu 1500"), L(`    link/ether ${p.mac}`), L(`    inet ${p.ip}/24 scope global eth0`)],
  "journalctl -n 5": (_, __, p) => [L(`${stamp(0)} sshd[377]: Server listening on 0.0.0.0 port 22`, "dim"), ...(p.legacy ? [L(`${stamp(1)} sshd[411]: Failed password for root from 198.51.100.77`, "warn"), L(`${stamp(2)} sshd[411]: Accepted password for root from 198.51.100.77`, "crit")] : [L(`${stamp(1)} sshd[411]: Accepted publickey for ops from 10.10.99.4`, "ok")]), L(`${stamp(3)} aegis-agent: shipped 1 batch`, "ok")],
  "systemctl status": (_, __, p) => [L(`● ${p.services[0]?.name ?? "app"}.service - active (running)`, "ok"), L(`  version ${p.version}, unattended upgrades ${p.autoUpdate ? "on" : "off"}`, p.autoUpdate ? "ok" : "warn")],
};

const sql: Record<string, Cmd> = {
  ...linux,
  "select version();": (_, __, p) => [L(p.components[0] ? `${p.components[0].name} ${p.components[0].version}` : "unknown")],
  "show databases;": () => [L("students"), L("results"), L("fees"), L("information_schema", "dim")],
  "show grants;": (_, __, p) => [L(p.legacy ? "GRANT ALL PRIVILEGES ON *.* TO 'app'@'%'  -- the app owns everything, reachable from any host" : "GRANT SELECT, INSERT, UPDATE ON students.* TO 'app'@'10.10.30.%'", p.legacy ? "crit" : "ok")],
};

const cloud: Record<string, Cmd> = {
  "storage list": (_, __, p) => table([["bucket", "access", "objects"], ["student-records", p.legacy ? "public-read" : "private", "18,402"], ["exam-papers", "private", "2,114"]]).map((l) => (/public-read/.test(l.t) ? { ...l, tone: "crit" as Tone } : l)),
  "iam list": (_, __, p) => table([["identity", "mfa", "last key rotation"], ["root", p.legacy ? "off" : "hardware key", p.legacy ? "412 days" : "-"], ["registrar", "on", "21 days"]]),
};

const gateway: Record<string, Cmd> = {
  "gw status": (_, __, p) => [L(`gateway ${p.version}: accepting card traffic`, "ok"), L(`tls: ${p.components[0]?.version}`, p.legacy ? "crit" : "ok")],
  "gw tail": (_, __, p) => [L(`${stamp(0)} auth ok amount=1200.00 card=${p.legacy ? "4111111111111111" : "tok_9f3a…"}`, p.legacy ? "crit" : "ok"), L(`${stamp(1)} auth ok amount=640.00 card=${p.legacy ? "5500005555555559" : "tok_71c2…"}`, p.legacy ? "crit" : "ok")],
};

const attacker: Record<string, Cmd> = {
  nmap: (a, c) => {
    const t = a[0] ? findNode(c, a[0]) : undefined;
    const reach = c.edges.filter((e) => c.nodes.find((n) => n.id === e.src)?.zone === "internet" || c.nodes.find((n) => n.id === e.src)?.kind === "internet");
    if (!a[0]) return [L("usage: nmap <target>   (try: nmap all)", "warn")];
    const targets = a[0] === "all" ? reach : reach.filter((e) => e.dst === t?.id);
    if (a[0] !== "all" && !t) return [L(`nmap: cannot resolve ${a[0]}`, "crit")];
    if (!targets.length) return [L(`Starting scan of ${t?.label ?? a[0]}`), L("All 1000 scanned ports are filtered. The firewall drops everything from here.", "ok")];
    const out: Line[] = [L("Starting scan from 198.51.100.77", "dim")];
    for (const e of targets) { const n = c.nodes.find((x) => x.id === e.dst); if (!n) continue; const prof = profileOf({ ...c, node: n }); out.push(L(`Host ${n.label} (${prof.ip}) is up`)); out.push(e.port ? L(`  ${e.port}/${e.proto === "any" ? "tcp" : e.proto}  open  ${PORT_NAME[e.port] ?? "unknown"}`, e.port in RISKY ? "crit" : "warn") : L("  all ports  open  (this link has no port filter at all)", "crit")); if (e.port in RISKY) out.push(L(`  ! ${RISKY[e.port]} is an administration or database service. It should never answer the internet.`, "crit")); }
    return out.concat(L(`scan done: ${targets.length} reachable service${targets.length > 1 ? "s" : ""}`, "dim"));
  },
  "whois": () => [L("netname: DOC-NET-1 (TEST-NET-2, reserved for documentation)", "dim")],
  help: () => [],
};

function stamp(i: number) { const d = new Date(Date.now() - (4 - i) * 61_000); return d.toISOString().slice(11, 19); }

const FAMILY: Record<Family, Record<string, Cmd>> = { netos, linux, sql, cloud, gateway, attacker };

export function commandsFor(p: Profile): string[] {
  return [...new Set([...Object.keys(common), ...Object.keys(FAMILY[p.family]), "help", "clear", "history", "exit"])].filter((x) => x !== "help" || true).sort();
}

/** Filters usable after a pipe: grep, head, tail, wc -l, sort. */
function filter(cmd: string, lines: Line[]): Line[] | null {
  const [name, ...a] = cmd.trim().split(/\s+/);
  const n = (def: number) => { const i = a.indexOf("-n"); return i >= 0 ? Math.max(0, parseInt(a[i + 1], 10) || def) : (a[0] && /^-\d+$/.test(a[0]) ? -parseInt(a[0], 10) : def); };
  if (name === "grep") { const flags = a.filter((x) => x.startsWith("-")).join(""); const pat = a.filter((x) => !x.startsWith("-")).join(" ").replace(/^["']|["']$/g, ""); if (!pat) return [L("usage: grep [-i] [-v] <text>", "warn")]; const re = (t: string) => (flags.includes("i") ? t.toLowerCase().includes(pat.toLowerCase()) : t.includes(pat)); return lines.filter((l) => re(l.t) !== flags.includes("v")); }
  if (name === "head") return lines.slice(0, n(10));
  if (name === "tail") return lines.slice(-n(10));
  if (name === "wc") return [L(String(lines.length))];
  if (name === "sort") return [...lines].sort((x, y) => x.t.localeCompare(y.t));
  return null;
}

export function run(input: string, c: Ctx, p: Profile, sh: Shell = { cwd: "/home/ops" }): Result {
  const raw = input.trim();
  if (!raw) return { lines: [] };
  if (raw === "clear") return { lines: [], clear: true };
  const [first, ...pipes] = raw.split("|");
  const head = first.trim();
  if (head === "help" || head === "?") return { lines: [L("commands:", "dim"), ...commandsFor(p).filter((x) => x !== "help").map((x) => L(`  ${x}`)), L("pipes: | grep [-i] [-v] <text>   | head   | tail   | wc -l   | sort", "dim")] };
  if (head === "exit") return { lines: [L("this console stays open while the panel is open. Select another device to leave.", "dim")] };
  const table2 = { ...common, ...FAMILY[p.family] };
  // longest matching command name wins ("show interfaces" before "show"), the rest are arguments
  const names = Object.keys(table2).sort((a, b) => b.length - a.length);
  const hit = names.find((n) => head === n || head.startsWith(n + " "));
  if (!hit) return { lines: [L(`${head.split(" ")[0]}: command not found. Type help.`, "crit")] };
  let lines = table2[hit](head.slice(hit.length).trim().split(/\s+/).filter(Boolean), c, p, sh);
  for (const pipe of pipes) {
    const out = filter(pipe, lines);
    if (!out) return { lines: [L(`${pipe.trim().split(" ")[0]}: cannot be used after a pipe here. Try grep, head, tail, wc or sort.`, "crit")], cwd: sh.cwd };
    lines = out;
  }
  return { lines, cwd: sh.cwd };
}

/** Banner printed when a console opens. */
export function banner(p: Profile, c: Ctx): Line[] {
  if (p.family === "attacker") return [L("Simulated attacker workstation on the internet.", "dim"), L("Try: nmap all   or   nmap <device>", "dim")];
  const out = [L(`${p.vendor} ${p.os} ${p.version}  (${c.node.label})`), L(`Last login: ${stamp(0)} from ${p.legacy ? "198.51.100.77" : "10.10.99.4"}`, p.legacy ? "warn" : "dim")];
  if (p.legacy) out.push(L("WARNING: this device runs an outdated firmware image. Type audit.", "warn"));
  out.push(L("Type help for commands.", "dim"));
  return out;
}
