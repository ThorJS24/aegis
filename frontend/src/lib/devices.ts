/**
 * Device profiles for the network map: a simulated firmware image, listening services and a console for every node.
 *
 * Everything here is derived from the node's id, kind, zone and its connections, so each device is unique and the profile
 * changes when the topology changes (move the camera into the IoT VLAN and its exposure disappears). It is a teaching model,
 * not a scan: vendors are fictional, and each CVE is attached only where that version range really is affected.
 */
import type { NetEdge, NetFinding, NetNode } from "./types";

export type Family = "netos" | "linux" | "sql" | "cloud" | "attacker" | "gateway" | "windows";
export type Tone = "ok" | "warn" | "crit" | "dim" | "";
/** One line of console output. `delay` is how long after the previous line it appears, so slow commands (ping, scans) stream the way they do for real. */
export interface Line { t: string; tone?: Tone; delay?: number }
export interface Comp { name: string; version: string; note: string; cve?: string; state: "ok" | "old" | "vuln" }
export interface Svc { port: number; proto: string; name: string; exposed: boolean; risky: boolean; from: string[] }
export interface Profile {
  vendor: string; model: string; os: string; version: string; build: string; bootloader: string; arch: string; hostname: string;
  serial: string; mac: string; ip: string; uptime: string; family: Family; legacy: boolean; signedImage: boolean; secureBoot: boolean; autoUpdate: boolean;
  components: Comp[]; services: Svc[]; flags: string[]; prompt: string;
}
export interface Ctx { node: NetNode; nodes: NetNode[]; edges: NetEdge[]; findings: NetFinding[]; kinds: Record<string, string>; zones: Record<string, string> }

export const RISKY: Record<number, string> = { 22: "SSH", 23: "Telnet", 135: "RPC", 139: "NetBIOS", 445: "SMB", 1433: "SQL Server", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5900: "VNC" };
export const PORT_NAME: Record<number, string> = { 25: "SMTP", 53: "DNS", 80: "HTTP", 443: "HTTPS", 554: "RTSP", 1194: "OpenVPN", 8080: "HTTP-alt", ...RISKY };
const SUBNET: Record<string, string> = { internet: "198.51.100", dmz: "10.10.20", corp: "10.10.10", servers: "10.10.30", iot: "10.10.40", guest: "10.10.50", cloud: "203.0.113", mgmt: "10.10.99" };

export function hash(s: string): number { let h = 2166136261; for (let i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 16777619); } return h >>> 0; }
export const hex = (n: number, w: number) => n.toString(16).padStart(w, "0").slice(-w);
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
  endpoint: { vendor: "Windows", model: ["Lab desktop", "Staff laptop"], os: "Windows", family: "windows", arch: "x86_64", boot: "UEFI 2.7", prefix: "PC",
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
    flags: fw.flags, prompt: spec.family === "windows" ? "C:>" : spec.family === "netos" ? `${host}#` : spec.family === "attacker" ? "attacker@internet:~$" : spec.family === "sql" ? "mysql>" : spec.family === "cloud" ? "cloud>" : spec.family === "gateway" ? `${host}>` : `ops@${host}:~$`,
  };
}
