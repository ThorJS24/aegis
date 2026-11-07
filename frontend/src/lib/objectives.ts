/**
 * What "done" means for each case. The lab already keeps state, so each objective is a plain test on that state: stop the service and the
 * tick appears, switch the adapter back on and it goes. Order is not enforced (a real response is not a script), but the hint says why.
 */
import type { World } from "./labshell";

export type ObjectivePhase = "Detect" | "Contain" | "Eradicate" | "Harden" | "Recover";
export interface Objective { id: string; label: string; hint: string; phase: ObjectivePhase; done: (w: World) => boolean }

const blocks445 = (w: World) => w.win.fw.some((r) => r.dir === "In" && r.port.split(",").includes("445")) || w.lin.ufwRules.some((r) => r.startsWith("445"));
const blocksTelnetOut = (w: World) => w.win.fw.some((r) => r.dir === "Out" && /\b23\b|2323/.test(r.port)) || w.lin.ipt.some((r) => /OUTPUT/.test(r) && /23/.test(r)) || w.lin.ufwRules.some((r) => /^(23|2323)\//.test(r));
const isolated = (w: World) => !w.win.adapter || !w.lin.link;
const cleanScan = (w: World) => w.flags.scanClean === true && w.win.threats.length === 0;

const WANNACRY: Objective[] = [
  { id: "wc-hash", phase: "Detect", label: "Hash the sample instead of running it", hint: "certutil -hashfile, Get-FileHash or sha256sum on sample.exe", done: (w) => !!w.flags.hashed },
  { id: "wc-isolate", phase: "Contain", label: "Cut the infected host off the network", hint: "Disable-NetAdapter, netsh interface set interface or ip link set; keep it powered on", done: isolated },
  { id: "wc-445", phase: "Contain", label: "Block TCP 445 so the worm cannot reach the rest", hint: "New-NetFirewallRule, netsh advfirewall or ufw deny 445/tcp", done: blocks445 },
  { id: "wc-service", phase: "Eradicate", label: "Stop and delete the worm service (mssecsvc2.0)", hint: "sc stop then sc delete; check with sc query", done: (w) => !w.win.svcs.some((s) => s.name === "mssecsvc2.0") },
  { id: "wc-proc", phase: "Eradicate", label: "End the dropped process (tasksche)", hint: "taskkill /F /IM tasksche.exe or Stop-Process", done: (w) => !w.win.procs.some((p) => p.name === "tasksche") },
  { id: "wc-smb1", phase: "Harden", label: "Turn SMBv1 off", hint: "Set-SmbServerConfiguration -EnableSMB1Protocol $false", done: (w) => !w.win.smb1 },
  { id: "wc-patch", phase: "Harden", label: "Install the MS17-010 update", hint: "Install-WindowsUpdate -KBArticleID KB4012215", done: (w) => w.win.hotfix.some((h) => ["KB4012212", "KB4012213", "KB4012215"].includes(h)) },
  { id: "wc-clean", phase: "Recover", label: "Scan again and confirm it is clean", hint: "Start-MpScan twice: the first removes the threat, the second must find none", done: cleanScan },
  { id: "wc-backup", phase: "Recover", label: "Verify the offline backup before restoring", hint: "sha256sum -c backup-manifest.sha256 or certutil -hashfile backup.zip", done: (w) => !!w.flags.backupChecked },
];

const EMOTET: Objective[] = [
  { id: "em-hash", phase: "Detect", label: "Hash the document instead of opening it", hint: "certutil -hashfile invoice.doc SHA256 or sha256sum", done: (w) => !!w.flags.hashedInvoice },
  { id: "em-isolate", phase: "Contain", label: "Take the machine off the network", hint: "Disable-NetAdapter or netsh interface set interface", done: isolated },
  { id: "em-run", phase: "Eradicate", label: "Remove the autostart (Run) entry", hint: "find it with reg query ...\\Run, then reg delete /v <name> /f", done: (w) => !("a3f9kd2" in w.win.run) },
  { id: "em-task", phase: "Eradicate", label: "Remove the scheduled task", hint: "schtasks /query, then schtasks /delete /tn WinSvcUpdate7 /f", done: (w) => !w.win.tasks.some((t) => /WinSvcUpdate7/i.test(t.name)) },
  { id: "em-proc", phase: "Eradicate", label: "End the running loader (ghtr)", hint: "taskkill or a Defender scan", done: (w) => !w.win.procs.some((p) => p.name === "ghtr") },
  { id: "em-macro", phase: "Harden", label: "Block macros from the internet or turn on the ASR rule", hint: "reg add ...blockcontentexecutionfrominternet or Set-MpPreference", done: (w) => w.win.macroBlock || w.win.asr },
  { id: "em-clean", phase: "Recover", label: "Scan again and confirm it is clean", hint: "Start-MpScan until it finds nothing", done: cleanScan },
];

const MIRAI: Objective[] = [
  { id: "mi-find", phase: "Detect", label: "Find the devices answering on Telnet", hint: "nmap -p 23,2323 --open 192.168.1.0/24", done: (w) => !!w.flags.sawTelnet || !!w.flags.nmapClean },
  { id: "mi-isolate", phase: "Contain", label: "Isolate the infected device", hint: "iptables -I FORWARD -s <ip> -j DROP, or ip link set eth0 down", done: (w) => !w.lin.link || w.lin.ipt.some((r) => /FORWARD/.test(r) && /DROP/.test(r)) },
  { id: "mi-out", phase: "Contain", label: "Stop Telnet scans leaving this network", hint: "iptables -A OUTPUT ... --dports 23,2323 -j DROP, or a firewall rule", done: blocksTelnetOut },
  { id: "mi-telnet", phase: "Harden", label: "Turn Telnet off on the device", hint: "systemctl disable --now telnet.socket", done: (w) => !w.lin.telnet },
  { id: "mi-reboot", phase: "Eradicate", label: "Reboot to clear the bot from memory", hint: "reboot clears memory, but it returns while Telnet is open", done: (w) => !w.lin.bot },
  { id: "mi-rescan", phase: "Recover", label: "Re-scan and confirm nothing answers on 23 or 2323", hint: "nmap again after the fixes", done: (w) => !!w.flags.nmapClean && !w.lin.telnet },
];

const OTHER: Objective[] = [
  { id: "ot-hash", phase: "Detect", label: "Hash the suspect file without running it", hint: "certutil -hashfile, Get-FileHash or sha256sum on suspect-file", done: (w) => !!w.flags.hashed },
  { id: "ot-isolate", phase: "Contain", label: "Isolate the host", hint: "Disable-NetAdapter, netsh or ip link set", done: isolated },
  { id: "ot-proc", phase: "Eradicate", label: "End the suspicious process (svch0st)", hint: "tasklist or Get-Process shows it; taskkill /F /PID <pid>", done: (w) => !w.win.procs.some((p) => p.name === "svch0st") },
  { id: "ot-patch", phase: "Harden", label: "Check the patch level", hint: "Get-HotFix, systeminfo or apt list --upgradable", done: (w) => !!w.flags.patchChecked },
  { id: "ot-clean", phase: "Recover", label: "Scan again and confirm it is clean", hint: "Start-MpScan until it finds nothing", done: cleanScan },
];

const SETS: Record<string, Objective[]> = { wannacry: WANNACRY, emotet: EMOTET, mirai: MIRAI, other: OTHER };
export const objectivesFor = (caseId: string): Objective[] => SETS[caseId] ?? OTHER;

/** Which objectives are met in this world, as { id: label } (what the server stores). */
export function met(caseId: string, w: World): Record<string, string> {
  const out: Record<string, string> = {};
  for (const o of objectivesFor(caseId)) if (o.done(w)) out[o.id] = o.label;
  return out;
}
