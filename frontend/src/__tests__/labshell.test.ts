import { describe, expect, it } from "vitest";
import { completeLab, execLab, newWorld, promptFor } from "../lib/labshell";
import { CASES, MACHINES } from "../lib/malwareCase";

const text = (r: { lines: { t: string }[] }) => r.lines.map((l) => l.t).join("\n");
const RUN = "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run";

describe("lab shell", () => {
  it("understands every command listed in every case, on its own machine", () => {
    for (const c of CASES) for (const cmd of c.commands) {
      const r = execLab(newWorld(c.id), cmd.sh, cmd.cmd);
      expect(r.unknown, `${c.id} [${cmd.sh}] ${cmd.cmd}`).toBeFalsy();
    }
  });
  it("reports an unknown command the way each shell does", () => {
    const w = newWorld("wannacry");
    expect(text(execLab(w, "bash", "frobnicate"))).toContain("frobnicate: command not found");
    expect(text(execLab(w, "cmd", "frobnicate"))).toContain("is not recognized as an internal or external command");
    expect(text(execLab(w, "ps", "frobnicate"))).toContain("is not recognized as the name of a cmdlet");
  });
  it("shares one Windows machine between PowerShell and CMD", () => {
    const w = newWorld("wannacry");
    execLab(w, "cmd", "sc stop mssecsvc2.0");
    expect(text(execLab(w, "ps", "Get-Service mssecsvc2.0"))).toContain("Stopped");
    execLab(w, "ps", "Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force");
    expect(text(execLab(w, "ps", "Get-SmbServerConfiguration"))).toContain("EnableSMB1Protocol              : False");
  });
  it("removes the worm: service deleted, process killed, and the next query shows it gone", () => {
    const w = newWorld("wannacry");
    expect(text(execLab(w, "cmd", "sc stop mssecsvc2.0 && sc delete mssecsvc2.0"))).toContain("DeleteService SUCCESS");
    expect(text(execLab(w, "cmd", "sc query mssecsvc2.0"))).toContain("does not exist");
    expect(text(execLab(w, "cmd", "netstat -ano | findstr 4312"))).toContain("4312");
    expect(text(execLab(w, "cmd", "taskkill /F /IM tasksche.exe"))).toContain("SUCCESS");
    expect(text(execLab(w, "cmd", "netstat -ano | findstr 4312"))).not.toContain("4312");
  });
  it("counts the encrypted files only in the WannaCry case", () => {
    expect(text(execLab(newWorld("wannacry"), "ps", "Get-ChildItem D:\\ -Recurse -Filter *.WNCRY | Measure-Object"))).toContain("Count    : 700");
    expect(text(execLab(newWorld("wannacry"), "cmd", 'dir D:\\*.WNCRY /s /b | find /c /v ""'))).toContain("700");
    expect(text(execLab(newWorld("emotet"), "ps", "Get-ChildItem D:\\ -Recurse -Filter *.WNCRY | Measure-Object"))).toContain("Count    : 0");
  });
  it("Mirai: the flood stops after the firewall rule and telnet stays open until disabled", () => {
    const w = newWorld("mirai");
    expect(text(execLab(w, "bash", "ss -tunap"))).toContain("SYN-SENT");
    execLab(w, "bash", "sudo iptables -A OUTPUT -p tcp -m multiport --dports 23,2323 -j DROP");
    expect(text(execLab(w, "bash", "ss -tunap"))).not.toContain("SYN-SENT");
    expect(text(execLab(w, "bash", "nmap -p 23,2323 --open 192.168.1.0/24"))).toContain("23/tcp");
    execLab(w, "bash", "sudo systemctl disable --now telnet.socket");
    expect(text(execLab(w, "bash", "nmap -p 23,2323 --open 192.168.1.0/24"))).toContain("closed or filtered");
  });
  it("Emotet: a Run key and a task are listed, then gone after they are deleted", () => {
    const w = newWorld("emotet");
    expect(text(execLab(w, "cmd", `reg query ${RUN}`))).toContain("a3f9kd2");
    execLab(w, "cmd", `reg delete "${RUN}" /v a3f9kd2 /f`);
    expect(text(execLab(w, "cmd", `reg query ${RUN}`))).not.toContain("a3f9kd2");
    execLab(w, "cmd", 'schtasks /delete /tn "WinSvcUpdate7" /f');
    expect(text(execLab(w, "cmd", "schtasks /query"))).not.toContain("WinSvcUpdate7");
  });
  it("hashes the WannaCry sample to the public SHA-256", () => {
    expect(text(execLab(newWorld("wannacry"), "bash", "sha256sum sample.exe"))).toContain("24d004a104d4d54034dbcffc2a4b19a11f39008a575aa614ea04703480b1022c");
  });
  it("supports pipes, --help, cd, prompts and Tab completion", () => {
    const w = newWorld("other");
    expect(text(execLab(w, "bash", "ls | wc -l"))).toMatch(/^\d+$/);
    expect(text(execLab(w, "bash", "nmap --help"))).toContain("usage: nmap");
    execLab(w, "bash", "cd Downloads");
    expect(promptFor(w, "bash")).toBe("analyst@ubuntu-lab:/home/analyst/Downloads$");
    expect(completeLab(w, "bash", "sha256")).toContain("sha256sum");
    expect(completeLab(newWorld("other"), "ps", "Get-Ser")).toContain("Get-Service");
  });
  it("has a prompt for each machine", () => {
    const w = newWorld("other");
    for (const m of MACHINES) expect(promptFor(w, m.sh).length).toBeGreaterThan(2);
  });
});
