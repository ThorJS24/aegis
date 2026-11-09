import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it } from "vitest";
import { CommandConsole } from "../components/CommandConsole";
import { Objectives } from "../components/Objectives";
import { ToastProvider } from "../components/ui";
import { clearAll } from "../lib/labStore";
import { execLab, newWorld } from "../lib/labshell";
import { caseById } from "../lib/malwareCase";
import { met, objectivesFor } from "../lib/objectives";

beforeEach(() => { clearAll(); sessionStorage.clear(); });

describe("objectives follow the lab state", () => {
  it("ticks as the world changes and un-ticks when it is undone", () => {
    const w = newWorld("wannacry");
    expect(Object.keys(met("wannacry", w))).toEqual([]);
    execLab(w, "cmd", "sc stop mssecsvc2.0 && sc delete mssecsvc2.0");
    expect(met("wannacry", w)["wc-service"]).toBeTruthy();
    execLab(w, "ps", "Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force");
    execLab(w, "cmd", "netsh advfirewall firewall add rule name=\"Block SMB inbound\" dir=in action=block protocol=TCP localport=445");
    expect(Object.keys(met("wannacry", w)).sort()).toEqual(["wc-445", "wc-service", "wc-smb1"]);
    execLab(w, "ps", "Disable-NetAdapter -Name Ethernet");
    expect(met("wannacry", w)["wc-isolate"]).toBeTruthy();
    execLab(w, "ps", "Enable-NetAdapter -Name Ethernet");
    expect(met("wannacry", w)["wc-isolate"]).toBeUndefined();
  });
  it("needs a second clean scan before it says the machine is clean", () => {
    const w = newWorld("wannacry");
    const first = execLab(w, "ps", "Start-MpScan -ScanType FullScan");
    expect(first.detections?.[0].signature).toBe("Ransom:Win32/WannaCrypt.A");
    expect(met("wannacry", w)["wc-clean"]).toBeUndefined();
    execLab(w, "ps", "Start-MpScan -ScanType FullScan");
    expect(met("wannacry", w)["wc-clean"]).toBeTruthy();
  });
  it("can be completed for every case", () => {
    const steps: Record<string, [("ps" | "cmd" | "bash"), string][]> = {
      emotet: [["cmd", "certutil -hashfile invoice.doc SHA256"], ["ps", "Disable-NetAdapter -Name Ethernet"], ["cmd", "reg delete \"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\" /v a3f9kd2 /f"], ["cmd", "schtasks /delete /tn WinSvcUpdate7 /f"], ["ps", "Start-MpScan"], ["ps", "Start-MpScan"], ["cmd", "reg add \"HKCU\\Software\\Policies\\Microsoft\\Office\\16.0\\Word\\Security\" /v blockcontentexecutionfrominternet /t REG_DWORD /d 1 /f"]],
      mirai: [["bash", "nmap -p 23,2323 --open 192.168.1.0/24"], ["bash", "sudo iptables -I FORWARD -s 192.168.1.50 -j DROP"], ["bash", "sudo iptables -A OUTPUT -p tcp -m multiport --dports 23,2323 -j DROP"], ["bash", "sudo systemctl disable --now telnet.socket"], ["bash", "sudo reboot"], ["bash", "nmap -p 23,2323 --open 192.168.1.0/24"]],
    };
    for (const [id, cmds] of Object.entries(steps)) {
      const w = newWorld(id);
      for (const [sh, c] of cmds) execLab(w, sh, c);
      expect(Object.keys(met(id, w)).length, id).toBe(objectivesFor(id).length);
    }
  });
});

describe("help and manual pages", () => {
  const w = newWorld("wannacry");
  const text = (sh: "ps" | "cmd" | "bash", cmd: string) => execLab(w, sh, cmd).lines.map((l) => l.t).join("\n");
  it("--help shows the summary, options and an example", () => {
    const t = text("bash", "nmap --help");
    expect(t).toMatch(/nmap - scan hosts and ports/);
    expect(t).toMatch(/options:/);
    expect(t).toMatch(/example:/);
  });
  it("man, Get-Help and help <command> show the whole page", () => {
    expect(text("bash", "man clamscan")).toMatch(/DESCRIPTION[\s\S]*EXAMPLES/);
    expect(text("ps", "Get-Help Stop-Service")).toMatch(/SYNOPSIS[\s\S]*Stop-Service -Name/);
    expect(text("cmd", "help taskkill")).toMatch(/taskkill \/F \/IM/);
    expect(text("bash", "man nosuchthing")).toMatch(/No manual entry/);
  });
});

describe("the console", () => {
  const set = caseById("wannacry").commands;
  const view = () => render(<ToastProvider><CommandConsole commands={set} caseId="wannacry" /><Objectives caseId="wannacry" /></ToastProvider>);
  it("keeps its session when the page is left and opened again", async () => {
    const first = view();
    await userEvent.click(screen.getByRole("radio", { name: "Windows · CMD" }));
    await userEvent.type(screen.getByLabelText("Terminal command"), "sc stop mssecsvc2.0{Enter}");
    await waitFor(() => expect(screen.getByRole("log", { name: "Lab terminal" })).toHaveTextContent("WAIT_HINT"));
    first.unmount();
    view();
    await userEvent.click(screen.getByRole("radio", { name: "Windows · CMD" }));
    expect(screen.getByRole("log", { name: "Lab terminal" })).toHaveTextContent("sc stop mssecsvc2.0");
    await userEvent.type(screen.getByLabelText("Terminal command"), "sc query mssecsvc2.0{Enter}");
    await waitFor(() => expect(screen.getByRole("log", { name: "Lab terminal" })).toHaveTextContent("1 STOPPED"));
  });
  it("ticks an objective on the page when a command meets it", async () => {
    view();
    expect(screen.getByText("0 of 9 done")).toBeInTheDocument();
    await userEvent.type(screen.getByLabelText("Terminal command"), "Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force{Enter}");
    await waitFor(() => expect(screen.getByText("1 of 9 done")).toBeInTheDocument());
  });
  it("searches the command history with Ctrl+R", async () => {
    view();
    const box = screen.getByLabelText("Terminal command");
    const log = () => screen.getByRole("log", { name: "Lab terminal" });
    await userEvent.type(box, "Get-Service mssecsvc2.0{Enter}");
    await waitFor(() => expect(log()).toHaveTextContent("Running mssecsvc2.0"));
    await userEvent.type(box, "Get-NetAdapter{Enter}");
    await waitFor(() => expect(log()).toHaveTextContent("1 Gbps"));
    await userEvent.type(box, "{Control>}r{/Control}");
    const search = screen.getByLabelText("Search the command history");
    await userEvent.type(search, "mssec");
    expect(screen.getByText(/-> Get-Service mssecsvc2.0/)).toBeInTheDocument();
    await userEvent.type(search, "{Enter}");
    expect(screen.getByLabelText("Terminal command")).toHaveValue("Get-Service mssecsvc2.0");
  });
  it("cancels a history search with Ctrl+C or Escape and keeps what was typed", async () => {
    view();
    const box = screen.getByLabelText("Terminal command");
    await userEvent.type(box, "Get-Ser");
    await userEvent.type(box, "{Control>}r{/Control}");
    await userEvent.type(screen.getByLabelText("Search the command history"), "{Control>}c{/Control}");
    expect(screen.getByLabelText("Terminal command")).toHaveValue("Get-Ser");
  });
  it("has an Enter key on the on-screen keys, so a command runs with the phone's keyboard closed", async () => {
    view();
    await userEvent.click(screen.getByRole("button", { name: "Show the on-screen keys" }));
    await userEvent.type(screen.getByLabelText("Terminal command"), "Get-Service mssecsvc2.0");
    await userEvent.click(screen.getByRole("button", { name: "Enter, run the command" }));
    await waitFor(() => expect(screen.getByRole("log", { name: "Lab terminal" })).toHaveTextContent("Running mssecsvc2.0"));
  });
  it("lets you choose the terminal's colours apart from the site theme, and remembers it", async () => {
    localStorage.removeItem("aegis-term-scheme");
    const first = view();
    const root = () => screen.getByRole("log", { name: "Lab terminal" }).parentElement as HTMLElement;
    expect(root().className).not.toMatch(/term-scheme/);
    await userEvent.click(screen.getByRole("button", { name: /Terminal colours: matches the site/ }));
    expect(root().className).toMatch(/term-scheme-light/);
    await userEvent.click(screen.getByRole("button", { name: /Terminal colours: always light/ }));
    expect(root().className).toMatch(/term-scheme-dark/);
    expect(localStorage.getItem("aegis-term-scheme")).toBe("dark");
    first.unmount();
    view();
    expect(root().className).toMatch(/term-scheme-dark/);
    await userEvent.click(screen.getByRole("button", { name: /Terminal colours: always dark/ }));
    expect(root().className).not.toMatch(/term-scheme/);
    expect(localStorage.getItem("aegis-term-scheme")).toBe("auto");
  });
  it("offers on-screen keys that work without the keyboard", async () => {
    view();
    await userEvent.click(screen.getByRole("button", { name: "Show the on-screen keys" }));
    const box = screen.getByLabelText("Terminal command");
    await userEvent.click(screen.getByRole("button", { name: "Type |" }));
    expect(box).toHaveValue("|");
    await userEvent.clear(box);
    await userEvent.type(box, "Get-Se");
    await userEvent.click(screen.getByRole("button", { name: "Tab, complete the command" }));
    expect(box).toHaveValue("Get-Service ");
  });
});
