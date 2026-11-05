import { describe, expect, it } from "vitest";
import { cpeOf, kindOf, profileOf, type Ctx } from "../lib/devices";
import { fsOf, newShell, run } from "../lib/shell";
import { LESSONS } from "../lib/lessons";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { PARTS, partSeconds } from "../lib/presenter";
import { TOURS } from "../lib/tours";
import type { NetEdge, NetFinding, NetNode } from "../lib/types";

describe("lessons", () => {
  it("have unique ids and a defended version of every attack", () => {
    expect(new Set(LESSONS.map((l) => l.id)).size).toBe(LESSONS.length);
    for (const l of LESSONS) { expect(l.phases.length).toBeGreaterThanOrEqual(3); expect(l.defended.phases.length).toBeGreaterThanOrEqual(3); expect(l.controls.length).toBeGreaterThan(0); }
  });
  it("only mention nodes that exist, in flows and in states", () => {
    for (const l of LESSONS) {
      const ids = new Set(l.nodes.map((n) => n.id));
      expect(ids.size, `${l.id} node ids`).toBe(l.nodes.length);
      for (const p of [...l.phases, ...l.defended.phases]) {
        for (const f of p.flows) { expect(ids.has(f.from), `${l.id}/${p.title}: ${f.from}`).toBe(true); expect(ids.has(f.to), `${l.id}/${p.title}: ${f.to}`).toBe(true); }
        for (const k of Object.keys(p.states ?? {})) expect(ids.has(k), `${l.id}/${p.title}: state ${k}`).toBe(true);
        expect(p.text.length).toBeGreaterThan(20);
      }
    }
  });
  it("keep every node inside the drawing and clear of the others", () => {
    for (const l of LESSONS) {
      for (const n of l.nodes) { expect(n.x).toBeGreaterThan(40); expect(n.x).toBeLessThan(560); expect(n.y).toBeGreaterThan(40); expect(n.y).toBeLessThan(260 + 10); }
      for (const a of l.nodes) for (const b of l.nodes) if (a.id < b.id) expect(Math.abs(a.x - b.x) < 90 && Math.abs(a.y - b.y) < 80, `${l.id}: ${a.id} overlaps ${b.id}`).toBe(false);
    }
  });
  it("never claim a built-in rule that Aegis does not have for lessons without a simulator", () => {
    for (const l of LESSONS.filter((x) => !x.scenario)) for (const p of [...l.phases, ...l.defended.phases]) if (p.aegis) expect(p.aegis.rule + p.aegis.text, l.id).toMatch(/custom|register|Unusually large cloud download|not a live alert/i);
  });
});

const nodes: NetNode[] = [{ id: "net", label: "Internet", kind: "internet", zone: "internet", x: 0, y: 0 }, { id: "fw", label: "Firewall", kind: "firewall", zone: "corp", x: 0, y: 0 }, { id: "cam", label: "Cameras", kind: "iot", zone: "corp", x: 0, y: 0 }, { id: "web", label: "Web", kind: "web", zone: "corp", x: 0, y: 0 }, { id: "db", label: "Student database", kind: "database", zone: "servers", x: 0, y: 0 }, { id: "pc", label: "Staff PCs", kind: "endpoint", zone: "corp", x: 0, y: 0 }];
const edges: NetEdge[] = [{ id: "e1", src: "net", dst: "fw", proto: "any", port: 0 }, { id: "e2", src: "net", dst: "web", proto: "tcp", port: 3389 }, { id: "e3", src: "fw", dst: "cam", proto: "any", port: 0 }, { id: "e8", src: "fw", dst: "db", proto: "tcp", port: 3306 }, { id: "e9", src: "fw", dst: "pc", proto: "any", port: 0 }];
const findings: NetFinding[] = [{ severity: "high", title: "IoT shares a zone", why: "", fix: "", controls: [], nodes: ["cam", "web", "db", "pc"], risks: [] }];
const ctx = (id: string): Ctx => ({ node: nodes.find((n) => n.id === id)!, nodes, edges, findings, kinds: {}, zones: {} });

describe("device profiles", () => {
  it("are stable for the same device and differ between devices", () => {
    const a = profileOf(ctx("cam")), b = profileOf(ctx("cam")), c = profileOf(ctx("web"));
    expect(a.serial).toBe(b.serial);
    expect(a.serial).not.toBe(c.serial);
    expect(a.mac).toMatch(/^[0-9a-f]{2}(:[0-9a-f]{2}){5}$/);
  });
  it("turn current when the device is patched, and the weak image is the one that was flagged", () => {
    expect(profileOf(ctx("cam")).legacy).toBe(true);
    expect(profileOf(ctx("cam"), true).legacy).toBe(false);
    expect(profileOf(ctx("fw")).legacy).toBe(false);
    expect(profileOf(ctx("cam")).components.some((c) => c.state === "vuln")).toBe(true);
    expect(profileOf(ctx("cam"), true).components.every((c) => c.state === "ok")).toBe(true);
  });
  it("list a service exposed to the internet from the links on the map", () => {
    const s = profileOf(ctx("web")).services.find((x) => x.port === 3389);
    expect(s?.exposed).toBe(true);
    expect(s?.risky).toBe(true);
  });
  it("map firmware components to NVD products only where there is one", () => {
    expect(cpeOf({ name: "OpenSSL", version: "1.0.1f", note: "", state: "vuln" })).toEqual(["openssl", "openssl", "1.0.1f"]);
    expect(cpeOf({ name: "sudo", version: "1.8.21p2", note: "", state: "vuln" })).toEqual(["sudo_project", "sudo", "1.8.21"]);
    expect(cpeOf({ name: "Default credentials", version: "admin / admin", note: "", state: "vuln" })).toBeNull();
    expect(cpeOf({ name: "SMBv1", version: "enabled", note: "", state: "vuln" })).toBeNull();
  });
  it("know every kind the map can hold", () => { for (const k of ["internet", "firewall", "router", "server", "database", "web", "mail", "wifi", "iot", "endpoint", "cloud", "ids", "vpn", "payment"]) expect(kindOf(k).vendor).toBeTruthy(); });
});

describe("device console", () => {
  const web = (id = "web") => ({ c: ctx(id), p: profileOf(ctx(id)) });
  const text = (r: { lines: { t: string }[] }) => r.lines.map((l) => l.t).join("\n");
  it("answers help and rejects unknown commands", () => {
    const { c, p } = web();
    expect(text(run("help", c, p))).toContain("audit");
    expect(text(run("frobnicate", c, p))).toContain("command not found");
  });
  it("walks a virtual filesystem and remembers where it is", () => {
    const { c, p } = web();
    const sh = { cwd: "/home/ops" };
    expect(text(run("pwd", c, p, sh))).toBe("/home/ops");
    run("cd /etc", c, p, sh);
    expect(sh.cwd).toBe("/etc");
    expect(text(run("ls", c, p, sh))).toContain("passwd");
    expect(text(run("cat os-release", c, p, sh))).toContain("VERSION");
    expect(text(run("cd /nowhere", c, p, sh))).toContain("No such file");
    expect(sh.cwd).toBe("/etc");
  });
  it("shows weak settings on a flagged device and sound ones once patched", () => {
    const bad = web().p, good = profileOf(ctx("web"), true);
    expect(fsOf(bad)["/etc/ssh/sshd_config"]).toContain("PermitRootLogin yes");
    expect(fsOf(good)["/etc/ssh/sshd_config"]).toContain("PermitRootLogin no");
    expect(fsOf(bad)["/opt/app/config.yml"]).toContain("clear text");
    expect(fsOf(good)["/opt/app/config.yml"]).toContain("vault://");
  });
  it("supports pipes through grep, head, tail, wc and sort", () => {
    const { c, p } = web();
    expect(text(run("cat /var/log/auth.log | grep Failed", c, p))).toContain("Failed password");
    expect(text(run("cat /var/log/auth.log | grep Failed | wc -l", c, p))).toBe("3");
    expect(text(run("cat /var/log/auth.log | grep -v Failed | head -n 1", c, p)).split("\n")).toHaveLength(1);
    expect(text(run("ss -tlnp | grep 443", c, p))).toContain("0.0.0.0:443");
    expect(text(run("cat /etc/passwd | frob", c, p))).toContain("cannot be used after a pipe");
  });
  it("lets the attacker scan what the internet can reach", () => {
    const { c, p } = web("net");
    const out = text(run("nmap all", c, p));
    expect(out).toContain("3389");
    expect(out).toContain("no port filter");
  });
});

describe("realistic console output", () => {
  const c = ctx("web"), p = profileOf(c), good = profileOf(c, true);
  const text = (r: { lines: { t: string }[] }) => r.lines.map((l) => l.t).join("\n");
  it("prints ls -la with permissions, owners and a total line", () => {
    const out = text(run("ls -la /etc", c, p, { cwd: "/" }));
    expect(out).toMatch(/^total \d+/);
    expect(out).toMatch(/-rw-r----- 1 root shadow\s+\d+ .* shadow/);
    expect(out).toMatch(/drwxr-xr-x/);
  });
  it("keeps /etc/shadow from a normal user and opens it to root on a weak device", () => {
    expect(text(run("cat /etc/shadow", c, good, newShell(good)))).toContain("Permission denied");
    expect(text(run("cat /etc/shadow", c, p, newShell(p)))).toContain("$1$");
  });
  it("streams ping with a header, timed replies and a summary, and keeps going until Ctrl+C without -c", () => {
    const sh = newShell(p);
    const r = run("ping -c 3 net", c, p, sh);
    expect(r.lines[0].t).toMatch(/^PING .* 56\(84\) bytes of data\./);
    expect(r.lines.filter((l) => l.t.startsWith("64 bytes from"))).toHaveLength(3);
    expect(r.lines.some((l) => l.delay && l.delay >= 700)).toBe(true);
    expect(text(r)).toMatch(/3 packets transmitted, 3 received, 0% packet loss/);
    expect(text(r)).toMatch(/rtt min\/avg\/max\/mdev = /);
    const open = run("ping net", c, p, sh);
    expect(open.interrupt).toBeTypeOf("function");
    expect(open.interrupt!(3).map((l) => l.t).join("\n")).toMatch(/2 packets transmitted, 2 received/);
  });
  it("traces the route along the links of the map", () => {
    const out = text(run("traceroute fw", c, p, newShell(p)));
    expect(out).toMatch(/^traceroute to /);
    expect(out).toMatch(/ 1 {2}/);
  });
  it("walks IOS-style modes and abbreviations", () => {
    const f = ctx("fw"), fp = profileOf(f), sh = newShell(fp);
    expect(text(run("show running-config", f, fp, sh))).toContain("% Invalid input detected");
    run("enable", f, fp, sh);
    expect(sh.mode).toBe("priv");
    expect(text(run("sh ip int br", f, fp, sh))).toMatch(/Interface\s+IP-Address\s+OK\?\s+Method\s+Status\s+Protocol/);
    run("conf t", f, fp, sh);
    expect(sh.mode).toBe("config");
    run("hostname edge-1", f, fp, sh);
    run("end", f, fp, sh);
    expect(text(run("sh run | include hostname", f, fp, sh))).toBe("hostname edge-1");
  });
  it("answers like a MySQL client, and shows weak settings only on the legacy device", () => {
    const d = ctx("db"), weak = profileOf(d), strong = profileOf(d, true);
    const sw = newShell(weak);
    expect(text(run("mysql -u root", d, weak, sw))).toContain("Welcome to the MySQL monitor");
    expect(sw.mode).toBe("mysql");
    expect(text(run("show databases;", d, weak, sw))).toMatch(/\| Database\s+\|/);
    run("use students;", d, weak, sw);
    run("select username,", d, weak, sw);
    expect(sw.sql).toBeTruthy();
    expect(text(run("password from accounts limit 2;", d, weak, sw))).toMatch(/2 rows in set \(0\.00 sec\)/);
    expect(text(run("show grants;", d, weak, sw))).toContain("ALL PRIVILEGES ON *.*");
    run("exit", d, weak, sw);
    expect(sw.mode).toBeUndefined();
    expect(text(run("mysql -u root", d, strong, newShell(strong)))).toContain("Access denied");
  });
  it("speaks Windows on an endpoint", () => {
    const w = ctx("pc"), wp = profileOf(w), sh = newShell(wp);
    expect(text(run("ipconfig", w, wp, sh))).toContain("IPv4 Address");
    expect(text(run("cd Documents", w, wp, sh))).toBe("");
    expect(sh.cwd).toBe(["C:", "Users", "staff", "Documents"].join(String.fromCharCode(92)));
    expect(text(run("type notes.txt", w, wp, sh))).toContain("Fees reconciliation");
  });
});

describe("everyday commands", () => {
  const c = ctx("web"), p = profileOf(c), good = profileOf(c, true);
  const text = (r: { lines: { t: string }[] }) => r.lines.map((l) => l.t).join("\n");
  it("creates, reads, copies and removes files in the session, and keeps outsiders out of /etc", () => {
    const sh = newShell(good);
    run("echo hello > note.txt", c, good, sh);
    expect(text(run("cat note.txt", c, good, sh))).toBe("hello");
    run("echo more >> note.txt", c, good, sh);
    expect(text(run("cat note.txt | wc -l", c, good, sh))).toBe("2");
    run("mkdir work", c, good, sh);
    run("cp note.txt work/", c, good, sh);
    expect(text(run("ls work", c, good, sh))).toBe("note.txt");
    expect(text(run("rm note.txt", c, good, sh))).toBe("");
    expect(text(run("cat note.txt", c, good, sh))).toContain("No such file");
    expect(text(run("touch /etc/evil", c, good, sh))).toContain("Permission denied");
    expect(text(run("echo x > /etc/evil", c, good, sh))).toContain("Permission denied");
  });
  it("expands exported variables and offers the real package hint for tools that are not installed", () => {
    const sh = newShell(good);
    run("export WHO=aegis", c, good, sh);
    expect(text(run("echo $WHO", c, good, sh))).toBe("aegis");
    expect(text(run("tree", c, good, sh))).toContain("sudo apt install tree");
  });
  it("resolves names from the map, tests ports along real links and reads the firewall", () => {
    const sh = newShell(good);
    expect(text(run("dig fw", c, good, sh))).toMatch(/ANSWER SECTION[\s\S]*IN\tA\t10\./);
    expect(text(run("dig nowhere.example", c, good, sh))).toContain("NXDOMAIN");
    expect(text(run("host fw", c, good, sh))).toContain("has address");
    expect(text(run("nc -zv web 443", c, good, sh))).toMatch(/failed|succeeded/);
    expect(text(run("iptables -L", c, good, sh))).toContain("you must be root");
    expect(text(run("iptables -L", c, p, newShell(p)))).toContain("Chain INPUT (policy ACCEPT)");
  });
  it("runs awk, cut and sed on files and after a pipe", () => {
    const sh = newShell(good);
    expect(text(run("cut -d: -f1 /etc/passwd | head -n 1", c, good, sh))).toBe("root");
    expect(text(run("awk -F: '{print $1}' /etc/passwd | head -n 2", c, good, sh))).toBe("root\ndaemon");
    expect(text(run("sed -n 1p /etc/hostname", c, good, sh))).toContain("-");
    expect(text(run("cat /etc/hosts | awk '{print $2}' | head -n 1", c, good, sh))).toBe("localhost");
  });
  it("walks into interface configuration on a router and out again", () => {
    const f = ctx("fw"), fp = profileOf(f), sh = newShell(fp);
    run("enable", f, fp, sh); run("conf t", f, fp, sh);
    run("interface gi0/0", f, fp, sh);
    expect(sh.mode).toBe("cfgif");
    run("description uplink", f, fp, sh);
    run("exit", f, fp, sh);
    expect(sh.mode).toBe("config");
    expect(text(run("sh vlan brief", f, fp, sh))).toContain("% Invalid input");
    run("end", f, fp, sh);
    expect(text(run("show vlan brief", f, fp, sh))).toMatch(/VLAN\s+Name\s+Status/);
    expect(text(run("show cdp neighbors", f, fp, sh))).toContain("not enabled");
  });
  it("lets a Windows session make, copy and remove things, and answers its net and sc commands", () => {
    const w = ctx("pc"), wp = profileOf(w), sh = newShell(wp);
    run("mkdir tmp", w, wp, sh);
    run("cd tmp", w, wp, sh);
    run("copy ..\\Documents\\notes.txt here.txt", w, wp, sh);
    expect(text(run("type here.txt", w, wp, sh))).toContain("Fees reconciliation");
    run("del here.txt", w, wp, sh);
    expect(text(run("type here.txt", w, wp, sh))).toContain("cannot find the file");
    expect(text(run("net accounts", w, wp, sh))).toContain("Minimum password length");
    expect(text(run("sc query", w, wp, sh))).toContain("SERVICE_NAME");
    expect(text(run("nslookup fw", w, wp, sh))).toContain("Address:");
  });
  it("shows a weak database server dumping everything and a patched one refusing", () => {
    const d = ctx("db"), weak = profileOf(d), strong = profileOf(d, true);
    expect(text(run("mysqldump students", d, weak, newShell(weak)))).toMatch(/CREATE TABLE `students`[\s\S]*INSERT INTO `accounts`/);
    expect(text(run("mysqldump students", d, strong, newShell(strong)))).toContain("Access denied");
    expect(text(run("cat /etc/mysql/my.cnf", d, weak, newShell(weak)))).toContain("bind-address = 0.0.0.0");
  });
});

describe("tours and presenter", () => {
  it("have steps that name a target or a page, and unique ids", () => {
    expect(new Set(TOURS.map((t) => t.id)).size).toBe(TOURS.length);
    for (const t of TOURS) for (const s of t.steps) { expect(s.title.length).toBeGreaterThan(3); expect(s.body.length).toBeGreaterThan(20); if (s.interactive) expect(s.expect, `${t.id}/${s.title} needs an expect()`).toBeTypeOf("function"); }
  });
  it("give every sidebar step a phone fallback", () => {
    for (const t of TOURS) for (const s of t.steps) if (s.target?.startsWith("aside")) expect(s.mobileTarget, `${t.id}/${s.title}`).toBeTruthy();
  });
  it("give every presenter part talking points, steps and a computed duration", () => {
    expect(new Set(PARTS.map((p) => p.id)).size).toBe(PARTS.length);
    const phases = (id: string, defended: boolean) => { const l = LESSONS.find((x) => x.id === id)!; return (defended ? l.defended.phases : l.phases).length; };
    for (const p of PARTS) { expect(p.note.length).toBeGreaterThan(40); expect(p.steps.length).toBeGreaterThan(0); expect(partSeconds(p, phases), p.id).toBeGreaterThan(5); }
    expect(PARTS.filter((p) => p.live)).toHaveLength(1);
  });
  it("add up to about five minutes without the live attack, as the page promises", () => {
    const phases = (id: string, defended: boolean) => { const l = LESSONS.find((x) => x.id === id)!; return (defended ? l.defended.phases : l.phases).length; };
    const total = PARTS.filter((p) => !p.live).reduce((t, p) => t + partSeconds(p, phases), 0);
    expect(total).toBeGreaterThan(200);
    expect(total).toBeLessThan(420);
  });
  it("only name tours, lessons and scenarios that exist", () => {
    const scenarios = new Set(LESSONS.map((l) => l.scenario).filter(Boolean));
    for (const p of PARTS) for (const st of p.steps) {
      if (st.do === "tour") expect(TOURS.some((t) => t.id === st.id), `${p.id}: tour ${st.id}`).toBe(true);
      if (st.do === "lesson") expect(LESSONS.some((l) => l.id === st.id), `${p.id}: lesson ${st.id}`).toBe(true);
      if (st.do === "simulate") expect(scenarios.has(st.scenario), `${p.id}: scenario ${st.scenario}`).toBe(true);
      if (st.do === "go") expect(st.to.startsWith("/"), `${p.id}: ${st.to}`).toBe(true);
    }
  });
  it("only click elements that carry a data-present marker in the code (a reworded button cannot break the demo)", () => {
    const files: string[] = [];
    const walk = (d: string) => { for (const f of readdirSync(d)) { const full = join(d, f); if (statSync(full).isDirectory()) { if (f !== "__tests__") walk(full); } else if (/\.tsx?$/.test(f) && f !== "presenter.ts") files.push(full); } };
    walk(join(process.cwd(), "src"));
    const code = files.map((f) => readFileSync(f, "utf8")).join("\n");
    // the shield's request buttons get a marker built from their label, so the expected markers are derived the same way
    const shield = readFileSync(join(process.cwd(), "src/components/arch/ShieldPipeline.tsx"), "utf8");
    const dynamic = new Set([...shield.matchAll(/label: "([^"]+)"/g)].map((m) => `shield-req-${m[1].toLowerCase().replace(/[^a-z0-9]+/g, "-")}`));
    for (const p of PARTS) for (const st of p.steps) if (st.do === "click") {
      const present = code.includes(`data-present="${st.target}"`) || code.includes(`present: "${st.target}"`) || dynamic.has(st.target);
      expect(present, `${p.id}: nothing in the code is marked data-present="${st.target}"`).toBe(true);
    }
  });

});
