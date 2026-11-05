// biome-ignore-all lint/suspicious/noArrayIndexKey: these lists are built in place and never reordered or filtered while shown, and their items have no identity of their own, so the position is the key
import { useQuery } from "@tanstack/react-query";
import { Command } from "cmdk";
import { Clock, FileDown, HelpCircle, ListChecks, LogOut, Moon, Play, Plus, Siren, Sun } from "lucide-react";
import { useEffect, useState } from "react";
import { useNavigate } from "react-router";
import { get, post } from "../lib/api";
import { usePresentation, useTheme } from "../lib/state";
import type { Me, Meta, SearchResult } from "../lib/types";
import { NAV } from "./Layout";
import { Kbd, useToast } from "./ui";

export function CommandPalette({ open, onClose, me, onLogout }: { open: boolean; onClose: () => void; me: Me; onLogout: () => void }) {
  const nav = useNavigate();
  const toast = useToast();
  const { theme, toggle } = useTheme();
  const present = usePresentation();
  const { data: meta } = useQuery({ queryKey: ["meta"], queryFn: () => get<Meta>("/api/meta"), staleTime: Infinity });

  const [q, setQ] = useState("");
  const [found, setFound] = useState<SearchResult[]>([]);
  useEffect(() => {
    if (q.trim().length < 2) { setFound([]); return; }
    const t = setTimeout(() => { get<{ results: SearchResult[] }>(`/api/search?q=${encodeURIComponent(q.trim())}`).then((r) => setFound(r.results)).catch(() => setFound([])); }, 200);
    return () => clearTimeout(t);
  }, [q]);

  const [recent, setRecent] = useState<{ to: string; label: string }[]>(() => { try { return JSON.parse(localStorage.getItem("aegis-recent") ?? "[]"); } catch { return []; } });
  const remember = (to: string, label: string) => { const next = [{ to, label }, ...recent.filter((r) => r.to !== to)].slice(0, 5); setRecent(next); try { localStorage.setItem("aegis-recent", JSON.stringify(next)); } catch { /* ignore */ } };
  const go = (to: string, label: string) => () => { remember(to, label); nav(to); };
  const incidentNo = /^#?(\d{1,6})$/.exec(q.trim())?.[1];
  const run = (fn: () => void) => () => { setQ(""); onClose(); fn(); };
  const selfchecks = async () => { try { await post("/api/selfchecks/run"); toast("Self-checks finished", "ok"); nav("/framework/selfchecks"); } catch (e) { toast((e as Error).message, "error"); } };
  const simulate = (key: string, label: string) => async () => {
    try { await post("/api/siem/simulate", { scenario: key }); toast(`Simulation started: ${label}`, "info"); nav("/siem"); }
    catch (e) { toast((e as Error).message, "error"); }
  };

  return (
    <Command.Dialog open={open} onOpenChange={(o) => { if (!o) { setQ(""); onClose(); } }} label="Command palette" loop
      overlayClassName="ov fixed inset-0 z-[70] bg-black/55"
      contentClassName="modal card fixed left-1/2 top-[18vh] -translate-x-1/2 z-[70] w-[calc(100vw-2rem)] max-w-xl overflow-hidden">
      <div className="flex items-center pr-4">
        <Command.Input value={q} onValueChange={setQ} placeholder="Search risks, controls, vendors, tasks… or jump to a page" className="flex-1" />
        <Kbd>Esc</Kbd>
      </div>
      <Command.List>
        <Command.Empty>No matches</Command.Empty>
        {incidentNo && (
          <Command.Group heading="Open">
            <Command.Item value={q.trim()} keywords={["open", "incident"]} onSelect={run(go(`/incidents/${incidentNo}`, `Incident #${incidentNo}`))}><Siren size={15} />Open incident #{incidentNo}</Command.Item>
          </Command.Group>
        )}
        {!q.trim() && recent.length > 0 && (
          <Command.Group heading="Recent">
            {recent.map((r) => <Command.Item key={r.to} value={`recent ${r.label}`} onSelect={run(() => nav(r.to))}><Clock size={15} />{r.label}</Command.Item>)}
          </Command.Group>
        )}
        {me.role !== "viewer" && (
          <Command.Group heading="Create">
            <Command.Item value="Add a task" keywords={["new", "create", "todo"]} onSelect={run(() => nav("/framework/tasks?new=1"))}><Plus size={15} />Add a task</Command.Item>
            <Command.Item value="Add an asset" keywords={["new", "create", "inventory"]} onSelect={run(() => nav("/assets?new=1"))}><Plus size={15} />Add an asset</Command.Item>
            <Command.Item value="Run the guided attack demo" keywords={["story", "walkthrough", "demo"]} onSelect={run(() => nav("/?demo=1"))}><Play size={15} />Run the guided attack demo</Command.Item>
            <Command.Item value="Run the self-checks now" keywords={["observe", "checks"]} onSelect={run(selfchecks)}><ListChecks size={15} />Run the self-checks now</Command.Item>
          </Command.Group>
        )}
        {found.length > 0 && (
          <Command.Group heading="Results">
            {found.map((r, n) => (
              <Command.Item key={`${r.kind}-${r.title}-${n}`} value={`result ${n} ${r.title}`} forceMount onSelect={run(go(r.link, r.title))}>
                <span className="text-[11px] w-20 shrink-0 text-muted">{r.kind}</span><span className="truncate">{r.title}</span><span className="ml-auto text-xs text-muted truncate">{r.sub}</span>
              </Command.Item>
            ))}
          </Command.Group>
        )}
        <Command.Group heading="Go to">
          {NAV.flatMap((g) => g.items).map((i) => (
            <Command.Item key={i.to} value={`${i.label} ${i.keywords}`} onSelect={run(go(i.to, i.label))}><i.icon size={15} />{i.label}</Command.Item>
          ))}
        </Command.Group>
        {me.role !== "viewer" && meta && (
          <Command.Group heading="Attack simulator">
            {Object.entries(meta.scenarios).map(([key, label]) => (
              <Command.Item key={key} value={`simulate ${label} attack demo`} onSelect={run(simulate(key, label))}><Play size={15} />Simulate: {label}</Command.Item>
            ))}
          </Command.Group>
        )}
        <Command.Group heading="Actions">
          <Command.Item value="download pdf report export" onSelect={run(() => { window.location.href = "/api/report/pdf"; })}><FileDown size={15} />Download PDF report</Command.Item>
          <Command.Item value="signed report package zip verify" onSelect={run(() => { window.location.href = "/api/report/package"; })}><FileDown size={15} />Download signed report package (ZIP)</Command.Item>
          <Command.Item value="check link phishing url" onSelect={run(() => nav("/siem"))}><FileDown size={15} />Check a link for phishing (SIEM, Models tab)</Command.Item>
          <Command.Item value="toggle theme dark light" onSelect={run(toggle)}>{theme === "dark" ? <Sun size={15} /> : <Moon size={15} />}{theme === "dark" ? "Switch to light theme" : "Switch to dark theme"}</Command.Item>
          <Command.Item value="presentation mode larger text contrast projector" onSelect={run(present.toggle)}><Sun size={15} />{present.on ? "Leave presentation mode" : "Presentation mode: larger text and stronger contrast (Alt+P)"}</Command.Item>
          <Command.Item value="keyboard shortcuts help glossary" onSelect={run(() => window.dispatchEvent(new Event("aegis:help")))}><HelpCircle size={15} />Keyboard shortcuts and glossary</Command.Item>
          <Command.Item value="sign out logout" onSelect={run(onLogout)}><LogOut size={15} />Sign out</Command.Item>
        </Command.Group>
      </Command.List>
    </Command.Dialog>
  );
}
