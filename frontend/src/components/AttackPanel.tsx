import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ExternalLink, Play } from "lucide-react";
import { lazy, Suspense, useMemo, useState } from "react";
import { Link } from "react-router";
import { PACKET_LESSON } from "../lib/callouts";
import { LESSONS } from "../lib/lessons";
import { IsoIcon } from "./IsoDevice";
import type { Run } from "./AttackRun";
import { get, post } from "../lib/api";
import { MalwarePanel } from "./MalwarePanel";
import { PhishingPanel } from "./PhishingPanel";
import { SqliPanel } from "./SqliPanel";
import { useStructure } from "./StructureView";
import { Badge, Button, cx, GroupLabel, Segmented, useToast } from "./ui";

const AttackRun = lazy(() => import("./AttackRun"));

export interface Target { id: string; label: string; kind: string; zone: string; host: string; ip: string; scenarios: string[]; recent_events: number }
interface TargetsResp { targets: Target[]; scenarios: Record<string, { label: string; kinds: string[] }> }

export const useTargets = () => useQuery({ queryKey: ["siem-targets"], queryFn: () => get<TargetsResp>("/api/siem/targets"), refetchInterval: 10_000 });

/** Starts one scenario against the given nodes (none = the generic, organisation-wide version). */
export function useAttack() {
  const qc = useQueryClient();
  const toast = useToast();
  return useMutation({
    mutationFn: (v: { scenario: string; targets: string[]; label: string }) => post<{ started: number }>("/api/siem/simulate", { scenario: v.scenario, targets: v.targets }),
    onSuccess: (r, v) => {
      toast(r.started > 1 ? `Started: ${v.label} against ${r.started} nodes` : `Started: ${v.label}`, "info");
      for (const k of ["siem-targets", "siem-stats"]) qc.invalidateQueries({ queryKey: [k] });
    },
    onError: (e) => toast((e as Error).message, "error"),
  });
}

/** The SIEM's attack simulator: aim a scenario at the whole organisation, or at any node (or several) on the network map. */
export function AttackPanel({ canAct }: { canAct: boolean }) {
  const { data } = useTargets();
  const attack = useAttack();
  const [mode, setMode] = useState<"org" | "nodes" | "malware" | "phishing" | "sqli">("org");
  const [pick, setPick] = useState<Set<string>>(new Set());
  const [live, setLive] = useState<Run | null>(null);
  const targets = data?.targets ?? [];
  const chosen = targets.filter((t) => pick.has(t.id));
  const zones = useMemo(() => [...new Set(targets.map((t) => t.zone))].sort(), [targets]);
  const kinds = useMemo(() => [...new Set(targets.map((t) => t.kind))].sort(), [targets]);
  const fits = (k: string) => mode === "org" || (chosen.length > 0 && chosen.every((t) => t.scenarios.includes(k)));
  const toggle = (id: string) => setPick((s) => { const n = new Set(s); n.has(id) ? n.delete(id) : n.add(id); return n; });
  const labelOf = (k: string) => data?.scenarios[k]?.label ?? k;
  const scenarios = Object.keys(data?.scenarios ?? {});
  const run = (k: string) => {
    const targets = mode === "org" ? [] : chosen.map((t) => t.id);
    attack.mutate({ scenario: k, targets, label: labelOf(k) }, { onSuccess: () => setLive({ scenario: k, label: labelOf(k), at: Date.now(), targets }) });
  };
  // what the picture on each card shows: the attacker, then the kind of thing it is aimed at (the chosen nodes when there are some)
  const iconsFor = (k: string): string[] => {
    const kinds = mode === "nodes" && chosen.length ? chosen.map((t) => t.kind) : data?.scenarios[k]?.kinds ?? [];
    const fallback = LESSONS.find((l) => l.scenario === k)?.nodes.filter((n) => n.kind !== "ids" && n.kind !== "internet").map((n) => n.kind) ?? [];
    return [...new Set(["attacker", ...(kinds.length ? kinds : fallback)])].slice(0, 4);
  };

  return (
    <div className="px-5 pb-5 space-y-5">
      <div>
        <GroupLabel>Aim at</GroupLabel>
        <Segmented wrap value={mode} onChange={setMode} options={[{ value: "org", label: "The whole organisation" }, { value: "nodes", label: "Nodes on the network map" }, { value: "malware", label: "A malware family" }, { value: "phishing", label: "A phishing campaign" }, { value: "sqli", label: "SQL injection" }]} />
      </div>
      {mode === "malware" && <><div className="flex justify-end -mb-2"><a href="/lab/malware" target="_blank" rel="noopener noreferrer" className="inline-flex items-center gap-1.5 h-8 px-3 rounded-lg border border-line text-xs font-medium hover:bg-surface2"><ExternalLink size={13} aria-hidden />Open in a new tab</a></div><MalwarePanel canAct={canAct} /></>}
      {mode === "phishing" && <PhishingPanel canAct={canAct} />}
      {mode === "sqli" && <SqliPanel canAct={canAct} />}
      {mode === "nodes" && (
        <div className="space-y-3">
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5 text-xs">
            <span className="text-muted">{chosen.length} of {targets.length} selected</span>
            <button type="button" className="text-brand hover:underline" onClick={() => setPick(new Set(targets.map((t) => t.id)))}>All</button>
            <button type="button" className="text-brand hover:underline" onClick={() => setPick(new Set())}>None</button>
            <span className="text-muted">By type:</span>
            {kinds.map((k) => <button type="button" key={k} className="text-brand hover:underline capitalize" onClick={() => setPick(new Set(targets.filter((t) => t.kind === k).map((t) => t.id)))}>{k}</button>)}
          </div>
          {zones.map((z) => (
            <div key={z}>
              <div className="text-[11px] uppercase tracking-wide text-muted mb-1.5">{z}</div>
              <div className="grid sm:grid-cols-2 xl:grid-cols-3 gap-2">
                {targets.filter((t) => t.zone === z).map((t) => (
                  <label key={t.id} className={cx("flex items-center gap-2.5 min-h-10 px-3 py-1.5 rounded-lg border text-sm cursor-pointer transition-colors", pick.has(t.id) ? "border-brand bg-brand/5" : "border-line hover:bg-surface2")}>
                    <input type="checkbox" checked={pick.has(t.id)} onChange={() => toggle(t.id)} />
                    <span className="min-w-0 flex-1"><span className="block truncate">{t.label}</span><span className="block text-[11px] text-muted num truncate">{t.ip} · {t.kind}</span></span>
                    {t.recent_events > 0 && <Badge tone="high">{t.recent_events}</Badge>}
                  </label>
                ))}
              </div>
            </div>
          ))}
          {targets.length === 0 && <p className="text-sm text-muted">The network map is empty. <Link to="/network" className="text-brand hover:underline">Open it</Link> to create or load one.</p>}
        </div>
      )}
      {(mode === "org" || mode === "nodes") && <div>
        <GroupLabel hint={mode === "nodes" ? (chosen.length ? "only attacks that make sense against every selected node" : "choose at least one node") : undefined}>Attack</GroupLabel>
        <div className="grid sm:grid-cols-2 xl:grid-cols-3 gap-3">
          {scenarios.map((k) => {
            const lesson = LESSONS.find((l) => l.scenario === k), off = !canAct || attack.isPending || !fits(k), packets = lesson ? PACKET_LESSON[lesson.id] : undefined;
            return (
              <div key={k} className={cx("rounded-xl border border-line bg-surface p-3 flex flex-col gap-2 transition-colors", off && "opacity-60")}>
                <div className="flex items-end gap-0.5 h-[58px] overflow-hidden rounded-lg bg-surface2 px-2 pt-1" aria-hidden>{iconsFor(k).map((kind) => <IsoIcon key={kind} kind={kind} size={52} led={kind === "attacker" ? "bad" : "off"} />)}</div>
                <div className="text-sm font-medium leading-tight">{labelOf(k)}</div>
                {lesson && <p className="text-xs text-muted leading-snug line-clamp-2">{lesson.tagline}</p>}
                <div className="flex items-center gap-2 mt-auto pt-1">
                  {lesson && <Badge>{lesson.mitre.split(" ")[0]}</Badge>}
                  {packets && <Link to={`/protocols?p=${packets}&g=attacks`} className="text-xs text-brand hover:underline">Packets</Link>}
                  <Button size="sm" variant="outline" className="ml-auto" disabled={off} onClick={() => run(k)} icon={<Play size={13} />}>Run</Button>
                </div>
              </div>
            );
          })}
        </div>
      </div>}
      {live && <Suspense fallback={<div className="skeleton h-64" />}><AttackRun run={live} onClose={() => setLive(null)} /></Suspense>}
    </div>
  );
}

/** The Attack tab of a device on the map: only the attacks that apply to this kind of node. */
export function NodeAttack({ nodeId, canAct }: { nodeId: string; canAct: boolean }) {
  const { data, isLoading } = useTargets();
  const attack = useAttack();
  const { data: org } = useStructure();
  const owner = org?.units.find((u) => u.id === org.nodes.find((n) => n.id === nodeId)?.unit_id);
  const t = data?.targets.find((x) => x.id === nodeId);
  if (isLoading) return <p className="p-5 text-sm text-muted">Loading…</p>;
  if (!t) return <p className="p-5 text-sm text-muted leading-relaxed">This node is not on the saved map yet, so the simulator cannot aim at it. Save the map first. The internet is the attacker, not a target.</p>;
  return (
    <div className="p-5 space-y-4">
      <div className="text-xs text-muted leading-relaxed">Aim a simulated attack at <span className="text-ink font-medium">{t.label}</span> ({t.ip}). Alerts and events name this node, are labelled Simulated, and can be removed under Settings, Reset demo data.</div>
      {owner && <p className="text-xs"><span className="text-muted">Responsible:</span> <span className="font-medium">{owner.name}</span>{owner.head ? <span className="text-muted">, headed by {owner.head}</span> : <span className="text-muted">, no head assigned</span>}</p>}
      <div className="flex items-center gap-2 text-xs"><Badge tone={t.recent_events ? "high" : "neutral"}>{t.recent_events} events in the last 30 min</Badge><Link to="/siem" className="text-brand hover:underline">Open the SIEM</Link></div>
      <ul className="space-y-2">
        {t.scenarios.map((k) => (
          <li key={k}><Button variant="outline" size="sm" className="w-full justify-between" disabled={!canAct || attack.isPending} onClick={() => attack.mutate({ scenario: k, targets: [t.id], label: data?.scenarios[k]?.label ?? k })}
            icon={<Play size={13} />}>{data?.scenarios[k]?.label ?? k}</Button></li>
        ))}
      </ul>
      {!canAct && <p className="text-xs text-muted">Analyst or administrator role required.</p>}
    </div>
  );
}
