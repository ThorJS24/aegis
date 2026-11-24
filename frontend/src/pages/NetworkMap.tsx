// biome-ignore-all lint/suspicious/noArrayIndexKey: these lists are built in place and never reordered or filtered while shown, and their items have no identity of their own, so the position is the key
import { AutoFit } from "../components/AutoFit";
import { edgeTypes } from "../components/AvoidEdge";
import { addEdge, Background, BackgroundVariant, Controls, MiniMap, ReactFlow, useEdgesState, useNodesState, type Connection, type Edge, } from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Columns2, Plus, Save, Swords, Table2, Trash2, Workflow } from "lucide-react";
import { MapTable } from "../components/MapTable";
import { useSetting } from "../lib/useFlag";
import { useCallback, useEffect, useMemo, useState } from "react";
import { type Led } from "../components/DeviceGlyph";
import { edgeOf, ledOf, mapIcons, nodeTypes, playEdge, RISKY, useMapIcons, ZONE_COLOR, type EData, type NData, type NNode } from "../components/NetFlow";
import { ScoreMethod } from "../components/ScoreMethod";
import { MapCompare } from "../components/MapCompare";
import { MapPlayback, type Frame } from "../components/MapPlayback";
import { useTargets } from "../components/AttackPanel";
import { DeviceLab } from "../components/DeviceLab";
import { Badge, bandTone, Button, Card, cx, Input, Label, PageHeader, Ring, Segmented, Select, Skeleton, Tabs, useToast } from "../components/ui";
import { del, post, put } from "../lib/api";
import { useNetwork } from "../lib/queries";
import { useTheme } from "../lib/state";
import type { Me, NetFinding, NetworkState } from "../lib/types";



export default function NetworkMap({ me }: { me: Me }) {
  const { data, isLoading } = useNetwork();
  const qc = useQueryClient();
  const toast = useToast();
  const { theme } = useTheme();
  const canEdit = me.role !== "viewer";
  const [nodes, setNodes, onNodesChange] = useNodesState<NNode>([]);
  const [edges, setEdges, onEdgesChange] = useEdgesState<Edge<EData>>([]);
  const [dirty, setDirty] = useState(false);
  const [sel, setSel] = useState<{ type: "node" | "edge"; id: string } | null>(null);
  const [focus, setFocus] = useState<string[]>([]);
  const [tab, setTab] = useState<"findings" | "device" | "selected" | "rules">("findings");
  const [playing, setPlaying] = useState(false);
  const [comparing, setComparing] = useState(false);
  const [view, setView] = useSetting<string>("aegis-map-view", "diagram");
  const [mini, setMini] = useSetting<boolean>("aegis-map-mini", true);
  const icons = useMapIcons();
  const [frame, setFrame] = useState<Frame | null>(null);
  const [add, setAdd] = useState({ kind: "server", zone: "servers" });

  const load = useCallback((d: NetworkState) => {
    setNodes(d.nodes.map((n) => ({ id: n.id, type: "net" as const, position: { x: n.x, y: n.y }, data: { label: n.label, kind: n.kind, zone: n.zone, kindLabel: d.kinds[n.kind] ?? n.kind, zoneLabel: d.zones[n.zone] ?? n.zone, flagged: false, led: ledOf(d, n.id) } })));
    setEdges(d.edges.map((e) => edgeOf(e.id, e.src, e.dst, e.proto, e.port)));
    setDirty(false);
  }, [setNodes, setEdges]);
  useEffect(() => { if (data) load(data); }, [data, load]);
  const { data: hitData } = useTargets();
  useEffect(() => { setNodes((ns) => ns.map((n) => { const h = hitData?.targets.find((t) => t.id === n.id)?.recent_events ?? 0; return (n.data.hits ?? 0) === h ? n : { ...n, data: { ...n.data, hits: h } }; })); }, [hitData, setNodes]);
  useEffect(() => { setNodes((ns) => ns.map((n) => (n.data.flagged === focus.includes(n.id) ? n : { ...n, data: { ...n.data, flagged: focus.includes(n.id) } }))); }, [focus, setNodes]);

  useEffect(() => { setNodes((ns) => ns.map((n) => { const p = frame?.states[n.id]; return n.data.play === p ? n : { ...n, data: { ...n.data, play: p } }; })); }, [frame, setNodes]);
  const overlay = useMemo<Edge[]>(() => (frame?.edges ?? []).map(playEdge), [frame]);
  const onConnect = useCallback((c: Connection) => { setEdges((es) => addEdge(edgeOf(`e${Date.now().toString(36)}`, c.source!, c.target!, "any", 0), es)); setDirty(true); }, [setEdges]);
  const save = useMutation({
    mutationFn: () => put<NetworkState>("/api/network", {
      nodes: nodes.map((n) => ({ id: n.id, label: n.data.label, kind: n.data.kind, zone: n.data.zone, x: Math.round(n.position.x), y: Math.round(n.position.y) })),
      edges: edges.map((e) => ({ id: e.id, src: e.source, dst: e.target, proto: e.data?.proto ?? "any", port: e.data?.port ?? 0 })),
    }),
    onSuccess: (d) => { qc.setQueryData(["network"], d); for (const k of ["risks", "overview"]) qc.invalidateQueries({ queryKey: [k] }); toast("Network map saved and re-analysed", "ok"); },
    onError: (e) => toast((e as Error).message, "error"),
  });
  const fwDone = (d: NetworkState) => { qc.setQueryData(["network"], d); for (const k of ["risks", "overview"]) qc.invalidateQueries({ queryKey: [k] }); };
  const fw = useMutation({ mutationFn: (id: string) => post<NetworkState>(`/api/network/firmware/${id}`), onSuccess: (d) => { fwDone(d); toast("Firmware updated, network score recalculated", "ok"); }, onError: (e) => toast((e as Error).message, "error") });
  const fwReset = useMutation({ mutationFn: () => del<NetworkState>("/api/network/firmware"), onSuccess: fwDone, onError: (e) => toast((e as Error).message, "error") });
  const tpl = useMutation({ mutationFn: (n: string) => post<NetworkState>(`/api/network/template/${n}`), onSuccess: (d) => { qc.setQueryData(["network"], d); load(d); setSel(null); setFocus([]); }, onError: (e) => toast((e as Error).message, "error") });

  const selNode = sel?.type === "node" ? nodes.find((n) => n.id === sel.id) : undefined;
  const selEdge = sel?.type === "edge" ? edges.find((e) => e.id === sel.id) : undefined;
  const patchNode = (id: string, p: Partial<NData>) => { setNodes((ns) => ns.map((n) => (n.id === id ? { ...n, data: { ...n.data, ...p, kindLabel: p.kind ? data?.kinds[p.kind] ?? p.kind : n.data.kindLabel, zoneLabel: p.zone ? data?.zones[p.zone] ?? p.zone : n.data.zoneLabel } } : n))); setDirty(true); };
  const patchEdge = (id: string, p: Partial<EData>) => { setEdges((es) => es.map((e) => (e.id === id ? edgeOf(e.id, e.source, e.target, p.proto ?? e.data!.proto, p.port ?? e.data!.port) : e))); setDirty(true); };
  const addNode = () => { const id = `n${Date.now().toString(36)}`; setNodes((ns) => [...ns, { id, type: "net", position: { x: 80 + (ns.length % 5) * 40, y: 80 + (ns.length % 5) * 40 }, data: { label: data?.kinds[add.kind] ?? "New node", kind: add.kind, zone: add.zone, kindLabel: data?.kinds[add.kind] ?? add.kind, zoneLabel: data?.zones[add.zone] ?? add.zone, flagged: false, led: "ok" as Led } }]); setSel({ type: "node", id }); setTab("selected"); setDirty(true); };
  const removeSel = () => { if (!sel) return; if (sel.type === "node") { setNodes((ns) => ns.filter((n) => n.id !== sel.id)); setEdges((es) => es.filter((e) => e.source !== sel.id && e.target !== sel.id)); } else setEdges((es) => es.filter((e) => e.id !== sel.id)); setSel(null); setDirty(true); };

  const a = data?.analysis;
  const byNode = useMemo(() => new Map(nodes.map((n) => [n.id, n.data.label])), [nodes]);
  if (isLoading || !data || !a) return <div className="space-y-4"><Skeleton className="h-10 w-64" /><Skeleton className="h-[640px]" /></div>;

  return (
    <div className="space-y-6">
      <PageHeader title="Network map" sub="Draw how your network is connected. Aegis checks it for the major security requirements (segmentation, exposure, flat networks, IoT isolation, monitoring) and recommends zones, default-deny rules and sensor placement."
        actions={<>
          {dirty && <Badge tone="med" dot>Unsaved changes</Badge>}
          {canEdit && <Button variant="primary" icon={<Save size={14} />} loading={save.isPending} disabled={!dirty} onClick={() => save.mutate()}>Save and analyse</Button>}
        </>} />
      {data.sample && <div className="rounded-xl border border-high/40 bg-high/5 px-4 py-3 text-sm">This is a <span className="font-medium">sample topology</span>, deliberately weak so the analysis has something to find. Edit it to match your real network, then save. Drag to move, drag from a node's right dot to another node to connect, click an item to edit it.</div>}
      <div className="grid grid-cols-1 xl:grid-cols-[minmax(0,1fr)_400px] gap-4 items-start">
        <Card className="overflow-hidden">
          {canEdit && (
            <div className="flex flex-wrap items-end gap-2 px-4 py-3 border-b border-line">
              <div><Label htmlFor="ak2">Add</Label><Select id="ak2" value={add.kind} onChange={(e) => setAdd({ ...add, kind: e.target.value })} className="h-8 text-xs w-44">{Object.entries(data.kinds).filter(([k]) => k !== "internet").map(([k, v]) => <option key={k} value={k}>{v}</option>)}</Select></div>
              <div><Label htmlFor="az2">Zone</Label><Select id="az2" value={add.zone} onChange={(e) => setAdd({ ...add, zone: e.target.value })} className="h-8 text-xs w-40">{Object.entries(data.zones).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</Select></div>
              <Button size="sm" icon={<Plus size={13} />} onClick={addNode}>Add to map</Button>
              <div data-tour="map-templates" className="ml-auto flex flex-wrap justify-end gap-2 [&_button]:whitespace-nowrap">
                <Button data-present="map-play" size="sm" variant={playing ? "primary" : "outline"} icon={<Swords size={13} />} onClick={() => { setComparing(false); setPlaying((p) => !p); }}>Play an attack here</Button>
                <Button data-present="map-compare" size="sm" variant={comparing ? "primary" : "outline"} icon={<Columns2 size={13} />} onClick={() => { setPlaying(false); setFrame(null); setComparing((c) => !c); }}>Compare with the recommended design</Button>
                <Button size="sm" variant="ghost" onClick={() => confirm("Replace the map with the sample flat network?") && tpl.mutate("flat")}>Sample: flat network</Button>
                <Button size="sm" variant="ghost" onClick={() => confirm("Replace the map with the recommended segmented design?") && tpl.mutate("segmented")}>Recommended: segmented</Button>
                <Button size="sm" variant="ghost" onClick={() => confirm("Replace the map with the full campus: directory, DNS, load balancer, virtualisation, containers, backups, jump host and an industrial controller?") && tpl.mutate("campus")}>Full campus (24 devices)</Button>
              </div>
            </div>
          )}
          <div className="flex flex-wrap items-center gap-3 px-4 py-2 border-b border-line text-xs">
            <fieldset className="inline-flex rounded-lg border border-line overflow-hidden"><legend className="sr-only">Map view</legend>
              <button type="button" onClick={() => setView("diagram")} aria-pressed={view === "diagram"} className={cx("h-7 px-2.5 inline-flex items-center gap-1.5", view === "diagram" ? "bg-brand/12 text-ink font-medium" : "text-muted hover:text-ink")}><Workflow size={13} />Diagram</button>
              <button type="button" onClick={() => setView("table")} aria-pressed={view === "table"} className={cx("h-7 px-2.5 inline-flex items-center gap-1.5 border-l border-line", view === "table" ? "bg-brand/12 text-ink font-medium" : "text-muted hover:text-ink")}><Table2 size={13} />Table</button>
            </fieldset>
            {view === "diagram" && <Segmented size="sm" value={icons} onChange={(v) => mapIcons.set(v)} options={[{ value: "flat", label: "Flat icons", title: "Simple line icons: easiest to scan when the map is big" }, { value: "iso", label: "Isometric", title: "Larger isometric devices: easier to tell kinds apart" }]} />}
            {view === "diagram" && <label className="inline-flex items-center gap-1.5 text-muted"><input type="checkbox" checked={mini} onChange={(e) => setMini(e.target.checked)} />Mini-map</label>}
            <span className="text-muted ml-auto hidden sm:inline">{view === "table" ? "The same map as plain tables: keyboard and screen-reader friendly, and easy to copy." : "Drag to pan, scroll to zoom."}</span>
          </div>
          {comparing && <MapCompare data={data} onClose={() => setComparing(false)} />}
          {view === "table" && !comparing && (
            <MapTable selected={sel?.id ?? null}
              nodes={nodes.map((n) => ({ id: n.id, label: n.data.label, kind: n.data.kindLabel, zone: n.data.zoneLabel, links: edges.filter((e) => e.source === n.id || e.target === n.id).length, findings: a.findings.filter((f) => f.nodes.includes(n.id)).length }))}
              links={edges.map((e) => ({ id: e.id, from: byNode.get(e.source) ?? e.source, to: byNode.get(e.target) ?? e.target, proto: e.data?.proto ?? "any", port: e.data?.port ?? 0, risky: RISKY.has(e.data?.port ?? 0) }))}
              onNode={(id) => { setSel({ type: "node", id }); setTab("device"); }} onLink={(id) => { setSel({ type: "edge", id }); setTab("selected"); }} />
          )}
          {playing && <MapPlayback mapNodes={nodes.map((n) => ({ id: n.id, kind: n.data.kind }))} onFrame={setFrame} onClose={() => { setPlaying(false); setFrame(null); }} />}
          <div className={comparing || view === "table" ? "hidden" : "h-[600px]"} role="application" aria-label="Network map. Drag nodes to move them, connect nodes by dragging between handles.">
            <ReactFlow nodes={nodes} edges={(frame ? [...edges.map((e) => ({ ...e, style: { ...e.style, opacity: 0.35 } })), ...overlay] : edges) as Edge<EData>[]} nodeTypes={nodeTypes} edgeTypes={edgeTypes} onNodesChange={(c) => { onNodesChange(c); if (c.some((x) => x.type === "position" || x.type === "remove")) setDirty(true); }}
              onEdgesChange={(c) => { onEdgesChange(c); if (c.some((x) => x.type === "remove")) setDirty(true); }} onConnect={onConnect}
              onNodeClick={(_, n) => { setSel({ type: "node", id: n.id }); setTab("device"); }} onEdgeClick={(_, e) => { setSel({ type: "edge", id: e.id }); setTab("selected"); }} onPaneClick={() => setSel(null)}
              nodesDraggable={canEdit} nodesConnectable={canEdit} deleteKeyCode={canEdit ? ["Backspace", "Delete"] : null} colorMode={theme} fitView fitViewOptions={{ padding: 0.15 }} minZoom={0.3} proOptions={{ hideAttribution: true }}>
              <AutoFit deps={`${nodes.length}:${nodes[0]?.id ?? ""}`} padding={0.12} maxZoom={1.2} />
              <Background variant={BackgroundVariant.Dots} gap={18} size={1} />
              <Controls showInteractive={false} />
              {mini && <MiniMap pannable zoomable nodeColor={(n) => ZONE_COLOR[(n.data as NData).zone] ?? "var(--line)"} maskColor="color-mix(in srgb, var(--bg) 70%, transparent)" />}
            </ReactFlow>
          </div>
          <div className="flex flex-wrap gap-x-4 gap-y-1.5 px-4 py-3 border-t border-line text-xs text-muted">
            {Object.entries(data.zones).map(([k, v]) => <span key={k} className="inline-flex items-center gap-1.5"><span className="size-2.5 rounded-sm" style={{ background: ZONE_COLOR[k] }} />{v}</span>)}
          </div>
        </Card>

        <div data-tour="map-side" className="space-y-4 xl:sticky xl:top-24">
          <Card className="p-5 flex items-center gap-5">
            <Ring value={a.score} size={92} stroke={9} color={a.score >= 80 ? "var(--low)" : a.score >= 50 ? "var(--med)" : "var(--crit)"}><div><div className="text-2xl font-semibold num">{a.score}</div><div className="text-[11px] text-muted">of 100</div></div></Ring>
            <div><div className="font-semibold">Network security score</div><div className="text-xs text-muted mt-1 num">{a.counts.critical} critical · {a.counts.high} high · {a.counts.medium} medium · {a.counts.low} low</div><div className="text-xs text-muted mt-1">{a.findings.length === 0 ? "No issues found on this map." : "Click a finding to highlight it on the map."}</div></div>
          </Card>
          <ScoreMethod a={a} />
          <Card>
            <div className="px-3 pt-1"><Tabs value={tab} onChange={setTab} tabs={[{ id: "findings", label: "Findings", count: a.findings.length }, { id: "device", label: "Device" }, { id: "selected", label: "Edit" }, { id: "rules", label: "Rules" }]} /></div>
            <section className="max-h-[520px] overflow-y-auto" tabIndex={0} aria-label="Network analysis details">
              {tab === "findings" && (a.findings.length === 0 ? <p className="p-5 text-sm text-muted">Nothing to fix. Re-check after any change to the network.</p> : (
                <ul className="divide-y divide-line">{a.findings.map((f: NetFinding, i) => (
                  <li key={i}><button type="button" onClick={() => setFocus(focus.join() === f.nodes.join() ? [] : f.nodes)} className={cx("w-full text-left p-4 hover:bg-surface2", focus.length > 0 && focus.join() === f.nodes.join() && "bg-crit/5")}>
                    <div className="space-y-1.5"><div className="flex items-center justify-between gap-2"><Badge tone={bandTone(f.severity === "critical" ? "critical" : f.severity)} className="capitalize shrink-0">{f.severity}</Badge>{f.points ? <span className="text-[11px] text-muted num shrink-0" title="Points this finding takes off the network score">−{f.points} points</span> : null}</div><p className="text-sm font-medium break-words">{f.title}</p></div>
                    <p className="text-xs text-muted mt-1.5 leading-relaxed">{f.why}</p>
                    <p className="text-xs mt-1.5 leading-relaxed"><span className="font-medium">Fix: </span>{f.fix}</p>
                    <div className="flex flex-wrap gap-1 mt-2">{f.controls.map((c) => <span key={c} className="px-1.5 h-5 inline-grid place-items-center rounded border border-line bg-surface2 text-[11px] font-mono">{c}</span>)}</div>
                  </button></li>
                ))}</ul>
              ))}
              {tab === "device" && (selNode
                ? <DeviceLab key={selNode.id} canEdit={canEdit} patched={(data.patched ?? []).includes(selNode.id)} onPatch={() => fw.mutate(selNode.id)} onReset={() => confirm("Put every device back to its original firmware image?") && fwReset.mutate()}
                    ctx={{ node: { id: selNode.id, label: selNode.data.label, kind: selNode.data.kind, zone: selNode.data.zone, x: selNode.position.x, y: selNode.position.y }, nodes: nodes.map((n) => ({ id: n.id, label: n.data.label, kind: n.data.kind, zone: n.data.zone, x: n.position.x, y: n.position.y })),
                      edges: edges.map((e) => ({ id: e.id, src: e.source, dst: e.target, proto: e.data?.proto ?? "any", port: e.data?.port ?? 0 })), findings: a.findings, kinds: data.kinds, zones: data.zones }} />
                : <p className="p-5 text-sm text-muted leading-relaxed">Click any device on the map to see its firmware, what it exposes, and open a console into it.</p>)}
              {tab === "selected" && (
                <div className="p-5 space-y-4">
                  {!selNode && !selEdge && <p className="text-sm text-muted">Click a node or a connection on the map to edit it.</p>}
                  {selNode && (<>
                    <div><Label htmlFor="nl">Name</Label><Input id="nl" value={selNode.data.label} disabled={!canEdit} onChange={(e) => patchNode(selNode.id, { label: e.target.value })} maxLength={60} /></div>
                    <div className="grid grid-cols-2 gap-3">
                      <div><Label htmlFor="nk">Type</Label><Select id="nk" value={selNode.data.kind} disabled={!canEdit} onChange={(e) => patchNode(selNode.id, { kind: e.target.value })}>{Object.entries(data.kinds).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</Select></div>
                      <div><Label htmlFor="nz">Zone</Label><Select id="nz" value={selNode.data.zone} disabled={!canEdit} onChange={(e) => patchNode(selNode.id, { zone: e.target.value })}>{Object.entries(data.zones).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</Select></div>
                    </div>
                    {canEdit && <Button variant="danger" size="sm" icon={<Trash2 size={13} />} onClick={removeSel}>Remove node</Button>}
                  </>)}
                  {selEdge && (<>
                    <p className="text-sm">{byNode.get(selEdge.source)} → {byNode.get(selEdge.target)}</p>
                    <div className="grid grid-cols-2 gap-3">
                      <div><Label htmlFor="ep">Protocol</Label><Select id="ep" value={selEdge.data?.proto} disabled={!canEdit} onChange={(e) => patchEdge(selEdge.id, { proto: e.target.value })}><option value="any">Any</option><option value="tcp">TCP</option><option value="udp">UDP</option><option value="icmp">ICMP</option></Select></div>
                      <div><Label htmlFor="eport" hint="0 = any">Port</Label><Input id="eport" type="number" min={0} max={65535} value={selEdge.data?.port ?? 0} disabled={!canEdit} onChange={(e) => patchEdge(selEdge.id, { port: Math.max(0, Math.min(65535, Number(e.target.value) || 0)) })} /></div>
                    </div>
                    {RISKY.has(selEdge.data?.port ?? 0) && <p className="text-xs text-crit">This is an administration or database port. It should never be reachable from the internet.</p>}
                    {canEdit && <Button variant="danger" size="sm" icon={<Trash2 size={13} />} onClick={removeSel}>Remove connection</Button>}
                  </>)}
                </div>
              )}
              {tab === "rules" && (
                <div className="p-5 space-y-5">
                  <div><h4 className="text-sm font-semibold mb-2">Default-deny zone rules</h4>
                    <table className="w-full text-xs"><thead><tr className="text-left text-muted"><th className="font-medium pb-1.5">From → to</th><th className="font-medium pb-1.5">Allow</th></tr></thead>
                      <tbody className="divide-y divide-line">{a.recommended.rules.map((r, i) => <tr key={i}><td className="py-2 pr-2 align-top whitespace-nowrap">{a.recommended.zones[r.from]} → {a.recommended.zones[r.to]}</td><td className="py-2 align-top"><span className={r.allow === "none" ? "text-crit font-medium" : "font-medium"}>{r.allow === "none" ? "Deny" : r.allow}</span><span className="block text-muted">{r.why}</span></td></tr>)}</tbody></table></div>
                  <div><h4 className="text-sm font-semibold mb-2">Monitoring and sensor placement</h4><ul className="list-disc pl-5 text-xs space-y-1.5">{a.recommended.sensors.map((s) => <li key={s}>{s}</li>)}</ul></div>
                </div>
              )}
            </section>
          </Card>
        </div>
      </div>
    </div>
  );
}


