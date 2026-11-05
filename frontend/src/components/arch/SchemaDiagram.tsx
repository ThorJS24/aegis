// biome-ignore-all lint/suspicious/noArrayIndexKey: these lists are built in place and never reordered or filtered while shown, and their items have no identity of their own, so the position is the key
import { Background, BackgroundVariant, Controls, getNodesBounds, getViewportForBounds, Handle, MarkerType, MiniMap, Position, ReactFlow, type Edge, type Node, type NodeProps } from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import { useQuery } from "@tanstack/react-query";
import { Download, KeyRound, Link2, Search, Table2, Workflow } from "lucide-react";
import { useSetting } from "../../lib/useFlag";
import { useMemo, useState } from "react";
import { get } from "../../lib/api";
import { AutoFit } from "../AutoFit";
import { useTheme } from "../../lib/state";
import { Badge, Button, cx, Empty, Input, Segmented, Skeleton, useToast } from "../ui";

export interface Col { name: string; type: string; pk: boolean; notnull: boolean }
export interface Table { name: string; domain: string; rows: number | null; columns: Col[]; fks: { col: string; table: string; to: string }[] }
export interface SchemaResp { rows_as_of?: number; backend: string; tables: Table[]; logical: { from: string; col: string; to: string; to_col: string }[]; domains: string[] }

type TData = { t: Table; fkCols: Set<string>; compact: boolean; w: number; dim: boolean; hit: boolean; refCols: Set<string> };
type TNode = Node<TData, "table">;
type DNode = Node<{ label: string; w: number; h: number; count: number }, "domain">;

const TW = 232, GAPX = 36, GAPY = 28, COLS = 4, HEAD = 32, ROW = 20;

function TableView({ data, selected }: NodeProps<TNode>) {
  const { t, fkCols, refCols, compact, w, dim, hit } = data;
  const cols = compact ? [] : t.columns.filter((c) => c.pk || fkCols.has(c.name) || refCols.has(c.name)).slice(0, 5);
  return (
    <div className={cx("rounded-lg border bg-surface text-[11px] transition-opacity", selected ? "border-brand" : hit ? "border-brand/60" : "border-line", dim && "opacity-25")} style={{ width: w }}>
      <Handle type="target" position={Position.Left} className="!size-1.5 !bg-muted !border-0 !-left-0.5" />
      <div className="flex items-center justify-between gap-2 px-2.5 border-b border-line" style={{ height: HEAD }}>
        <span className="font-mono font-medium text-[12px] truncate">{t.name}</span>
        <span className="text-muted num shrink-0">{t.rows === null ? "" : `${t.rows.toLocaleString()} row${t.rows === 1 ? "" : "s"}`}</span>
      </div>
      <ul className="py-1">
        {cols.map((c) => (
          <li key={c.name} className="flex items-center gap-1.5 px-2.5" style={{ height: ROW }}>
            {c.pk ? <KeyRound size={11} className="text-brand shrink-0" aria-label="primary key" /> : fkCols.has(c.name) ? <Link2 size={11} className="text-muted shrink-0" aria-label="foreign key" /> : <span className="w-[11px] shrink-0" />}
            <span className={cx("font-mono truncate", c.pk && "font-medium")}>{c.name}</span>
            <span className="ml-auto text-muted font-mono text-[10px] shrink-0">{c.type.toLowerCase()}{c.notnull && !c.pk ? "*" : ""}</span>
          </li>
        ))}
        {!compact && t.columns.length > cols.length && <li className="px-2.5 text-muted" style={{ height: ROW }}>+ {t.columns.length - cols.length} more</li>}
      </ul>
      <Handle type="source" position={Position.Right} className="!size-1.5 !bg-muted !border-0 !-right-0.5" />
    </div>
  );
}
function DomainView({ data }: NodeProps<DNode>) {
  return (
    <div className="rounded-2xl border border-dashed border-line" style={{ width: data.w, height: data.h }}>
      <div className="px-4 pt-3 text-xs font-medium text-muted">{data.label} <span className="num">· {data.count} tables</span></div>
    </div>
  );
}
const nodeTypes = { table: TableView, domain: DomainView };
const heightOf = (t: Table, _open: boolean, fkn: number) => HEAD + 8 + (Math.min(5, Math.max(1, fkn + 1)) + (t.columns.length > 5 ? 1 : 0)) * ROW;

const sqlType = (t: string) => t.toLowerCase().replace(/[^a-z0-9_]/g, "") || "text";
/** The visible tables as Mermaid erDiagram text, ready for a report or a README. */
export function toMermaid(tables: Table[], rel: { a: string; ac: string; b: string; bc: string; hard: boolean }[]): string {
  const out = ["erDiagram"];
  for (const r of rel) out.push(`  ${r.b} ||--o{ ${r.a} : "${r.ac}${r.hard ? "" : " (by code)"}"`);
  for (const t of tables) { out.push(`  ${t.name} {`); for (const c of t.columns) out.push(`    ${sqlType(c.type)} ${c.name}${c.pk ? " PK" : ""}`); out.push("  }"); }
  return out.join("\n");
}
const download = (name: string, mime: string, body: string | Blob) => { const a = document.createElement("a"); a.href = typeof body === "string" ? `data:${mime};charset=utf-8,${encodeURIComponent(body)}` : URL.createObjectURL(body); a.download = name; a.click(); };

/** Entity-relationship diagram of the running database. Click a table to open it and light up its neighbours. */
export function SchemaDiagram() {
  const { data, isLoading, isError } = useQuery({ queryKey: ["explain-schema"], queryFn: () => get<SchemaResp>("/api/explain/schema"), staleTime: 60_000, retry: false });
  const { theme } = useTheme();
  const [domain, setDomain] = useState("Detection");
  const [q, setQ] = useState("");
  const [sel, setSel] = useState<string | null>(null);
  const [view, setView] = useSetting<string>("aegis-schema-view", "diagram");
  const [mini, setMini] = useSetting<boolean>("aegis-schema-mini", true);
  const toast = useToast();

  const model = useMemo(() => {
    if (!data) return null;
    const tables = data.tables.filter((t) => domain === "all" || t.domain === domain);
    const names = new Set(tables.map((t) => t.name));
    const rel: { a: string; ac: string; b: string; bc: string; hard: boolean }[] = [
      ...data.tables.flatMap((t) => t.fks.map((f) => ({ a: t.name, ac: f.col, b: f.table, bc: f.to, hard: true }))),
      ...data.logical.map((l) => ({ a: l.from, ac: l.col, b: l.to, bc: l.to_col, hard: false })),
    ].filter((r) => names.has(r.a) && names.has(r.b));
    const fkCols = new Map<string, Set<string>>(), refCols = new Map<string, Set<string>>();
    for (const r of rel) { (fkCols.get(r.a) ?? fkCols.set(r.a, new Set()).get(r.a)!).add(r.ac); (refCols.get(r.b) ?? refCols.set(r.b, new Set()).get(r.b)!).add(r.bc); }
    const neighbours = new Set<string>();
    if (sel) { neighbours.add(sel); for (const r of rel) { if (r.a === sel) neighbours.add(r.b); if (r.b === sel) neighbours.add(r.a); } }
    const needle = q.trim().toLowerCase();
    const matches = (t: Table) => !!needle && (t.name.includes(needle) || t.columns.some((c) => c.name.includes(needle)));

    // Layout depends only on the filter, never on the selection, so clicking a table never makes the diagram jump.
    // "All" is an overview: names only, domains packed into four columns. A single domain shows key columns too.
    const compact = domain === "all";
    const IN_COLS = compact ? 2 : COLS, W = compact ? 208 : TW, GX = compact ? 14 : GAPX, GY = compact ? 12 : GAPY, DGAP = 30;
    const blocks = data.domains.filter((d) => tables.some((t) => t.domain === d)).map((d) => {
      const ts = tables.filter((t) => t.domain === d);
      const rowsH: number[] = [];
      const place = ts.map((t, i) => { const h = compact ? HEAD : heightOf(t, false, fkCols.get(t.name)?.size ?? 0); const r = Math.floor(i / IN_COLS); rowsH[r] = Math.max(rowsH[r] ?? 0, h); return { t, r, c: i % IN_COLS, h }; });
      const offs = rowsH.map((_, i) => rowsH.slice(0, i).reduce((x, h) => x + h + GY, 0));
      return { d, ts, place, offs, w: Math.min(ts.length, IN_COLS) * (W + GX) + GX, h: rowsH.reduce((x, h) => x + h + GY, 0) + 48 };
    });
    const nodes: (TNode | DNode)[] = [];
    const lanes = compact ? 4 : 1;
    const colH = Array(lanes).fill(0), colW = Math.max(...blocks.map((b) => b.w));
    for (const blk of blocks) {
      const lane = colH.indexOf(Math.min(...colH));
      const ox = lane * (colW + DGAP), oy = colH[lane];
      nodes.push({ id: `dom-${blk.d}`, type: "domain", position: { x: ox - GX / 2, y: oy }, data: { label: blk.d, w: blk.w, h: blk.h, count: blk.ts.length }, zIndex: -1, draggable: false, selectable: false, focusable: false });
      for (const p of blk.place) {
        nodes.push({ id: p.t.name, type: "table", position: { x: ox + p.c * (W + GX), y: oy + 40 + blk.offs[p.r] }, zIndex: 1,
          data: { t: p.t, fkCols: fkCols.get(p.t.name) ?? new Set(), refCols: refCols.get(p.t.name) ?? new Set(), compact, w: W, dim: (!!sel && !neighbours.has(p.t.name)) || (!!needle && !matches(p.t)), hit: matches(p.t) } });
      }
      colH[lane] += blk.h + DGAP;
    }
    const edges: Edge[] = rel.map((r, i) => {
      const lit = sel && (r.a === sel || r.b === sel);
      return { id: `${r.a}.${r.ac}>${r.b}.${r.bc}.${i}`, source: r.a, target: r.b, type: "smoothstep", label: lit ? `${r.ac} → ${r.bc}` : undefined, labelStyle: { fontSize: 10, fill: "var(--ink)" }, labelBgStyle: { fill: "var(--surface)" },
        markerEnd: { type: MarkerType.ArrowClosed, width: 14, height: 14, color: lit ? "var(--brand)" : "var(--muted)" },
        style: { stroke: lit ? "var(--brand)" : "var(--muted)", strokeWidth: lit ? 2 : 1, strokeDasharray: r.hard ? undefined : "5 4", opacity: sel && !lit ? 0.12 : 0.8 } };
    });
    return { nodes, edges, rel, tableCount: tables.length };
  }, [data, domain, q, sel]);

  if (isError) return <Empty title="The database diagram is for analysts and administrators" hint="It lists every table and its row count, which is more than a read-only account needs. Ask an administrator for the analyst role." />;
  if (isLoading || !data || !model) return <Skeleton className="h-[560px]" />;
  const t = sel ? data.tables.find((x) => x.name === sel) : undefined;
  const mineRel = t ? model.rel.filter((r) => r.a === t.name || r.b === t.name) : [];

  return (
    <div className="space-y-3">
      <div data-tour="arch-tools" className="flex flex-wrap items-center gap-3">
        <div className="relative"><Search size={14} className="absolute left-3 top-1/2 -translate-y-1/2 text-muted" /><Input aria-label="Find a table or column" placeholder="Find a table or column" value={q} onChange={(e) => setQ(e.target.value)} className="pl-9 w-60 h-8 text-xs" /></div>
        <Segmented size="sm" value={domain} onChange={(v) => { setDomain(v); setSel(null); }} options={[{ value: "all", label: "All" }, ...data.domains.filter((d) => data.tables.some((x) => x.domain === d)).map((d) => ({ value: d, label: d }))]} className="max-w-full overflow-x-auto" />
        <fieldset className="inline-flex rounded-lg border border-line overflow-hidden text-xs"><legend className="sr-only">Schema view</legend>
          <button type="button" onClick={() => setView("diagram")} aria-pressed={view === "diagram"} className={cx("h-8 px-2.5 inline-flex items-center gap-1.5", view === "diagram" ? "bg-brand/12 text-ink font-medium" : "text-muted hover:text-ink")}><Workflow size={13} />Diagram</button>
          <button type="button" onClick={() => setView("table")} aria-pressed={view === "table"} className={cx("h-8 px-2.5 inline-flex items-center gap-1.5 border-l border-line", view === "table" ? "bg-brand/12 text-ink font-medium" : "text-muted hover:text-ink")}><Table2 size={13} />Table</button>
        </fieldset>
        {view === "diagram" && <label className="hidden sm:inline-flex items-center gap-1.5 text-xs text-muted"><input type="checkbox" checked={mini} onChange={(e) => setMini(e.target.checked)} />Mini-map</label>}
        <div className="flex items-center gap-1.5 ml-auto">
          <Button size="sm" variant="ghost" icon={<Download size={13} />} onClick={() => download("aegis-schema.mmd", "text/plain", toMermaid(data.tables.filter((t) => domain === "all" || t.domain === domain), model.rel))}>Mermaid</Button>
          <Button size="sm" variant="ghost" icon={<Download size={13} />} onClick={() => download("aegis-schema.json", "application/json", JSON.stringify({ tables: data.tables.filter((t) => domain === "all" || t.domain === domain), logical: data.logical }, null, 2))}>JSON</Button>
          <Button size="sm" variant="ghost" icon={<Download size={13} />} onClick={async () => {
            try {
              const { toPng } = await import("html-to-image");
              const el = document.querySelector<HTMLElement>(".react-flow__viewport"); if (!el) return;
              const tables = model.nodes.filter((n) => n.type === "domain" || n.type === "table");
              const b = getNodesBounds(tables), w = Math.ceil(b.width + 80), h = Math.ceil(b.height + 80), v = getViewportForBounds(b, w, h, 0.1, 2, 0.05);
              const png = await toPng(el, { skipFonts: true, backgroundColor: theme === "dark" ? "#0c0e13" : "#f7f8fa", width: w, height: h, pixelRatio: 2, style: { width: `${w}px`, height: `${h}px`, transform: `translate(${v.x}px, ${v.y}px) scale(${v.zoom})` } });
              const a = document.createElement("a"); a.href = png; a.download = "aegis-schema.png"; a.click();
            } catch (e) { toast(`Could not draw the image: ${(e as Error).message}`, "error"); }
          }}>PNG</Button>
        </div>
        <span className="text-xs text-muted num w-full sm:w-auto">{model.tableCount} tables · {model.rel.length} relationships · {data.backend}{data.rows_as_of ? ` · counts ${Math.max(0, Math.round(Date.now() / 1000 - data.rows_as_of))} s old` : ""}</span>
      </div>
      <div className="grid lg:grid-cols-[minmax(0,1fr)_300px] gap-3 items-start">
        {view === "table" && (
          <section className="rounded-xl border border-line overflow-auto max-h-[680px]" aria-label="Database tables" tabIndex={0}>
            <table className="w-full text-sm border-collapse">
              <thead className="text-xs text-muted sticky top-0 bg-surface"><tr className="border-b border-line"><th className="px-3 py-2 text-left">Table</th><th className="px-3 py-2 text-left">Area</th><th className="px-3 py-2 text-right">Rows</th><th className="px-3 py-2 text-right">Columns</th><th className="px-3 py-2 text-right">Links</th></tr></thead>
              <tbody className="divide-y divide-line">
                {data.tables.filter((x) => (domain === "all" || x.domain === domain) && (!q || x.name.includes(q.toLowerCase()) || x.columns.some((c) => c.name.includes(q.toLowerCase())))).map((x) => (
                  <tr key={x.name} className={cx(sel === x.name && "bg-brand/10")}>
                    <td className="px-3 py-1.5"><button type="button" onClick={() => setSel((s) => (s === x.name ? null : x.name))} aria-pressed={sel === x.name} className="font-mono text-[13px] hover:text-brand text-left">{x.name}</button></td>
                    <td className="px-3 py-1.5 text-muted">{x.domain}</td><td className="px-3 py-1.5 text-right num">{x.rows?.toLocaleString() ?? "?"}</td>
                    <td className="px-3 py-1.5 text-right num">{x.columns.length}</td><td className="px-3 py-1.5 text-right num">{model.rel.filter((r) => r.a === x.name || r.b === x.name).length}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </section>
        )}
        <div className={cx("h-[460px] sm:h-[680px] rounded-xl border border-line overflow-hidden bg-bg", view === "table" && "hidden")} role="application" aria-label="Database schema diagram. Click a table to inspect it.">
          <ReactFlow key={domain} nodes={model.nodes} edges={model.edges} nodeTypes={nodeTypes} nodesConnectable={false} nodesDraggable colorMode={theme} fitView fitViewOptions={{ padding: 0.03 }} minZoom={0.1} maxZoom={1.6} proOptions={{ hideAttribution: true }}
            onNodeClick={(_, n) => n.type === "table" && setSel((s) => (s === n.id ? null : n.id))} onPaneClick={() => setSel(null)}>
            <AutoFit deps={`${domain}:${model.nodes.length}`} padding={0.04} />
            <Background variant={BackgroundVariant.Dots} gap={18} size={1} />
            <Controls showInteractive={false} />
            {mini && <MiniMap className="!hidden sm:!block" pannable zoomable nodeColor={(n) => (n.type === "domain" ? "transparent" : n.id === sel ? "#7a9bff" : theme === "dark" ? "#3a4152" : "#c3c9d6")} maskColor="color-mix(in srgb, var(--bg) 70%, transparent)" />}
          </ReactFlow>
        </div>
        <aside className="rounded-xl border border-line p-4 text-xs space-y-4 lg:sticky lg:top-24" aria-label="Table details">
          {!t ? (
            <div className="space-y-3 leading-relaxed text-muted">
              <p className="text-sm font-medium text-ink">Read the diagram</p>
              <p>Click a table to open it. Its neighbours stay lit and the rest fade, so you can follow one idea through the data.</p>
              <p className="flex items-center gap-2"><span className="w-8 border-t-2 border-muted" />A foreign key the database enforces.</p>
              <p className="flex items-center gap-2"><span className="w-8 border-t-2 border-dashed border-muted" />A link the code follows but the database does not enforce.</p>
              <p className="flex items-center gap-2"><KeyRound size={12} className="text-brand" />Primary key. <Link2 size={12} className="ml-2" />Foreign key. <span className="font-mono">*</span> required.</p>
              <p>Row counts are live. Table names are real; the diagram is read from the running database each time.</p>
            </div>
          ) : (
            <>
              <div><div className="font-mono text-sm font-semibold break-all">{t.name}</div><div className="mt-1.5 flex gap-1.5 flex-wrap"><Badge>{t.domain}</Badge><Badge className="num">{t.rows?.toLocaleString() ?? "?"} rows</Badge><Badge className="num">{t.columns.length} columns</Badge></div></div>
              <div>
                <div className="font-medium mb-1.5">Links</div>
                {mineRel.length === 0 ? <p className="text-muted">Stands alone: no table points to it and it points to none.</p> : (
                  <ul className="space-y-1.5">{mineRel.map((r, i) => (
                    <li key={i} className="font-mono leading-snug"><button type="button" onClick={() => setSel(r.a === t.name ? r.b : r.a)} className="text-left hover:text-brand"><span className={r.a === t.name ? "font-semibold" : ""}>{r.a}.{r.ac}</span> → <span className={r.b === t.name ? "font-semibold" : ""}>{r.b}.{r.bc}</span></button>{!r.hard && <span className="text-muted font-sans"> (by the code)</span>}</li>
                  ))}</ul>
                )}
              </div>
              <div>
                <div className="font-medium mb-1.5">Columns</div>
                <ul className="divide-y divide-line max-h-64 overflow-y-auto">{t.columns.map((c) => (
                  <li key={c.name} className="flex items-center gap-1.5 py-1 font-mono">{c.pk ? <KeyRound size={11} className="text-brand shrink-0" /> : <span className="w-[11px] shrink-0" />}<span className={c.pk ? "font-semibold" : ""}>{c.name}</span><span className="ml-auto text-muted text-[10px]">{c.type.toLowerCase()}{c.notnull && !c.pk ? "*" : ""}</span></li>
                ))}</ul>
                <p className="text-muted leading-relaxed mt-2 font-sans">Secrets such as keys and passwords are stored sealed or hashed, never as plain text.</p>
              </div>
            </>
          )}
        </aside>
      </div>
    </div>
  );
}
