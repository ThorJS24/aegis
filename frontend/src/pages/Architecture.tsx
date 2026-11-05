import { useQuery } from "@tanstack/react-query";
import { BrainCircuit, Cog, Container, Database, KeyRound, Lock, Monitor, Play, Plug, Radio, ShieldHalf, type LucideIcon } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { useSearchParams } from "react-router";
import { ApiExplorer } from "../components/arch/ApiExplorer";
import { AuthPanel, BusPanel, CryptoPanel, EnginePanel, MlPanel, StorePanel, UiPanel } from "../components/arch/Panels";
import { SchemaDiagram, type SchemaResp } from "../components/arch/SchemaDiagram";
import { ShieldPipeline } from "../components/arch/ShieldPipeline";
import { Button, Card, cx, PageHeader } from "../components/ui";
import { get } from "../lib/api";
import { useAuth } from "../lib/state";
import { fitLine } from "../lib/textfit";

interface LiveResp { ts: number; shield: { requests: number; blocked_ip: number; rate_limited: number; ids_blocked: number; too_large: number }; queue: number; queue_max: number; stream: number; scope?: string; workers?: number }
type Key = "ui" | "shield" | "api" | "auth" | "engines" | "ml" | "crypto" | "db" | "bus" | "store";
interface N { id: Key; title: string; sub: string; icon: LucideIcon; x: number; y: number; head: string; blurb: string }
const NW = 142, NH = 58;
const NODES: N[] = [
  { id: "ui", title: "Browser app", sub: "React 19 · TypeScript", icon: Monitor, x: 90, y: 200, head: "Browser app", blurb: "A single-page app. It holds no secrets and enforces nothing; every rule that matters is checked again on the server." },
  { id: "shield", title: "Shield", sub: "request firewall", icon: ShieldHalf, x: 265, y: 200, head: "The request shield", blurb: "The first code every request meets. It blocks, limits and inspects before any endpoint runs, then adds hardening headers on the way out." },
  { id: "api", title: "API", sub: "FastAPI · Pydantic", icon: Plug, x: 440, y: 200, head: "The API", blurb: "Typed endpoints grouped by area. This list is read from the server's own route table, so it cannot drift from the code." },
  { id: "auth", title: "Identity", sub: "MFA · sessions · roles", icon: KeyRound, x: 620, y: 70, head: "Identity and access", blurb: "Who you are, how you proved it, and what you may do. Each endpoint names the lowest role allowed to call it." },
  { id: "engines", title: "Engines", sub: "risk · SIEM · legal", icon: Cog, x: 620, y: 200, head: "The engines", blurb: "The domain logic. They share one database and talk to each other: an alert raises a risk, an incident starts a legal clock." },
  { id: "ml", title: "ML models", sub: "scikit-learn", icon: BrainCircuit, x: 620, y: 330, head: "Detection models", blurb: "Anomaly and classification models scored beside the rules, with their held-out numbers on show." },
  { id: "crypto", title: "Cryptography", sub: "AES-GCM · Ed25519", icon: Lock, x: 810, y: 70, head: "Cryptography", blurb: "Three key files and a handful of well-known constructions, each used for one job." },
  { id: "db", title: "Database", sub: "SQLite / PostgreSQL", icon: Database, x: 810, y: 170, head: "The database", blurb: "Every table and relationship in the running database. Click a table to follow its links." },
  { id: "bus", title: "Live feed", sub: "server-sent events", icon: Radio, x: 810, y: 260, head: "Real-time feed", blurb: "How a new event reaches every open browser within a second." },
  { id: "store", title: "Deployment", sub: "single box or Docker", icon: Container, x: 440, y: 335, head: "Deployment", blurb: "The same code runs on one laptop or as several workers in front of PostgreSQL and Redis." },
];
const EDGES: [Key, Key, boolean?][] = [["ui", "shield"], ["shield", "api"], ["api", "auth"], ["api", "engines"], ["engines", "ml"], ["engines", "db"], ["engines", "bus"], ["auth", "crypto"], ["auth", "db"], ["crypto", "db", true], ["store", "api", true]];
const TRACE: Key[] = ["ui", "shield", "api", "auth", "engines", "db", "bus", "ui"];
const by = new Map(NODES.map((n) => [n.id, n]));
const TEXT_W = NW - 36 - 8; // room left for text beside the icon

function anchor(a: N, b: N) {
  const dx = b.x - a.x, dy = b.y - a.y;
  const t = Math.min((NW / 2) / Math.abs(dx || 1e-6), (NH / 2) / Math.abs(dy || 1e-6));
  return { x: a.x + dx * t, y: a.y + dy * t };
}
const reduced = () => typeof matchMedia === "function" && matchMedia("(prefers-reduced-motion: reduce)").matches;

/** The whole system on one page. Every box opens the real thing behind it: live schema, route table, request pipeline. */
export default function Architecture() {
  const [sp, setSp] = useSearchParams();
  const open = (sp.get("open") as Key) || "db";
  const node = by.get(open) ?? by.get("db")!;
  const [trace, setTrace] = useState(-1);
  const timer = useRef(0);
  const schema = useQuery({ queryKey: ["explain-schema"], queryFn: () => get<SchemaResp>("/api/explain/schema"), staleTime: 60_000 });
  const api = useQuery({ queryKey: ["explain-api"], queryFn: () => get<{ count: number }>("/api/explain/api"), staleTime: 60_000 });
  const me = useAuth().data;
  const analyst = !!me && me.role !== "viewer";
  const gauge = useQuery({ queryKey: ["explain-live"], queryFn: () => get<LiveResp>("/api/explain/live"), refetchInterval: 2000, enabled: analyst });
  const prev = useRef<LiveResp | null>(null);
  const [rate, setRate] = useState<{ rps: number; blocked: number; queue: number; streams: number; scope: string; workers: number } | null>(null);
  const [rtt, setRtt] = useState<number | null>(null);
  useEffect(() => {
    const d = gauge.data; if (!d) return;
    const p = prev.current;
    const blocked = (x: LiveResp) => x.shield.blocked_ip + x.shield.rate_limited + x.shield.ids_blocked + x.shield.too_large;
    if (p && d.ts > p.ts) setRate({ rps: Math.round(((d.shield.requests - p.shield.requests) / (d.ts - p.ts)) * 10) / 10, blocked: blocked(d), queue: d.queue, streams: d.stream, scope: d.scope ?? "this process", workers: d.workers ?? 1 });
    prev.current = d;
  }, [gauge.data]);
  const live: Partial<Record<Key, string>> = {
    db: schema.data ? `${schema.data.tables.length} tables · ${schema.data.backend}` : undefined, api: rate ? `${api.data?.count ?? "…"} endpoints · ${rate.rps}/s` : api.data ? `${api.data.count} endpoints` : undefined,
    shield: rate ? `${rate.rps} req/s · ${rate.blocked} blocked` : undefined, bus: rate ? `${rate.streams} listening · queue ${rate.queue}` : undefined,
  };
  const busy = (rate?.rps ?? 0) > 0.2;
  // Long gauge text shrinks a little, then is cut with an ellipsis, so it never leaves its box.
  const t1 = (n: N) => fitLine(n.title, TEXT_W, 12.5, 10, 600);
  const t2 = (n: N) => fitLine(live[n.id] ?? n.sub, TEXT_W, 9.5, 8, 400);

  useEffect(() => () => window.clearTimeout(timer.current), []);
  const play = () => {
    window.clearTimeout(timer.current);
    setRtt(null);
    const t0 = performance.now();
    get("/api/meta").then(() => setRtt(Math.round(performance.now() - t0))).catch(() => setRtt(null)); // a real request, so the number below is real
    let k = 0;
    const step = () => { setTrace(k); k++; if (k < TRACE.length) timer.current = window.setTimeout(step, reduced() ? 150 : 520); else timer.current = window.setTimeout(() => setTrace(-1), 900); };
    step();
  };
  const lit = trace >= 0 ? new Set(TRACE.slice(0, trace + 1)) : null;
  const litEdge = (a: Key, b: Key) => trace > 0 && TRACE.slice(0, trace + 1).some((k, i) => i > 0 && TRACE[i - 1] === a && k === b);

  const panel = {
    db: <SchemaDiagram />, api: <ApiExplorer />, shield: <ShieldPipeline />, crypto: <CryptoPanel />, ml: <MlPanel />, bus: <BusPanel />, ui: <UiPanel />, engines: <EnginePanel />, store: <StorePanel />, auth: <AuthPanel />,
  }[node.id];

  return (
    <div className="space-y-6">
      <div data-tour="arch-head"><PageHeader title="Tech stack" sub="The whole system as one diagram. Click a box to open what is really behind it: the live database schema, every API endpoint, the request shield, the keys." actions={<Button variant="primary" size="sm" icon={<Play size={13} />} onClick={play}>Trace a request</Button>} /></div>
      <Card className="p-3 sm:p-5" data-tour="arch-map">
        <p className="sm:hidden text-sm text-muted leading-relaxed p-2">The system diagram needs a wider screen. On a phone, pick a layer below; each opens the same live detail.</p>
        {/* biome-ignore lint/a11y/useSemanticElements: an SVG diagram: its boxes are focusable groups acting as buttons, which have no native SVG equivalent */}
        <svg viewBox="0 0 900 410" className="hidden sm:block w-full h-auto" role="group" aria-label="System architecture. Each box is a button that opens details below.">
          <defs><marker id="arrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto"><path d="M0 1l8 4-8 4z" fill="var(--muted)" /></marker><marker id="arrow-on" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto"><path d="M0 1l8 4-8 4z" fill="var(--brand)" /></marker></defs>
          {EDGES.map(([a, b, dashed]) => {
            const A = by.get(a)!, B = by.get(b)!, p = anchor(A, B), q = anchor(B, A), on = litEdge(a, b);
            return <path key={a + b} d={`M${p.x},${p.y} L${q.x},${q.y}`} stroke={on ? "var(--brand)" : "var(--muted)"} strokeWidth={on ? 2.25 : 1.25} strokeDasharray={dashed ? "4 4" : undefined} fill="none" markerEnd={`url(#${on ? "arrow-on" : "arrow"})`} opacity={on || trace < 0 ? 1 : 0.35} className={busy && !dashed && ((a === "ui" && b === "shield") || (a === "shield" && b === "api") || (a === "api" && b === "engines")) ? "flow" : undefined} />;
          })}
          <path d={`M810,289 L810,392 L90,392 L90,229`} fill="none" stroke={trace === TRACE.length - 1 ? "var(--brand)" : "var(--muted)"} strokeWidth="1.25" strokeDasharray="4 4" markerEnd="url(#arrow)" opacity={0.7} />
          <text x="450" y="386" textAnchor="middle" fontSize="10" fill="var(--muted)">live updates flow back to every open page</text>
          {NODES.map((n) => {
            const sel = n.id === node.id, on = lit?.has(n.id), I = n.icon;
            return (
              // biome-ignore lint/a11y/useSemanticElements: an SVG diagram: its boxes are focusable groups acting as buttons, which have no native SVG equivalent
              <g key={n.id} data-node={n.id} role="button" tabIndex={0} aria-pressed={sel} aria-label={`${n.title}: ${n.sub}`} className="cursor-pointer outline-none group"
                onClick={() => setSp({ open: n.id }, { replace: true })} onKeyDown={(e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); setSp({ open: n.id }, { replace: true }); } }}>
                <rect x={n.x - NW / 2} y={n.y - NH / 2} width={NW} height={NH} rx="10" fill={sel ? "color-mix(in srgb, var(--brand) 8%, var(--surface))" : "var(--surface)"} stroke={sel || on ? "var(--brand)" : "var(--line)"} strokeWidth={sel || on ? 2 : 1} className="group-hover:stroke-[var(--brand)] group-focus-visible:stroke-[var(--brand)]" style={{ transition: "stroke 0.2s" }} />
                <g transform={`translate(${n.x - NW / 2 + 11},${n.y - 9})`} color={sel || on ? "var(--brand)" : "var(--muted)"}><I size={18} /></g>
                <title>{`${n.title}: ${live[n.id] ?? n.sub}`}</title>
                <text x={n.x - NW / 2 + 36} y={n.y - 3} fontSize={t1(n).size} fontWeight="600" fill="var(--ink)">{t1(n).text}</text>
                <text x={n.x - NW / 2 + 36} y={n.y + 12} fontSize={t2(n).size} fill="var(--muted)">{t2(n).text}</text>
              </g>
            );
          })}
        </svg>
        <p className="text-xs text-muted px-2 pt-1" aria-live="polite">{rtt !== null ? `A real request to the API just took ${rtt} ms end to end. ` : ""}{analyst ? (rate ? `Gauges cover ${rate.scope === "all workers" ? `all ${rate.workers} workers` : "this server process"} and refresh every 2 seconds. Arrows move while traffic is flowing.` : "Reading gauges…") : "Live gauges are shown to analysts and administrators."}</p>
      </Card>

      <section aria-labelledby="arch-h" data-tour="arch-detail" className="space-y-4">
        <div className="flex flex-wrap items-center gap-2" role="tablist" aria-label="Layers">
          {NODES.map((n) => <button type="button" key={n.id} role="tab" aria-selected={n.id === node.id} onClick={() => setSp({ open: n.id }, { replace: true })} className={cx("h-8 px-3 rounded-lg border text-xs font-medium", n.id === node.id ? "border-brand bg-brand/10 text-ink" : "border-line text-muted hover:text-ink hover:bg-surface2")}>{n.title}</button>)}
        </div>
        <div>
          <h2 id="arch-h" className="text-lg font-semibold tracking-tight">{node.head}</h2>
          <p className="text-sm text-muted mt-1 max-w-3xl leading-relaxed">{node.blurb}</p>
        </div>
        {panel}
      </section>
    </div>
  );
}
