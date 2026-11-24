import { useQuery } from "@tanstack/react-query";
import { useMemo, useState } from "react";
import { Link } from "react-router";
import { DeviceGlyph, type Led } from "../components/DeviceGlyph";
import { IsoIcon, isoKindFor } from "../components/IsoDevice";
import { Badge, Bar, Card, CardHeader, cx, PageHeader, Reveal, Skeleton, Tabs, type Tone } from "../components/ui";
import { get } from "../lib/api";

type Ctl = { id: string; title: string; level: number; type?: string };
type Asset = { id: number | null; name: string; kind: string; criticality: number; data_class: number; owner: string; note: string };
type Profile = {
  org: { name: string; kind: string; label: string; size: string; blurb: string }; tags: { key: string; label: string }[];
  users: { group: string; role: string; reach: string }[]; accounts: Record<string, number>; systems: string[]; data: string[];
  assets: Asset[]; asset_kinds: Record<string, string>; by_kind: Record<string, number>; from_inventory: boolean; crown: Asset[]; data_classes: Record<string, string>;
  vendors: { name: string; service: string; criticality: number; personal_data: number }[]; processing_records: number; third_parties: number;
};
type DNode = { id: string; label: string; icon: string; zone: string; x: number; y: number; threats: string; controls: Ctl[]; level: number | null; risks: { id: string; title: string; residual: number; band: string }[] };
type Design = {
  zones: { id: string; label: string; x: number; y: number; w: number; h: number; tone: string }[]; nodes: DNode[];
  edges: { n: number; src: string; dst: string; label: string; style: string; path: [number, number][] }[];
  rules: { from: string; to: string; allow: string; why: string }[]; sensors: string[];
  layers: { title: string; chapter: string; text: string; controls: Ctl[] }[]; covered_controls: number; applicable_controls: number;
};
type Principle = {
  key: string; name: string; source: string; statement: string; steps: string[]; owner: string; controls: Ctl[]; laws: { id: string; law: string; ref: string }[];
  coverage: number; status: "met" | "partial" | "gap"; applicable: boolean; live: string | null;
};
type Privacy = { principles: Principle[]; roles: { role: string; duty: string; control: string; title: string; level: number }[]; lifecycle: { stage: string; rule: string; steps: string[] }[]; summary: { met: number; partial: number; gap: number; total: number } };

const LEVEL = ["Not started", "Initial", "Defined", "Managed", "Optimised"];
const levelTone = (l: number): Tone => (l >= 3 ? "low" : l >= 2 ? "med" : "high");
const STATUS: Record<string, [Tone, string]> = { met: ["low", "Met"], partial: ["med", "Partly met"], gap: ["high", "Gap"] };
const ZONE_VAR: Record<string, string> = { neutral: "var(--muted)", brand: "var(--brand)", med: "var(--med)", low: "var(--low)", accent: "var(--accent)", high: "var(--high)", crit: "var(--crit)" };

const CtlBadge = ({ c }: { c: Ctl }) => <Badge tone={levelTone(c.level)}>{c.id} · {LEVEL[c.level]}</Badge>;

export default function Brief() {
  const [tab, setTab] = useState<"profile" | "design" | "privacy">("profile");
  return (
    <div className="space-y-6">
      <PageHeader title="Organisation and design" sub="Who the organisation is, the recommended technical design that protects it, and the privacy principles it follows. Everything below is read from the live assessment, so it changes as the controls do." />
      <Tabs value={tab} onChange={setTab} tabs={[{ id: "profile", label: "Organisation profile" }, { id: "design", label: "Technical design" }, { id: "privacy", label: "Privacy principles" }]} />
      {tab === "profile" && <ProfileTab />}
      {tab === "design" && <DesignTab />}
      {tab === "privacy" && <PrivacyTab />}
    </div>
  );
}

// ------------------------------------------------------------------------------------------ organisation profile
function ProfileTab() {
  const { data: p } = useQuery({ queryKey: ["brief", "profile"], queryFn: () => get<Profile>("/api/brief/profile") });
  if (!p) return <Skeleton className="h-96" />;
  const accounts = Object.entries(p.accounts).map(([r, n]) => `${n} ${r}${n === 1 ? "" : "s"}`).join(", ");
  return (
    <div className="space-y-4">
      <Card className="p-5 space-y-3">
        <div className="flex flex-wrap items-center gap-2"><h2 className="text-lg font-semibold">{p.org.name}</h2><Badge tone="brand">{p.org.label}</Badge><Badge>{p.org.size} organisation</Badge></div>
        <p className="text-sm text-muted max-w-3xl">{p.org.blurb} It keeps personal and business information, lets staff and customers use its services from outside, and depends on cloud services, connected devices, e-mail and online payments. This profile lists those parts so the risks and controls that follow can be tied to something real.</p>
        <div className="flex flex-wrap gap-1.5">{p.tags.map((t) => <Badge key={t.key}>{t.label}</Badge>)}</div>
        <p className="text-xs text-muted">Change what applies on <Link to="/framework/risks" className="text-brand hover:underline">the framework</Link>. Signed-in accounts here: {accounts || "none"}.</p>
      </Card>

      <div className="grid lg:grid-cols-2 gap-4">
        <Card>
          <CardHeader title="Information systems" sub="What the organisation runs day to day" />
          <ul className="px-5 pb-5 space-y-1.5 text-sm">{p.systems.map((s) => <li key={s} className="flex gap-2"><span className="text-brand">•</span>{s}</li>)}</ul>
        </Card>
        <Card>
          <CardHeader title="Information held" sub="The data that makes the systems worth attacking" />
          <ul className="px-5 pb-5 space-y-1.5 text-sm">{p.data.map((s) => <li key={s} className="flex gap-2"><span className="text-brand">•</span>{s}</li>)}</ul>
        </Card>
      </div>

      <Card>
        <CardHeader title="Users" sub="Who uses the systems and how far they reach" />
        <div className="px-5 pb-5 grid sm:grid-cols-2 xl:grid-cols-3 gap-3">
          {p.users.map((u) => (
            <div key={u.group} className="rounded-xl border border-line p-3">
              <div className="flex items-center justify-between gap-2"><span className="font-medium text-sm min-w-0 break-words">{u.group}</span><Badge tone={u.reach === "privileged" ? "high" : u.reach === "internal" ? "neutral" : "accent"} className="shrink-0">{u.reach}</Badge></div>
              <p className="text-xs text-muted mt-1.5">{u.role}</p>
            </div>
          ))}
        </div>
      </Card>

      <Card>
        <CardHeader title="Critical assets" sub={p.from_inventory ? "From your asset inventory: criticality 4 or 5, or restricted data" : "Your inventory is empty, so these are typical for this kind of organisation"} action={<Link to="/assets" className="text-sm text-brand hover:underline">{p.from_inventory ? "Open inventory" : "Add your own"}</Link>} />
        <div className="px-5 pb-5 overflow-x-auto">
          <table className="w-full text-sm min-w-[560px]">
            <thead><tr className="text-left text-xs text-muted border-b border-line"><th className="py-2 pr-3 font-medium">Asset</th><th className="pr-3 font-medium">Type</th><th className="pr-3 font-medium">Criticality</th><th className="pr-3 font-medium">Data class</th><th className="font-medium">Owner</th></tr></thead>
            <tbody>{(p.crown.length ? p.crown : p.assets).map((a) => (
              <tr key={a.id ?? a.name} className="border-b border-line/60 last:border-0 align-top">
                <td className="py-2 pr-3 font-medium min-w-0 break-words">{a.name}</td><td className="pr-3 text-muted">{p.asset_kinds[a.kind] ?? a.kind}</td>
                <td className="pr-3"><div className="flex items-center gap-2 w-28"><div className="flex-1 min-w-0"><Bar value={a.criticality * 20} color={a.criticality >= 4 ? "var(--high)" : "var(--med)"} /></div><span className="num text-xs">{a.criticality}/5</span></div></td>
                <td className="pr-3"><Badge tone={a.data_class >= 3 ? "high" : a.data_class === 2 ? "med" : "neutral"}>{p.data_classes[String(a.data_class)]}</Badge></td><td className="text-muted">{a.owner || "Not assigned"}</td>
              </tr>))}</tbody>
          </table>
        </div>
      </Card>

      <div className="grid sm:grid-cols-3 gap-4">
        <Card className="p-5"><div className="text-xs text-muted">Assets in the inventory</div><div className="text-3xl font-semibold num mt-1">{p.from_inventory ? p.assets.length : 0}</div><div className="text-xs text-muted mt-1">{Object.entries(p.by_kind).map(([k, n]) => `${n} ${(p.asset_kinds[k] ?? k).toLowerCase()}`).join(", ") || "none yet"}</div></Card>
        <Card className="p-5"><div className="text-xs text-muted">Vendors and processors</div><div className="text-3xl font-semibold num mt-1">{p.vendors.length}</div><div className="text-xs text-muted mt-1">{p.third_parties} receive personal data. <Link to="/assets" className="text-brand hover:underline">Vendor register</Link></div></Card>
        <Card className="p-5"><div className="text-xs text-muted">Personal data processing records</div><div className="text-3xl font-semibold num mt-1">{p.processing_records}</div><div className="text-xs text-muted mt-1"><Link to="/privacy" className="text-brand hover:underline">Privacy operations</Link></div></Card>
      </div>
    </div>
  );
}

// ------------------------------------------------------------------------------------------ technical design
const NW = 160, NH = 46;
const size = (n: DNode) => (n.id === "net" ? { w: 84, h: NH } : n.id === "fw" ? { w: 130, h: NH } : n.zone === "mgmt" ? { w: 200, h: NH } : { w: NW, h: NH });
const led = (n: DNode): Led => (n.level == null ? "off" : n.level < 1.5 ? "crit" : n.level < 2.5 ? "warn" : "ok");
const EDGE: Record<string, { color: string; dash?: string }> = { plain: { color: "var(--muted)" }, allow: { color: "var(--low)" }, tap: { color: "var(--accent)", dash: "5 4" } };

function wrap(text: string, max: number) {
  const out: string[] = [];
  let cur = "";
  for (const w of text.split(" ")) { if ((cur + " " + w).trim().length > max && cur) { out.push(cur); cur = w; } else cur = (cur + " " + w).trim(); }
  if (cur) out.push(cur);
  return out.slice(0, 3);
}
function badgePoint(path: [number, number][]): [number, number] {
  let best = 0, at: [number, number] = path[0];
  for (let i = 0; i < path.length - 1; i++) {
    const [x1, y1] = path[i], [x2, y2] = path[i + 1];
    const len = Math.abs(x2 - x1) + Math.abs(y2 - y1);
    if (len > best) { best = len; at = [(x1 + x2) / 2, (y1 + y2) / 2]; }
  }
  return at;
}

function DesignTab() {
  const { data: d } = useQuery({ queryKey: ["brief", "design"], queryFn: () => get<Design>("/api/brief/design") });
  const [sel, setSel] = useState("fw");
  const byId = useMemo(() => Object.fromEntries((d?.nodes ?? []).map((n) => [n.id, n])), [d]);
  if (!d) return <Skeleton className="h-96" />;
  const node = byId[sel];
  return (
    <div className="space-y-4">
      <Card>
        <CardHeader title="Recommended network design" sub="Click any box for its controls and the threats it answers. Box outline shows how well its controls are in place: green is managed, amber defined, red below that." />
        <div className="px-3 pb-4 overflow-x-auto">
          <svg viewBox="0 0 1000 600" className="w-full min-w-[820px] h-auto" role="img" aria-label="Network diagram: internet, firewall, DMZ, server zone, user LAN, IoT zone, guest Wi-Fi, monitoring zone and cloud services">
            <defs>
              {Object.entries(EDGE).map(([k, v]) => <marker key={k} id={`ar-${k}`} viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0 0L10 5L0 10z" fill={v.color} /></marker>)}
            </defs>
            {d.zones.map((z) => (
              <g key={z.id}>
                <rect x={z.x} y={z.y} width={z.w} height={z.h} rx="10" fill={ZONE_VAR[z.tone]} fillOpacity="0.07" stroke={ZONE_VAR[z.tone]} strokeOpacity="0.55" strokeDasharray="4 3" />
                <text x={z.x + 10} y={z.y + 15} fontSize="10.5" fontWeight="600" fill={ZONE_VAR[z.tone]} style={{ letterSpacing: "0.02em" }}>{z.label.toUpperCase()}</text>
              </g>
            ))}
            {d.edges.map((e) => {
              const st = EDGE[e.style];
              return <polyline key={e.n} points={e.path.map((p) => p.join(",")).join(" ")} fill="none" stroke={st.color} strokeWidth="1.6" strokeDasharray={st.dash} markerEnd={`url(#ar-${e.style})`} strokeLinejoin="round" />;
            })}
            {d.nodes.map((n) => {
              const { w, h } = size(n);
              const on = n.id === sel;
              const ring = n.level == null ? "var(--line)" : n.level < 1.5 ? "var(--crit)" : n.level < 2.5 ? "var(--med)" : "var(--low)";
              const lines = wrap(n.label, n.id === "net" ? 12 : n.zone === "mgmt" ? 26 : 20);
              return (
                // biome-ignore lint/a11y/useSemanticElements: an SVG group cannot be a <button>; it has a role, a label, focus and Enter/Space handling
                <g key={n.id} tabIndex={0} role="button" aria-label={`${n.label}. ${n.controls.length} controls.`} aria-pressed={on} className="cursor-pointer outline-none" onClick={() => setSel(n.id)} onKeyDown={(e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); setSel(n.id); } }}>
                  <rect x={n.x} y={n.y} width={w} height={h} rx="8" fill="var(--surface)" stroke={ring} strokeWidth={on ? 3 : 1.6} />
                  <foreignObject x={n.x + 4} y={n.y + 9} width="28" height="28"><div style={{ color: "var(--ink)" }}><DeviceGlyph kind={n.icon} size={28} led={led(n)} blink={false} /></div></foreignObject>
                  <text fontSize="10.5" fill="var(--ink)" fontWeight="500">{lines.map((l, i) => <tspan key={l} x={n.x + 36} y={n.y + h / 2 + (i - (lines.length - 1) / 2) * 12 + 3.5}>{l}</tspan>)}</text>
                </g>
              );
            })}
            {d.edges.map((e) => { const [x, y] = badgePoint(e.path); return (
              <g key={`b${e.n}`} pointerEvents="none"><circle cx={x} cy={y} r="8" fill="var(--surface)" stroke={EDGE[e.style].color} /><text x={x} y={y + 3.5} textAnchor="middle" fontSize="9.5" fontWeight="600" fill="var(--ink)">{e.n}</text></g>); })}
          </svg>
        </div>
        <div className="px-5 pb-4 flex flex-wrap gap-x-5 gap-y-1 text-xs text-muted">
          <span className="flex items-center gap-1.5"><span className="inline-block w-6 border-t-2" style={{ borderColor: "var(--low)" }} />Allowed flow</span>
          <span className="flex items-center gap-1.5"><span className="inline-block w-6 border-t-2 border-dashed" style={{ borderColor: "var(--accent)" }} />Monitoring feed</span>
          <span className="flex items-center gap-1.5"><span className="inline-block w-6 border-t-2" style={{ borderColor: "var(--muted)" }} />Other path</span>
          <span>Numbers match the flow table below. Anything not listed is blocked.</span>
        </div>
      </Card>

      {node && (
        <Card className="p-5 space-y-3" aria-live="polite">
          <div className="flex flex-wrap items-center gap-2"><IsoIcon kind={isoKindFor(node.icon, node.label)} size={64} led={led(node) === "crit" || led(node) === "warn" ? "bad" : "off"} /><h3 className="font-semibold">{node.label}</h3>{node.level != null && <Badge tone={levelTone(Math.round(node.level))}>average level {node.level}</Badge>}</div>
          {node.threats && <p className="text-sm"><b>Defends against:</b> <span className="text-muted">{node.threats}.</span></p>}
          {node.controls.length > 0 ? <div className="flex flex-wrap gap-1.5">{node.controls.map((c) => <span key={c.id} title={c.title}><CtlBadge c={c} /> <span className="text-xs text-muted">{c.title}</span></span>)}</div> : <p className="text-sm text-muted">This is the outside world. The controls start at the firewall.</p>}
          {node.risks.length > 0 && <div className="text-sm"><b>Biggest risks it reduces:</b><ul className="mt-1 space-y-1">{node.risks.map((r) => <li key={r.id} className="text-muted flex gap-2"><Badge tone={r.band === "critical" ? "crit" : r.band === "high" ? "high" : r.band === "medium" ? "med" : "low"} className="shrink-0">{r.band}</Badge><span className="min-w-0 break-words">{r.title} (residual {r.residual})</span></li>)}</ul></div>}
        </Card>
      )}

      <div className="grid lg:grid-cols-2 gap-4">
        {d.layers.map((l) => (
          <Card key={l.title} className="p-5 space-y-2.5">
            <div className="flex items-center justify-between gap-2"><h3 className="font-semibold">{l.title}</h3><Badge className="shrink-0">{l.chapter}</Badge></div>
            <p className="text-sm text-muted">{l.text}</p>
            <ul className="space-y-1">{l.controls.map((c) => <li key={c.id} className="flex items-center gap-2 text-sm"><CtlBadge c={c} /><span className="min-w-0 break-words">{c.title}</span></li>)}</ul>
          </Card>
        ))}
      </div>

      <Card>
        <CardHeader title="Numbered flows on the diagram" sub="What each line means" />
        <ol className="px-5 pb-5 grid md:grid-cols-2 gap-x-6 gap-y-2 text-sm">{d.edges.map((e) => <li key={e.n} className="flex gap-2.5"><span className="num inline-flex items-center justify-center w-5 h-5 rounded-full border border-line text-[11px] shrink-0">{e.n}</span><span className="min-w-0 break-words"><b>{byId[e.src]?.label}</b> to <b>{byId[e.dst]?.label}</b>: <span className="text-muted">{e.label}</span></span></li>)}</ol>
      </Card>

      <Card>
        <CardHeader title="Firewall rules between zones" sub="Default deny. A flow is blocked unless this table allows it." />
        <div className="px-5 pb-5 overflow-x-auto">
          <table className="w-full text-sm min-w-[560px]"><thead><tr className="text-left text-xs text-muted border-b border-line"><th className="py-2 pr-3 font-medium">From</th><th className="pr-3 font-medium">To</th><th className="pr-3 font-medium">Allow</th><th className="font-medium">Why</th></tr></thead>
            <tbody>{d.rules.map((r) => <tr key={`${r.from}${r.to}`} className="border-b border-line/60 last:border-0 align-top"><td className="py-2 pr-3 font-medium capitalize">{r.from}</td><td className="pr-3 capitalize">{r.to}</td><td className="pr-3"><Badge tone={r.allow === "none" ? "high" : "low"}>{r.allow}</Badge></td><td className="text-muted">{r.why}</td></tr>)}</tbody></table>
          <div className="mt-4 text-sm"><b>Where intrusion detection sits</b><ul className="mt-1 space-y-1 text-muted list-disc pl-5">{d.sensors.map((s) => <li key={s}>{s}</li>)}</ul></div>
          <p className="text-xs text-muted mt-3">Compare this design with your own on the <Link to="/network" className="text-brand hover:underline">network map</Link>. {d.covered_controls} of the {d.applicable_controls} controls that apply to this organisation are placed on the diagram; the rest are organisational and sit in the policies and procedures.</p>
        </div>
      </Card>
    </div>
  );
}

// ------------------------------------------------------------------------------------------ privacy principles
function PrivacyTab() {
  const { data: p } = useQuery({ queryKey: ["brief", "privacy"], queryFn: () => get<Privacy>("/api/brief/privacy") });
  const [open, setOpen] = useState<string | null>("notice");
  if (!p) return <Skeleton className="h-96" />;
  const s = p.summary;
  return (
    <div className="space-y-4">
      <Card className="p-5 space-y-2">
        <div className="flex flex-wrap items-center gap-2"><h2 className="font-semibold">How personal data is handled</h2><Badge tone="low">{s.met} met</Badge><Badge tone="med">{s.partial} partly met</Badge><Badge tone="high">{s.gap} gap</Badge></div>
        <p className="text-sm text-muted max-w-3xl">These principles come from India's Digital Personal Data Protection Act, 2023 and the privacy concepts it shares with other laws. Each one says what it means, the steps the organisation follows, who is responsible, and which controls prove it. Status is the average of those controls' levels, so raising a control updates it here.</p>
      </Card>

      <div className="space-y-2">
        {p.principles.filter((x) => x.applicable).map((x) => {
          const [tone, label] = STATUS[x.status];
          const isOpen = open === x.key;
          return (
            <Reveal key={x.key}><Card>
              <button type="button" onClick={() => setOpen(isOpen ? null : x.key)} aria-expanded={isOpen} className="w-full text-left px-5 py-4 flex flex-wrap items-center gap-x-3 gap-y-1.5">
                <span className="font-semibold min-w-0 break-words">{x.name}</span>
                <Badge tone={tone} className="shrink-0">{label}</Badge>
                <span className="text-xs text-muted min-w-0 break-words">{x.source}</span>
                <span className="ml-auto flex items-center gap-2 w-32 shrink-0"><div className="flex-1 min-w-0"><Bar value={x.coverage * 100} color={`var(--${tone})`} /></div><span className="num text-xs">{Math.round(x.coverage * 100)}%</span></span>
              </button>
              {isOpen && (
                <div className="expand-in px-5 pb-5 grid md:grid-cols-2 gap-5 text-sm border-t border-line pt-4">
                  <div className="space-y-3">
                    <p>{x.statement}</p>
                    <div><div className="font-medium">What we do</div><ol className="mt-1 space-y-1 list-decimal pl-5 text-muted">{x.steps.map((t) => <li key={t}>{t}</li>)}</ol></div>
                    <p><b>Responsible:</b> <span className="text-muted">{x.owner}</span></p>
                    {x.live && <p className="text-xs text-muted">Right now: {x.live}.</p>}
                  </div>
                  <div className="space-y-3">
                    <div><div className="font-medium mb-1">Controls that prove it</div><ul className="space-y-1">{x.controls.map((c) => <li key={c.id} className="flex items-center gap-2"><CtlBadge c={c} /><span className="min-w-0 break-words text-muted">{c.title}</span></li>)}</ul></div>
                    {x.laws.length > 0 && <div><div className="font-medium mb-1">Legal basis</div><ul className="space-y-1 text-muted">{x.laws.map((l) => <li key={l.id}>{l.law}, {l.ref}</li>)}</ul></div>}
                    <Link to="/framework/controls" className="inline-block text-brand hover:underline">Rate these controls</Link>
                  </div>
                </div>
              )}
            </Card></Reveal>
          );
        })}
      </div>

      <Card>
        <CardHeader title="Data handling through its life" sub="The rule and the procedure at each stage" />
        <div className="px-5 pb-5 grid md:grid-cols-3 gap-3">
          {p.lifecycle.map((l, i) => (
            <div key={l.stage} className="rounded-xl border border-line p-3">
              <div className="flex items-center gap-2"><span className="num inline-flex items-center justify-center w-5 h-5 rounded-full bg-brand/10 text-brand text-[11px]">{i + 1}</span><span className="font-medium">{l.stage}</span></div>
              <p className="text-xs mt-1.5">{l.rule}</p>
              <ul className="mt-2 space-y-1 text-xs text-muted list-disc pl-4">{l.steps.map((t) => <li key={t}>{t}</li>)}</ul>
            </div>
          ))}
        </div>
      </Card>

      <Card>
        <CardHeader title="Who is responsible" sub="Named roles, with the control that shows each is in place" action={<Link to="/people" className="text-sm text-brand hover:underline">People directory</Link>} />
        <div className="px-5 pb-5 overflow-x-auto">
          <table className="w-full text-sm min-w-[560px]"><thead><tr className="text-left text-xs text-muted border-b border-line"><th className="py-2 pr-3 font-medium">Role</th><th className="pr-3 font-medium">Responsibility</th><th className="font-medium">Evidence</th></tr></thead>
            <tbody>{p.roles.map((r) => <tr key={r.role} className="border-b border-line/60 last:border-0 align-top"><td className="py-2 pr-3 font-medium min-w-0 break-words">{r.role}</td><td className="pr-3 text-muted">{r.duty}</td><td><span className={cx("whitespace-nowrap")}><Badge tone={levelTone(r.level)}>{r.control} · {LEVEL[r.level]}</Badge></span></td></tr>)}</tbody></table>
          <p className="text-xs text-muted mt-3">Privacy policy text, version history and staff acknowledgements are under <Link to="/framework/policies" className="text-brand hover:underline">Policies</Link>. Requests and breach clocks are under <Link to="/privacy" className="text-brand hover:underline">Privacy</Link> and <Link to="/framework/procedures" className="text-brand hover:underline">Procedures</Link>.</p>
        </div>
      </Card>
    </div>
  );
}
