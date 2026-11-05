import { useMutation, useQuery } from "@tanstack/react-query";
import { Copy, Download, Play, Search } from "lucide-react";
import { useMemo, useState } from "react";
import { get } from "../../lib/api";
import { Badge, Button, cx, Empty, Input, Segmented, Skeleton, useToast } from "../ui";

interface Ep { response_fields?: { name: string; type: string }[]; method: string; path: string; group: string; tag: string; summary: string; role: "public" | "viewer" | "analyst" | "admin"; body: string | null; fields: { name: string; type: string; required: boolean }[]; params: { name: string; in: string; required: boolean }[]; response: string | null }
interface Shape { path: string; type: string }
/** The structure of a real JSON answer, two levels deep: field names and types, so an untyped endpoint can still be explained. */
function shapeOf(v: unknown, path = "", depth = 0, out: Shape[] = []): Shape[] {
  if (out.length > 40) return out;
  if (Array.isArray(v)) { out.push({ path: path || "(list)", type: `list of ${v.length}` }); if (v.length && depth < 2) shapeOf(v[0], `${path}[0]`, depth + 1, out); }
  else if (v && typeof v === "object") {
    for (const [k, x] of Object.entries(v as Record<string, unknown>)) {
      const here = path ? `${path}.${k}` : k;
      if (x && typeof x === "object") { out.push({ path: here, type: Array.isArray(x) ? `list of ${x.length}` : "object" }); if (depth < 2) shapeOf(x, here, depth + 1, out); }
      else out.push({ path: here, type: x === null ? "null" : typeof x });
    }
  }
  return out;
}
interface ApiResp { title: string; count: number; endpoints: Ep[] }

const ROLES = ["public", "viewer", "analyst", "admin"] as const;
const ROLE_FILL: Record<string, string> = { public: "var(--muted)", viewer: "color-mix(in srgb, var(--brand) 35%, var(--surface2))", analyst: "color-mix(in srgb, var(--brand) 65%, var(--surface2))", admin: "var(--brand)" };
const ROLE_NOTE: Record<string, string> = { public: "No sign-in needed (sign-in itself, device ingest, public status page).", viewer: "Any signed-in user.", analyst: "Analysts and administrators; can change data.", admin: "Administrators only." };

const stub = (e: Ep) => {
  const body = e.fields.length ? ` \\\n  -H "content-type: application/json" \\\n  -d '{${e.fields.filter((f) => f.required).map((f) => `"${f.name}": ${f.type === "integer" || f.type === "number" ? 0 : f.type === "boolean" ? "false" : '"…"'}`).join(", ")}}'` : "";
  return `curl -X ${e.method} https://aegis.local${e.path.replace(/\{(\w+)\}/g, "<$1>")} \\\n  -H "authorization: Bearer aeg_…"${body}`;
};

const fetchStub = (e: Ep) => {
  const body = e.fields.filter((f) => f.required).map((f) => `${f.name}: ${f.type === "integer" || f.type === "number" ? 0 : f.type === "boolean" ? "false" : '"…"'}`).join(", ");
  const url = e.path.replace(/\{(\w+)\}/g, "<$1>");
  return ["await fetch(\"" + url + "\", {", `  method: "${e.method}",`, `  headers: { authorization: "Bearer aeg_…"${e.fields.length ? ', "content-type": "application/json"' : ""} },`, ...(e.fields.length ? [`  body: JSON.stringify({ ${body} }),`] : []), "})"].join("\n");
};

/** Every endpoint the server exposes, read from its own route table: who may call it, what it takes and what it returns. */
export function ApiExplorer() {
  const { data, isLoading, isError } = useQuery({ queryKey: ["explain-api"], queryFn: () => get<ApiResp>("/api/explain/api"), staleTime: 60_000, retry: false });
  const [group, setGroup] = useState<string | null>(null);
  const [role, setRole] = useState<string>("all");
  const [q, setQ] = useState("");
  const [all, setAll] = useState(false);
  const [pick, setPick] = useState<Ep | null>(null);
  const [out, setOut] = useState<string>("");
  const [shape, setShape] = useState<Shape[]>([]);
  const toast = useToast();
  const tryIt = useMutation({
    mutationFn: (p: string) => get<unknown>(p),
    onSuccess: (r) => { const s = JSON.stringify(r, null, 2); setOut(s.length > 3500 ? s.slice(0, 3500) + " …truncated" : s); setShape(shapeOf(r)); },
    onError: (e) => setOut(`Error: ${(e as Error).message}`),
  });

  const groups = useMemo(() => {
    const m = new Map<string, Record<string, number>>();
    for (const e of data?.endpoints ?? []) { const g = m.get(e.group) ?? { public: 0, viewer: 0, analyst: 0, admin: 0, total: 0 }; g[e.role]++; g.total++; m.set(e.group, g); }
    return [...m.entries()].sort((a, b) => b[1].total - a[1].total);
  }, [data]);
  const list = useMemo(() => (data?.endpoints ?? []).filter((e) => (!group || e.group === group) && (role === "all" || e.role === role) && (!q || `${e.method} ${e.path} ${e.summary}`.toLowerCase().includes(q.toLowerCase()))), [data, group, role, q]);

  if (isError) return <Empty title="The API map is for analysts and administrators" hint="It lists every endpoint, including the administrator ones, so a read-only account does not see it. Ask an administrator for the analyst role." />;
  if (isLoading || !data) return <Skeleton className="h-[560px]" />;
  const max = Math.max(...groups.map(([, g]) => g.total));
  const canTry = pick && pick.method === "GET" && pick.params.every((p) => !p.required) && !pick.path.includes("{") && pick.role !== "admin" && !/export|download|pdf|package|stream|backup/.test(pick.path);

  return (
    <div className="space-y-4">
      <div className="rounded-xl border border-line p-4">
        <div className="flex flex-wrap items-baseline justify-between gap-2 mb-3">
          <a href="/api/explain/openapi" download="aegis-openapi.json" className="order-last text-xs text-brand hover:underline inline-flex items-center gap-1 ml-auto"><Download size={12} />Download OpenAPI</a>
          <div><span className="text-2xl font-semibold num">{data.count}</span> <span className="text-sm text-muted">endpoints in {groups.length} areas</span></div>
          <div className="flex gap-3 text-[11px] text-muted">{ROLES.map((r) => <span key={r} className="inline-flex items-center gap-1.5"><span className="size-2.5 rounded-sm" style={{ background: ROLE_FILL[r] }} />{r}</span>)}</div>
        </div>
        <ul className="grid sm:grid-cols-2 gap-x-6 gap-y-1">
          {(all ? groups : groups.slice(0, 16)).map(([g, c]) => (
            <li key={g}>
              <button type="button" onClick={() => setGroup(group === g ? null : g)} aria-pressed={group === g} className={cx("w-full flex items-center gap-3 h-7 rounded-md px-2 text-left hover:bg-surface2", group === g && "bg-brand/10")}>
                <span className="w-24 shrink-0 text-xs font-mono truncate">{g}</span>
                <span className="flex-1 h-2 flex rounded-sm overflow-hidden bg-surface2" style={{ maxWidth: `${(c.total / max) * 100}%`, minWidth: 6 }}>
                  {ROLES.map((r) => c[r] > 0 && <span key={r} style={{ width: `${(c[r] / c.total) * 100}%`, background: ROLE_FILL[r] }} />)}
                </span>
                <span className="text-xs num text-muted w-6 text-right">{c.total}</span>
              </button>
            </li>
          ))}
        </ul>
        {groups.length > 16 && <button type="button" onClick={() => setAll((a) => !a)} className="mt-2 text-xs text-brand hover:underline">{all ? "Show the largest 16" : `Show all ${groups.length} areas`}</button>}
      </div>

      <div className="flex flex-wrap items-center gap-3">
        <div className="relative"><Search size={14} className="absolute left-3 top-1/2 -translate-y-1/2 text-muted" /><Input aria-label="Find an endpoint" placeholder="Find an endpoint" value={q} onChange={(e) => setQ(e.target.value)} className="pl-9 w-60 h-8 text-xs" /></div>
        <Segmented size="sm" value={role} onChange={setRole} options={[{ value: "all", label: "Any role" }, ...ROLES.map((r) => ({ value: r, label: r }))]} />
        {(group || role !== "all" || q) && <button type="button" className="text-xs text-brand hover:underline" onClick={() => { setGroup(null); setRole("all"); setQ(""); }}>Clear filters</button>}
        <span className="ml-auto text-xs text-muted num">{list.length} shown</span>
      </div>

      <div className="grid lg:grid-cols-[minmax(0,1fr)_minmax(0,1.1fr)] gap-3 items-start">
        <ul className="rounded-xl border border-line divide-y divide-line max-h-[560px] overflow-y-auto" aria-label="Endpoints">
          {list.slice(0, 300).map((e) => (
            <li key={e.method + e.path}>
              <button type="button" onClick={() => { setPick(e); setOut(""); setShape([]); }} aria-current={pick === e} className={cx("w-full flex items-center gap-2.5 px-3 py-2 text-left hover:bg-surface2", pick === e && "bg-brand/5")}>
                <span className={cx("w-14 shrink-0 text-[11px] font-mono font-semibold", e.method === "GET" ? "text-muted" : e.method === "DELETE" ? "text-crit" : "text-ink")}>{e.method}</span>
                <span className="font-mono text-xs truncate flex-1" title={e.path}>{e.path.replace("/api/", "")}</span>
                <span className="size-2 rounded-sm shrink-0" style={{ background: ROLE_FILL[e.role] }} title={e.role} />
              </button>
            </li>
          ))}
          {list.length === 0 && <li className="p-6 text-sm text-muted text-center">Nothing matches.</li>}
        </ul>

        <div className="rounded-xl border border-line p-5 text-xs space-y-4 lg:sticky lg:top-24">
          {!pick ? <p className="text-muted leading-relaxed text-sm">Choose an endpoint to see who may call it, what it accepts and what it answers. Safe read-only ones can be run from here.</p> : (
            <>
              <div>
                <div className="flex items-center gap-2 flex-wrap"><Badge tone={pick.method === "GET" ? "neutral" : pick.method === "DELETE" ? "crit" : "brand"} className="font-mono">{pick.method}</Badge><Badge>{pick.role === "public" ? "public" : `needs ${pick.role}`}</Badge></div>
                <div className="font-mono text-sm mt-2 break-all">{pick.path}</div>
                <div className="text-muted mt-1">{pick.summary} · {ROLE_NOTE[pick.role]}</div>
              </div>
              {pick.params.length > 0 && <div><div className="font-medium mb-1.5">Parameters</div><ul className="font-mono space-y-1">{pick.params.map((p) => <li key={p.name}>{p.name} <span className="text-muted">in {p.in}{p.required ? ", required" : ""}</span></li>)}</ul></div>}
              {pick.body && (
                <div><div className="font-medium mb-1.5">Request body <span className="font-mono text-muted font-normal">{pick.body}</span></div>
                  <table className="w-full"><tbody className="divide-y divide-line">{pick.fields.map((f) => <tr key={f.name}><td className="py-1 font-mono pr-3">{f.name}</td><td className="py-1 text-muted">{f.type}</td><td className="py-1 text-right text-muted">{f.required ? "required" : "optional"}</td></tr>)}</tbody></table>
                </div>
              )}
              <div><div className="font-medium mb-1.5">Answers with</div><span className="font-mono">{pick.response ?? "JSON (no declared model)"}</span>{!!pick.response_fields?.length && <ul className="font-mono mt-1.5 space-y-0.5">{pick.response_fields.map((f) => <li key={f.name}>{f.name} <span className="text-muted">{f.type}</span></li>)}</ul>}</div>
              <div><div className="font-medium mb-1.5">From a script</div><pre className="term rounded-lg p-3 overflow-x-auto whitespace-pre text-[11px]">{stub(pick)}</pre><div className="mt-2 flex flex-wrap items-center gap-2"><Button size="sm" variant="ghost" icon={<Copy size={12} />} onClick={() => navigator.clipboard.writeText(stub(pick)).then(() => toast("curl command copied", "ok"))}>Copy curl</Button><Button size="sm" variant="ghost" icon={<Copy size={12} />} onClick={() => navigator.clipboard.writeText(fetchStub(pick)).then(() => toast("fetch snippet copied", "ok"))}>Copy fetch</Button></div><p className="text-muted mt-1.5">API tokens are created under Settings and never carry the administrator role.</p></div>
              {canTry && <div><Button size="sm" icon={<Play size={13} />} loading={tryIt.isPending} onClick={() => tryIt.mutate(pick.path)}>Run it now</Button>{shape.length > 0 && <div className="mt-3"><div className="font-medium mb-1.5">Shape of the answer</div><ul className="font-mono space-y-0.5 max-h-40 overflow-y-auto">{shape.map((x) => <li key={x.path}>{x.path} <span className="text-muted">{x.type}</span></li>)}</ul></div>}{out && <pre className="term rounded-lg p-3 mt-2 max-h-64 overflow-auto text-[11px] whitespace-pre-wrap break-words">{out}</pre>}</div>}
            </>
          )}
        </div>
      </div>
    </div>
  );
}
