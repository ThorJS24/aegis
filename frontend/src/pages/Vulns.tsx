import { useMutation, useQueryClient } from "@tanstack/react-query";
import { type ColumnDef } from "@tanstack/react-table";
import { ExternalLink, ListPlus, Plus, RefreshCw, Trash2 } from "lucide-react";
import { useMemo, useState } from "react";
import { DataTable } from "../components/DataTable";
import { Badge, Bar, Button, Card, CardHeader, Drawer, Input, Label, Modal, PageHeader, Select, Skeleton, useToast, type Tone } from "../components/ui";
import { del, post, put } from "../lib/api";
import { ago } from "../lib/format";
import { useAssets, useFindings, useSoftware } from "../lib/queries";
import type { Finding, Me, Software } from "../lib/types";

const SEV: Record<string, Tone> = { CRITICAL: "crit", HIGH: "high", MEDIUM: "med", LOW: "low", UNKNOWN: "neutral" };
const EXAMPLES = [["apache", "http_server", "2.4.49"], ["openssl", "openssl", "1.1.1k"], ["nginx", "nginx", "1.18.0"], ["wordpress", "wordpress", "5.8"], ["php", "php", "7.4.3"], ["mysql", "mysql", "5.7.30"]];
const STATUS = [["open", "Open"], ["accepted", "Risk accepted"], ["fixed", "Fixed"], ["false_positive", "False positive"]] as const;

export default function Vulns({ me }: { me: Me }) {
  const qc = useQueryClient();
  const toast = useToast();
  const { data: sw, isLoading } = useSoftware();
  const { data: fx } = useFindings();
  const { data: assets } = useAssets();
  const canAct = me.role !== "viewer";
  const [open, setOpen] = useState(false);
  const [form, setForm] = useState({ vendor: "", product: "", version: "", asset_id: "" });
  const [scanning, setScanning] = useState<{ done: number; total: number; name: string } | null>(null);
  const [detail, setDetail] = useState<Finding | null>(null);
  const refresh = () => { for (const k of ["software", "findings", "assets"]) qc.invalidateQueries({ queryKey: [k] }); };
  const hasSample = (assets?.assets ?? []).some((a) => a.name.endsWith("(sample)"));
  const sample = useMutation({
    mutationFn: () => (hasSample ? del("/api/vulns/sample") : post("/api/vulns/sample")),
    onSuccess: () => { refresh(); toast(hasSample ? "Sample data removed." : "Sample systems and findings loaded. They are labelled sample.", "ok"); }, onError: (e) => toast((e as Error).message, "error"),
  });

  const add = useMutation({
    mutationFn: () => post("/api/vulns/software", { ...form, asset_id: form.asset_id ? Number(form.asset_id) : null }),
    onSuccess: () => { refresh(); setOpen(false); setForm({ vendor: "", product: "", version: "", asset_id: "" }); toast("Software added. Run a scan to look it up in NVD.", "ok"); }, onError: (e) => toast((e as Error).message, "error"),
  });
  const remove = useMutation({ mutationFn: (id: number) => del(`/api/vulns/software/${id}`), onSuccess: refresh, onError: (e) => toast((e as Error).message, "error") });
  const scan = async (items: Software[], force = false) => {
    let fail = "";
    for (let i = 0; i < items.length; i++) {
      setScanning({ done: i, total: items.length, name: items[i].label });
      try { const r = await post<{ total: number; error: string | null }>(`/api/vulns/scan/${items[i].id}${force ? "?force=true" : ""}`); if (r.error) fail = r.error; } catch (e) { fail = (e as Error).message; }
    }
    setScanning(null); refresh();
    fail ? toast(fail, "error") : toast(`Scanned ${items.length} product${items.length > 1 ? "s" : ""}`, "ok");
  };
  const setStatus = useMutation({
    mutationFn: ({ f, status }: { f: Finding; status: Finding["status"] }) => put("/api/vulns/status", { software_id: f.software_id, cve_id: f.id, status, note: "" }),
    onSuccess: refresh, onError: (e) => toast((e as Error).message, "error"),
  });
  const toTask = useMutation({
    mutationFn: (f: Finding) => post("/api/tasks", { title: `Patch ${f.id} in ${f.software}`, detail: `${f.severity} (CVSS ${f.score}). ${f.summary.slice(0, 300)}`, priority: f.severity === "CRITICAL" ? 3 : f.severity === "HIGH" ? 2 : 1 }),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ["tasks"] }); toast("Added to the remediation board", "ok"); }, onError: (e) => toast((e as Error).message, "error"),
  });

  // biome-ignore lint/correctness/useExhaustiveDependencies: deliberate: it runs for the stated trigger only; the other values are read fresh when it fires, or are stable handlers
  const swCols = useMemo<ColumnDef<Software>[]>(() => [
    { accessorKey: "label", header: "Software", cell: (c) => <div><div className="font-medium">{c.row.original.label}</div><div className="font-mono text-xs text-muted">{c.row.original.vendor}:{c.row.original.product}:{c.row.original.version}</div></div> },
    { accessorKey: "asset_name", header: "Asset", cell: (c) => c.getValue() || <span className="text-muted">Not linked</span> },
    { accessorKey: "cve_count", header: "CVEs", cell: (c) => (c.getValue() == null ? <span className="text-muted">Not scanned</span> : <span className="num">{c.getValue<number>()}</span>) },
    { accessorKey: "scanned", header: "Last scan", cell: (c) => (c.getValue() ? <span className="text-muted">{ago(c.getValue<number>())}</span> : "–") },
    { id: "act", header: "", enableSorting: false, cell: (c) => canAct && (
      <div className="flex gap-1 justify-end"><Button size="sm" icon={<RefreshCw size={12} />} disabled={!!scanning} onClick={() => scan([c.row.original], c.row.original.scanned !== null)}>{c.row.original.scanned ? "Rescan" : "Scan"}</Button>
        <button type="button" aria-label={`Remove ${c.row.original.label}`} onClick={() => confirm(`Remove ${c.row.original.label}?`) && remove.mutate(c.row.original.id)} className="size-8 grid place-items-center rounded-lg text-muted hover:text-crit hover:bg-crit/10"><Trash2 size={14} /></button></div>) },
  ], [canAct, scanning]); // eslint-disable-line react-hooks/exhaustive-deps

  // biome-ignore lint/correctness/useExhaustiveDependencies: deliberate: it runs for the stated trigger only; the other values are read fresh when it fires, or are stable handlers
  const fCols = useMemo<ColumnDef<Finding>[]>(() => [
    { accessorKey: "severity", header: "Severity", cell: (c) => <Badge tone={SEV[c.getValue<string>()] ?? "neutral"} className="capitalize">{c.getValue<string>().toLowerCase()}</Badge> },
    { accessorKey: "id", header: "CVE", cell: (c) => <span className="font-mono text-xs">{c.getValue<string>()}</span> },
    { accessorKey: "score", header: "CVSS", cell: (c) => <span className="num font-medium">{c.getValue<number | null>() ?? "–"}</span> },
    { accessorKey: "priority", header: "Priority", cell: (c) => <span className="num">{c.getValue<number>()}</span> },
    { accessorKey: "software", header: "Software" },
    { accessorKey: "asset", header: "Asset", cell: (c) => c.getValue() || <span className="text-muted">–</span> },
    { accessorKey: "published", header: "Published", cell: (c) => <span className="text-muted num">{c.getValue<string>()}</span> },
    { accessorKey: "status", header: "Status", cell: (c) => (
      // biome-ignore lint/a11y/noStaticElementInteractions: this wrapper only stops the click reaching the row, so choosing a status does not also open the row
      <div role="presentation" onClick={(e) => e.stopPropagation()}><Select value={c.getValue<string>()} disabled={!canAct} onChange={(e) => setStatus.mutate({ f: c.row.original, status: e.target.value as Finding["status"] })} className="h-7 w-36 text-xs" aria-label={`Status of ${c.row.original.id}`}>{STATUS.map(([k, v]) => <option key={k} value={k}>{v}</option>)}</Select></div>) },
  ], [canAct]); // eslint-disable-line react-hooks/exhaustive-deps

  const s = fx?.summary;
  return (
    <div className="space-y-6">
      <PageHeader title="Vulnerability management" sub="List the software you run and match it against the NIST National Vulnerability Database (NVD). Findings are ranked by severity and by how much the affected asset matters, then turned into work on the remediation board."
        actions={canAct && <>{me.role === "admin" && <Button variant="ghost" loading={sample.isPending} onClick={() => sample.mutate()}>{hasSample ? "Remove sample data" : "Load sample data"}</Button>}<Button variant="outline" icon={<RefreshCw size={14} />} disabled={!sw?.length || !!scanning} onClick={() => scan(sw!)}>Scan all</Button><Button variant="primary" icon={<Plus size={15} />} onClick={() => setOpen(true)}>Add software</Button></>} />
      {scanning && <Card className="p-4"><div className="flex justify-between text-sm mb-2"><span>Looking up {scanning.name} in NVD…</span><span className="text-muted num">{scanning.done} of {scanning.total}</span></div><Bar value={(scanning.done / scanning.total) * 100} /><p className="text-xs text-muted mt-2">NVD allows 5 requests per 30 seconds without an API key, so each lookup takes a few seconds. Results are cached for 24 hours.</p></Card>}
      <div className="grid grid-cols-2 lg:grid-cols-5 gap-4">
        {([["Open findings", s?.open, ""], ["Critical", s?.critical, "text-crit"], ["High", s?.high, "text-high"], ["Medium", s?.medium, "text-med"], ["Low", s?.low, "text-low"]] as const).map(([k, v, c]) => (
          <Card key={k} className="p-4"><div className="text-xs text-muted">{k}</div><div className={`text-2xl font-semibold num mt-1 ${c}`}>{v ?? "–"}</div></Card>
        ))}
      </div>
      <Card>
        <CardHeader title="Software inventory" sub="Products are identified by their CPE name (vendor : product : version), as used by NVD." />
        {isLoading ? <div className="p-5 pt-0"><Skeleton className="h-28" /></div> : <div className="border-t border-line"><DataTable columns={swCols} data={sw ?? []} searchPlaceholder="Search software" pageSize={8} empty={{ title: "No software yet", hint: "Add the main products you run, for example the web server, database and CMS." }} /></div>}
      </Card>
      <Card>
        <CardHeader title="Findings" sub="Sorted by priority = CVSS score weighted by asset criticality. Click a row for details." />
        <div className="border-t border-line"><DataTable columns={fCols} data={fx?.findings ?? []} onRowClick={setDetail} searchPlaceholder="Search CVE, software, asset" exportName="vulnerability-findings" initialSort={[{ id: "priority", desc: true }]} pageSize={12}
          initialHidden={{ published: false }} empty={{ title: "No findings yet", hint: "Scan a product to see its known vulnerabilities. A product with no CVEs for that exact version shows nothing here." }} /></div>
      </Card>
      <p className="text-xs text-muted">Source: NVD CVE API 2.0 (nvd.nist.gov), listed as reference R2 in the course syllabus. Matching is by CPE name, so an uncommon or custom build may not match. A finding means the version is affected by a published CVE, not that it has been exploited here.</p>

      <Drawer open={!!detail} onClose={() => setDetail(null)} title={detail?.id ?? ""} sub={detail ? `${detail.software}${detail.asset ? ` · ${detail.asset}` : ""}` : ""} width={560}>
        {detail && (
          <div className="space-y-5">
            <div className="flex items-center gap-2 flex-wrap"><Badge tone={SEV[detail.severity] ?? "neutral"} className="capitalize">{detail.severity.toLowerCase()}</Badge><span className="text-sm num font-semibold">CVSS {detail.score ?? "–"}</span><Badge>Priority {detail.priority}</Badge><span className="text-xs text-muted">published {detail.published}</span></div>
            <p className="text-sm leading-relaxed">{detail.summary}</p>
            {detail.vector && <div><div className="text-xs text-muted mb-1">Vector</div><code className="font-mono text-xs break-all">{detail.vector}</code></div>}
            {detail.cwe.length > 0 && <div className="text-sm"><span className="text-muted">Weakness: </span>{detail.cwe.join(", ")}</div>}
            <div className="flex gap-2 flex-wrap">
              {canAct && <Button variant="primary" icon={<ListPlus size={14} />} onClick={() => toTask.mutate(detail)} loading={toTask.isPending}>Add to remediation board</Button>}
              <a href={`https://nvd.nist.gov/vuln/detail/${encodeURIComponent(detail.id)}`} target="_blank" rel="noreferrer noopener"><Button icon={<ExternalLink size={14} />}>Open in NVD</Button></a>
            </div>
            {detail.refs.length > 0 && <div><div className="text-xs text-muted mb-1.5">References</div><ul className="space-y-1 text-xs font-mono break-all text-muted">{detail.refs.map((r) => <li key={r}>{r}</li>)}</ul></div>}
          </div>
        )}
      </Drawer>

      <Modal open={open} onClose={() => setOpen(false)} title="Add software" width={520}>
        <form onSubmit={(e) => { e.preventDefault(); add.mutate(); }} className="space-y-4">
          <div><div className="text-xs text-muted mb-1.5">Quick examples</div><div className="flex flex-wrap gap-1.5">{EXAMPLES.map(([v, p, ver]) => <button type="button" key={p + ver} onClick={() => setForm({ ...form, vendor: v, product: p, version: ver })} className="px-2 h-7 rounded-md border border-line bg-surface2 text-xs hover:bg-surface">{p} {ver}</button>)}</div></div>
          <div className="grid grid-cols-3 gap-3">
            <div><Label htmlFor="sv">Vendor</Label><Input id="sv" value={form.vendor} onChange={(e) => setForm({ ...form, vendor: e.target.value })} placeholder="apache" maxLength={64} required /></div>
            <div><Label htmlFor="sp2">Product</Label><Input id="sp2" value={form.product} onChange={(e) => setForm({ ...form, product: e.target.value })} placeholder="http_server" maxLength={64} required /></div>
            <div><Label htmlFor="sver">Version</Label><Input id="sver" value={form.version} onChange={(e) => setForm({ ...form, version: e.target.value })} placeholder="2.4.49" maxLength={64} required /></div>
          </div>
          <div><Label htmlFor="sa" hint="so priority reflects how much it matters">Runs on asset</Label><Select id="sa" value={form.asset_id} onChange={(e) => setForm({ ...form, asset_id: e.target.value })}><option value="">Not linked</option>{assets?.assets.map((a) => <option key={a.id} value={a.id}>{a.name} (criticality {a.criticality})</option>)}</Select></div>
          <p className="text-xs text-muted">Use the names NVD uses (lower case, underscores). Search the CPE dictionary at nvd.nist.gov if unsure.</p>
          <div className="flex justify-end gap-2"><Button type="button" variant="ghost" onClick={() => setOpen(false)}>Cancel</Button><Button type="submit" variant="primary" loading={add.isPending}>Add</Button></div>
        </form>
      </Modal>
    </div>
  );
}
