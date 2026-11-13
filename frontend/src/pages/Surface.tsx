import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Check, Copy, Download, Globe, Play, ShieldCheck, Square, Trash2 } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { Badge, Bar, Button, Card, CardHeader, cx, Empty, Input, Label, PageHeader, Segmented, Stat, Tabs, useToast } from "../components/ui";
import { del, get, post } from "../lib/api";
import { ago, dateTime } from "../lib/format";
import type { Me } from "../lib/types";

interface Methods { dns: { type: string; name: string; value: string }; file: { url: string; content: string }; meta: { tag: string } }
interface Domain { domain: string; verified: number | null; method: string | null; added: number; methods: Methods }
interface DemoTarget { domain: string; about: string }
interface Sub { name: string; first_seen: string; issuers: string[]; certs: number; a: string[]; aaaa: string[]; cname: string[]; flags: string[]; live: boolean }
interface Web { host: string; reachable: boolean; scheme: string; status: number; title: string; server: string; powered_by: string; tech: string[]; headers_present: string[]; headers_missing: string[]; tls: { issuer: string; subject: string; days_left: number | null } | null; tls_error: string; redirect: string; forms: number; login_form: boolean; links: number; error?: string }
interface Found { path: string; status: number; what: string; severity: string; length: number; type: string; redirect: string }
interface Finding { severity: string; title: string; fix: string; hosts?: string[] }
interface Result {
  domain: string; mode: string; subdomains: Sub[]; certificates: number; truncated: boolean; wildcards: string[]; web: Web[]; paths: { host: string; found: Found[]; catch_all?: boolean; error: string }[];
  gathered: Record<string, { disallowed: string[]; sitemaps: string[]; security_contact: string; security_expires: string }>; findings: Finding[];
  summary: { subdomains: number; live: number; web_hosts: number; paths_found: number; technologies: [string, number][]; issuers: [string, number][]; severity: Record<string, number>; addresses: string[] };
}
interface Scan { id: string; domain: string; mode: string; state: string; stage: string; progress: number; started: number; finished: number | null; error: string; summary: Result["summary"] | null; result?: Result | null }
const TONE: Record<string, "crit" | "high" | "med" | "low" | "neutral"> = { critical: "crit", high: "high", medium: "med", low: "low", info: "neutral" };

function copy(text: string, toast: ReturnType<typeof useToast>) { navigator.clipboard?.writeText(text).then(() => toast("Copied.", "ok")).catch(() => toast("Select and copy it by hand.", "info")); }
function csv(rows: string[][]) { return rows.map((r) => r.map((c) => `"${String(c).replace(/"/g, '""')}"`).join(",")).join("\n"); }
function save(name: string, text: string, type: string) { const a = document.createElement("a"); a.href = URL.createObjectURL(new Blob([text], { type })); a.download = name; a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 2000); }

/** What an attacker would learn about this organisation from outside, found the way they would find it: certificate logs, DNS, then the sites themselves. */
export default function Surface({ me }: { me: Me }) {
  const qc = useQueryClient();
  const toast = useToast();
  const canAct = me.role !== "viewer";
  const { data: doms } = useQuery({ queryKey: ["recon-domains"], queryFn: () => get<{ domains: Domain[]; demo_targets: DemoTarget[] }>("/api/recon/domains") });
  const { data: hist } = useQuery({ queryKey: ["recon-scans"], queryFn: () => get<{ scans: Scan[] }>("/api/recon/scans"), refetchInterval: 8000 });
  const [newDomain, setNewDomain] = useState("");
  const [target, setTarget] = useState("");
  const [mode, setMode] = useState<"passive" | "full">("passive");
  const [paths, setPaths] = useState(true);
  const [sel, setSel] = useState<string | null>(null);
  const [tab, setTab] = useState<"findings" | "subs" | "web" | "paths" | "know">("findings");
  const [liveOnly, setLiveOnly] = useState(false);
  const [proofMethod, setProofMethod] = useState<"dns" | "file" | "meta">("dns");
  const demoTargets = doms?.demo_targets ?? [];
  const targetNorm = target.trim().toLowerCase();
  const isDemo = demoTargets.some((t) => t.domain === targetNorm);
  const demoAbout = demoTargets.find((t) => t.domain === targetNorm)?.about;
  const verified = (doms?.domains ?? []).find((d) => d.domain === targetNorm)?.verified;
  const verifiedOrDemo = !!verified || isDemo;
  const fail = (e: unknown) => toast((e as Error).message, "error");
  const refresh = () => { qc.invalidateQueries({ queryKey: ["recon-domains"] }); qc.invalidateQueries({ queryKey: ["recon-scans"] }); };
  const add = useMutation({ mutationFn: () => post<Domain>("/api/recon/domains", { domain: newDomain }), onSuccess: (d) => { setNewDomain(""); setTarget(d.domain); refresh(); toast("Added. Publish one of the three proofs shown, then press Check now.", "info"); }, onError: fail });
  const check = useMutation({ mutationFn: (d: string) => post(`/api/recon/domains/${d}/verify`), onSuccess: () => { refresh(); toast("Verified. Full scans are now allowed for this domain.", "ok"); }, onError: fail });
  const drop = useMutation({ mutationFn: (d: string) => del(`/api/recon/domains/${d}`), onSuccess: refresh, onError: fail });
  const run = useMutation({ mutationFn: () => post<{ id: string }>("/api/recon/scan", { domain: target, mode, paths }), onSuccess: (r) => { setSel(r.id); setTab("findings"); refresh(); }, onError: fail });
  const stop = useMutation({ mutationFn: (id: string) => post(`/api/recon/scans/${id}/cancel`), onError: fail });
  const { data: scan } = useQuery({
    queryKey: ["recon-scan", sel], enabled: !!sel, refetchInterval: (q) => ((q.state.data as Scan | undefined)?.state === "running" || !q.state.data ? 1500 : false),
    queryFn: () => get<Scan>(`/api/recon/scans/${sel}`),
  });
  const state = scan?.state;
  useEffect(() => { if (state && state !== "running") qc.invalidateQueries({ queryKey: ["recon-scans"] }); }, [state, qc]);
  const res = scan?.result ?? null;
  const subs = useMemo(() => (res?.subdomains ?? []).filter((s) => !liveOnly || s.live), [res, liveOnly]);
  const running = scan?.state === "running";

  return (
    <div className="space-y-6">
      <PageHeader title="Attack surface" sub="What someone outside could learn about the organisation, found the way they would find it: the public certificate logs name every host with a certificate, DNS shows where they point, and the sites show what they run. Passive discovery reads only public records and works for any domain. A full scan sends requests to the sites, so it runs only on a domain you have proved you control." />

      <Card>
        <CardHeader title="Your domains" icon={<Globe size={16} />} sub="Prove you control a domain by publishing one of three proofs: a DNS record, a file in the web root, or a tag on the homepage. Use whichever one you can actually do; any one of the three is enough." />
        {(doms?.domains.length ?? 0) === 0 ? <p className="px-5 pb-4 text-sm text-muted">No domains yet. Add the domain your organisation owns.</p> : (
          <ul className="divide-y divide-line border-t border-line">{doms?.domains.map((d) => (
            <li key={d.domain} className="px-5 py-3.5 space-y-2.5">
              <div className="flex items-center gap-3 flex-wrap"><span className="font-medium font-mono text-sm">{d.domain}</span>
                {d.verified ? <Badge tone="low" dot>Verified by {d.method === "dns" ? "DNS" : d.method === "file" ? "file" : "meta tag"} {ago(d.verified)}</Badge> : <Badge tone="med">Not verified</Badge>}
                <span className="ml-auto flex gap-1.5">{!d.verified && canAct && <Button size="sm" variant="primary" loading={check.isPending && check.variables === d.domain} onClick={() => check.mutate(d.domain)}>Check now</Button>}
                  {me.role === "admin" && <Button size="sm" variant="ghost" icon={<Trash2 size={13} />} aria-label={`Remove ${d.domain}`} onClick={() => confirm(`Remove ${d.domain}?`) && drop.mutate(d.domain)} />}</span></div>
              {!d.verified && (
                <div className="rounded-lg border border-line bg-surface2 p-3 text-xs space-y-2.5">
                  <Segmented value={proofMethod} onChange={setProofMethod} options={[{ value: "dns", label: "DNS record" }, { value: "file", label: "File upload" }, { value: "meta", label: "Meta tag" }]} size="sm" />
                  {proofMethod === "dns" && (<>
                    <div className="text-muted">Needs access to the domain's DNS settings. Publish this record, wait a few minutes for it to spread, then press Check now:</div>
                    {([["Type", d.methods.dns.type], ["Name", d.methods.dns.name], ["Value", d.methods.dns.value]] as const).map(([k, v]) => (
                      <div key={k} className="flex items-center gap-2"><span className="w-12 text-muted">{k}</span><code className="font-mono break-all flex-1">{v}</code>{k !== "Type" && <button type="button" aria-label={`Copy the ${k.toLowerCase()}`} onClick={() => copy(v, toast)} className="size-6 grid place-items-center rounded text-muted hover:text-ink"><Copy size={12} /></button>}</div>
                    ))}
                  </>)}
                  {proofMethod === "file" && (<>
                    <div className="text-muted">Needs access to upload a file to the site's web root (shared hosting, FTP, a CMS file manager). Create a plain-text file with exactly this content at this address, then press Check now:</div>
                    <div className="flex items-center gap-2"><span className="w-12 text-muted">URL</span><code className="font-mono break-all flex-1">{d.methods.file.url}</code><button type="button" aria-label="Copy the URL" onClick={() => copy(d.methods.file.url, toast)} className="size-6 grid place-items-center rounded text-muted hover:text-ink"><Copy size={12} /></button></div>
                    <div className="flex items-center gap-2"><span className="w-12 text-muted">Content</span><code className="font-mono break-all flex-1">{d.methods.file.content}</code><button type="button" aria-label="Copy the file content" onClick={() => copy(d.methods.file.content, toast)} className="size-6 grid place-items-center rounded text-muted hover:text-ink"><Copy size={12} /></button></div>
                  </>)}
                  {proofMethod === "meta" && (<>
                    <div className="text-muted">Needs access to edit the homepage's HTML (a CMS, a template, or your developer). Paste this tag inside the page's &lt;head&gt;, then press Check now:</div>
                    <div className="flex items-center gap-2"><code className="font-mono break-all flex-1">{d.methods.meta.tag}</code><button type="button" aria-label="Copy the meta tag" onClick={() => copy(d.methods.meta.tag, toast)} className="size-6 grid place-items-center rounded text-muted hover:text-ink"><Copy size={12} /></button></div>
                  </>)}
                </div>
              )}
            </li>
          ))}</ul>
        )}
        {canAct && (
          <form onSubmit={(e) => { e.preventDefault(); add.mutate(); }} className="px-5 py-4 border-t border-line flex flex-wrap items-end gap-3">
            <div className="flex-1 min-w-56"><Label htmlFor="sf-d">Add a domain</Label><Input id="sf-d" value={newDomain} onChange={(e) => setNewDomain(e.target.value)} placeholder="example.edu" autoComplete="off" /></div>
            <Button type="submit" loading={add.isPending} disabled={newDomain.trim().length < 4}>Add</Button>
          </form>
        )}
      </Card>

      <Card>
        <CardHeader title="Scan" icon={<ShieldCheck size={16} />} sub="Passive is safe to run on any domain. Full also fetches pages, reads certificates and asks for common paths such as .git, .env and backups, slowly and with a fixed request budget." />
        <div className="px-5 pb-5 space-y-4">
          <div className="grid sm:grid-cols-[1fr_auto] gap-4 items-end">
            <div><Label htmlFor="sf-t">Domain</Label><Input id="sf-t" list="sf-known" value={target} onChange={(e) => setTarget(e.target.value)} placeholder="example.edu" autoComplete="off" /><datalist id="sf-known">{doms?.domains.map((d) => <option key={d.domain} value={d.domain} />)}{demoTargets.map((d) => <option key={d.domain} value={d.domain} />)}</datalist></div>
            <Segmented value={mode} onChange={setMode} options={[{ value: "passive", label: "Passive: public records only" }, { value: "full", label: "Full: probes the sites", title: "Needs a verified domain, or a public demo target" }]} />
          </div>
          {demoTargets.length > 0 && (
            <div className="rounded-lg border border-line bg-surface2 p-3 space-y-2">
              <div className="text-xs text-muted">No domain to verify yet? Try the full scan against a site its own operator publishes for testing scanners against:</div>
              <div className="flex flex-wrap gap-2">{demoTargets.map((t) => (
                <button key={t.domain} type="button" onClick={() => { setTarget(t.domain); setMode("full"); }} className={cx("h-8 px-3 rounded-lg border text-xs font-mono transition-colors", targetNorm === t.domain ? "border-brand bg-brand/10 text-ink" : "border-line text-muted hover:text-ink hover:bg-surface")}>{t.domain}</button>
              ))}</div>
              {isDemo && demoAbout && <p className="text-xs text-muted leading-relaxed">{demoAbout} It is not your site and not Aegis's; it is allowed here only because its own operator put it up for exactly this.</p>}
            </div>
          )}
          {mode === "full" && (
            <div className="space-y-2"><label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={paths} onChange={(e) => setPaths(e.target.checked)} />Also ask for exposed paths (about 50 common ones per site)</label>
              {!verifiedOrDemo && <p className="text-sm text-high" role="note">{target.trim() ? "This domain is not verified, so a full scan will be refused. Verify it above with a DNS record, a file, or a meta tag, or choose a demo target." : "Choose a verified domain, or a demo target."}</p>}</div>
          )}
          <div className="flex flex-wrap items-center gap-3">
            <Button variant="primary" icon={<Play size={14} />} loading={run.isPending} disabled={!canAct || running || target.trim().length < 4 || (mode === "full" && !verifiedOrDemo)} onClick={() => run.mutate()}>Run {mode} scan</Button>
            {running && <Button icon={<Square size={13} />} onClick={() => sel && stop.mutate(sel)}>Stop</Button>}
            {!canAct && <span className="text-xs text-muted">Analyst or administrator role required.</span>}
          </div>
          {scan && scan.state !== "finished" && (
            <div role="status" aria-live="polite" className="space-y-1.5"><Bar value={scan.progress} /><p className="text-xs text-muted">{scan.state === "running" ? scan.stage : scan.state === "failed" ? <span className="text-crit">{scan.error}</span> : scan.state}</p></div>
          )}
        </div>
      </Card>

      {res && scan && (
        <section aria-label="Results" className="space-y-4">
          <div className="flex flex-wrap items-baseline gap-x-3"><h2 className="text-lg font-semibold font-mono">{res.domain}</h2><span className="text-xs text-muted">{res.mode} scan, {scan.finished ? dateTime(scan.finished) : ""}</span>{demoTargets.some((t) => t.domain === res.domain) && <Badge tone="neutral">Public demo target, not yours</Badge>}</div>
          <div className="grid grid-cols-2 md:grid-cols-5 gap-3">
            <Stat label="Subdomains" value={res.summary.subdomains} sub={`${res.summary.live} resolve`} />
            <Stat label="Web hosts" value={res.mode === "full" ? res.summary.web_hosts : "–"} sub={res.mode === "full" ? "answered" : "passive: not probed"} />
            <Stat label="Paths found" value={res.mode === "full" ? res.summary.paths_found : "–"} />
            <Stat label="Critical or high" value={res.summary.severity.critical + res.summary.severity.high} tone={res.summary.severity.critical + res.summary.severity.high ? "crit" : "low"} />
            <Stat label="Certificates in logs" value={res.certificates} sub={res.truncated ? "list truncated" : undefined} />
          </div>
          <Tabs value={tab} onChange={setTab} tabs={[{ id: "findings", label: "Findings", count: res.findings.length }, { id: "subs", label: "Subdomains", count: res.subdomains.length }, { id: "web", label: "Web", count: res.web.length }, { id: "paths", label: "Paths", count: res.summary.paths_found }, { id: "know", label: "What an attacker learns" }]} />

          {tab === "findings" && (res.findings.length === 0 ? <Card><Empty icon={<Check size={20} />} title="Nothing to fix from here" hint={res.mode === "passive" ? "A passive scan sees only names and DNS. Verify the domain and run a full scan to look at the sites themselves." : "No findings on the hosts and paths that were checked."} /></Card> : (
            <ul className="space-y-2">{res.findings.map((f) => (
              <li key={`${f.severity}-${f.title}`}><Card className="p-4 flex gap-3 items-start"><Badge tone={TONE[f.severity]} className="capitalize shrink-0">{f.severity}</Badge><div className="min-w-0"><div className="text-sm font-medium break-words">{f.title}</div><p className="text-xs text-muted mt-1 leading-relaxed">{f.fix}</p>{(f.hosts?.length ?? 0) > 1 && <p className="text-xs mt-1.5"><span className="text-muted">Affects: </span><span className="font-mono break-all">{f.hosts?.join("  ")}</span></p>}</div></Card></li>
            ))}</ul>
          ))}

          {tab === "subs" && (
            <Card>
              <div className="px-5 py-3 flex items-center gap-4 flex-wrap border-b border-line"><label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={liveOnly} onChange={(e) => setLiveOnly(e.target.checked)} />Only names that resolve</label>
                <Button size="sm" className="ml-auto" icon={<Download size={13} />} onClick={() => save(`${res.domain}-subdomains.csv`, csv([["name", "addresses", "cname", "first_seen", "issuers", "flags"], ...res.subdomains.map((s) => [s.name, [...s.a, ...s.aaaa].join(" "), s.cname.join(" "), s.first_seen, s.issuers.join("; "), s.flags.join("; ")])]), "text/csv")}>CSV</Button></div>
              <div className="overflow-x-auto"><table className="w-full text-sm"><thead><tr className="text-xs text-muted text-left border-b border-line"><th className="font-medium px-5 py-2.5">Name</th><th className="font-medium px-3 py-2.5">Points to</th><th className="font-medium px-3 py-2.5">First seen</th><th className="font-medium px-3 py-2.5">Issued by</th><th className="font-medium px-5 py-2.5">Notes</th></tr></thead>
                <tbody className="divide-y divide-line">{subs.map((s) => (
                  <tr key={s.name}><td className="px-5 py-2.5 font-mono text-xs">{s.name}</td><td className="px-3 py-2.5 text-xs font-mono">{[...s.a, ...s.aaaa].join(", ") || (s.cname[0] ? `→ ${s.cname[0]}` : "–")}</td><td className="px-3 py-2.5 text-xs text-muted">{s.first_seen ? String(s.first_seen).slice(0, 10) : ""}</td><td className="px-3 py-2.5 text-xs text-muted">{s.issuers.join(", ")}</td>
                    <td className="px-5 py-2.5"><div className="flex flex-wrap gap-1">{s.flags.map((f) => <Badge key={f} tone={f === "does not resolve" ? "neutral" : f === "dangling CNAME" ? "crit" : "med"}>{f}</Badge>)}</div></td></tr>
                ))}</tbody></table></div>
            </Card>
          )}

          {tab === "web" && (res.web.length === 0 ? <Card><Empty icon={<Globe size={20} />} title="No sites were probed" hint="Web details come from a full scan of a verified domain." /></Card> : (
            <div className="grid lg:grid-cols-2 gap-4">{res.web.map((w) => (
              <Card key={w.host} className="p-5 space-y-3">
                <div className="flex items-center gap-2 flex-wrap"><span className="font-mono text-sm font-medium break-all">{w.host}</span>{w.reachable ? <Badge tone={w.status < 400 ? "low" : "med"}>{w.status} over {w.scheme}</Badge> : <Badge tone="neutral">{w.error || w.tls_error || "no answer"}</Badge>}</div>
                {w.reachable && (<>
                  <div className="text-sm">{w.title || <span className="text-muted">No page title</span>}</div>
                  <dl className="grid grid-cols-2 gap-x-4 gap-y-1.5 text-xs"><dt className="text-muted">Server</dt><dd className="font-mono">{w.server || "not announced"}</dd><dt className="text-muted">Forms</dt><dd>{w.forms}{w.login_form ? " (a sign-in form)" : ""}</dd><dt className="text-muted">Links</dt><dd>{w.links}</dd>
                    <dt className="text-muted">Certificate</dt><dd>{w.tls ? `${w.tls.issuer}${w.tls.days_left !== null ? `, ${w.tls.days_left} days left` : ""}` : w.tls_error || "none (plain HTTP)"}</dd></dl>
                  {w.tech.length > 0 && <div className="flex flex-wrap gap-1.5">{w.tech.map((t) => <span key={t} className="px-2 h-6 inline-flex items-center rounded border border-line bg-surface2 text-xs">{t}</span>)}</div>}
                  <div className="flex flex-wrap gap-1.5">{w.headers_present.map((h) => <span key={h} className="px-2 h-6 inline-flex items-center gap-1 rounded text-xs bg-low/10 text-low"><Check size={11} />{h}</span>)}{w.headers_missing.map((h) => <span key={h} className="px-2 h-6 inline-flex items-center rounded text-xs bg-med/10 text-med">no {h}</span>)}</div>
                </>)}
              </Card>
            ))}</div>
          ))}

          {tab === "paths" && (res.paths.length === 0 ? <Card><Empty icon={<Globe size={20} />} title="No path discovery was run" hint="Choose a full scan with “Also ask for exposed paths”." /></Card> : (
            <div className="space-y-4">{res.paths.map((p) => (
              <Card key={p.host}>
                <CardHeader title={<span className="font-mono text-sm">{p.host}</span>} sub={p.error || (p.catch_all ? "This site answers 200 to anything, so only paths whose content proves they are real are listed." : `${p.found.length} found`)} />
                {p.found.length > 0 && <ul className="divide-y divide-line border-t border-line">{p.found.map((f) => (
                  <li key={f.path} className="px-5 py-2.5 flex items-center gap-3 text-sm flex-wrap"><Badge tone={TONE[f.severity]} className="capitalize w-16 justify-center">{f.severity}</Badge><span className="font-mono text-xs">{f.path}</span><span className="text-muted text-xs flex-1 min-w-40">{f.what}</span><span className="text-xs text-muted num">{f.status} · {f.length} B</span></li>
                ))}</ul>}
              </Card>
            ))}</div>
          ))}

          {tab === "know" && (
            <Card className="p-5 space-y-5 text-sm">
              <p className="text-muted leading-relaxed">Everything below is what a stranger can work out without being given anything. It is the starting point of most attacks, which is why it is worth seeing first.</p>
              <div className="grid md:grid-cols-2 gap-6">
                <div><div className="text-xs font-medium text-muted mb-1.5">Technology in use</div>{res.summary.technologies.length ? <ul className="space-y-1">{res.summary.technologies.map(([t, n]) => <li key={t} className="flex justify-between"><span>{t}</span><span className="text-muted num">{n} host{n === 1 ? "" : "s"}</span></li>)}</ul> : <p className="text-muted">Nothing identified. {res.mode === "passive" ? "Technology comes from a full scan." : ""}</p>}</div>
                <div><div className="text-xs font-medium text-muted mb-1.5">Who issues the certificates</div><ul className="space-y-1">{res.summary.issuers.map(([t, n]) => <li key={t} className="flex justify-between"><span>{t}</span><span className="text-muted num">{n} name{n === 1 ? "" : "s"}</span></li>)}</ul></div>
                <div><div className="text-xs font-medium text-muted mb-1.5">Addresses it points to ({res.summary.addresses.length})</div><p className="font-mono text-xs leading-relaxed break-all">{res.summary.addresses.join("  ") || "none"}</p></div>
                <div><div className="text-xs font-medium text-muted mb-1.5">Shape of the estate</div><ul className="space-y-1 text-sm"><li>{res.summary.subdomains} names in the certificate logs, {res.summary.live} resolve now.</li>{res.wildcards.length > 0 && <li>Wildcard certificates for {res.wildcards.map((w) => `*.${w}`).join(", ")}.</li>}<li>{res.subdomains.filter((s) => /dev|test|stag|uat|old|backup|admin|vpn|intranet|internal/.test(s.name)).length} names that suggest development, staging or administration.</li></ul></div>
              </div>
              {Object.entries(res.gathered).map(([h, g]) => (g.disallowed.length || g.security_contact || g.sitemaps.length) ? (
                <div key={h} className="border-t border-line pt-4"><div className="font-mono text-xs mb-2">{h}</div>
                  {g.disallowed.length > 0 && <p className="text-xs leading-relaxed"><span className="text-muted">robots.txt asks search engines to skip: </span><span className="font-mono">{g.disallowed.join("  ")}</span>. Anything listed there is a signpost, not a lock.</p>}
                  {g.sitemaps.length > 0 && <p className="text-xs mt-1"><span className="text-muted">Sitemaps: </span><span className="font-mono break-all">{g.sitemaps.join("  ")}</span></p>}
                  {g.security_contact && <p className="text-xs mt-1"><span className="text-muted">security.txt contact: </span>{g.security_contact}</p>}</div>
              ) : null)}
            </Card>
          )}
        </section>
      )}

      <Card>
        <CardHeader title="Earlier scans" sub="Results are kept, so you can compare this month with last." />
        {(hist?.scans.length ?? 0) === 0 ? <p className="px-5 pb-5 text-sm text-muted">No scans yet.</p> : (
          <ul className="divide-y divide-line border-t border-line">{hist?.scans.map((s) => (
            <li key={s.id}><button type="button" onClick={() => { setSel(s.id); setTab("findings"); }} className={cx("w-full text-left px-5 py-3 flex items-center gap-3 flex-wrap hover:bg-surface2", sel === s.id && "bg-brand/5")}>
              <span className="font-mono text-sm">{s.domain}</span><Badge tone={s.mode === "full" ? "med" : "neutral"}>{s.mode}</Badge><Badge tone={s.state === "finished" ? "low" : s.state === "running" ? "med" : "crit"}>{s.state}</Badge>
              {s.summary && <span className="text-xs text-muted">{s.summary.subdomains} subdomains · {s.summary.severity.critical + s.summary.severity.high} critical or high</span>}<span className="text-xs text-muted ml-auto">{ago(s.started)}</span></button></li>
          ))}</ul>
        )}
      </Card>
    </div>
  );
}
