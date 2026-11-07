import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Check, ExternalLink } from "lucide-react";
import { useState } from "react";
import { get } from "../lib/api";
import { dateTime } from "../lib/format";
import { type Case, isHash, vtUrl } from "../lib/malwareCase";
import { useAuth } from "../lib/state";
import type { HashLookup, IntelStatus } from "../lib/types";
import { Badge, Button, Card, CardHeader, Input, useToast } from "./ui";

export const List = ({ title, sub, items, numbered }: { title: string; sub?: string; items: [string, string][]; numbered?: boolean }) => (
  <Card>
    <CardHeader title={title} sub={sub} />
    <ol className="px-5 pb-5 space-y-3">
      {items.map(([t, d], i) => (
        <li key={t} className="flex gap-3 text-sm">
          {numbered ? <span className="size-6 shrink-0 grid place-items-center rounded-full bg-brand/10 text-brand text-xs font-semibold">{i + 1}</span> : <Check size={16} className="text-low shrink-0 mt-0.5" aria-hidden />}
          <div><span className="font-medium">{t}.</span> <span className="text-muted">{d}</span></div>
        </li>
      ))}
    </ol>
  </Card>
);

/** What published analyses report, and the ATT&CK techniques. */
export function PublicRecord({ c }: { c: Case }) {
  return (
    <>
      <Card>
        <CardHeader title="Public record" sub="What published analyses report. Confirm each row on your own lookup before you cite it." />
        <dl className="px-5 pb-5 divide-y divide-line">
          {c.facts.map((f) => (
            <div key={f.k} className="py-2.5 grid sm:grid-cols-[9rem_1fr] gap-1 sm:gap-4 text-sm">
              <dt className="text-muted">{f.k}</dt>
              <dd><div>{f.v}</div><div className="text-xs text-muted mt-0.5">Source: {f.src}</div></dd>
            </div>
          ))}
        </dl>
      </Card>
      <Card>
        <CardHeader title="MITRE ATT&CK" />
        <ul className="px-5 pb-5 space-y-2">{c.attack.map((a) => <li key={a.id} className="text-sm grid sm:grid-cols-[6rem_1fr] gap-x-3"><span className="font-mono text-xs pt-0.5">{a.id}</span><span><span className="font-medium">{a.name}</span> <span className="text-muted">{a.why}</span></span></li>)}</ul>
      </Card>
    </>
  );
}

interface Mine { detections: string; engines: string; names: string; first: string }
const EMPTY: Mine = { detections: "", engines: "", names: "", first: "" };
const store = (id: string) => `aegis-vt-${id}`;
const loadMine = (id: string): Mine => { try { return { ...EMPTY, ...JSON.parse(localStorage.getItem(store(id)) ?? "{}") }; } catch { return EMPTY; } };

function Manual({ id }: { id: string }) {
  const [mine, setMine] = useState<Mine>(() => loadMine(id));
  const set = (k: keyof Mine, v: string) => setMine((m) => { const n = { ...m, [k]: v }; try { localStorage.setItem(store(id), JSON.stringify(n)); } catch { /* storage unavailable */ } return n; });
  const fields: [keyof Mine, string, string][] = [["detections", "Engines that flag it", "e.g. 64"], ["engines", "Engines in total", "e.g. 72"], ["first", "First submission", "date from the Details tab"], ["names", "Names the vendors use", "from the Detection tab"]];
  return (
    <>
      <div className="px-5 pb-5 grid sm:grid-cols-2 gap-3">
        {fields.map(([k, label, ph]) => <label key={k} className="text-sm block"><span className="text-xs text-muted block mb-1">{label}</span><Input value={mine[k]} onChange={(e) => set(k, e.target.value)} placeholder={ph} /></label>)}
      </div>
      {mine.detections && mine.engines && <p className="px-5 pb-5 text-sm">Detection ratio: <span className="font-semibold num">{mine.detections} / {mine.engines}</span></p>}
    </>
  );
}

const ago = (ts: number) => { const m = Math.max(0, Math.round((Date.now() / 1000 - ts) / 60)); return m < 1 ? "just now" : m < 60 ? `${m} min ago` : m < 2880 ? `${Math.round(m / 60)} h ago` : dateTime(ts); };

/** Looks a hash up on VirusTotal through the server (cached and rate limited). Without a key it falls back to typed-in numbers. */
export function VirusTotalPanel({ c, defaultHash }: { c: Case; defaultHash?: string }) {
  const toast = useToast();
  const qc = useQueryClient();
  const me = useAuth().data;
  const can = !!me && me.role !== "viewer";
  const { data: status } = useQuery({ queryKey: ["intel-status"], queryFn: () => get<IntelStatus>("/api/intel/status"), staleTime: 60_000 });
  const [h, setH] = useState(defaultHash ?? c.sha256 ?? "");
  const [res, setRes] = useState<HashLookup | null>(null);
  const look = useMutation({
    mutationFn: (refresh: boolean) => get<HashLookup>(`/api/intel/hash/${h.trim().toLowerCase()}${refresh ? "?refresh=true" : ""}`),
    onSuccess: (r) => { setRes(r); qc.setQueryData(["vt", h.trim().toLowerCase()], r); }, onError: (e) => toast((e as Error).message, "error"),
  });
  const ok = isHash(h);
  const live = status?.configured;
  return (
    <Card>
      <CardHeader title="VirusTotal" sub={live ? "Looked up by the server with its own key. Only the hash leaves; answers are cached for a day and lookups are rate limited." : "Paste any MD5, SHA-1 or SHA-256. The file itself is never needed."}
        action={<a href={vtUrl(h.trim() || c.sha256 || "")} target="_blank" rel="noreferrer" className={`inline-flex items-center gap-1.5 text-sm text-brand hover:underline ${ok ? "" : "pointer-events-none opacity-50"}`}>Open in VirusTotal <ExternalLink size={14} aria-hidden /></a>} />
      <div className="px-5 pb-4 flex flex-wrap items-center gap-3">
        <Input className="flex-1 min-w-60 font-mono text-xs" value={h} onChange={(e) => { setH(e.target.value); setRes(null); }} placeholder="a 32, 40 or 64 digit hash" aria-label="Hash to look up" spellCheck={false} />
        {live && can && <Button variant="primary" loading={look.isPending} disabled={!ok} onClick={() => look.mutate(false)}>Look up</Button>}
        {!ok && <span className="text-xs text-muted">{h ? "That is not a 32, 40 or 64 digit hex hash." : "Waiting for a hash."}</span>}
      </div>
      {live && !can && <p className="px-5 pb-5 text-sm text-muted">Looking a hash up needs the analyst role. The link above opens VirusTotal directly.</p>}
      {res?.found === false && <p className="px-5 pb-5 text-sm">VirusTotal has not seen this hash. For a new or rare sample that is itself a finding; do not upload the file unless your policy allows it.</p>}
      {res?.found && (
        <div className="px-5 pb-5 space-y-4">
          <div className="flex flex-wrap items-end gap-x-8 gap-y-3">
            <div><div className="text-xs text-muted">Engines that flag it</div><div className="text-3xl font-semibold num"><span className={res.detections ? "text-crit" : "text-low"}>{res.detections}</span> <span className="text-muted text-xl">/ {res.engines}</span></div></div>
            {res.label && <div><div className="text-xs text-muted">Threat label</div><div className="text-sm font-medium">{res.label}</div></div>}
            {res.type && <div><div className="text-xs text-muted">File type</div><div className="text-sm">{res.type}</div></div>}
            {res.first_seen && <div><div className="text-xs text-muted">First submission</div><div className="text-sm">{dateTime(res.first_seen)}</div></div>}
          </div>
          {!!res.names?.length && <div className="flex flex-wrap gap-1.5">{res.names.map((n) => <Badge key={n}>{n}</Badge>)}</div>}
          {!!res.vendors?.length && (
            <table className="w-full text-sm"><caption className="sr-only">Engines that flag this file</caption>
              <thead><tr className="text-left text-xs text-muted"><th className="py-1 pr-4 font-medium">Engine</th><th className="py-1 font-medium">Name it gives</th></tr></thead>
              <tbody className="divide-y divide-line">{res.vendors.map((v) => <tr key={v.engine}><td className="py-1.5 pr-4">{v.engine}</td><td className="py-1.5 font-mono text-xs break-all">{v.result}</td></tr>)}</tbody>
            </table>
          )}
          {(res.vendors_total ?? 0) > (res.vendors?.length ?? 0) && <p className="text-xs text-muted">Showing {res.vendors?.length} of {res.vendors_total} engines that flag it.</p>}
        </div>
      )}
      {res && <p className="px-5 pb-5 text-xs text-muted">{res.cached ? `From the server's cache, fetched ${ago(res.fetched ?? 0)}.` : "Fetched just now."} {can && <button type="button" className="text-brand hover:underline" onClick={() => look.mutate(true)}>Look up again</button>}</p>}
      {!live && (
        <>
          <p className="px-5 pb-3 text-sm text-muted">This server has no VirusTotal key, so type what the VirusTotal page shows. {me?.role === "admin" ? "Add a key in Settings to have it fetched for you." : "An administrator can add a key in Settings to have it fetched for you."} What you type is saved in this browser only.</p>
          <Manual id={c.id} />
        </>
      )}
    </Card>
  );
}
