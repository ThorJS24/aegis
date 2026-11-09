import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ExternalLink } from "lucide-react";
import { useState } from "react";
import { get } from "../lib/api";
import { dateTime } from "../lib/format";
import { type Case, isHash, vtUrl } from "../lib/malwareCase";
import { useAuth } from "../lib/state";
import type { HashLookup, OtherSources, Service } from "../lib/types";
import { Manual } from "./CaseParts";
import { Badge, Button, Card, CardHeader, Input, useToast } from "./ui";

const ago = (ts: number) => { const m = Math.max(0, Math.round((Date.now() / 1000 - ts) / 60)); return m < 1 ? "just now" : m < 60 ? `${m} min ago` : m < 2880 ? `${Math.round(m / 60)} h ago` : dateTime(ts); };

/** Looks a hash up through the server on every source that has a key (VirusTotal, MalwareBazaar, OTX). Without a VirusTotal key it falls back to typed-in numbers. */
export function LookupPanel({ c, defaultHash }: { c: Case; defaultHash?: string }) {
  const toast = useToast();
  const qc = useQueryClient();
  const me = useAuth().data;
  const can = !!me && me.role !== "viewer";
  const { data: svc } = useQuery({ queryKey: ["integrations"], queryFn: () => get<{ services: Service[] }>("/api/integrations"), staleTime: 60_000 });
  const on = (id: string) => !!svc?.services.find((x) => x.id === id)?.configured;
  const vtOn = on("virustotal");
  const moreOn = on("abusech") || on("otx");
  const [h, setH] = useState(defaultHash ?? c.sha256 ?? "");
  const [res, setRes] = useState<HashLookup | null>(null);
  const [more, setMore] = useState<OtherSources | null>(null);
  const look = useMutation({
    mutationFn: async (refresh: boolean) => {
      const hash = h.trim().toLowerCase();
      const q = refresh ? "?refresh=true" : "";
      const fail = (e: unknown) => { toast((e as Error).message, "error"); return null; };
      const [vt, others] = await Promise.all([vtOn ? get<HashLookup>(`/api/intel/hash/${hash}${q}`).catch(fail) : null, moreOn ? get<OtherSources>(`/api/intel/more/${hash}${q}`).catch(fail) : null]);
      return { vt, others, hash };
    },
    onSuccess: ({ vt, others, hash }) => { setRes(vt); setMore(others); if (vt) qc.setQueryData(["vt", hash], vt); qc.invalidateQueries({ queryKey: ["integrations"] }); qc.invalidateQueries({ queryKey: ["vt-cached"] }); },
  });
  const ok = isHash(h);
  const any = vtOn || moreOn;
  return (
    <Card>
      <CardHeader title="Hash lookup" sub={any ? "Looked up by the server with its own keys. Only the hash leaves; answers are cached for a day and every call counts against the free limits shown in Settings, Integrations." : "Paste any MD5, SHA-1 or SHA-256. The file itself is never needed."}
        action={ok ? <a href={vtUrl(h.trim())} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1.5 text-sm text-brand hover:underline">Open in VirusTotal <ExternalLink size={14} aria-hidden /></a> : undefined} />
      <div className="px-5 pb-4 flex flex-wrap items-center gap-3">
        <Input className="flex-1 min-w-60 font-mono text-xs" value={h} onChange={(e) => { setH(e.target.value); setRes(null); setMore(null); }} placeholder="a 32, 40 or 64 digit hash" aria-label="Hash to look up" spellCheck={false} />
        {any && can && <Button variant="primary" loading={look.isPending} disabled={!ok} onClick={() => look.mutate(false)}>Look up</Button>}
        {!ok && <span className="text-xs text-muted">{h ? "That is not a 32, 40 or 64 digit hex hash." : "Waiting for a hash."}</span>}
      </div>
      {any && !can && <p className="px-5 pb-5 text-sm text-muted">Looking a hash up needs the analyst role. The link above opens VirusTotal directly.</p>}
      {res?.found === false && <p className="px-5 pb-5 text-sm">VirusTotal has not seen this hash. For a new or rare sample that is itself a finding; do not upload the file unless your policy allows it.</p>}
      {res?.found && (
        <div className="px-5 pb-5 space-y-4">
          <div className="text-xs font-medium text-muted">VirusTotal</div>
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
      {more && (
        <div className="px-5 pb-5 grid md:grid-cols-2 gap-4">
          {more.abusech?.configured && (
            <div className="rounded-xl border border-line p-4 text-sm space-y-1.5 min-w-0">
              <div className="text-xs font-medium text-muted">abuse.ch MalwareBazaar</div>
              {more.abusech.error ? <p className="text-crit">{more.abusech.error}</p> : !more.abusech.found ? <p>Not in the MalwareBazaar database.</p> : (
                <>
                  <div className="font-medium break-words">{more.abusech.signature ?? "Unnamed family"}</div>
                  <div className="text-muted break-words">{[more.abusech.file_type, more.abusech.first_seen && `first seen ${more.abusech.first_seen}`, more.abusech.delivery && `delivered by ${more.abusech.delivery}`].filter(Boolean).join(" · ")}</div>
                  {!!more.abusech.tags?.length && <div className="flex flex-wrap gap-1.5 pt-1">{more.abusech.tags.map((t) => <Badge key={t}>{t}</Badge>)}</div>}
                </>
              )}
              {more.abusech.link && !more.abusech.error && <a href={more.abusech.link} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 text-brand hover:underline">Open on abuse.ch <ExternalLink size={12} aria-hidden /></a>}
            </div>
          )}
          {more.otx?.configured && (
            <div className="rounded-xl border border-line p-4 text-sm space-y-1.5 min-w-0">
              <div className="text-xs font-medium text-muted">AlienVault OTX</div>
              {more.otx.error ? <p className="text-crit">{more.otx.error}</p> : !more.otx.found ? <p>No community report mentions this hash.</p> : (
                <>
                  <div className="font-medium">{more.otx.pulses} community report{more.otx.pulses === 1 ? "" : "s"} mention it</div>
                  <ul className="list-disc pl-4 text-muted">{more.otx.pulse_names?.map((n) => <li key={n} className="break-words">{n}</li>)}</ul>
                </>
              )}
              {more.otx.link && !more.otx.error && <a href={more.otx.link} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 text-brand hover:underline">Open on OTX <ExternalLink size={12} aria-hidden /></a>}
            </div>
          )}
        </div>
      )}
      {(res || more) && <p className="px-5 pb-5 text-xs text-muted">{res?.cached ? `VirusTotal answer from the server's cache, fetched ${ago(res.fetched ?? 0)}.` : "Fetched just now."} {can && <button type="button" className="text-brand hover:underline" onClick={() => look.mutate(true)}>Look up again</button>}</p>}
      {!vtOn && (
        <>
          <p className="px-5 pb-3 text-sm text-muted">This server has no VirusTotal key, so type what the VirusTotal page shows. {me?.role === "admin" ? "Add keys in Settings, Integrations to have it fetched for you." : "An administrator can add keys in Settings, Integrations to have it fetched for you."} What you type is saved in this browser only.</p>
          <Manual id={c.id} />
        </>
      )}
    </Card>
  );
}
