import { ask } from "./AskConfirm";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Check, Copy, ExternalLink, RefreshCw } from "lucide-react";
import { useState } from "react";
import { get, post, put } from "../lib/api";
import { dateTime } from "../lib/format";
import { Badge, Button, Card, CardHeader, Skeleton, Toggle, useToast } from "./ui";

interface Cfg { enabled: boolean; show_org: boolean; has_link: boolean; created: number | null; token?: string | null }

/** An optional page anyone with a secret link can open, showing a coarse summary and nothing that names a person, system or record. */
export function StatusPageSettings() {
  const qc = useQueryClient();
  const toast = useToast();
  const { data } = useQuery({ queryKey: ["status-page"], queryFn: () => get<Cfg>("/api/status-page") });
  const [link, setLink] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);
  const done = (r: Cfg) => { qc.setQueryData(["status-page"], { ...r, token: undefined }); if (r.token) setLink(`${window.location.origin}/status/${r.token}`); };
  const save = useMutation({ mutationFn: (b: { enabled: boolean; show_org: boolean }) => put<Cfg>("/api/status-page", b), onSuccess: done, onError: (e) => toast((e as Error).message, "error") });
  const rotate = useMutation({ mutationFn: () => post<Cfg>("/api/status-page/rotate"), onSuccess: (r) => { done(r); toast("New link created. The old one no longer works.", "ok"); }, onError: (e) => toast((e as Error).message, "error") });
  const copy = () => { navigator.clipboard?.writeText(link ?? "").then(() => { setCopied(true); setTimeout(() => setCopied(false), 2000); }); };
  if (!data) return <Skeleton className="h-48" />;
  return (
    <div className="grid lg:grid-cols-2 gap-4 items-start">
      <Card>
        <CardHeader title="Public status page" sub="For a head of department, an auditor or a customer who wants reassurance without a login." action={<Badge tone={data.enabled ? "low" : "neutral"}>{data.enabled ? "On" : "Off"}</Badge>} />
        <div className="px-5 pb-5 space-y-4">
          <label className="flex items-center justify-between gap-4 text-sm"><span><span className="font-medium">Turn the page on</span><span className="block text-xs text-muted mt-0.5">Off by default. When off, the link answers “not found”.</span></span>
            <Toggle checked={data.enabled} onChange={(v) => save.mutate({ enabled: v, show_org: data.show_org })} label="Public status page on" /></label>
          <label className="flex items-center justify-between gap-4 text-sm"><span><span className="font-medium">Show the organisation&rsquo;s name</span><span className="block text-xs text-muted mt-0.5">Otherwise the page says nothing about who you are.</span></span>
            <Toggle checked={data.show_org} onChange={(v) => save.mutate({ enabled: data.enabled, show_org: v })} label="Show the organisation name" /></label>
          {link && (
            <div className="rounded-xl border border-brand/40 bg-brand/5 p-3 space-y-2" role="status">
              <div className="text-xs font-medium">Your secret link. It is shown once; copy it now.</div>
              <code className="block font-mono text-xs break-all">{link}</code>
              <div className="flex gap-2"><Button size="sm" icon={copied ? <Check size={13} /> : <Copy size={13} />} onClick={copy}>{copied ? "Copied" : "Copy link"}</Button><a href={link} target="_blank" rel="noreferrer"><Button size="sm" variant="ghost" icon={<ExternalLink size={13} />}>Open</Button></a></div>
            </div>
          )}
          {data.has_link && (
            <div className="flex items-center justify-between gap-3 pt-3 border-t border-line text-sm">
              <span className="text-muted">Link made {data.created ? dateTime(data.created) : ""}. If it was shared too widely, replace it.</span>
              <Button size="sm" icon={<RefreshCw size={13} />} loading={rotate.isPending} onClick={async () => { if (await ask("Replace the link? The current one stops working immediately.", { action: "Replace the link" })) rotate.mutate(); }}>New link</Button>
            </div>
          )}
        </div>
      </Card>
      <Card className="p-5 text-sm leading-relaxed">
        <div className="font-semibold">What the page shows</div>
        <ul className="mt-2 space-y-1.5 text-muted list-disc pl-5">
          <li>One state: all clear, attention needed, or incident in progress.</li>
          <li>The posture score rounded to the nearest 5, a plain band, and the maturity level.</li>
          <li>How many self-checks pass, and whether the audit trail is intact.</li>
        </ul>
        <div className="font-semibold mt-4">What it never shows</div>
        <ul className="mt-2 space-y-1.5 text-muted list-disc pl-5">
          <li>Names, accounts, incident titles or numbers, vendors, assets, risks or anything from the audit log.</li>
          <li>Anything to a search engine: the page is marked noindex, and a wrong or switched-off link gets the same “not found”.</li>
        </ul>
        <p className="mt-4 text-xs text-muted">Even a coarse page tells outsiders something (for example that an incident is open). Turn it on only if you are comfortable with that.</p>
      </Card>
    </div>
  );
}
