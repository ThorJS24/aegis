// biome-ignore-all lint/suspicious/noArrayIndexKey: these lists are built in place and never reordered or filtered while shown, and their items have no identity of their own, so the position is the key
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { BadgeCheck, Download, Pencil } from "lucide-react";
import { Fragment, useEffect, useState, type ReactNode } from "react";
import { Badge, Button, Card, cx, Input, PageHeader, Skeleton, Textarea, useToast } from "../components/ui";
import { useUnsavedGuard } from "../components/Safety";
import { get, patch, post } from "../lib/api";
import { dateTime } from "../lib/format";
import { usePolicies } from "../lib/queries";
import type { Me } from "../lib/types";

/** Minimal, safe markdown: headings, bullets, **bold**. Builds React elements (no HTML injection). */
function Markdown({ text }: { text: string }) {
  const inline = (s: string): ReactNode[] => s.split(/(\*\*[^*]+\*\*)/g).map((p, i) => (p.startsWith("**") ? <strong key={i}>{p.slice(2, -2)}</strong> : <Fragment key={i}>{p}</Fragment>));
  const out: ReactNode[] = [];
  let list: string[] = [];
  const flush = () => { if (list.length) { out.push(<ul key={`l${out.length}`} className="list-disc pl-5 space-y-1 my-2">{list.map((x, i) => <li key={i}>{inline(x)}</li>)}</ul>); list = []; } };
  text.split("\n").forEach((line, i) => {
    if (line.startsWith("- ")) { list.push(line.slice(2)); return; }
    flush();
    if (line.startsWith("# ")) out.push(<h2 key={i} className="text-xl font-semibold tracking-tight mb-2">{line.slice(2)}</h2>);
    else if (line.startsWith("## ")) out.push(<h3 key={i} className="text-sm font-semibold mt-5 mb-1.5">{line.slice(3)}</h3>);
    else if (line.trim()) out.push(<p key={i} className="text-sm leading-relaxed my-2">{inline(line)}</p>);
  });
  flush();
  return <div>{out}</div>;
}

export default function Policies({ me }: { me: Me }) {
  const qc = useQueryClient();
  const toast = useToast();
  const { data: list, isLoading } = usePolicies();
  const [sel, setSel] = useState("infosec");
  const [editing, setEditing] = useState(false);
  const [draft, setDraft] = useState("");
  const [owner, setOwner] = useState("");
  const { data: pol } = useQuery({ queryKey: ["policy", sel, list?.find((p) => p.key === sel)?.version], queryFn: () => get<{ body: string; title: string }>(`/api/policies/${sel}`), enabled: !!list });
  const row = list?.find((p) => p.key === sel);
  const canEdit = me.role !== "viewer";
  useUnsavedGuard(editing && draft !== (pol?.body ?? ""));
  // biome-ignore lint/correctness/useExhaustiveDependencies: sel is a trigger: the effect re-runs when it changes and does not read the value
  useEffect(() => { setEditing(false); }, [sel]);
  // biome-ignore lint/correctness/useExhaustiveDependencies: deliberate: it runs for the stated trigger only; the other values are read fresh when it fires, or are stable handlers
  useEffect(() => { if (row) setOwner(row.owner); }, [row?.key, row?.owner]); // eslint-disable-line react-hooks/exhaustive-deps

  const refresh = () => { for (const k of ["policies", "policy"]) qc.invalidateQueries({ queryKey: [k] }); };
  const save = useMutation({ mutationFn: (b: object) => patch(`/api/policies/${sel}`, b), onSuccess: () => { refresh(); setEditing(false); toast("Policy updated", "ok"); }, onError: (e) => toast((e as Error).message, "error") });
  const ack = useMutation({ mutationFn: () => post(`/api/policies/${sel}/ack`), onSuccess: () => { refresh(); toast("Acknowledged. Thank you.", "ok"); }, onError: (e) => toast((e as Error).message, "error") });
  const download = () => { const a = document.createElement("a"); a.href = URL.createObjectURL(new Blob([pol!.body], { type: "text/markdown" })); a.download = `${sel}-v${row?.version}.md`; a.click(); };

  return (
    <div className="space-y-6">
      <PageHeader title="Policy library" sub="Short, plain-language policies tailored to your organisation and linked to the controls and laws they support. Edit, approve, then have everyone acknowledge the current version." />
      <div className="grid lg:grid-cols-[320px_minmax(0,1fr)] gap-4 items-start">
        <div className="space-y-2 lg:sticky lg:top-24">
          {isLoading ? [0, 1, 2, 3].map((i) => <Skeleton key={i} className="h-20" />) : list?.map((p) => (
            <button type="button" key={p.key} onClick={() => setSel(p.key)} aria-pressed={sel === p.key} className={cx("w-full text-left p-4 rounded-xl border transition-colors", sel === p.key ? "border-brand bg-brand/5" : "border-line bg-surface hover:bg-surface2")}>
              <div className="flex items-center justify-between gap-2"><span className="text-sm font-semibold">{p.title}</span><Badge tone={p.status === "approved" ? "low" : "neutral"}>{p.status === "approved" ? "Approved" : "Draft"}</Badge></div>
              <div className="text-xs text-muted mt-1.5 num">v{p.version} · {p.acks} of {p.users} acknowledged{p.review_due ? " · review due" : ""}</div>
            </button>
          ))}
        </div>
        {row && (
          <Card className="p-6 min-w-0">
            <div className="flex flex-wrap items-center gap-2 mb-4">
              <Badge tone={row.status === "approved" ? "low" : "neutral"}>{row.status === "approved" ? "Approved" : "Draft"}</Badge><Badge>Version {row.version}</Badge>
              {row.approved_at && <span className="text-xs text-muted">approved {dateTime(row.approved_at)}{row.review_by ? ` · review by ${new Date(row.review_by * 1000).toLocaleDateString()}` : ""}</span>}
              <div className="ml-auto flex gap-2 flex-wrap">
                <Button size="sm" variant="ghost" icon={<Download size={13} />} onClick={download} disabled={!pol}>Download</Button>
                {canEdit && !editing && <Button size="sm" icon={<Pencil size={13} />} onClick={() => { setDraft(pol?.body ?? ""); setEditing(true); }}>Edit</Button>}
                {me.role === "admin" && row.status !== "approved" && <Button size="sm" variant="primary" icon={<BadgeCheck size={13} />} loading={save.isPending} onClick={() => save.mutate({ status: "approved" })}>Approve</Button>}
                {row.status === "approved" && !row.acked_by_me && <Button size="sm" variant="primary" loading={ack.isPending} onClick={() => ack.mutate()}>I have read and understood</Button>}
                {row.acked_by_me && <Badge tone="low">You acknowledged v{row.version}</Badge>}
              </div>
            </div>
            {editing ? (
              <div className="space-y-3">
                <p className="text-xs text-muted">Saving a changed text creates a new version, returns it to draft, and clears acknowledgements. Use <code className="font-mono">#</code> and <code className="font-mono">##</code> for headings, <code className="font-mono">- </code> for bullets and <code className="font-mono">**bold**</code>.</p>
                <Textarea value={draft} onChange={(e) => setDraft(e.target.value)} className="min-h-96 font-mono text-[13px]" maxLength={12000} aria-label="Policy text" />
                <div className="flex items-end gap-3"><div className="flex-1 max-w-xs"><label className="block text-xs font-medium text-muted mb-1.5" htmlFor="po">Policy owner</label><Input id="po" value={owner} onChange={(e) => setOwner(e.target.value)} maxLength={60} /></div>
                  <Button variant="ghost" onClick={() => setEditing(false)}>Cancel</Button><Button variant="primary" loading={save.isPending} onClick={() => save.mutate({ body: draft, owner })}>Save</Button></div>
              </div>
            ) : pol ? <Markdown text={pol.body} /> : <Skeleton className="h-64" />}
            <div className="mt-6 pt-5 border-t border-line grid sm:grid-cols-3 gap-4 text-sm">
              <div><div className="text-xs text-muted mb-1">Owner</div>{row.owner || <span className="text-muted">Not set</span>}</div>
              <div><div className="text-xs text-muted mb-1">Evidences controls</div><div className="flex flex-wrap gap-1">{row.controls.map((c) => <span key={c} className="px-1.5 h-5 inline-grid place-items-center rounded border border-line bg-surface2 text-[11px] font-mono">{c}</span>)}</div></div>
              <div><div className="text-xs text-muted mb-1">Basis</div><span className="text-muted">{row.basis}</span></div>
            </div>
            <p className="text-xs text-muted mt-4">Templates are a starting point for a small organisation. Have management and counsel review them before approval.</p>
          </Card>
        )}
      </div>
    </div>
  );
}
