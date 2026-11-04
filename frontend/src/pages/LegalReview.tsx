import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowLeft, Download, Scale } from "lucide-react";
import { useMemo, useState } from "react";
import { Link } from "react-router";
import { Badge, Button, Card, CardHeader, cx, Empty, Input, Label, PageHeader, Segmented, Select, Skeleton, Textarea, useToast, type Tone } from "../components/ui";
import { get, post, saveAs } from "../lib/api";
import { dateTime } from "../lib/format";
import type { Me } from "../lib/types";

type Status = "unreviewed" | "approved" | "changes_needed" | "not_applicable" | "stale";
interface Item {
  kind: "law" | "faq" | "exposure"; id: string; title: string; text: string; source: string; penalty: string; deadline: string; flag: string; note: string; status: Status;
  review: { reviewer: string; outcome: string; note: string; ts: number; recorded_by: string } | null;
}
interface Review { items: Item[]; counts: Record<Status, number>; total: number; reviewers: string[]; reviewed: number; disclaimer: string }

const TONE: Record<Status, { tone: Tone; label: string }> = {
  unreviewed: { tone: "neutral", label: "Not reviewed" }, approved: { tone: "low", label: "Approved" }, changes_needed: { tone: "crit", label: "Changes needed" },
  not_applicable: { tone: "accent", label: "Not applicable" }, stale: { tone: "med", label: "Changed since review" },
};
const KIND = { law: "Law or rule", faq: "Question and answer", exposure: "Penalty" } as const;

/** A lawyer goes through the legal content item by item; an administrator records each verdict on their behalf. */
export default function LegalReview({ me }: { me: Me }) {
  const qc = useQueryClient();
  const toast = useToast();
  const { data, isLoading } = useQuery({ queryKey: ["legal-review"], queryFn: () => get<Review>("/api/legal/review") });
  const [view, setView] = useState<"open" | "all" | "approved">("open");
  const [kind, setKind] = useState("");
  const [q, setQ] = useState("");
  const [sel, setSel] = useState<Record<string, boolean>>({});
  const [reviewer, setReviewer] = useState("");
  const [outcome, setOutcome] = useState<"approved" | "changes_needed" | "not_applicable">("approved");
  const [note, setNote] = useState("");
  const admin = me.role === "admin";
  const key = (i: Item) => `${i.kind}:${i.id}`;

  const shown = useMemo(() => (data?.items ?? []).filter((i) => (view === "all" || (view === "open" ? !["approved", "not_applicable"].includes(i.status) : i.status === "approved"))
    && (!kind || i.kind === kind) && (!q || `${i.title} ${i.text} ${i.source} ${i.id}`.toLowerCase().includes(q.toLowerCase()))), [data, view, kind, q]);
  const picked = shown.filter((i) => sel[key(i)]);

  const save = useMutation({
    mutationFn: async () => {
      for (const k of ["law", "faq", "exposure"] as const) {
        const ids = picked.filter((i) => i.kind === k).map((i) => i.id);
        if (ids.length) await post("/api/legal/review", { kind: k, ids, reviewer, outcome, note });
      }
    },
    onSuccess: () => { setSel({}); setNote(""); qc.invalidateQueries({ queryKey: ["legal-review"] }); qc.invalidateQueries({ queryKey: ["legal-setup"] }); toast(`Recorded for ${picked.length} item${picked.length === 1 ? "" : "s"}`, "ok"); },
    onError: (e) => toast((e as Error).message, "error"),
  });
  const pack = () => saveAs("/api/legal/review/export").catch((e) => toast((e as Error).message, "error"));
  const c = data?.counts;

  return (
    <div className="space-y-6">
      <PageHeader title="Counsel review" sub="Every law, rule, penalty and answer in the Legal advisor, so a lawyer can check each one. Download the pack for them, then record their verdicts here."
        actions={<div className="flex gap-2"><Link to="/legal"><Button variant="ghost" icon={<ArrowLeft size={14} />}>Legal advisor</Button></Link><Button icon={<Download size={14} />} onClick={pack}>Download review pack</Button></div>} />
      <div className="rounded-xl border border-med/40 bg-med/5 px-4 py-3 text-sm text-muted">
        <span className="text-ink font-medium">What this record is and is not.</span> {data?.disclaimer ?? "Verdicts are recorded by an administrator on the reviewer's behalf."} An approval covers the exact wording it was given for; if the text changes later the item returns to &ldquo;Changed since review&rdquo;.
      </div>
      {isLoading || !data || !c ? <Skeleton className="h-32" /> : (
        <div className="grid grid-cols-2 sm:grid-cols-5 gap-3">
          {(["approved", "changes_needed", "not_applicable", "stale", "unreviewed"] as Status[]).map((s) => (
            <Card key={s} className="p-4"><div className="text-xs text-muted">{TONE[s].label}</div><div className={cx("text-2xl font-semibold num mt-1", s === "changes_needed" && c[s] > 0 && "text-crit")}>{c[s]}</div></Card>
          ))}
        </div>
      )}
      <div className="grid xl:grid-cols-[minmax(0,1fr)_340px] gap-4 items-start">
        <Card>
          <CardHeader title="Items" sub={data ? `${data.reviewed} of ${data.total} reviewed${data.reviewers.length ? ` by ${data.reviewers.join(", ")}` : ""}` : ""} icon={<Scale size={16} />}
            action={<Segmented size="sm" value={view} onChange={setView} options={[{ value: "open", label: "Needs review" }, { value: "approved", label: "Approved" }, { value: "all", label: "All" }]} />} />
          <div className="px-5 pb-3 flex flex-wrap gap-2">
            <Select value={kind} onChange={(e) => setKind(e.target.value)} className="h-8 w-auto text-xs" aria-label="Kind of item"><option value="">All kinds</option><option value="law">Laws and rules</option><option value="faq">Questions and answers</option><option value="exposure">Penalties</option></Select>
            <Input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search items" aria-label="Search items" className="h-8 text-xs flex-1 min-w-40" />
            {admin && <Button size="sm" variant="ghost" onClick={() => setSel(Object.fromEntries(shown.map((i) => [key(i), true])))}>Select all shown</Button>}
          </div>
          {isLoading ? <div className="p-5"><Skeleton className="h-48" /></div> : shown.length === 0 ? <Empty title="Nothing here" hint="Change the filter, or every item has a verdict." /> : (
            <ul className="divide-y divide-line border-t border-line">
              {shown.map((i) => (
                <li key={key(i)} className="px-5 py-4 flex gap-3">
                  {admin && <input type="checkbox" checked={!!sel[key(i)]} onChange={(e) => setSel({ ...sel, [key(i)]: e.target.checked })} aria-label={`Select ${i.title}`} className="mt-1 size-4 accent-[var(--brand)]" />}
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2"><Badge tone={TONE[i.status].tone}>{TONE[i.status].label}</Badge><Badge>{KIND[i.kind]}</Badge>{i.flag && <Badge tone="med">{i.flag}</Badge>}<span className="text-xs text-muted font-mono">{i.id}</span></div>
                    <div className="text-sm font-medium mt-1.5">{i.title}</div>
                    <p className="text-sm text-muted mt-1 leading-relaxed">{i.text}</p>
                    <div className="text-xs text-muted mt-1.5">Source: {i.source || "none given"}{i.deadline ? ` · Deadline: ${i.deadline}` : ""}{i.penalty && i.kind === "law" ? ` · Penalty: ${i.penalty}` : ""}</div>
                    {i.note && <div className="text-xs mt-1.5 rounded-lg bg-surface2 px-2.5 py-1.5"><span className="font-medium">Drafter&rsquo;s note:</span> {i.note}</div>}
                    {i.review && <div className="text-xs mt-1.5 text-muted">{TONE[i.review.outcome as Status]?.label ?? i.review.outcome} by {i.review.reviewer}, recorded by {i.review.recorded_by} on {dateTime(i.review.ts)}{i.review.note ? `: ${i.review.note}` : ""}</div>}
                  </div>
                </li>
              ))}
            </ul>
          )}
        </Card>
        {admin ? (
          <Card className="xl:sticky xl:top-24">
            <CardHeader title="Record a verdict" sub={`${picked.length} item${picked.length === 1 ? "" : "s"} selected`} />
            <form onSubmit={(e) => { e.preventDefault(); save.mutate(); }} className="px-5 pb-5 space-y-4">
              <div><Label htmlFor="rv1" hint="name and credentials, for example Adv. A. Rao, Bar Council no.">Reviewer</Label><Input id="rv1" value={reviewer} onChange={(e) => setReviewer(e.target.value)} maxLength={120} /></div>
              <div><Label htmlFor="rv2">Verdict</Label><Select id="rv2" value={outcome} onChange={(e) => setOutcome(e.target.value as typeof outcome)}><option value="approved">Approved as written</option><option value="changes_needed">Changes needed</option><option value="not_applicable">Not applicable to us</option></Select></div>
              <div><Label htmlFor="rv3" hint={outcome === "changes_needed" ? "required: what should change" : "optional"}>Comments</Label><Textarea id="rv3" value={note} onChange={(e) => setNote(e.target.value)} maxLength={600} className="min-h-24" /></div>
              <Button type="submit" variant="primary" loading={save.isPending} disabled={!picked.length || reviewer.trim().length < 3 || (outcome === "changes_needed" && note.trim().length < 5)}>Record for {picked.length} item{picked.length === 1 ? "" : "s"}</Button>
              <p className="text-xs text-muted leading-relaxed">Select the items the reviewer has gone through. Items they asked to change should be edited in <code className="font-mono">legal_data.json</code>; their approval then shows as changed.</p>
            </form>
          </Card>
        ) : <Card className="p-5 text-sm text-muted">Only an administrator can record a verdict. You can download the review pack to give to counsel.</Card>}
      </div>
    </div>
  );
}
