// biome-ignore-all lint/suspicious/noArrayIndexKey: these lists are built in place and never reordered or filtered while shown, and their items have no identity of their own, so the position is the key
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { AlertTriangle, CheckCircle2, CircleHelp, Play, XCircle } from "lucide-react";
import { Link } from "react-router";
import { Badge, Button, Card, CardHeader, cx, Empty, PageHeader, Skeleton, useToast, type Tone } from "../components/ui";
import { get, post } from "../lib/api";
import { ago } from "../lib/format";
import type { Me } from "../lib/types";

type Status = "pass" | "warn" | "fail" | "unknown";
interface Check { id: string; title: string; status: Status; detail: string; controls: string[]; previous: Status | null; trend: Status[] }
interface Mismatch { control: string; claimed: number; check: string; title: string; status: Status; detail: string }
interface Report { checks: Check[]; counts: Record<Status, number>; mismatches: Mismatch[]; last_run: number | null; note: string }

const LOOK: Record<Status, { tone: Tone; label: string; icon: React.ReactNode; dot: string }> = {
  pass: { tone: "low", label: "Pass", icon: <CheckCircle2 size={18} className="text-low" />, dot: "var(--low)" },
  warn: { tone: "med", label: "Warning", icon: <AlertTriangle size={18} className="text-med" />, dot: "var(--med)" },
  fail: { tone: "crit", label: "Fail", icon: <XCircle size={18} className="text-crit" />, dot: "var(--crit)" },
  unknown: { tone: "neutral", label: "Unknown", icon: <CircleHelp size={18} className="text-muted" />, dot: "var(--muted)" },
};
const LEVEL = ["Not in place", "Informal", "Defined", "Managed", "Optimised"];

/** Facts the application can observe about itself, next to what people claimed in the assessment. */
export default function SelfChecks({ me }: { me: Me }) {
  const qc = useQueryClient();
  const toast = useToast();
  const { data, isLoading } = useQuery({ queryKey: ["selfchecks"], queryFn: () => get<Report>("/api/selfchecks") });
  const run = useMutation({ mutationFn: () => post<Report>("/api/selfchecks/run"), onSuccess: (r) => { qc.setQueryData(["selfchecks"], r); qc.invalidateQueries({ queryKey: ["inbox"] }); toast("Checks finished", "ok"); }, onError: (e) => toast((e as Error).message, "error") });
  const c = data?.counts;
  return (
    <div className="space-y-6">
      <PageHeader title="Self-checks" sub="Once a day, and whenever you ask, the application looks at its own state (accounts, audit trail, backups, deadlines, reviews) and compares it with what the assessment claims. It reports; it never changes a rating."
        actions={me.role !== "viewer" ? <Button variant="primary" icon={<Play size={14} />} loading={run.isPending} onClick={() => run.mutate()}>Run now</Button> : undefined} />
      {isLoading || !data || !c ? <Skeleton className="h-40" /> : data.checks.length === 0 ? (
        <Card><Empty title="No checks have run yet" hint={me.role !== "viewer" ? "Press Run now. After that they run by themselves once a day." : "An analyst can run them; they also run once a day."} /></Card>
      ) : (
        <>
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
            {(["pass", "warn", "fail", "unknown"] as Status[]).map((s) => <Card key={s} className="p-4"><div className="text-xs text-muted">{LOOK[s].label}</div><div className={cx("text-2xl font-semibold num mt-1", s === "fail" && c[s] > 0 && "text-crit")}>{c[s]}</div></Card>)}
          </div>
          {data.mismatches.length > 0 && (
            <div className="rounded-xl border border-high/40 bg-high/5 p-4" role="alert">
              <div className="font-semibold text-sm flex items-center gap-2"><AlertTriangle size={16} className="text-high" />Claimed in the assessment, contradicted by a check</div>
              <ul className="mt-2 space-y-2 text-sm">
                {data.mismatches.map((m) => (
                  <li key={m.control + m.check}><Link to="/framework/controls" className="font-medium hover:underline">{m.control}</Link> is rated <strong>{LEVEL[m.claimed]}</strong>, but “{m.title}” {m.status === "fail" ? "fails" : "warns"}: <span className="text-muted">{m.detail}</span></li>
                ))}
              </ul>
              <p className="text-xs text-muted mt-3">Either fix the thing, or lower the rating until it is fixed. The rating stays as someone set it until a person changes it.</p>
            </div>
          )}
          <Card>
            <CardHeader title="Checks" sub={data.last_run ? `Last run ${ago(data.last_run)}` : ""} />
            <ul className="divide-y divide-line border-t border-line">
              {data.checks.map((k) => (
                <li key={k.id} className="px-5 py-4 flex gap-3">
                  <span className="mt-0.5 shrink-0" aria-hidden>{LOOK[k.status].icon}</span>
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-2 flex-wrap"><span className="text-sm font-medium">{k.title}</span><Badge tone={LOOK[k.status].tone}>{LOOK[k.status].label}</Badge>
                      {k.previous && k.previous !== k.status && <span className="text-xs text-muted">was {LOOK[k.previous].label.toLowerCase()}</span>}</div>
                    <p className="text-sm text-muted mt-1 leading-relaxed">{k.detail}</p>
                    {k.controls.length > 0 && <div className="text-xs text-muted mt-1.5">Bears on {k.controls.map((x, i) => <span key={x}>{i ? ", " : ""}<Link to="/framework/controls" className="hover:underline">{x}</Link></span>)}</div>}
                  </div>
                  <div className="hidden sm:flex items-center gap-1 shrink-0" aria-label={`Recent results: ${k.trend.join(", ")}`} role="img">{k.trend.slice(-14).map((t, i) => <span key={i} className="size-2 rounded-full" style={{ background: LOOK[t].dot }} />)}</div>
                </li>
              ))}
            </ul>
          </Card>
          <p className="text-xs text-muted leading-relaxed">{data.note} A check can only see what this application can see; it cannot tell, for example, whether a reverse proxy in front of it uses HTTPS.</p>
        </>
      )}
    </div>
  );
}
