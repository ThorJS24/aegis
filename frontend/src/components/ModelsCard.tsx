import { useMutation } from "@tanstack/react-query";
import { Activity, AlertTriangle, Database, Link2 } from "lucide-react";
import { useState } from "react";
import { CartesianGrid, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { post } from "../lib/api";
import { useDrift, useModels } from "../lib/queries";
import type { LinkCheck, ModelMetrics } from "../lib/types";
import { Provenance } from "./Provenance";
import { Badge, Bar, Button, Card, CardHeader, cx, Input, Skeleton, Spark, useToast, type Tone } from "./ui";

const pct = (n: number, d = 1) => `${(n * 100).toFixed(d)}%`;
const FAMILY: Record<string, string> = { normal: "Normal", dos: "Denial of service", probe: "Probe / scan", r2l: "Remote to local", u2r: "User to root" };
const tip = { background: "var(--surface)", border: "1px solid var(--line)", borderRadius: 8, fontSize: 12 };

function Model({ m, runtime, warn }: { m: ModelMetrics; runtime: string; warn?: string }) {
  const b = m.binary, t = b.at_threshold;
  const stats: [string, string, Tone?][] = [["Precision", pct(t.precision)], ["Recall", pct(t.recall)], ["False alarms", pct(t.false_positive_rate), t.false_positive_rate > 0.1 ? "crit" : undefined], ["ROC-AUC", b.roc_auc.toFixed(3)], ["PR-AUC", b.pr_auc.toFixed(3)]];
  return (
    <div className="p-5 space-y-5">
      <div>
        <div className="font-semibold">{m.name}</div>
        <div className="text-xs text-muted mt-0.5">{m.dataset} · {m.model}</div>
        <div className="text-xs text-muted mt-0.5 num">{m.train_rows.toLocaleString()} train · {b.validation_rows.toLocaleString()} validation · {m.test_rows.toLocaleString()} held-out test · {m.features} features</div>
        <div className="text-xs text-muted">Split: {m.split}</div>
      </div>
      {warn && <div className="flex gap-2 rounded-lg border border-high/40 bg-high/5 px-3 py-2 text-xs"><AlertTriangle size={14} className="mt-0.5 shrink-0 text-high" /><span>{warn}</span></div>}
      <div>
        <div className="text-xs text-muted mb-2">At the alert threshold {b.threshold} ({b.threshold_rule}, chosen on validation data, not the test set)</div>
        <dl className="grid grid-cols-5 gap-2">
          {stats.map(([k, v, tone]) => <div key={k}><dt className="text-xs text-muted">{k}</dt><dd className={cx("text-base font-semibold num mt-0.5", tone === "crit" && "text-crit")}>{v}</dd></div>)}
        </dl>
      </div>
      <div className="h-36">
        <div className="text-xs text-muted mb-1">Precision-recall curve on held-out data</div>
        <ResponsiveContainer width="100%" height="85%">
          <LineChart data={b.pr_curve} margin={{ top: 4, right: 8, left: -18, bottom: 0 }}>
            <CartesianGrid stroke="var(--line)" strokeDasharray="3 3" />
            <XAxis dataKey="r" type="number" domain={[0, 1]} tick={{ fill: "var(--muted)", fontSize: 10 }} tickFormatter={(v) => `${Math.round(v * 100)}%`} />
            <YAxis domain={[0, 1]} tick={{ fill: "var(--muted)", fontSize: 10 }} tickFormatter={(v) => `${Math.round(v * 100)}%`} />
            <Tooltip contentStyle={tip} formatter={(v) => `${(Number(v) * 100).toFixed(1)}%`} labelFormatter={(l) => `Recall ${(Number(l) * 100).toFixed(0)}%`} />
            <Line type="monotone" dataKey="p" name="Precision" stroke="var(--brand)" strokeWidth={1.8} dot={false} isAnimationActive={false} />
          </LineChart>
        </ResponsiveContainer>
      </div>
      {m.per_class && (
        <div>
          <div className="text-xs font-medium text-muted mb-2">Recall by traffic type</div>
          <ul className="space-y-1.5">
            {Object.entries(m.per_class).map(([k, v]) => (
              <li key={k} className="grid grid-cols-[120px_minmax(0,1fr)_40px] items-center gap-3 text-sm">
                <span className="text-muted truncate">{FAMILY[k] ?? k}</span>
                <Bar value={v.recall * 100} color={v.recall >= 0.7 ? "var(--low)" : v.recall >= 0.4 ? "var(--med)" : "var(--crit)"} height={6} />
                <span className="num text-right">{Math.round(v.recall * 100)}%</span>
              </li>
            ))}
          </ul>
        </div>
      )}
      {b.out_of_distribution && (
        <div className="text-xs text-muted leading-relaxed">
          <span className="font-medium text-ink">Independent sanity check:</span> {b.out_of_distribution.urls} hand-written real-world style links the model never saw: {Math.round(b.out_of_distribution.accuracy * 100)}% correct
          ({b.out_of_distribution.legit_flagged} legitimate flagged, {b.out_of_distribution.phishing_missed} phishing missed). Small and subjective: a smoke test, not a benchmark.
        </div>
      )}
      <p className="text-xs text-muted leading-relaxed">{m.note}</p>
      <div className="text-xs text-muted num border-t border-line pt-3">{runtime}</div>
    </div>
  );
}

export function ModelsCard() {
  const { data, isLoading } = useModels();
  const m = data?.metrics?.models;
  return (
    <Card>
      <CardHeader title="Detection models" icon={<Database size={16} />} action={<Provenance kind="model" />}
        sub="Trained on public datasets and evaluated on data they never saw. The SIEM replays real held-out records through them." />
      {isLoading ? <div className="p-5 pt-0"><Skeleton className="h-56" /></div> : !m ? (
        <p className="px-5 pb-5 text-sm text-muted">{data?.error ?? "Models are not trained yet. Run ml/train.py to build them."}</p>
      ) : (
        <div className="grid xl:grid-cols-3 xl:divide-x divide-line border-t border-line">
          <Model m={m.nsl} runtime={`${data!.stats.flows_scored.toLocaleString()} connections scored, ${data!.stats.flows_flagged.toLocaleString()} flagged since start`} />
          <Model m={m.unsw} warn={`False-alarm rate is ${pct(m.unsw.binary.at_threshold.false_positive_rate, 0)} on the official test partition (distribution shift between partitions). Used only in dedicated replay scenarios, never in background traffic. Do not rely on it alone.`}
            runtime="Replay scenario: “Replay real exploit traffic (UNSW-NB15)”" />
          <Model m={m.urls} runtime={`${data!.stats.urls_scored.toLocaleString()} links scored in replay, ${data!.stats.links_checked.toLocaleString()} typed into the checker`} />
        </div>
      )}
    </Card>
  );
}

const DRIFT: Record<string, { tone: Tone; label: string }> = { collecting: { tone: "neutral", label: "Collecting" }, stable: { tone: "low", label: "Stable" }, watch: { tone: "med", label: "Watch" }, drift: { tone: "crit", label: "Drifting" } };

/** Has the data a model is seeing moved away from the data it was evaluated on? Compares score distributions (PSI) and the share flagged. */
export function DriftCard() {
  const { data, isLoading } = useDrift();
  return (
    <Card>
      <CardHeader title="Model drift" icon={<Activity size={16} />}
        sub={`Compares what each model is scoring now with the held-out data it was evaluated on. Under ${data?.thresholds.watch ?? 0.1} is stable, up to ${data?.thresholds.drift ?? 0.25} worth watching, above that a real shift.`} />
      {isLoading ? <div className="p-5 pt-0"><Skeleton className="h-28" /></div> : (
        <div className="border-t border-line">
          <ul className="divide-y divide-line">
            {data?.current.map((m) => {
              const hist = data.history.filter((h) => h.model === m.model).map((h) => h.psi);
              const d = DRIFT[m.status];
              return (
                <li key={m.model} className="px-5 py-3.5 grid sm:grid-cols-[minmax(0,1.4fr)_auto_minmax(0,1fr)_96px] gap-x-6 gap-y-2 items-center">
                  <div className="min-w-0"><div className="text-sm font-medium">{m.label}</div><div className="text-xs text-muted num">{m.n.toLocaleString()} recent · baseline {m.baseline_n.toLocaleString()} records</div></div>
                  <Badge tone={d.tone}>{d.label}</Badge>
                  <dl className="text-xs grid grid-cols-3 gap-2">
                    <div><dt className="text-muted">PSI</dt><dd className="num font-semibold text-sm">{m.psi === null ? "–" : m.psi.toFixed(3)}</dd></div>
                    <div><dt className="text-muted">Flagged</dt><dd className="num font-semibold text-sm">{m.flag_rate === null ? "–" : pct(m.flag_rate, 0)}</dd></div>
                    <div><dt className="text-muted">Expected</dt><dd className="num font-semibold text-sm">{pct(m.base_flag_rate, 0)}</dd></div>
                  </dl>
                  <div role="img" aria-label={`PSI trend for ${m.label}`}>{hist.length > 1 ? <Spark data={hist} height={32} color={m.status === "drift" ? "var(--crit)" : "var(--brand)"} /> : <span className="text-xs text-muted">No trend yet</span>}</div>
                </li>
              );
            })}
            {!data?.current.length && <li className="px-5 py-4 text-sm text-muted">The models are not loaded, so there is nothing to compare.</li>}
          </ul>
          <p className="px-5 py-3 text-xs text-muted leading-relaxed border-t border-line">{data?.caveat} A snapshot is stored about every 30 minutes (needs {data?.min_records} recent records before a verdict). Counters restart with the server.</p>
        </div>
      )}
    </Card>
  );
}

const VERDICT: Record<string, { tone: Tone; label: string }> = {
  phishing: { tone: "crit", label: "Likely phishing" }, suspicious: { tone: "high", label: "Suspicious" },
  "no strong warning": { tone: "neutral", label: "No strong warning" }, "looks legitimate": { tone: "low", label: "Looks legitimate" },
};

export function LinkChecker() {
  const toast = useToast();
  const [url, setUrl] = useState("");
  const check = useMutation({ mutationFn: (u: string) => post<LinkCheck>("/api/tools/check-url", { url: u }), onError: (e) => toast((e as Error).message, "error") });
  const r = check.data;
  return (
    <Card>
      <CardHeader title="Link checker" icon={<Link2 size={16} />} sub="Paste a link from a suspicious e-mail. Only the web address is analysed; the page is never opened." />
      <div className="px-5 pb-5 space-y-4">
        <form onSubmit={(e) => { e.preventDefault(); url.trim().length >= 3 && check.mutate(url.trim()); }} className="flex gap-3">
          <Input value={url} onChange={(e) => setUrl(e.target.value)} placeholder="https://secure-login.example-bank.xyz/verify" maxLength={2048} aria-label="Link to check" className="font-mono text-xs" />
          <Button type="submit" variant="primary" loading={check.isPending}>Check</Button>
        </form>
        {r && (
          <div className="space-y-3 rounded-xl border border-line p-4">
            <div className="flex flex-wrap items-center gap-2"><Badge tone={VERDICT[r.verdict]?.tone ?? "neutral"}>{VERDICT[r.verdict]?.label ?? r.verdict}</Badge><span className="text-xs text-muted">{r.basis}</span></div>
            <div className="text-xs text-muted font-mono break-all">Host: {r.host || "(none)"}</div>
            {r.reasons.length > 0 && <ul className="text-sm space-y-1 list-disc pl-5">{r.reasons.map((x) => <li key={x}>{x}</li>)}</ul>}
            <p className="text-xs text-muted leading-relaxed">{r.caveat}</p>
          </div>
        )}
      </div>
    </Card>
  );
}
