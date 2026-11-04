import { useState } from "react";
import { count, outcome } from "../lib/baserate";
import { useModels } from "../lib/queries";
import { Provenance } from "./Provenance";
import { Card, CardHeader, Segmented, Skeleton } from "./ui";

const ONE_IN = [100, 1_000, 10_000, 100_000] as const;
const VOLUME = [10_000, 100_000, 1_000_000] as const;
const MINUTES_PER_ALERT = 2;

/** The honest version of a model's score: what it does at a realistic share of attacks, in alerts an analyst would actually face. */
export function BaseRate() {
  const { data, isLoading } = useModels();
  const m = data?.metrics?.models;
  const [which, setWhich] = useState<"nsl" | "unsw" | "urls">("nsl");
  const [oneIn, setOneIn] = useState<number>(10_000);
  const [volume, setVolume] = useState<number>(100_000);
  if (isLoading) return <Skeleton className="h-64" />;
  if (!m) return null;
  const model = m[which];
  const { recall, false_positive_rate: fpr, precision: quoted } = model.binary.at_threshold;
  const o = outcome(recall, fpr, oneIn, volume);
  const unit = which === "urls" ? "links" : "connections";
  const share = o.alerts > 0 ? (o.caught / o.alerts) * 100 : 0;
  const hours = (o.alerts * MINUTES_PER_ALERT) / 60;
  const testShare = Math.round((model.test_rows > 0 ? (which === "nsl" ? 0.569 : which === "unsw" ? 0.551 : 0.5) : 0) * 100);
  return (
    <Card>
      <CardHeader title="What this means on a real network" action={<Provenance kind="model" />} sub="The precision quoted for a model comes from a test set that is mostly attacks. Real traffic is almost all harmless." />
      <div className="px-5 pb-5 space-y-5">
        <div className="flex flex-wrap items-end gap-x-6 gap-y-3">
          <div><div className="text-xs text-muted mb-1.5">Model</div><Segmented size="sm" value={which} onChange={setWhich} options={[{ value: "nsl", label: "Network (1999 style)" }, { value: "unsw", label: "Network (2015 style)" }, { value: "urls", label: "Links" }]} /></div>
          <div><div className="text-xs text-muted mb-1.5">Real attacks are</div><Segmented size="sm" value={oneIn} onChange={setOneIn} options={ONE_IN.map((v) => ({ value: v, label: `1 in ${v.toLocaleString("en-IN")}` }))} /></div>
          <div><div className="text-xs text-muted mb-1.5">{unit[0].toUpperCase() + unit.slice(1)} per day</div><Segmented size="sm" value={volume} onChange={setVolume} options={VOLUME.map((v) => ({ value: v, label: v.toLocaleString("en-IN") }))} /></div>
        </div>

        <dl className="grid grid-cols-2 lg:grid-cols-4 gap-3" aria-live="polite">
          <div className="rounded-xl border border-line p-3"><dt className="text-xs text-muted">Real attacks</dt><dd className="text-xl font-semibold num mt-1">{count(o.attacks)}</dd><dd className="text-[11px] text-muted mt-0.5">in {volume.toLocaleString("en-IN")} {unit}</dd></div>
          <div className="rounded-xl border border-line p-3"><dt className="text-xs text-muted">Caught</dt><dd className="text-xl font-semibold num mt-1">{count(o.caught)}</dd><dd className="text-[11px] text-muted mt-0.5">{(recall * 100).toFixed(0)}% of attacks, so {(100 - recall * 100).toFixed(0)}% are missed</dd></div>
          <div className="rounded-xl border border-line p-3"><dt className="text-xs text-muted">False alerts</dt><dd className="text-xl font-semibold num mt-1">{count(o.falseAlerts)}</dd><dd className="text-[11px] text-muted mt-0.5">{(fpr * 100).toFixed(1)}% of harmless {unit}</dd></div>
          <div className="rounded-xl border border-line p-3"><dt className="text-xs text-muted">An alert is real</dt><dd className="text-xl font-semibold num mt-1">{share < 0.1 ? "under 0.1%" : `${share.toFixed(share < 10 ? 1 : 0)}%`}</dd><dd className="text-[11px] text-muted mt-0.5">of the time (quoted: {(quoted * 100).toFixed(0)}%)</dd></div>
        </dl>

        <div>
          <div className="flex h-2.5 rounded-full overflow-hidden bg-surface2" role="img" aria-label={`${share.toFixed(1)} percent of alerts are real`}>
            <div className="bg-brand" style={{ width: `${Math.max(share, o.alerts > 0 && share > 0 ? 0.6 : 0)}%` }} />
          </div>
          <div className="flex justify-between text-[11px] text-muted mt-1.5"><span>Real alerts</span><span>False alerts</span></div>
        </div>

        <p className="text-sm leading-relaxed">
          An analyst would face <span className="font-semibold num">{count(o.alerts)}</span> alerts a day to find <span className="font-semibold num">{count(o.caught)}</span> real {o.caught >= 1.5 ? "attacks" : "attack"}.
          At {MINUTES_PER_ALERT} minutes each, that is <span className="font-semibold num">{hours >= 10 ? Math.round(hours) : hours.toFixed(1)}</span> hours of triage a day.
          {share < 5 ? " Used on its own, this model would bury the team. Treat it as one weak signal to combine with others, not as a verdict." : " At this rate the alerts are usable, but check how many real attacks you expect before trusting it."}
        </p>

        <details className="text-xs text-muted leading-relaxed">
          <summary className="cursor-pointer text-brand hover:underline">How this is worked out, and what the number leaves out</summary>
          <ul className="list-disc pl-5 mt-2 space-y-1.5">
            <li>It uses only the model's own measured recall ({(recall * 100).toFixed(1)}%) and false-positive rate ({(fpr * 100).toFixed(2)}%) at the chosen threshold. Chance an alert is real = recall × share of attacks, divided by (recall × share of attacks + false-positive rate × share of harmless traffic).</li>
            <li>The {(quoted * 100).toFixed(0)}% precision quoted for this model was measured on a test set where about {testShare}% of rows were attacks. At {`1 in ${oneIn.toLocaleString("en-IN")}`} the same model is a very different tool.</li>
            <li>{model.note}</li>
            <li>The datasets are lab recordings, not your network. Expect different numbers on your own traffic, which is why Aegis watches each model for drift and treats a model alert as one signal among several.</li>
            <li>Raising the threshold cuts false alerts but misses more real attacks. There is no setting that fixes both.</li>
          </ul>
        </details>
      </div>
    </Card>
  );
}
