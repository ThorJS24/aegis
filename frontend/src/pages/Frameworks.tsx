import { Info as InfoIcon } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router";
import { Badge, Bar, Card, CardHeader, cx, Info, PageHeader, Segmented, Skeleton } from "../components/ui";
import { useFrameworks } from "../lib/queries";

const tone = (m: number | null) => (m === null ? "var(--line)" : m >= 70 ? "var(--low)" : m >= 40 ? "var(--med)" : "var(--crit)");
const label = (m: number | null) => (m === null ? "Not assessed" : `${m}%`);

export default function Frameworks() {
  const { data, isLoading } = useFrameworks();
  const [fw, setFw] = useState<"iso" | "csf" | "cis">("iso");
  if (isLoading || !data) return <div className="space-y-4"><Skeleton className="h-10 w-72" /><Skeleton className="h-72" /></div>;
  const isoCovered = data.iso.reduce((a, t) => a + t.referenced, 0);
  const csfCats = data.csf.flatMap((f) => f.categories);
  const csfCovered = csfCats.filter((c) => c.controls.length).length;
  const cisCovered = data.cis.filter((c) => c.controls.length).length;

  return (
    <div className="space-y-6">
      <PageHeader title="Framework crosswalk" sub="One assessment, three standards. Every control you rate is mapped to ISO/IEC 27001:2022 Annex A, NIST CSF 2.0 and CIS Controls v8, so a single set of answers shows where you stand against each." />
      <div className="grid sm:grid-cols-3 gap-4">
        {[["ISO/IEC 27001:2022 Annex A", `${isoCovered} of 93 controls referenced`, isoCovered / 93, "iso"], ["NIST CSF 2.0", `${csfCovered} of ${csfCats.length} categories addressed`, csfCovered / csfCats.length, "csf"],
          ["CIS Controls v8", `${cisCovered} of 18 controls addressed`, cisCovered / 18, "cis"]].map(([t, sub, r, k]) => (
          <button type="button" key={k as string} onClick={() => setFw(k as typeof fw)} aria-pressed={fw === k} className={cx("card p-5 text-left transition-colors", fw === k && "border-brand")}>
            <div className="text-sm font-semibold">{t as string}</div><div className="text-xs text-muted mt-1">{sub as string}</div>
            <Bar value={(r as number) * 100} className="mt-4" height={5} />
          </button>
        ))}
      </div>
      <div className="flex items-start gap-3 rounded-xl border border-line bg-surface2 px-4 py-3 text-sm text-muted"><InfoIcon size={16} className="mt-0.5 shrink-0" /><p>{data.note} “Referenced” means at least one control in this tool addresses the item. It is not a certification claim, and items with no control here (for example most physical-security detail) need evidence from outside this tool.</p></div>
      <Segmented value={fw} onChange={setFw} options={[{ value: "iso", label: "ISO 27001" }, { value: "csf", label: "NIST CSF 2.0" }, { value: "cis", label: "CIS v8" }]} />

      {fw === "iso" && (
        <div className="grid md:grid-cols-2 gap-4">
          {data.iso.map((t) => (
            <Card key={t.key}>
              <CardHeader title={`${t.key} ${t.name} controls`} sub={`${t.referenced} of ${t.total} Annex A controls referenced`} action={<Badge>{label(t.maturity)}</Badge>} />
              <div className="px-5 pb-5 space-y-4">
                <div className="flex items-center gap-3"><Bar value={(t.referenced / t.total) * 100} color="var(--brand)" className="flex-1" /><span className="text-xs text-muted num w-20 text-right">coverage</span></div>
                <div className="flex items-center gap-3"><Bar value={t.maturity ?? 0} color={tone(t.maturity)} className="flex-1" /><span className="text-xs text-muted num w-20 text-right">maturity</span></div>
                <div><div className="text-xs text-muted mb-1.5">Annex A references</div><div className="flex flex-wrap gap-1.5">{t.refs.length ? t.refs.map((r) => <span key={r} className="px-1.5 h-5 inline-grid place-items-center rounded border border-line bg-surface2 text-[11px] font-mono">{r}</span>) : <span className="text-xs text-muted">None. This theme is mostly outside what software can show.</span>}</div></div>
                <div><div className="text-xs text-muted mb-1.5">Controls here</div><ul className="space-y-1">{t.controls.map((c) => <li key={c} className="text-sm"><span className="font-mono text-xs text-muted mr-2">{c}</span>{data.titles[c]}</li>)}</ul></div>
              </div>
            </Card>
          ))}
        </div>
      )}

      {fw === "csf" && (
        <div className="grid lg:grid-cols-2 gap-4">
          {data.csf.map((f) => (
            <Card key={f.key}>
              <CardHeader title={`${f.name} (${f.key})`} sub={`${f.covered} of ${f.total} categories addressed`} action={<Badge>{label(f.maturity)}</Badge>} />
              <ul className="px-5 pb-5 space-y-3">
                {f.categories.map((c) => (
                  <li key={c.id}>
                    <div className="flex items-baseline justify-between gap-3 text-sm"><span><span className="font-mono text-xs text-muted mr-2">{c.id}</span>{c.name}</span><span className={cx("text-xs num shrink-0", c.controls.length ? "" : "text-muted")}>{c.controls.length ? label(c.maturity) : "no control here"}</span></div>
                    <Bar value={c.maturity ?? 0} color={tone(c.maturity)} height={5} className="mt-1.5" />
                    {c.controls.length > 0 && <div className="text-xs text-muted mt-1.5">{c.controls.map((x) => `${x}`).join(", ")}</div>}
                  </li>
                ))}
              </ul>
            </Card>
          ))}
        </div>
      )}

      {fw === "cis" && (
        <Card>
          <CardHeader title="CIS Controls v8" sub="18 prioritised safeguards groups. Maturity is the average of the controls mapped to each." action={<Info text="CIS v8 has 153 individual safeguards. This view works at the level of the 18 controls." />} />
          <ul className="border-t border-line divide-y divide-line">
            {data.cis.map((c) => (
              <li key={c.id} className="px-5 py-3 grid sm:grid-cols-[2.5rem_minmax(0,1.2fr)_minmax(0,1fr)_5rem] gap-x-4 gap-y-1.5 items-center">
                <span className="font-mono text-sm text-muted">{String(c.id).padStart(2, "0")}</span>
                <div><div className="text-sm font-medium">{c.name}</div><div className="text-xs text-muted">{c.controls.length ? c.controls.join(", ") : "No control in this tool"}</div></div>
                <Bar value={c.maturity ?? 0} color={tone(c.maturity)} height={6} />
                <span className="text-sm num text-right">{label(c.maturity)}</span>
              </li>
            ))}
          </ul>
        </Card>
      )}
      <p className="text-xs text-muted"><Link to="/framework/controls" className="text-brand underline underline-offset-2">Rate more controls</Link> to fill in the grey items. Answers are shared across all three views.</p>
    </div>
  );
}
