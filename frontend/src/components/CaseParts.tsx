import { Check } from "lucide-react";
import { useState } from "react";
import type { Case } from "../lib/malwareCase";
import { Card, CardHeader, Input } from "./ui";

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

export function Manual({ id }: { id: string }) {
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
