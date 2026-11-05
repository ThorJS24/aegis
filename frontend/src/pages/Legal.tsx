import { ClockRulesCard } from "../components/ClockBasis";
import { useMutation, useQuery } from "@tanstack/react-query";
import { AlertTriangle, Check, Copy, Gavel, Scale, Search } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { Link, useSearchParams } from "react-router";
import { LegalAssistant } from "../components/LegalAssistant";
import { Badge, Button, Card, CardHeader, cx, Empty, Input, Label, PageHeader, Segmented, Select, Skeleton, Toggle, useToast } from "../components/ui";
import { useAiStatus } from "../lib/queries";
import { get, post } from "../lib/api";
import { countdown, dateTime } from "../lib/format";
import { useNow } from "../lib/state";
import type { FaqAnswer, LegalAdvice, LegalScenario } from "../lib/types";

type Facts = Record<string, boolean | string>;
interface Setup { scenarios: LegalScenario[]; facts: Record<string, string>; defaults: Facts; content: { version: string; last_reviewed: string; reviewed_by: string; commencement_note: string } }

const toLocal = (ts: number) => { const d = new Date(ts * 1000); d.setMinutes(d.getMinutes() - d.getTimezoneOffset()); return d.toISOString().slice(0, 16); };

export default function Legal() {
  const toast = useToast();
  const [params] = useSearchParams();
  const incident = params.get("incident");
  const { data: setup } = useQuery({ queryKey: ["legal-setup"], queryFn: () => get<Setup>("/api/legal/scenarios"), staleTime: 30_000 });
  const [scenario, setScenario] = useState("data_breach");
  const [facts, setFacts] = useState<Facts>({});
  const [when, setWhen] = useState(() => toLocal(Date.now() / 1000));
  const started = useRef(false);

  const advise = useMutation({
    mutationFn: (v: { scenario: string; facts: Facts; at: string }) => post<LegalAdvice>("/api/legal/advise", { scenario: v.scenario, facts: v.facts, discovered_at: new Date(v.at).getTime() / 1000 }),
    onError: (e) => toast((e as Error).message, "error"),
  });

  // biome-ignore lint/correctness/useExhaustiveDependencies: deliberate: it runs for the stated trigger only; the other values are read fresh when it fires, or are stable handlers
  useEffect(() => {
    if (!setup || started.current) return;
    started.current = true;
    setFacts(setup.defaults);
    if (incident) {
      get<{ scenario: string; discovered_at: number; facts: Facts }>(`/api/legal/from-incident/${incident}`).then((r) => {
        setScenario(r.scenario); setFacts(r.facts); const w = toLocal(r.discovered_at); setWhen(w);
        advise.mutate({ scenario: r.scenario, facts: r.facts, at: w });
      }).catch((e) => toast((e as Error).message, "error"));
    }
  }, [setup]); // eslint-disable-line react-hooks/exhaustive-deps

  const current = setup?.scenarios.find((s) => s.id === scenario);
  const run = () => advise.mutate({ scenario, facts, at: when });

  return (
    <div className="space-y-6">
      <PageHeader title="Legal advisor" sub="Choose what happened and get the obligations, deadlines, who to notify, what you could be exposed to, and draft notices. Built on the DPDP Act and Rules, IT Act, CERT-In Directions and PCI DSS."
        actions={<div className="flex items-center gap-2">{incident && <Badge tone="brand">From incident #{incident}</Badge>}<Link to="/legal/review"><Button variant="outline" icon={<Scale size={14} />}>Counsel review</Button></Link></div>} />
      <div className="flex items-start gap-3 rounded-xl border border-med/40 bg-med/5 px-4 py-3 text-sm">
        <AlertTriangle size={16} className="mt-0.5 shrink-0 text-med" />
        <p className="text-muted"><span className="text-ink font-medium">Decision support, not legal advice.</span> It summarises the law and your obligations so you can act fast. Items marked Verify depend on commencement dates or scope. Confirm with a qualified lawyer before filing or sending anything.</p>
      </div>
      <p className="text-xs text-muted -mt-2 min-h-4">{setup && <>Legal content version {setup.content.version}, last reviewed {setup.content.last_reviewed}: <span className="text-ink">{setup.content.reviewed_by}</span>. {setup.content.commencement_note}</>}</p>
      <ClockRulesCard />
      <AskBox />
      <div className="grid xl:grid-cols-[380px_minmax(0,1fr)] gap-4 items-start">
        <Card className="xl:sticky xl:top-24">
          <CardHeader title="Situation" sub="What happened?" icon={<Gavel size={16} />} />
          <div className="px-5 pb-5 space-y-5">
            {!setup ? <Skeleton className="h-64" /> : (<>
              <div className="space-y-1.5 max-h-72 overflow-y-auto pr-1 -mr-1">
                {setup.scenarios.map((s) => (
                  <button type="button" key={s.id} onClick={() => setScenario(s.id)} aria-pressed={scenario === s.id}
                    className={cx("w-full text-left px-3 py-2.5 rounded-lg border transition-colors", scenario === s.id ? "border-brand bg-brand/5" : "border-line hover:bg-surface2")}>
                    <div className="text-sm font-medium">{s.title}</div>
                  </button>
                ))}
              </div>
              {current && <p className="text-sm text-muted">{current.summary}</p>}
              <div>
                <Label htmlFor="when">When did you find out?</Label>
                <Input id="when" type="datetime-local" value={when} onChange={(e) => setWhen(e.target.value)} />
                <p className="text-xs text-muted mt-1.5">Deadlines count from this moment.</p>
              </div>
              <div className="space-y-2.5">
                {current?.facts.map((k) => (
                  <label key={k} className="flex items-center justify-between gap-3 text-sm"><span>{setup.facts[k]}</span>
                    <Toggle checked={!!facts[k]} onChange={(v) => setFacts({ ...facts, [k]: v })} label={setup.facts[k]} /></label>
                ))}
              </div>
              {current?.facts.includes("personal_data") && (
                <div><Label htmlFor="cnt">People affected</Label>
                  <Select id="cnt" value={String(facts.affected_count ?? "unknown")} onChange={(e) => setFacts({ ...facts, affected_count: e.target.value })}>
                    <option value="unknown">Not known yet</option><option value="under_100">Fewer than 100</option><option value="100_10000">100 to 10,000</option><option value="over_10000">More than 10,000</option>
                  </Select></div>
              )}
              <Button variant="primary" className="w-full" onClick={run} loading={advise.isPending}>Get guidance</Button>
            </>)}
          </div>
        </Card>
        <div className="min-w-0 space-y-4">
          {advise.data ? <Result a={advise.data} /> : (
            <Card><Empty icon={<Gavel size={20} />} title="Pick a situation and get guidance" hint="You will see a deadline timeline with live countdowns, who must be told, penalties, and drafts you can copy." /></Card>
          )}
        </div>
      </div>
    </div>
  );
}

function AskBox() {
  const { data: ai } = useAiStatus();
  const [mode, setMode] = useState<"ai" | "search">("ai");
  const useAi = !!ai?.enabled && mode === "ai";
  return (
    <Card className="p-5">
      {ai?.enabled && <div className="mb-4"><Segmented value={mode} onChange={setMode} size="sm" options={[{ value: "ai", label: "AI assistant" }, { value: "search", label: "Quick answers" }]} /></div>}
      {useAi ? <LegalAssistant /> : <ClassicAsk />}
    </Card>
  );
}

function ClassicAsk() {
  const toast = useToast();
  const [q, setQ] = useState("");
  const ask = useMutation({ mutationFn: (text: string) => post<{ answers: FaqAnswer[] }>("/api/legal/ask", { q: text }), onError: (e) => toast((e as Error).message, "error") });
  return (
    <div>
      <form onSubmit={(e) => { e.preventDefault(); q.trim().length >= 3 && ask.mutate(q); }} className="flex gap-3">
        <div className="relative flex-1"><Search size={15} className="absolute left-3 top-1/2 -translate-y-1/2 text-muted" />
          <Input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Ask a question, e.g. “do we need parental consent for students?”" className="pl-9 h-10" aria-label="Ask a legal question" maxLength={300} /></div>
        <Button type="submit" variant="outline" loading={ask.isPending} className="h-10">Ask</Button>
      </form>
      {ask.data && (ask.data.answers.length === 0 ? <p className="text-sm text-muted mt-4">No close match. Try the scenarios below, or rephrase with words like breach, consent, CERT-In, logs, card, erasure.</p> : (
        <ul className="mt-4 divide-y divide-line">
          {ask.data.answers.map((a) => (
            <li key={a.question} className="py-3 first:pt-0 last:pb-0"><div className="text-sm font-medium">{a.question}</div><p className="text-sm text-muted mt-1 leading-relaxed">{a.answer}</p><div className="text-xs text-muted mt-1.5">Source: {a.source}</div></li>
          ))}
        </ul>
      ))}
    </div>
  );
}

function Result({ a }: { a: LegalAdvice }) {
  const now = useNow();
  const toast = useToast();
  const copy = (t: string) => { navigator.clipboard?.writeText(t); toast("Draft copied", "ok"); };
  return (
    <>
      <Card className="p-6">
        <div className="text-xs text-muted">Guidance for</div>
        <h2 className="text-xl font-semibold tracking-tight mt-0.5">{a.scenario.title}</h2>
        <p className="text-sm mt-3 leading-relaxed">{a.headline}</p>
        <div className="flex flex-wrap gap-2 mt-4">{a.notify.map((n) => <Badge key={n} tone="brand">{n}</Badge>)}</div>
      </Card>

      <Card>
        <CardHeader title="Deadlines and actions" sub={`Counting from ${dateTime(a.discovered_at)}`} />
        <ol className="border-t border-line divide-y divide-line">
          {a.obligations.map((o) => {
            const c = o.due_at && !o.asap ? countdown(o.due_at, now) : null;
            return (
              <li key={o.id} className="px-5 py-4">
                <div className="flex flex-wrap items-center gap-2">
                  <Badge tone={o.kind === "mandatory" ? "crit" : "neutral"}>{o.kind === "mandatory" ? "Mandatory" : "Recommended"}</Badge>
                  <Badge tone={c?.overdue ? "crit" : "brand"}>{o.due_label}</Badge>
                  {c && <span className={cx("font-mono text-xs num", c.overdue ? "text-crit" : "text-muted")}>{c.overdue ? "overdue " : ""}{c.text}</span>}
                  {o.verify && <Badge tone="med">Verify</Badge>}
                </div>
                <div className="text-sm font-medium mt-2">{o.action}</div>
                <div className="text-xs text-muted mt-0.5">To: {o.who}</div>
                <p className="text-sm text-muted mt-2 leading-relaxed">{o.detail}</p>
                {o.note && <p className="text-sm mt-2 rounded-lg bg-med/5 border border-med/30 px-3 py-2">{o.note}</p>}
                <div className="text-xs text-muted mt-2">{o.law} · {o.ref}</div>
              </li>
            );
          })}
        </ol>
      </Card>

      <div className="grid md:grid-cols-2 gap-4">
        <Card className="p-6">
          <h3 className="font-semibold">Exposure if you get this wrong</h3>
          {a.exposure.length === 0 ? <p className="text-sm text-muted mt-2">No specific statutory penalty is attached to the steps above.</p> : (
            <ul className="mt-3 space-y-3">{a.exposure.map((e) => <li key={e.item + e.ref} className="text-sm"><div className="font-medium">{e.item}</div><div className="text-muted">{e.penalty}{e.verify && <span className="text-med"> · verify</span>}</div><div className="text-xs text-muted">{e.ref}</div></li>)}</ul>
          )}
        </Card>
        <Card className="p-6">
          <h3 className="font-semibold">Evidence to preserve</h3>
          <ul className="mt-3 space-y-2">{a.evidence.map((e) => <li key={e} className="flex gap-2 text-sm text-muted"><Check size={15} className="mt-0.5 text-low shrink-0" />{e}</li>)}</ul>
          <h3 className="font-semibold mt-6">Avoid</h3>
          <ul className="mt-3 space-y-2">{a.avoid.map((e) => <li key={e} className="flex gap-2 text-sm text-muted"><AlertTriangle size={15} className="mt-0.5 text-high shrink-0" />{e}</li>)}</ul>
        </Card>
      </div>

      {a.drafts.length > 0 && (
        <Card>
          <CardHeader title="Drafts" sub="Fill the bracketed fields, then have counsel review before sending" />
          <div className="border-t border-line divide-y divide-line">
            {a.drafts.map((d) => (
              <div key={d.id} className="p-5">
                <div className="flex items-center justify-between mb-3"><h4 className="text-sm font-semibold">{d.title}</h4>
                  <Button size="sm" icon={<Copy size={13} />} onClick={() => copy(d.body)}>Copy</Button></div>
                <pre className="whitespace-pre-wrap font-mono text-[12.5px] leading-relaxed p-4 rounded-lg bg-surface2 border border-line">{d.body}</pre>
              </div>
            ))}
          </div>
        </Card>
      )}
      <p className="text-xs text-muted px-1">{a.disclaimer}</p>
    </>
  );
}
