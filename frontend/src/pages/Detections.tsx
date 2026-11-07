import { useMutation, useQueryClient } from "@tanstack/react-query";
import { FlaskConical, Plus, Trash2 } from "lucide-react";
import { useState } from "react";
import { Badge, Button, Card, CardHeader, Empty, Info, Input, Label, Modal, PageHeader, Select, Skeleton, Tabs, useToast } from "../components/ui";
import { del, post } from "../lib/api";
import { LogImport, Playbooks, RuleQuality, ThreatIntel } from "../components/SiemTools";
import { useAttack, useRules } from "../lib/queries";
import type { Me } from "../lib/types";

const SOURCES = ["", "web", "iot", "mail", "cloud", "network", "payments", "auth", "app", "endpoint"];
const blank = { name: "", source: "", kind: "", contains: "", threshold: 5, window: 60, group_by: "ip" as "ip" | "actor", severity: 2, tactic: "", technique: "", enabled: true };
type Form = typeof blank;
type TestResult = { events_scanned: number; events_matched: number; would_fire: number; examples: { ts: number; entity: string; count: number }[] };

/** MITRE ATT&CK coverage of the built-in rules, plus a small Sigma-style builder for your own. */
export default function Detections({ me }: { me: Me }) {
  const [tab, setTab] = useState<"attack" | "rules" | "quality" | "playbooks" | "intel" | "import">("attack");
  return (
    <div className="space-y-6">
      <PageHeader title="Detection rules" sub="What this SIEM can see, mapped to MITRE ATT&CK, and a rule builder for adding your own. Test a rule against recent events before you switch it on." />
      <Tabs value={tab} onChange={setTab} tabs={[{ id: "attack", label: "ATT&CK coverage" }, { id: "rules", label: "Custom rules" }, { id: "quality", label: "Rule quality" }, { id: "playbooks", label: "Playbooks" }, { id: "intel", label: "Threat intel" }, { id: "import", label: "Import logs" }]} />
      {tab === "attack" && <Attack />}{tab === "rules" && <Rules me={me} />}{tab === "quality" && <RuleQuality />}{tab === "playbooks" && <Playbooks me={me} />}{tab === "intel" && <ThreatIntel me={me} />}{tab === "import" && <LogImport me={me} />}
    </div>
  );
}

function Attack() {
  const { data, isLoading } = useAttack();
  if (isLoading || !data) return <Skeleton className="h-72" />;
  return (
    <div className="space-y-4">
      <Card className="p-5 text-sm"><span className="font-medium num">{data.techniques_covered}</span> techniques covered. <span className="text-muted">{data.note}</span></Card>
      <div className="overflow-x-auto pb-2">
        <div className="grid gap-3 min-w-max" style={{ gridTemplateColumns: `repeat(${data.tactics.length}, 11.5rem)` }}>
          {data.tactics.map((c) => (
            <section key={c.tactic} aria-label={c.tactic} className="space-y-2">
              <h3 className="text-xs font-medium text-muted px-1">{c.tactic}</h3>
              {c.techniques.map((t) => (
                <Card key={t.technique} className="p-3">
                  <div className="flex items-center justify-between gap-2"><a href={`https://attack.mitre.org/techniques/${t.technique.replace(".", "/")}/`} target="_blank" rel="noreferrer noopener" className="text-sm font-medium num text-brand hover:underline">{t.technique}</a>{t.alerts > 0 && <Badge tone="high">{t.alerts}</Badge>}</div>
                  <ul className="mt-1.5 text-xs text-muted space-y-1">{t.rules.map((r) => <li key={r}>{r}</li>)}</ul>
                </Card>
              ))}
            </section>
          ))}
        </div>
      </div>
    </div>
  );
}

function Rules({ me }: { me: Me }) {
  const qc = useQueryClient();
  const toast = useToast();
  const { data, isLoading } = useRules();
  const [f, setF] = useState<Form | null>(null);
  const [res, setRes] = useState<TestResult | null>(null);
  const err = (e: unknown) => toast((e as Error).message, "error");
  const refresh = () => { for (const k of ["rules", "attack"]) qc.invalidateQueries({ queryKey: [k] }); };
  const test = useMutation({ mutationFn: (x: Form) => post<TestResult>("/api/rules/test", x), onSuccess: setRes, onError: err });
  const add = useMutation({ mutationFn: (x: Form) => post("/api/rules", x), onSuccess: () => { refresh(); setF(null); setRes(null); toast("Rule enabled", "ok"); }, onError: err });
  const remove = useMutation({ mutationFn: (id: number) => del(`/api/rules/${id}`), onSuccess: refresh, onError: err });
  const n = (k: "threshold" | "window" | "severity") => (e: React.ChangeEvent<HTMLInputElement | HTMLSelectElement>) => { setRes(null); setF((p) => (p ? { ...p, [k]: Number(e.target.value) } : p)); };
  const set = (k: keyof Form) => (e: React.ChangeEvent<HTMLInputElement | HTMLSelectElement>) => { setRes(null); setF((p) => (p ? { ...p, [k]: e.target.value } : p)); };

  return (
    <div className="space-y-4">
      <Card>
        <CardHeader title="Your rules" sub="A rule fires when enough matching events from the same address or user happen inside the time window." action={me.role === "admin" && <Button variant="primary" size="sm" icon={<Plus size={14} />} onClick={() => setF({ ...blank })}>New rule</Button>} />
        {isLoading ? <div className="p-5 pt-0"><Skeleton className="h-20" /></div> : !data?.rules.length ? <Empty title="No custom rules yet" hint={`The ${data?.builtin.length ?? 0} built-in rules are listed under ATT&CK coverage. Custom rules raise alerts of up to high severity but never open a regulatory incident on their own.`} /> : (
          <ul className="divide-y divide-line border-t border-line">
            {data.rules.map((r) => (
              <li key={r.id} className="px-5 py-3.5 flex flex-wrap items-center gap-4">
                <div className="flex-1 min-w-56"><div className="font-medium">{r.name}</div><div className="text-xs text-muted num">{r.source || "any source"} · {r.kind}{r.contains && ` contains "${r.contains}"`} · {r.threshold} in {r.window}s by {r.group_by}</div></div>
                {r.technique && <Badge tone="accent">{r.technique}</Badge>}
                {me.role === "admin" && <button type="button" aria-label={`Remove ${r.name}`} onClick={() => confirm(`Remove ${r.name}?`) && remove.mutate(r.id)} className="size-8 grid place-items-center rounded-lg text-muted hover:text-crit hover:bg-crit/10"><Trash2 size={15} /></button>}
              </li>
            ))}
          </ul>
        )}
      </Card>
      <Modal open={!!f} onClose={() => { setF(null); setRes(null); }} title="New detection rule" width={620}>
        {f && (
          <form onSubmit={(e) => { e.preventDefault(); add.mutate(f); }} className="space-y-4">
            <div><Label htmlFor="rn">Name</Label><Input id="rn" value={f.name} onChange={set("name")} maxLength={80} required autoFocus /></div>
            <div className="grid sm:grid-cols-2 gap-4">
              <div><Label htmlFor="rs">Source</Label><Select id="rs" value={f.source} onChange={set("source")}>{SOURCES.map((s) => <option key={s} value={s}>{s || "Any source"}</option>)}</Select></div>
              <div><Label htmlFor="rk" hint="event kind">When event is</Label><Input id="rk" list="kinds" value={f.kind} onChange={set("kind")} placeholder="auth.fail" pattern="[a-z0-9_.]+" maxLength={60} required /><datalist id="kinds">{data?.known_kinds.map((k) => <option key={k} value={k} />)}</datalist></div>
              <div className="sm:col-span-2"><Label htmlFor="rc" hint="optional text in the message">And message contains</Label><Input id="rc" value={f.contains} onChange={set("contains")} maxLength={80} /></div>
              <div><Label htmlFor="rt">Count at least</Label><Input id="rt" type="number" min={1} max={1000} value={f.threshold} onChange={n("threshold")} /></div>
              <div><Label htmlFor="rw">Within (seconds)</Label><Input id="rw" type="number" min={5} max={3600} value={f.window} onChange={n("window")} /></div>
              <div><Label htmlFor="rg">Group by</Label><Select id="rg" value={f.group_by} onChange={set("group_by")}><option value="ip">Source address</option><option value="actor">User</option></Select></div>
              <div><Label htmlFor="rv">Severity</Label><Select id="rv" value={f.severity} onChange={n("severity")}><option value={1}>Low</option><option value={2}>Medium</option><option value={3}>High</option></Select></div>
              <div><Label htmlFor="ra">ATT&CK tactic</Label><Input id="ra" value={f.tactic} onChange={set("tactic")} placeholder="Discovery" maxLength={40} /></div>
              <div><Label htmlFor="rq">Technique ID<Info text="For example T1046. Optional." /></Label><Input id="rq" value={f.technique} onChange={set("technique")} placeholder="T1046" pattern="(T\d{4}(\.\d{3})?)?" maxLength={12} /></div>
            </div>
            {res && (
              <div className="rounded-xl border border-line bg-surface2 px-4 py-3 text-sm" role="status">
                Scanned the last <span className="num font-medium">{res.events_scanned}</span> events: <span className="num font-medium">{res.events_matched}</span> matched, so it would have raised <span className="num font-medium">{res.would_fire}</span> alert{res.would_fire === 1 ? "" : "s"}.
                {res.would_fire > 5 && <span className="text-med"> That is noisy. Raise the count or shorten the window.</span>}
                {res.examples.length > 0 && <ul className="mt-1.5 text-xs text-muted num">{res.examples.map((x) => <li key={x.ts}>{new Date(x.ts * 1000).toLocaleTimeString()} · {x.entity} · {x.count} events</li>)}</ul>}
              </div>
            )}
            <div className="flex justify-between gap-2"><Button type="button" icon={<FlaskConical size={14} />} loading={test.isPending} onClick={() => test.mutate(f)} disabled={!f.kind}>Test on recent events</Button>
              <div className="flex gap-2"><Button type="button" variant="ghost" onClick={() => { setF(null); setRes(null); }}>Cancel</Button><Button type="submit" variant="primary" loading={add.isPending}>Enable rule</Button></div></div>
          </form>
        )}
      </Modal>
    </div>
  );
}
