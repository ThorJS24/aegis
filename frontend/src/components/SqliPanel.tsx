import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { AlertTriangle, Bot, Database, ExternalLink, Eye, Lightbulb, Lock, Play, Search, ShieldCheck, Skull, UserRound } from "lucide-react";
import { useEffect, useState } from "react";
import { Link } from "react-router";
import { get, post } from "../lib/api";
import { AttackerTerminal, type TLine } from "./AttackerTerminal";
import { RecordsEditor } from "./RecordsEditor";
import { Badge, Bar, Button, cx, GroupLabel, Input, Segmented, Toggle, useToast } from "./ui";

interface Kit {
  id: string; name: string; surface: "login" | "search" | "receipt" | "profile"; year: string; examples: string[]; summary: string; how: string[]; why: string; signs: string[]; defences: string[];
  code: { vulnerable: string; fixed: string }; fields: { id: string; label: string; placeholder: string; secret?: boolean }[]; hints: { say: string; fields: Record<string, string> }[];
  victim: { sees: string[]; data: string[]; after: [string, string][] }; techniques: { id: string; name: string }[]; detects: { id: string; title: string }[];
}
interface Lib { kits: Kit[]; defences: Record<string, { label: string; text: string }>; wordlist: number; commands: string[] }
interface ShellOut { lines: TLine[]; last: Res | null; defences: string[] | null; records: boolean }
export interface Res {
  surface: "login" | "search" | "receipt" | "profile"; fields: Record<string, string>; status: number; outcome: "normal" | "blocked" | "error" | "injected" | "bypassed" | "leaked" | "tampered"; changes?: { user: string; column: string; from: string; to: string }[]; blocked_by: string | null;
  sql: string; segments: { t: string; inj: boolean }[]; params: string[] | null; error: string | null; columns: string[]; rows: (string | number)[][]; extra?: boolean[]; found: boolean | null;
  signed_in: { username: string; role: string; legitimate: boolean } | null; leaked: { rows: number; tables: string[] }; cracked: { hash: string; plain: string | null; slow?: boolean }[]; log: string[]; impact: string; request?: string; label?: string;
}
interface Plan {
  kit: string; name: string; defences: string[]; succeeded: boolean; events: number; seconds: number;
  funnel: { requests: number; blocked: number; errors: number; injected: number; leaked_rows: number; bypassed: number }; trace: (Res & { label: string })[];
  steps: { t: number; stage: string; tactic: string; technique: string; events: number }[];
}
interface Blind { recovered: string; requests: number; steps: { payload: string; answer: boolean; blocked: string | null }[]; truncated: number; cracked: { hash: string; plain: string | null }[] }
interface Progress { state: string; done: number; total: number; current: string }

const OUTCOME: Record<string, { label: string; tone: "low" | "med" | "high" | "crit" | "neutral" }> = {
  normal: { label: "Worked as designed", tone: "neutral" }, blocked: { label: "Stopped", tone: "low" }, error: { label: "Error", tone: "med" },
  injected: { label: "Injection worked", tone: "high" }, tampered: { label: "Records changed", tone: "crit" }, bypassed: { label: "Signed in without a password", tone: "crit" }, leaked: { label: "Data came back", tone: "crit" },
};
type View = "side" | "how" | "defend";
/** Stable keys for rows that may repeat: the same text twice gets #1 and #2, so no list needs its position as a key. */
function keyed<T>(items: T[], k: (t: T) => string): { it: T; key: string }[] {
  const seen = new Map<string, number>();
  return items.map((it) => { const base = k(it); const n = (seen.get(base) ?? 0) + 1; seen.set(base, n); return { it, key: `${base}#${n}` }; });
}
const PATH = { login: "/signin", search: "/shop/search", receipt: "/fees/receipt", profile: "/profile/email" };
const BUTTON = { login: "Sign in", search: "Search", receipt: "Check receipt", profile: "Save e-mail" };
const PAGE = { login: "Student portal", search: "College bookshop", receipt: "Fee receipt checker", profile: "My profile (signed in as asha.rao)" };

/** Pick an attack, play the attacker in a browser on the left and watch the victim's server on the right, switch defences on and off, then replay the whole thing through the real detections.
 *  The injection is real, but it runs against a throw-away database of made-up people that is built for each request and can read nothing else. */
export function SqliPanel({ canAct, standalone = false }: { canAct: boolean; standalone?: boolean }) {
  const qc = useQueryClient();
  const toast = useToast();
  const { data: lib } = useQuery({ queryKey: ["sqli-lib"], queryFn: () => get<Lib>("/api/sqli"), staleTime: Infinity });
  const [kid, setKid] = useState("login");
  const [view, setView] = useState<View>("side");
  const [on, setOn] = useState<Set<string>>(new Set());
  const [last, setLast] = useState<Res | null>(null);
  const [run, setRun] = useState<string | null>(null);
  const kit = lib?.kits.find((k) => k.id === kid);
  const active = kit ? [...on].filter((d) => kit.defences.includes(d)).sort() : [];
  // biome-ignore lint/correctness/useExhaustiveDependencies: a new kind of attack starts a clean session
  useEffect(() => { setLast(null); setRun(null); setView("side"); }, [kid]);
  const { data: plan, error: planError } = useQuery({
    queryKey: ["sqli-plan", kid, active.join(",")], enabled: !!kit && canAct, retry: false,
    queryFn: () => post<Plan>("/api/sqli/plan", { kit: kid, defences: active }),
  });
  const start = useMutation({
    mutationFn: () => post<{ id: string }>("/api/sqli/run", { kit: kid, defences: active }),
    onSuccess: (r) => { setRun(r.id); toast(`Started: ${kit?.name}`, "info"); }, onError: (e) => toast((e as Error).message, "error"),
  });
  const { data: prog } = useQuery({
    queryKey: ["sqli-progress", run], enabled: !!run, refetchInterval: (q) => ((q.state.data as Progress | undefined)?.state === "running" || !q.state.data ? 1500 : false),
    queryFn: () => get<Progress>(`/api/sqli/runs/${run}`),
  });
  useEffect(() => { if (prog) for (const k of ["siem-targets", "siem-stats"]) qc.invalidateQueries({ queryKey: [k] }); }, [prog, qc]);
  const toggleDef = (d: string) => setOn((s) => { const n = new Set(s); n.has(d) ? n.delete(d) : n.add(d); return n; });
  if (!lib || !kit) return null;
  const running = prog?.state === "running";
  const f = plan?.funnel;

  return (
    <div className="grid lg:grid-cols-[15rem_minmax(0,1fr)] gap-6">
      <div>
        <GroupLabel>SQL injection library</GroupLabel>
        <ul className="space-y-1.5" aria-label="Kinds of SQL injection">
          {lib.kits.map((k) => (
            <li key={k.id}>
              <button type="button" onClick={() => setKid(k.id)} aria-pressed={kid === k.id} className={cx("w-full text-left px-3 py-2.5 rounded-lg border transition-colors", kid === k.id ? "border-brand bg-brand/5" : "border-line hover:bg-surface2")}>
                <div className="text-sm font-medium">{k.name}</div><div className="text-xs text-muted">{k.year}</div>
              </button>
            </li>
          ))}
        </ul>
      </div>

      <div className="space-y-6 min-w-0">
        <section aria-labelledby="sq-h">
          <div className="flex items-start gap-3"><span className="size-10 rounded-lg bg-surface2 grid place-items-center shrink-0"><Database size={18} /></span>
            <div className="min-w-0 flex-1"><h3 id="sq-h" className="font-semibold">{kit.name}</h3><div className="text-xs text-muted">{kit.year}</div></div>
            {!standalone && <a href="/lab/sqli" target="_blank" rel="noopener noreferrer" className="no-print inline-flex items-center gap-1.5 h-8 px-3 rounded-lg border border-line text-xs font-medium hover:bg-surface2 shrink-0"><ExternalLink size={13} aria-hidden />Open in a new tab</a>}</div>
          <p className="text-sm leading-relaxed mt-3">{kit.summary}</p>
          <div className="flex flex-wrap gap-1.5 mt-3">{kit.techniques.map((t) => <span key={t.id} className="px-2 h-6 inline-flex items-center gap-1.5 rounded border border-line bg-surface2 text-xs"><span className="font-mono">{t.id}</span>{t.name}</span>)}</div>
          <div className="mt-4"><Segmented wrap value={view} onChange={setView} options={[{ value: "side", label: "Attacker and victim side by side" }, { value: "how", label: "How it works, in code" }, { value: "defend", label: "How it is caught and stopped" }]} /></div>
        </section>

        <section aria-label="Defences in place" className="rounded-xl border border-line p-4">
          <p className="text-sm font-medium mb-3">Defences in place <span className="font-normal text-muted">(the attacker and the victim below both change as you switch them)</span></p>
          <ul className="grid md:grid-cols-2 gap-x-6 gap-y-3">{kit.defences.map((d) => (
            <li key={d} className="flex items-start gap-3"><Toggle checked={on.has(d)} onChange={() => toggleDef(d)} label={lib.defences[d]?.label ?? d} />
              <div><div className="text-sm font-medium">{lib.defences[d]?.label}</div><p className="text-xs text-muted leading-snug mt-0.5">{lib.defences[d]?.text}</p></div></li>
          ))}</ul>
        </section>

        {view === "side" && <Side kit={kit} lib={lib} on={active} setOn={setOn} canAct={canAct} last={last} setLast={setLast} standalone={standalone} />}
        {view === "how" && (
          <section className="grid lg:grid-cols-2 gap-6" aria-label="How it works">
            <div><GroupLabel>The attacker's steps</GroupLabel><ol className="list-decimal pl-5 space-y-1.5 text-sm">{kit.how.map((h) => <li key={h}>{h}</li>)}</ol>
              <p className="text-sm text-muted leading-relaxed mt-4"><span className="text-ink font-medium">Why it works. </span>{kit.why}</p></div>
            <div className="space-y-3 min-w-0">
              <div><GroupLabel>The flaw: text glued into the query</GroupLabel><Code tone="bad">{kit.code.vulnerable}</Code></div>
              <div><GroupLabel>The fix: text passed as a parameter</GroupLabel><Code tone="good">{kit.code.fixed}</Code></div>
            </div>
          </section>
        )}
        {view === "defend" && (
          <section className="grid md:grid-cols-2 gap-6" aria-label="The defender's side">
            <div><GroupLabel>What shows up in your logs</GroupLabel><ul className="space-y-1.5 text-sm">{kit.signs.map((s) => <li key={s} className="flex gap-2"><Eye size={14} className="text-brand mt-0.5 shrink-0" />{s}</li>)}</ul>
              <div className="mt-4"><GroupLabel>Aegis detections that fire</GroupLabel><ul className="space-y-1 text-sm">{kit.detects.map((d) => <li key={d.id} className="flex gap-2"><AlertTriangle size={14} className="text-high mt-0.5 shrink-0" />{d.title}</li>)}</ul>
                <Link to="/siem" className="text-xs text-brand hover:underline mt-2 inline-block">Open the SIEM</Link></div></div>
            <div><GroupLabel>What stops it</GroupLabel><ul className="space-y-2.5 text-sm">{kit.defences.map((d) => <li key={d} className="flex gap-2"><ShieldCheck size={14} className="text-low mt-0.5 shrink-0" /><span><span className="font-medium">{lib.defences[d]?.label}. </span><span className="text-muted">{lib.defences[d]?.text}</span></span></li>)}</ul>
              <p className="text-xs text-muted mt-3">The fix is in the code. Every other layer only reduces the chance, or the damage, when the code is wrong.</p></div>
          </section>
        )}

        <section aria-labelledby="sq-try" className="space-y-4 pt-2 border-t border-line">
          <GroupLabel id="sq-try" hint="the attacker's whole session, replayed for real against the defences above">Replay the whole attack</GroupLabel>
          {!canAct && <p className="text-sm text-muted">Trying and running an attack needs the analyst or administrator role. You can still read how each one works.</p>}
          {planError && <p role="alert" className="text-sm text-crit">{(planError as Error).message}</p>}
          {plan && f && (
            <div className="space-y-4">
              <ol className="grid grid-cols-2 sm:grid-cols-5 gap-2" aria-label="What happened to the attacker's requests">
                {([["Requests sent", f.requests, "neutral"], ["Stopped", f.blocked, "low"], ["Errors", f.errors, "med"], ["Injections that worked", f.injected, "high"], ["Rows or sign-ins taken", f.leaked_rows + f.bypassed, "crit"]] as const).map(([l, n, t]) => (
                  <li key={l} className="rounded-lg border border-line p-3"><div className={cx("text-2xl font-semibold num", t === "crit" && n > 0 && "text-crit", t === "high" && n > 0 && "text-high")}>{n}</div><div className="text-xs text-muted">{l}</div></li>
                ))}
              </ol>
              <p className="text-sm leading-relaxed">{plan.succeeded ? "The attack got what it came for." : active.length ? "With these defences the attacker got nothing." : "Nothing came back this time."}
                {plan.succeeded && active.includes("waf") && " The firewall blocked the first wording, so the attacker rewrote it."}</p>
              <ul className="divide-y divide-line rounded-lg border border-line max-h-80 overflow-y-auto">{keyed(plan.trace, (t) => t.label).map(({ it: s, key }) => (
                <li key={key} className="px-3 py-2.5 flex flex-wrap items-center gap-x-3 gap-y-1 text-sm">
                  <span className="font-medium w-56 shrink-0">{s.label}</span><Badge tone={OUTCOME[s.outcome]?.tone ?? "neutral"}>{OUTCOME[s.outcome]?.label ?? s.outcome}</Badge>
                  <code className="font-mono text-xs text-muted truncate min-w-0 flex-1">{Object.entries(s.fields).filter(([k]) => k !== "password").map(([, v]) => v).join(" ")}</code>
                  {s.sql && <Button size="sm" variant="ghost" onClick={() => { setLast(s); setView("side"); window.scrollTo({ top: 0, behavior: "smooth" }); }}>Show both sides</Button>}
                </li>
              ))}</ul>
              <div className="flex flex-wrap items-center gap-3">
                <Button variant="primary" icon={<Play size={14} />} disabled={!canAct || running || start.isPending} loading={start.isPending} onClick={() => start.mutate()}>Run it through the SIEM</Button>
                <span className="text-xs text-muted">{plan.events} simulated events over about {Math.ceil(plan.seconds + 2)} s. They go through the real detections and are labelled Simulated.</span>
              </div>
            </div>
          )}
          {prog && (
            <div className="space-y-2" role="status" aria-live="polite">
              <Bar value={prog.total ? (100 * prog.done) / prog.total : 0} />
              <p className="text-xs text-muted">{prog.state === "running" ? `Step ${prog.done + 1} of ${prog.total}: ${prog.current || "starting"}` : prog.state === "finished" ? `Finished: ${prog.total} steps. Alerts and incidents are in the SIEM.` : prog.state}</p>
              {prog.state === "finished" && <Link to="/siem" className="text-sm text-brand hover:underline">See the alerts</Link>}
            </div>
          )}
        </section>
      </div>
    </div>
  );
}

function Code({ children, tone }: { children: string; tone: "good" | "bad" }) {
  return <pre className={cx("rounded-lg border p-3 text-xs font-mono leading-relaxed overflow-x-auto whitespace-pre", tone === "bad" ? "border-crit/30 bg-crit/5" : "border-low/30 bg-low/5")}>{children}</pre>;
}

/* ---------------------------------------------------------------- both sides of one request */
function Side({ kit, lib, on, setOn, canAct, last, setLast, standalone }: { kit: Kit; lib: Lib; on: string[]; setOn: (s: Set<string>) => void; canAct: boolean; last: Res | null; setLast: (r: Res | null) => void; standalone: boolean }) {
  const toast = useToast();
  const qc = useQueryClient();
  const blank = () => Object.fromEntries(kit.fields.map((f) => [f.id, ""]));
  const [vals, setVals] = useState<Record<string, string>>(blank());
  const [hints, setHints] = useState(1);
  const [feed, setFeed] = useState(true);
  const [auto, setAuto] = useState<Blind | null>(null);
  const [how, setHow] = useState<"browser" | "terminal">("browser");
  const [edits, setEdits] = useState(0);
  // biome-ignore lint/correctness/useExhaustiveDependencies: a new attack starts with empty boxes
  useEffect(() => { setVals(blank()); setHints(1); setAuto(null); }, [kit.id]);
  const send = useMutation({
    mutationFn: (fields: Record<string, string>) => post<Res>("/api/sqli/try", { kit: kit.id, fields, defences: on, feed }),
    onSuccess: (r) => { setLast(r); setAuto(null); setEdits((n) => n + 1); for (const k of ["siem-targets", "siem-stats"]) qc.invalidateQueries({ queryKey: [k] }); }, onError: (e) => toast((e as Error).message, "error"),
  });
  const automate = useMutation({ mutationFn: () => post<Blind>("/api/sqli/blind", { defences: on, feed }), onSuccess: (r) => { setAuto(r); setLast(null); }, onError: (e) => toast((e as Error).message, "error") });
  const terminal = {
    id: `sqli-${kit.id}`, title: "attacker@kali: ~", prompt: "attacker@kali:~$", commands: lib.commands, examples: kit.examples, disabled: !canAct, disabledNote: "Sending needs the analyst or administrator role.",
    banner: [{ t: "Aegis attack lab. Everything you run here hits a made-up college site and a throw-away database that is yours alone.", tone: "dim" }, { t: "Type `help`, or pick an example below and edit it before you press Enter.", tone: "dim" }, { t: "" }] as TLine[],
    exec: async (line: string): Promise<TLine[]> => {
      const r = await post<ShellOut>("/api/sqli/shell", { line, defences: on });
      if (r.last) { setLast(r.last); setAuto(null); }
      if (r.defences) setOn(new Set(r.defences));
      if (r.records) setEdits((n) => n + 1);
      for (const k of ["siem-targets", "siem-stats"]) qc.invalidateQueries({ queryKey: [k] });
      return r.lines;
    },
  };
  const use = (h: Kit["hints"][number]) => { const v = { ...blank(), ...h.fields }; setVals(v); send.mutate(v); };
  const host = "shop.college.edu.example";
  return (
    <section className="grid xl:grid-cols-2 gap-6" aria-label="Attacker and victim">
      <div className="space-y-3 min-w-0">
        <div className="flex flex-wrap items-center gap-3"><Skull size={14} className="text-crit" /><GroupLabel>The attacker</GroupLabel>
          <Segmented size="sm" value={how} onChange={setHow} options={[{ value: "browser", label: "Browser" }, { value: "terminal", label: "Terminal" }]} /></div>
        {how === "terminal" && <AttackerTerminal id={terminal.id} api={terminal} height={standalone ? 420 : 320} />}
        {how === "browser" && <div className="rounded-xl border border-line overflow-hidden bg-surface">
          <div className="px-3 py-2 bg-surface2 border-b border-line flex items-center gap-2 text-xs"><Lock size={12} className="text-low shrink-0" /><span className="font-mono truncate"><span className="text-muted">https://</span>{host}{PATH[kit.surface]}</span></div>
          <form className="p-5 space-y-3" onSubmit={(e) => { e.preventDefault(); if (canAct) send.mutate(vals); }}>
            <div className="rounded-md border border-high/40 bg-high/10 px-3 py-2 text-xs flex gap-2"><Skull size={13} className="text-high mt-0.5 shrink-0" /><span>A deliberately vulnerable demonstration page. It talks to a throw-away database of made-up people, built fresh for each request. Nothing here touches this application's own data.</span></div>
            <div className="text-base font-semibold">{PAGE[kit.surface]}</div>
            {kit.fields.map((fl) => (
              <div key={fl.id}><label htmlFor={`sq-${fl.id}`} className="text-xs text-muted block mb-1">{fl.label}</label>
                <Input id={`sq-${fl.id}`} className="font-mono text-sm" type={fl.secret ? "password" : "text"} placeholder={fl.placeholder} value={vals[fl.id] ?? ""} maxLength={240} autoComplete="off" spellCheck={false} onChange={(e) => setVals((v) => ({ ...v, [fl.id]: e.target.value }))} /></div>
            ))}
            <div className="flex flex-wrap items-center gap-3">
              <Button type="submit" variant="primary" icon={<Search size={14} />} loading={send.isPending} disabled={!canAct}>{BUTTON[kit.surface]}</Button>
              {kit.id === "blind" && <Button type="button" variant="outline" icon={<Bot size={14} />} loading={automate.isPending} disabled={!canAct} onClick={() => automate.mutate()}>Automate the extraction</Button>}
              <label className="flex items-center gap-2 text-xs text-muted"><input type="checkbox" checked={feed} onChange={(e) => setFeed(e.target.checked)} />Send this to the SIEM</label>
            </div>
            {!canAct && <p className="text-xs text-muted">Sending needs the analyst or administrator role.</p>}
          </form>
        </div>}

        <div className="rounded-xl border border-line p-3 space-y-2">
          <div className="flex items-center gap-2 text-sm font-medium"><Lightbulb size={14} className="text-brand" />Stuck? Ideas, one at a time</div>
          <ol className="space-y-2">{kit.hints.slice(0, hints).map((h, i) => (
            <li key={h.say} className="text-sm"><span className="text-muted">{i + 1}. </span>{h.say}
              <div className="mt-1 flex flex-wrap items-center gap-2"><code className="font-mono text-xs bg-surface2 rounded px-1.5 py-0.5 break-all">{Object.values(h.fields).filter((v) => v !== "x").join("  /  ")}</code>
                <button type="button" disabled={!canAct} className="text-xs text-brand hover:underline disabled:opacity-50" onClick={() => use(h)}>Try it</button></div></li>
          ))}</ol>
          {hints < kit.hints.length && <button type="button" className="text-xs text-brand hover:underline" onClick={() => setHints((n) => n + 1)}>Show the next idea</button>}
        </div>

        <GroupLabel>What comes back to the attacker</GroupLabel>
        {auto ? <AutoResult b={auto} /> : last ? <Response r={last} /> : <p className="text-sm text-muted rounded-xl border border-dashed border-line p-4">Nothing sent yet. Type into the boxes, or use an idea above.</p>}
      </div>

      <div className="space-y-3 min-w-0">
        <div className="flex items-center gap-2"><UserRound size={14} className="text-brand" /><GroupLabel>The victim's side: the server and the people</GroupLabel></div>
        <Victim kit={kit} r={last} auto={auto} />
        <RecordsEditor hashing={on.includes("hashing")} canAct={canAct} version={edits} />
      </div>
    </section>
  );
}

/** The page as the attacker sees it after the request. */
function Response({ r }: { r: Res }) {
  const o = OUTCOME[r.outcome];
  return (
    <div className="rounded-xl border border-line bg-surface overflow-hidden" aria-live="polite">
      <div className="px-3 py-2 bg-surface2 border-b border-line flex items-center gap-2 text-xs"><span className="font-mono">{r.status}</span><Badge tone={o?.tone ?? "neutral"}>{o?.label ?? r.outcome}</Badge></div>
      <div className="p-4 space-y-3 text-sm">
        {r.error && <div className="rounded-md border border-med/40 bg-med/10 px-3 py-2 font-mono text-xs break-words">{r.error}</div>}
        {r.surface === "login" && !r.error && (r.signed_in
          ? <div className={cx("rounded-md px-3 py-2.5 border", r.signed_in.legitimate ? "border-line bg-surface2" : "border-crit/40 bg-crit/5")}>
            <div className="font-medium">Welcome, {r.signed_in.username}</div><div className="text-xs text-muted">Role: {r.signed_in.role}</div>
            {!r.signed_in.legitimate && <div className="text-xs text-crit mt-1 font-medium">Signed in as someone else. No password was needed.</div>}</div>
          : <div className="rounded-md bg-surface2 px-3 py-2.5">Invalid username or password.</div>)}
        {r.surface === "profile" && !r.error && !r.blocked_by && <div className="rounded-md bg-surface2 px-3 py-2.5 font-medium">Profile updated.</div>}
        {r.surface === "receipt" && !r.error && !r.blocked_by && <div className="rounded-md bg-surface2 px-3 py-2.5 font-medium">{r.found ? "Receipt found." : "No such receipt."}</div>}
        {r.surface === "search" && !r.error && !r.blocked_by && (r.rows.length ? (
          <div className="overflow-x-auto"><table className="w-full text-xs"><thead><tr className="text-left text-muted border-b border-line">{r.columns.map((c) => <th key={c} className="font-medium py-1 pr-3">{c}</th>)}</tr></thead>
            <tbody>{keyed(r.rows.map((row, i) => ({ row, extra: !!r.extra?.[i] })), (x) => x.row.join("|")).map(({ it, key }) => <tr key={key} className={cx("border-b border-line/60", it.extra && "bg-crit/10")}>{keyed(it.row, String).map(({ it: c, key: ck }) => <td key={ck} className="py-1 pr-3 font-mono break-all">{String(c)}</td>)}</tr>)}</tbody></table>
            {r.leaked.rows > 0 && <p className="text-xs text-crit mt-2 font-medium">The highlighted rows are not products. They came from {r.leaked.tables.join(", ") || "other tables"}.</p>}</div>
        ) : <div className="rounded-md bg-surface2 px-3 py-2.5">No products found.</div>)}
        {r.blocked_by && !r.error?.startsWith("permission") && <div className="rounded-md bg-low/10 border border-low/30 px-3 py-2.5 text-xs">{r.error}</div>}
        {r.cracked.length > 0 && <Cracked list={r.cracked} />}
      </div>
    </div>
  );
}

function Cracked({ list }: { list: { hash: string; plain: string | null; slow?: boolean }[] }) {
  const got = list.filter((c) => c.plain).length;
  return (
    <div className="rounded-md border border-crit/30 bg-crit/5 p-3 space-y-1.5">
      <div className="text-xs font-semibold flex items-center gap-2"><Skull size={12} className="text-crit" />Guessing the password values offline with a short word list: {got} of {list.length} recovered</div>
      <ul className="text-xs font-mono space-y-0.5 max-h-32 overflow-y-auto">{list.slice(0, 10).map((c) => <li key={c.hash} className="flex gap-2"><span className="text-muted truncate w-40 shrink-0">{c.hash}</span><span className={c.plain ? "text-crit font-semibold" : "text-muted"}>{c.plain ?? (c.slow ? "slow salted hash: cannot be guessed this way" : "not in the list")}</span></li>)}</ul>
    </div>
  );
}

function AutoResult({ b }: { b: Blind }) {
  return (
    <div className="rounded-xl border border-line p-4 space-y-3 text-sm" aria-live="polite">
      <div><span className="font-semibold num">{b.requests}</span> yes/no questions asked{b.recovered ? <>. The admin's password value, spelled out: <code className="font-mono text-xs text-crit break-all">{b.recovered}</code></> : ". Every answer was no: nothing could be learned."}</div>
      <ul className="text-xs font-mono space-y-0.5">{keyed(b.steps, (x) => x.payload).map(({ it: s, key }) => <li key={key} className="flex gap-2"><span className={cx("w-14 shrink-0", s.answer ? "text-crit" : "text-muted")}>{s.blocked ? "blocked" : s.answer ? "YES" : "no"}</span><span className="truncate">{s.payload}</span></li>)}</ul>
      {b.truncated > 0 && <p className="text-xs text-muted">… and {b.truncated} more, as fast as the server will answer.</p>}
      {b.cracked.length > 0 && <Cracked list={b.cracked} />}
    </div>
  );
}

/** The same request from the other side: the query the server built, its log, and what it means for the people whose data is in the database. */
function Victim({ kit, r, auto }: { kit: Kit; r: Res | null; auto: Blind | null }) {
  const bad = !!auto?.recovered || (r !== null && ["bypassed", "leaked", "injected"].includes(r.outcome));
  const personal = !!auto?.recovered || r?.outcome === "leaked" || r?.outcome === "bypassed";
  return (
    <div className="space-y-4">
      <div>
        <div className="text-xs text-muted mb-1">The query the server built from what was typed</div>
        {r?.sql ? (
          <div className="rounded-lg border border-line bg-surface2 p-3 font-mono text-xs leading-relaxed break-words">
            {keyed(r.segments, (x) => x.t).map(({ it: s, key }) => <span key={key} className={s.inj && !r.params ? "bg-crit/20 text-crit rounded px-0.5 font-semibold" : undefined}>{s.t}</span>)}
            {r.params && <div className="mt-2 pt-2 border-t border-line text-muted">sent separately, as data only: {JSON.stringify(r.params.map((p, i) => (kit.surface === "login" && i === 1 ? "(hashed)" : p)))}</div>}
          </div>
        ) : <p className="text-sm text-muted rounded-lg border border-dashed border-line p-3">{r?.blocked_by ? "No query was built. The request was stopped first." : auto ? `${auto.requests} queries, each the same except for one yes/no condition.` : "Nothing yet. Send a request on the left and the query the server builds appears here, with the attacker's text highlighted."}</p>}
        {r?.segments.some((s) => s.inj) && !r.params && <p className="text-xs text-muted mt-1.5">The highlighted part is what the attacker typed. The database cannot tell it from the query the developer wrote.</p>}
      </div>

      {(r?.log.length || auto) && (
        <div>
          <div className="text-xs text-muted mb-1">What the server's log shows</div>
          <pre className="rounded-lg border border-line bg-surface2 p-3 text-[11px] font-mono leading-relaxed overflow-x-auto whitespace-pre-wrap break-words">{auto ? `web: ${auto.requests} near-identical requests to /fees/receipt from one address\nweb: only one answer type changes between them: found, or not found` : r?.log.join("\n")}</pre>
        </div>
      )}

      {r?.changes && r.changes.length > 0 && (
        <div className="rounded-lg border border-line p-3"><div className="text-xs text-muted mb-1.5">Values that changed in the database</div>
          <ul className="space-y-1 text-xs font-mono">{keyed(r.changes, (c) => `${c.user}.${c.column}`).map(({ it: c, key }) => <li key={key} className="flex flex-wrap gap-x-2"><span className="font-semibold">{c.user}.{c.column}</span><span className="text-muted break-all">{c.from}</span><span aria-hidden>→</span><span className="text-crit break-all">{c.to}</span></li>)}</ul></div>
      )}
      {r?.impact && <div className={cx("rounded-lg border p-3 text-sm", bad ? "border-crit/40 bg-crit/5" : r.outcome === "blocked" ? "border-low/30 bg-low/5" : "border-line")} role="status"><span className="font-medium">What this means for the victim. </span>{r.impact}</div>}
      {auto && <div className={cx("rounded-lg border p-3 text-sm", auto.recovered ? "border-crit/40 bg-crit/5" : "border-low/30 bg-low/5")} role="status"><span className="font-medium">What this means for the victim. </span>{auto.recovered ? "Nothing looked wrong: every request was an ordinary lookup that got an ordinary answer. The admin's password value has been copied out." : "The questions all came back no, so nothing was learned."}</div>}

      <div className="rounded-xl border border-line p-4 space-y-3">
        <div><div className="text-xs font-semibold text-muted uppercase tracking-wide mb-1.5">What everyone else sees</div><ul className="space-y-1 text-sm list-disc pl-5">{kit.victim.sees.map((x) => <li key={x}>{x}</li>)}</ul></div>
        <div><div className="text-xs font-semibold text-muted uppercase tracking-wide mb-1.5">What is exposed if it works</div><ul className="space-y-1 text-sm list-disc pl-5">{kit.victim.data.map((x) => <li key={x}>{x}</li>)}</ul></div>
        <div className={cx(!bad && "opacity-60")}>
          <div className="text-xs font-semibold text-muted uppercase tracking-wide mb-1.5">What happens next{!bad && " (only if the attack works: it has not, yet)"}</div>
          <ol className="space-y-1.5">{kit.victim.after.map(([when, what]) => <li key={when} className="grid grid-cols-[4.5rem_1fr] gap-3 text-sm"><span className="text-xs font-medium text-muted pt-0.5">{when}</span><span>{what}</span></li>)}</ol>
        </div>
        {personal && <p className="text-sm rounded-lg bg-surface2 px-3 py-2.5">Personal data has left the building. Under the DPDP Act the Board and the people affected must be told, and CERT-In within six hours. <Link to="/legal" className="text-brand hover:underline">Ask the legal advisor</Link> or <Link to="/incidents" className="text-brand hover:underline">open the incidents page</Link>.{" "}</p>}
      </div>
    </div>
  );
}
