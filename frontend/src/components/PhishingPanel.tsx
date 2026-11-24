import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { AlertTriangle, ExternalLink, Eye, Fish, Globe, Lock, MessageSquareWarning, Play, ShieldCheck, Skull, Smartphone } from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";
import { Link } from "react-router";
import { get, post } from "../lib/api";
import { AttackerTerminal, type TLine } from "./AttackerTerminal";
import { Badge, Bar, Button, cx, GroupLabel, Segmented, Toggle, useToast } from "./ui";

interface Kit {
  id: string; name: string; channel: string; year: string; summary: string; how: string[]; why: string; signs: string[]; defences: string[]; style: string;
  lure: { kind: "email" | "sms"; from: string; subject: string; body: string[]; cta?: string; link: string; flags: [string, string][] };
  page: { url: string; title: string; fields: string[]; button: string; flags: string[] };
  captured: [string, string][]; techniques: { id: string; name: string }[]; detects: { id: string; title: string }[];
}
interface Lib { kits: Kit[]; defences: Record<string, { label: string; text: string }>; staff: string[]; domain: string; real: string }
interface Plan {
  kit: string; name: string; audience: string[]; defences: string[]; stopped_by: string[]; events: number; seconds: number;
  funnel: { sent: number; delivered: number; clicked: number; submitted: number; reported: number; taken: number; blocked: number };
  people: { who: string; outcome: string; detail: string }[]; steps: { t: number; stage: string; tactic: string; technique: string; events: number }[];
}
interface Progress { state: string; done: number; total: number; current: string }

const OUTCOME: Record<string, { label: string; tone: "low" | "med" | "high" | "crit" | "neutral" }> = {
  blocked: { label: "Held back", tone: "low" }, ignored: { label: "Ignored", tone: "neutral" }, clicked: { label: "Clicked", tone: "med" }, reported: { label: "Reported", tone: "low" },
  entered: { label: "Typed it, stopped", tone: "med" }, stopped: { label: "Stopped", tone: "low" }, taken: { label: "Taken over", tone: "crit" },
};
type View = "victim" | "attacker" | "defender" | "terminal";
type Lure = Partial<{ from: string; subject: string; link: string }>;

/** Pick a kind of phishing, see what the person sees and what the attacker ends up with, try it on the people in this organisation with and without each defence, and run it through the real detections. Nothing is sent: the pages here are drawings that collect nothing. */
export function PhishingPanel({ canAct, standalone = false }: { canAct: boolean; standalone?: boolean }) {
  const qc = useQueryClient();
  const toast = useToast();
  const { data: lib } = useQuery({ queryKey: ["phishing-lib"], queryFn: () => get<Lib>("/api/phishing"), staleTime: Infinity });
  const [kid, setKid] = useState("harvest");
  const [view, setView] = useState<View>("victim");
  const [aud, setAud] = useState<Set<string> | null>(null);
  const [on, setOn] = useState<Set<string>>(new Set());
  const [run, setRun] = useState<string | null>(null);
  const [lure, setLure] = useState<Lure>({});
  const kit = lib?.kits.find((k) => k.id === kid);
  const audience = aud ?? new Set(lib?.staff ?? []);
  const who = [...audience].sort();
  const active = kit ? [...on].filter((d) => kit.defences.includes(d)).sort() : [];
  // biome-ignore lint/correctness/useExhaustiveDependencies: a new kind of attack starts a new campaign
  useEffect(() => { setRun(null); setLure({}); }, [kid]);
  const { data: plan, error: planError } = useQuery({
    queryKey: ["phishing-plan", kid, who.join(","), active.join(",")], enabled: !!kit && who.length > 0 && canAct, retry: false,
    queryFn: () => post<Plan>("/api/phishing/plan", { kit: kid, audience: who, defences: active }),
  });
  const start = useMutation({
    mutationFn: () => post<{ id: string }>("/api/phishing/run", { kit: kid, audience: who, defences: active }),
    onSuccess: (r) => { setRun(r.id); toast(`Started: ${kit?.name}`, "info"); }, onError: (e) => toast((e as Error).message, "error"),
  });
  const { data: prog } = useQuery({
    queryKey: ["phishing-progress", run], enabled: !!run, refetchInterval: (q) => ((q.state.data as Progress | undefined)?.state === "running" || !q.state.data ? 1500 : false),
    queryFn: () => get<Progress>(`/api/phishing/campaigns/${run}`),
  });
  useEffect(() => { if (prog) for (const k of ["siem-targets", "siem-stats"]) qc.invalidateQueries({ queryKey: [k] }); }, [prog, qc]);
  const toggleDef = (d: string) => setOn((s) => { const n = new Set(s); n.has(d) ? n.delete(d) : n.add(d); return n; });
  const togglePerson = (p: string) => setAud((s) => { const n = new Set(s ?? lib?.staff ?? []); n.has(p) ? n.delete(p) : n.add(p); return n; });
  // the terminal reads the newest choices through a ref, so a long-lived prompt never acts on stale ones
  const now = useRef<{ kid: string; who: string[]; active: string[]; lib: Lib; kit: Kit; lure: Lure } | null>(null);
  if (!lib || !kit) return null;
  now.current = { kid, who, active, lib, kit, lure };
  const running = prog?.state === "running";
  const shownKit: Kit = { ...kit, lure: { ...kit.lure, ...lure } };
  const terminal = {
    id: "phish", title: "attacker@kali: ~", prompt: "attacker@kali:~$", commands: ["help", "kits", "use", "show", "set", "to", "staff", "defences", "defence", "plan", "run", "clear", "history"], disabled: !canAct, disabledNote: "Sending needs the analyst or administrator role.",
    banner: [{ t: "Aegis phishing lab. Nothing is sent: the campaign is played against the people in this organisation, as events.", tone: "dim" }, { t: "Type `help`, or pick an example below and edit it before you press Enter.", tone: "dim" }, { t: "" }] as TLine[],
    examples: ["kits", "use relay", "show lure", "set subject Urgent: your account will be locked", "set from Payroll <payroll@college-pay.com>", `to ${lib.staff.slice(0, 3).join(" ")}`, "defence on awareness gateway", "plan", "run"],
    exec: async (line: string): Promise<TLine[]> => {
      const c = now.current;
      if (!c) return [];
      const [cmd, ...a] = line.split(/\s+/);
      const L = (t: string, tone?: string): TLine => ({ t, tone });
      if (cmd === "help") return [L("kits                     list the kinds of phishing"), L("use <kit>               choose one"), L("show lure | show page     what the person receives and lands on"), L("set from|subject|link <text>   edit the message (you will see it change on the victim side)"), L("staff                    who could receive it"), L("to <name ...> | to all    choose the recipients"), L("defences | defence on|off <name ...>   what is in place"), L("plan                     what would happen to these people, with these defences"), L("run                      play it through the SIEM")];
      if (cmd === "kits") return c.lib.kits.map((k) => L(`${k.id === c.kid ? "*" : " "} ${k.id.padEnd(9)} ${k.name}  (${k.channel})`, k.id === c.kid ? "ok" : undefined));
      if (cmd === "use") { const k = c.lib.kits.find((x) => x.id === a[0]); if (!k) return [L(`no such kit: ${a[0] ?? ""}. Try \`kits\`.`, "warn")]; setKid(k.id); setView("terminal"); return [L(`using ${k.name}`, "ok")]; }
      if (cmd === "staff") return [L(c.lib.staff.map((p) => (c.who.includes(p) ? `[${p}]` : p)).join("  ")), L("(brackets: chosen)", "dim")];
      if (cmd === "to") {
        const names = a[0] === "all" ? c.lib.staff : a.filter((p) => c.lib.staff.includes(p));
        const bad = a.filter((p) => p !== "all" && !c.lib.staff.includes(p));
        if (!names.length) return [L("choose at least one person. Try `staff`.", "warn")];
        setAud(new Set(names));
        return [L(`recipients: ${names.join(", ")}`, "ok"), ...(bad.length ? [L(`ignored: ${bad.join(", ")}`, "warn")] : [])];
      }
      if (cmd === "set") {
        const f = a[0]; const v = a.slice(1).join(" ");
        if (!["from", "subject", "link"].includes(f) || !v) return [L("usage: set from|subject|link <text>", "warn")];
        setLure((x) => ({ ...x, [f]: v }));
        return [L(`${f} changed. Open the victim view to see it.`, "ok")];
      }
      if (cmd === "show") {
        const k = { ...c.kit.lure, ...c.lure };
        if (a[0] === "page") return [L(c.kit.page.url || "(no page: this attack has none)"), ...c.kit.page.flags.map((x) => L(`  - ${x}`, "dim"))];
        return [L(`From:    ${k.from}`), L(`Subject: ${k.subject}`), L(`Link:    ${k.link}`), L(""), ...k.body.map((x) => L(x))];
      }
      if (cmd === "defences" || cmd === "defence") {
        if (cmd === "defence") {
          const names = a.slice(1).filter((n) => c.kit.defences.includes(n));
          if (!["on", "off", "none"].includes(a[0] ?? "")) return [L("usage: defence on|off <name ...>   or   defence none", "warn")];
          if (a[0] !== "none" && !names.length) return [L(`names for this kit: ${c.kit.defences.join(", ")}`, "warn")];
          setOn((st) => { const n = new Set(st); if (a[0] === "none") n.clear(); else for (const x of names) { if (a[0] === "on") n.add(x); else n.delete(x); } return n; });
          return [L(a[0] === "none" ? "all defences off" : `${a[0]}: ${names.join(", ")}`, "ok")];
        }
        return c.kit.defences.map((d) => L(`${c.active.includes(d) ? "[x]" : "[ ]"} ${d.padEnd(10)} ${c.lib.defences[d]?.label ?? ""}`, c.active.includes(d) ? "ok" : "dim"));
      }
      if (cmd === "plan" || cmd === "run") {
        const p = await post<Plan>("/api/phishing/plan", { kit: c.kid, audience: c.who, defences: c.active });
        const f = p.funnel;
        const out = [L(`${p.name}: sent ${f.sent}, reached ${f.delivered}, clicked ${f.clicked}, gave in ${f.submitted}, taken over ${f.taken}${f.blocked ? `, held back ${f.blocked}` : ""}${f.reported ? `, reported ${f.reported}` : ""}`, f.taken ? "crit" : "ok"), ...p.people.slice(0, 12).map((x) => L(`  ${x.who.padEnd(12)} ${(OUTCOME[x.outcome]?.label ?? x.outcome).padEnd(18)} ${x.detail}`, x.outcome === "taken" ? "crit" : "dim"))];
        if (cmd === "run") { const r = await post<{ id: string }>("/api/phishing/run", { kit: c.kid, audience: c.who, defences: c.active }); setRun(r.id); out.push(L(`started: ${p.events} events over about ${Math.ceil(p.seconds + 4)} s. See the SIEM.`, "ok")); }
        return out;
      }
      return [L(`${cmd}: command not found. Type \`help\`.`, "warn")];
    },
  };
  const f = plan?.funnel;

  return (
    <div className="grid lg:grid-cols-[15rem_minmax(0,1fr)] gap-6">
      <div>
        <GroupLabel>Phishing library</GroupLabel>
        <ul className="space-y-1.5" aria-label="Kinds of phishing">
          {lib.kits.map((k) => (
            <li key={k.id}>
              <button type="button" onClick={() => { setKid(k.id); setView("victim"); }} aria-pressed={kid === k.id}
                className={cx("w-full text-left px-3 py-2.5 rounded-lg border transition-colors", kid === k.id ? "border-brand bg-brand/5" : "border-line hover:bg-surface2")}>
                <div className="text-sm font-medium">{k.name}</div>
                <div className="text-xs text-muted">{k.channel}</div>
              </button>
            </li>
          ))}
        </ul>
      </div>

      <div className="space-y-6 min-w-0">
        <section aria-labelledby="ph-h">
          <div className="flex items-start gap-3"><span className="size-10 rounded-lg bg-surface2 grid place-items-center shrink-0"><Fish size={18} /></span>
            <div className="min-w-0 flex-1"><h3 id="ph-h" className="font-semibold">{kit.name}</h3><div className="text-xs text-muted">{kit.channel} · {kit.year}</div></div>
            {!standalone && <a href="/lab/phishing" target="_blank" rel="noopener noreferrer" className="no-print inline-flex items-center gap-1.5 h-8 px-3 rounded-lg border border-line text-xs font-medium hover:bg-surface2 shrink-0"><ExternalLink size={13} aria-hidden />Open in a new tab</a>}</div>
          <p className="text-sm leading-relaxed mt-3">{kit.summary}</p>
          <div className="flex flex-wrap gap-1.5 mt-3">{kit.techniques.map((t) => <span key={t.id} className="px-2 h-6 inline-flex items-center gap-1.5 rounded border border-line bg-surface2 text-xs"><span className="font-mono">{t.id}</span>{t.name}</span>)}</div>
          <div className="mt-4"><Segmented wrap value={view} onChange={setView} options={[{ value: "victim", label: "What the person sees" }, { value: "attacker", label: "What the attacker gets" }, { value: "defender", label: "How it is caught and stopped" }, { value: "terminal", label: "Terminal" }]} /></div>
        </section>

        {view === "victim" && <VictimView kit={shownKit} lib={lib} />}
        {view === "terminal" && <AttackerTerminal id="phish" api={terminal} height={standalone ? 400 : 300} />}
        {view === "attacker" && (
          <section className="grid md:grid-cols-2 gap-6" aria-label="The attacker's side">
            <div><GroupLabel>How it works</GroupLabel><ol className="list-decimal pl-5 space-y-1.5 text-sm">{kit.how.map((h) => <li key={h}>{h}</li>)}</ol></div>
            <div className="space-y-4">
              <div><GroupLabel>What the attacker ends up with</GroupLabel>
                <dl className="rounded-lg border border-line divide-y divide-line text-sm">{kit.captured.map(([k, v]) => <div key={k} className="px-3 py-2 grid grid-cols-[7rem_1fr] gap-3"><dt className="text-muted">{k}</dt><dd className="font-mono text-xs break-words pt-0.5">{v}</dd></div>)}</dl></div>
              <p className="text-sm text-muted leading-relaxed"><span className="text-ink font-medium">Why it works. </span>{kit.why}</p>
            </div>
          </section>
        )}
        {view === "defender" && (
          <section className="grid md:grid-cols-2 gap-6" aria-label="The defender's side">
            <div><GroupLabel>What shows up in your logs</GroupLabel><ul className="space-y-1.5 text-sm">{kit.signs.map((s) => <li key={s} className="flex gap-2"><Eye size={14} className="text-brand mt-0.5 shrink-0" />{s}</li>)}</ul>
              <div className="mt-4"><GroupLabel>Aegis detections that fire</GroupLabel><ul className="space-y-1 text-sm">{kit.detects.map((d) => <li key={d.id} className="flex gap-2"><AlertTriangle size={14} className="text-high mt-0.5 shrink-0" />{d.title}</li>)}</ul>
                <Link to="/siem" className="text-xs text-brand hover:underline mt-2 inline-block">Open the SIEM</Link></div></div>
            <div><GroupLabel>What stops it</GroupLabel><ul className="space-y-2.5 text-sm">{kit.defences.map((d) => <li key={d} className="flex gap-2"><ShieldCheck size={14} className="text-low mt-0.5 shrink-0" /><span><span className="font-medium">{lib.defences[d]?.label}.</span> <span className="text-muted">{lib.defences[d]?.text}</span></span></li>)}</ul></div>
          </section>
        )}

        <section aria-labelledby="ph-try" className="space-y-4 pt-2 border-t border-line">
          <GroupLabel id="ph-try" hint="the same people get the same luck each time, so switching a defence on only ever helps">Try it on this organisation</GroupLabel>
          <div>
            <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs mb-2"><span className="text-muted">Send it to {who.length} of {lib.staff.length} people</span>
              <button type="button" className="text-brand hover:underline" onClick={() => setAud(new Set(lib.staff))}>Everyone</button>
              <button type="button" className="text-brand hover:underline" onClick={() => setAud(new Set(lib.staff.slice(0, 4)))}>Just four</button></div>
            <div className="flex flex-wrap gap-1.5">{lib.staff.map((p) => (
              <label key={p} className={cx("px-2.5 h-7 inline-flex items-center gap-1.5 rounded-lg border text-xs cursor-pointer num", audience.has(p) ? "border-brand bg-brand/5" : "border-line text-muted hover:bg-surface2")}>
                <input type="checkbox" className="sr-only" checked={audience.has(p)} onChange={() => togglePerson(p)} />{p}</label>
            ))}</div>
          </div>
          <div>
            <p className="text-sm font-medium mb-2">Defences in place</p>
            <ul className="grid md:grid-cols-2 gap-x-6 gap-y-3">{kit.defences.map((d) => (
              <li key={d} className="flex items-start gap-3"><Toggle checked={on.has(d)} onChange={() => toggleDef(d)} label={lib.defences[d]?.label ?? d} /><div><div className="text-sm font-medium">{lib.defences[d]?.label}</div><p className="text-xs text-muted">{lib.defences[d]?.text}</p></div></li>
            ))}</ul>
            {kit.id === "relay" && <p className="text-xs text-muted mt-3">A second step at sign-in is not offered here on purpose: against this attack it does not help, because the code is relayed in time. Only a passkey does.</p>}
            {kit.id === "oauth" && <p className="text-xs text-muted mt-3">Neither a second step nor a passkey is offered: the person signs in genuinely, so only controlling what apps may be approved helps.</p>}
          </div>
          {!canAct && <p className="text-sm text-muted">Trying and running an attack needs the analyst or administrator role. You can still read how each one works.</p>}
          {planError && <p role="alert" className="text-sm text-crit">{(planError as Error).message}</p>}
          {plan && f && (
            <div className="space-y-4">
              <ol className="grid grid-cols-2 sm:grid-cols-5 gap-2" aria-label="What happened to the people who received it">
                {([["Sent", f.sent, "neutral"], ["Reached an inbox", f.delivered, "neutral"], ["Clicked", f.clicked, "med"], [kit.style === "bec" ? "Acted on it" : "Gave in", f.submitted, "high"], [kit.style === "bec" ? "Money lost" : "Taken over", f.taken, "crit"]] as [string, number, string][]).map(([l, n, t]) => (
                  <li key={l} className="rounded-lg border border-line p-3"><div className={cx("text-2xl font-semibold num", t === "crit" && n > 0 && "text-crit", t === "high" && n > 0 && "text-high")}>{n}</div><div className="text-xs text-muted">{l}</div></li>
                ))}
              </ol>
              <div className="flex flex-wrap items-center gap-2">
                {f.blocked > 0 && <Badge tone="low" dot>{f.blocked} held back by the gateway</Badge>}
                {f.reported > 0 && <Badge tone="low" dot>{f.reported} reported it</Badge>}
                {plan.stopped_by.length > 0 && <Badge tone="low" dot>Stopped by: {plan.stopped_by.map((d) => lib.defences[d]?.label ?? d).join(", ")}</Badge>}
                <Badge tone="neutral" className="num">{plan.events} events over about {Math.ceil(plan.seconds + 4)} s</Badge>
              </div>
              <p className="text-sm leading-relaxed">{f.taken === 0 ? (active.length ? "Nobody was taken over with these defences." : "Nobody gave in this time.") : kit.style === "bec" ? `${f.taken} payment${f.taken === 1 ? " was" : "s were"} redirected before anyone phoned to check.` : `${f.taken} account${f.taken === 1 ? " is" : "s are"} now in the attacker's hands. Switch on a defence above to see the difference.`}</p>
              <ul className="divide-y divide-line rounded-lg border border-line max-h-72 overflow-y-auto">{plan.people.map((p) => (
                <li key={p.who} className="px-3 py-2 flex items-center gap-3 text-sm"><span className="font-medium num w-24 shrink-0">{p.who}</span><Badge tone={OUTCOME[p.outcome]?.tone ?? "neutral"}>{OUTCOME[p.outcome]?.label ?? p.outcome}</Badge><span className="text-xs text-muted min-w-0">{p.detail}</span></li>
              ))}</ul>
              {plan.steps.length > 0 && <details><summary className="text-sm cursor-pointer text-muted">The {plan.steps.length} steps in the SIEM, in order</summary>
                <div className="overflow-x-auto mt-2"><table className="w-full text-xs"><thead><tr className="text-left text-muted border-b border-line"><th className="font-medium py-1.5 pr-3">At</th><th className="font-medium pr-3">What happens</th><th className="font-medium pr-3">Technique</th><th className="font-medium text-right">Events</th></tr></thead>
                  <tbody className="divide-y divide-line">{plan.steps.map((s) => <tr key={`${s.t}-${s.stage}`}><td className="py-1.5 pr-3 num">{s.t}s</td><td className="pr-3">{s.stage}</td><td className="pr-3 font-mono">{s.technique}</td><td className="text-right num">{s.events}</td></tr>)}</tbody></table></div></details>}
              <div className="flex flex-wrap items-center gap-3">
                <Button variant="primary" icon={<Play size={14} />} disabled={!canAct || running || start.isPending} loading={start.isPending} onClick={() => start.mutate()}>Run {kit.name}</Button>
                <span className="text-xs text-muted">Nothing is sent. Simulated events go through the real detections and are labelled Simulated.</span>
              </div>
            </div>
          )}
          {prog && (
            <div className="space-y-2" role="status" aria-live="polite">
              <Bar value={prog.total ? (100 * prog.done) / prog.total : 0} />
              <p className="text-xs text-muted">{prog.state === "running" ? `Step ${prog.done + 1} of ${prog.total}: ${prog.current || "starting"}` : prog.state === "finished" ? `Finished: ${prog.total} steps. Alerts and incidents are in the SIEM, and the risks they touch have updated.` : prog.state}</p>
              {prog.state === "finished" && <Link to="/siem" className="text-sm text-brand hover:underline">See the alerts</Link>}
            </div>
          )}
        </section>
      </div>
    </div>
  );
}

/** The lure as it arrives, the fake page it leads to, and what happens when the person goes through with it. The page is a drawing: its fields are fixed demonstration values and nothing typed anywhere here is read or sent. */
function VictimView({ kit, lib }: { kit: Kit; lib: Lib }) {
  const [step, setStep] = useState<"page" | "done">("page");
  const [flags, setFlags] = useState(false);
  // biome-ignore lint/correctness/useExhaustiveDependencies: restart the walk-through for each kind of attack
  useEffect(() => { setStep("page"); setFlags(false); }, [kit.id]);
  const hasPage = !!kit.page.url;
  const demo: Record<string, string> = { Username: "student.demo", Password: "••••••••••", "One-time code": "483 921" };
  const host = useMemo(() => { try { return new URL(kit.page.url).hostname; } catch { return ""; } }, [kit.page.url]);
  const bad = host.includes(lib.domain);
  return (
    <section className="grid xl:grid-cols-2 gap-6" aria-label="What the person sees">
      <div className="space-y-3">
        <GroupLabel>1. It arrives</GroupLabel>
        {kit.lure.kind === "sms" ? (
          <div className="rounded-2xl border border-line bg-surface p-4 max-w-sm">
            <div className="flex items-center gap-2 text-xs text-muted mb-2"><Smartphone size={13} />{kit.lure.from}</div>
            <div className="rounded-2xl rounded-tl-sm bg-surface2 px-3.5 py-2.5 text-sm leading-relaxed">{kit.lure.body[0]}</div>
          </div>
        ) : (
          <div className="rounded-xl border border-line bg-surface overflow-hidden">
            <div className="px-4 py-3 border-b border-line space-y-0.5 text-xs"><div><span className="text-muted">From </span><span className="font-medium">{kit.lure.from}</span></div><div><span className="text-muted">To </span>you@{lib.real}</div><div className="text-sm font-medium pt-1">{kit.lure.subject}</div></div>
            <div className="px-4 py-4 text-sm space-y-3 leading-relaxed">{kit.lure.body.map((l) => (l === "[ QR code ]" ? <div key={l} className="size-24 grid place-items-center rounded border border-dashed border-line text-[10px] text-muted">QR code</div> : l === kit.lure.cta ? <p key={l}><span className="inline-block rounded-md bg-brand text-[var(--on-brand)] px-4 py-2 text-sm font-medium">{l}</span></p> : <p key={l}>{l}</p>))}</div>
          </div>
        )}
        <div className="flex flex-wrap items-center gap-2">
          <Button size="sm" variant="ghost" icon={<MessageSquareWarning size={13} />} onClick={() => setFlags((v) => !v)} aria-pressed={flags}>{flags ? "Hide the warning signs" : "Show me the warning signs"}</Button>
        </div>
        {flags && <ol className="space-y-2 text-sm">{kit.lure.flags.map(([w, t], i) => <li key={w} className="flex gap-2.5"><span className="size-5 rounded-full bg-high/15 text-high text-xs grid place-items-center shrink-0 mt-0.5">{i + 1}</span><span><span className="font-medium">{w}. </span><span className="text-muted">{t}</span></span></li>)}</ol>}
      </div>

      <div className="space-y-3">
        <GroupLabel hint={hasPage ? "what you land on after the link, tap or scan" : undefined}>{hasPage ? "2. The page it leads to" : "2. What happens next"}</GroupLabel>
        {!hasPage ? (
          <div className="rounded-xl border border-line p-4 text-sm leading-relaxed space-y-2"><p>There is no page. The person replies or does what is asked: here, finance changes a bank account and pays.</p><p className="text-muted">That is why this works against well-trained people too: nothing looks like a trap.</p></div>
        ) : (
          <div className="rounded-xl border border-line overflow-hidden bg-surface">
            <div className="px-3 py-2 bg-surface2 border-b border-line flex items-center gap-2 text-xs"><Lock size={12} className="text-low shrink-0" /><span className="num truncate font-mono"><span className="text-muted">https://</span>{bad ? <>{host.split(lib.domain)[0]}<mark className="bg-crit/15 text-crit rounded px-0.5">{lib.domain}</mark></> : host}<span className="text-muted">{kit.page.url.split(host)[1]}</span></span></div>
            <div className="p-5 space-y-3">
              <div className="rounded-md border border-high/40 bg-high/10 px-3 py-2 text-xs flex gap-2"><Skull size={13} className="text-high mt-0.5 shrink-0" /><span>A demonstration. This page is a drawing: it cannot receive anything you type, and its fields hold fixed demonstration values. Never type a real password into any page you reached from a message.</span></div>
              <div className="text-base font-semibold">{kit.page.title}</div>
              {kit.page.fields.map((fl) => <div key={fl}><div className="text-xs text-muted mb-1">{fl}</div><div role="img" className="h-9 rounded-lg border border-line bg-surface2 px-3 flex items-center text-sm font-mono text-muted" aria-label={`${fl}, demonstration value`}>{demo[fl] ?? ""}</div></div>)}
              {kit.style === "consent" && <ul className="text-sm space-y-1 list-disc pl-5"><li>Read all your mail</li><li>Read and write all your files</li><li>Stay signed in, even after you change your password</li></ul>}
              {step === "page" && <Button variant="primary" className="w-full" onClick={() => setStep("done")}>{kit.page.button} <span className="font-normal opacity-80">(demonstration)</span></Button>}
              {step === "done" && <p className="text-sm rounded-lg bg-surface2 px-3 py-2" role="status">{kit.style === "consent" ? "The app now has access. The person sees a blank document and moves on." : "\"Session expired. Please try again.\" The person is sent to the real sign-in page, signs in properly and thinks no more of it."}</p>}
              <ul className="space-y-1 text-xs text-muted">{kit.page.flags.map((x) => <li key={x} className="flex gap-1.5"><Globe size={11} className="mt-0.5 shrink-0" />{x}</li>)}</ul>
            </div>
          </div>
        )}
        {step === "done" && (
          <div className="rounded-xl border border-crit/40 bg-crit/5 p-4 space-y-2" role="status" aria-live="polite">
            <div className="text-sm font-semibold flex items-center gap-2"><Skull size={14} className="text-crit" />At that moment, the attacker's side receives</div>
            <dl className="text-sm divide-y divide-line">{kit.captured.map(([k, v]) => <div key={k} className="py-1.5 grid grid-cols-[7rem_1fr] gap-3"><dt className="text-muted">{k}</dt><dd className="font-mono text-xs break-words pt-0.5">{v}</dd></div>)}</dl>
            <Button size="sm" variant="ghost" onClick={() => { setStep("page"); setFlags(false); }}>Start again</Button>
          </div>
        )}
      </div>
    </section>
  );
}
