// biome-ignore-all lint/suspicious/noArrayIndexKey: these lists are built in place and never reordered or filtered while shown, and their items have no identity of their own, so the position is the key
import { ArrowRight } from "lucide-react";
import { useEffect, useState } from "react";
import { useModels } from "../../lib/queries";
import { BaseRate } from "../BaseRate";
import { Badge, Button, cx, Skeleton } from "../ui";

const Box = ({ title, children, mono }: { title: string; children: React.ReactNode; mono?: boolean }) => (
  <div className="rounded-xl border border-line p-4 bg-surface min-w-0"><div className={cx("text-[13px] font-semibold", mono && "font-mono")}>{title}</div><div className="text-xs text-muted leading-relaxed mt-1.5">{children}</div></div>
);
export const Flow = ({ steps }: { steps: { t: string; d: string }[] }) => (
  <ol className="flex flex-wrap items-stretch gap-y-3">
    {steps.map((s, i) => (
      <li key={s.t} className="flex items-center">
        <div className="rounded-lg border border-line p-3 w-44 h-full"><div className="text-[13px] font-medium">{s.t}</div><div className="text-[11.5px] text-muted leading-snug mt-1">{s.d}</div></div>
        {i < steps.length - 1 && <ArrowRight size={16} className="text-muted mx-1.5 shrink-0" aria-hidden />}
      </li>
    ))}
  </ol>
);

/* ------------------------------------------------------------------ crypto */
async function sha(s: string) { const b = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s)); return [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, "0")).join(""); }
const ROWS = ["admin signed in from 10.10.99.4", "control A.8.5 rated level 4", "export of audit log requested", "incident #12 closed by analyst"];

function HashChain() {
  const [text, setText] = useState(ROWS);
  const [orig, setOrig] = useState<string[]>([]);
  const [now, setNow] = useState<string[]>([]);
  const chain = async (rows: string[]) => { const out: string[] = []; let prev = "genesis"; for (const r of rows) { prev = await sha(prev + "|" + r); out.push(prev); } return out; };
  // biome-ignore lint/correctness/useExhaustiveDependencies: deliberate: it runs for the stated trigger only; the other values are read fresh when it fires, or are stable handlers
  useEffect(() => { chain(ROWS).then(setOrig); }, []);
  // biome-ignore lint/correctness/useExhaustiveDependencies: deliberate: it runs for the stated trigger only; the other values are read fresh when it fires, or are stable handlers
  useEffect(() => { chain(text).then(setNow); }, [text]);
  const broken = now.findIndex((h, i) => orig[i] && h !== orig[i]);
  return (
    <div className="space-y-3">
      <ul className="space-y-2">
        {text.map((r, i) => {
          const bad = broken >= 0 && i >= broken;
          return (
            <li key={i} className={cx("rounded-lg border p-2.5 flex flex-wrap items-center gap-3", bad ? "border-crit/50 bg-crit/5" : "border-line")}>
              <span className="text-[11px] text-muted num w-5">#{i + 1}</span>
              <input value={r} onChange={(e) => setText((t) => t.map((x, j) => (j === i ? e.target.value : x)))} aria-label={`Audit row ${i + 1}`} className="flex-1 min-w-48 h-7 px-2 rounded border border-line bg-surface text-xs font-mono outline-none focus:border-brand" />
              <span className={cx("font-mono text-[11px] w-28 truncate", bad ? "text-crit" : "text-muted")} title={now[i]}>{now[i]?.slice(0, 16)}…</span>
              <Badge tone={bad ? "crit" : "low"}>{bad ? (i === broken ? "Edited" : "Chain broken") : "Valid"}</Badge>
            </li>
          );
        })}
      </ul>
      <div className="flex flex-wrap items-center gap-3">
        <Button size="sm" variant="ghost" onClick={() => setText(ROWS)} disabled={broken < 0}>Restore</Button>
        <p className="text-xs text-muted" role="status" aria-live="polite">{broken < 0 ? "Edit any row and watch every hash after it change. Each hash covers the one before, so a hidden edit cannot stay hidden." : `Verification fails at row ${broken + 1}. That is exactly how the audit page names the first tampered record.`}</p>
      </div>
    </div>
  );
}

export function CryptoPanel() {
  return (
    <div className="space-y-6">
      <div className="grid md:grid-cols-3 gap-3">
        <Box title="master.key" mono>Seals secrets before they touch the database with AES-256-GCM: authenticator seeds, device secrets, webhook secrets, the AI key. A copied database alone reveals none of them.</Box>
        <Box title="pepper.key" mono>Mixed into every password before bcrypt. Stealing the user table is not enough to start guessing, because the pepper lives in a separate file.</Box>
        <Box title="signing.key" mono>An Ed25519 private key. Signs audit exports and report packages so anyone with the public key can verify them offline.</Box>
      </div>
      <div>
        <h4 className="text-sm font-semibold mb-3">Where each technique is used</h4>
        <Flow steps={[{ t: "Passwords", d: "bcrypt + pepper, lockout, timing kept uniform for unknown users" }, { t: "Second factor", d: "TOTP with replay guard, passkeys (WebAuthn), single-use backup codes" }, { t: "Device telemetry", d: "HMAC-SHA256 signature, one-time nonce, short time window" }, { t: "Webhooks", d: "HMAC signature in a header, so receivers can check the sender" }, { t: "Audit trail", d: "Each row's hash covers the previous, Ed25519 signs exports" }]} />
      </div>
      <div>
        <h4 className="text-sm font-semibold mb-1">Try breaking the audit chain</h4>
        <p className="text-xs text-muted mb-3">This runs real SHA-256 in your browser, the same construction as the audit log: hash = SHA-256(previous hash, row).</p>
        <HashChain />
      </div>
    </div>
  );
}

/* ---------------------------------------------------------------------- ML */
export function MlPanel() {
  const { data, isLoading } = useModels();
  if (isLoading || !data) return <Skeleton className="h-48" />;
  const ms = data.metrics?.models;
  const rows = ms ? [ms.nsl, ms.unsw, ms.urls] : [];
  return (
    <div className="space-y-5">
      <p className="text-sm text-muted leading-relaxed max-w-3xl">Three scikit-learn models run beside the rules. They are trained on public datasets and scored on rows they never saw. The numbers below are read from the trained files, not typed in, and the calculator under them shows what the same models do at a realistic share of attacks.</p>
      {!ms ? <p className="text-sm text-muted">{data.error ?? "Models are not trained on this install."}</p> : (
        <div className="grid md:grid-cols-3 gap-3">
          {rows.map((m) => (
            <div key={m.name} className="rounded-xl border border-line p-4">
              <div className="text-[13px] font-semibold">{m.name}</div>
              <div className="text-xs text-muted mt-0.5">{m.dataset}</div>
              <div className="mt-3 text-3xl font-semibold num">{(m.binary.at_threshold.false_positive_rate * 100).toFixed(1)}%</div>
              <div className="text-xs text-muted">false-alarm rate, catching {(m.binary.at_threshold.recall * 100).toFixed(0)}% of attacks</div>
              <dl className="mt-3 grid grid-cols-2 gap-x-3 gap-y-1.5 text-xs"><dt className="text-muted">Algorithm</dt><dd className="font-mono text-right truncate" title={m.model}>{m.model}</dd><dt className="text-muted">Features</dt><dd className="num text-right">{m.features}</dd><dt className="text-muted">Train rows</dt><dd className="num text-right">{m.train_rows.toLocaleString()}</dd><dt className="text-muted">Test rows</dt><dd className="num text-right">{m.test_rows.toLocaleString()}</dd></dl>
            </div>
          ))}
        </div>
      )}
      <Flow steps={[{ t: "Event arrives", d: "A connection record or a link someone clicked" }, { t: "Features", d: "Numbers the model understands (rates, lengths, flags)" }, { t: "Score", d: "Probability it is malicious" }, { t: "Rule + model", d: "A threshold turns the score into an alert, mapped to ATT&CK" }, { t: "Drift check", d: "Scores are compared over time to notice the model going stale" }]} />
      <BaseRate />
    </div>
  );
}

/* ---------------------------------------------------------------- realtime */
export function BusPanel() {
  return (
    <div className="space-y-6">
      <Flow steps={[{ t: "Event", d: "From the app, a device, the simulator or an API call" }, { t: "Write queue", d: "Handlers hand it off so a slow disk never slows a request" }, { t: "Rules + correlation", d: "Alerts are raised and joined into chains" }, { t: "Live table", d: "Each change is a row with an increasing id" }, { t: "Event stream", d: "Server-sent events carry the rows to every open browser" }, { t: "Pages refresh", d: "Only the data that changed is re-fetched" }]} />
      <div className="grid md:grid-cols-3 gap-3">
        <Box title="Why server-sent events">One long-lived HTTP response, no extra port and no special proxy. The browser reconnects by itself and says which id it last saw, so nothing is missed.</Box>
        <Box title="One worker or many">On SQLite, a single process keeps rate limits and blocks in memory. With Redis they become shared, one worker leads background jobs, and a stopping leader hands over at once.</Box>
        <Box title="Presence">Pages report that you are looking at or editing a record, so a colleague sees a notice before you both change the same thing.</Box>
      </div>
    </div>
  );
}

/* ---------------------------------------------------------------------- UI */
export function UiPanel() {
  return (
    <div className="space-y-5">
      <div className="grid sm:grid-cols-2 lg:grid-cols-4 gap-3">
        <Box title="React 19 + TypeScript">Strict types end to end. Each page is its own lazily loaded chunk, so first load stays small.</Box>
        <Box title="Vite + Tailwind CSS 4">Fast builds, utility styles, one set of colour tokens that switch for dark mode and high contrast.</Box>
        <Box title="TanStack Query">Server data is cached and refreshed by key. Live events invalidate exactly the keys they affect.</Box>
        <Box title="Radix + cmdk">Accessible dialogs, menus, tooltips and the Ctrl+K palette with real focus handling.</Box>
        <Box title="@xyflow/react">The network map and the schema diagram. Nodes are ordinary React components.</Box>
        <Box title="Recharts">Trends, heat maps and score history with text alternatives.</Box>
        <Box title="motion">Spring physics for the tour spotlight and page changes. All of it stops under reduced-motion.</Box>
        <Box title="No inline scripts">A strict Content-Security-Policy with a per-response nonce. Anything that tried to inject script would be refused by the browser.</Box>
      </div>
    </div>
  );
}

/* ----------------------------------------------------------------- engines */
export function EnginePanel() {
  const rows: [string, string, string][] = [
    ["Framework engine", "Turns answers into risk, maturity, compliance and a ranked roadmap.", "answers, risk_overrides, treatments"],
    ["SIEM", "Rules, correlation across sources, ML scoring, ATT&CK mapping, incident creation.", "events, alerts, incidents"],
    ["Legal engine", "Maps an incident to CERT-In, DPDP, IT Act and PCI duties and their deadlines.", "incidents, legal_reviews"],
    ["Playbooks", "Runs actions when an alert fires: block an address, open a task, notify.", "playbooks, playbook_runs"],
    ["Network analysis", "Finds exposure paths, flat networks and missing sensors in the map.", "network_nodes, network_edges"],
    ["Vulnerability matcher", "Matches your software list against the NVD feed.", "software, cve_cache, vuln_status"],
    ["Audit", "Hash-chained, signed record of every security-relevant action.", "audit, audit_state"],
    ["Scheduler", "Snapshots, retention, scheduled reports, self-checks, backups.", "snapshots, report_schedules"],
  ];
  return (
    <ul className="divide-y divide-line rounded-xl border border-line">
      {rows.map(([a, b, c]) => <li key={a} className="grid sm:grid-cols-[180px_minmax(0,1fr)_minmax(0,260px)] gap-x-4 gap-y-1 px-4 py-3 text-xs"><span className="text-[13px] font-medium">{a}</span><span className="text-muted leading-relaxed">{b}</span><span className="font-mono text-muted">{c}</span></li>)}
    </ul>
  );
}

/* -------------------------------------------------------------- deployment */
export function StorePanel() {
  return (
    <div className="grid md:grid-cols-2 gap-4">
      <div className="rounded-xl border border-line p-5"><Badge tone="brand">Default</Badge><h4 className="text-sm font-semibold mt-3">Single machine</h4><p className="text-xs text-muted leading-relaxed mt-1.5">One process, SQLite in WAL mode, memory for rate limits. Double-click Start Aegis and it runs, with no database to install. Suited to a demo or a small team.</p></div>
      <div className="rounded-xl border border-line p-5"><Badge>Docker</Badge><h4 className="text-sm font-semibold mt-3">PostgreSQL + Redis + several workers</h4><p className="text-xs text-muted leading-relaxed mt-1.5">The same code against PostgreSQL, with Redis sharing rate limits, blocks and the leader lock. Measured at roughly 210 requests per second with two workers and no errors.</p></div>
    </div>
  );
}

/* ---------------------------------------------------------------- identity */
export function AuthPanel() {
  return (
    <div className="space-y-6">
      <Flow steps={[{ t: "Password", d: "bcrypt with a pepper; five failures lock the account; timing is the same for unknown users" }, { t: "Second factor", d: "Authenticator code, passkey or single-use backup code. Mandatory for analysts and administrators" }, { t: "Session", d: "Random id in an HttpOnly, SameSite cookie. Only its hash is stored, and it ends after 8 hours" }, { t: "CSRF token", d: "Every change must echo a per-session token and a custom header" }, { t: "Role check", d: "Viewer, analyst or admin, enforced on the server for each endpoint" }]} />
      <div className="grid md:grid-cols-3 gap-3">
        <Box title="Viewer">Reads everything on screen. Cannot change data or run simulations.</Box>
        <Box title="Analyst">Triages alerts, runs scenarios, edits registers and the network map, works incidents.</Box>
        <Box title="Administrator">Manages users, retention, backups, keys and integrations. API tokens can never be administrators.</Box>
      </div>
    </div>
  );
}
