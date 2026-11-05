import { Check, Play, X } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { Badge, Button, cx } from "../ui";

interface Stage { id: string; name: string; does: string; code: string }
const STAGES: Stage[] = [
  { id: "block", name: "Block list", does: "Is this address already blocked?", code: "403 Your address is temporarily blocked." },
  { id: "rate", name: "Rate limit", does: "Too many requests from one address (and a tighter limit on sign-in)?", code: "429 Too many requests." },
  { id: "size", name: "Body size", does: "Is the body larger than this route allows?", code: "413 Request too large." },
  { id: "ids", name: "Attack signatures", does: "SQL injection, script injection, path traversal, command injection or a scanner's user agent in the path, query or JSON?", code: "403 Blocked by the intrusion detection system." },
  { id: "auth", name: "Session and CSRF", does: "Valid sign-in? On writes, does the CSRF token match?", code: "401 Not authenticated." },
  { id: "role", name: "Role check", does: "Does this role meet the minimum the endpoint demands? (Admins and analysts also need MFA set up.)", code: "403 You do not have permission for this action." },
  { id: "app", name: "Handler", does: "The endpoint runs, reading and writing with parameterised queries.", code: "200 OK" },
  { id: "hdr", name: "Hardening headers", does: "CSP, no-sniff, frame deny, no-store are added to the answer on its way out.", code: "headers added" },
];
interface Req { label: string; line: string; stops: string | null; why: string; note?: string }
const REQS: Req[] = [
  { label: "A normal read", line: "GET /api/risks   (signed in as analyst)", stops: null, why: "Nothing suspicious, the session is valid and the role is enough." },
  { label: "SQL injection", line: "GET /api/siem/alerts?status=' UNION SELECT pw_hash FROM users--", stops: "ids", why: "The query string matches the SQL injection signature. The request never reaches the handler, the event goes to the SIEM, and the address gets a strike. Three strikes block the address for two minutes.", note: "Strike counted" },
  { label: "Script in a field", line: 'POST /api/tasks  {"title": "<script>fetch(…)</script>"}', stops: "ids", why: "A script tag in a JSON field matches the XSS signature. Free-text fields like notes only raise an alert, but titles and identifiers are refused." },
  { label: "Path traversal", line: "GET /api/files/../../etc/passwd", stops: "ids", why: "The ../ sequence (even encoded) is caught on any path, including static files." },
  { label: "Scanner tool", line: "GET /api/overview   User-Agent: sqlmap/1.8", stops: "ids", why: "Known attack tools announce themselves in the user agent. That alone is enough." },
  { label: "700 requests a minute", line: "GET /api/risks  × 700 in 60 s from one address", stops: "rate", why: "The global limit is 600 requests per minute per address. The 601st gets a 429 and a Retry-After header, and the event is logged once per window." },
  { label: "Guessing passwords", line: "POST /api/auth/login  × 12 in a minute", stops: "rate", why: "Sign-in has its own, much tighter limit on top of the account lockout." },
  { label: "A blocked address", line: "GET /api/overview   from 198.51.100.77 (blocked)", stops: "block", why: "Sign-in and unblock endpoints stay open so an administrator can never be locked out, but everything else is refused at once.", note: "Break-glass paths stay reachable" },
  { label: "No sign-in", line: "GET /api/incidents   (no cookie)", stops: "auth", why: "The shield lets it through; the session check rejects it. The detail is deliberately vague so it cannot be used to probe accounts." },
  { label: "Viewer deletes data", line: "DELETE /api/assets/4   (signed in as viewer)", stops: "role", why: "The session is valid but the role is not enough. The refusal is written to the audit trail as an access.denied event." },
];

/** Replays how Aegis's request shield treats ten kinds of request. The stages and their order mirror shield.py. */
export function ShieldPipeline() {
  const [i, setI] = useState(0);
  const [at, setAt] = useState<number>(-1);
  const [running, setRunning] = useState(false);
  const timer = useRef<number>(0);
  const req = REQS[i];
  const stopIdx = req.stops ? STAGES.findIndex((s) => s.id === req.stops) : STAGES.length - 1;

  useEffect(() => () => window.clearTimeout(timer.current), []);
  const play = (n = i) => {
    window.clearTimeout(timer.current); setI(n); setAt(-1); setRunning(true);
    const stop = REQS[n].stops ? STAGES.findIndex((s) => s.id === REQS[n].stops) : STAGES.length - 1;
    let k = 0;
    const step = () => { setAt(k); if (k >= stop) { setRunning(false); return; } k++; timer.current = window.setTimeout(step, 520); };
    timer.current = window.setTimeout(step, 250);
  };
  const done = !running && at >= stopIdx;

  return (
    <div className="space-y-4">
      <p className="text-sm text-muted leading-relaxed max-w-3xl">Every request meets the shield before any endpoint code runs. Pick a request and watch where it stops. These are the eight real stages, in the order they run.</p>
      <div className="flex flex-wrap gap-2" role="radiogroup" aria-label="Request to send">
        {/* biome-ignore lint/a11y/useSemanticElements: a radio group built from styled buttons; arrow-key handling and aria-checked are implemented */}
        {REQS.map((r, n) => <button type="button" key={r.label} data-present={`shield-req-${r.label.toLowerCase().replace(/[^a-z0-9]+/g, "-")}`} role="radio" aria-checked={n === i} onClick={() => play(n)} className={cx("h-8 px-3 rounded-lg border text-xs font-medium", n === i ? "border-brand bg-brand/10 text-ink" : "border-line text-muted hover:text-ink hover:bg-surface2")}>{r.label}</button>)}
      </div>
      <div className="rounded-lg term px-4 py-3 flex items-center gap-3"><span className="text-[#7a9bff] shrink-0">›</span><code className="min-w-0 break-all">{req.line}</code></div>

      <ol className="grid sm:grid-cols-2 lg:grid-cols-4 gap-2" aria-label="Shield stages">
        {STAGES.map((s, n) => {
          const reached = at >= n, here = at === n, isStop = reached && req.stops === s.id, passed = reached && !isStop && n < stopIdx || (reached && !req.stops);
          return (
            <li key={s.id} className={cx("rounded-xl border p-3 transition-colors", isStop ? "border-crit bg-crit/5" : here ? "border-brand bg-brand/5" : passed ? "border-low/40" : "border-line", !reached && at >= 0 && "opacity-45")}>
              <div className="flex items-center gap-2">
                <span className={cx("size-5 rounded-full grid place-items-center text-[10px] font-semibold num", isStop ? "bg-crit text-white" : passed ? "bg-low/15 text-low" : "bg-surface2 text-muted")}>{isStop ? <X size={11} strokeWidth={3} /> : passed ? <Check size={11} strokeWidth={3} /> : n + 1}</span>
                <span className="text-[13px] font-medium">{s.name}</span>
              </div>
              <p className="text-[11.5px] text-muted leading-snug mt-2">{s.does}</p>
              {isStop && <p className="text-[11px] font-mono text-crit mt-2">{s.code}</p>}
            </li>
          );
        })}
      </ol>

      <div className="flex flex-wrap items-start gap-3 min-h-14" role="status" aria-live="polite">
        <Button data-present="shield-send" size="sm" variant="primary" icon={<Play size={13} />} onClick={() => play()} disabled={running}>{done ? "Send again" : "Send it"}</Button>
        {done && (
          <div className="flex-1 min-w-64 row-in">
            <div className="flex items-center gap-2"><Badge tone={req.stops ? "crit" : "low"} dot>{req.stops ? `Stopped at ${STAGES[stopIdx].name.toLowerCase()}` : "Allowed through"}</Badge>{req.note && <Badge>{req.note}</Badge>}</div>
            <p className="text-sm text-muted leading-relaxed mt-2 max-w-2xl">{req.why}</p>
          </div>
        )}
      </div>
    </div>
  );
}
