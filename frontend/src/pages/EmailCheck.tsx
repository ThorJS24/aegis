import { useMutation } from "@tanstack/react-query";
import { Mail, Search } from "lucide-react";
import { useState } from "react";
import { Badge, Button, Card, CardHeader, Empty, Input, PageHeader, Ring } from "../components/ui";
import { post } from "../lib/api";
import type { EmailResult, Me } from "../lib/types";

const tone = { high: "crit", medium: "med", low: "neutral" } as const;
const gradeColor = (g: string) => (g === "A" || g === "B" ? "var(--low)" : g === "C" ? "var(--med)" : "var(--crit)");

/** Checks the public DNS records that stop other people sending mail as your domain. */
export default function EmailCheck({ me }: { me: Me }) {
  const [domain, setDomain] = useState("");
  const check = useMutation({ mutationFn: (d: string) => post<EmailResult>("/api/email/check", { domain: d }) });
  const r = check.data;
  const rec = (found: boolean, text: string | null) => (found ? <code className="block text-xs bg-surface2 border border-line rounded-lg px-3 py-2 break-all">{text}</code> : <span className="text-sm text-crit">Not found</span>);

  return (
    <div className="space-y-6">
      <PageHeader title="Email security check" sub="Looks up the public SPF, DKIM, DMARC and MTA-STS records for a domain, the same way a receiving mail server would. This is what stops phishing sent in your name (syllabus: email security)." />
      <Card className="p-5">
        <form className="flex flex-wrap gap-3 items-end" onSubmit={(e) => { e.preventDefault(); check.mutate(domain); }}>
          <div className="flex-1 min-w-64">
            <label htmlFor="dom" className="text-xs text-muted block mb-1.5">Domain</label>
            <Input id="dom" value={domain} onChange={(e) => setDomain(e.target.value.trim())} placeholder="christuniversity.in" inputMode="url" autoComplete="off" maxLength={253} required />
          </div>
          <Button type="submit" variant="primary" icon={<Search size={14} />} loading={check.isPending} disabled={me.role === "viewer"}>Check domain</Button>
        </form>
        {me.role === "viewer" && <p className="text-xs text-muted mt-2">Analysts and administrators can run checks.</p>}
        {check.error && <p className="text-sm text-crit mt-3" role="alert">{(check.error as Error).message}</p>}
      </Card>
      {!r ? (
        !check.isPending && <Card><Empty icon={<Mail size={20} />} title="Enter your domain" hint="Nothing is sent to the domain. Only public DNS records are read." /></Card>
      ) : (
        <div className="grid lg:grid-cols-3 gap-4 items-start">
          <Card className="p-6 grid place-items-center text-center">
            <Ring value={r.score} size={150} color={gradeColor(r.grade)}><div className="text-4xl font-semibold num">{r.grade}</div><div className="text-xs text-muted num">{r.score} / 100</div></Ring>
            <div className="mt-3 text-sm font-medium">{r.domain}</div>
            <p className="text-xs text-muted mt-1 max-w-56">A score from the records found. It cannot see whether your mail provider enforces them.</p>
          </Card>
          <div className="lg:col-span-2 space-y-4">
            <Card>
              <CardHeader title="Records" />
              <div className="px-5 pb-5 space-y-4">
                <div><div className="text-xs text-muted mb-1.5">SPF · which servers may send</div>{rec(r.spf.found, r.spf.record)}</div>
                <div><div className="text-xs text-muted mb-1.5">DMARC · what to do with mail that fails {r.dmarc.policy && <Badge tone={r.dmarc.policy === "reject" ? "low" : r.dmarc.policy === "quarantine" ? "med" : "high"} className="ml-1">{r.dmarc.policy}</Badge>}</div>{rec(r.dmarc.found, r.dmarc.record)}</div>
                <div><div className="text-xs text-muted mb-1.5">DKIM · signed mail</div>{r.dkim.found ? <div className="flex gap-1.5 flex-wrap">{r.dkim.selectors.map((s) => <Badge key={s} tone="low">{s}</Badge>)}</div> : <span className="text-sm text-med">None found on common names</span>}<p className="text-xs text-muted mt-1">{r.dkim.note}</p></div>
                <div><div className="text-xs text-muted mb-1.5">MTA-STS · forces encrypted delivery</div>{r.mta_sts ? <Badge tone="low">Present</Badge> : <span className="text-sm text-muted">Not published</span>}</div>
              </div>
            </Card>
            <Card>
              <CardHeader title="What to fix" sub={r.findings.length ? `${r.findings.length} finding${r.findings.length === 1 ? "" : "s"}` : "Nothing to fix"} />
              {r.findings.length === 0 ? <p className="px-5 pb-5 text-sm text-muted">The records look well configured.</p> : (
                <ul className="divide-y divide-line border-t border-line">
                  {r.findings.map((f) => <li key={f.title} className="px-5 py-3.5"><div className="flex items-center gap-2"><Badge tone={tone[f.level]} className="capitalize">{f.level}</Badge><span className="text-sm font-medium">{f.title}</span></div><p className="text-sm text-muted mt-1.5">{f.fix}</p></li>)}
                </ul>
              )}
            </Card>
          </div>
        </div>
      )}
    </div>
  );
}
