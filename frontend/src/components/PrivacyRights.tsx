import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Inbox, Mail, Phone, ScrollText, UserCheck } from "lucide-react";
import { useEffect, useState } from "react";
import { get, post, put } from "../lib/api";
import { ago, cap, dateOnly } from "../lib/format";
import { Badge, Button, Card, CardHeader, Empty, Input, Label, Modal, Skeleton, useToast } from "./ui";

interface Info { name: string; email: string; phone: string; hours: string; response_days: number }
interface Req { id: number; kind: string; detail: string; created: number; status: string; response: string; resolved_at: number | null; username?: string }

const KINDS: [string, string, string][] = [
  ["correction", "Correct something", "Something about you in Aegis is wrong or out of date."],
  ["erasure", "Erase my data", "Ask for your personal data to be removed. Closing your account is the quick way; this asks for the rest."],
  ["withdraw_consent", "Withdraw my consent", "Stop a use of your data that you agreed to before."],
  ["access", "Ask what you hold", "A fuller answer than the download, in words."],
  ["complaint", "Make a complaint", "Tell the person responsible if you think your data was handled wrongly."],
];
const NAME = Object.fromEntries([...KINDS.map(([k, l]) => [k, l]), ["nominee", "Nominee"], ["other", "Something else"]]);
const TONE = { open: "med", done: "low", declined: "neutral" } as const;

/** What a person can do about their own data besides downloading it and closing the account: ask, correct, complain, name someone to act for them. */
export function RightsCard() {
  const qc = useQueryClient();
  const toast = useToast();
  const info = useQuery({ queryKey: ["privacy-info"], queryFn: () => get<Info>("/api/privacy/info") });
  const mine = useQuery({ queryKey: ["privacy-mine"], queryFn: () => get<Req[]>("/api/auth/privacy-requests") });
  const nom = useQuery({ queryKey: ["nominee"], queryFn: () => get<{ name?: string; relation?: string; contact?: string }>("/api/auth/nominee") });
  const [ask, setAsk] = useState<string | null>(null);
  const [detail, setDetail] = useState("");
  const [n, setN] = useState({ name: "", relation: "", contact: "" });
  useEffect(() => { if (nom.data) setN({ name: nom.data.name ?? "", relation: nom.data.relation ?? "", contact: nom.data.contact ?? "" }); }, [nom.data]);
  const fail = (e: unknown) => toast((e as Error).message, "error");
  const send = useMutation({ mutationFn: () => post("/api/auth/privacy-requests", { kind: ask, detail }), onSuccess: () => { qc.invalidateQueries({ queryKey: ["privacy-mine"] }); setAsk(null); setDetail(""); toast("Request sent. You will see the answer here.", "ok"); }, onError: fail });
  const saveN = useMutation({ mutationFn: () => put("/api/auth/nominee", n), onSuccess: () => { qc.invalidateQueries({ queryKey: ["nominee"] }); toast("Saved", "ok"); }, onError: fail });
  const i = info.data;
  return (
    <>
      <Card>
        <CardHeader title="Your data rights" icon={<ScrollText size={16} />} sub="You can ask to see, correct or erase what is held about you, take back a consent, or complain. Requests go to the person below, and the answer is recorded here." />
        <div className="px-5 pb-5 space-y-4">
          {i && (i.name || i.email) ? (
            <div className="rounded-lg border border-line bg-surface2 p-3 text-sm space-y-1">
              <div className="font-medium">{i.name || "Privacy contact"}<span className="text-muted font-normal"> · replies within {i.response_days} days</span></div>
              {i.email && <div className="flex items-center gap-2 text-xs"><Mail size={12} className="text-muted" /><a className="text-brand hover:underline" href={`mailto:${i.email}`}>{i.email}</a></div>}
              {i.phone && <div className="flex items-center gap-2 text-xs"><Phone size={12} className="text-muted" />{i.phone}</div>}
              {i.hours && <div className="text-xs text-muted">{i.hours}</div>}
            </div>
          ) : <p className="text-sm text-muted">Your administrator has not named a privacy contact yet. You can still send a request: it goes to the administrators.</p>}
          <div className="grid sm:grid-cols-2 gap-2">
            {KINDS.map(([k, label, hint]) => (
              <button key={k} type="button" onClick={() => { setAsk(k); setDetail(""); }} className="text-left rounded-lg border border-line p-3 hover:bg-surface2 min-h-11">
                <div className="text-sm font-medium">{label}</div><div className="text-xs text-muted mt-0.5">{hint}</div>
              </button>
            ))}
          </div>
          {mine.data && mine.data.length > 0 && (
            <div>
              <h3 className="text-xs font-semibold uppercase tracking-wide text-muted mb-2">Your requests</h3>
              <ul className="divide-y divide-line rounded-lg border border-line text-sm">
                {mine.data.map((r) => (
                  <li key={r.id} className="px-3 py-2.5 space-y-1">
                    <div className="flex items-center gap-2"><span className="font-medium">{NAME[r.kind] ?? cap(r.kind)}</span><Badge tone={TONE[r.status as keyof typeof TONE] ?? "neutral"}>{r.status === "open" ? "Waiting" : r.status === "done" ? "Answered" : "Declined"}</Badge><span className="ml-auto text-xs text-muted">{ago(r.created)}</span></div>
                    {r.detail && <p className="text-xs text-muted">{r.detail}</p>}
                    {r.response && <p className="text-xs"><span className="text-muted">Answer: </span>{r.response}</p>}
                  </li>
                ))}
              </ul>
            </div>
          )}
        </div>
      </Card>
      <Card>
        <CardHeader title="Your nominee" icon={<UserCheck size={16} />} sub="Someone you trust who may use these rights for you if you are unable to. It is only a record: naming them gives them no access to your account." />
        <form className="px-5 pb-5 space-y-4" onSubmit={(e) => { e.preventDefault(); saveN.mutate(); }}>
          <div className="grid sm:grid-cols-3 gap-4">
            <div><Label htmlFor="nm-n">Name</Label><Input id="nm-n" value={n.name} onChange={(e) => setN({ ...n, name: e.target.value })} maxLength={80} autoComplete="off" /></div>
            <div><Label htmlFor="nm-r">Relationship</Label><Input id="nm-r" value={n.relation} onChange={(e) => setN({ ...n, relation: e.target.value })} maxLength={40} autoComplete="off" /></div>
            <div><Label htmlFor="nm-c">How to reach them</Label><Input id="nm-c" value={n.contact} onChange={(e) => setN({ ...n, contact: e.target.value })} maxLength={120} autoComplete="off" /></div>
          </div>
          <div className="flex justify-end"><Button type="submit" variant="primary" loading={saveN.isPending}>Save nominee</Button></div>
        </form>
      </Card>
      <Modal open={ask !== null} onClose={() => setAsk(null)} title={NAME[ask ?? ""] ?? "Request"} width={480}>
        <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); send.mutate(); }}>
          <p className="text-sm text-muted">{KINDS.find(([k]) => k === ask)?.[2]}</p>
          <div><Label htmlFor="pr-d" hint={ask === "access" || ask === "erasure" ? "optional" : undefined}>What do you need?</Label>
            <textarea id="pr-d" value={detail} onChange={(e) => setDetail(e.target.value)} rows={4} maxLength={1000} className="w-full rounded-lg border border-line bg-surface p-3 text-sm" /></div>
          <div className="flex justify-end gap-2"><Button type="button" variant="ghost" onClick={() => setAsk(null)}>Cancel</Button><Button type="submit" variant="primary" loading={send.isPending}>Send request</Button></div>
        </form>
      </Modal>
    </>
  );
}

/** For the administrator: who people should write to, and the requests waiting for an answer. */
export function PrivacyAdmin() {
  const qc = useQueryClient();
  const toast = useToast();
  const info = useQuery({ queryKey: ["privacy-info"], queryFn: () => get<Info>("/api/privacy/info") });
  const reqs = useQuery({ queryKey: ["privacy-all"], queryFn: () => get<{ requests: Req[]; now: number }>("/api/privacy/requests") });
  const [f, setF] = useState<Info | null>(null);
  const [ans, setAns] = useState<{ r: Req; status: "done" | "declined"; text: string } | null>(null);
  useEffect(() => { if (info.data) setF({ ...info.data }); }, [info.data]);
  const fail = (e: unknown) => toast((e as Error).message, "error");
  const save = useMutation({ mutationFn: () => put("/api/privacy/info", f), onSuccess: () => { qc.invalidateQueries({ queryKey: ["privacy-info"] }); toast("Saved", "ok"); }, onError: fail });
  const resolve = useMutation({
    mutationFn: () => post(`/api/privacy/requests/${ans!.r.id}/resolve`, { status: ans!.status, response: ans!.text }),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ["privacy-all"] }); setAns(null); toast("Answered", "ok"); }, onError: fail,
  });
  const list = reqs.data?.requests ?? [];
  const late = (r: Req) => r.status === "open" && f && (reqs.data?.now ?? 0) - r.created > f.response_days * 86400;
  return (
    <div className="space-y-6">
      <Card>
        <CardHeader title="Privacy contact" icon={<Mail size={16} />} sub="Shown to everyone in Your data. It is who people write to about their personal data, and how quickly you commit to answer." />
        {!f ? <div className="p-5 pt-0"><Skeleton className="h-24" /></div> : (
          <form className="px-5 pb-5 space-y-4" onSubmit={(e) => { e.preventDefault(); save.mutate(); }}>
            <div className="grid sm:grid-cols-2 gap-4">
              <div><Label htmlFor="pc-n">Name or role</Label><Input id="pc-n" value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} placeholder="Registrar, Data Protection Officer" maxLength={80} /></div>
              <div><Label htmlFor="pc-e">E-mail</Label><Input id="pc-e" type="email" value={f.email} onChange={(e) => setF({ ...f, email: e.target.value })} maxLength={254} /></div>
              <div><Label htmlFor="pc-p">Phone</Label><Input id="pc-p" value={f.phone} onChange={(e) => setF({ ...f, phone: e.target.value })} maxLength={30} /></div>
              <div><Label htmlFor="pc-h">Hours</Label><Input id="pc-h" value={f.hours} onChange={(e) => setF({ ...f, hours: e.target.value })} placeholder="Mon to Fri, 10:00 to 17:00" maxLength={80} /></div>
              <div><Label htmlFor="pc-d" hint="your own promise, not a legal figure">Reply within (days)</Label><Input id="pc-d" type="number" min={1} max={90} value={f.response_days} onChange={(e) => setF({ ...f, response_days: Math.max(1, Math.min(90, Number(e.target.value) || 30)) })} /></div>
            </div>
            <div className="flex justify-end"><Button type="submit" variant="primary" loading={save.isPending}>Save</Button></div>
          </form>
        )}
      </Card>
      <Card>
        <CardHeader title="Requests" icon={<Inbox size={16} />} sub="Questions, corrections, erasures and complaints from the people in Aegis. Each answer is kept on the audit trail." />
        {!reqs.data ? <div className="p-5 pt-0"><Skeleton className="h-16" /></div> : list.length === 0 ? <Empty icon={<Inbox size={20} />} title="No requests" hint="When someone files a request in Your data, it appears here." /> : (
          <ul className="divide-y divide-line border-t border-line">
            {list.map((r) => (
              <li key={r.id} className="px-5 py-3 space-y-1.5 text-sm">
                <div className="flex flex-wrap items-center gap-2"><span className="font-medium">{r.username ?? "Someone"}</span><span className="text-muted">· {NAME[r.kind] ?? cap(r.kind)}</span><Badge tone={TONE[r.status as keyof typeof TONE] ?? "neutral"}>{r.status === "open" ? "Waiting" : cap(r.status)}</Badge>{late(r) && <Badge tone="crit">Past {f?.response_days} days</Badge>}<span className="ml-auto text-xs text-muted">{dateOnly(r.created)}</span></div>
                {r.detail && <p className="text-xs text-muted">{r.detail}</p>}
                {r.response && <p className="text-xs"><span className="text-muted">Answer: </span>{r.response}</p>}
                {r.status === "open" && <div className="flex gap-2 pt-1"><Button size="sm" variant="primary" onClick={() => setAns({ r, status: "done", text: "" })}>Answer</Button><Button size="sm" onClick={() => setAns({ r, status: "declined", text: "" })}>Decline</Button></div>}
              </li>
            ))}
          </ul>
        )}
      </Card>
      <Modal open={!!ans} onClose={() => setAns(null)} title={ans?.status === "declined" ? "Decline the request" : "Answer the request"} width={480}>
        <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); resolve.mutate(); }}>
          <div><Label htmlFor="ra-t">{ans?.status === "declined" ? "Why it is declined" : "What was done"}</Label><textarea id="ra-t" value={ans?.text ?? ""} onChange={(e) => setAns({ ...ans!, text: e.target.value })} rows={4} maxLength={1000} className="w-full rounded-lg border border-line bg-surface p-3 text-sm" /></div>
          <div className="flex justify-end gap-2"><Button type="button" variant="ghost" onClick={() => setAns(null)}>Cancel</Button><Button type="submit" variant="primary" loading={resolve.isPending} disabled={(ans?.text ?? "").trim().length < 3}>Send the answer</Button></div>
        </form>
      </Modal>
    </div>
  );
}

