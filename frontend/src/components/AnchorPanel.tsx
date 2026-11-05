import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Anchor, ShieldAlert, ShieldCheck } from "lucide-react";
import { useEffect, useState } from "react";
import { get, post, put } from "../lib/api";
import { dateTime } from "../lib/format";
import type { Me } from "../lib/types";
import { Badge, Button, Card, CardHeader, Input, Label, Skeleton, useToast } from "./ui";

interface State { config: { path: string; webhook: string; every_hours: number }; anchors: { seq: number; ts: number; audit_id: number; audit_hash: string; entries: number; sinks: string }[] }
interface Verdict { ok: boolean; problems: string[]; anchors: number; outside_records: number | null; chain_ok: boolean; entries: number; last_anchor: number | null; configured: boolean }

/** Pins the head of the audit chain somewhere the database cannot reach, and checks the trail against those pins. */
export function AnchorPanel({ me }: { me: Me }) {
  const toast = useToast();
  const qc = useQueryClient();
  const admin = me.role === "admin";
  const { data, isLoading } = useQuery({ queryKey: ["anchors"], queryFn: () => get<State>("/api/audit/anchors") });
  const check = useQuery({ queryKey: ["anchors-verify"], queryFn: () => get<Verdict>("/api/audit/anchors/verify"), refetchOnWindowFocus: false });
  const [path, setPath] = useState("");
  const [hook, setHook] = useState("");
  const [hours, setHours] = useState(24);
  useEffect(() => { if (data) { setPath(data.config.path); setHook(data.config.webhook); setHours(data.config.every_hours); } }, [data]);
  const refresh = () => { qc.invalidateQueries({ queryKey: ["anchors"] }); qc.invalidateQueries({ queryKey: ["anchors-verify"] }); };
  const save = useMutation({ mutationFn: () => put("/api/audit/anchors/config", { path, webhook: hook, every_hours: hours }), onSuccess: () => { toast("Anchor destinations saved", "ok"); refresh(); }, onError: (e) => toast((e as Error).message, "error") });
  const now = useMutation({ mutationFn: () => post("/api/audit/anchors"), onSuccess: () => { toast("Anchor recorded", "ok"); refresh(); }, onError: (e) => toast((e as Error).message, "error") });
  const v = check.data;

  return (
    <Card>
      <CardHeader title="Outside anchors" icon={<Anchor size={16} />} sub="The hash chain proves the log to itself. Anchors record its latest entry somewhere the database cannot reach, so a rewritten history no longer matches."
        action={admin ? <Button size="sm" variant="primary" loading={now.isPending} onClick={() => now.mutate()}>Anchor now</Button> : undefined} />
      <div className="px-5 pb-5 space-y-4 min-h-[320px]">
        {isLoading || !data ? <Skeleton className="h-24" /> : (
          <>
            <div className={`flex items-start gap-3 rounded-xl border px-4 py-3 text-sm ${v && !v.ok ? "border-crit/40 bg-crit/5" : "border-line"}`} role="status">
              {v && !v.ok ? <ShieldAlert size={18} className="text-crit shrink-0 mt-0.5" /> : <ShieldCheck size={18} className={v?.configured ? "text-low shrink-0 mt-0.5" : "text-muted shrink-0 mt-0.5"} />}
              <div className="min-w-0">
                {!v ? "Checking the trail against its anchors…" : v.ok ? (v.anchors ? `The trail matches all ${v.anchors} anchors${v.outside_records !== null ? `, including ${v.outside_records} in the anchor file` : ""}.` : "No anchor has been recorded yet.") : <ul className="space-y-1">{v.problems.map((p) => <li key={p} className="text-crit break-words">{p}</li>)}</ul>}
                {v && !v.configured && <p className="text-muted mt-1">No outside destination is set. Anchors are then kept only in the database, which protects nothing against someone who can edit it. Add a file on another disk or a webhook below.</p>}
              </div>
            </div>
            {admin && (
              <form className="grid md:grid-cols-[1fr_1fr_8rem_auto] gap-3 items-end" onSubmit={(e) => { e.preventDefault(); save.mutate(); }}>
                <div><Label htmlFor="an-path" hint="a different disk or write-once share">Anchor file</Label><Input id="an-path" value={path} onChange={(e) => setPath(e.target.value)} placeholder="/mnt/worm/aegis-anchors.jsonl" maxLength={400} /></div>
                <div><Label htmlFor="an-hook">Webhook</Label><Input id="an-hook" value={hook} onChange={(e) => setHook(e.target.value)} placeholder="https://logs.example/anchors" maxLength={400} /></div>
                <div><Label htmlFor="an-hrs">Every (hours)</Label><Input id="an-hrs" type="number" min={1} max={168} value={hours} onChange={(e) => setHours(Number(e.target.value))} /></div>
                <Button type="submit" loading={save.isPending}>Save</Button>
              </form>
            )}
            {data.anchors.length > 0 && (
              <div className="overflow-x-auto"><table className="w-full text-xs"><thead className="text-muted text-left"><tr><th className="py-1 pr-3 font-medium">#</th><th className="pr-3 font-medium">Recorded</th><th className="pr-3 font-medium">Entry</th><th className="pr-3 font-medium">Hash</th><th className="font-medium">Where</th></tr></thead>
                <tbody className="divide-y divide-line">{data.anchors.slice(0, 6).map((a) => <tr key={a.seq}><td className="py-1.5 pr-3 num">{a.seq}</td><td className="pr-3 whitespace-nowrap">{dateTime(a.ts)}</td><td className="pr-3 num">{a.audit_id}</td><td className="pr-3 font-mono">{a.audit_hash.slice(0, 12)}</td><td className="text-muted break-all">{a.sinks || <Badge tone="med">database only</Badge>}</td></tr>)}</tbody></table></div>
            )}
            <p className="text-xs text-muted leading-relaxed">Limit: someone who controls the server, the anchor destination and the signing key together can still forge history. Anchoring raises the bar from editing one database to compromising two separate systems.</p>
          </>
        )}
      </div>
    </Card>
  );
}
