import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { Badge, Button, Card, CardHeader, Input, Label, Skeleton, Stat, useToast } from "./ui";
import { get, put } from "../lib/api";

interface Health {
  database: { backend: string; size_bytes: number; events: number; alerts: number; audit_entries: number };
  queue: { pending_local: number; pending_shared: number; dropped: number; events_last_minute: number };
  workers: { id: string; leader: boolean; redis: string; shared_state: boolean };
  storage: { data_dir_free_gb: number; disk_used_pct: number; uploads_bytes: number };
  integrity: { audit_chain_ok: boolean; last_full_check: number | null };
  process: { uptime_s: number; python: string; simulator: { running: boolean; paused: boolean } };
  reports: { schedules: number; failed_recently: number };
}
const mb = (b: number) => (b > 1e9 ? `${(b / 1e9).toFixed(1)} GB` : `${(b / 1e6).toFixed(1)} MB`);
const dur = (s: number) => (s > 86400 ? `${Math.floor(s / 86400)} d ${Math.floor((s % 86400) / 3600)} h` : s > 3600 ? `${Math.floor(s / 3600)} h ${Math.floor((s % 3600) / 60)} m` : `${Math.floor(s / 60)} m`);

/** Administrator view of how the application itself is doing, plus the data-retention policy. */
export function SystemHealth() {
  const { data } = useQuery({ queryKey: ["health"], queryFn: () => get<Health>("/api/admin/health"), refetchInterval: 10_000 });
  if (!data) return <Skeleton className="h-96" />;
  const d = data;
  const ok = (v: boolean) => <Badge tone={v ? "low" : "crit"}>{v ? "OK" : "Problem"}</Badge>;
  return (
    <div className="space-y-4">
      <Card>
        <CardHeader title="System health" sub="Refreshes every 10 seconds." />
        <div className="px-5 pb-5 grid sm:grid-cols-2 lg:grid-cols-4 gap-6">
          <Stat label="Database" value={d.database.backend} sub={`${mb(d.database.size_bytes)} · ${d.database.events.toLocaleString()} events`} />
          <Stat label="Events per minute" value={d.queue.events_last_minute} sub={`queue ${d.queue.pending_local + d.queue.pending_shared} · dropped ${d.queue.dropped}`} tone={d.queue.dropped ? "high" : undefined} />
          <Stat label="Disk used" value={`${d.storage.disk_used_pct}%`} sub={`${d.storage.data_dir_free_gb} GB free · uploads ${mb(d.storage.uploads_bytes)}`} tone={d.storage.disk_used_pct > 90 ? "crit" : undefined} />
          <Stat label="Uptime" value={dur(d.process.uptime_s)} sub={`Python ${d.process.python}`} />
        </div>
        <ul className="border-t border-line divide-y divide-line text-sm">
          <li className="px-5 py-3 flex items-center gap-3"><span className="flex-1">Audit trail hash chain</span>{ok(d.integrity.audit_chain_ok)}<span className="text-xs text-muted num">{d.database.audit_entries} entries</span></li>
          <li className="px-5 py-3 flex items-center gap-3"><span className="flex-1">This worker {d.workers.leader ? "runs detection (leader)" : "serves requests (follower)"}</span><span className="text-xs text-muted num">{d.workers.id}</span></li>
          <li className="px-5 py-3 flex items-center gap-3"><span className="flex-1">Shared state (Redis)</span>{d.workers.shared_state ? ok(d.workers.redis === "up") : <Badge>Not used</Badge>}</li>
          <li className="px-5 py-3 flex items-center gap-3"><span className="flex-1">Scheduled reports</span><span className="text-xs text-muted">{d.reports.schedules} active</span>{d.reports.failed_recently > 0 ? <Badge tone="high">{d.reports.failed_recently} failed this week</Badge> : ok(true)}</li>
          <li className="px-5 py-3 flex items-center gap-3"><span className="flex-1">Attack simulator</span><Badge>{d.process.simulator.running ? (d.process.simulator.paused ? "Paused" : "Running") : "Off"}</Badge></li>
        </ul>
      </Card>
      <Retention />
    </div>
  );
}

function Retention() {
  const qc = useQueryClient();
  const toast = useToast();
  const { data } = useQuery({ queryKey: ["retention"], queryFn: () => get<{ events_days: number; alerts_days: number; logs_days: number; note: string }>("/api/admin/retention") });
  const [f, setF] = useState({ events_days: 30, alerts_days: 180, logs_days: 90 });
  useEffect(() => { if (data) setF({ events_days: data.events_days, alerts_days: data.alerts_days, logs_days: data.logs_days }); }, [data]);
  const save = useMutation({ mutationFn: () => put("/api/admin/retention", f), onSuccess: () => { qc.invalidateQueries({ queryKey: ["retention"] }); toast("Retention saved. Old data is removed during the next hourly clean-up.", "ok"); }, onError: (e) => toast((e as Error).message, "error") });
  const num = (k: keyof typeof f) => (e: React.ChangeEvent<HTMLInputElement>) => setF({ ...f, [k]: Number(e.target.value) });
  return (
    <Card>
      <CardHeader title="Data retention" sub="Keep only what you need. Shorter retention means less personal data to protect (DPDP storage limitation)." />
      <form className="px-5 pb-5 space-y-4" onSubmit={(e) => { e.preventDefault(); save.mutate(); }}>
        <div className="grid sm:grid-cols-3 gap-4">
          <div><Label htmlFor="r1" hint="days">Security events</Label><Input id="r1" type="number" min={1} max={3650} value={f.events_days} onChange={num("events_days")} /></div>
          <div><Label htmlFor="r2" hint="days">Alerts</Label><Input id="r2" type="number" min={7} max={3650} value={f.alerts_days} onChange={num("alerts_days")} /></div>
          <div><Label htmlFor="r3" hint="days">Delivery and automation logs</Label><Input id="r3" type="number" min={7} max={3650} value={f.logs_days} onChange={num("logs_days")} /></div>
        </div>
        <p className="text-xs text-muted">{data?.note} CERT-In asks for ICT logs to be kept for 180 days, so keep events at 180 days if you are subject to the Directions.</p>
        <Button type="submit" variant="primary" loading={save.isPending}>Save retention</Button>
      </form>
    </Card>
  );
}
