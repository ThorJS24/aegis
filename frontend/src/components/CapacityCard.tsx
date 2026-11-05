import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Gauge } from "lucide-react";
import { get, post } from "../lib/api";
import { dateTime } from "../lib/format";
import { Button, Card, CardHeader, Skeleton, useToast } from "./ui";

interface Report {
  measured_at: number; backend: string; events_per_day: number; events_last_24h: number; events_last_7d: number; database_bytes: number; upload_bytes: number;
  tables: { name: string; rows: number; bytes_per_row: number; retention_days: number | null; purged: boolean }[];
  projection: { events_at_full_retention_bytes: number; audit_bytes_per_year_at_current_rate: number; note: string };
  disk: { free_bytes: number; total_bytes: number; days_until_full_if_nothing_purged: number | null };
  benchmark: { at: number; events: number; seconds: number; events_per_second: number; bytes_per_event_on_disk: number; what: string } | null;
}
export const bytes = (n: number) => (n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(1)} KB` : n < 1073741824 ? `${(n / 1048576).toFixed(1)} MB` : `${(n / 1073741824).toFixed(2)} GB`);

/** How much this install stores, how fast it fills, and what the disk can take, all measured on this install. */
export function CapacityCard({ admin }: { admin: boolean }) {
  const toast = useToast();
  const qc = useQueryClient();
  const { data, isLoading } = useQuery({ queryKey: ["capacity"], queryFn: () => get<Report>("/api/capacity") });
  const bench = useMutation({ mutationFn: () => post("/api/capacity/benchmark"), onSuccess: () => { toast("Benchmark finished", "ok"); qc.invalidateQueries({ queryKey: ["capacity"] }); }, onError: (e) => toast((e as Error).message, "error") });
  const b = data?.benchmark;
  return (
    <Card>
      <CardHeader title="Capacity" icon={<Gauge size={16} />} sub="Measured on this install, not assumed." action={admin ? <Button size="sm" loading={bench.isPending} onClick={() => bench.mutate()}>Measure write speed</Button> : undefined} />
      <div className="px-5 pb-5 space-y-5">
        {isLoading || !data ? <Skeleton className="h-40" /> : (
          <>
            <div className="overflow-x-auto"><table className="w-full text-sm">
              <thead className="text-xs text-muted text-left"><tr><th className="py-1 pr-3 font-medium">Table</th><th className="pr-3 font-medium text-right">Rows</th><th className="pr-3 font-medium text-right">Bytes per row</th><th className="font-medium">Kept for</th></tr></thead>
              <tbody className="divide-y divide-line">{data.tables.map((t) => <tr key={t.name}><td className="py-2 pr-3">{t.name}</td><td className="pr-3 text-right num">{t.rows.toLocaleString()}</td><td className="pr-3 text-right num">{t.bytes_per_row.toLocaleString()}</td><td className="text-muted">{t.purged ? `${t.retention_days} days` : "forever (purging would break the hash chain)"}</td></tr>)}</tbody>
            </table></div>
            <dl className="grid sm:grid-cols-2 lg:grid-cols-4 gap-3 text-sm">
              {[["Events a day", data.events_per_day.toLocaleString(), `${data.events_last_24h.toLocaleString()} in the last 24 h`], ["Database", bytes(data.database_bytes), data.backend], ["Uploaded files", bytes(data.upload_bytes), "encrypted evidence"], ["Disk free", bytes(data.disk.free_bytes), `of ${bytes(data.disk.total_bytes)}`]].map(([k, v, s]) => (
                <div key={k} className="rounded-xl border border-line p-3"><dt className="text-xs text-muted">{k}</dt><dd className="text-lg font-semibold num mt-0.5">{v}</dd><div className="text-xs text-muted">{s}</div></div>
              ))}
            </dl>
            <div className="text-sm space-y-1">
              <p>At the current rate, events at the full retention window take about <b className="num">{bytes(data.projection.events_at_full_retention_bytes)}</b>. The audit trail adds about <b className="num">{bytes(data.projection.audit_bytes_per_year_at_current_rate)}</b> a year.</p>
              <p className="text-xs text-muted">{data.projection.note}</p>
            </div>
            <div className="rounded-xl border border-line p-3 text-sm">
              {b ? <><div className="font-medium num">{b.events_per_second.toLocaleString()} events per second <span className="text-muted font-normal">· {b.bytes_per_event_on_disk} bytes per event on disk · measured {dateTime(b.at)}</span></div><p className="text-xs text-muted mt-1">{b.what}</p></> : <p className="text-muted">Press <b>Measure write speed</b> to time raw writes on this machine. It takes about a second and uses a temporary database.</p>}
            </div>
          </>
        )}
      </div>
    </Card>
  );
}
