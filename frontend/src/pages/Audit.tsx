import { useInfiniteQuery, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Download, ShieldCheck, ShieldX } from "lucide-react";
import { useMemo, useState } from "react";
import type { ColumnDef } from "@tanstack/react-table";
import { AnchorPanel } from "../components/AnchorPanel";
import { DataTable } from "../components/DataTable";
import { Badge, Button, Card, CardHeader, PageHeader, Select, Skeleton, useToast, type Tone } from "../components/ui";
import { get, post } from "../lib/api";
import { dateTime, isoToEpoch, utc } from "../lib/format";
import type { AuditRow, Me } from "../lib/types";

interface Chain { ok: boolean; count: number; broken_id: number | null; head: string | null; last_full_at: number | null; last_full_ok: boolean | null }
const PAGE = 100;
const SEV: Record<string, Tone> = { info: "neutral", low: "accent", medium: "med", high: "high", critical: "crit" };

export default function Audit({ me }: { me: Me }) {
  const qc = useQueryClient();
  const toast = useToast();
  const [severity, setSeverity] = useState("");
  const [category, setCategory] = useState("");
  const log = useInfiniteQuery({
    queryKey: ["audit", severity, category], initialPageParam: 0,
    queryFn: ({ pageParam }) => get<{ rows: AuditRow[]; total: number; offset: number; categories: string[]; severities: string[] }>(`/api/audit?severity=${severity}&category=${encodeURIComponent(category)}&limit=${PAGE}&offset=${pageParam}`),
    getNextPageParam: (l) => (l.offset + l.rows.length < l.total ? l.offset + l.rows.length : undefined),
  });
  const isLoading = log.isLoading;
  const data = log.data ? { rows: log.data.pages.flatMap((p) => p.rows), total: log.data.pages[0].total, categories: log.data.pages[0].categories, severities: log.data.pages[0].severities } : undefined;
  const cols = useMemo<ColumnDef<AuditRow>[]>(() => [
    { id: "time", accessorFn: (r) => isoToEpoch(r.ts), header: "Time", cell: (c) => <span className="text-muted num whitespace-nowrap" title={utc(c.getValue<number>())}>{dateTime(c.getValue<number>())}</span> },
    { accessorKey: "severity", header: "Severity", cell: (c) => <Badge tone={SEV[c.getValue<string>()]} className="capitalize">{c.getValue<string>()}</Badge> },
    { accessorKey: "event", header: "Event", cell: (c) => <span className="font-mono text-xs">{c.getValue<string>()}</span> },
    { id: "actor", accessorFn: (r) => r.actor_name || r.actor, header: "Actor", cell: (c) => <span className="text-muted">{c.getValue<string>()}<span className="block text-xs">{c.row.original.ip}</span></span> },
    { accessorKey: "detail", header: "Detail", cell: (c) => <span className="block max-w-md truncate" title={c.getValue<string>()}>{c.getValue<string>()}</span> },
    { accessorKey: "hash", header: "Hash", cell: (c) => <span className="font-mono text-xs text-muted">{c.getValue<string>().slice(0, 10)}</span> },
  ], []);
  const { data: chain } = useQuery({ queryKey: ["audit-verify"], queryFn: () => get<Chain>("/api/audit/verify") });
  const full = useMutation({ mutationFn: () => get<Chain>("/api/audit/verify?full=true"), onSuccess: (d) => { qc.setQueryData(["audit-verify"], d); toast(d.ok ? "Full verification passed" : `Tampering detected at entry ${d.broken_id}`, d.ok ? "ok" : "error"); } });
  const { data: blocked } = useQuery({ queryKey: ["blocked"], queryFn: () => get<{ ip: string; until: number; reason: string }[]>("/api/blocked"), refetchInterval: 15_000 });
  const unblock = useMutation({
    mutationFn: (ip: string) => post("/api/blocked/unblock", { ip }),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ["blocked"] }); toast("Address unblocked", "ok"); },
    onError: (e) => toast((e as Error).message, "error"),
  });

  return (
    <div className="space-y-6">
      <PageHeader title="Audit and forensics" sub="Every sign-in, permission change, simulated or real attack and incident action is recorded in a hash-chained log. Changing or deleting any past entry breaks every later hash."
        actions={<a href="/api/audit/export"><Button variant="outline" icon={<Download size={14} />}>Export signed evidence</Button></a>} />
      <div className="grid lg:grid-cols-3 gap-4">
        <Card className="p-5 lg:col-span-2 flex flex-wrap items-center gap-5">
          <div className={chain?.ok === false ? "text-crit" : "text-low"}>{chain?.ok === false ? <ShieldX size={34} /> : <ShieldCheck size={34} />}</div>
          <div className="flex-1 min-w-52">
            <div className="font-semibold">{!chain ? "Verifying…" : chain.ok ? "Audit trail intact" : `Tampering detected at entry ${chain.broken_id}`}</div>
            <div className="text-sm text-muted mt-0.5 num">{chain ? `${chain.count} entries` : ""}{chain?.head ? ` · head ${chain.head.slice(0, 16)}…` : ""}</div>
            <div className="text-xs text-muted mt-1">{chain?.last_full_at ? `Last full verification ${dateTime(chain.last_full_at)}${chain.last_full_ok === false ? " FAILED" : ""}` : "No full verification yet"}. New entries are checked as they arrive; the full check re-reads every entry and runs automatically every 30 minutes.</div>
          </div>
          <Button variant="outline" loading={full.isPending} onClick={() => full.mutate()}>Run full verification</Button>
        </Card>
        <Card className="p-5">
          <div className="text-xs text-muted">Evidence package</div>
          <p className="text-sm mt-1.5">The export is signed with Ed25519, so anyone holding the public key can prove it is unchanged.</p>
        </Card>
      </div>

      <AnchorPanel me={me} />

      <Card>
        <CardHeader title="Log" action={
          <div className="flex flex-wrap gap-2">
            <Select value={category} onChange={(e) => setCategory(e.target.value)} className="h-8 w-auto text-xs" aria-label="Category"><option value="">All categories</option>{data?.categories.map((c) => <option key={c}>{c}</option>)}</Select>
            <Select value={severity} onChange={(e) => setSeverity(e.target.value)} className="h-8 w-auto text-xs" aria-label="Severity"><option value="">All severities</option>{data?.severities.map((s) => <option key={s} value={s}>{s}</option>)}</Select>
          </div>} />
        {isLoading ? <div className="p-5 pt-0 space-y-2">{[0, 1, 2, 3].map((i) => <Skeleton key={i} className="h-9" />)}</div> : (
          <div className="border-t border-line"><DataTable columns={cols} data={data?.rows ?? []} pageSize={20} searchPlaceholder="Search the log" exportName="audit-log" empty={{ title: "No entries yet" }} />
            <div className="flex flex-wrap items-center justify-between gap-3 px-5 py-3 border-t border-line text-xs text-muted">
              <span className="num" role="status">Loaded {data?.rows.length ?? 0} of {data?.total ?? 0} entries, newest first. Search and export cover the loaded entries.</span>
              {log.hasNextPage && <Button size="sm" loading={log.isFetchingNextPage} onClick={() => log.fetchNextPage()}>Load {PAGE} older</Button>}
            </div></div>
        )}
      </Card>

      <Card>
        <CardHeader title="Blocked addresses" sub="Repeated attack signatures trigger an automatic temporary block" />
        {!blocked?.length ? <p className="px-5 pb-5 text-sm text-muted">No addresses are blocked right now.</p> : (
          <ul className="divide-y divide-line border-t border-line">
            {blocked.map((b) => (
              <li key={b.ip} className="px-5 py-3 flex items-center gap-4 text-sm"><span className="font-mono">{b.ip}</span><span className="text-muted flex-1">{b.reason}</span><span className="text-xs text-muted num">until {dateTime(b.until)}</span>
                {me.role === "admin" && <Button size="sm" onClick={() => unblock.mutate(b.ip)}>Unblock</Button>}</li>
            ))}
          </ul>
        )}
      </Card>
    </div>
  );
}
