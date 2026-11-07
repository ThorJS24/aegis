import { useMutation, useQueryClient } from "@tanstack/react-query";
import { RotateCcw, Trash2 } from "lucide-react";
import { useState } from "react";
import { del, post } from "../lib/api";
import { dateTime } from "../lib/format";
import { useTrash } from "../lib/queries";
import type { Me, TrashItem } from "../lib/types";
import { Badge, Button, Card, CardHeader, Empty, Skeleton, useToast } from "./ui";
import { HistoryButton, HistoryDrawer } from "./RecordHistory";

const KIND: Record<TrashItem["kind"], string> = { task: "Task", vendor: "Vendor", asset: "Asset", incident: "Incident", evidence: "Evidence", user: "Account" };
const REFRESH: Record<TrashItem["kind"], string[]> = { task: ["tasks", "inbox"], vendor: ["vendors", "inbox"], asset: ["assets", "risks", "overview", "roadmap"], incident: ["incidents", "incident", "siem-stats", "overview"], evidence: ["evidence", "controls"], user: ["users"] };

/** Records that were deleted. They can be restored for 30 days; an administrator can remove them for good. */
export function Trash({ me }: { me: Me }) {
  const qc = useQueryClient();
  const toast = useToast();
  const { data, isLoading } = useTrash();
  const [hist, setHist] = useState<TrashItem | null>(null);
  const done = (it: TrashItem) => { for (const k of ["trash", ...REFRESH[it.kind], "summary"]) qc.invalidateQueries({ queryKey: [k] }); };
  const restore = useMutation({ mutationFn: (it: TrashItem) => post(`/api/trash/${it.kind}/${it.id}/restore`), onSuccess: (_r, it) => { done(it); toast(`${KIND[it.kind]} restored`, "ok"); }, onError: (e) => toast((e as Error).message, "error") });
  const purge = useMutation({ mutationFn: (it: TrashItem) => del(`/api/trash/${it.kind}/${it.id}`), onSuccess: (_r, it) => { done(it); toast("Deleted for good", "ok"); }, onError: (e) => toast((e as Error).message, "error") });
  const days = (t: number) => Math.max(0, Math.ceil((t - Date.now() / 1000) / 86400));
  return (
    <Card>
      <CardHeader title="Recently deleted" sub={`Deleted tasks, vendors, assets, evidence, incidents and accounts stay here for ${data?.keep_days ?? 30} days, then are removed for good. Their history is kept while they wait and goes with them when they are removed for good.`} />
      {isLoading ? <div className="p-5 pt-0"><Skeleton className="h-24" /></div> : !data?.items.length ? <Empty title="No deleted items yet" hint="When someone deletes a task, vendor or asset it waits here first." /> : (
        <ul className="divide-y divide-line border-t border-line">
          {data.items.map((it) => (
            <li key={`${it.kind}-${it.id}`} className="px-5 py-3 flex flex-wrap items-center gap-3">
              <Badge>{KIND[it.kind]}</Badge>
              <span className="text-sm font-medium flex-1 min-w-40 break-words">{it.label}</span>
              <span className="text-xs text-muted num">Deleted {dateTime(it.deleted)} · {days(it.expires)} days left</span>
              <HistoryButton name={it.label} onClick={() => setHist(it)} />
              {(me.role === "admin" || !["incident", "user"].includes(it.kind)) && <Button size="sm" icon={<RotateCcw size={13} />} onClick={() => restore.mutate(it)} loading={restore.isPending && restore.variables === it}>Restore</Button>}
              {me.role === "admin" && <Button size="sm" variant="ghost" icon={<Trash2 size={13} />} onClick={() => confirm(`Delete “${it.label}” for good? This cannot be undone.`) && purge.mutate(it)} aria-label={`Delete ${it.label} for good`}>Delete for good</Button>}
            </li>
          ))}
        </ul>
      )}
      <HistoryDrawer kind={hist?.kind ?? "task"} id={hist?.id ?? null} title={hist?.label ?? ""} onClose={() => setHist(null)} />
    </Card>
  );
}
