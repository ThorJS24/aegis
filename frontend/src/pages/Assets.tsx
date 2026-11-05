import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Plus, Trash2 } from "lucide-react";
import { PresenceBar } from "../components/Presence";
import { HistoryButton, HistoryDrawer } from "../components/RecordHistory";
import { usePresence } from "../lib/live";
import { useEffect, useState } from "react";
import { useSearchParams } from "react-router";
import { Badge, Button, Card, CardHeader, Empty, Input, Label, Modal, PageHeader, Select, Skeleton, Tabs, useToast } from "../components/ui";
import { del, patch, post } from "../lib/api";
import { useAssets, useMeta } from "../lib/queries";
import type { Asset, Me } from "../lib/types";
import Sources from "./Sources";
import Vendors from "./Vendors";

const CLASS = ["Public", "Internal", "Confidential", "Restricted"];
const empty = { name: "", kind: "server", criticality: 3, data_class: 1, owner: "", note: "" };

export default function Assets({ me }: { me: Me }) {
  const [tab, setTab] = useState<"assets" | "vendors" | "devices">("assets");
  return (
    <div className="space-y-6">
      <PageHeader title="Assets and sources" sub="What you must protect, and what feeds the SIEM. Critical assets raise the impact of related risks, so the register reflects your real exposure." />
      <Tabs value={tab} onChange={setTab} tabs={[{ id: "assets", label: "Asset inventory" }, { id: "vendors", label: "Vendors" }, { id: "devices", label: "IoT devices and collectors" }]} />
      {tab === "assets" ? <Inventory me={me} /> : tab === "vendors" ? <Vendors me={me} /> : <Sources me={me} embedded />}
    </div>
  );
}

function Inventory({ me }: { me: Me }) {
  const qc = useQueryClient();
  const toast = useToast();
  const { data, isLoading } = useAssets();
  const { data: meta } = useMeta();
  const [edit, setEdit] = useState<(typeof empty & { id?: number }) | null>(null);
  const canAct = me.role !== "viewer";
  const [params, setParams] = useSearchParams();
  useEffect(() => { if (params.get("new") && canAct) { setEdit({ ...empty }); setParams({}, { replace: true }); } }, [params, canAct, setParams]);
  const refresh = () => { for (const k of ["assets", "risks", "overview", "roadmap"]) qc.invalidateQueries({ queryKey: [k] }); };
  const save = useMutation({
    mutationFn: (a: typeof empty & { id?: number }) => (a.id ? patch(`/api/assets/${a.id}`, a) : post("/api/assets", a)),
    onSuccess: () => { refresh(); setEdit(null); toast("Asset saved", "ok"); }, onError: (e) => toast((e as Error).message, "error"),
  });
  const [hist, setHist] = useState<Asset | null>(null);
  const others = usePresence(edit?.id ? `asset:${edit.id}` : null, true);
  const restore = useMutation({ mutationFn: (id: number) => post(`/api/trash/asset/${id}/restore`), onSuccess: () => { refresh(); toast("Asset restored", "ok"); }, onError: (e) => toast((e as Error).message, "error") });
  const remove = useMutation({
    mutationFn: (a: Asset) => del(`/api/assets/${a.id}`),
    onSuccess: (_r, a) => { refresh(); toast(`${a.name} moved to the trash`, "ok", { label: "Undo", onClick: () => restore.mutate(a.id) }); },
    onError: (e) => toast((e as Error).message, "error"),
  });

  const pressure = data?.pressure ?? {};
  const raised = Object.entries(pressure).filter(([, v]) => v >= 4).map(([k]) => meta?.domains[k]?.name ?? k);

  return (
    <div className="space-y-4">
      {raised.length > 0 && (
        <div className="rounded-xl border border-high/40 bg-high/5 px-4 py-3 text-sm">Critical assets (4 or 5) raise the impact of risks in: <span className="font-medium">{raised.join(", ")}</span>.</div>
      )}
      <Card>
        <CardHeader title="Inventory" sub={`${data?.assets.length ?? 0} assets`} action={canAct && <Button variant="primary" size="sm" icon={<Plus size={14} />} onClick={() => setEdit({ ...empty })}>Add asset</Button>} />
        {isLoading ? <div className="p-5 pt-0"><Skeleton className="h-32" /></div> : !data?.assets.length ? (
          <Empty title="No assets yet" hint="Start with the systems whose loss would hurt most: the student records store, the payment gateway, the core network." />
        ) : (
          <div className="overflow-x-auto border-t border-line">
            <table className="w-full text-sm">
              <thead><tr className="text-xs text-muted text-left border-b border-line"><th className="font-medium px-5 py-3">Asset</th><th className="font-medium px-3 py-3">Type</th><th className="font-medium px-3 py-3">Criticality</th><th className="font-medium px-3 py-3">Data class</th><th className="font-medium px-3 py-3">Owner</th><th className="px-5 py-3" /></tr></thead>
              <tbody className="divide-y divide-line">
                {data.assets.map((a: Asset) => (
                  <tr key={a.id}>
                    <td className="px-5 py-3"><div className="font-medium">{a.name}</div>{a.note && <div className="text-xs text-muted">{a.note}</div>}</td>
                    <td className="px-3 py-3 text-muted">{data.kinds[a.kind]}</td>
                    <td className="px-3 py-3"><Badge tone={a.criticality >= 4 ? "crit" : a.criticality === 3 ? "med" : "neutral"}>{a.criticality} / 5</Badge></td>
                    <td className="px-3 py-3 text-muted">{CLASS[a.data_class]}</td>
                    <td className="px-3 py-3 text-muted">{a.owner || "–"}</td>
                    <td className="px-5 py-3 text-right whitespace-nowrap">
                      <HistoryButton name={a.name} onClick={() => setHist(a)} />
                      {canAct && <Button size="sm" variant="ghost" onClick={() => setEdit({ ...a })}>Edit</Button>}
                      {me.role === "admin" && <button type="button" onClick={() => remove.mutate(a)} aria-label={`Remove ${a.name}`} className="size-8 inline-grid place-items-center rounded-lg text-muted hover:text-crit hover:bg-crit/10"><Trash2 size={15} /></button>}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
      <Modal open={!!edit} onClose={() => setEdit(null)} title={edit?.id ? "Edit asset" : "Add asset"}>
        {edit && (
          <form onSubmit={(e) => { e.preventDefault(); save.mutate(edit); }} className="space-y-4">
            <PresenceBar others={others} />
            <div><Label htmlFor="an">Name</Label><Input id="an" value={edit.name} onChange={(e) => setEdit({ ...edit, name: e.target.value })} maxLength={80} required autoFocus /></div>
            <div className="grid grid-cols-2 gap-4">
              <div><Label htmlFor="ak">Type</Label><Select id="ak" value={edit.kind} onChange={(e) => setEdit({ ...edit, kind: e.target.value })}>{Object.entries(data?.kinds ?? {}).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</Select></div>
              <div><Label htmlFor="ac">Criticality</Label><Select id="ac" value={edit.criticality} onChange={(e) => setEdit({ ...edit, criticality: Number(e.target.value) })}>{[1, 2, 3, 4, 5].map((n) => <option key={n} value={n}>{n}{n === 5 ? " (business-critical)" : n === 1 ? " (low)" : ""}</option>)}</Select></div>
              <div><Label htmlFor="ad">Data class</Label><Select id="ad" value={edit.data_class} onChange={(e) => setEdit({ ...edit, data_class: Number(e.target.value) })}>{CLASS.map((c, i) => <option key={c} value={i}>{c}</option>)}</Select></div>
              <div><Label htmlFor="ao">Owner</Label><Input id="ao" value={edit.owner} onChange={(e) => setEdit({ ...edit, owner: e.target.value })} maxLength={60} /></div>
            </div>
            <div><Label htmlFor="at">Note</Label><Input id="at" value={edit.note} onChange={(e) => setEdit({ ...edit, note: e.target.value })} maxLength={300} /></div>
            <div className="flex justify-end gap-2 pt-2"><Button type="button" variant="ghost" onClick={() => setEdit(null)}>Cancel</Button><Button type="submit" variant="primary" loading={save.isPending}>Save</Button></div>
          </form>
        )}
      </Modal>
      <HistoryDrawer kind="asset" id={hist?.id ?? null} title={hist?.name ?? ""} onClose={() => setHist(null)} />
    </div>
  );
}
