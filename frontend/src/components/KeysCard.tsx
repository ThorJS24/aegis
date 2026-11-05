import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { KeyRound, RefreshCw, Trash2 } from "lucide-react";
import { useState } from "react";
import { get, post } from "../lib/api";
import { dateTime } from "../lib/format";
import type { Me } from "../lib/types";
import { Badge, Button, Card, CardHeader, Input, Label, Modal, Skeleton, useToast } from "./ui";

interface Retired { id: string; values: number; removable: boolean }
interface KeyRow {
  id: "master" | "signing" | "pepper"; name: string; algorithm: string; protects: string; source: "file" | "environment"; fingerprint: string;
  created: number | null; age_days: number | null; due_in_days: number | null; rotatable: boolean; reason: string;
  under_current?: number; not_under_current?: number; legacy?: number; retired: (Retired | { id: string; retired: number })[];
}
interface Inventory { policy_days: number; keys: KeyRow[]; history: { ts: number; key: string; action: string; by: string; detail: string }[] }
type Action = { kind: "rotate" | "reseal" | "remove"; key: string; kid?: string } | null;

const URLS = { rotate: (k: string) => `/api/admin/keys/${k}/rotate`, reseal: () => "/api/admin/keys/reseal", remove: () => "/api/admin/keys/master/remove-retired" };
const WORDS = { rotate: "Rotate", reseal: "Re-seal", remove: "Delete retired key" } as const;

function Due({ k }: { k: KeyRow }) {
  if (k.due_in_days === null) return <Badge tone="neutral">{k.id === "pepper" ? "not rotated" : "age unknown"}</Badge>;
  if (k.due_in_days < 0) return <Badge tone="high">{-k.due_in_days} days overdue</Badge>;
  return <Badge tone={k.due_in_days < 30 ? "med" : "low"}>rotate in {k.due_in_days} days</Badge>;
}

/** Encryption keys: what exists, how old, rotation, and re-sealing. Every change asks for the administrator's password again. */
export function KeysCard({ me }: { me: Me }) {
  const toast = useToast();
  const qc = useQueryClient();
  const { data, isLoading } = useQuery({ queryKey: ["keys"], queryFn: () => get<Inventory>("/api/admin/keys") });
  const [act, setAct] = useState<Action>(null);
  const [pw, setPw] = useState("");
  const run = useMutation({
    mutationFn: () => post<Record<string, unknown>>(URLS[act!.kind](act!.key), { password: pw, key_id: act!.kid }),
    onSuccess: (r) => {
      const left = Number(r.remaining ?? 0);
      toast(act!.kind === "remove" ? "Retired key deleted" : left ? `Done, but ${left} item(s) are still under an older key` : "Done: everything is under the current key", left ? "info" : "ok");
      setAct(null); setPw(""); qc.invalidateQueries({ queryKey: ["keys"] });
    },
    onError: (e) => toast((e as Error).message, "error"),
  });
  const k = (id: string) => data?.keys.find((x) => x.id === id);
  const target = act ? k(act.key) : undefined;

  return (
    <Card>
      <CardHeader title="Encryption keys" icon={<KeyRound size={16} />} sub={`Rotation policy: every ${data?.policy_days ?? 365} days. Old data stays readable through a rotation.`} />
      <div className="px-5 pb-5 space-y-4">
        {isLoading || !data ? <Skeleton className="h-40" /> : data.keys.map((x) => (
          <div key={x.id} className="rounded-xl border border-line p-4 space-y-2">
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-medium">{x.name}</span><span className="text-xs text-muted">{x.algorithm}</span>
              <Badge tone="neutral">{x.source === "environment" ? "from environment" : "stored in a file"}</Badge><Due k={x} />
              <span className="ml-auto flex flex-wrap gap-2">
                {x.id === "master" && <Button size="sm" icon={<RefreshCw size={14} />} onClick={() => setAct({ kind: "reseal", key: "master" })}>Re-seal</Button>}
                {x.rotatable && <Button size="sm" variant="primary" icon={<RefreshCw size={14} />} onClick={() => setAct({ kind: "rotate", key: x.id })}>Rotate</Button>}
              </span>
            </div>
            <p className="text-sm text-muted">{x.protects}</p>
            <p className="text-xs text-muted font-mono break-all">id {x.fingerprint}{x.created ? ` · created ${dateTime(x.created)}` : ""}{x.age_days !== null ? ` · ${x.age_days} days old` : ""}</p>
            {x.id === "master" && <p className="text-xs">{x.under_current} value(s) under the current key{x.not_under_current ? <span className="text-high font-medium"> · {x.not_under_current} still under an older key</span> : null}{x.legacy ? ` · ${x.legacy} from before key ids` : ""}</p>}
            {x.reason && <p className="text-xs text-muted border-l-2 border-line pl-3">{x.reason}</p>}
            {x.id === "master" && (x.retired as Retired[]).length > 0 && (
              <ul className="text-xs space-y-1">
                {(x.retired as Retired[]).map((r) => (
                  <li key={r.id} className="flex items-center gap-2 font-mono">
                    <span>retired {r.id}</span><span className="text-muted font-sans">{r.values ? `${r.values} still use it` : "unused"}</span>
                    <Button size="sm" variant="ghost" className="ml-auto" disabled={!r.removable} icon={<Trash2 size={12} />} onClick={() => setAct({ kind: "remove", key: "master", kid: r.id })}>Delete</Button>
                  </li>
                ))}
              </ul>
            )}
            {x.id === "signing" && x.retired.length > 0 && <p className="text-xs text-muted">{x.retired.length} retired signing key(s) are kept as public keys so older signatures still verify.</p>}
          </div>
        ))}
        {data && data.history.length > 0 && (
          <details className="text-sm"><summary className="cursor-pointer text-muted">Key history ({data.history.length})</summary>
            <ul className="mt-2 space-y-1 text-xs">{data.history.map((h) => <li key={`${h.ts}${h.action}`}><span className="text-muted">{dateTime(h.ts)}</span> {h.key} {h.action} by {h.by}. {h.detail}</li>)}</ul>
          </details>
        )}
      </div>
      <Modal open={!!act} onClose={() => { setAct(null); setPw(""); }} title={act ? `${WORDS[act.kind]}${target ? `: ${target.name}` : ""}` : ""}>
        <form onSubmit={(e) => { e.preventDefault(); run.mutate(); }} className="space-y-4">
          <p className="text-sm text-muted">
            {act?.kind === "rotate" && (act.key === "master" ? "A new master key is created and everything sealed is re-encrypted under it. The old key is kept on disk, and in backups, until you delete it." : "A new signing key is created. The old public key is kept, so signatures already made still verify.")}
            {act?.kind === "reseal" && "Re-encrypts every sealed value and uploaded file that is still under an older key. Safe to run again."}
            {act?.kind === "remove" && "Deletes the retired key from disk. Backups made before the rotation can only be restored if they carry this key."}
          </p>
          {!me.sso && <div><Label htmlFor="kc-pw">Your account password</Label><Input id="kc-pw" type="password" autoComplete="current-password" value={pw} onChange={(e) => setPw(e.target.value)} maxLength={200} autoFocus /></div>}
          <div className="flex justify-end gap-2"><Button type="button" onClick={() => setAct(null)}>Cancel</Button><Button type="submit" variant="primary" loading={run.isPending} disabled={!me.sso && !pw}>{act ? WORDS[act.kind] : ""}</Button></div>
        </form>
      </Modal>
    </Card>
  );
}
