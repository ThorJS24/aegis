import { ask } from "./AskConfirm";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Fingerprint, Plus, Trash2 } from "lucide-react";
import { useState } from "react";
import { Badge, Button, Input, useToast } from "./ui";
import { del, get, post } from "../lib/api";
import { ago } from "../lib/format";
import { type CreateOptions, createPasskey, passkeyMessage, passkeysSupported } from "../lib/webauthn";

interface Key { id: number; name: string; created: number; last_used: number | null; backed_up: number }

/** Register and remove passkeys. A passkey with a fingerprint, face or PIN counts as the second factor for administrators and analysts. */
export function Passkeys({ onChange }: { onChange?: () => void }) {
  const qc = useQueryClient();
  const toast = useToast();
  const [name, setName] = useState("");
  const { data } = useQuery({ queryKey: ["passkeys"], queryFn: () => get<Key[]>("/api/auth/passkeys") });
  const refresh = () => { qc.invalidateQueries({ queryKey: ["passkeys"] }); qc.invalidateQueries({ queryKey: ["me"] }); onChange?.(); };
  const add = useMutation({
    mutationFn: async () => {
      const o = await post<{ token: string; options: CreateOptions }>("/api/auth/passkeys/register/options");
      const credential = await createPasskey(o.options);
      return post("/api/auth/passkeys/register/verify", { token: o.token, credential, name: name.trim() || "Passkey" });
    },
    onSuccess: () => { setName(""); refresh(); toast("Passkey added", "ok"); }, onError: (e) => toast(passkeyMessage(e), "error"),
  });
  const remove = useMutation({ mutationFn: (id: number) => del(`/api/auth/passkeys/${id}`), onSuccess: refresh, onError: (e) => toast((e as Error).message, "error") });
  const ok = passkeysSupported();
  return (
    <div>
      <div className="flex items-center gap-3"><span className="size-10 rounded-full bg-brand/10 text-brand grid place-items-center"><Fingerprint size={18} /></span>
        <div><div className="font-semibold">Passkeys</div><p className="text-sm text-muted mt-0.5">Sign in with your fingerprint, face or device PIN. Nothing to type, and nothing a fake site can steal.</p></div></div>
      {data && data.length > 0 && (
        <ul className="mt-4 divide-y divide-line rounded-xl border border-line">
          {data.map((k) => (
            <li key={k.id} className="px-4 py-3 flex items-center gap-3">
              <div className="flex-1 min-w-0"><div className="text-sm font-medium truncate">{k.name}</div><div className="text-xs text-muted">Added {ago(k.created)}{k.last_used ? ` · used ${ago(k.last_used)}` : " · not used yet"}</div></div>
              {k.backed_up ? <Badge tone="low">Synced</Badge> : <Badge>This device</Badge>}
              <button type="button" aria-label={`Remove passkey ${k.name}`} onClick={async () => { if (await ask(`Remove the passkey "${k.name}"?`, { action: "Remove" })) remove.mutate(k.id); }} className="size-8 grid place-items-center rounded-lg text-muted hover:text-crit hover:bg-crit/10"><Trash2 size={15} /></button>
            </li>
          ))}
        </ul>
      )}
      {ok ? (
        <form className="mt-4 flex gap-2" onSubmit={(e) => { e.preventDefault(); add.mutate(); }}>
          <Input value={name} onChange={(e) => setName(e.target.value)} placeholder="Name it, e.g. Work laptop" aria-label="Passkey name" maxLength={40} className="flex-1" />
          <Button type="submit" icon={<Plus size={14} />} loading={add.isPending}>Add a passkey</Button>
        </form>
      ) : <p className="mt-4 text-sm text-muted">This browser does not support passkeys.</p>}
      <p className="text-xs text-muted mt-2">Passkeys need Aegis to be opened at <span className="font-mono">http://localhost:8000</span> or an approved https address; they do not work on a plain IP address.</p>
    </div>
  );
}
