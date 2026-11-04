import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { CheckCircle2, Copy } from "lucide-react";
import { useEffect, useState } from "react";
import { Button, Card, CardHeader, Input, Label, Select, Skeleton, Toggle, useToast } from "./ui";
import { get, post, put } from "../lib/api";

interface Cfg {
  enabled: boolean; label: string; issuer: string; client_id: string; client_secret_set: boolean; scopes: string; allowed_domains: string[]; default_role: string;
  role_claim: string; role_map: Record<string, string>; auto_provision: boolean; callback_url: string;
}

/** Admin: connect an OpenID Connect identity provider (Keycloak, Microsoft Entra ID, Google Workspace, Okta…). */
export function SsoSettings() {
  const qc = useQueryClient();
  const toast = useToast();
  const { data } = useQuery({ queryKey: ["sso-settings"], queryFn: () => get<Cfg>("/api/sso/settings") });
  const [f, setF] = useState<Cfg & { secret: string; domains: string; map: string } | null>(null);
  useEffect(() => { if (data) setF({ ...data, secret: "", domains: data.allowed_domains.join(", "), map: Object.entries(data.role_map).map(([g, r]) => `${g}=${r}`).join("\n") }); }, [data]);
  const err = (e: unknown) => toast((e as Error).message, "error");
  const save = useMutation({
    mutationFn: (x: NonNullable<typeof f>) => {
      const role_map = Object.fromEntries(x.map.split("\n").map((l) => l.trim()).filter(Boolean).map((l) => l.split("=").map((p) => p.trim())).filter((p) => p.length === 2) as [string, string][]);
      return put("/api/sso/settings", { enabled: x.enabled, label: x.label, issuer: x.issuer, client_id: x.client_id, ...(x.secret ? { client_secret: x.secret } : {}), scopes: x.scopes,
        allowed_domains: x.domains.split(/[,\s]+/).filter(Boolean), default_role: x.default_role, role_claim: x.role_claim, role_map, auto_provision: x.auto_provision });
    },
    onSuccess: () => { qc.invalidateQueries({ queryKey: ["sso-settings"] }); qc.invalidateQueries({ queryKey: ["sso-status"] }); toast("Saved", "ok"); }, onError: err,
  });
  const test = useMutation({ mutationFn: () => post<{ issuer: string; endpoints: string[] }>("/api/sso/test"), onSuccess: (r) => toast(`Reached ${r.issuer}`, "ok"), onError: err });
  if (!f) return <Skeleton className="h-96" />;
  const set = (k: keyof typeof f) => (e: React.ChangeEvent<HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement>) => setF({ ...f, [k]: e.target.value });
  return (
    <Card>
      <CardHeader title="Single sign-on (OpenID Connect)" sub="Let people sign in with your organisation's identity provider. Accounts are created on first sign-in, keyed by the provider's stable subject id, and never merged into an existing Aegis account by e-mail." />
      <form className="px-5 pb-5 space-y-5" onSubmit={(e) => { e.preventDefault(); save.mutate(f); }}>
        <div className="rounded-xl border border-line bg-surface2 p-3 text-sm flex flex-wrap items-center gap-2">
          <span className="text-muted">Redirect URI to register at the provider:</span>
          <code className="font-mono text-xs break-all">{f.callback_url || "open Aegis at an approved address first"}</code>
          {f.callback_url && <button type="button" aria-label="Copy redirect URI" className="size-7 grid place-items-center rounded text-muted hover:text-ink" onClick={() => navigator.clipboard?.writeText(f.callback_url)}><Copy size={13} /></button>}
        </div>
        <div className="grid sm:grid-cols-2 gap-4">
          <div className="sm:col-span-2"><Label htmlFor="si" hint="https://… (http only for localhost)">Issuer URL</Label><Input id="si" value={f.issuer} onChange={set("issuer")} placeholder="https://login.example.com/realms/campus" /></div>
          <div><Label htmlFor="sc">Client id</Label><Input id="sc" value={f.client_id} onChange={set("client_id")} autoComplete="off" /></div>
          <div><Label htmlFor="ss">{f.client_secret_set ? "Replace client secret" : "Client secret"}</Label><Input id="ss" type="password" value={f.secret} onChange={set("secret")} autoComplete="off" placeholder={f.client_secret_set ? "stored, encrypted" : ""} /></div>
          <div><Label htmlFor="sl">Button label</Label><Input id="sl" value={f.label} onChange={set("label")} maxLength={40} /></div>
          <div><Label htmlFor="sd" hint="comma separated">Allowed e-mail domains</Label><Input id="sd" value={f.domains} onChange={set("domains")} placeholder="christuniversity.in" /></div>
          <div><Label htmlFor="sr">Default role for new people</Label><Select id="sr" value={f.default_role} onChange={set("default_role")}><option value="viewer">Viewer</option><option value="analyst">Analyst</option><option value="admin">Administrator</option></Select></div>
          <div><Label htmlFor="sg">Groups claim</Label><Input id="sg" value={f.role_claim} onChange={set("role_claim")} /></div>
          <div className="sm:col-span-2"><Label htmlFor="sm" hint="one per line, group=role">Group to role mapping</Label>
            <textarea id="sm" value={f.map} onChange={set("map")} rows={3} placeholder={"aegis-analysts=analyst\naegis-admins=admin"} className="w-full rounded-lg border border-line bg-surface px-3 py-2 text-sm font-mono" /></div>
        </div>
        <label className="flex items-start gap-3 text-sm"><Toggle checked={f.auto_provision} onChange={(v) => setF({ ...f, auto_provision: v })} label="Create accounts automatically" /><span>Create an account on first sign-in<span className="block text-xs text-muted">Only for verified e-mail addresses in the allowed domains. Nobody becomes an administrator unless a group above says so.</span></span></label>
        <label className="flex items-start gap-3 text-sm"><Toggle checked={f.enabled} onChange={(v) => setF({ ...f, enabled: v })} label="Turn single sign-on on" /><span>Show the sign-in button<span className="block text-xs text-muted">People with SSO accounts count as having a second factor because the provider did the sign-in. Make sure it enforces MFA.</span></span></label>
        <div className="flex flex-wrap gap-2 items-center"><Button type="submit" variant="primary" loading={save.isPending}>Save</Button><Button type="button" onClick={() => test.mutate()} loading={test.isPending} disabled={!f.issuer}>Test the provider</Button>
          {data?.enabled && <span className="text-sm text-low inline-flex items-center gap-1.5 ml-2"><CheckCircle2 size={15} />Enabled</span>}</div>
      </form>
    </Card>
  );
}
