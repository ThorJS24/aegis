import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Copy, Cpu, Plus, Trash2 } from "lucide-react";
import { useState } from "react";
import { Badge, Button, Card, CardHeader, Empty, Input, Label, Modal, PageHeader, Select, Skeleton, useToast, GroupLabel } from "../components/ui";
import { del, post } from "../lib/api";
import { ago } from "../lib/format";
import { useDevices } from "../lib/queries";
import type { Me } from "../lib/types";

const SNIPPET = (id: string, secret: string) => `import hmac, hashlib, json, time, secrets, urllib.request

DEVICE_ID = "${id}"
SECRET = "${secret}"
URL = "${location.origin}/api/ingest/iot"

body = json.dumps({"temperature": 23.4}).encode()
ts, nonce = str(time.time()), secrets.token_hex(8)
sig = hmac.new(SECRET.encode(), f"{ts}.{nonce}.".encode() + body, hashlib.sha256).hexdigest()

req = urllib.request.Request(URL, body, {
    "X-Device-Id": DEVICE_ID, "X-Timestamp": ts, "X-Nonce": nonce,
    "X-Signature": sig, "Content-Type": "application/json"})
print(urllib.request.urlopen(req).status)`;

export default function Sources({ me, embedded }: { me: Me; embedded?: boolean }) {
  const qc = useQueryClient();
  const toast = useToast();
  const { data: devices, isLoading } = useDevices();
  const [open, setOpen] = useState(false);
  const [name, setName] = useState("");
  const [kind, setKind] = useState("sensor");
  const [created, setCreated] = useState<{ id: string; secret: string } | null>(null);
  const canAct = me.role !== "viewer";

  const add = useMutation({
    mutationFn: () => post<{ id: string; secret: string }>("/api/devices", { name, kind }),
    onSuccess: (r) => { setCreated(r); setName(""); qc.invalidateQueries({ queryKey: ["devices"] }); },
    onError: (e) => toast((e as Error).message, "error"),
  });
  const remove = useMutation({
    mutationFn: (id: string) => del(`/api/devices/${id}`),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ["devices"] }); toast("Device removed", "ok"); },
    onError: (e) => toast((e as Error).message, "error"),
  });
  const close = () => { setOpen(false); setCreated(null); };
  const copy = (t: string) => { navigator.clipboard?.writeText(t); toast("Copied", "ok"); };

  return (
    <div className="space-y-6">
      {!embedded && <PageHeader title="IoT devices and sources" sub="Register devices that send telemetry. Every message is signed with HMAC-SHA256 over a timestamp, a one-time nonce and the body, so forged, altered, stale or replayed messages are rejected and reported to the SIEM."
        actions={canAct && <Button variant="primary" icon={<Plus size={15} />} onClick={() => setOpen(true)}>Register device</Button>} />}
      {embedded && canAct && <div className="flex justify-end"><Button variant="primary" icon={<Plus size={15} />} onClick={() => setOpen(true)}>Register device</Button></div>}
      <Card>
        <CardHeader title="Registered devices" sub="Secrets are shown once and stored encrypted (AES-256-GCM)" icon={<Cpu size={16} />} />
        {isLoading ? <div className="p-5 pt-0 space-y-3"><Skeleton className="h-10" /><Skeleton className="h-10" /></div> : !devices?.length ? (
          <Empty icon={<Cpu size={20} />} title="No devices registered" hint="Register a device to get an ID and signing secret, then send signed readings to the ingest API." />
        ) : (
          <div className="overflow-x-auto border-t border-line">
            <table className="w-full text-sm">
              <thead><tr className="text-xs text-muted text-left border-b border-line"><th className="font-medium px-5 py-3">Name</th><th className="font-medium px-3 py-3">Device ID</th><th className="font-medium px-3 py-3">Type</th><th className="font-medium px-3 py-3">Readings</th><th className="font-medium px-3 py-3">Last seen</th><th className="px-5 py-3" /></tr></thead>
              <tbody className="divide-y divide-line">
                {devices.map((d) => (
                  <tr key={d.id}>
                    <td className="px-5 py-3 font-medium">{d.name}</td>
                    <td className="px-3 py-3 font-mono text-xs text-muted">{d.id}</td>
                    <td className="px-3 py-3 capitalize text-muted">{d.kind}</td>
                    <td className="px-3 py-3 num">{d.readings}</td>
                    <td className="px-3 py-3">{d.last_seen ? <Badge tone={Date.now() / 1000 - d.last_seen < 120 ? "low" : "neutral"} dot>{ago(d.last_seen)}</Badge> : <span className="text-muted">Never</span>}</td>
                    <td className="px-5 py-3 text-right">{me.role === "admin" && <button type="button" onClick={() => confirm(`Remove ${d.name}?`) && remove.mutate(d.id)} aria-label={`Remove ${d.name}`} className="size-8 inline-grid place-items-center rounded-lg text-muted hover:text-crit hover:bg-crit/10"><Trash2 size={15} /></button>}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
      <Card className="p-6">
        <h3 className="font-semibold">How a device authenticates</h3>
        <ol className="mt-3 text-sm text-muted space-y-1.5 list-decimal pl-5">
          <li>It signs <code className="font-mono text-ink">timestamp.nonce.body</code> with its secret using HMAC-SHA256.</li>
          <li>The server verifies the signature in constant time, then checks the timestamp is within 60 seconds.</li>
          <li>The nonce is stored once, so a captured message cannot be replayed.</li>
          <li>The reading is range-checked. Failures appear in the SIEM as “Rogue / spoofed IoT device”.</li>
        </ol>
        <h4 className="font-semibold mt-6">Sending logs from other systems</h4>
        <p className="text-sm text-muted mt-2 leading-relaxed">Any collector (syslog forwarder, cloud function, web server hook) can push events to <code className="font-mono text-ink">/api/ingest/event</code> using a registered device and the same signature. Allowed kinds: auth.fail, auth.success, http.request, http.sqli, http.xss, net.flow, net.scan, cloud.access, cloud.download, cloud.acl_public, cloud.iam_change, mail.inbound, mail.click, pay.txn, pay.decline. Body: <code className="font-mono text-ink">{`{"source":"auth","kind":"auth.fail","severity":2,"actor":"root","ip":"203.0.113.7","msg":"Failed password"}`}</code>. A ready-made forwarder is in <code className="font-mono text-ink">tools/forward_logs.py</code>.</p>
        <p className="text-xs text-muted mt-4">Registered devices that never send data, and unknown IDs that do, are both visible in the SIEM.</p>
      </Card>

      <Modal open={open} onClose={close} title={created ? "Device registered" : "Register a device"} width={560}>
        {!created ? (
          <form onSubmit={(e) => { e.preventDefault(); add.mutate(); }} className="space-y-4">
            <div><Label htmlFor="dn">Device name</Label><Input id="dn" value={name} onChange={(e) => setName(e.target.value)} placeholder="Library door controller" maxLength={40} required autoFocus /></div>
            <div><Label htmlFor="dk">Type</Label><Select id="dk" value={kind} onChange={(e) => setKind(e.target.value)}>{["sensor", "camera", "access", "meter", "other"].map((k) => <option key={k} value={k} className="capitalize">{k}</option>)}</Select></div>
            <div className="flex justify-end gap-2 pt-2"><Button type="button" variant="ghost" onClick={close}>Cancel</Button><Button type="submit" variant="primary" loading={add.isPending}>Register</Button></div>
          </form>
        ) : (
          <div className="space-y-4">
            <div className="rounded-lg border border-med/40 bg-med/5 px-4 py-3 text-sm">Copy the secret now. It is not shown again.</div>
            {([["Device ID", created.id], ["Secret", created.secret]] as const).map(([k, v]) => (
              <div key={k}><GroupLabel>{k}</GroupLabel><div className="flex gap-2"><code className="flex-1 font-mono text-xs px-3 py-2.5 rounded-lg bg-surface2 border border-line break-all">{v}</code><button type="button" onClick={() => copy(v)} aria-label={`Copy ${k}`} className="size-10 grid place-items-center rounded-lg border border-line hover:bg-surface2 text-muted"><Copy size={14} /></button></div></div>
            ))}
            <div><GroupLabel>Example (Python)</GroupLabel><pre className="font-mono text-[11.5px] leading-relaxed p-3 rounded-lg bg-surface2 border border-line overflow-x-auto">{SNIPPET(created.id, created.secret)}</pre></div>
            <div className="flex justify-end"><Button variant="primary" onClick={close}>Done</Button></div>
          </div>
        )}
      </Modal>
    </div>
  );
}
