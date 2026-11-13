import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { BadgeCheck, Ban, Check, Download, FileKey, KeyRound, Lock, PenLine, ShieldCheck, Unlock, X } from "lucide-react";
import { useId, useState } from "react";
import { Badge, Button, Card, CardHeader, Empty, GroupLabel, Input, Label, Modal, PageHeader, Segmented, Select, Tabs, Textarea, useToast } from "../components/ui";
import { get, post } from "../lib/api";
import { ago } from "../lib/format";
import type { Me } from "../lib/types";

interface Cert {
  serial: string; kind: string; cn: string; algo: string; algo_label: string; usage: string; usage_label: string; fingerprint: string; not_before: number; not_after: number; issued: number;
  revoked: number | null; reason: string; state: "valid" | "revoked" | "expired" | "not yet valid"; issuer: string; subject: string; has_key: boolean; san: string[]; pem: string; signature_algorithm: string;
}
interface Status { ca: Cert; certs: Cert[]; usages: Record<string, string>; algos: Record<string, string> }
interface CertChecks { valid: boolean; checks: { name: string; ok: boolean; detail: string }[]; subject: string; serial: string; fingerprint: string }

const usePki = () => useQuery({ queryKey: ["pki"], queryFn: () => get<Status>("/api/pki/status") });
const day = (t: number) => new Date(t * 1000).toISOString().slice(0, 10);
const stateTone = { valid: "low", revoked: "crit", expired: "med", "not yet valid": "med" } as const;

function save(name: string, text: string, type = "application/json") {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([text], { type }));
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 2000);
}

/** Text typed in, or a file chosen: either way the server gets bytes (files go as base64 so nothing is altered on the way). */
interface Payload { text: string; file: { name: string; b64: string; size: number } | null }
function DataInput({ value, onChange, label = "Data" }: { value: Payload; onChange: (p: Payload) => void; label?: string }) {
  const id = useId();
  const pick = (f?: File) => {
    if (!f) return onChange({ ...value, file: null });
    const r = new FileReader();
    r.onload = () => onChange({ text: "", file: { name: f.name, size: f.size, b64: String(r.result).split(",")[1] ?? "" } });
    r.readAsDataURL(f);
  };
  return (
    <div className="space-y-2">
      <Label htmlFor={id}>{label}</Label>
      {value.file ? (
        <div className="flex items-center gap-2 rounded-lg border border-line px-3 h-9 text-sm"><FileKey size={14} className="text-muted" /><span className="truncate">{value.file.name}</span><span className="text-xs text-muted num">{value.file.size.toLocaleString()} bytes</span>
          <button type="button" className="ml-auto text-muted hover:text-ink" aria-label="Remove file" onClick={() => onChange({ text: "", file: null })}><X size={14} /></button></div>
      ) : <Textarea id={id} rows={4} value={value.text} onChange={(e) => onChange({ text: e.target.value, file: null })} placeholder="Type or paste text, or choose a file below" />}
      <input type="file" aria-label={`Choose a file for ${label.toLowerCase()}`} onChange={(e) => pick(e.target.files?.[0])} className="text-xs text-muted" />
    </div>
  );
}
const bodyOf = (p: Payload) => (p.file ? { data: p.file.b64, b64: true } : { data: p.text, b64: false });
const empty = (p: Payload) => !p.file && !p.text;

function CheckList({ c }: { c: CertChecks }) {
  return (
    <ul className="divide-y divide-line rounded-lg border border-line">
      {c.checks.map((x) => (
        <li key={x.name} className="flex items-start gap-2.5 px-3 py-2 text-sm">
          {x.ok ? <Check size={15} className="text-low mt-0.5 shrink-0" /> : <X size={15} className="text-crit mt-0.5 shrink-0" />}
          <div className="min-w-0"><div className="font-medium">{x.name}</div><div className="text-xs text-muted break-words">{x.detail}</div></div>
        </li>
      ))}
    </ul>
  );
}

export default function Crypto({ me }: { me: Me }) {
  const { data } = usePki();
  const [tab, setTab] = useState<"certs" | "sign" | "enc" | "hash">("certs");
  const canAct = me.role !== "viewer";
  return (
    <div className="space-y-6">
      <PageHeader title="Cryptography lab" sub="A working certificate authority, digital signatures, and encryption. Everything here is real: keys are generated, certificates are signed by the Aegis root, and a changed byte makes verification or decryption fail." />
      <Tabs value={tab} onChange={setTab} tabs={[{ id: "certs", label: "Certificates", count: data?.certs.length }, { id: "sign", label: "Sign and verify" }, { id: "enc", label: "Encrypt and decrypt" }, { id: "hash", label: "Hash and HMAC" }]} />
      {tab === "certs" && <Certs me={me} data={data} />}
      {tab === "sign" && <SignVerify data={data} canAct={canAct} />}
      {tab === "enc" && <EncDec data={data} canAct={canAct} />}
      {tab === "hash" && <Hash canAct={canAct} />}
    </div>
  );
}

/* ----------------------------------------------------------------- certificates */
function Certs({ me, data }: { me: Me; data?: Status }) {
  const qc = useQueryClient();
  const toast = useToast();
  const isAdmin = me.role === "admin";
  const [issue, setIssue] = useState(false);
  const [revoke, setRevoke] = useState<Cert | null>(null);
  const [open, setOpen] = useState<Cert | null>(null);
  const [key, setKey] = useState<{ pem: string; cn: string } | null>(null);
  const [f, setF] = useState({ cn: "", usage: "signing", algo: "p256", days: 365, san: "", password: "" });
  const [reason, setReason] = useState("");
  const [pw, setPw] = useState("");
  const refresh = () => qc.invalidateQueries({ queryKey: ["pki"] });
  const create = useMutation({
    mutationFn: () => post<{ cert: Cert; private_key_pem: string }>("/api/pki/certs", { ...f, san: f.san.split(",").map((s) => s.trim()).filter(Boolean) }),
    onSuccess: (r) => { setIssue(false); setKey({ pem: r.private_key_pem, cn: r.cert.cn }); setF({ ...f, cn: "", password: "" }); refresh(); },
    onError: (e) => toast((e as Error).message, "error"),
  });
  const rev = useMutation({
    mutationFn: () => post(`/api/pki/certs/${revoke?.serial}/revoke`, { password: pw, reason }),
    onSuccess: () => { toast("Certificate revoked. It now appears on the CRL.", "info"); setRevoke(null); setPw(""); setReason(""); refresh(); },
    onError: (e) => toast((e as Error).message, "error"),
  });
  const ca = data?.ca;
  return (
    <div className="space-y-6">
      {ca && (
        <Card>
          <CardHeader title="Root certificate authority" icon={<ShieldCheck size={16} />} sub="Every certificate below is signed by this one. Install it as trusted and clients will accept what it issues; its private key never leaves the server (sealed with the master key)."
            action={<div className="flex gap-2"><a href="/api/pki/ca.pem"><Button size="sm" icon={<Download size={13} />}>Root certificate</Button></a><a href="/api/pki/crl.pem"><Button size="sm" icon={<Download size={13} />}>Revocation list</Button></a></div>} />
          <dl className="px-5 pb-5 grid sm:grid-cols-2 lg:grid-cols-4 gap-4 text-sm">
            {([["Name", ca.cn], ["Key", ca.algo_label], ["Valid until", day(ca.not_after)], ["SHA-256 fingerprint", ca.fingerprint.slice(0, 32) + "…"]] as const).map(([k, v]) => <div key={k} className="min-w-0"><dt className="text-xs text-muted">{k}</dt><dd className="font-mono text-xs mt-1 break-all">{v}</dd></div>)}
          </dl>
        </Card>
      )}
      <Card>
        <CardHeader title="Issued certificates" icon={<BadgeCheck size={16} />} sub="Pick the use when you issue: a signing certificate cannot decrypt, and an encryption certificate cannot sign. Keys are limited by what the certificate says."
          action={isAdmin && <Button variant="primary" size="sm" onClick={() => setIssue(true)}>Issue certificate</Button>} />
        {!data?.certs.length ? <Empty icon={<FileKey size={20} />} title="No certificates yet" hint={isAdmin ? "Issue a signing certificate to try the Sign and verify tab." : "An administrator issues certificates."} /> : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm"><thead><tr className="text-xs text-muted text-left border-b border-line"><th className="font-medium px-5 py-3">Subject</th><th className="font-medium px-3 py-3">Use</th><th className="font-medium px-3 py-3">Key</th><th className="font-medium px-3 py-3">Valid until</th><th className="font-medium px-3 py-3">State</th><th className="px-5 py-3" /></tr></thead>
              <tbody className="divide-y divide-line">
                {data.certs.map((c) => (
                  <tr key={c.serial}>
                    <td className="px-5 py-3"><button type="button" onClick={() => setOpen(c)} className="font-medium hover:underline text-left">{c.cn}</button><div className="text-[11px] text-muted font-mono">{c.serial.slice(0, 16)}</div></td>
                    <td className="px-3 py-3">{c.usage_label}</td><td className="px-3 py-3">{c.algo_label}</td><td className="px-3 py-3 num">{day(c.not_after)}</td>
                    <td className="px-3 py-3"><Badge tone={stateTone[c.state]} className="capitalize">{c.state}</Badge></td>
                    <td className="px-5 py-3 text-right whitespace-nowrap">
                      <a href={`/api/pki/certs/${c.serial}.pem`}><Button size="sm" variant="ghost" icon={<Download size={13} />}>PEM</Button></a>
                      {isAdmin && c.state === "valid" && <Button size="sm" variant="ghost" icon={<Ban size={13} />} onClick={() => setRevoke(c)}>Revoke</Button>}
                    </td>
                  </tr>
                ))}
              </tbody></table>
          </div>
        )}
      </Card>

      <Modal open={issue} onClose={() => setIssue(false)} title="Issue a certificate" width={520}>
        <div className="space-y-4">
          <div><Label htmlFor="ci-cn">Name</Label><Input id="ci-cn" value={f.cn} onChange={(e) => setF({ ...f, cn: e.target.value })} placeholder="registrar@college.edu or portal.college.edu" maxLength={64} /></div>
          <div className="grid grid-cols-2 gap-3">
            <div><Label htmlFor="ci-u">Use</Label><Select id="ci-u" value={f.usage} onChange={(e) => setF({ ...f, usage: e.target.value })}>{Object.entries(data?.usages ?? {}).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</Select></div>
            <div><Label htmlFor="ci-a">Key</Label><Select id="ci-a" value={f.algo} onChange={(e) => setF({ ...f, algo: e.target.value })}>{Object.entries(data?.algos ?? {}).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</Select></div>
          </div>
          <div className="grid grid-cols-2 gap-3">
            <div><Label htmlFor="ci-d" hint="1 to 825">Days valid</Label><Input id="ci-d" type="number" min={1} max={825} value={f.days} onChange={(e) => setF({ ...f, days: Number(e.target.value) || 1 })} /></div>
            <div><Label htmlFor="ci-s" hint="comma separated">Other names</Label><Input id="ci-s" value={f.san} onChange={(e) => setF({ ...f, san: e.target.value })} placeholder="www.college.edu, 10.0.0.5" /></div>
          </div>
          <div><Label htmlFor="ci-p">Your password</Label><Input id="ci-p" type="password" autoComplete="current-password" value={f.password} onChange={(e) => setF({ ...f, password: e.target.value })} /></div>
          <div className="flex justify-end gap-2"><Button onClick={() => setIssue(false)}>Cancel</Button><Button variant="primary" loading={create.isPending} disabled={f.cn.trim().length < 2} onClick={() => create.mutate()}>Issue</Button></div>
        </div>
      </Modal>

      <Modal open={!!key} onClose={() => setKey(null)} title="Save the private key now" width={560}>
        <div className="space-y-3">
          <p className="text-sm text-muted leading-relaxed">The certificate for <span className="text-ink font-medium">{key?.cn}</span> is issued. This is the only time the private key is shown. A copy stays sealed on the server so this lab can sign and decrypt with it; keep your own if you will use it elsewhere.</p>
          <Textarea readOnly rows={7} value={key?.pem ?? ""} className="font-mono text-[11px]" aria-label="Private key" />
          <div className="flex justify-end gap-2"><Button icon={<Download size={13} />} onClick={() => key && save(`${key.cn.replace(/\W+/g, "-")}.key.pem`, key.pem, "application/x-pem-file")}>Download</Button><Button variant="primary" onClick={() => setKey(null)}>Done</Button></div>
        </div>
      </Modal>

      <Modal open={!!revoke} onClose={() => setRevoke(null)} title={`Revoke ${revoke?.cn ?? ""}`} width={460}>
        <div className="space-y-4">
          <p className="text-sm text-muted leading-relaxed">Revocation cannot be undone. Anything signed with this certificate will still match its data but will no longer be trusted, and nothing can be encrypted to it.</p>
          <div><Label htmlFor="rv-r">Reason</Label><Input id="rv-r" value={reason} onChange={(e) => setReason(e.target.value)} placeholder="key lost, person left, …" maxLength={120} /></div>
          <div><Label htmlFor="rv-p">Your password</Label><Input id="rv-p" type="password" autoComplete="current-password" value={pw} onChange={(e) => setPw(e.target.value)} /></div>
          <div className="flex justify-end gap-2"><Button onClick={() => setRevoke(null)}>Cancel</Button><Button variant="danger" loading={rev.isPending} onClick={() => rev.mutate()}>Revoke</Button></div>
        </div>
      </Modal>

      <Modal open={!!open} onClose={() => setOpen(null)} title={open?.cn ?? ""} width={640}>
        {open && (
          <div className="space-y-3 text-sm">
            <dl className="grid grid-cols-[8rem_1fr] gap-y-2 gap-x-3">
              {([["Serial", open.serial], ["Subject", open.subject], ["Issuer", open.issuer], ["Valid", `${day(open.not_before)} to ${day(open.not_after)}`], ["Key", open.algo_label], ["Signature", open.signature_algorithm.toUpperCase() + " by the root"], ["Names", open.san.join(", ") || "none"], ["Fingerprint", open.fingerprint], ["Issued", ago(open.issued)], ["Private key", open.has_key ? "held here, sealed" : "not held here"]] as const).map(([k, v]) => <div key={k} className="contents"><dt className="text-xs text-muted pt-0.5">{k}</dt><dd className="font-mono text-xs break-all">{v}</dd></div>)}
            </dl>
            {open.revoked && <p className="text-crit text-xs">Revoked {ago(open.revoked)}: {open.reason || "no reason given"}</p>}
            <Textarea readOnly rows={7} value={open.pem} className="font-mono text-[11px]" aria-label="Certificate PEM" />
          </div>
        )}
      </Modal>
    </div>
  );
}

/* ------------------------------------------------------------- sign and verify */
function SignVerify({ data, canAct }: { data?: Status; canAct: boolean }) {
  const toast = useToast();
  const signers = (data?.certs ?? []).filter((c) => c.usage === "signing" && c.state === "valid" && c.has_key);
  const [serial, setSerial] = useState("");
  const [msg, setMsg] = useState<Payload>({ text: "I approve the release of the 2026 results.", file: null });
  const [bundle, setBundle] = useState("");
  const [vmsg, setVmsg] = useState<Payload>({ text: "", file: null });
  const [vbundle, setVbundle] = useState("");
  const sign = useMutation({
    mutationFn: () => post<{ algorithm: string; signature: string; sha256: string; signer: string; certificate: string }>("/api/pki/sign", { serial: serial || signers[0]?.serial, ...bodyOf(msg) }),
    onSuccess: (r) => { setBundle(JSON.stringify({ algorithm: r.algorithm, signature: r.signature, sha256: r.sha256, signer: r.signer, certificate: r.certificate }, null, 2)); setVbundle(JSON.stringify({ signature: r.signature, certificate: r.certificate })); setVmsg(msg); },
    onError: (e) => toast((e as Error).message, "error"),
  });
  const verify = useMutation({
    mutationFn: () => {
      let b: { signature?: string; certificate?: string };
      try { b = JSON.parse(vbundle); } catch { throw new Error("The signature bundle is not valid JSON. Paste what the signing step produced."); }
      return post<{ signature_valid: boolean; why: string; trusted: boolean; sha256: string; certificate: CertChecks }>("/api/pki/verify", { signature: b.signature ?? "", certificate: b.certificate ?? "", ...bodyOf(vmsg) });
    },
    onError: (e) => toast((e as Error).message, "error"),
  });
  const v = verify.data;
  return (
    <div className="grid xl:grid-cols-2 gap-6 items-start">
      <Card>
        <CardHeader title="Sign" icon={<PenLine size={16} />} sub="A digital signature proves who approved this exact data. It is made with the signer's private key over a SHA-256 hash of the data." />
        <div className="px-5 pb-5 space-y-4">
          {signers.length === 0 ? <p className="text-sm text-muted">No signing certificate with a key held here. Issue one on the Certificates tab (use: Document and code signing).</p> : (
            <div><Label htmlFor="sg-c">Sign as</Label><Select id="sg-c" value={serial || signers[0].serial} onChange={(e) => setSerial(e.target.value)}>{signers.map((c) => <option key={c.serial} value={c.serial}>{c.cn} ({c.algo_label})</option>)}</Select></div>
          )}
          <DataInput value={msg} onChange={setMsg} label="What is being signed" />
          <Button variant="primary" loading={sign.isPending} disabled={!canAct || !signers.length || empty(msg)} icon={<PenLine size={14} />} onClick={() => sign.mutate()}>Sign</Button>
          {bundle && (<div className="space-y-2"><Label htmlFor="sg-b">Signature bundle</Label><Textarea id="sg-b" readOnly rows={8} value={bundle} className="font-mono text-[11px]" />
            <Button size="sm" icon={<Download size={13} />} onClick={() => save("signature.json", bundle)}>Download</Button></div>)}
        </div>
      </Card>
      <Card>
        <CardHeader title="Verify" icon={<BadgeCheck size={16} />} sub="Two separate questions: does the signature match the data, and should the signer's certificate be trusted? Change one character of the data and the first answer flips." />
        <div className="px-5 pb-5 space-y-4">
          <DataInput value={vmsg} onChange={setVmsg} label="The data as you received it" />
          <div><Label htmlFor="vf-b">Signature bundle</Label><Textarea id="vf-b" rows={5} value={vbundle} onChange={(e) => setVbundle(e.target.value)} className="font-mono text-[11px]" placeholder='{"signature": "...", "certificate": "-----BEGIN CERTIFICATE-----..."}' /></div>
          <Button variant="primary" loading={verify.isPending} disabled={!canAct || !vbundle || empty(vmsg)} icon={<ShieldCheck size={14} />} onClick={() => verify.mutate()}>Verify</Button>
          {v && (
            <div className="space-y-3" role="status">
              <div className={`rounded-lg border px-3 py-2.5 text-sm ${v.trusted ? "border-low/40 bg-low/5" : "border-crit/40 bg-crit/5"}`}>
                <div className="font-medium flex items-center gap-2">{v.trusted ? <Check size={15} className="text-low" /> : <X size={15} className="text-crit" />}{v.trusted ? "Genuine and trusted" : v.signature_valid ? "Signature matches, but the certificate is not trusted" : "Signature does not match this data"}</div>
                {v.why && <p className="text-xs text-muted mt-1">{v.why}</p>}
                <p className="text-[11px] text-muted mt-1 font-mono break-all">SHA-256 of the data: {v.sha256}</p>
              </div>
              <div><GroupLabel>Certificate checks</GroupLabel><CheckList c={v.certificate} /></div>
            </div>
          )}
        </div>
      </Card>
    </div>
  );
}

/* ------------------------------------------------------------ encrypt, decrypt */
function EncDec({ data, canAct }: { data?: Status; canAct: boolean }) {
  const toast = useToast();
  const recipients = (data?.certs ?? []).filter((c) => c.usage === "encryption" && c.state === "valid" && c.has_key);
  const [mode, setMode] = useState<"password" | "certificate">("password");
  const [msg, setMsg] = useState<Payload>({ text: "Marks for batch 2026: confidential.", file: null });
  const [password, setPassword] = useState("");
  const [serial, setSerial] = useState("");
  const [env, setEnv] = useState("");
  const [dpw, setDpw] = useState("");
  const [plain, setPlain] = useState<{ data: string; text: boolean; bytes: number } | null>(null);
  const enc = useMutation({
    mutationFn: () => post<{ envelope: string; bytes_in: number }>("/api/pki/encrypt", { mode, password, serial: serial || recipients[0]?.serial, ...bodyOf(msg) }),
    onSuccess: (r) => { setEnv(JSON.stringify(JSON.parse(r.envelope), null, 2)); setPlain(null); },
    onError: (e) => toast((e as Error).message, "error"),
  });
  const dec = useMutation({
    mutationFn: () => post<{ data: string; text: boolean; bytes: number }>("/api/pki/decrypt", { envelope: env, password: dpw }),
    onSuccess: (r) => setPlain(r),
    onError: (e) => { setPlain(null); toast((e as Error).message, "error"); },
  });
  const parsed = (() => { try { return JSON.parse(env) as { mode?: string; alg?: string; wrap?: { name: string } }; } catch { return null; } })();
  return (
    <div className="grid xl:grid-cols-2 gap-6 items-start">
      <Card>
        <CardHeader title="Encrypt" icon={<Lock size={16} />} sub="AES-256-GCM, which both hides the data and detects any change to it. The key comes from a password, or is wrapped for a certificate holder so only their private key opens it." />
        <div className="px-5 pb-5 space-y-4">
          <Segmented value={mode} onChange={setMode} options={[{ value: "password", label: "With a password" }, { value: "certificate", label: "For a certificate holder" }]} />
          <DataInput value={msg} onChange={setMsg} label="Plaintext" />
          {mode === "password"
            ? <div><Label htmlFor="en-p" hint="at least 8 characters, stretched with scrypt">Password</Label><Input id="en-p" type="password" autoComplete="new-password" value={password} onChange={(e) => setPassword(e.target.value)} /></div>
            : recipients.length === 0
              ? <p className="text-sm text-muted">No encryption certificate yet. Issue one on the Certificates tab (use: Encryption of data).</p>
              : <div><Label htmlFor="en-c">Recipient</Label><Select id="en-c" value={serial || recipients[0].serial} onChange={(e) => setSerial(e.target.value)}>{recipients.map((c) => <option key={c.serial} value={c.serial}>{c.cn} ({c.algo_label})</option>)}</Select></div>}
          <Button variant="primary" loading={enc.isPending} disabled={!canAct || empty(msg) || (mode === "password" ? password.length < 8 : !recipients.length)} icon={<Lock size={14} />} onClick={() => enc.mutate()}>Encrypt</Button>
          {env && !plain && (
            <div className="space-y-2"><Label htmlFor="en-o">Encrypted message</Label><Textarea id="en-o" readOnly rows={8} value={env} className="font-mono text-[11px]" />
              <Button size="sm" icon={<Download size={13} />} onClick={() => save("message.aegis.json", env)}>Download</Button></div>
          )}
        </div>
      </Card>
      <Card>
        <CardHeader title="Decrypt" icon={<Unlock size={16} />} sub="Paste an encrypted message. Try changing one character of it: decryption refuses, because the GCM tag no longer matches." />
        <div className="px-5 pb-5 space-y-4">
          <div><Label htmlFor="de-e">Encrypted message</Label><Textarea id="de-e" rows={7} value={env} onChange={(e) => { setEnv(e.target.value); setPlain(null); }} className="font-mono text-[11px]" placeholder="Paste the JSON produced by Encrypt" /></div>
          {parsed?.mode === "password" && <div><Label htmlFor="de-p">Password</Label><Input id="de-p" type="password" autoComplete="off" value={dpw} onChange={(e) => setDpw(e.target.value)} /></div>}
          {parsed?.mode === "certificate" && <p className="text-xs text-muted">Encrypted for a certificate ({parsed.wrap?.name}). The matching private key is held here and is used automatically if you are allowed to.</p>}
          <Button variant="primary" loading={dec.isPending} disabled={!canAct || !parsed || (parsed.mode === "password" && !dpw)} icon={<Unlock size={14} />} onClick={() => dec.mutate()}>Decrypt</Button>
          {plain && (
            <div className="space-y-2" role="status"><Label htmlFor="de-o">Plaintext ({plain.bytes.toLocaleString()} bytes)</Label>
              {plain.text ? <Textarea id="de-o" readOnly rows={5} value={plain.data} /> : <p className="text-sm text-muted">Binary data, shown as base64 below.</p>}
              {!plain.text && <Textarea id="de-o" readOnly rows={4} value={plain.data} className="font-mono text-[11px]" />}
            </div>
          )}
        </div>
      </Card>
    </div>
  );
}

/* ---------------------------------------------------------------------- hash */
function Hash({ canAct }: { canAct: boolean }) {
  const toast = useToast();
  const [msg, setMsg] = useState<Payload>({ text: "The quick brown fox", file: null });
  const [algo, setAlgo] = useState("sha256");
  const [key, setKey] = useState("");
  const h = useMutation({
    mutationFn: () => post<{ hex: string; bytes: number; hmac: boolean }>("/api/pki/hash", { algo, hmac_key: key, ...bodyOf(msg) }),
    onError: (e) => toast((e as Error).message, "error"),
  });
  return (
    <Card className="max-w-3xl">
      <CardHeader title="Hash and HMAC" icon={<KeyRound size={16} />} sub="A hash is a fingerprint of data: the same input always gives the same output, and any change gives a completely different one. An HMAC adds a secret key, so only someone who has the key can produce it." />
      <div className="px-5 pb-5 space-y-4">
        <DataInput value={msg} onChange={setMsg} />
        <div className="grid sm:grid-cols-2 gap-3">
          <div><Label htmlFor="h-a">Algorithm</Label><Select id="h-a" value={algo} onChange={(e) => setAlgo(e.target.value)}>{["sha256", "sha384", "sha512", "sha3_256", "sha1", "md5"].map((a) => <option key={a} value={a}>{a.replace("_", "-").toUpperCase()}{a === "sha1" || a === "md5" ? " (broken, for comparison only)" : ""}</option>)}</Select></div>
          <div><Label htmlFor="h-k" hint="optional, makes it an HMAC">Secret key</Label><Input id="h-k" value={key} onChange={(e) => setKey(e.target.value)} autoComplete="off" /></div>
        </div>
        <Button variant="primary" loading={h.isPending} disabled={!canAct || empty(msg)} onClick={() => h.mutate()}>{key ? "Compute HMAC" : "Compute hash"}</Button>
        {h.data && <div role="status"><GroupLabel>{h.data.hmac ? "HMAC" : "Hash"} of {h.data.bytes.toLocaleString()} bytes</GroupLabel><code className="block rounded-lg border border-line bg-surface2 px-3 py-2 text-xs break-all">{h.data.hex}</code></div>}
      </div>
    </Card>
  );
}
