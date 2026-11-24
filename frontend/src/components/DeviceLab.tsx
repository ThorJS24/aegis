// biome-ignore-all lint/suspicious/noArrayIndexKey: these lists are built in place and never reordered or filtered while shown, and their items have no identity of their own, so the position is the key
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { animate } from "motion/react";
import { ArrowUpCircle, Check, Crosshair, ShieldAlert, TerminalSquare, X } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { get, post } from "../lib/api";
import { cpeOf, links, profileOf, type Comp, type Ctx } from "../lib/devices";
import { type Led } from "./DeviceGlyph";
import { IsoIcon, isoKindFor } from "./IsoDevice";
import { Terminal } from "./Terminal";
import { NodeAttack } from "./AttackPanel";
import { Provenance } from "./Provenance";
import { Badge, bandTone, Button, cx, Tabs, useToast } from "./ui";

type Sub = "overview" | "firmware" | "console" | "attack";
const SUGGEST: Record<string, string[]> = {
  netos: ["enable", "sh ip int br", "show running-config", "show access-lists", "audit"],
  linux: ["ls -la", "ss -tlnp", "cat /opt/app/config.yml", "cat /var/log/auth.log | grep Failed", "ping -c 3 fw", "audit"],
  sql: ["sudo mysql", "ss -tlnp", "cat /opt/app/config.yml | grep password", "df -h", "audit"],
  windows: ["ipconfig", "netstat -an", "tasklist", "dir", "audit"],
  cloud: ["aws s3 ls", "aws s3api get-bucket-acl --bucket student-records", "aws iam get-account-summary", "audit"],
  gateway: ["gw status", "gw tail", "audit"], attacker: ["nmap all", "nmap -sV all", "help"],
};
const STATE_TONE = { ok: "low", old: "med", vuln: "crit" } as const;
const STATE_TEXT = { ok: "Current", old: "Outdated", vuln: "Vulnerable" } as const;

/** The panel that opens when you select a device on the network map: what it is, what it runs, and a console into it. */
export function DeviceLab({ ctx, canEdit, patched, onPatch, onReset }: { ctx: Ctx; canEdit: boolean; patched: boolean; onPatch: () => void; onReset: () => void }) {
  const [sub, setSub] = useState<Sub>("overview");
  const p = useMemo(() => profileOf(ctx, patched), [ctx, patched]);
  const mine = ctx.findings.filter((f) => f.nodes.includes(ctx.node.id));
  const led: Led = ctx.node.kind === "internet" ? "warn" : p.legacy ? (mine.some((f) => f.severity === "critical") ? "crit" : "warn") : "ok";
  const { inb, out } = useMemo(() => links(ctx), [ctx]);
  // biome-ignore lint/correctness/useExhaustiveDependencies: ctx.node.id is a trigger: the effect re-runs when it changes and does not read the value
  useEffect(() => { setSub("overview"); }, [ctx.node.id]);

  return (
    <div>
      <div data-tour="device-hero" className="flex items-center gap-4 p-5 border-b border-line">
        <div className="h-[104px] w-[132px] rounded-xl bg-surface2 grid place-items-center overflow-hidden shrink-0"><IsoIcon kind={isoKindFor(ctx.node.kind, ctx.node.label)} size={92} led={led === "crit" || led === "warn" ? "bad" : "off"} /></div>
        <div className="min-w-0">
          <div className="font-semibold leading-tight truncate">{ctx.node.label}</div>
          <div className="text-xs text-muted mt-0.5">{ctx.kinds[ctx.node.kind] ?? ctx.node.kind} · {ctx.zones[ctx.node.zone] ?? ctx.node.zone}</div>
          <div className="mt-2 flex flex-wrap gap-1.5">
            <Provenance kind="teaching" />
            {ctx.node.kind === "internet" ? <Badge tone="high">Untrusted network</Badge> : p.legacy ? <Badge tone="crit" dot>Legacy firmware</Badge> : <Badge tone="low" dot>Firmware current</Badge>}
            {p.services.some((s) => s.exposed) && <Badge tone="crit">Reachable from internet</Badge>}
          </div>
        </div>
      </div>
      <div data-tour="device-tabs" className="px-3"><Tabs value={sub} onChange={setSub} tabs={[{ id: "overview", label: "Overview" }, { id: "firmware", label: "Firmware", count: p.components.filter((c) => c.state !== "ok").length || undefined }, { id: "console", label: <span className="inline-flex items-center gap-1.5"><TerminalSquare size={13} />Console</span> }, ...(ctx.node.kind === "internet" ? [] : [{ id: "attack" as Sub, label: <span className="inline-flex items-center gap-1.5"><Crosshair size={13} />Attack</span> }])]} /></div>

      {sub === "overview" && (
        <div className="p-5 space-y-5">
          <dl className="grid grid-cols-2 gap-x-4 gap-y-3 text-xs">
            {([["Hostname", p.hostname], ["Address", p.ip], ["Hardware", `${p.vendor} ${p.model}`], ["Serial", p.serial], ["MAC", p.mac], ["Uptime", p.uptime]] as const).map(([k, v]) => (
              <div key={k} className="min-w-0"><dt className="text-muted">{k}</dt><dd className="font-mono mt-0.5 truncate" title={v}>{v}</dd></div>
            ))}
          </dl>
          {mine.length > 0 && (
            <section>
              <h4 className="text-sm font-semibold mb-2 flex items-center gap-2"><ShieldAlert size={14} className="text-crit" />Why Aegis flagged it</h4>
              <ul className="space-y-2">{mine.map((f, i) => <li key={i} className="rounded-lg border border-line p-3"><div className="flex items-center gap-2"><Badge tone={bandTone(f.severity)} className="capitalize">{f.severity}</Badge><span className="text-xs font-medium">{f.title}</span></div><p className="text-xs text-muted mt-1.5 leading-relaxed">{f.fix}</p></li>)}</ul>
            </section>
          )}
          <section>
            <h4 className="text-sm font-semibold mb-2">Listening services</h4>
            {p.services.length === 0 ? <p className="text-xs text-muted">Nothing listens on this device.</p> : (
              <ul className="divide-y divide-line rounded-lg border border-line">
                {p.services.map((s) => (
                  <li key={s.port} className="flex items-center gap-3 px-3 py-2 text-xs">
                    <span className="font-mono w-16 shrink-0">{s.proto}/{s.port}</span><span className="w-20 shrink-0">{s.name}</span>
                    <span className="text-muted truncate flex-1" title={s.from.join(", ")}>{s.from.length ? `from ${s.from.join(", ")}` : "local only"}</span>
                    {s.exposed ? <Badge tone="crit">Internet</Badge> : s.risky ? <Badge tone="med">Risky</Badge> : null}
                  </li>
                ))}
              </ul>
            )}
          </section>
          <section>
            <h4 className="text-sm font-semibold mb-2">Connections <span className="text-muted font-normal">({inb.length + out.length})</span></h4>
            <div className="flex flex-wrap gap-1.5">
              {[...out.map((x) => ({ ...x, dir: "to" })), ...inb.map((x) => ({ ...x, dir: "from" }))].map((x, i) => <span key={i} className="inline-flex items-center gap-1.5 h-6 px-2 rounded border border-line text-[11px]"><span className="text-muted">{x.dir}</span>{x.other?.label}{x.e.port ? <span className="font-mono text-muted">{x.e.port}</span> : null}</span>)}
              {inb.length + out.length === 0 && <span className="text-xs text-muted">This device is not connected to anything yet.</span>}
            </div>
          </section>
        </div>
      )}

      {sub === "attack" && <NodeAttack nodeId={ctx.node.id} canAct={canEdit} />}

      {sub === "firmware" && <Firmware ctx={ctx} p={p} canEdit={canEdit} patched={patched} onPatch={onPatch} onReset={onReset} />}

      {sub === "console" && (
        <div className="p-5 space-y-3">
          <Terminal ctx={ctx} profile={p} suggest={SUGGEST[p.family]} height={290} />
          <p className="text-xs text-muted leading-relaxed">A simulated console. Answers come from this device's profile and the map, so they change when you rewire the network or update the firmware.</p>
        </div>
      )}
    </div>
  );
}

function Firmware({ ctx, p, canEdit, patched, onPatch, onReset }: { ctx: Ctx; p: ReturnType<typeof profileOf>; canEdit: boolean; patched: boolean; onPatch: () => void; onReset: () => void }) {
  const [pct, setPct] = useState<number | null>(null);
  const chain = [
    { name: "Bootloader", detail: p.bootloader, ok: p.secureBoot },
    { name: "Kernel", detail: p.components.find((c) => /kernel/i.test(c.name))?.version ?? p.os, ok: p.signedImage },
    { name: "Root filesystem", detail: `${p.os} ${p.version}`, ok: p.signedImage },
    { name: "Services", detail: `${p.services.length} listening`, ok: !p.services.some((s) => s.risky || s.exposed) },
  ];
  const update = () => {
    setPct(0);
    animate(0, 100, { duration: 3.2, ease: "easeInOut", onUpdate: (v) => setPct(Math.round(v)), onComplete: () => { onPatch(); setPct(null); } });
  };
  if (ctx.node.kind === "internet") return <p className="p-5 text-sm text-muted">This is a host you do not control. There is no firmware to manage.</p>;
  return (
    <div className="p-5 space-y-5">
      <div className="rounded-lg border border-line p-4">
        <div className="flex items-start justify-between gap-3">
          <div><div className="text-xs text-muted">Installed image</div><div className="text-base font-semibold mt-0.5">{p.os} {p.version}</div><div className="text-xs text-muted mt-0.5 font-mono">build {p.build} · {p.arch}</div></div>
          {p.legacy ? <Badge tone="crit">Needs update</Badge> : <Badge tone="low">Up to date</Badge>}
        </div>
        {p.legacy && canEdit && pct === null && <Button size="sm" variant="primary" className="mt-3" icon={<ArrowUpCircle size={14} />} onClick={update}>Simulate firmware update</Button>}
        {pct !== null && (
          <div className="mt-3" role="status" aria-live="polite">
            <div className="flex justify-between text-xs text-muted mb-1"><span>{pct < 35 ? "Downloading signed image" : pct < 70 ? "Verifying signature" : pct < 95 ? "Writing to flash" : "Rebooting"}</span><span className="num">{pct}%</span></div>
            <div className="h-1.5 rounded-full bg-surface2 overflow-hidden"><div className="h-full bg-brand" style={{ width: `${pct}%` }} /></div>
          </div>
        )}
        {patched && <p className="text-xs text-low mt-3 flex flex-wrap items-center gap-x-3 gap-y-1"><span className="inline-flex items-center gap-1.5"><Check size={13} />Updated. The change is saved, counted in the network score and written to the audit trail.</span>{canEdit && <button type="button" onClick={onReset} className="text-muted underline underline-offset-2">Put every device back to its original image</button>}</p>}
      </div>

      <section>
        <h4 className="text-sm font-semibold mb-3">Chain of trust at boot</h4>
        <ol className="flex">
          {chain.map((c, i) => (
            <li key={c.name} className="flex-1 min-w-0">
              <div className="flex items-center">
                <span className={cx("size-6 rounded-full grid place-items-center shrink-0", c.ok ? "bg-low/15 text-low" : "bg-crit/15 text-crit")}>{c.ok ? <Check size={13} strokeWidth={3} /> : <X size={13} strokeWidth={3} />}</span>
                {i < chain.length - 1 && <span className={cx("h-0.5 flex-1", c.ok ? "bg-low/40" : "bg-crit/40")} />}
              </div>
              <div className="text-[11px] font-medium mt-1.5 pr-1">{c.name}</div><div className="text-[11px] text-muted truncate pr-1" title={c.detail}>{c.detail}</div>
            </li>
          ))}
        </ol>
        <p className="text-xs text-muted mt-3 leading-relaxed">{p.signedImage ? "Each stage checks the signature of the next before running it, so a tampered image will not start." : "Nothing checks the image before it runs. Anyone who can write to the flash, or push a fake update, owns the device for good."}</p>
      </section>

      <section>
        <h4 className="text-sm font-semibold mb-2">Software inside</h4>
        <ul className="divide-y divide-line rounded-lg border border-line">
          {p.components.map((c) => <CompRow key={c.name} c={c} canEdit={canEdit} device={ctx.node.label} />)}
        </ul>
        <p className="text-[11px] text-muted mt-2 leading-relaxed">Simulated image. Vendors are fictional; each CVE is attached only where that version range is genuinely affected, so you can look it up on the Vulnerabilities page.</p>
      </section>
      {p.flags.length > 0 && (
        <section>
          <h4 className="text-sm font-semibold mb-2">Configuration weaknesses</h4>
          <ul className="list-disc pl-5 text-xs space-y-1.5">{p.flags.map((f) => <li key={f}>{f}</li>)}</ul>
        </section>
      )}
    </div>
  );
}

interface CveResp { total: number; cached: boolean; error: string | null; cves: { id: string; score: number | null; severity: string; published: string; summary: string }[] }

function CompRow({ c, canEdit, device }: { c: Comp; canEdit: boolean; device: string }) {
  const cpe = cpeOf(c);
  const toast = useToast();
  const qc = useQueryClient();
  const look = useMutation({ mutationFn: () => get<CveResp>(`/api/explain/cve?vendor=${cpe![0]}&product=${encodeURIComponent(cpe![1])}&version=${encodeURIComponent(cpe![2])}`), onError: (e) => toast((e as Error).message, "error") });
  const track = useMutation({
    mutationFn: async () => { const r = await post<{ id: number }>("/api/vulns/software", { vendor: cpe![0], product: cpe![1], version: cpe![2], label: `${c.name} ${c.version} on ${device}` }); await post(`/api/vulns/scan/${r.id}`); },
    onSuccess: () => { qc.invalidateQueries({ queryKey: ["software"] }); qc.invalidateQueries({ queryKey: ["findings"] }); toast("Added to the Vulnerabilities register and scanned", "ok"); }, onError: (e) => toast((e as Error).message, "error"),
  });
  const d = look.data;
  return (
    <li className="px-3 py-2.5 text-xs">
      <div className="flex items-center gap-2"><span className="font-medium">{c.name}</span><span className="font-mono text-muted">{c.version}</span><span className="ml-auto"><Badge tone={STATE_TONE[c.state]}>{STATE_TEXT[c.state]}</Badge></span></div>
      <div className="text-muted mt-1">{c.note}{c.cve && <> · <span className="font-mono text-ink">{c.cve}</span></>}</div>
      {cpe && canEdit && (
        <div className="mt-2 flex flex-wrap items-center gap-2">
          <Button size="sm" variant="ghost" className="!h-6 !px-2" loading={look.isPending} onClick={() => look.mutate()}>Look up in NVD</Button>
          {d && d.total > 0 && <Button size="sm" variant="ghost" className="!h-6 !px-2" loading={track.isPending} onClick={() => track.mutate()}>Add to register</Button>}
        </div>
      )}
      {d && (
        <div className="mt-2 rounded-lg bg-surface2 p-2.5 space-y-1.5" role="status">
          {d.error && <p className="text-high">{d.error}</p>}
          {!d.error && d.total === 0 && <p className="text-muted">NVD lists no CVEs for {cpe![1]} {cpe![2]}. It may name this version differently.</p>}
          {d.total > 0 && <p className="font-medium">{d.total} known {d.total === 1 ? "vulnerability" : "vulnerabilities"}{d.cached ? " (cached)" : ""}; highest scores:</p>}
          {d.cves.slice(0, 4).map((v) => <p key={v.id} className="leading-snug"><span className="font-mono">{v.id}</span> <Badge tone={v.severity === "CRITICAL" ? "crit" : v.severity === "HIGH" ? "high" : "med"} className="ml-1 !h-5">{v.score ?? "?"}</Badge><span className="text-muted block mt-0.5">{v.summary.slice(0, 140)}{v.summary.length > 140 ? "…" : ""}</span></p>)}
        </div>
      )}
    </li>
  );
}
