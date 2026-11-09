import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ExternalLink, ShieldQuestion } from "lucide-react";
import { get } from "../lib/api";
import { dateTime } from "../lib/format";
import { useAuth } from "../lib/state";
import type { IpRep, Service } from "../lib/types";
import { Badge, Button, useToast } from "./ui";

/** True for a public IPv4 address. Private and reserved ranges are never sent to an outside service, and the server refuses them too. */
export function isPublicIp(ip?: string | null): ip is string {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(ip ?? "");
  if (!m) return false;
  const [a, b, c, d] = m.slice(1).map(Number);
  if ([a, b, c, d].some((n) => n > 255)) return false;
  return !(a === 0 || a === 10 || a === 127 || a >= 224 || (a === 100 && b >= 64 && b <= 127) || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 192 && b === 0 && c === 2) || (a === 198 && (b === 18 || b === 19)) || (a === 198 && b === 51 && c === 100) || (a === 203 && b === 0 && c === 113));
}

/** Asks AbuseIPDB (through the server, with its key) what the community knows about an address. Shown only when there is a key and the address is public. */
export function IpReputation({ ip }: { ip?: string | null }) {
  const toast = useToast();
  const qc = useQueryClient();
  const me = useAuth().data;
  const { data: svc } = useQuery({ queryKey: ["integrations"], queryFn: () => get<{ services: Service[] }>("/api/integrations"), staleTime: 60_000 });
  const on = svc?.services.find((s) => s.id === "abuseipdb")?.configured;
  const check = useMutation({
    mutationFn: (refresh: boolean) => get<IpRep>(`/api/intel/ip/${ip}${refresh ? "?refresh=true" : ""}`),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["integrations"] }), onError: (e) => toast((e as Error).message, "error"),
  });
  if (!on || !isPublicIp(ip) || !me || me.role === "viewer") return null;
  const r = check.data;
  const tone = !r?.found ? "neutral" : (r.score ?? 0) >= 75 ? "crit" : (r.score ?? 0) >= 25 ? "high" : "low";
  return (
    <div className="rounded-xl border border-line p-3 space-y-2">
      <div className="flex items-center justify-between gap-3">
        <div className="text-xs text-muted flex items-center gap-1.5"><ShieldQuestion size={14} aria-hidden />IP reputation (AbuseIPDB)</div>
        <Button size="sm" loading={check.isPending} onClick={() => check.mutate(false)}>{r ? "Check again" : "Check IP reputation"}</Button>
      </div>
      {r?.found && (
        <div className="text-sm space-y-1">
          <div className="flex flex-wrap items-center gap-2"><Badge tone={tone}>Abuse score {r.score}</Badge><span className="num">{r.reports} report{r.reports === 1 ? "" : "s"} in 90 days</span>{r.tor && <Badge tone="high">Tor exit</Badge>}</div>
          <div className="text-muted break-words">{[r.country, r.isp, r.usage].filter(Boolean).join(" · ")}{r.last_reported ? ` · last reported ${dateTime(Date.parse(r.last_reported) / 1000)}` : ""}</div>
          <a href={r.link} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 text-brand hover:underline">Open on AbuseIPDB <ExternalLink size={12} aria-hidden /></a>
        </div>
      )}
    </div>
  );
}
