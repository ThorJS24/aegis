import { useQuery } from "@tanstack/react-query";
import { CheckCircle2, ShieldAlert, Siren } from "lucide-react";
import { useParams } from "react-router";
import { Ring, Skeleton, cx } from "../components/ui";
import { useNow } from "../lib/state";
import { ApiError } from "../lib/api";

interface Pub {
  organisation: string | null; generated: number; state: "clear" | "attention" | "incident"; posture: number; band: string; maturity_level: number; assessed_pct: number;
  incident_in_progress: boolean; checks: { passing: number; attention: number; total: number }; audit_trail_intact: boolean; note: string;
}

const STATE = {
  clear: { title: "All clear", text: "No security incident is open and every self-check is passing.", icon: <CheckCircle2 size={30} className="text-low" />, ring: "border-low/40 bg-low/5" },
  attention: { title: "Attention needed", text: "No incident is open, but a self-check needs attention.", icon: <ShieldAlert size={30} className="text-med" />, ring: "border-med/40 bg-med/5" },
  incident: { title: "Incident in progress", text: "A security incident is being handled.", icon: <Siren size={30} className="text-crit" />, ring: "border-crit/40 bg-crit/5" },
} as const;

/** The only page that needs no sign-in: reachable only through the secret link an administrator created. */
export default function PublicStatus() {
  const { token } = useParams();
  const now = useNow(1000);
  const { data, error, isLoading } = useQuery({
    queryKey: ["public-status", token], retry: false, refetchInterval: 30_000,
    queryFn: async () => {
      const r = await fetch(`/api/public/status/${encodeURIComponent(token ?? "")}`);
      if (!r.ok) throw new ApiError("not available", r.status);
      return (await r.json()) as Pub;
    },
  });
  return (
    <main className="min-h-full grid place-items-center p-4">
      <div className="w-full max-w-xl space-y-4">
        {isLoading ? <Skeleton className="h-72" /> : error || !data ? (
          <div className="card p-8 text-center"><h1 className="text-xl font-semibold">This page is not available</h1><p className="text-sm text-muted mt-2">The link may have been replaced, or the page switched off.</p></div>
        ) : (
          <>
            <header className="px-1"><div className="text-xs text-muted">Security status</div><h1 className="text-2xl font-semibold tracking-tight">{data.organisation ?? "Organisation"}</h1></header>
            <section aria-live="polite" className={cx("rounded-2xl border p-6 flex items-center gap-4", STATE[data.state].ring)}>
              {STATE[data.state].icon}
              <div><h2 className="text-lg font-semibold">{STATE[data.state].title}</h2><p className="text-sm text-muted mt-0.5">{STATE[data.state].text}</p></div>
            </section>
            <section className="card p-6 grid sm:grid-cols-[auto_1fr] gap-6 items-center">
              <Ring value={data.posture} size={110} stroke={9}><div><div className="text-3xl font-semibold num">{data.posture}</div><div className="text-xs text-muted">of 100</div></div></Ring>
              <dl className="grid grid-cols-2 gap-x-6 gap-y-3 text-sm">
                <div><dt className="text-xs text-muted">Overall</dt><dd className="font-medium capitalize">{data.band}</dd></div>
                <div><dt className="text-xs text-muted">Maturity</dt><dd className="font-medium">Level {data.maturity_level} of 5</dd></div>
                <div><dt className="text-xs text-muted">Controls assessed</dt><dd className="font-medium">about {data.assessed_pct}%</dd></div>
                <div><dt className="text-xs text-muted">Automatic checks</dt><dd className="font-medium">{data.checks.passing} of {data.checks.total} passing</dd></div>
                <div><dt className="text-xs text-muted">Activity log</dt><dd className="font-medium">{data.audit_trail_intact ? "Intact" : "Needs review"}</dd></div>
              </dl>
            </section>
            <p className="text-xs text-muted px-1">Updated {Math.max(0, Math.round(now - data.generated))} seconds ago, refreshed every 30 seconds. {data.note}</p>
          </>
        )}
      </div>
    </main>
  );
}
