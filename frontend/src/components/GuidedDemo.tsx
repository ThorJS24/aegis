import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowRight, Check, Circle, Loader2, Minus, Play, X } from "lucide-react";
import { Link } from "react-router";
import { get, post } from "../lib/api";
import type { StoryState, StoryStep } from "../lib/live";
import { Badge, Button, cx, Drawer, Skeleton, useToast } from "./ui";

const ICON: Record<StoryStep["status"], React.ReactNode> = {
  waiting: <Circle size={16} className="text-muted" />, running: <Loader2 size={16} className="animate-spin text-brand" />, done: <Check size={16} className="text-low" strokeWidth={3} />,
  skipped: <Minus size={16} className="text-muted" />, failed: <X size={16} className="text-crit" strokeWidth={3} />,
};

/** Runs a phishing-to-exfiltration attack through the real pipeline and narrates each consequence as it appears. */
export function GuidedDemo({ open, onClose, canRun }: { open: boolean; onClose: () => void; canRun: boolean }) {
  const qc = useQueryClient();
  const toast = useToast();
  const { data } = useQuery({ queryKey: ["story"], queryFn: () => get<StoryState>("/api/demo/story"), enabled: open });
  const start = useMutation({
    mutationFn: () => post<StoryState>("/api/demo/story"),
    onSuccess: (r) => qc.setQueryData(["story"], r), onError: (e) => toast((e as Error).message, "error"),
  });
  const steps = data?.steps ?? [];
  const finished = steps.length > 0 && !data?.running;
  return (
    <Drawer open={open} onClose={onClose} title="Guided attack demo" width={520}
      sub="A real phishing-to-data-theft attack, run through the same detection, incident, legal and risk code as everything else. Each step reports what actually happened.">
      {!data ? <Skeleton className="h-64" /> : (
        <div className="space-y-5">
          {!data.running && (
            <div className="flex flex-wrap items-center gap-3">
              <Button variant="primary" icon={<Play size={14} />} loading={start.isPending} disabled={!canRun} onClick={() => start.mutate()}>{finished ? "Run it again" : "Start the demo"}</Button>
              <span className="text-xs text-muted">{canRun ? "Takes about 15 seconds. Everything it creates is marked simulated." : "Analysts and administrators can run it; you can watch."}</span>
            </div>
          )}
          {steps.length === 0 ? (
            <p className="text-sm text-muted leading-relaxed">Nothing has run yet. Open the Overview, SIEM and Incidents pages in other tabs if you like: they update by themselves while it runs.</p>
          ) : (
            <ol className="space-y-1" aria-label="Demo steps">
              {steps.map((s, i) => (
                <li key={s.key} className={cx("flex gap-3 rounded-xl p-3 transition-colors", s.status === "running" && "bg-brand/5", s.status === "waiting" && "opacity-60")}>
                  <span className="mt-0.5 shrink-0" aria-hidden>{ICON[s.status]}</span>
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-2 flex-wrap"><span className="text-sm font-medium">{i + 1}. {s.title}</span>{s.status === "skipped" && <Badge>Skipped</Badge>}{s.status === "failed" && <Badge tone="crit">Failed</Badge>}<span className="sr-only">{s.status}</span></div>
                    {s.text && <p className="text-sm text-muted mt-1 leading-relaxed">{s.text}</p>}
                    {s.link && s.status !== "waiting" && <Link to={s.link} onClick={onClose} className="inline-flex items-center gap-1 text-xs text-brand hover:underline mt-1.5">Look at it <ArrowRight size={12} /></Link>}
                  </div>
                </li>
              ))}
            </ol>
          )}
          <p className="text-xs text-muted leading-relaxed">Want each step explained, with the cause and what would have stopped it? <Link to="/learn?lesson=phishing" onClick={onClose} className="text-brand hover:underline">Open the phishing lesson in the Walkthrough</Link>.</p>
          {finished && <p className="text-xs text-muted leading-relaxed border-t border-line pt-4">Finished. To clear what the demo created, use Settings, Data and demo, Reset simulated data.</p>}
        </div>
      )}
    </Drawer>
  );
}
