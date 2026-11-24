import { useQuery } from "@tanstack/react-query";
import { ExternalLink, X } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { Link } from "react-router";
import { get } from "../lib/api";
import { ALL_ATTACK_DETAILS, type AttackDetails } from "../lib/callouts";
import { ago, sevBand } from "../lib/format";
import { LESSONS } from "../lib/lessons";
import type { Alert } from "../lib/types";
import { loadChoices } from "./DetailsMenu";
import { Stage } from "./LessonPlayer";
import { Badge, bandTone, Button, Card } from "./ui";

export interface Run { scenario: string; label: string; at: number; targets: string[] }

/**
 * What happens when an attack is started from the simulator: the walkthrough picture of that attack plays on a loop, and next to it the real alerts the
 * detection engine raises, as they arrive. The picture is the teaching version; the list on the right is the live system answering.
 */
export default function AttackRun({ run, onClose }: { run: Run; onClose: () => void }) {
  const lesson = LESSONS.find((l) => l.scenario === run.scenario);
  const [idx, setIdx] = useState(0);
  const details = useMemo<AttackDetails>(() => loadChoices("aegis:attack-details", ALL_ATTACK_DETAILS), []);
  useEffect(() => {
    if (!lesson) return;
    const t = setInterval(() => setIdx((i) => (i + 1) % lesson.phases.length), 2800);
    return () => clearInterval(t);
  }, [lesson]);
  const alerts = useQuery({ queryKey: ["alerts", "live", run.at], queryFn: () => get<Alert[]>("/api/siem/alerts?status=&limit=60"), refetchInterval: 2000 });
  const mine = (alerts.data ?? []).filter((a) => a.sim && a.ts >= run.at / 1000 - 3).slice(0, 5);
  const allFlows = useMemo(() => {
    const seen = new Set<string>();
    return (lesson?.phases ?? []).flatMap((p) => p.flows).filter((f) => { const k = `${f.from}>${f.to}`; if (seen.has(k)) return false; seen.add(k); return true; });
  }, [lesson]);
  const phase = lesson?.phases[idx];
  return (
    <Card className="p-4 space-y-3" aria-live="polite">
      <div className="flex items-center gap-2 flex-wrap">
        <h3 className="text-sm font-semibold">Running: {run.label}</h3>
        <Badge tone={mine.length ? "high" : "neutral"} dot>{mine.length ? `Aegis raised ${mine.length} alert${mine.length === 1 ? "" : "s"}` : "Waiting for the first alert"}</Badge>
        <span className="text-xs text-muted">{run.targets.length ? `against ${run.targets.length} node${run.targets.length === 1 ? "" : "s"}` : "against the whole organisation"}</span>
        <Button size="sm" variant="ghost" className="ml-auto" icon={<X size={14} />} onClick={onClose} aria-label="Close this run">Close</Button>
      </div>
      <div className="grid lg:grid-cols-[minmax(0,1.5fr)_minmax(0,1fr)] gap-4 items-start">
        <div className="min-w-0 rounded-lg border border-line p-2">
          {lesson && phase ? (
            <>
              <Stage nodes={lesson.nodes} phase={phase} defended={false} allFlows={allFlows} lesson={lesson} details={details} />
              <p className="px-1 pt-1 text-xs text-muted"><span className="font-medium text-ink">Step {idx + 1} of {lesson.phases.length}: {phase.title}.</span> {phase.text}</p>
            </>
          ) : <p className="p-4 text-sm text-muted">There is no walkthrough picture for this scenario yet. The alerts on the right are still live.</p>}
        </div>
        <div className="min-w-0">
          <div className="text-xs font-medium text-muted mb-1.5">What the detection engine says</div>
          {mine.length === 0 ? (
            <p className="text-sm text-muted leading-relaxed">Events are being injected now. Alerts usually appear within a few seconds.</p>
          ) : (
            <ul className="space-y-2">
              {mine.map((a) => (
                <li key={a.id} className="rounded-lg border border-line p-2.5 row-in">
                  <div className="flex items-center gap-2 flex-wrap"><Badge tone={bandTone(sevBand(a.severity))}>{sevBand(a.severity)}</Badge><span className="text-sm font-medium">{a.title}</span></div>
                  <div className="text-xs text-muted mt-1 num">{a.technique} · {a.entity} · {ago(a.ts)}</div>
                </li>
              ))}
            </ul>
          )}
          <Link to="/siem" className="inline-flex items-center gap-1 text-xs text-brand hover:underline mt-3">Open the SIEM<ExternalLink size={11} /></Link>
        </div>
      </div>
    </Card>
  );
}
