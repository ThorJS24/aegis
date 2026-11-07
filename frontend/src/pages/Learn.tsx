import { Check, Compass, Download, ExternalLink, Layers, Monitor, Network, Play, Radar, StickyNote } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { useSearchParams } from "react-router";
import { LessonPlayer } from "../components/LessonPlayer";
import { Badge, Button, Card, cx, PageHeader } from "../components/ui";
import { PARTS, partSeconds, presenter } from "../lib/presenter";
import { buildCoverageLayer, LESSONS } from "../lib/lessons";
import { TOURS, tourStore } from "../lib/tours";
import type { Me } from "../lib/types";

const ICON = { compass: Compass, network: Network, layers: Layers, radar: Radar } as const;

/** The walkthrough hub: guided tours of the product, and one animated lesson for every kind of attack Aegis can detect. */
export default function Learn({ me }: { me: Me }) {
  const [sp, setSp] = useSearchParams();
  const lessonId = sp.get("lesson") ?? LESSONS[0].id;
  const lesson = LESSONS.find((l) => l.id === lessonId) ?? LESSONS[0];
  const [pick, setPick] = useState<Set<string>>(() => new Set(PARTS.filter((p) => !p.live).map((p) => p.id)));
  const chosen = PARTS.filter((p) => pick.has(p.id) && (!p.live || me.role !== "viewer"));
  const phasesOf = (id: string, defended: boolean) => { const l = LESSONS.find((x) => x.id === id); return l ? (defended ? l.defended.phases : l.phases).length : 5; };
  const seconds = (p: (typeof PARTS)[number]) => partSeconds(p, phasesOf);
  const secs = chosen.reduce((t, p) => t + seconds(p), 0);
  const start = () => {
    const live = chosen.some((p) => p.live);
    if (live && !confirm("This part runs a real simulated attack. It adds simulated events, alerts and an incident to this installation's data. They are labelled Simulated and can be removed under Settings, Reset demo data. Continue?")) return;
    presenter.start({ only: chosen.map((p) => p.id), live });
  };
  // biome-ignore lint/correctness/useExhaustiveDependencies: sp is a trigger: the effect re-runs when it changes and does not read the value
  const done = useMemo(() => new Set(tourStore.finished()), [sp]); // eslint-disable-line react-hooks/exhaustive-deps
  const coverage = useMemo(() => buildCoverageLayer(LESSONS), []);
  const downloadCoverage = () => {
    const blob = new Blob([JSON.stringify(coverage, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url; a.download = "aegis-walkthrough-coverage.json"; a.click();
    URL.revokeObjectURL(url);
  };

  useEffect(() => {
    const t = sp.get("tour");
    if (t && TOURS.some((x) => x.id === t)) { setSp((p) => { p.delete("tour"); return p; }, { replace: true }); window.setTimeout(() => tourStore.start(t), 250); }
  }, [sp, setSp]);

  return (
    <div className="space-y-8">
      <PageHeader title="Walkthrough" sub="Learn Aegis by using it. Guided tours point at the real screens; each attack lesson plays out a cause, the damage, what Aegis sees and what would have stopped it." />

      <Card className="p-5">
        <div className="flex flex-wrap items-start gap-4">
          <span className="size-9 rounded-lg bg-surface2 grid place-items-center text-muted shrink-0"><Monitor size={18} /></span>
          <div className="flex-1 min-w-64"><div className="font-semibold text-sm">Presenter mode</div><p className="text-xs text-muted mt-0.5 leading-relaxed">Plays the product as a hands-off demo: tours, an attack and its defence, your network under attack, the tech stack. Pick the parts you want. Space pauses, Esc ends it. Speaker notes open in a second window that the audience does not see.</p></div>
          <div className="flex flex-wrap items-center gap-2">
            <Button variant="ghost" size="sm" icon={<StickyNote size={14} />} onClick={() => window.open("/presenter-notes", "aegis-notes", "width=540,height=680")}>Speaker notes</Button>
            <Button variant="primary" icon={<Play size={14} />} disabled={chosen.length === 0} onClick={() => start()}>Start presenting · about {Math.max(1, Math.round(secs / 60))} min</Button>
          </div>
        </div>
        <fieldset className="mt-4 grid sm:grid-cols-2 lg:grid-cols-3 gap-x-6 gap-y-1.5"><legend className="sr-only">Parts to play</legend>
          {PARTS.filter((p) => !p.live || me.role !== "viewer").map((p) => (
            <label key={p.id} className="flex items-center gap-2 text-xs"><input type="checkbox" checked={pick.has(p.id)} onChange={() => setPick((s) => { const n = new Set(s); n.has(p.id) ? n.delete(p.id) : n.add(p.id); return n; })} /><span className={p.live ? "text-ink" : "text-muted"}>{p.label}{p.live && " (creates simulated alerts and an incident)"}</span><span className="ml-auto text-muted num">{seconds(p)}s</span></label>
          ))}
        </fieldset>
      </Card>

      <section aria-labelledby="tours-h">
        <h2 id="tours-h" className="text-sm font-semibold mb-3">Guided tours</h2>
        <div className="grid md:grid-cols-3 gap-4">
          {TOURS.map((t) => {
            const I = ICON[t.icon];
            return (
              <Card key={t.id} className="p-5 flex flex-col">
                <div className="flex items-center gap-3"><span className="size-9 rounded-lg bg-surface2 grid place-items-center text-muted"><I size={18} /></span>
                  <div className="min-w-0"><div className="font-semibold text-sm">{t.title}</div><div className="text-xs text-muted num">{t.steps.length} steps · about {t.minutes} min</div></div>
                  {done.has(t.id) && <Badge tone="low" className="ml-auto"><Check size={12} />Done</Badge>}
                </div>
                <p className="text-sm text-muted leading-relaxed mt-3 flex-1">{t.blurb}</p>
                <Button className="mt-4 self-start" variant="primary" size="sm" icon={<Play size={13} />} onClick={() => tourStore.start(t.id)}>{done.has(t.id) ? "Take it again" : "Start tour"}</Button>
              </Card>
            );
          })}
        </div>
      </section>

      <section aria-labelledby="lessons-h" className="space-y-4">
        <div className="flex items-baseline justify-between gap-4"><h2 id="lessons-h" className="text-sm font-semibold">Attack lessons</h2><span className="text-xs text-muted">{LESSONS.length} lessons, {LESSONS.filter((l) => l.scenario).length} with a live simulator scenario</span></div>

        <Card className="p-4">
          <div className="flex items-start justify-between gap-4 flex-wrap">
            <div className="flex items-center gap-3">
              <span className="size-9 rounded-lg bg-surface2 grid place-items-center text-muted shrink-0"><Radar size={18} /></span>
              <div>
                <div className="font-semibold text-sm">ATT&amp;CK coverage, across every lesson</div>
                <p className="text-xs text-muted mt-0.5 leading-relaxed max-w-prose">{coverage.techniques.length} distinct techniques across all {LESSONS.length} lessons, not just one at a time — the view every real breach-and-attack-simulation platform leads with. Teaching coverage, not validated detection: each lesson's own page says which of its techniques have a live Aegis rule.</p>
              </div>
            </div>
            <div className="flex items-center gap-2 shrink-0">
              <Button variant="ghost" size="sm" icon={<Download size={13} />} onClick={downloadCoverage}>Download layer</Button>
              <a href="https://mitre-attack.github.io/attack-navigator/" target="_blank" rel="noreferrer" className="inline-flex items-center gap-1.5 text-xs text-brand hover:underline px-2">Open Navigator<ExternalLink size={11} /></a>
            </div>
          </div>
        </Card>

        <div className="grid grid-cols-2 md:grid-cols-4 gap-2" role="tablist" aria-label="Attack lessons">
          {LESSONS.map((l, i) => (
            <button type="button" key={l.id} role="tab" aria-selected={l.id === lesson.id} onClick={() => setSp({ lesson: l.id }, { replace: true })}
              className={cx("text-left rounded-xl border p-3 transition-colors", l.id === lesson.id ? "border-brand bg-brand/5" : "border-line bg-surface hover:bg-surface2")}>
              <div className="text-[11px] text-muted num">{String(i + 1).padStart(2, "0")}</div>
              <div className="text-[13px] font-medium leading-tight mt-0.5">{l.title}</div>
            </button>
          ))}
        </div>
        <LessonPlayer lesson={lesson} canRun={me.role !== "viewer"} />
      </section>
    </div>
  );
}
