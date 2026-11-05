import { useEffect, useState } from "react";
import { listenPresenter, PARTS, type PresenterState } from "../lib/presenter";

const mmss = (ms: number) => `${Math.floor(ms / 60000)}:${String(Math.floor((ms % 60000) / 1000)).padStart(2, "0")}`;

/** Opened in its own window beside the shared screen. Shows what is playing, the talking points, what is next and the running time. */
export default function PresenterNotes() {
  const [s, setS] = useState<PresenterState | null>(null);
  const [now, setNow] = useState(Date.now());
  useEffect(() => listenPresenter(setS), []);
  useEffect(() => { const t = window.setInterval(() => setNow(Date.now()), 1000); return () => window.clearInterval(t); }, []);
  useEffect(() => { document.title = "Speaker notes · Aegis"; }, []);
  const idx = s?.running ? PARTS.findIndex((p) => p.label === s.label) : -1;
  const nextPart = idx >= 0 ? PARTS[idx + 1] : undefined;
  return (
    <main className="min-h-full bg-bg text-ink p-6 max-w-2xl mx-auto space-y-5">
      <h1 className="text-lg font-semibold tracking-tight">Speaker notes</h1>
      {!s?.running ? (
        <p className="text-sm text-muted leading-relaxed">Nothing is presenting. Keep this window open, then press <span className="font-medium text-ink">Start presenting</span> in the main window. This window follows it, and the audience never sees it.</p>
      ) : (
        <>
          <div className="flex items-baseline justify-between gap-4"><div className="text-xs text-muted num">Part {s.seg + 1} of {s.total}{s.paused ? " · paused" : ""}</div><div className="text-2xl font-semibold num" role="timer" aria-label="Elapsed time">{mmss(now - s.startedAt)}</div></div>
          <section className="rounded-xl border border-line p-5"><h2 className="text-base font-semibold">{s.label}</h2><p className="text-sm text-muted leading-relaxed mt-2">{s.note}</p></section>
          {nextPart && <p className="text-xs text-muted">Next: <span className="text-ink">{nextPart.label}</span></p>}
        </>
      )}
    </main>
  );
}
