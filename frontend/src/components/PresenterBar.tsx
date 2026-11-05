// biome-ignore-all lint/suspicious/noArrayIndexKey: these lists are built in place and never reordered or filtered while shown, and their items have no identity of their own, so the position is the key
import { Pause, Play, SkipForward, X } from "lucide-react";
import { useEffect } from "react";
import { presenter, usePresenter } from "../lib/presenter";
import { cx } from "./ui";

/** The small control strip shown while presenter mode runs. Space pauses, Esc ends it. */
export function PresenterBar() {
  const s = usePresenter();
  useEffect(() => {
    if (!s.running) return;
    const key = (e: KeyboardEvent) => {
      if (e.target instanceof HTMLElement && /^(INPUT|TEXTAREA|SELECT)$/.test(e.target.tagName)) return;
      if (e.key === "Escape") presenter.stop(); else if (e.key === " ") { e.preventDefault(); presenter.pause(); }
    };
    window.addEventListener("keydown", key, true);
    return () => window.removeEventListener("keydown", key, true);
  }, [s.running]);
  if (!s.running) return null;
  return (
    <section aria-label="Presenter controls" className="fixed bottom-4 left-1/2 -translate-x-1/2 z-[95] w-[min(560px,calc(100vw-24px))] rounded-xl border border-line bg-surface shadow-lg px-4 py-3">
      <div className="flex items-center gap-3">
        <div className="min-w-0 flex-1"><div className="text-[11px] text-muted num">Presenting · part {s.seg + 1} of {s.total}{s.paused ? " · paused" : ""}</div><div className="text-sm font-medium truncate">{s.label}</div></div>
        <button type="button" onClick={presenter.pause} aria-label={s.paused ? "Resume" : "Pause"} className="size-8 grid place-items-center rounded-lg hover:bg-surface2">{s.paused ? <Play size={15} /> : <Pause size={15} />}</button>
        <button type="button" onClick={presenter.skip} aria-label="Skip to next part" className="size-8 grid place-items-center rounded-lg hover:bg-surface2"><SkipForward size={15} /></button>
        <button type="button" onClick={presenter.stop} aria-label="End presentation" className="size-8 grid place-items-center rounded-lg hover:bg-surface2 text-muted hover:text-crit"><X size={15} /></button>
      </div>
      <div className="flex gap-1 mt-2.5" aria-hidden>{Array.from({ length: s.total }, (_, i) => <span key={i} className={cx("h-1 flex-1 rounded-full", i <= s.seg ? "bg-brand" : "bg-line")} />)}</div>
    </section>
  );
}
