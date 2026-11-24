import { type MutableRefObject, useEffect, useReducer, useRef } from "react";
import { worldAt } from "../lib/protocoldetails";
import type { KeyStage, Pkt, Protocol } from "../lib/protocolkit";
import type { Playback } from "./ProtocolStage";
import { cx } from "./ui";

const DEFAULT_LABELS: [string, string, string] = ["no keys", "keys agreed", "encrypted"];

/** True when a lesson says anything about key agreement, so the meter is worth showing. */
export const hasKeys = (proto: Protocol, packets: Pkt[]) => proto.initial?.keys !== undefined || packets.some((p) => p.after?.keys !== undefined);

/**
 * How far the secure channel has got: nothing agreed, keys agreed, traffic encrypted. It sits over the diagram and lights up the moment a
 * handshake packet lands, so the instant encryption switches on is something you can see rather than something the text says.
 */
export function KeyMeter({ proto, packets, mref, still }: { proto: Protocol; packets: Pkt[]; mref: MutableRefObject<Playback>; still: boolean }) {
  const [, tick] = useReducer((x: number) => x + 1, 0);
  const shown = useRef<KeyStage | -1>(-1);
  const stageNow = () => { const s = mref.current; return worldAt(proto.initial, packets, s.pos, s.t >= 1 || still).keys; };
  // biome-ignore lint/correctness/useExhaustiveDependencies: stageNow only reads refs and the lesson, and the player remounts this for each lesson
  useEffect(() => {
    let raf = 0;
    const loop = () => { raf = requestAnimationFrame(loop); const k = stageNow(); if (k !== shown.current) { shown.current = k; tick(); } };
    raf = requestAnimationFrame(loop);
    return () => cancelAnimationFrame(raf);
  }, []);
  const stage = stageNow(), labels = proto.keyLabels ?? DEFAULT_LABELS;
  return (
    <div className="absolute left-3 top-3 z-10 pointer-events-none rounded-lg border border-line bg-surface/95 px-3 py-2 shadow-sm" role="status" aria-label={`Key progress: ${labels[stage]}`}>
      <div className="text-[10px] font-semibold text-muted mb-1.5">Key progress</div>
      <ol className="flex items-center gap-1.5">
        {labels.map((label, i) => (
          <li key={label} className="flex items-center gap-1.5">
            {i > 0 && <span className={cx("h-px w-4 transition-colors duration-300", i <= stage ? "bg-brand" : "bg-line")} />}
            <span className={cx("size-2.5 rounded-full border transition-colors duration-300", i <= stage ? "bg-brand border-brand" : "border-line bg-surface")} />
            <span className={cx("text-[11px] transition-colors duration-300", i === stage ? "font-semibold text-ink" : i < stage ? "text-ink" : "text-muted")}>{label}</span>
          </li>
        ))}
      </ol>
    </div>
  );
}
