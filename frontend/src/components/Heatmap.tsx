import { cx } from "./ui";
import { bandColor } from "../lib/format";
import type { Band } from "../lib/types";

const cellBand = (score: number): Band => (score >= 16 ? "critical" : score >= 10 ? "high" : score >= 5 ? "medium" : "low");
const IMPACT = ["Severe", "Major", "Moderate", "Minor", "Negligible"];

/** 5x5 likelihood x impact matrix with numbered axes. Each cell shows how many risks sit there. */
export function Heatmap({ cells, selected, onSelect, compact }: {
  cells: { id: string; L: number; I: number }[]; selected?: [number, number] | null; onSelect?: (c: [number, number] | null) => void; compact?: boolean;
}) {
  const count = (L: number, I: number) => cells.filter((c) => c.L === L && c.I === I).length;
  const size = compact ? "h-9" : "h-12";
  return (
    <div>
      <div className="grid grid-cols-[2.25rem_repeat(5,minmax(0,1fr))] gap-1.5 items-center">
        {[5, 4, 3, 2, 1].flatMap((I) => [
          <div key={`i${I}`} className="text-right pr-1 leading-tight" title={`Impact ${I}: ${IMPACT[5 - I]}`}>
            <div className="text-xs font-medium num">{I}</div>
          </div>,
          ...[1, 2, 3, 4, 5].map((L) => {
            const n = count(L, I), band = cellBand(L * I), on = selected?.[0] === L && selected?.[1] === I;
            return (
              <button type="button" key={`${L}-${I}`} disabled={!onSelect} onClick={() => onSelect?.(on ? null : [L, I])}
                aria-label={`Likelihood ${L}, impact ${I}, score ${L * I}: ${n} risks`} aria-pressed={on}
                className={cx("rounded-md grid place-items-center text-sm font-semibold num transition", size, onSelect && "hover:brightness-110", on && "ring-2 ring-ink")}
                style={{ background: `color-mix(in srgb, ${bandColor[band]} ${n ? 24 : 9}%, transparent)`, color: n ? "var(--ink)" : "var(--muted)" }}>
                {n || ""}
              </button>
            );
          }),
        ])}
        <div />
        {[1, 2, 3, 4, 5].map((L) => <div key={L} className="text-center text-xs font-medium num pt-0.5">{L}</div>)}
      </div>
      <div className="flex justify-between text-xs text-muted mt-1.5 pl-9"><span>Impact ↑ (rows)</span><span>Likelihood → (columns)</span></div>
    </div>
  );
}
