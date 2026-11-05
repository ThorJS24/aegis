import type { CSSProperties, ElementType, ReactNode } from "react";
import { cx } from "./ui";

/**
 * Layout primitives. Most of the overlap and cut-off bugs in this app came from the same few mistakes: a flex child that cannot shrink
 * below its text (it needs min-w-0), a row that cannot wrap, and a label squeezed next to a long title. These three pieces get those right
 * once, so a page composes them instead of re-deriving the classes.
 */
const GAP = { 0: "gap-0", 1: "gap-1", 2: "gap-2", 3: "gap-3", 4: "gap-4", 5: "gap-5", 6: "gap-6" } as const;
type Gap = keyof typeof GAP;

/** Vertical stack: children one under another with an even gap. */
export function Stack({ gap = 3, className, children, as: Tag = "div" }: { gap?: Gap; className?: string; children: ReactNode; as?: ElementType }) {
  return <Tag className={cx("flex flex-col min-w-0", GAP[gap], className)}>{children}</Tag>;
}

/**
 * Horizontal row that wraps instead of overflowing. Give a child `shrink-0` when it must keep its size (a badge, an icon) and `min-w-0` when
 * it may shrink (a title); the row itself never forces the page wider.
 */
export function Row({ gap = 2, align = "center", justify = "start", wrap = true, className, children }: { gap?: Gap; align?: "start" | "center" | "end" | "baseline"; justify?: "start" | "between" | "end" | "center"; wrap?: boolean; className?: string; children: ReactNode }) {
  const a = { start: "items-start", center: "items-center", end: "items-end", baseline: "items-baseline" }[align];
  const j = { start: "justify-start", between: "justify-between", end: "justify-end", center: "justify-center" }[justify];
  return <div className={cx("flex min-w-0", wrap && "flex-wrap", a, j, GAP[gap], className)}>{children}</div>;
}

/** Responsive grid: as many columns as fit at `min` (a CSS length) each, never narrower, never overflowing a narrow screen. */
export function Grid({ min = "16rem", gap = 4, className, children }: { min?: string; gap?: Gap; className?: string; children: ReactNode }) {
  const style: CSSProperties = { gridTemplateColumns: `repeat(auto-fit, minmax(min(100%, ${min}), 1fr))` };
  return <div className={cx("grid min-w-0", GAP[gap], className)} style={style}>{children}</div>;
}

/** Text that ends in an ellipsis instead of widening its box; the full text is the tooltip. `lines` > 1 clamps to that many lines. */
export function Truncate({ children, lines = 1, className }: { children: string; lines?: number; className?: string }) {
  return lines <= 1
    ? <span title={children} className={cx("block min-w-0 truncate", className)}>{children}</span>
    : <span title={children} className={cx("block min-w-0 break-words overflow-hidden", className)} style={{ display: "-webkit-box", WebkitLineClamp: lines, WebkitBoxOrient: "vertical" }}>{children}</span>;
}
