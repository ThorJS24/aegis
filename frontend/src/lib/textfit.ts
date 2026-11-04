/** Text measuring for SVG drawings, where the browser will not wrap or clip text for us. */
let ctx: CanvasRenderingContext2D | null | undefined;
const cache = new Map<string, number>();
export const FONT = '"Inter Variable", system-ui, -apple-system, "Segoe UI", sans-serif';

/** Width in pixels of `text` in the given CSS font. Falls back to an average-width estimate where there is no canvas (tests). */
export function measure(text: string, font: string): number {
  const key = `${font}|${text}`;
  const hit = cache.get(key);
  if (hit !== undefined) return hit;
  if (ctx === undefined) { try { ctx = typeof document !== "undefined" ? document.createElement("canvas").getContext("2d") : null; } catch { ctx = null; } }
  let w: number;
  if (ctx) { ctx.font = font; w = ctx.measureText(text).width; }
  else w = text.length * parseFloat(/(\d+(?:\.\d+)?)px/.exec(font)?.[1] ?? "12") * 0.56;
  cache.set(key, w);
  return w;
}

export const fontOf = (size: number, weight = 500) => `${weight} ${size}px ${FONT}`;

/** Break `text` into at most `maxLines` lines no wider than `maxW`, ending the last line with an ellipsis if it must be cut. */
export function wrap(text: string, maxW: number, font: string, maxLines = 2, m: (t: string, f: string) => number = measure): string[] {
  const words = text.split(/\s+/).filter(Boolean);
  const lines: string[] = [];
  let cur = "";
  for (let i = 0; i < words.length; i++) {
    const next = cur ? `${cur} ${words[i]}` : words[i];
    if (m(next, font) <= maxW || !cur) { cur = next; continue; }
    lines.push(cur); cur = words[i];
    if (lines.length === maxLines - 1) { cur = words.slice(i).join(" "); break; }
  }
  if (cur) lines.push(cur);
  return lines.slice(0, maxLines).map((l, i, all) => (i === all.length - 1 ? ellipsize(l, maxW, font, m) : ellipsize(l, maxW, font, m)));
}

/** Cut `text` with an ellipsis until it fits. */
export function ellipsize(text: string, maxW: number, font: string, m: (t: string, f: string) => number = measure): string {
  if (m(text, font) <= maxW) return text;
  let t = text;
  while (t.length > 1 && m(t + "…", font) > maxW) t = t.slice(0, -1);
  return t + "…";
}

/** One line that fits: shrink the font a little first (down to `min`), then cut with an ellipsis. */
export function fitLine(text: string, maxW: number, size: number, min: number, weight = 500, m: (t: string, f: string) => number = measure): { text: string; size: number } {
  for (let s = size; s >= min; s -= 0.5) if (m(text, fontOf(s, weight)) <= maxW) return { text, size: s };
  return { text: ellipsize(text, maxW, fontOf(min, weight), m), size: min };
}
