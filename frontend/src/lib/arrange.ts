import { type KeyboardEvent as ReactKeyboardEvent, useCallback, useState } from "react";

/** Where the viewer has put devices (and the packet card) on a diagram, remembered per diagram so it is still there next visit. */
export interface Arrangement { moved: Record<string, { x: number; y: number }>; card: { x: number; y: number } }
const EMPTY: Arrangement = { moved: {}, card: { x: 0, y: 0 } };
const slot = (key: string) => `aegis:layout:${key}`;

function load(key: string | undefined): Arrangement {
  if (!key) return EMPTY;
  try {
    const v = JSON.parse(localStorage.getItem(slot(key)) ?? "null") as Partial<Arrangement> | null;
    if (!v || typeof v !== "object") return EMPTY;
    const moved: Arrangement["moved"] = {};
    for (const [id, p] of Object.entries(v.moved ?? {})) if (p && Number.isFinite(p.x) && Number.isFinite(p.y)) moved[id] = { x: p.x, y: p.y };
    const c = v.card;
    return { moved, card: c && Number.isFinite(c.x) && Number.isFinite(c.y) ? { x: c.x, y: c.y } : EMPTY.card };
  } catch { return EMPTY; }
}
function save(key: string | undefined, a: Arrangement) {
  if (!key) return;
  try {
    if (Object.keys(a.moved).length === 0 && a.card.x === 0 && a.card.y === 0) localStorage.removeItem(slot(key));
    else localStorage.setItem(slot(key), JSON.stringify(a));
  } catch { /* the arrangement just is not remembered */ }
}

/** The arrangement for one diagram. Passing another key (another lesson) switches to that lesson's own arrangement. */
export function useArrangement(key: string | undefined) {
  const [st, setSt] = useState(() => ({ key, a: load(key) }));
  const cur = st.key === key ? st.a : load(key);
  if (st.key !== key) setSt({ key, a: cur });
  const put = useCallback((f: (a: Arrangement) => Arrangement) => setSt((s) => { const a = f(s.key === key ? s.a : load(key)); save(key, a); return { key, a }; }), [key]);
  return {
    moved: cur.moved,
    card: cur.card,
    arranged: Object.keys(cur.moved).length > 0 || cur.card.x !== 0 || cur.card.y !== 0,
    move: (id: string, x: number, y: number) => put((a) => ({ ...a, moved: { ...a.moved, [id]: { x, y } } })),
    setCard: (c: { x: number; y: number }) => put((a) => ({ ...a, card: c })),
    reset: () => put(() => EMPTY),
  };
}

/** Arrow keys move something by a few units (more with Shift): the keyboard way to do what dragging does. Null for any other key. */
export function arrowStep(e: ReactKeyboardEvent, small = 8, big = 32): { dx: number; dy: number } | null {
  const d = e.shiftKey ? big : small;
  const v = e.key === "ArrowLeft" ? { dx: -d, dy: 0 } : e.key === "ArrowRight" ? { dx: d, dy: 0 } : e.key === "ArrowUp" ? { dx: 0, dy: -d } : e.key === "ArrowDown" ? { dx: 0, dy: d } : null;
  if (v) e.preventDefault();
  return v;
}
