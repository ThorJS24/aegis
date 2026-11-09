import { useCallback, useSyncExternalStore } from "react";

/** Terminal colours, chosen separately from the site theme: follow the site, always light, or always dark. One choice for every terminal, remembered in this browser. */
export type TermPref = "auto" | "light" | "dark";
const KEY = "aegis-term-scheme";
const ORDER: TermPref[] = ["auto", "light", "dark"];
const subs = new Set<() => void>();

const read = (): TermPref => { try { const v = localStorage.getItem(KEY); return v === "light" || v === "dark" ? v : "auto"; } catch { return "auto"; } };
let current = read();

const subscribe = (f: () => void) => { subs.add(f); return () => { subs.delete(f); }; };

export function useTermScheme(): { pref: TermPref; cls: string; next: () => void; label: string } {
  const pref = useSyncExternalStore(subscribe, () => current, () => "auto" as TermPref);
  const next = useCallback(() => {
    current = ORDER[(ORDER.indexOf(current) + 1) % ORDER.length];
    try { localStorage.setItem(KEY, current); } catch { /* storage unavailable: the choice lasts until the page is closed */ }
    for (const f of subs) f();
  }, []);
  const label = pref === "auto" ? "matches the site" : pref === "light" ? "always light" : "always dark";
  return { pref, cls: pref === "auto" ? "" : `term-scheme-${pref}`, next, label };
}
