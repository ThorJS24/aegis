import { useCallback, useState } from "react";

/** A true/false or text view setting kept in this browser (never sent anywhere). Works when storage is blocked, it just forgets. */
export function useSetting<T extends string | boolean>(key: string, initial: T): [T, (v: T) => void] {
  const [v, set] = useState<T>(() => {
    try { const raw = localStorage.getItem(key); if (raw !== null) return (typeof initial === "boolean" ? raw === "1" : raw) as T; } catch { /* storage unavailable */ }
    return initial;
  });
  const save = useCallback((n: T) => { set(n); try { localStorage.setItem(key, typeof n === "boolean" ? (n ? "1" : "0") : String(n)); } catch { /* storage unavailable */ } }, [key]);
  return [v, save];
}
