import { useQuery, useQueryClient } from "@tanstack/react-query";
import { createContext, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { get, setCsrf, ApiError } from "./api";
import type { Alert, Me, SiemEvent } from "./types";
import { useToast } from "../components/ui";

/* ----------------------------------------------------------------- theme */
type Theme = "dark" | "light";
const ThemeCtx = createContext<{ theme: Theme; toggle: () => void }>({ theme: "dark", toggle: () => {} });
export const useTheme = () => useContext(ThemeCtx);

export function ThemeProvider({ children }: { children: ReactNode }) {
  const [theme, setTheme] = useState<Theme>(() => {
    try { return (localStorage.getItem("aegis-theme") as Theme) || "dark"; } catch { return "dark"; }
  });
  useEffect(() => {
    document.documentElement.classList.toggle("dark", theme === "dark");
    try { localStorage.setItem("aegis-theme", theme); } catch { /* ignore */ }
  }, [theme]);
  const value = useMemo(() => ({ theme, toggle: () => setTheme((t) => (t === "dark" ? "light" : "dark")) }), [theme]);
  return <ThemeCtx.Provider value={value}>{children}</ThemeCtx.Provider>;
}

/* ------------------------------------------------------------------ presentation mode */
const PresentCtx = createContext<{ on: boolean; toggle: () => void }>({ on: false, toggle: () => {} });
export const usePresentation = () => useContext(PresentCtx);

/** Larger type and stronger contrast for a projector or a back-row audience. It is a view setting, kept per browser. */
export function PresentationProvider({ children }: { children: ReactNode }) {
  const [on, setOn] = useState<boolean>(() => { try { return localStorage.getItem("aegis-present-ui") === "1"; } catch { return false; } });
  useEffect(() => {
    if (on) document.documentElement.dataset.present = "1"; else delete document.documentElement.dataset.present;
    try { localStorage.setItem("aegis-present-ui", on ? "1" : "0"); } catch { /* ignore */ }
  }, [on]);
  useEffect(() => {
    const k = (e: KeyboardEvent) => { if (e.altKey && !e.ctrlKey && !e.metaKey && e.key.toLowerCase() === "p") { e.preventDefault(); setOn((v) => !v); } };
    window.addEventListener("keydown", k);
    return () => window.removeEventListener("keydown", k);
  }, []);
  const value = useMemo(() => ({ on, toggle: () => setOn((v) => !v) }), [on]);
  return <PresentCtx.Provider value={value}>{children}</PresentCtx.Provider>;
}

/* ------------------------------------------------------------------ auth */
export function useAuth() {
  const q = useQuery<Me | null>({
    queryKey: ["me"],
    retry: false,
    staleTime: 60_000,
    queryFn: async () => {
      try {
        const me = await get<Me>("/api/auth/me");
        setCsrf(me.csrf);
        return me;
      } catch (e) {
        if (e instanceof ApiError && (e.status === 401 || (e.status === 403 && e.message === "mfa_setup_required"))) {
          return null;
        }
        throw e;
      }
    },
  });
  return q;
}

/* ------------------------------------------------------------ live stream */
interface Live {
  connected: boolean;
  events: SiemEvent[];
  alerts: Alert[];
  paused: boolean;
  setPaused: (p: boolean) => void;
}
const LiveCtx = createContext<Live>({ connected: false, events: [], alerts: [], paused: false, setPaused: () => {} });
export const useLive = () => useContext(LiveCtx);

export function LiveProvider({ children }: { children: ReactNode }) {
  const qc = useQueryClient();
  const toast = useToast();
  const [connected, setConnected] = useState(false);
  const [events, setEvents] = useState<SiemEvent[]>([]);
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [paused, setPaused] = useState(false);
  const pausedRef = useRef(false);
  const buffer = useRef<SiemEvent[]>([]);
  pausedRef.current = paused;

  useEffect(() => {
    const es = new EventSource("/api/siem/stream");
    let timer: number | undefined;
    const refresh = () => {
      window.clearTimeout(timer);
      timer = window.setTimeout(() => {
        for (const k of ["overview", "risks", "alerts", "incidents", "siem-stats", "compliance"]) qc.invalidateQueries({ queryKey: [k] });
      }, 700);
    };
    es.onopen = () => setConnected(true);
    es.onerror = () => setConnected(false);
    es.addEventListener("event", (m) => {
      const ev = JSON.parse((m as MessageEvent).data) as SiemEvent;
      buffer.current.push(ev);
    });
    es.addEventListener("alert", (m) => {
      const a = JSON.parse((m as MessageEvent).data) as Alert;
      setAlerts((s) => [a, ...s.filter((x) => x.id !== a.id)].slice(0, 60));
      toast(`${a.title}: ${a.summary}`, a.severity >= 3 ? "alert" : "info");
      refresh();
    });
    // flush the buffer ~4x/second so a burst of events renders as one update
    const flush = window.setInterval(() => {
      if (pausedRef.current || buffer.current.length === 0) return;
      const batch = buffer.current.splice(0).reverse();
      setEvents((s) => [...batch, ...s].slice(0, 250));
    }, 250);
    return () => { es.close(); window.clearInterval(flush); window.clearTimeout(timer); };
  }, [qc, toast]);

  const value = useMemo(() => ({ connected, events, alerts, paused, setPaused }), [connected, events, alerts, paused]);
  return <LiveCtx.Provider value={value}>{children}</LiveCtx.Provider>;
}

/* ------------------------------------------------------------- clock tick */
export function useNow(intervalMs = 1000) {
  const [now, setNow] = useState(() => Date.now() / 1000);
  useEffect(() => {
    const t = window.setInterval(() => setNow(Date.now() / 1000), intervalMs);
    return () => window.clearInterval(t);
  }, [intervalMs]);
  return now;
}
