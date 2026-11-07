/**
 * Lab sessions live here, outside any page, so a terminal keeps its state when you leave the page and come back: the world (services you
 * stopped, rules you added), the scrollback of each machine, and the command history. They are also copied to sessionStorage, so a reload
 * keeps them for as long as the tab is open. A case workspace additionally saves the world on the server (see the case routes).
 */
import { useSyncExternalStore } from "react";
import type { Line } from "./devices";
import { bannerFor, newWorld, type World } from "./labshell";
import type { Sh } from "./malwareCase";

export interface Row { id: number; text: string; prompt?: string; tone?: Line["tone"] }
export interface Session { world: World; logs: Record<Sh, Row[]>; hist: string[]; next: number; v: number }

const KEY = (k: string) => `aegis-lab-${k}`;
const MAX_ROWS = 400;
const sessions = new Map<string, Session>();
const subs = new Set<() => void>();
const timers = new Map<string, ReturnType<typeof setTimeout>>();
let tick = 0; // bumps on every change, so a reset (which makes a new session) is seen as a change too

function fresh(caseId: string, world?: World): Session {
  const s: Session = { world: world ?? newWorld(caseId), logs: { ps: [], cmd: [], bash: [] }, hist: [], next: 1, v: 0 };
  for (const sh of ["ps", "cmd", "bash"] as Sh[]) s.logs[sh] = bannerFor(sh).map((l) => ({ id: s.next++, text: l.t, tone: l.tone }));
  return s;
}

function read(key: string, caseId: string): Session | null {
  try {
    const raw = sessionStorage.getItem(KEY(key));
    if (!raw) return null;
    const s = JSON.parse(raw) as Session;
    if (s.world?.caseId !== caseId || !s.logs) return null;
    s.v = 0;
    return s;
  } catch { return null; }
}

function persist(key: string) {
  clearTimeout(timers.get(key));
  timers.set(key, setTimeout(() => {
    const s = sessions.get(key);
    if (!s) return;
    try { sessionStorage.setItem(KEY(key), JSON.stringify({ ...s, logs: { ps: s.logs.ps.slice(-MAX_ROWS), cmd: s.logs.cmd.slice(-MAX_ROWS), bash: s.logs.bash.slice(-MAX_ROWS) }, hist: s.hist.slice(-100) })); } catch { /* storage unavailable or full */ }
  }, 250));
}

/** The session for this key, created (from the tab's saved copy, then `seed`, then a fresh lab) the first time it is asked for. */
export function session(key: string, caseId: string, seed?: World | null): Session {
  let s = sessions.get(key);
  if (!s || s.world.caseId !== caseId) {
    s = read(key, caseId) ?? fresh(caseId, seed ?? undefined);
    sessions.set(key, s);
  }
  return s;
}

/** Change a session and tell everything that shows it. */
export function change(key: string, caseId: string, fn: (s: Session) => void) {
  const s = session(key, caseId);
  fn(s);
  s.v++;
  tick++;
  persist(key);
  for (const f of subs) f();
}

export function reset(key: string, caseId: string) {
  sessions.set(key, fresh(caseId));
  try { sessionStorage.removeItem(KEY(key)); } catch { /* storage unavailable */ }
  tick++;
  for (const f of subs) f();
}

/** Adopt a world saved elsewhere (the server copy of a case) when this tab has no session of its own yet. */
export function adopt(key: string, caseId: string, world: World) {
  if (sessions.has(key) || read(key, caseId)) return;
  sessions.set(key, fresh(caseId, world));
  tick++;
  for (const f of subs) f();
}

const subscribe = (f: () => void) => { subs.add(f); return () => { subs.delete(f); }; };

/** Re-renders when the session changes. */
export function useSession(key: string, caseId: string, seed?: World | null): Session {
  useSyncExternalStore(subscribe, () => tick, () => 0);
  return session(key, caseId, seed);
}

/** For tests. */
export function clearAll() { sessions.clear(); timers.forEach(clearTimeout); timers.clear(); }
