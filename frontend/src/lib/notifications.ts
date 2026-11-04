import { useSyncExternalStore } from "react";

/** The notification centre's memory: what happened while you were looking elsewhere. Kept for the browser session only. */
export interface Note { id: string; ts: number; text: string; tone: "info" | "alert" | "ok"; link?: string; read: boolean }

const KEY = "aegis-notes";
const MAX = 60;
const listeners = new Set<() => void>();
let items: Note[] = (() => { try { return JSON.parse(sessionStorage.getItem(KEY) ?? "[]") as Note[]; } catch { return []; } })();
let snapshot = { items, unread: items.filter((n) => !n.read).length };

const commit = (next: Note[]) => {
  items = next;
  snapshot = { items, unread: items.filter((n) => !n.read).length };
  try { sessionStorage.setItem(KEY, JSON.stringify(items)); } catch { /* storage may be blocked; the list then lives in memory only */ }
  listeners.forEach((l) => { l(); });
};

export const addNote = (n: Omit<Note, "id" | "ts" | "read">) => {
  const last = items[0];
  if (last && last.text === n.text && Date.now() - last.ts < 2500) return;  // a burst of identical events is one line
  commit([{ ...n, id: `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`, ts: Date.now(), read: false }, ...items].slice(0, MAX));
};
export const markAllRead = () => commit(items.map((n) => (n.read ? n : { ...n, read: true })));
export const markRead = (id: string) => commit(items.map((n) => (n.id === id ? { ...n, read: true } : n)));
export const clearNotes = () => commit([]);

const subscribe = (l: () => void) => { listeners.add(l); return () => { listeners.delete(l); }; };
export const useNotes = () => useSyncExternalStore(subscribe, () => snapshot);

/** Where a change should lead when someone clicks its notification. */
export const linkForTopics = (topics: string[]): string | undefined => {
  const has = (...t: string[]) => t.some((x) => topics.includes(x));
  if (has("incident", "incidents")) return "/incidents";
  if (has("tasks")) return "/framework/tasks";
  if (has("vendors", "assets")) return "/assets";
  if (has("controls", "evidence")) return "/framework/controls";
  if (has("legal-review")) return "/legal/review";
  if (has("trash")) return "/settings";
  return undefined;
};
