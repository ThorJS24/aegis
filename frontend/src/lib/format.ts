import type { Band } from "./types";

export const bandColor: Record<Band, string> = { critical: "var(--crit)", high: "var(--high)", medium: "var(--med)", low: "var(--low)" };
export const sevName = ["info", "low", "medium", "high", "critical"];
export const sevColor = ["var(--muted)", "var(--accent)", "var(--med)", "var(--high)", "var(--crit)"];
export const sevBand = (s: number): Band => (s >= 4 ? "critical" : s === 3 ? "high" : s === 2 ? "medium" : "low");

export function ago(ts: number): string {
  const s = Math.max(0, Date.now() / 1000 - ts);
  if (s < 5) return "just now";
  if (s < 60) return `${Math.floor(s)}s ago`;
  if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
  return `${Math.floor(s / 86400)}d ago`;
}

/** How this person wants times and dates written (set on their profile). Everything that shows a time goes through the helpers below, so one choice applies everywhere. */
export interface FormatPrefs { timezone?: string; time_format?: string; date_format?: string }
let fp: FormatPrefs = {};
export const setFormatPrefs = (p?: FormatPrefs) => { fp = p ?? {}; };
const zone = () => fp.timezone || undefined;
const twelve = (): boolean | undefined => (fp.time_format === "12" ? true : fp.time_format === "24" ? false : undefined);
const DATE_LOCALE: Record<string, string> = { dmy: "en-GB", mdy: "en-US", ymd: "sv-SE" };
export const clock = (ts: number) => new Date(ts * 1000).toLocaleTimeString([], { hour12: twelve() ?? false, timeZone: zone() });
/** A date and time written the way `p` asks. Used for the live example on the profile page, and by dateTime for the saved choice. */
export function formatDate(ts: number, p: FormatPrefs): string {
  const d = new Date(ts * 1000);
  const tz = p.timezone || undefined;
  const loc = DATE_LOCALE[p.date_format ?? ""];
  return loc ? (p.date_format === "ymd" ? d.toLocaleDateString(loc, { timeZone: tz }) : d.toLocaleDateString(loc, { dateStyle: "medium", timeZone: tz })) : d.toLocaleDateString([], { dateStyle: "medium", timeZone: tz });
}
export function formatDateTime(ts: number, p: FormatPrefs): string {
  const hour12 = p.time_format === "12" ? true : p.time_format === "24" ? false : undefined;
  return `${formatDate(ts, p)}, ${new Date(ts * 1000).toLocaleTimeString([], { timeStyle: "short", hour12, timeZone: p.timezone || undefined })}`;
}
export const dateTime = (ts: number) => formatDateTime(ts, fp);
export const dateOnly = (ts: number) => formatDate(ts, fp);

export function countdown(deadline: number, now: number): { text: string; overdue: boolean; ratio: number } {
  const left = deadline - now;
  const abs = Math.abs(left);
  const h = Math.floor(abs / 3600), m = Math.floor((abs % 3600) / 60), s = Math.floor(abs % 60);
  const pad = (n: number) => String(n).padStart(2, "0");
  return { text: `${left < 0 ? "-" : ""}${pad(h)}:${pad(m)}:${pad(s)}`, overdue: left < 0, ratio: Math.max(0, Math.min(1, left / (6 * 3600))) };
}

export const pct = (n: number) => `${Math.round(n)}%`;
export const cap = (s: string) => s.charAt(0).toUpperCase() + s.slice(1).replace(/_/g, " ");

/** ISO / epoch timestamp as a local string, plus the UTC form for hover titles. */
export const utc = (ts: number) => new Date(ts * 1000).toISOString().replace("T", " ").slice(0, 19) + " UTC";
export const isoToEpoch = (iso: string) => new Date(iso).getTime() / 1000;
