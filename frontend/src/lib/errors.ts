import { ApiError } from "./api";

/** What went wrong, in words a person can act on, and how serious it is. One place so every screen says the same thing. */
export interface Explained { text: string; kind: "offline" | "session" | "limit" | "denied" | "invalid" | "gone" | "conflict" | "server" | "other"; wait?: number }

export function explain(e: unknown): Explained {
  if (e instanceof ApiError) {
    const s = e.status;
    if (s === 0) return { text: e.message, kind: "offline" };
    if (s === 401) return { text: /not authenticated/i.test(e.message) ? "Your sign-in ended. Sign in again to continue." : e.message, kind: "session" };
    if (s === 403) return { text: e.message === "mfa_setup_required" ? "Set up a second step to sign in before doing that." : e.message, kind: "denied" };
    if (s === 404 || s === 410) return { text: e.message, kind: "gone" };
    if (s === 409) return { text: e.message, kind: "conflict" };
    if (s === 400 || s === 413 || s === 415 || s === 422) return { text: e.message, kind: "invalid" };
    if (s === 429) {
      const wait = e.retryAfter;
      const base = /^too many requests/i.test(e.message) || !e.message ? "You are doing that too quickly." : e.message;
      return { text: wait && !/second|minute/.test(base) ? `${base} Try again in ${wait > 90 ? `${Math.ceil(wait / 60)} minutes` : `${wait} second${wait === 1 ? "" : "s"}`}.` : base, kind: "limit", wait };
    }
    if (s >= 500) return { text: e.message, kind: "server" };
    return { text: e.message, kind: "other" };
  }
  if (e instanceof Error && e.message) return { text: e.message, kind: "other" };
  return { text: "Something went wrong. Try again.", kind: "other" };
}
