let csrf = "";
export const setCsrf = (t: string) => { csrf = t; };

export class ApiError extends Error {
  status: number;
  /** the parsed error body, for callers that need more than the message (the crypto lab shows the steps taken before a refusal) */
  body: unknown;
  /** seconds the server asked us to wait (429 and 503 send Retry-After) */
  retryAfter?: number;
  /** status 0 means no answer came at all: offline, unreachable, or too slow */
  constructor(message: string, status: number, body?: unknown, retryAfter?: number) {
    super(message);
    this.status = status;
    this.body = body;
    this.retryAfter = retryAfter;
  }
}

/** Called when the server says there is no sign-in any more (401 "Not authenticated"), so the app can go back to the sign-in screen. */
let onSessionLost: () => void = () => {};
export const setSessionLostHandler = (f: () => void) => { onSessionLost = f; };

/** What to say for a status when the server sent nothing useful (a proxy's HTML page, an empty body, an HTTP/2 reply with no status text). */
export function statusText(status: number): string {
  if (status === 0) return "Could not reach the server.";
  if (status === 400) return "That request was not understood.";
  if (status === 401) return "You are not signed in.";
  if (status === 403) return "You do not have permission to do that.";
  if (status === 404) return "That could not be found. It may have been removed.";
  if (status === 405) return "That action is not available.";
  if (status === 408) return "The request took too long. Try again.";
  if (status === 409) return "That conflicts with a change made elsewhere. Reload and try again.";
  if (status === 410) return "That is no longer available.";
  if (status === 413) return "That is too large to send.";
  if (status === 415) return "That kind of file is not accepted.";
  if (status === 422) return "Some of what you entered is not valid.";
  if (status === 429) return "Too many requests. Wait a moment and try again.";
  if (status === 502 || status === 504) return "The server is not answering right now. Try again in a moment.";
  if (status === 503) return "The service is busy or restarting. Try again in a moment.";
  if (status >= 500) return "Something went wrong on the server. Nothing you did caused it; try again.";
  return "Request failed.";
}

const retryAfterOf = (res: Response): number | undefined => {
  const h = res.headers.get("Retry-After");
  if (!h) return undefined;
  const n = Number(h);
  if (Number.isFinite(n)) return Math.max(0, Math.ceil(n));
  const t = Date.parse(h);  // an HTTP date
  return Number.isNaN(t) ? undefined : Math.max(0, Math.ceil((t - Date.now()) / 1000));
};

/** fetch with a time limit, and with "the network failed" turned into the same kind of error a server refusal is. */
async function send(path: string, init: RequestInit, ms = 45_000): Promise<Response> {
  const ctl = new AbortController();
  const timer = window.setTimeout(() => ctl.abort(), ms);
  try {
    return await fetch(path, { ...init, signal: ctl.signal });
  } catch (e) {
    if ((e as Error)?.name === "AbortError") throw new ApiError("The server took too long to answer. Your change may not have been saved; check before trying again.", 0);
    throw new ApiError(navigator.onLine === false ? "You are offline. Nothing was sent." : "Could not reach the server. Check your connection and try again.", 0);
  } finally { window.clearTimeout(timer); }
}

/** Turn a failed response into an ApiError carrying the most useful message, and tell the app if the sign-in is gone. */
function failure(res: Response, data: Body, fallback?: string): ApiError {
  const d = data?.detail;
  const text = typeof d === "string" ? d : Array.isArray(d) ? d.map((x) => x.msg).filter(Boolean).join(", ") : "";
  const err = new ApiError(text || fallback || statusText(res.status), res.status, data, retryAfterOf(res));
  if (res.status === 401 && /not authenticated/i.test(text)) onSessionLost();
  return err;
}

type Opts = { method?: string; body?: unknown };
/** What an error response from the server looks like (FastAPI's `detail`), and what any success body is typed as by the caller. */
type Body = { detail?: string | { msg?: string }[] } | null;
const parseBody = (text: string): Body => { try { return text ? JSON.parse(text) : null; } catch { return null; } };

export async function api<T = unknown>(path: string, opts: Opts = {}): Promise<T> {
  const res = await send(path, {
    method: opts.method ?? "GET",
    credentials: "same-origin",
    headers: { "Content-Type": "application/json", "X-Requested-With": "aegis", "X-CSRF-Token": csrf },
    body: opts.body === undefined ? undefined : JSON.stringify(opts.body),
  });
  const text = await res.text().catch(() => "");
  const data = parseBody(text);
  if (!res.ok) throw failure(res, data);
  return data as unknown as T;
}

export const get = <T,>(p: string) => api<T>(p);
export const post = <T,>(p: string, body?: unknown) => api<T>(p, { method: "POST", body: body ?? {} });
export const put = <T,>(p: string, body?: unknown) => api<T>(p, { method: "PUT", body });
export const patch = <T,>(p: string, body?: unknown) => api<T>(p, { method: "PATCH", body });
export const del = <T,>(p: string) => api<T>(p, { method: "DELETE" });

/** A list endpoint that reports the full count in X-Total-Count, so a page can say "100 of 4,311" and load more. */
export async function getPaged<T>(path: string): Promise<{ rows: T[]; total: number }> {
  const res = await send(path, { credentials: "same-origin", headers: { "X-Requested-With": "aegis", "X-CSRF-Token": csrf } });
  const text = await res.text().catch(() => "");
  const data = parseBody(text);
  if (!res.ok) throw failure(res, data);
  return { rows: data as unknown as T[], total: Number(res.headers.get("X-Total-Count") ?? (data as unknown as T[]).length) };
}

/** Run a request that returns a file and hand the bytes to the browser as a download. */
export async function saveAs(path: string, init: { method?: string; body?: unknown; headers?: Record<string, string>; raw?: BodyInit } = {}): Promise<string> {
  const res = await send(path, {
    method: init.method ?? "GET", credentials: "same-origin",
    headers: { ...(init.raw ? {} : { "Content-Type": "application/json" }), "X-Requested-With": "aegis", "X-CSRF-Token": csrf, ...init.headers },
    body: init.raw ?? (init.body === undefined ? undefined : JSON.stringify(init.body)),
  }, 180_000);
  if (!res.ok) throw failure(res, parseBody(await res.text().catch(() => "")));
  const name = /filename\*?=(?:UTF-8'')?"?([^";]+)"?/i.exec(res.headers.get("Content-Disposition") ?? "")?.[1];
  const filename = name ? decodeURIComponent(name) : "download";
  const url = URL.createObjectURL(await res.blob());
  const a = document.createElement("a");
  a.href = url; a.download = filename; document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 10_000);
  return filename;
}

/** Send a file as a raw body to a route that also needs extra headers (passphrases, confirmations). */
export async function sendRaw<T = unknown>(path: string, file: Blob, headers: Record<string, string>): Promise<T> {
  const res = await send(path, { method: "POST", credentials: "same-origin", headers: { "Content-Type": "application/octet-stream", "X-Requested-With": "aegis", "X-CSRF-Token": csrf, ...headers }, body: file }, 300_000);
  const text = await res.text().catch(() => "");
  const data = parseBody(text);
  if (!res.ok) throw failure(res, data, res.status === 413 ? "That file is too large." : undefined);
  return data as unknown as T;
}

/** Send a file as the raw request body (not multipart); the server checks its name, type and content. */
export async function upload<T = unknown>(path: string, file: File): Promise<T> {
  const res = await fetch(path, { method: "POST", credentials: "same-origin", headers: { "Content-Type": "application/octet-stream", "X-Requested-With": "aegis", "X-CSRF-Token": csrf }, body: file });
  const text = await res.text();
  const data = parseBody(text);
  if (!res.ok) throw new ApiError(typeof data?.detail === "string" ? data.detail : res.status === 413 ? "That file is too large." : res.statusText || "Upload failed", res.status);
  return data as unknown as T;
}
