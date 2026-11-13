let csrf = "";
export const setCsrf = (t: string) => { csrf = t; };

export class ApiError extends Error {
  status: number;
  /** the parsed error body, for callers that need more than the message (the crypto lab shows the steps taken before a refusal) */
  body: unknown;
  constructor(message: string, status: number, body?: unknown) {
    super(message);
    this.status = status;
    this.body = body;
  }
}

type Opts = { method?: string; body?: unknown };
/** What an error response from the server looks like (FastAPI's `detail`), and what any success body is typed as by the caller. */
type Body = { detail?: string | { msg?: string }[] } | null;
const parseBody = (text: string): Body => { try { return text ? JSON.parse(text) : null; } catch { return null; } };

export async function api<T = unknown>(path: string, opts: Opts = {}): Promise<T> {
  const res = await fetch(path, {
    method: opts.method ?? "GET",
    credentials: "same-origin",
    headers: { "Content-Type": "application/json", "X-Requested-With": "aegis", "X-CSRF-Token": csrf },
    body: opts.body === undefined ? undefined : JSON.stringify(opts.body),
  });
  const text = await res.text();
  const data = parseBody(text);
  if (!res.ok) {
    const detail = typeof data?.detail === "string" ? data.detail : Array.isArray(data?.detail) ? data.detail.map((d) => d.msg).join(", ") : res.statusText;
    throw new ApiError(detail || "Request failed", res.status, data);
  }
  return data as unknown as T;
}

export const get = <T,>(p: string) => api<T>(p);
export const post = <T,>(p: string, body?: unknown) => api<T>(p, { method: "POST", body: body ?? {} });
export const put = <T,>(p: string, body?: unknown) => api<T>(p, { method: "PUT", body });
export const patch = <T,>(p: string, body?: unknown) => api<T>(p, { method: "PATCH", body });
export const del = <T,>(p: string) => api<T>(p, { method: "DELETE" });

/** A list endpoint that reports the full count in X-Total-Count, so a page can say "100 of 4,311" and load more. */
export async function getPaged<T>(path: string): Promise<{ rows: T[]; total: number }> {
  const res = await fetch(path, { credentials: "same-origin", headers: { "X-Requested-With": "aegis", "X-CSRF-Token": csrf } });
  const text = await res.text();
  const data = parseBody(text);
  if (!res.ok) throw new ApiError(typeof data?.detail === "string" ? data.detail : res.statusText, res.status);
  return { rows: data as unknown as T[], total: Number(res.headers.get("X-Total-Count") ?? (data as unknown as T[]).length) };
}

/** Run a request that returns a file and hand the bytes to the browser as a download. */
export async function saveAs(path: string, init: { method?: string; body?: unknown; headers?: Record<string, string>; raw?: BodyInit } = {}): Promise<string> {
  const res = await fetch(path, {
    method: init.method ?? "GET", credentials: "same-origin",
    headers: { ...(init.raw ? {} : { "Content-Type": "application/json" }), "X-Requested-With": "aegis", "X-CSRF-Token": csrf, ...init.headers },
    body: init.raw ?? (init.body === undefined ? undefined : JSON.stringify(init.body)),
  });
  if (!res.ok) {
    let msg = res.statusText;
    try { const d = await res.json(); if (typeof d?.detail === "string") msg = d.detail; } catch { /* keep status text */ }
    throw new ApiError(msg || "Request failed", res.status);
  }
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
  const res = await fetch(path, { method: "POST", credentials: "same-origin", headers: { "Content-Type": "application/octet-stream", "X-Requested-With": "aegis", "X-CSRF-Token": csrf, ...headers }, body: file });
  const text = await res.text();
  const data = parseBody(text);
  if (!res.ok) throw new ApiError(typeof data?.detail === "string" ? data.detail : res.status === 413 ? "That file is too large." : res.statusText || "Request failed", res.status);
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
