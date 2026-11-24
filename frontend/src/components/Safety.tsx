import { Component, useEffect, useRef, useState, type ErrorInfo, type ReactNode } from "react";
import { AlertTriangle, WifiOff } from "lucide-react";
import { clearAll, hasUnsaved, setDirty } from "../lib/dirty";
import { ask } from "./AskConfirm";
import { Button } from "./ui";

/** Keeps a crash on one page from taking the whole application, with the sidebar and the way out, down with it. */
export class ErrorBoundary extends Component<{ children: ReactNode; resetKey?: string }, { error: Error | null }> {
  state = { error: null as Error | null };
  static getDerivedStateFromError(error: Error) { return { error }; }
  componentDidCatch(error: Error, info: ErrorInfo) {
    // After a new build the open page asks for files that no longer exist. One automatic reload fetches the new ones, instead of showing an error.
    if (/dynamically imported module|Importing a module script failed|Loading chunk|Failed to fetch dynamically/i.test(String(error?.message))) {
      try { const last = Number(sessionStorage.getItem("aegis-chunk-reload") ?? 0); if (Date.now() - last > 15000) { sessionStorage.setItem("aegis-chunk-reload", String(Date.now())); window.location.reload(); return; } } catch { /* storage unavailable */ }
    }
    console.error("page crashed", error, info.componentStack);
  }
  componentDidUpdate(prev: { resetKey?: string }) { if (this.state.error && prev.resetKey !== this.props.resetKey) this.setState({ error: null }); }  // moving to another page clears it
  render() {
    if (!this.state.error) return this.props.children;
    return (
      <div role="alert" className="card p-8 max-w-xl mx-auto text-center mt-10">
        <AlertTriangle size={28} className="mx-auto text-high" />
        <h1 className="text-lg font-semibold mt-3">This page hit a problem</h1>
        <p className="text-sm text-muted mt-1.5">Nothing you saved is lost. Reloading usually fixes it; if it keeps happening, the page name and what you were doing help whoever looks at it.</p>
        <div className="flex justify-center gap-2 mt-5"><Button variant="primary" onClick={() => window.location.reload()}>Reload the page</Button><a href="/"><Button variant="ghost">Go to the Overview</Button></a></div>
      </div>
    );
  }
}

/** A bar that appears when the network goes away, because every save would otherwise fail one at a time. */
export function OfflineBar() {
  const [online, setOnline] = useState(() => navigator.onLine);
  useEffect(() => {
    const on = () => setOnline(true), off = () => setOnline(false);
    window.addEventListener("online", on); window.addEventListener("offline", off);
    return () => { window.removeEventListener("online", on); window.removeEventListener("offline", off); };
  }, []);
  if (online) return null;
  return <div role="alert" className="flex items-center gap-2 px-4 sm:px-6 py-2 border-b border-high/40 bg-high/10 text-[13px]"><WifiOff size={15} />You are offline. What you see may be out of date, and changes will not be saved until the connection is back.</div>;
}

/** Warns before the sign-in ends: the absolute limit cannot be extended, so the honest message is "finish up, then sign in again". */
export function SessionBanner({ endsAt, onSignInAgain, warnSeconds = 300 }: { endsAt?: number; onSignInAgain: () => void; warnSeconds?: number }) {
  const [now, setNow] = useState(() => Date.now() / 1000);
  useEffect(() => { const t = window.setInterval(() => setNow(Date.now() / 1000), 1000); return () => window.clearInterval(t); }, []);
  if (!endsAt) return null;
  const left = Math.max(0, Math.floor(endsAt - now));
  if (left > warnSeconds) return null;
  const mm = Math.floor(left / 60), ss = String(left % 60).padStart(2, "0");
  return (
    <div role="alert" className="flex flex-wrap items-center gap-x-4 gap-y-1 px-4 sm:px-6 py-2 border-b border-med/50 bg-med/10 text-[13px]">
      <span className="font-medium">{left > 0 ? <>Your sign-in ends in <span className="num">{mm}:{ss}</span>.</> : "Your sign-in has ended."}</span>
      <span className="text-muted">Finish what you are doing; you will be asked to sign in again. Sign-ins end after a fixed time as a safety limit, however active you are.</span>
      <button type="button" onClick={onSignInAgain} className="ml-auto text-brand hover:underline">Sign in again now</button>
    </div>
  );
}

/** Ask before the tab closes, and before a link inside the app leaves the page, while there are unsaved edits. */
export function useUnsavedGuard(dirty: boolean) {
  const key = useRef(Symbol("unsaved")).current;
  useEffect(() => {
    setDirty(key, dirty);
    if (!dirty) return;
    const h = (e: BeforeUnloadEvent) => { e.preventDefault(); e.returnValue = ""; };
    window.addEventListener("beforeunload", h);
    return () => { window.removeEventListener("beforeunload", h); setDirty(key, false); };
  }, [dirty, key]);
}

/** Mounted once in the layout: a click on a link to another page of the app asks first when something is unsaved. */
export function NavGuard({ go }: { go: (to: string) => void }) {
  useEffect(() => {
    const h = (e: MouseEvent) => {
      if (!hasUnsaved() || e.defaultPrevented || e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
      const a = (e.target as Element | null)?.closest?.("a[href]") as HTMLAnchorElement | null;
      if (!a || a.target === "_blank" || a.hasAttribute("download") || a.origin !== window.location.origin) return;
      if (a.pathname === window.location.pathname && a.search === window.location.search) return;
      e.preventDefault(); e.stopPropagation();
      void ask("You have changes that are not saved. Leave this page and lose them?", { title: "Leave without saving?", action: "Leave" }).then((ok) => { if (ok) { clearAll(); go(a.pathname + a.search + a.hash); } });
    };
    document.addEventListener("click", h, true);
    return () => document.removeEventListener("click", h, true);
  }, [go]);
  return null;
}
