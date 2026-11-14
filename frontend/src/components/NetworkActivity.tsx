import { useIsFetching, useIsMutating } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { Loader2 } from "lucide-react";

/** True once `on` has stayed true for `ms`, so quick requests never flash anything. */
function useAfter(on: boolean, ms: number) {
  const [late, setLate] = useState(false);
  useEffect(() => {
    if (!on) { setLate(false); return; }
    const t = setTimeout(() => setLate(true), ms);
    return () => clearTimeout(t);
  }, [on, ms]);
  return late;
}

/**
 * The answer to "is it frozen?". Anything first-loading or saving for more than a moment draws a thin bar across the top of the window; if it
 * is still going after several seconds, a small note says so in plain words. Polling that refreshes data already on screen stays silent.
 */
export function NetworkActivity() {
  const loading = useIsFetching({ predicate: (q) => q.state.data === undefined }) > 0;
  const saving = useIsMutating() > 0;
  const busy = loading || saving;
  const bar = useAfter(busy, 350);
  const slow = useAfter(busy, 6000);
  return (
    <>
      {bar && <div className="net-progress" aria-hidden />}
      {slow && (
        <div role="status" className="fixed bottom-4 left-1/2 -translate-x-1/2 z-[85] flex items-center gap-2 rounded-full border border-line bg-surface px-4 h-9 text-[13px] shadow-md fade-rise max-w-[calc(100vw-2rem)]">
          <Loader2 size={14} className="animate-spin text-brand shrink-0" aria-hidden />
          <span className="truncate">{saving ? "Still saving. Nothing is lost if this takes a moment." : "Still loading. The server is slower than usual, not stuck."}</span>
        </div>
      )}
    </>
  );
}

/** Shown while the app first asks who is signed in: the shape of the real screen, and a word if the server is slow to wake. */
export function BootScreen() {
  const slow = useAfter(true, 4000);
  return (
    <div className="min-h-full flex" role="status" aria-live="polite" aria-busy="true">
      <span className="sr-only">Loading the app</span>
      <aside aria-hidden className="hidden lg:block w-64 shrink-0 border-r border-line p-4 space-y-3">
        <div className="skeleton h-8 w-32" />
        {[0, 1, 2, 3, 4, 5, 6, 7, 8].map((i) => <div key={i} className="skeleton h-8" />)}
      </aside>
      <div className="flex-1 min-w-0">
        <div aria-hidden className="h-14 border-b border-line flex items-center gap-3 px-6"><div className="skeleton h-8 w-72 max-w-full" /><div className="skeleton h-8 w-8 rounded-full ml-auto" /></div>
        <div aria-hidden className="p-6 space-y-4 max-w-[1500px]">
          <div className="skeleton h-9 w-64" />
          <div className="grid sm:grid-cols-2 lg:grid-cols-4 gap-4">{[0, 1, 2, 3].map((i) => <div key={i} className="skeleton h-28" />)}</div>
          <div className="grid lg:grid-cols-3 gap-4">{[0, 1, 2].map((i) => <div key={i} className="skeleton h-56" />)}</div>
        </div>
        {slow && <p className="px-6 text-sm text-muted fade-rise">Starting up. The server can take a few seconds to wake; your data is safe.</p>}
      </div>
    </div>
  );
}
