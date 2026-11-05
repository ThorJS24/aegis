import { useQueryClient, type UseQueryResult } from "@tanstack/react-query";
import { CloudOff, RefreshCw } from "lucide-react";
import { useCallback, useState, useSyncExternalStore, type ReactNode } from "react";
import { ApiError } from "../lib/api";
import { Button, Card, Empty, Skeleton } from "./ui";

/** A calm, specific message for something that could not be loaded, with a way to try again. */
export function ErrorState({ title = "This could not be loaded", detail, onRetry, retrying, compact = false }: { title?: string; detail?: ReactNode; onRetry?: () => void; retrying?: boolean; compact?: boolean }) {
  return (
    <div role="alert" className={compact ? "flex items-start gap-3 rounded-xl border border-high/40 bg-high/5 px-4 py-3" : "flex flex-col items-center text-center gap-3 rounded-2xl border border-dashed border-high/40 bg-high/5 px-6 py-10"}>
      <CloudOff size={compact ? 18 : 28} className="text-high shrink-0 mt-0.5" aria-hidden />
      <div className="min-w-0 space-y-1">
        <div className="font-medium text-sm">{title}</div>
        {detail && <div className="text-sm text-muted break-words">{detail}</div>}
      </div>
      {onRetry && <Button size="sm" className={compact ? "ml-auto shrink-0" : ""} icon={<RefreshCw size={13} className={retrying ? "animate-spin" : ""} />} onClick={onRetry} disabled={retrying}>Try again</Button>}
    </div>
  );
}

const quiet = (e: unknown) => e instanceof ApiError && [401, 403, 404, 409, 422].includes(e.status); // these have their own screens

/** Loading, failed (with a retry) and empty, in one place, so a page cannot forget one of them. */
export function QueryBoundary<T>({ query, isEmpty, empty, children, skeleton }: { query: UseQueryResult<T>; isEmpty?: (d: T) => boolean; empty: { title: string; hint?: string; action?: ReactNode }; children: (d: T) => ReactNode; skeleton?: ReactNode }) {
  if (query.isLoading) return <>{skeleton ?? <div className="space-y-2" aria-busy="true">{[0, 1, 2].map((i) => <Skeleton key={i} className="h-12" />)}</div>}</>;
  if (query.isError && !query.data) return <ErrorState title="This could not be loaded" detail={quiet(query.error) ? (query.error as Error).message : "The server did not answer. Your data is safe; try again in a moment."} onRetry={() => query.refetch()} retrying={query.isFetching} />;
  if (query.data === undefined || (isEmpty?.(query.data) ?? false)) return <Card><Empty title={empty.title} hint={empty.hint} action={empty.action} /></Card>;
  return <>{children(query.data)}</>;
}

/**
 * One bar for the whole page: if any query the page is showing has failed, say so once and offer to retry them all. This covers every page
 * without each one needing its own error handling; pages that want something more specific use QueryBoundary.
 */
export function QueryErrorBar() {
  const qc = useQueryClient();
  const cache = qc.getQueryCache();
  const [busy, setBusy] = useState(false);
  const failed = useSyncExternalStore(
    useCallback((cb) => cache.subscribe(cb), [cache]),
    () => cache.getAll().filter((q) => q.state.status === "error" && q.getObserversCount() > 0 && !quiet(q.state.error) && q.state.data === undefined).map((q) => q.queryHash).sort().join("|"),
  );
  if (!failed) return null;
  const retry = async () => {
    setBusy(true);
    const hashes = new Set(failed.split("|"));
    try { await qc.refetchQueries({ predicate: (q) => hashes.has(q.queryHash), type: "active" }); } finally { setBusy(false); }
  };
  const n = failed.split("|").length;
  return <div className="mb-5"><ErrorState compact title={`${n === 1 ? "Part of this page" : `${n} parts of this page`} could not be loaded`} detail="Your data is safe. This is usually a short network or server hiccup." onRetry={retry} retrying={busy} /></div>;
}
