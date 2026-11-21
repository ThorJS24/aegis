import { useEffect, useState } from "react";
import { cx } from "./ui";

/** Seconds left until `expires` (epoch seconds), counted down once a second. 0 means it has run out; null means there is no code. */
export function useCountdown(expires: number | null | undefined): number | null {
  const [now, setNow] = useState(() => Date.now() / 1000);
  useEffect(() => {
    if (!expires) return;
    setNow(Date.now() / 1000);
    const t = setInterval(() => setNow(Date.now() / 1000), 1000);
    return () => clearInterval(t);
  }, [expires]);
  return expires ? Math.max(0, Math.ceil(expires - now)) : null;
}

/** "Expires in 4:32" with a thin bar that drains, then a plain statement once the code no longer works. */
export function CodeTimer({ expires, total = 300 }: { expires: number | null | undefined; total?: number }) {
  const left = useCountdown(expires);
  if (left === null) return null;
  const done = left === 0;
  const mm = Math.floor(left / 60), ss = String(left % 60).padStart(2, "0");
  return (
    <div role="timer" aria-live="off" className="space-y-1">
      <div className={cx("text-xs", done ? "text-crit font-medium" : left <= 30 ? "text-med" : "text-muted")}>
        {done ? "This code has expired. Send a new one." : <>Code expires in <span className="num font-medium">{mm}:{ss}</span></>}
      </div>
      <div className="h-1 rounded-full bg-line overflow-hidden"><div className={cx("h-full rounded-full transition-[width] duration-1000 ease-linear", done ? "bg-crit" : left <= 30 ? "bg-med" : "bg-brand")} style={{ width: `${Math.min(100, (left / total) * 100)}%` }} /></div>
    </div>
  );
}
