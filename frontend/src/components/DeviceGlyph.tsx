import { cx } from "./ui";

export type Led = "ok" | "warn" | "crit" | "off";
const LED: Record<Led, string> = { ok: "var(--low)", warn: "var(--med)", crit: "var(--crit)", off: "var(--muted)" };

/**
 * One hand-drawn line illustration per device kind, on a 64 x 64 grid. Strokes use the current text colour so it
 * works in both themes; the only fill colour is the status LED, which blinks (and stops for reduced-motion users).
 */
export function DeviceGlyph({ kind, size = 40, led = "ok", className, blink = true }: { kind: string; size?: number; led?: Led; className?: string; blink?: boolean }) {
  const dot = (x: number, y: number, k?: string) => <circle key={k ?? `${x}${y}`} cx={x} cy={y} r={1.9} fill={LED[led]} className={blink && led !== "off" ? "led" : undefined} />;
  const body = (() => {
    switch (kind) {
      case "internet": return (<><circle cx="32" cy="32" r="21" /><ellipse cx="32" cy="32" rx="9" ry="21" /><path d="M11 32h42M14 21h36M14 43h36" />{dot(52, 12)}</>);
      case "firewall": return (<><rect x="9" y="14" width="46" height="36" rx="2" /><path d="M9 26h46M9 38h46M24 14v12M40 14v12M16 26v12M32 26v12M48 26v12M24 38v12M40 38v12" />{dot(50, 56)}</>);
      case "router": return (<><rect x="8" y="30" width="48" height="20" rx="3" /><path d="M14 40h6M24 40h6M34 40h6M44 40h6" /><path d="M20 30V18M44 30V14M16 14l4-4 4 4M40 10l4-4 4 4" />{dot(50, 36)}</>);
      case "server": return (<><rect x="11" y="9" width="42" height="14" rx="2" /><rect x="11" y="25" width="42" height="14" rx="2" /><rect x="11" y="41" width="42" height="14" rx="2" /><path d="M17 16h14M17 32h14M17 48h14" />{dot(46, 16, "a")}{dot(46, 32, "b")}{dot(46, 48, "c")}</>);
      case "database": return (<><ellipse cx="32" cy="14" rx="19" ry="7" /><path d="M13 14v36c0 4 8.5 7 19 7s19-3 19-7V14M13 26c0 4 8.5 7 19 7s19-3 19-7M13 38c0 4 8.5 7 19 7s19-3 19-7" />{dot(46, 48)}</>);
      case "web": return (<><rect x="7" y="12" width="50" height="40" rx="3" /><path d="M7 22h50" /><circle cx="13" cy="17" r="1" /><circle cx="18" cy="17" r="1" /><circle cx="32" cy="38" r="9" /><path d="M23 38h18M32 29c-4 5-4 13 0 18M32 29c4 5 4 13 0 18" />{dot(51, 17)}</>);
      case "mail": return (<><rect x="8" y="16" width="48" height="32" rx="3" /><path d="M8 19l24 17 24-17" /><path d="M2 32h5M57 32h5" />{dot(50, 44)}</>);
      case "wifi": return (<><rect x="14" y="44" width="36" height="10" rx="5" /><path d="M20 36a17 17 0 0 1 24 0M14 29a26 26 0 0 1 36 0M26 42a8 8 0 0 1 12 0" />{dot(44, 49)}</>);
      case "iot": return (<><path d="M10 16h36a6 6 0 0 1 6 6v10a6 6 0 0 1-6 6H10z" /><circle cx="30" cy="27" r="7" /><circle cx="30" cy="27" r="2.5" /><path d="M20 38l-5 14h20l-5-14M52 25h6" />{dot(46, 20)}</>);
      case "endpoint": return (<><rect x="9" y="10" width="46" height="30" rx="2" /><path d="M24 50h16M32 40v10M16 56h32" /><path d="M16 20h14M16 27h22" />{dot(49, 34)}</>);
      case "cloud": return (<><path d="M18 46a10 10 0 0 1-1-20 14 14 0 0 1 27-3 11 11 0 0 1 2 23z" /><path d="M24 36l6 6 10-12" />{dot(51, 18)}</>);
      case "ids": return (<><path d="M5 32c8-12 17-18 27-18s19 6 27 18c-8 12-17 18-27 18S13 44 5 32z" /><circle cx="32" cy="32" r="9" /><circle cx="32" cy="32" r="3.5" fill="currentColor" />{dot(54, 14)}</>);
      case "vpn": return (<><rect x="20" y="29" width="24" height="20" rx="3" /><path d="M25 29v-6a7 7 0 0 1 14 0v6" /><circle cx="32" cy="39" r="2.5" /><path d="M32 41.5V45M2 39h16M46 39h16" strokeDasharray="3 3" />{dot(52, 22)}</>);
      case "payment": return (<><rect x="6" y="14" width="40" height="26" rx="3" /><path d="M6 22h40M12 33h10" /><rect x="40" y="28" width="18" height="26" rx="2" /><rect x="44" y="32" width="10" height="6" /><path d="M44 44h2M48 44h2M52 44h2M44 48h2M48 48h2M52 48h2" />{dot(52, 20)}</>);
      default: return (<><rect x="12" y="14" width="40" height="36" rx="4" />{dot(46, 20)}</>);
    }
  })();
  return (
    <svg viewBox="0 0 64 64" width={size} height={size} fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" className={cx("shrink-0", className)} aria-hidden>
      {body}
    </svg>
  );
}
