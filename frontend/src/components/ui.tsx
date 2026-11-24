import * as Dialog from "@radix-ui/react-dialog";
import * as Tooltip from "@radix-ui/react-tooltip";
import clsx from "clsx";
import { animate, motion } from "motion/react";
import { Info as InfoIcon, X } from "lucide-react";
import { createContext, useCallback, useContext, useEffect, useId, useMemo, useRef, useState, type ComponentProps, type FormEvent, type ReactNode } from "react";
import { Toaster, toast as sonner } from "sonner";
import { setDirty } from "../lib/dirty";
import { ask } from "./AskConfirm";

export const cx = clsx;

/* ---------------------------------------------------------------- layout */
export function Card({ className, children, ...rest }: ComponentProps<"div">) {
  return <div className={cx("card", className)} {...rest}>{children}</div>;
}

export function CardHeader({ title, sub, action, icon }: { title: ReactNode; sub?: ReactNode; action?: ReactNode; icon?: ReactNode }) {
  return (
    <div className="flex flex-wrap items-start justify-between gap-x-4 gap-y-3 px-5 pt-5 pb-4">
      <div className="flex items-center gap-3 min-w-0">
        {icon && <span className="grid place-items-center size-8 rounded-lg bg-surface2 text-muted shrink-0">{icon}</span>}
        <div className="min-w-0">
          <h3 className="text-sm font-semibold truncate">{title}</h3>
          {sub && <p className="text-xs text-muted mt-0.5">{sub}</p>}
        </div>
      </div>
      {action}
    </div>
  );
}

export function PageHeader({ title, sub, actions }: { title: string; sub?: ReactNode; actions?: ReactNode }) {
  return (
    <div className="flex flex-wrap items-end justify-between gap-4 mb-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">{title}</h1>
        {sub && <p className="text-sm text-muted mt-1 max-w-3xl">{sub}</p>}
      </div>
      {actions && <div className="flex items-center gap-2 flex-wrap no-print max-sm:w-full">{actions}</div>}
    </div>
  );
}

/* --------------------------------------------------------------- controls */
const tones = {
  neutral: "bg-surface2 text-muted border-line",
  brand: "bg-brand/10 text-brand border-brand/25",
  crit: "bg-crit/10 text-crit border-crit/30",
  high: "bg-high/10 text-high border-high/30",
  med: "bg-med/10 text-med border-med/30",
  low: "bg-low/10 text-low border-low/30",
  accent: "bg-accent/10 text-accent border-accent/30",
};
export type Tone = keyof typeof tones;
export const bandTone = (b: string): Tone => (b === "critical" ? "crit" : b === "high" ? "high" : b === "medium" ? "med" : "low");

export function Badge({ tone = "neutral", children, className, dot }: { tone?: Tone; children: ReactNode; className?: string; dot?: boolean }) {
  return (
    <span title={typeof children === "string" ? children : undefined} className={cx("inline-flex items-center gap-1.5 h-6 shrink-0 max-w-full px-2 rounded-md border text-xs font-medium whitespace-nowrap", tones[tone], className)}>
      {dot && <span className="size-1.5 rounded-full bg-current shrink-0" />}
      {/* a long label is cut with an ellipsis inside its own box instead of pushing the page wider; the full text is the tooltip */}
      <span className="min-w-0 truncate [&>svg]:inline [&>svg]:align-middle [&>svg]:mr-1 [&>svg]:-mt-px">{children}</span>
    </span>
  );
}

/** True for a moment after `success` turns true: feed it a mutation's isSuccess and hand the result to Button's `done`. */
export function useDone(success: boolean, ms = 1400) {
  const [on, setOn] = useState(false);
  useEffect(() => {
    if (!success) return;
    setOn(true);
    const t = setTimeout(() => setOn(false), ms);
    return () => clearTimeout(t);
  }, [success, ms]);
  return on;
}

type BtnProps = ComponentProps<"button"> & { variant?: "primary" | "ghost" | "outline" | "danger"; size?: "sm" | "md"; loading?: boolean; done?: boolean; icon?: ReactNode };
/** `done` swaps the icon for a drawn tick for a moment: the spinner that was turning is replaced by proof it finished. */
export function Button({ variant = "outline", size = "md", loading, done, icon, className, children, disabled, ...rest }: BtnProps) {
  const base = "inline-flex items-center justify-center gap-2 rounded-lg font-medium transition-colors disabled:opacity-50 disabled:pointer-events-none select-none";
  const sizes = { sm: "h-8 px-3 text-xs", md: "h-9 px-4 text-sm" };
  const variants = {
    primary: "bg-brand text-[var(--on-brand)] hover:bg-brand/90",
    outline: "border border-line bg-surface hover:bg-surface2",
    ghost: "text-muted hover:bg-surface2 hover:text-ink",
    danger: "border border-crit/40 text-crit hover:bg-crit/10",
  };
  return (
    <button className={cx(base, sizes[size], variants[variant], className)} disabled={disabled || loading} {...rest}>
      {loading ? <span className="size-3.5 rounded-full border-2 border-current border-t-transparent animate-spin" /> : done ? <svg viewBox="0 0 16 16" width="14" height="14" fill="none" stroke="var(--low)" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden><path className="tick-draw" d="M3 8.5l3.2 3.2L13 4.8" /></svg> : icon}
      {children}
    </button>
  );
}

const field = "rounded-lg border border-line bg-surface px-3 text-sm placeholder:text-muted/70 transition-colors focus:border-brand outline-none focus-visible:ring-2 focus-visible:ring-brand/40";
const width = (c?: string) => (c && /(^|\s)w-/.test(c) ? "" : "w-full"); // full width unless the caller sets one
export function Input({ className, ...rest }: ComponentProps<"input">) { return <input className={cx(field, width(className), "h-9", className)} {...rest} />; }
export function Textarea({ className, ...rest }: ComponentProps<"textarea">) { return <textarea className={cx(field, width(className), "py-2 min-h-20 resize-y", className)} {...rest} />; }
export function Select({ className, children, ...rest }: ComponentProps<"select">) { return <select className={cx(field, width(className), "h-9 pr-8", className)} {...rest}>{children}</select>; }

export function Label({ children, hint, htmlFor }: { children: ReactNode; hint?: string; htmlFor?: string }) {
  return <label htmlFor={htmlFor} className="block text-xs font-medium text-muted mb-1.5">{children}{hint && <span className="font-normal"> · {hint}</span>}</label>;
}

/** The caption of a group of controls (a segmented choice, a set of checkboxes). A <label> must belong to one input, so a group gets this instead. */
export function GroupLabel({ children, hint, id }: { children: ReactNode; hint?: string; id?: string }) {
  return <div id={id} className="block text-xs font-medium text-muted mb-1.5">{children}{hint && <span className="font-normal"> · {hint}</span>}</div>;
}

export function Segmented<T extends string | number>({ value, options, onChange, size = "md", className, fill, wrap }: {
  value: T | null; options: { value: T; label: ReactNode; title?: string; present?: string }[]; onChange: (v: T) => void; size?: "sm" | "md"; className?: string; fill?: boolean; wrap?: boolean;
}) {
  const id = useId();
  return (
    <div className={cx("max-w-full p-0.5 rounded-lg bg-surface2 border border-line", wrap ? "inline-flex flex-wrap" : "overflow-x-auto", !wrap && (fill ? "flex w-full sm:inline-flex sm:w-auto" : "inline-flex"), className)} role="radiogroup">
      {options.map((o) => {
        const active = o.value === value;
        return (
          // biome-ignore lint/a11y/useSemanticElements: a segmented control is a radio group built from styled buttons; arrow-key handling and aria-checked are implemented
          <button type="button" key={String(o.value)} role="radio" aria-checked={active} title={o.title} data-present={o.present} onClick={() => onChange(o.value)}
            className={cx("relative rounded-md font-medium transition-colors", fill ? "flex-1 min-w-0 px-1.5 sm:flex-none sm:px-3" : "px-3", size === "sm" ? "h-7 text-xs" : "h-8 text-xs", active ? "text-ink" : "text-muted hover:text-ink")}>
            {active && <motion.span layoutId={`seg-${id}`} className="absolute inset-0 rounded-md bg-surface border border-line" transition={{ duration: 0.18 }} />}
            <span className="relative">{o.label}</span>
          </button>
        );
      })}
    </div>
  );
}

export function Toggle({ checked, onChange, label }: { checked: boolean; onChange: (v: boolean) => void; label?: string }) {
  return (
    <button type="button" role="switch" aria-checked={checked} aria-label={label} onClick={() => onChange(!checked)}
      className={cx("relative h-5 w-9 rounded-full transition-colors shrink-0", checked ? "bg-brand" : "bg-line")}>
      <span className={cx("absolute top-0.5 size-4 rounded-full bg-white shadow-sm transition-all", checked ? "left-[18px]" : "left-0.5")} />
    </button>
  );
}

/* ------------------------------------------------------------------ data */
export function Ring({ value, size = 140, stroke = 10, color = "var(--brand)", children }: { value: number; size?: number; stroke?: number; color?: string; children?: ReactNode }) {
  const r = (size - stroke) / 2, c = 2 * Math.PI * r;
  return (
    <div className="relative shrink-0" style={{ width: size, height: size }}>
      <svg width={size} height={size} className="-rotate-90">
        <circle cx={size / 2} cy={size / 2} r={r} fill="none" stroke="var(--line)" strokeWidth={stroke} />
        <motion.circle cx={size / 2} cy={size / 2} r={r} fill="none" stroke={color} strokeWidth={stroke} strokeLinecap="round"
          strokeDasharray={c} initial={{ strokeDashoffset: c }} animate={{ strokeDashoffset: c * (1 - Math.max(0, Math.min(100, value)) / 100) }}
          transition={{ duration: 0.9, ease: "easeOut" }} />
      </svg>
      <div className="absolute inset-0 grid place-items-center text-center">{children}</div>
    </div>
  );
}

export function Bar({ value, color = "var(--brand)", className, height = 6 }: { value: number; color?: string; className?: string; height?: number }) {
  return (
    <div className={cx("rounded-full bg-line overflow-hidden", className)} style={{ height }}>
      <motion.div className="h-full rounded-full" style={{ background: color }} initial={{ width: 0 }} animate={{ width: `${Math.max(0, Math.min(100, value))}%` }} transition={{ duration: 0.6, ease: "easeOut" }} />
    </div>
  );
}

/** Counts up to the value (ported from the Magic UI "number ticker" idea; only runs when the value changes). */
export function AnimatedNumber({ value, decimals = 0, className }: { value: number; decimals?: number; className?: string }) {
  const ref = useRef<HTMLSpanElement>(null);
  const prev = useRef(0);
  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    const controls = animate(prev.current, value, {
      duration: 0.8, ease: "easeOut",
      onUpdate: (v) => { el.textContent = v.toFixed(decimals); },
    });
    prev.current = value;
    return () => controls.stop();
  }, [value, decimals]);
  return <span ref={ref} className={cx("num", className)}>{value.toFixed(decimals)}</span>;
}

export function Stat({ label, value, sub, tone }: { label: string; value: ReactNode; sub?: ReactNode; tone?: Tone }) {
  const color = tone === "crit" ? "text-crit" : tone === "high" ? "text-high" : tone === "med" ? "text-med" : tone === "low" ? "text-low" : "";
  return (
    <div className="min-w-0">
      <div className="text-xs text-muted">{label}</div>
      <div className={cx("text-2xl font-semibold tracking-tight num mt-1", color)}>{value}</div>
      {sub && <div className="text-xs text-muted mt-0.5">{sub}</div>}
    </div>
  );
}

const SLOTS = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11];
export function Skeleton({ className }: { className?: string }) { return <div className={cx("skeleton", className)} />; }

/** What a card or a list looks like before it has data: same footprint, so nothing jumps when the real content arrives. */
export function SkeletonCard({ rows = 3, className }: { rows?: number; className?: string }) {
  return (
    <div className={cx("card p-5 space-y-3", className)} aria-hidden>
      <Skeleton className="h-4 w-40" />
      {SLOTS.slice(0, rows).map((i) => <Skeleton key={i} className={cx("h-3", i === rows - 1 ? "w-2/3" : "w-full")} />)}
    </div>
  );
}

/** A whole page's worth of grey blocks, announced once to a screen reader instead of once per block. */
export function PageSkeleton({ cards = 6 }: { cards?: number }) {
  return (
    <div role="status" aria-live="polite" aria-busy="true" className="space-y-6">
      <span className="sr-only">Loading</span>
      <div aria-hidden className="space-y-2"><Skeleton className="h-8 w-64" /><Skeleton className="h-4 w-96 max-w-full" /></div>
      <div aria-hidden className="grid sm:grid-cols-2 lg:grid-cols-3 gap-4">{SLOTS.slice(0, cards).map((i) => <SkeletonCard key={i} rows={i % 2 ? 4 : 3} />)}</div>
    </div>
  );
}

/** Content that rises into place the first time it scrolls into view (once; never again on the way back up). */
export function Reveal({ children, className, delay = 0 }: { children: ReactNode; className?: string; delay?: number }) {
  return (
    <motion.div className={className} initial={{ opacity: 0, y: 10 }} whileInView={{ opacity: 1, y: 0 }} viewport={{ once: true, margin: "0px 0px -8% 0px" }} transition={{ duration: 0.28, delay, ease: [0.23, 1, 0.32, 1] }}>
      {children}
    </motion.div>
  );
}

export function Empty({ icon, title, hint, action }: { icon?: ReactNode; title: string; hint?: string; action?: ReactNode }) {
  return (
    <div className="grid place-items-center text-center py-14 px-6 fade-rise">
      {icon && <div className="size-11 rounded-xl bg-surface2 grid place-items-center text-muted mb-3">{icon}</div>}
      <div className="text-sm font-medium">{title}</div>
      {hint && <div className="text-xs text-muted mt-1 max-w-sm">{hint}</div>}
      {action && <div className="mt-4">{action}</div>}
    </div>
  );
}

export function Spark({ data, color = "var(--brand)", height = 44 }: { data: number[]; color?: string; height?: number }) {
  const id = useId();
  const w = 200, max = Math.max(1, ...data);
  const pts = data.map((v, i) => [(i / Math.max(1, data.length - 1)) * w, height - 3 - (v / max) * (height - 8)]);
  const line = pts.map(([x, y], i) => `${i ? "L" : "M"}${x.toFixed(1)},${y.toFixed(1)}`).join(" ");
  return (
    <svg viewBox={`0 0 ${w} ${height}`} preserveAspectRatio="none" className="w-full" style={{ height }}>
      <defs><linearGradient id={id} x1="0" y1="0" x2="0" y2="1"><stop offset="0" stopColor={color} stopOpacity=".18" /><stop offset="1" stopColor={color} stopOpacity="0" /></linearGradient></defs>
      <path d={`${line} L${w},${height} L0,${height} Z`} fill={`url(#${id})`} />
      <path d={line} fill="none" stroke={color} strokeWidth="1.5" strokeLinejoin="round" vectorEffect="non-scaling-stroke" />
    </svg>
  );
}

export function Tip({ label, children }: { label: ReactNode; children: ReactNode }) {
  return (
    <Tooltip.Root delayDuration={250}>
      <Tooltip.Trigger asChild>{children}</Tooltip.Trigger>
      <Tooltip.Portal>
        <Tooltip.Content sideOffset={6} className="z-[80] max-w-xs rounded-md bg-ink text-bg px-2.5 py-1.5 text-xs shadow-md">{label}</Tooltip.Content>
      </Tooltip.Portal>
    </Tooltip.Root>
  );
}

/* --------------------------------------------------------------- overlays */
export function Drawer({ open, onClose, title, sub, children, width = 520 }: { open: boolean; onClose: () => void; title: ReactNode; sub?: ReactNode; children: ReactNode; width?: number }) {
  const { track, tryClose } = useDiscard(open, onClose);
  return (
    <Dialog.Root open={open} onOpenChange={(o) => { if (!o) void tryClose(); }}>
      <Dialog.Portal>
        <Dialog.Overlay className="ov fixed inset-0 z-40 bg-black/50" />
        <Dialog.Content onInput={track} aria-describedby={undefined} className="drawer fixed right-0 top-0 bottom-0 z-50 bg-surface border-l border-line flex flex-col max-w-full outline-none" style={{ width }}>
          <div className="flex items-start justify-between gap-4 p-5 border-b border-line">
            <div className="min-w-0">
              <Dialog.Title className="text-lg font-semibold tracking-tight">{title}</Dialog.Title>
              {sub && <div className="text-xs text-muted mt-1">{sub}</div>}
            </div>
            <Dialog.Close aria-label="Close" className="size-8 grid place-items-center rounded-lg hover:bg-surface2 text-muted"><X size={16} /></Dialog.Close>
          </div>
          <div className="flex-1 overflow-y-auto p-5">{children}</div>
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
}

/**
 * If something was typed into a dialog or drawer, closing it by the backdrop, Escape or the X asks first, so a stray click does not throw the text away.
 * Closing because the work was saved (the page turns `open` off itself) does not ask. Passwords, one-time codes and search boxes are not work.
 */
function useDiscard(open: boolean, onClose: () => void) {
  const typed = useRef(false);
  const key = useRef(Symbol("dialog")).current;
  // biome-ignore lint/correctness/useExhaustiveDependencies: `open` is the trigger: each time it opens it starts clean
  useEffect(() => { typed.current = false; setDirty(key, false); return () => setDirty(key, false); }, [open]);
  useEffect(() => {
    if (!open) return;
    const h = (e: BeforeUnloadEvent) => { if (typed.current) { e.preventDefault(); e.returnValue = ""; } };
    window.addEventListener("beforeunload", h);
    return () => window.removeEventListener("beforeunload", h);
  }, [open]);
  const track = (e: FormEvent) => {
    const t = e.target as HTMLInputElement;
    if (t.type === "password" || t.autocomplete === "one-time-code" || t.type === "checkbox" || t.type === "radio" || t.type === "search") return;
    if ((t.value ?? "").trim().length > 0) { typed.current = true; setDirty(key, true); }
  };
  const tryClose = async () => {
    if (typed.current && !(await ask("You have started typing here. Close it and lose what you wrote?", { title: "Discard what you typed?", action: "Discard" }))) return;
    setDirty(key, false);
    onClose();
  };
  return { track, tryClose };
}

export function Modal({ open, onClose, title, children, width = 480 }: { open: boolean; onClose: () => void; title: ReactNode; children: ReactNode; width?: number }) {
  const { track, tryClose } = useDiscard(open, onClose);
  return (
    <Dialog.Root open={open} onOpenChange={(o) => { if (!o) void tryClose(); }}>
      <Dialog.Portal>
        <Dialog.Overlay className="ov fixed inset-0 z-50 bg-black/55" />
        <Dialog.Content onInput={track} aria-describedby={undefined} className="modal card fixed left-1/2 top-1/2 -translate-x-1/2 -translate-y-1/2 z-50 w-[calc(100vw-2rem)] p-6 max-h-[90vh] overflow-y-auto outline-none" style={{ maxWidth: width }}>
          <div className="flex items-center justify-between mb-4">
            <Dialog.Title className="text-lg font-semibold tracking-tight">{title}</Dialog.Title>
            <Dialog.Close aria-label="Close" className="size-8 grid place-items-center rounded-lg hover:bg-surface2 text-muted"><X size={16} /></Dialog.Close>
          </div>
          {children}
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
}

/** Small "how is this calculated?" hint next to a label. */
export function Info({ text }: { text: ReactNode }) {
  return (
    <Tip label={text}>
      <button type="button" aria-label="How is this calculated?" className="inline-grid place-items-center size-4 rounded-full text-muted hover:text-ink align-middle"><InfoIcon size={13} /></button>
    </Tip>
  );
}

/* ------------------------------------------------------------------ toast */
type ToastFn = (text: string, tone?: "ok" | "error" | "info" | "alert", action?: { label: string; onClick: () => void }) => void;
const ToastCtx = createContext<ToastFn>(() => {});
export const useToast = () => useContext(ToastCtx);

export function ToastProvider({ children }: { children: ReactNode }) {
  const push = useCallback<ToastFn>((text, tone = "info", action) => {
    const ms = action ? 9000 : tone === "alert" ? 7000 : 3500;
    const opts = { duration: ms, className: ms === 9000 ? "toast-d9" : ms === 7000 ? "toast-d7" : "toast-d3", ...(action ? { action: { label: action.label, onClick: action.onClick } } : {}) };
    if (tone === "error") sonner.error(text, opts);
    else if (tone === "ok") sonner.success(text, opts);
    else if (tone === "alert") sonner.warning(text, opts);
    else sonner(text, opts);
  }, []);
  const value = useMemo(() => push, [push]);
  return (
    <ToastCtx.Provider value={value}>
      <Tooltip.Provider>{children}</Tooltip.Provider>
      <Toaster position="bottom-right" visibleToasts={3} toastOptions={{ classNames: { toast: "!bg-surface !text-ink !border !border-line !text-[13px] !rounded-xl", description: "!text-muted" } }} />
    </ToastCtx.Provider>
  );
}

export function Tabs<T extends string>({ value, onChange, tabs }: { value: T; onChange: (v: T) => void; tabs: { id: T; label: ReactNode; count?: number }[] }) {
  const bar = useRef<HTMLDivElement>(null);
  const uid = useId();
  const [edge, setEdge] = useState({ left: false, right: false });
  const measure = useCallback(() => {
    const el = bar.current;
    if (el) setEdge({ left: el.scrollLeft > 4, right: el.scrollLeft + el.clientWidth < el.scrollWidth - 4 });
  }, []);
  // A row that scrolls sideways says so: a fade on the side with more tabs, and the chosen tab is always brought into view.
  // biome-ignore lint/correctness/useExhaustiveDependencies: value is the trigger: the chosen tab moves into view when it changes
  useEffect(() => {
    const el = bar.current;
    const on = el?.querySelector<HTMLElement>('[aria-selected="true"]');
    if (el && on) { // scroll the row itself, never the page (scrollIntoView would also move the page to a tab bar below the fold)
      if (on.offsetLeft < el.scrollLeft) el.scrollLeft = on.offsetLeft - 8;
      else if (on.offsetLeft + on.offsetWidth > el.scrollLeft + el.clientWidth) el.scrollLeft = on.offsetLeft + on.offsetWidth - el.clientWidth + 8;
    }
    measure();
  }, [value, measure]);
  useEffect(() => {
    const el = bar.current;
    if (!el || typeof ResizeObserver === "undefined") return;
    const ro = new ResizeObserver(measure);
    ro.observe(el);
    return () => ro.disconnect();
  }, [measure]);
  const fade = `linear-gradient(to right, ${edge.left ? "transparent, #000 28px" : "#000, #000"}, ${edge.right ? "#000 calc(100% - 28px), transparent" : "#000, #000"})`;
  return (
    <div ref={bar} onScroll={measure} className="flex gap-1 border-b border-line overflow-x-auto [scrollbar-width:none]" role="tablist" style={edge.left || edge.right ? { maskImage: fade, WebkitMaskImage: fade } : undefined}>
      {tabs.map((t) => (
        <button type="button" key={t.id} role="tab" aria-selected={value === t.id} onClick={() => onChange(t.id)}
          className={cx("relative px-3 h-10 text-sm font-medium whitespace-nowrap transition-colors", value === t.id ? "text-ink" : "text-muted hover:text-ink")}>
          <span className="flex items-center gap-2">{t.label}{t.count !== undefined && <span className="text-xs px-1.5 rounded bg-surface2 text-muted num">{t.count}</span>}</span>
          {value === t.id && <motion.span layoutId={`tab-${uid}`} transition={{ duration: 0.22, ease: [0.23, 1, 0.32, 1] }} className="absolute left-2 right-2 -bottom-px h-0.5 rounded-full bg-brand" />}
        </button>
      ))}
    </div>
  );
}

export function Kbd({ children }: { children: ReactNode }) {
  return <kbd className="px-1.5 h-5 inline-grid place-items-center rounded border border-line bg-surface2 text-[11px] font-mono text-muted">{children}</kbd>;
}
