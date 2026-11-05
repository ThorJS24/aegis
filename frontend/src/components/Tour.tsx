// biome-ignore-all lint/suspicious/noArrayIndexKey: these lists are built in place and never reordered or filtered while shown, and their items have no identity of their own, so the position is the key
import { ArrowLeft, ArrowRight, Check, X } from "lucide-react";
import { motion } from "motion/react";
import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import { useLocation } from "react-router";
import { goTo } from "../lib/nav";
import { usePresenter } from "../lib/presenter";
import { TOURS, tourStore, useTourState, type TourStep } from "../lib/tours";
import { Button, cx, Kbd } from "./ui";

interface Box { x: number; y: number; w: number; h: number }
const PAD = 8, CARD_W = 360, GAP = 16;
const reduced = () => typeof matchMedia === "function" && matchMedia("(prefers-reduced-motion: reduce)").matches;
const narrow = () => window.innerWidth < 1024; // the sidebar is hidden below this width

const area = (a: { x: number; y: number; w: number; h: number }, b: { x: number; y: number; w: number; h: number }) =>
  Math.max(0, Math.min(a.x + a.w, b.x + b.w) - Math.max(a.x, b.x)) * Math.max(0, Math.min(a.y + a.h, b.y + b.h) - Math.max(a.y, b.y));

/**
 * Put the card where it covers the least of the highlighted element. The step's preferred side is tried first, then the other sides,
 * then the top and bottom of the screen; `reserve` keeps clear of a bar fixed to the bottom (presenter mode).
 */
function place(box: Box | null, step: TourStep, ch: number, reserve = 0): { left: number; top: number } {
  const vw = window.innerWidth, vh = window.innerHeight - reserve;
  const cw = Math.min(CARD_W, vw - 24);
  if (!box) return { left: (vw - cw) / 2, top: Math.max(24, (vh - ch) / 2) };
  const room = { right: vw - (box.x + box.w), left: box.x, bottom: vh - (box.y + box.h), top: box.y };
  const first = step.place && step.place !== "auto" ? step.place : (Object.entries(room).sort((a, b) => b[1] - a[1])[0][0] as "right" | "left" | "top" | "bottom");
  const clamp = (l: number, t: number) => ({ left: Math.min(Math.max(12, l), Math.max(12, vw - cw - 12)), top: Math.min(Math.max(12, t), Math.max(12, vh - ch - 12)) });
  const at = (side: string) => {
    if (side === "right") return clamp(box.x + box.w + GAP, box.y + box.h / 2 - ch / 2);
    if (side === "left") return clamp(box.x - cw - GAP, box.y + box.h / 2 - ch / 2);
    if (side === "bottom") return clamp(box.x + box.w / 2 - cw / 2, box.y + box.h + GAP);
    if (side === "top") return clamp(box.x + box.w / 2 - cw / 2, box.y - ch - GAP);
    if (side === "screen-bottom") return clamp(vw / 2 - cw / 2, vh - ch - 12);
    return clamp(vw / 2 - cw / 2, 12); // screen-top
  };
  let best: { left: number; top: number } | null = null, bestCost = Infinity;
  for (const side of [first, "right", "left", "bottom", "top", "screen-bottom", "screen-top"]) {
    const pos = at(side);
    const cost = area({ x: pos.left, y: pos.top, w: cw, h: ch }, box);
    if (cost < bestCost) { best = pos; bestCost = cost; }
    if (cost === 0) break;
  }
  return best!;
}

/** Follow an element's rectangle without polling: observers and scroll/resize events, coalesced to one update per frame. */
function track(el: HTMLElement, set: (b: Box | null) => void): () => void {
  let raf = 0;
  const read = () => {
    raf = 0;
    const r = el.getBoundingClientRect();
    const visible = r.width > 1 && r.height > 1 && el.isConnected; // display:none (the hidden sidebar) reports an empty box
    set(visible ? { x: r.left, y: r.top, w: r.width, h: r.height } : null);
  };
  const queue = () => { if (!raf) raf = requestAnimationFrame(read); };
  const ro = new ResizeObserver(queue);
  ro.observe(el); ro.observe(document.body);
  const mo = new MutationObserver(queue);
  mo.observe(document.body, { childList: true, subtree: true, attributes: true, attributeFilter: ["class", "style"] });
  window.addEventListener("scroll", queue, true);
  window.addEventListener("resize", queue);
  queue();
  return () => { cancelAnimationFrame(raf); ro.disconnect(); mo.disconnect(); window.removeEventListener("scroll", queue, true); window.removeEventListener("resize", queue); };
}

/** Spotlight tour: follows the target, navigates between pages, and can click things for you. Mounted once, inside the router. */
export function TourHost() {
  const { id, step: idx, auto } = useTourState();
  const presenting = usePresenter().running;
  const tour = TOURS.find((t) => t.id === id);
  const step = tour?.steps[idx];
  const loc = useLocation();
  const [box, setBox] = useState<Box | null>(null);
  const [ch, setCh] = useState(200);
  const [done, setDone] = useState(false);
  const card = useRef<HTMLDivElement>(null);
  const next = useRef<HTMLButtonElement>(null);
  const token = useRef(0);
  const waits = !!step?.interactive && !!step?.expect && !auto; // the person is meant to do this step themselves

  const stop = useCallback(() => tourStore.stop(), []);
  const go = useCallback((n: number) => {
    if (!tour) return;
    if (n >= tour.steps.length) { tourStore.done(tour.id); tourStore.stop(); return; }
    tourStore.go(Math.max(0, n));
  }, [tour]);

  useEffect(() => { tourStore.resume(); }, []);

  // Open a step: be on the right page, run its action (unless the person is meant to), then follow the target.
  // biome-ignore lint/correctness/useExhaustiveDependencies: tour?.id, idx is a trigger: the effect re-runs when it changes and does not read the value
  useEffect(() => {
    if (!step) { setBox(null); return; }
    const mine = ++token.current;
    let untrack = () => {}, stopped = false;
    setDone(false);
    const sel = () => (narrow() && step.mobileTarget ? step.mobileTarget : step.target);
    const find = () => { const s = sel(); return s ? document.querySelector<HTMLElement>(s) : null; };
    const until = async (ok: () => boolean, ms = 2500) => { const t0 = performance.now(); while (!stopped && !ok() && performance.now() - t0 < ms) await new Promise((r) => setTimeout(r, 80)); };
    (async () => {
      if (step.route && loc.pathname !== step.route.split("?")[0]) goTo(step.route);
      if (step.before && !waits) { await until(() => !sel() || !!find()); await step.before(); }
      await until(() => !sel() || !!find());
      if (stopped || mine !== token.current) return;
      const el = find();
      if (!el) { setBox(null); return; }
      el.scrollIntoView({ block: "center", inline: "nearest", behavior: reduced() ? "auto" : "smooth" });
      untrack = track(el, setBox);
    })();
    return () => { stopped = true; untrack(); };
  }, [tour?.id, idx]); // eslint-disable-line react-hooks/exhaustive-deps

  // A step that asks the person to do something stays locked until they have.
  // biome-ignore lint/correctness/useExhaustiveDependencies: tour?.id, idx is a trigger: the effect re-runs when it changes and does not read the value
  useEffect(() => {
    if (!waits || !step?.expect) return;
    const t = window.setInterval(() => { try { if (step.expect!()) { setDone(true); window.clearInterval(t); } } catch { /* page not ready */ } }, 300);
    return () => window.clearInterval(t);
  }, [waits, tour?.id, idx]); // eslint-disable-line react-hooks/exhaustive-deps

  // Presenter mode: move on by itself once the spotlight has settled on this step.
  // biome-ignore lint/correctness/useExhaustiveDependencies: deliberate: it runs for the stated trigger only; the other values are read fresh when it fires, or are stable handlers
  useEffect(() => {
    if (!auto || !tour || !step) return;
    const t = window.setTimeout(() => go(idx + 1), auto);
    return () => window.clearTimeout(t);
  }, [auto, tour?.id, idx, step, go]); // eslint-disable-line react-hooks/exhaustive-deps

  // biome-ignore lint/correctness/useExhaustiveDependencies: idx, tour?.id, box, done is a trigger: the effect re-runs when it changes and does not read the value
  useLayoutEffect(() => { if (card.current) setCh(card.current.offsetHeight); }, [idx, tour?.id, box, done]);
  // biome-ignore lint/correctness/useExhaustiveDependencies: idx, tour?.id, done is a trigger: the effect re-runs when it changes and does not read the value
  useEffect(() => { if (step) next.current?.focus({ preventScroll: true }); }, [idx, tour?.id, done]); // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => {
    if (!tour) return;
    const key = (e: KeyboardEvent) => {
      if (e.target instanceof HTMLElement && /^(INPUT|TEXTAREA|SELECT)$/.test(e.target.tagName)) return;
      if (e.key === "Escape") stop(); else if (e.key === "ArrowRight" && (!waits || done)) go(idx + 1); else if (e.key === "ArrowLeft") go(idx - 1);
    };
    window.addEventListener("keydown", key);
    return () => window.removeEventListener("keydown", key);
  }, [tour, idx, go, stop, waits, done]);

  if (!tour || !step) return null;
  const hole = box ? { x: box.x - PAD, y: box.y - PAD, w: box.w + PAD * 2, h: box.h + PAD * 2 } : null;
  const pos = place(hole, step, ch, presenting ? 92 : 0);
  const last = idx === tour.steps.length - 1;
  const locked = waits && !done;
  const spring = reduced() ? { duration: 0 } : { type: "spring" as const, stiffness: 260, damping: 32 };
  const phoneNote = narrow() && step.mobileTarget && step.target && !!step.target.startsWith("aside");

  return (
    <div className="fixed inset-0 z-[90]" role="presentation">
      {/* biome-ignore lint/a11y/noStaticElementInteractions: a transparent shield that stops clicks reaching the page while a tour step is explaining it; it carries no action of its own */}
      {!step.interactive && <div className="absolute inset-0" role="presentation" onClick={(e) => e.stopPropagation()} />}
      {/* The dim layer is a huge shadow around a hole that moves; the hole itself lets clicks through. */}
      <motion.div aria-hidden className="absolute rounded-xl pointer-events-none border-2 border-brand"
        initial={false} animate={hole ? { left: hole.x, top: hole.y, width: hole.w, height: hole.h, opacity: 1 } : { left: window.innerWidth / 2, top: window.innerHeight / 2, width: 0, height: 0, opacity: 0 }}
        transition={spring} style={{ boxShadow: "0 0 0 9999px rgba(8,10,15,0.62)" }} />
      {!hole && <div className="absolute inset-0 bg-[rgba(8,10,15,0.62)] pointer-events-none" />}
      <motion.div ref={card} role="dialog" aria-modal="false" aria-label={`${tour.title}, step ${idx + 1} of ${tour.steps.length}`} aria-live="polite"
        className="absolute rounded-xl border border-line bg-surface shadow-lg p-5" style={{ width: CARD_W, maxWidth: "calc(100vw - 24px)" }}
        initial={false} animate={{ left: pos.left, top: pos.top }} transition={spring}>
        <div className="flex items-center justify-between gap-3 mb-3">
          <span className="text-xs text-muted num">{tour.title} · {idx + 1} of {tour.steps.length}</span>
          <button type="button" onClick={stop} aria-label="End tour" className="size-7 -mr-1.5 grid place-items-center rounded-lg text-muted hover:bg-surface2"><X size={15} /></button>
        </div>
        <h2 className="text-base font-semibold tracking-tight">{step.title}</h2>
        <p className="text-sm text-muted leading-relaxed mt-2">{step.body}</p>
        {phoneNote && <p className="text-xs text-muted mt-2">The sidebar is behind the menu button on this screen.</p>}
        {step.task && waits && (
          <div className={cx("mt-3 text-xs rounded-lg px-3 py-2 font-medium flex items-center gap-2", done ? "bg-low/10 text-low" : "bg-brand/10 text-brand")} role="status">
            {done ? <><Check size={13} strokeWidth={3} />Done. Carry on.</> : <><span className="flex-1">{step.task}</span><button type="button" onClick={() => { void step.before?.(); }} className="underline underline-offset-2 shrink-0">Do it for me</button></>}
          </div>
        )}
        {step.task && !waits && <p className="mt-3 text-xs rounded-lg bg-brand/10 text-brand px-3 py-2 font-medium">{step.task}</p>}
        <div className="flex gap-1 mt-4" aria-hidden>{tour.steps.map((_, i) => <span key={i} className={cx("h-1 rounded-full flex-1 transition-colors", i <= idx ? "bg-brand" : "bg-line")} />)}</div>
        <div className="flex items-center gap-2 mt-4">
          <Button size="sm" variant="ghost" onClick={() => go(idx - 1)} disabled={idx === 0} icon={<ArrowLeft size={14} />}>Back</Button>
          <span className="flex-1 hidden sm:flex items-center gap-1 text-[11px] text-muted"><Kbd>←</Kbd><Kbd>→</Kbd></span>
          {locked && <button type="button" onClick={() => go(idx + 1)} className="text-xs text-muted underline underline-offset-2">Skip</button>}
          {step.cta && last && <Button size="sm" onClick={() => { tourStore.done(tour.id); tourStore.stop(); goTo(step.cta!.to); }}>{step.cta.label}</Button>}
          {step.cta && !last && <Button size="sm" onClick={() => { tourStore.stop(); goTo(step.cta!.to); }}>{step.cta.label}</Button>}
          <button type="button" ref={next} onClick={() => go(idx + 1)} disabled={locked} className="h-8 px-3 rounded-lg bg-brand text-[var(--on-brand)] text-[13px] font-medium inline-flex items-center gap-1.5 hover:opacity-90 disabled:opacity-40 disabled:pointer-events-none">{last ? "Finish" : "Next"}{!last && <ArrowRight size={14} />}</button>
        </div>
      </motion.div>
    </div>
  );
}
