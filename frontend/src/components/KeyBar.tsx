import { ArrowDown, ArrowUp, CornerDownLeft, History } from "lucide-react";
import type { RefObject } from "react";

const btn = "min-w-11 h-11 px-3 shrink-0 grid place-items-center rounded-md border border-[var(--term-line)] bg-[var(--term-key)] text-[var(--term-ink)] text-xs font-mono active:bg-[var(--term-key-on)] focus-visible:outline-2 focus-visible:outline-[var(--term-accent)]";

/** Sends a key to the terminal's input as if it had been typed, so the terminal needs no special code for it. */
function press(el: HTMLInputElement | null, init: KeyboardEventInit) {
  if (!el) return;
  el.focus({ preventScroll: true });
  el.dispatchEvent(new KeyboardEvent("keydown", { bubbles: true, cancelable: true, ...init }));
}

/** Types characters at the caret, the way the keyboard would (React sees a real input event). */
function type(el: HTMLInputElement | null, text: string) {
  if (!el) return;
  el.focus({ preventScroll: true });
  const at = el.selectionStart ?? el.value.length;
  const next = el.value.slice(0, at) + text + el.value.slice(el.selectionEnd ?? at);
  Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")?.set?.call(el, next);
  el.dispatchEvent(new Event("input", { bubbles: true }));
  const pos = at + text.length;
  el.setSelectionRange(pos, pos);
}

const CHARS = ["|", "&", "-", "/", "\\", "~", "\"", "$", ".", "*", ":", "<", ">"];

/**
 * The keys a phone keyboard hides or buries: Tab, the arrows, Ctrl+C, Ctrl+L, history search, Enter (for when the phone's keyboard is closed) and the symbols commands need. Each is 44 px, the touch-target guideline. Buttons do not take
 * focus from the input, so the phone's keyboard stays open while you tap them.
 */
export function KeyBar({ input }: { input: RefObject<HTMLInputElement | null> }) {
  const keep = (e: React.PointerEvent | React.MouseEvent) => e.preventDefault();
  const k = (label: string, aria: string, init: KeyboardEventInit, icon?: React.ReactNode) => (
    <button key={aria} type="button" className={btn} aria-label={aria} onPointerDown={keep} onClick={() => press(input.current, init)}>{icon ?? label}</button>
  );
  return (
    <div role="toolbar" aria-label="Terminal keys" className="flex gap-1.5 overflow-x-auto px-2 py-1.5 border-t border-[var(--term-line)] bg-[var(--term-bar)] touch-pan-x">
      {k("Tab", "Tab, complete the command", { key: "Tab", code: "Tab" })}
      {k("", "Previous command", { key: "ArrowUp", code: "ArrowUp" }, <ArrowUp size={15} />)}
      {k("", "Next command", { key: "ArrowDown", code: "ArrowDown" }, <ArrowDown size={15} />)}
      {k("^R", "Search the command history", { key: "r", code: "KeyR", ctrlKey: true }, <History size={15} />)}
      {k("^C", "Control C, stop", { key: "c", code: "KeyC", ctrlKey: true })}
      {k("^L", "Control L, clear the screen", { key: "l", code: "KeyL", ctrlKey: true })}
      {CHARS.map((c) => <button key={c} type="button" className={btn} aria-label={`Type ${c}`} onPointerDown={keep} onClick={() => type(input.current, c)}>{c}</button>)}
      <button type="button" className={btn} aria-label="Enter, run the command" onPointerDown={keep} onClick={() => press(input.current, { key: "Enter", code: "Enter" })}><CornerDownLeft size={15} /></button>
    </div>
  );
}
