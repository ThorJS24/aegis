import { type ReactNode, useCallback, useEffect, useRef, useState } from "react";
import { Button, Modal } from "./ui";

interface Ask { message: ReactNode; title?: string; action?: string; danger?: boolean }
export type AskOpts = Omit<Ask, "message">;

let open: (a: Ask) => Promise<boolean> = async () => false;

/**
 * Replaces the browser's own confirm() box: the same question in the app's own dialog, with a button that says what will happen.
 * A plain function, so a click handler can write `if (await ask("Delete this?", { action: "Delete" })) remove.mutate()` without a hook.
 */
export const ask = (message: ReactNode, opts?: AskOpts) => open({ message, ...opts });

/** Mounted once, near the top of the app. */
export function AskHost() {
  const [q, setQ] = useState<Ask | null>(null);
  const done = useRef<(ok: boolean) => void>(() => {});
  const show = useCallback((a: Ask) => new Promise<boolean>((resolve) => { done.current(false); done.current = resolve; setQ(a); }), []);
  useEffect(() => { open = show; return () => { open = async () => false; }; }, [show]);
  const close = (ok: boolean) => { done.current(ok); done.current = () => {}; setQ(null); };
  return (
    <Modal open={q !== null} onClose={() => close(false)} title={q?.title ?? "Are you sure?"} width={420}>
      <p className="text-sm text-muted leading-relaxed">{q?.message}</p>
      <div className="flex justify-end gap-2 mt-5">
        <Button variant="ghost" onClick={() => close(false)}>Cancel</Button>
        <Button variant={q?.danger === false ? "primary" : "danger"} onClick={() => close(true)}>{q?.action ?? "Continue"}</Button>
      </div>
    </Modal>
  );
}
