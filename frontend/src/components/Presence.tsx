import { Eye, Pencil } from "lucide-react";
import type { Other } from "../lib/live";
import { cx } from "./ui";

/** "Ravi is also viewing this" / "Ravi is editing this": so two people do not overwrite each other without knowing. */
export function PresenceBar({ others, className }: { others: Other[]; className?: string }) {
  if (!others.length) return null;
  const editors = others.filter((o) => o.editing), viewers = others.filter((o) => !o.editing);
  const names = (l: Other[]) => l.map((o) => o.username).join(", ");
  return (
    <div role="status" className={cx("flex flex-wrap items-center gap-x-4 gap-y-1 rounded-lg border px-3 py-2 text-xs", editors.length ? "border-med/50 bg-med/5" : "border-line bg-surface2", className)}>
      {editors.length > 0 && <span className="flex items-center gap-1.5"><Pencil size={13} className="text-med" /><span><strong>{names(editors)}</strong> {editors.length > 1 ? "are" : "is"} editing this right now. If you both save, the second save is refused so nothing is overwritten.</span></span>}
      {viewers.length > 0 && <span className="flex items-center gap-1.5 text-muted"><Eye size={13} /><span><strong className="text-ink">{names(viewers)}</strong> {viewers.length > 1 ? "have" : "has"} this open</span></span>}
    </div>
  );
}
