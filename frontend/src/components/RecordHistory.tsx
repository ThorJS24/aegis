import { History } from "lucide-react";
import { useHistory } from "../lib/queries";
import { dateTime } from "../lib/format";
import { Badge, Drawer, Skeleton, type Tone } from "./ui";

const DATES = new Set(["due", "last_review", "next_review", "certin_deadline", "dpdp_deadline", "certin_reported", "dpdp_reported"]);
const LABEL: Record<string, string> = { certin_deadline: "CERT-In deadline", dpdp_deadline: "DPDP deadline", certin_reported: "CERT-In reported", dpdp_reported: "DPDP reported", two_step: "Two-step verification", reason: "Reason", sha256: "SHA-256", data_shared: "Data shared", personal_data: "Handles personal data", breach_clause: "Breach clause", last_review: "Last review", next_review: "Next review", data_class: "Data class" };
const ACTION: Record<string, { label: string; tone: Tone }> = {
  created: { label: "Created", tone: "low" }, updated: { label: "Changed", tone: "accent" }, deleted: { label: "Moved to trash", tone: "crit" }, restored: { label: "Restored", tone: "low" },
};

const show = (field: string, v: unknown): string => {
  if (v === null || v === undefined || v === "") return "empty";
  if (DATES.has(field) && typeof v === "number") return new Date(v * 1000).toLocaleDateString();
  if (typeof v === "boolean") return v ? "yes" : "no";
  if ((field === "personal_data" || field === "breach_clause") && typeof v === "number") return v ? "yes" : "no";
  if ((field === "certin_reported" || field === "dpdp_reported") && v === null) return "not reported";
  return String(v);
};
const label = (f: string) => LABEL[f] ?? f.charAt(0).toUpperCase() + f.slice(1).replace(/_/g, " ");

/** Who changed what, and when, for a task, vendor or asset. */
export function HistoryDrawer({ kind, id, title, onClose }: { kind: "task" | "vendor" | "asset" | "incident" | "evidence" | "user"; id: number | null; title: string; onClose: () => void }) {
  const { data, isLoading } = useHistory(kind, id);
  return (
    <Drawer open={id !== null} onClose={onClose} title="History" sub={title} width={460}>
      {isLoading ? <div className="space-y-3">{[0, 1, 2].map((i) => <Skeleton key={i} className="h-16" />)}</div> : !data?.length ? <p className="text-sm text-muted">No changes recorded yet.</p> : (
        <ol className="border-l border-line ml-1.5 space-y-5" aria-label="Change history">
          {data.map((h) => {
            const a = ACTION[h.action] ?? { label: h.action, tone: "neutral" as Tone };
            const fields = Object.entries(h.changes);
            return (
              <li key={h.id} className="relative pl-5">
                <span className="absolute -left-[4.5px] top-1.5 size-2 rounded-full bg-brand" />
                <div className="flex items-center gap-2 flex-wrap"><Badge tone={a.tone}>{a.label}</Badge><span className="text-xs text-muted">{h.actor || "system"} · {dateTime(h.ts)}</span></div>
                {fields.length > 0 && (
                  <dl className="mt-2 space-y-1 text-sm">
                    {fields.map(([f, v]) => Array.isArray(v) ? (
                      <div key={f}><dt className="inline text-muted">{label(f)}: </dt><dd className="inline"><span className="line-through text-muted">{show(f, v[0])}</span> <span aria-hidden>→</span><span className="sr-only">changed to</span> <span className="font-medium">{show(f, v[1])}</span></dd></div>
                    ) : <div key={f}><dt className="inline text-muted">{label(f)}: </dt><dd className="inline">{show(f, v)}</dd></div>)}
                  </dl>
                )}
              </li>
            );
          })}
        </ol>
      )}
    </Drawer>
  );
}

export function HistoryButton({ onClick, name }: { onClick: () => void; name: string }) {
  return <button type="button" onClick={onClick} aria-label={`History of ${name}`} title="History" className="size-7 grid place-items-center rounded-lg text-muted hover:text-ink hover:bg-surface2"><History size={14} /></button>;
}
