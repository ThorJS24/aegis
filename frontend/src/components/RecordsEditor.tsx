import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Plus, RotateCcw, Trash2 } from "lucide-react";
import { useState } from "react";
import { get, post } from "../lib/api";
import { ask } from "./AskConfirm";
import { Button, cx, Input, Segmented, useToast } from "./ui";

interface Recs { tables: Record<string, { columns: string[]; rows: (string | number)[][] }>; storage: string; editable: Record<string, string[]> }

/** The victim's database, laid open for the person playing: click a value to change it, add a person, remove a row. Attacks are then tried against the data as it now is.
 *  It is made-up data in a private copy for each person, and a password typed here is stored the way the page stores them. */
export function RecordsEditor({ hashing, canAct, version }: { hashing: boolean; canAct: boolean; version: unknown }) {
  const qc = useQueryClient();
  const toast = useToast();
  const [table, setTable] = useState("users");
  const [editing, setEditing] = useState<{ id: number; col: string } | null>(null);
  const [draft, setDraft] = useState("");
  const [add, setAdd] = useState({ username: "", password: "", role: "student" });
  const { data } = useQuery({ queryKey: ["sqli-records", hashing, version], queryFn: () => get<Recs>(`/api/sqli/records?hashing=${hashing}`), enabled: canAct });
  const refresh = () => qc.invalidateQueries({ queryKey: ["sqli-records"] });
  const send = useMutation({
    mutationFn: (b: object) => post<{ message: string }>("/api/sqli/records/edit", { hashing, ...b }),
    onSuccess: (r) => { refresh(); setEditing(null); toast(r.message, "ok"); }, onError: (e) => toast((e as Error).message, "error"),
  });
  if (!canAct) return <p className="text-sm text-muted rounded-lg border border-dashed border-line p-3">Editing the victim's records needs the analyst or administrator role.</p>;
  if (!data?.tables) return null;
  const t = data.tables[table] ?? Object.values(data.tables)[0];
  const save = (id: number, col: string) => { if (draft !== "" || col !== "password") send.mutate({ op: "set", table, id, column: col, value: draft }); else setEditing(null); };
  return (
    <div className="rounded-xl border border-line p-4 space-y-3">
      <div className="flex flex-wrap items-center gap-3">
        <div className="text-sm font-semibold">The victim's database</div>
        <Segmented size="sm" value={table} onChange={setTable} options={Object.keys(data.tables).map((k) => ({ value: k, label: k }))} />
        <Button size="sm" variant="ghost" className="ml-auto" icon={<RotateCcw size={13} />} onClick={async () => { if (await ask("Put every table back to its original made-up data?", { action: "Reset the data" })) send.mutate({ op: "reset", table }); }}>Reset</Button>
      </div>
      <p className="text-xs text-muted">Made-up data, private to you. Click a value to change it. Passwords are stored as <span className="font-medium text-ink">{data.storage}</span>, and a password you type is stored that way too.</p>
      <div className="overflow-x-auto max-h-72 overflow-y-auto">
        <table className="w-full text-xs">
          <thead className="sticky top-0 bg-surface"><tr className="text-left text-muted border-b border-line">{t.columns.map((c) => <th key={c} className="font-medium py-1.5 pr-3">{c}</th>)}<th className="w-8"><span className="sr-only">Remove</span></th></tr></thead>
          <tbody>
            {t.rows.map((r) => (
              <tr key={String(r[0])} className="border-b border-line/60">
                {r.map((cell, ci) => {
                  const col = t.columns[ci];
                  const on = editing?.id === r[0] && editing.col === col;
                  return (
                    <td key={col} className={cx("py-1 pr-3 font-mono align-middle", ci > 0 && "max-w-[11rem]")}>
                      {ci === 0 ? <span className="text-muted num">{cell}</span> : on ? (
                        <Input autoFocus value={draft} className="!h-7 text-xs font-mono" placeholder={col === "password" ? "a new password" : ""} aria-label={`${col} for row ${r[0]}`}
                          onChange={(e) => setDraft(e.target.value)} onBlur={() => save(Number(r[0]), col)} onKeyDown={(e) => { if (e.key === "Enter") save(Number(r[0]), col); if (e.key === "Escape") setEditing(null); }} />
                      ) : (
                        <button type="button" className="text-left w-full truncate hover:bg-surface2 rounded px-1 -mx-1" aria-label={`Change ${col} for row ${r[0]}: ${String(cell).slice(0, 40)}`} title={`Change ${col}`} onClick={() => { setEditing({ id: Number(r[0]), col }); setDraft(col === "password" ? "" : String(cell)); }}>{String(cell)}</button>
                      )}
                    </td>
                  );
                })}
                <td><button type="button" aria-label={`Remove row ${r[0]}`} className="grid place-items-center size-6 rounded text-muted hover:text-crit hover:bg-surface2" onClick={() => send.mutate({ op: "del", table, id: Number(r[0]) })}><Trash2 size={12} /></button></td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {table === "users" && (
        <form className="flex flex-wrap items-end gap-2" onSubmit={(e) => { e.preventDefault(); if (add.username.trim()) { send.mutate({ op: "add", table, row: { ...add, full_name: add.username } }); setAdd({ username: "", password: "", role: "student" }); } }}>
          <label className="text-xs text-muted">Name<Input className="mt-1 block !w-32 !h-8 text-xs" value={add.username} onChange={(e) => setAdd({ ...add, username: e.target.value })} /></label>
          <label className="text-xs text-muted">Password<Input className="mt-1 block !w-32 !h-8 text-xs" value={add.password} onChange={(e) => setAdd({ ...add, password: e.target.value })} /></label>
          <label className="text-xs text-muted">Role<Input className="mt-1 block !w-24 !h-8 text-xs" value={add.role} onChange={(e) => setAdd({ ...add, role: e.target.value })} /></label>
          <Button type="submit" size="sm" icon={<Plus size={13} />} disabled={!add.username.trim()} loading={send.isPending}>Add a person</Button>
        </form>
      )}
    </div>
  );
}
