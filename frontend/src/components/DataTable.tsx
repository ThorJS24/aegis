import * as Menu from "@radix-ui/react-dropdown-menu";
import { flexRender, getCoreRowModel, getFilteredRowModel, getPaginationRowModel, getSortedRowModel, useReactTable, type ColumnDef, type SortingState, type VisibilityState } from "@tanstack/react-table";
import { ArrowDown, ArrowUp, ArrowUpDown, ChevronLeft, ChevronRight, Columns3, Download, RotateCcw, Search } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { Button, cx, Empty, Input } from "./ui";

const safeCell = (v: unknown) => { const s = v == null ? "" : String(v); return /^[=+\-@\t\r]/.test(s) ? `'${s}` : s; }; // neutralise spreadsheet formulas

export interface BulkAction<T> { label: string; run: (rows: T[]) => void; danger?: boolean }

/** Remember how a person likes a table (sort, hidden columns, search) in this browser only. Never required to render. */
function useSavedView(key: string | undefined, initial: { sorting: SortingState; visibility: VisibilityState }) {
  const read = () => { try { const v = key ? localStorage.getItem(`aegis-view:${key}`) : null; return v ? JSON.parse(v) : null; } catch { return null; } };
  // biome-ignore lint/correctness/useExhaustiveDependencies: deliberate: it runs for the stated trigger only; the other values are read fresh when it fires, or are stable handlers
  const saved = useMemo(read, []); // eslint-disable-line react-hooks/exhaustive-deps
  const [sorting, setSorting] = useState<SortingState>(saved?.sorting ?? initial.sorting);
  const [visibility, setVisibility] = useState<VisibilityState>(saved?.visibility ?? initial.visibility);
  const [filter, setFilter] = useState<string>(saved?.filter ?? "");
  useEffect(() => { try { if (key) localStorage.setItem(`aegis-view:${key}`, JSON.stringify({ sorting, visibility, filter })); } catch { /* storage unavailable */ } }, [key, sorting, visibility, filter]);
  const changed = JSON.stringify(sorting) !== JSON.stringify(initial.sorting) || JSON.stringify(visibility) !== JSON.stringify(initial.visibility) || filter !== "";
  const reset = () => { setSorting(initial.sorting); setVisibility(initial.visibility); setFilter(""); };
  return { sorting, setSorting, visibility, setVisibility, filter, setFilter, changed, reset };
}

/** Sortable, searchable, paged table with column chooser, remembered view, optional row selection and CSV export. Built on TanStack Table. */
export function DataTable<T extends object>({ columns, data, onRowClick, searchPlaceholder = "Search", exportName, pageSize = 15, empty, initialSort, initialHidden, bulk }: {
  // biome-ignore lint/suspicious/noExplicitAny: the table library's column type is invariant in its value type, so a mixed list of columns needs any
  columns: ColumnDef<T, any>[]; data: T[]; onRowClick?: (row: T) => void; searchPlaceholder?: string; exportName?: string; pageSize?: number;
  empty?: { title: string; hint?: string }; initialSort?: SortingState; initialHidden?: VisibilityState; bulk?: BulkAction<T>[];
}) {
  const view = useSavedView(exportName, { sorting: initialSort ?? [], visibility: initialHidden ?? {} });
  const [selected, setSelected] = useState<Record<string, boolean>>({});
  // biome-ignore lint/suspicious/noExplicitAny: the table library's column type is invariant in its value type, so a mixed list of columns needs any
  const cols = useMemo<ColumnDef<T, any>[]>(() => (bulk ? [{
    id: "_select", enableSorting: false, enableHiding: false,
    header: ({ table }) => <input type="checkbox" aria-label="Select all rows on this page" checked={table.getRowModel().rows.length > 0 && table.getRowModel().rows.every((r) => r.getIsSelected())} onChange={(e) => table.getRowModel().rows.forEach((r) => { r.toggleSelected(e.target.checked); })} onClick={(e) => e.stopPropagation()} className="size-4 accent-[var(--brand)]" />,
    cell: ({ row }) => <input type="checkbox" aria-label="Select row" checked={row.getIsSelected()} onChange={(e) => row.toggleSelected(e.target.checked)} onClick={(e) => e.stopPropagation()} className="size-4 accent-[var(--brand)]" />,
  }, ...columns] : columns), [bulk, columns]);
  const table = useReactTable({
    data, columns: cols, state: { sorting: view.sorting, globalFilter: view.filter, columnVisibility: view.visibility, rowSelection: selected }, onSortingChange: view.setSorting, onGlobalFilterChange: view.setFilter,
    onColumnVisibilityChange: view.setVisibility, onRowSelectionChange: setSelected, enableRowSelection: !!bulk,
    getCoreRowModel: getCoreRowModel(), getSortedRowModel: getSortedRowModel(), getFilteredRowModel: getFilteredRowModel(), getPaginationRowModel: getPaginationRowModel(),
    initialState: { pagination: { pageSize } },
    globalFilterFn: (row, _id, value) => JSON.stringify(Object.values(row.original as object)).toLowerCase().includes(String(value).toLowerCase()),
  });
  const rows = table.getRowModel().rows;
  const total = table.getFilteredRowModel().rows.length;
  const { pageIndex, pageSize: ps } = table.getState().pagination;
  // biome-ignore lint/correctness/useExhaustiveDependencies: view.visibility is a trigger: the effect re-runs when it changes and does not read the value
  const visible = useMemo(() => table.getAllLeafColumns().filter((c) => c.getCanHide()), [table, view.visibility]); // eslint-disable-line react-hooks/exhaustive-deps
  const picked = table.getSelectedRowModel().rows.map((r) => r.original);

  const exportCsv = (only?: T[]) => {
    const cs = table.getVisibleLeafColumns().filter((c) => typeof c.columnDef.header === "string" && "accessorKey" in c.columnDef);
    const source = only ? table.getSelectedRowModel().rows : table.getFilteredRowModel().rows;
    const lines = [cs.map((c) => c.columnDef.header as string).join(","), ...source.map((r) => cs.map((c) => JSON.stringify(safeCell(r.getValue(c.id)))).join(","))];
    const a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob([lines.join("\n")], { type: "text/csv" }));
    a.download = `${exportName ?? "export"}${only ? "-selected" : ""}.csv`;
    a.click();
  };

  return (
    <div>
      <div className="flex flex-wrap items-center gap-2 px-5 py-3">
        <div className="relative flex-1 min-w-40 max-w-xs"><Search size={13} className="absolute left-2.5 top-1/2 -translate-y-1/2 text-muted" />
          <Input value={view.filter} onChange={(e) => view.setFilter(e.target.value)} placeholder={searchPlaceholder} className="h-8 pl-8 text-xs" aria-label={searchPlaceholder} /></div>
        <span className="text-xs text-muted num">{total} {total === 1 ? "row" : "rows"}</span>
        <div className="ml-auto flex items-center gap-1.5">
          {view.changed && <Button size="sm" variant="ghost" icon={<RotateCcw size={13} />} onClick={view.reset} title="Back to the default sort, columns and search">Reset view</Button>}
          <Menu.Root>
            <Menu.Trigger asChild><Button size="sm" variant="ghost" icon={<Columns3 size={13} />}>Columns</Button></Menu.Trigger>
            <Menu.Portal>
              <Menu.Content align="end" sideOffset={6} className="z-50 min-w-44 rounded-xl border border-line bg-surface p-1.5 shadow-lg">
                {visible.map((c) => (
                  <Menu.CheckboxItem key={c.id} checked={c.getIsVisible()} onCheckedChange={(v) => c.toggleVisibility(!!v)} onSelect={(e) => e.preventDefault()}
                    className="flex items-center gap-2.5 px-2.5 h-8 rounded-lg text-sm outline-none data-[highlighted]:bg-surface2 cursor-pointer">
                    <span className={cx("size-4 rounded border grid place-items-center text-[10px]", c.getIsVisible() ? "bg-brand border-brand text-[var(--on-brand)]" : "border-line")}>{c.getIsVisible() ? "✓" : ""}</span>
                    {typeof c.columnDef.header === "string" ? c.columnDef.header : c.id}
                  </Menu.CheckboxItem>
                ))}
              </Menu.Content>
            </Menu.Portal>
          </Menu.Root>
          {exportName && <Button size="sm" variant="ghost" icon={<Download size={13} />} onClick={() => exportCsv()}>CSV</Button>}
        </div>
      </div>
      {bulk && picked.length > 0 && (
        <div className="mx-5 mb-3 flex flex-wrap items-center gap-2 rounded-xl border border-brand/40 bg-brand/5 px-3 py-2 text-sm" role="status">
          <span className="font-medium num">{picked.length} selected</span>
          {exportName && <Button size="sm" variant="ghost" icon={<Download size={13} />} onClick={() => exportCsv(picked)}>Export selected</Button>}
          {bulk.map((b) => <Button key={b.label} size="sm" variant={b.danger ? "danger" : "outline"} onClick={() => { b.run(picked); setSelected({}); }}>{b.label}</Button>)}
          <button type="button" className="ml-auto text-xs text-muted hover:text-ink" onClick={() => setSelected({})}>Clear selection</button>
        </div>
      )}
      <div className="overflow-x-auto border-t border-line">
        <table className="w-full text-sm">
          <thead>
            {table.getHeaderGroups().map((hg) => (
              <tr key={hg.id} className="text-xs text-muted text-left border-b border-line">
                {hg.headers.map((h) => {
                  const dir = h.column.getIsSorted();
                  return (
                    <th key={h.id} aria-sort={dir === "asc" ? "ascending" : dir === "desc" ? "descending" : "none"} className="font-medium px-4 py-2.5 first:pl-5 last:pr-5 whitespace-nowrap">
                      {h.isPlaceholder ? null : h.column.getCanSort() ? (
                        <button type="button" onClick={h.column.getToggleSortingHandler()} className="inline-flex items-center gap-1.5 hover:text-ink">
                          {flexRender(h.column.columnDef.header, h.getContext())}
                          {dir === "asc" ? <ArrowUp size={12} /> : dir === "desc" ? <ArrowDown size={12} /> : <ArrowUpDown size={12} className="opacity-40" />}
                        </button>
                      ) : flexRender(h.column.columnDef.header, h.getContext())}
                    </th>
                  );
                })}
              </tr>
            ))}
          </thead>
          <tbody className="divide-y divide-line">
            {rows.map((r) => (
              <tr key={r.id} onClick={onRowClick ? () => onRowClick(r.original) : undefined} onKeyDown={onRowClick ? (e) => e.key === "Enter" && e.target === e.currentTarget && onRowClick(r.original) : undefined}
                tabIndex={onRowClick ? 0 : undefined} className={cx(onRowClick && "cursor-pointer hover:bg-surface2", r.getIsSelected() && "bg-brand/5")}>
                {r.getVisibleCells().map((c) => <td key={c.id} className="px-4 py-3 first:pl-5 last:pr-5 align-top">{flexRender(c.column.columnDef.cell, c.getContext())}</td>)}
              </tr>
            ))}
          </tbody>
        </table>
        {rows.length === 0 && <Empty title={empty?.title ?? "Nothing to show"} hint={empty?.hint ?? (view.filter ? "Try a different search." : undefined)} />}
      </div>
      {total > ps && (
        <div className="flex items-center justify-between px-5 py-2.5 border-t border-line text-xs text-muted">
          <span className="num">{pageIndex * ps + 1}-{Math.min(total, (pageIndex + 1) * ps)} of {total}</span>
          <div className="flex gap-1">
            <Button size="sm" variant="ghost" aria-label="Previous page" disabled={!table.getCanPreviousPage()} onClick={() => table.previousPage()} icon={<ChevronLeft size={14} />} />
            <Button size="sm" variant="ghost" aria-label="Next page" disabled={!table.getCanNextPage()} onClick={() => table.nextPage()} icon={<ChevronRight size={14} />} />
          </div>
        </div>
      )}
    </div>
  );
}
