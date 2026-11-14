import * as Menu from "@radix-ui/react-dropdown-menu";
import { Check, ChevronDown, Layers } from "lucide-react";
import { Button, cx } from "./ui";

export interface DetailItem<K extends string> { id: K; label: string; hint: string }

/** Load a remembered set of on/off choices, ignoring anything that is not a known option. */
export function loadChoices<K extends string>(key: string, all: Record<K, boolean>): Record<K, boolean> {
  try {
    const v = JSON.parse(localStorage.getItem(key) ?? "null");
    if (v && typeof v === "object") return { ...all, ...Object.fromEntries(Object.entries(v).filter(([k, x]) => k in all && typeof x === "boolean")) } as Record<K, boolean>;
  } catch { /* use the default */ }
  return all;
}
export function saveChoices(key: string, value: object) { try { localStorage.setItem(key, JSON.stringify(value)); } catch { /* the choice just is not remembered */ } }

/**
 * A "Details" menu: one checkbox per extra thing a diagram can show, with All and None. The menu stays open while you tick things, so you can see what
 * each one does as you go.
 */
export function DetailsMenu<K extends string>({ items, value, onChange, className }: { items: DetailItem<K>[]; value: Record<K, boolean>; onChange: (v: Record<K, boolean>) => void; className?: string }) {
  const set = (on: boolean) => onChange(Object.fromEntries(items.map((d) => [d.id, on])) as Record<K, boolean>);
  const bit = "text-[11px] px-2 h-6 grid place-items-center rounded-md cursor-pointer outline-none text-brand data-[highlighted]:bg-surface2";
  return (
    <Menu.Root>
      <Menu.Trigger asChild><Button size="sm" variant="ghost" className={className} icon={<Layers size={14} />} title="Choose which details the diagram shows">Details <span className="num text-muted">{items.filter((d) => value[d.id]).length}/{items.length}</span><ChevronDown size={13} /></Button></Menu.Trigger>
      <Menu.Portal>
        <Menu.Content align="end" sideOffset={6} className="z-50 w-80 rounded-xl border border-line bg-surface p-1.5 shadow-lg">
          <div className="flex items-center justify-between px-2.5 pt-1.5 pb-1"><span className="text-[11px] font-semibold text-muted">Show on the diagram</span>
            <span className="flex gap-1"><Menu.Item onSelect={(e) => { e.preventDefault(); set(true); }} className={bit}>All</Menu.Item><Menu.Item onSelect={(e) => { e.preventDefault(); set(false); }} className={bit}>None</Menu.Item></span></div>
          {items.map((d) => (
            <Menu.CheckboxItem key={d.id} checked={value[d.id]} onCheckedChange={(v) => onChange({ ...value, [d.id]: v })} onSelect={(e) => e.preventDefault()} className="flex items-start gap-3 px-2.5 py-2 rounded-lg text-sm cursor-pointer outline-none data-[highlighted]:bg-surface2">
              <span className={cx("mt-0.5 size-4 rounded border grid place-items-center shrink-0", value[d.id] ? "bg-brand border-brand text-[var(--on-brand)]" : "border-line bg-surface")}>{value[d.id] && <Check size={11} strokeWidth={3} />}</span>
              <span><span className="block leading-tight">{d.label}</span><span className="block text-xs text-muted mt-0.5">{d.hint}</span></span>
            </Menu.CheckboxItem>
          ))}
        </Menu.Content>
      </Menu.Portal>
    </Menu.Root>
  );
}
